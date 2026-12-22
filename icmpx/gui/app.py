"""The frame: the menus on top, the sidebar of saved and recent runs on the window's background, and beside it one
rounded panel with its header (sidebar toggle, commands, status, look) over the workspace of tabs."""

from dataclasses import replace
from importlib.metadata import PackageNotFoundError, version
from typing import cast

from ardor import (
    App,
    Appearance,
    Badge,
    Column,
    Dialog,
    Header,
    Page,
    Popover,
    Row,
    SearchButton,
    Shortcuts,
    SidebarTrigger,
    Spacer,
    ThemeMode,
    ThemeToggle,
    Workspace,
    WorkspaceTab,
    lazy,
)

from . import jobs
from .commands import KEYS, NEW_KEY, PALETTE_KEY, SHORTCUTS, SIDEBAR_KEY, menu_bar, palette, show_key
from .settings import settings_dialog
from .sidebar import sidebar
from .state import MAX_SESSIONS, TOOLS, Icmp, restore
from .tab import tab_view

# ardor keeps prefs.json and data.json (the recent runs) in icmpx/ under ~/.config, %APPDATA% or
# ~/Library/Application Support
STORE = "icmpx"
# every running ping or MTR holds a pool thread for as long as it runs: room for all tabs, plus a few spare
JOB_THREADS = MAX_SESSIONS + 4
# no decorative boxes: a thin menu strip, an empty tab without a dashed frame
CSS = [
    ".ui-menubar { border: 0; box-shadow: none; background: transparent; }",
    ".ui-ws-doc .ui-empty { border: 0; }",
    # the sidebar sits on the window's background and the content is a rounded panel beside it
    """
    body { background: var(--sidebar); }
    .ui-menubar { align-self: flex-start; margin: 0.25rem 0.5rem; }
    .ui-sidebar { border-right: 0; background: transparent; }
    .ui-sidebar + .ui-page {
        margin: 0 0.5rem 0.5rem 0; border: 1px solid var(--border); border-radius: calc(var(--radius) + 4px);
        background: var(--background); overflow: hidden;
    }
    .ui-page > .ui-header { container-type: inline-size; padding: 0 0.5rem; }
    .ui-page > .ui-workspace { flex-shrink: 1; }
    .ui-header .ui-theme-toggle { width: 2rem; height: 2rem; }
    .ui-header .ui-search-button { flex: 0 1 14rem; width: auto; min-width: 0; }
    @container (max-width: 30rem) {
        .ui-header .ui-search-button { flex: none; justify-content: center; width: 2rem; padding: 0; }
        .ui-header .ui-search-button-text { position: absolute; clip-path: inset(50%); }  /* still read aloud */
        .ui-header .ui-search-button-text + * { display: none; }
    }
    """,
    # saved and recent rows line up with the sidebar's other rows
    ".ui-sidebar .ui-item { gap: 0.5rem; padding: 0.375rem 0.5rem; }",
    # the header's line is the only one above a tab: the strip has no fill, line or dividers of its own
    ".ui-ws-tabbar { border-bottom: 0; background: transparent; }",
    ".ui-ws-tab:not(.ghost) { border-right: 0; }",
    # the + stays in sight when the tabs scroll under it
    """
    .ui-ws-new { position: sticky; right: 0.25rem; z-index: 1; box-shadow: 0 0 0 0.25rem var(--background); }
    .ui-ws-new:not(:hover) { background: var(--background); }
    """,
    # a pane is as narrow as its split makes it, whatever the window: the request bar follows the pane's own width.
    # The tool buttons keep their name for screen readers (aria-label) when only the icon is left.
    """
    .ui-ws-doc { container-type: inline-size; }
    .request-bar > * { flex-shrink: 0; }
    .strip { row-gap: 0.25rem; }
    .strip > *, .hints > * { white-space: nowrap; }
    @container (max-width: 44rem) {
        .request-bar { flex-wrap: wrap; }
        .request-bar > .target { order: -2; flex: 1 0 calc(100% - 3rem); }
        .request-bar > .more { order: -1; }
        .request-bar > .run { margin-left: auto; }
    }
    @container (max-width: 34rem) {
        .request-bar .ui-toggle > span { display: none; }
        .request-bar .ui-toggle { padding: 0 0.5rem; }
    }
    @container (max-width: 20rem) {
        .request-bar > .run { flex: 1 0 100%; }
        .request-bar .ui-toggle, .request-bar .ui-button { min-width: 0; padding-inline: 0.375rem; }
        .hints > * { white-space: normal; }
    }
    @media (max-width: 36rem) {
        .ui-sidebar:not(.collapsed) { width: 12rem; }
    }
    """,
    # a cut name ends in an ellipsis, and a row is as wide as its columns when the table scrolls sideways
    """
    .ui-table-cell.align-left { display: block; }
    .ui-table-row { right: auto; width: min-content; min-width: 100%; }
    """,
]


def shell(s: Icmp):
    with Column(gap=0, grow=True):
        yield menu_bar(s)
        with Row(gap=0, grow=True, align="stretch"):
            yield sidebar(s)
            with Page(pad=0, gap=0):
                yield header(s)
                yield workspace(s)
    yield palette(s)
    yield settings_dialog(s)
    with Dialog(open=Icmp.help, title="Keyboard shortcuts", description="Plain keys do nothing while typing."):
        yield Shortcuts(SHORTCUTS)


def header(s: Icmp) -> Header:
    return Header(
        SidebarTrigger(
            s.collapsed,
            on_change=Icmp.set_sidebar,
            label=f"Collapse or expand the sidebar ({show_key(SIDEBAR_KEY)})",
            key="sidebar-trigger",
        ),
        Spacer(),
        SearchButton("Commands...", on_click=Icmp.show_palette, shortcut=PALETTE_KEY, key="commands"),
        status(s),
        ThemeToggle(on_change=Icmp.set_mode, key="theme-toggle"),
        # ardor applies the colors for as long as the panel is in the tree, open or not
        Popover(
            Appearance(replace(s.look, mode=s.theme), on_change=Icmp.set_look, key="look"),
            trigger_icon="palette",
            variant="ghost",
            size="sm",
            align="end",
            tooltip="Colors",
            key="colors",
        ),
    )


def status(s: Icmp) -> Badge:
    """What runs now; when nothing can, why. The tooltip names the kind of socket in use."""
    running = sum(x.running for x in s.sessions)
    text, dot = f"{running} running" if running else "Idle", "success" if running else "default"
    if s.socket_mode == jobs.NO_PERMISSION:
        text, dot = s.socket_mode, "destructive"
    return Badge(text, tone="outline", dot=dot, tooltip=f"ICMP: {s.socket_mode}", key="running")


def workspace(s: Icmp) -> Workspace:
    tabs = [
        WorkspaceTab(str(x.id), x.started or x.target.value.strip() or "New", icon=TOOLS[x.tool][1], running=x.running)
        for x in s.sessions
    ]
    return Workspace(
        s.tabs,
        *(lazy(tab_view, x, key=str(x.id)) for x in s.sessions),
        tabs=tabs,
        on_change=Icmp.set_tabs,
        on_new=Icmp.new_tab_in,
        empty=f"No tab open. Press {show_key(NEW_KEY)} for a new one.",
        variant="flush",
        key="tabs",
        grow=True,
    )


def _version() -> str:
    try:
        return version("icmpx")
    except PackageNotFoundError:
        return "dev"


def build_app(state: Icmp | None = None, store: str | None = None) -> App[Icmp]:
    """The app; `store` names the folder the user's choices are kept in (None: in memory, as tests want)."""
    state = state or Icmp()

    def started(s: Icmp) -> None:
        s.theme = cast("ThemeMode", app.theme)  # `--theme` is read after the state is built

    app = App(
        state,
        shell,
        title="icmpx",
        theme=state.theme,
        keys=KEYS,
        on_start=started,
        on_close=Icmp.shutdown,
        css=CSS,
        workers=JOB_THREADS,
        size=(1200, 800),
        store=store,
    )
    app.state = restore(state, app.prefs, app.data, app.theme).set(socket_mode=jobs.socket_mode(), version=_version())
    return app


def run() -> None:
    """Open the desktop app. ardor reads `--web` and its other flags from the command line by itself."""
    build_app(store=STORE).run()
