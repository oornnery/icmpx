"""The frame: one row on top (sidebar toggle, menus, commands, look), the sidebar of saved and recent runs, one
workspace of tabs, a quiet status bar."""

from dataclasses import replace
from importlib.metadata import PackageNotFoundError, version
from typing import cast

from ardor import (
    App,
    Appearance,
    Button,
    Column,
    Dialog,
    Popover,
    Row,
    SearchButton,
    Shortcuts,
    SidebarTrigger,
    Spacer,
    StatusBar,
    Text,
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

# ardor keeps prefs.json in icmpx/ under ~/.config, %APPDATA% or ~/Library/Application Support
STORE = "icmpx"
# every running ping or MTR holds a pool thread for as long as it runs: room for all tabs, plus a few spare
JOB_THREADS = MAX_SESSIONS + 4
# no decorative boxes: a thin menu strip, an empty tab without a dashed frame
CSS = [
    ".ui-menubar { border: 0; box-shadow: none; background: transparent; }",
    ".ui-ws-doc .ui-empty { border: 0; }",
    ".top-row .ui-theme-toggle { width: 2rem; height: 2rem; }",
    ".top-row .ui-search-button { flex: 0 1 14rem; width: auto; min-width: 0; }",
    # ardor's tab strip takes no button of its own: New tab floats over it, anchored to the last tab of the first pane
    # (where new tabs open). The strip keeps the button's width free at its end, so scrolled tabs never go under it.
    """
    .tabs { position: relative; --new-tab: 2.25rem; }
    .tabs .ui-ws-tabbar { anchor-name: --strip; }
    .tabs .ui-ws-tab:last-child { anchor-name: --last-tab; }
    .tabs .ui-resizable > :not(:first-child) :is(.ui-ws-tabbar, .ui-ws-tab) { anchor-name: none; }
    .tabs .ui-ws-tabbar:not(.ui-resizable > :not(:first-child) *) {
        border-color: transparent;
        border-right: var(--new-tab) solid transparent;
        background-image: linear-gradient(var(--border), var(--border));
        background-origin: border-box;
        background-position: bottom;
        background-repeat: no-repeat;
        background-size: 100% 1px;
    }
    .tabs > .new-tab {
        position: absolute;
        top: 0.125rem;
        right: 0.125rem;
        left: calc(min(anchor(--last-tab right, 0px), anchor(--strip right, 100%) - var(--new-tab)) + 0.125rem);
    }
    """,
    # a pane is as narrow as its split makes it, whatever the window: the request bar follows the pane's own width.
    # The tool buttons keep their name for screen readers (aria-label) when only the icon is left.
    """
    .ui-ws-doc, .ui-statusbar { container-type: inline-size; }
    .request-bar > * { flex-shrink: 0; }
    .strip { row-gap: 0.25rem; }
    .strip > *, .hints > *, .ui-statusbar > * { white-space: nowrap; }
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
        .ui-statusbar > .version { display: none; }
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
        yield top_row(s)
        with Row(gap=0, grow=True, align="stretch"):
            yield sidebar(s)
            with Column(gap=0, grow=True):
                with Column(gap=0, grow=True, cls="tabs"):
                    yield workspace(s)
                    yield Button(
                        icon="plus",
                        on_click=Icmp.open_like_current,
                        variant="ghost",
                        size="sm",
                        tooltip=f"New tab ({show_key(NEW_KEY)})",
                        cls="new-tab",
                        key="add-tab",
                    )
                yield status_bar(s)
    yield palette(s)
    yield settings_dialog(s)
    with Dialog(open=Icmp.help, title="Keyboard shortcuts", description="Plain keys do nothing while typing."):
        yield Shortcuts(SHORTCUTS)


def top_row(s: Icmp) -> Row:
    return Row(
        SidebarTrigger(
            s.collapsed,
            on_change=Icmp.set_sidebar,
            label=f"Collapse or expand the sidebar ({show_key(SIDEBAR_KEY)})",
            key="sidebar-trigger",
        ),
        menu_bar(s),
        Spacer(),
        SearchButton("Commands...", on_click=Icmp.show_palette, shortcut=PALETTE_KEY, key="commands"),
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
        ThemeToggle(on_change=Icmp.set_mode, key="theme-toggle"),
        gap=1,
        align="center",
        css={"padding": "0.25rem 0.5rem"},
        cls="top-row",
    )


def workspace(s: Icmp) -> Workspace:
    tabs = [
        WorkspaceTab(str(x.id), x.started or x.target.value.strip() or "New", icon=TOOLS[x.tool][1], dirty=x.running)
        for x in s.sessions
    ]
    return Workspace(
        s.tabs,
        *(lazy(tab_view, x, key=str(x.id)) for x in s.sessions),
        tabs=tabs,
        on_change=Icmp.set_tabs,
        empty="No tab open. Press N or the + above.",
        variant="flush",
        key="tabs",
        grow=True,
    )


def status_bar(s: Icmp) -> StatusBar:
    running = sum(x.running for x in s.sessions)
    return StatusBar(
        Text(f"{running} running" if running else "Idle", size="sm", muted=True, key="running"),
        Spacer(),
        Text(f"ICMP: {s.socket_mode}", size="sm", muted=True),
        Text(f"icmpx {s.version}", size="sm", muted=True, cls="version"),
        Button(icon="settings", on_click=Icmp.show_settings, variant="ghost", size="sm", tooltip="Settings (,)"),
        key="status",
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
    app.state = restore(state, app.prefs, app.theme).set(socket_mode=jobs.socket_mode(), version=_version())
    return app


def run() -> None:
    """Open the desktop app. ardor reads `--web` and its other flags from the command line by itself."""
    build_app(store=STORE).run()
