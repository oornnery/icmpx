"""The frame: menu bar on top, the sidebar of saved and recent runs, one workspace of tabs, a quiet status bar."""

from importlib.metadata import PackageNotFoundError, version

from ardor import (
    App,
    Button,
    Column,
    Dialog,
    Row,
    Shortcuts,
    Spacer,
    StatusBar,
    Text,
    Workspace,
    WorkspaceTab,
    lazy,
)

from . import jobs
from .commands import KEYS, SHORTCUTS, menu_bar, palette
from .settings import settings_dialog
from .sidebar import sidebar
from .state import MAX_SESSIONS, TOOLS, Icmp, restore
from .tab import tab_view

# ardor keeps prefs.json in icmpx/ under ~/.config, %APPDATA% or ~/Library/Application Support
STORE = "icmpx"
# every running ping or MTR holds a pool thread for as long as it runs: room for all tabs, plus a few spare
JOB_THREADS = MAX_SESSIONS + 4
# no decorative boxes: a thin menu strip, an empty tab without a dashed frame
CSS = [".ui-menubar { border: 0; box-shadow: none; background: transparent; }", ".ui-ws-doc .ui-empty { border: 0; }"]


def shell(s: Icmp):
    with Column(gap=0, grow=True):
        yield menu_bar(s)
        with Row(gap=0, grow=True, align="stretch"):
            yield sidebar(s)
            with Column(gap=0, grow=True):
                yield workspace(s)
                yield status_bar(s)
    yield palette(s)
    yield settings_dialog(s)
    with Dialog(open=Icmp.help, title="Keyboard shortcuts", description="Plain keys do nothing while typing."):
        yield Shortcuts(SHORTCUTS)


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
        empty="No tab open. Press N or New tab in the sidebar.",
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
        Text(f"icmpx {s.version}", size="sm", muted=True),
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
    app = App(
        state,
        shell,
        title="icmpx",
        theme=state.theme,
        keys=KEYS,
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
