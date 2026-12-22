"""The frame (menu bar on top, sidebar of tool pages, header with the palette trigger and theme toggle) and the App."""

from ardor import (
    App,
    Column,
    Dialog,
    Header,
    NavItem,
    Outlet,
    Page,
    Row,
    SearchButton,
    Shortcuts,
    Sidebar,
    SidebarFooter,
    SidebarGroup,
    SidebarTrigger,
    Spacer,
    ThemeToggle,
)

from .commands import KEYS, PALETTE_KEY, SETTINGS_KEY, SHORTCUTS, menu_bar, palette
from .pages import mtr_page, ping_page, trace_page
from .settings import settings_page
from .state import MAX_SESSIONS, TOOLS, Icmp

PAGES = {"ping": ping_page, "trace": trace_page, "mtr": mtr_page, "settings": settings_page}
# every running ping or MTR holds a pool thread for as long as it runs: room for all tabs, plus a few spare
JOB_THREADS = len(TOOLS) * MAX_SESSIONS + 4
MENUBAR_CSS = ".ui-menubar { border: 0; box-shadow: none; background: transparent; }"  # a thin strip, no box
CHART_DARK = {"chart-1": "oklch(0.623 0.214 259.815)"}  # the default first series blue is too dim on dark


def _sidebar(s: Icmp):
    with Sidebar(title="icmpx", subtitle="ICMP tools", icon="radio-tower", collapsed=s.collapsed):
        with SidebarGroup("Tools"):
            for tool, (title, icon, _) in TOOLS.items():
                live = sum(x.running for x in s.sessions if x.tool == tool)
                yield NavItem(title, icon=icon, to=tool, badge=f"{live} live" if live else None, key=f"nav-{tool}")
        yield SidebarFooter(NavItem("Settings", icon="settings", to="settings"))


def shell(s: Icmp):
    with Column(gap=0, grow=True):
        yield menu_bar(s)
        with Row(gap=0, grow=True, align="stretch"):
            yield _sidebar(s)
            yield _page()
    yield palette(s)
    with Dialog(open=Icmp.help, title="Keyboard shortcuts", description=f"Settings ({SETTINGS_KEY}) lists them too."):
        yield Shortcuts(SHORTCUTS)


def _page():
    with Page():
        with Header(pad=0):  # the trigger lines up with the page content
            yield SidebarTrigger(Icmp.collapsed)
            yield Spacer()
            yield SearchButton("Commands...", shortcut=PALETTE_KEY)
            yield ThemeToggle(on_change=Icmp.set_mode, key="theme-toggle")
        yield Outlet()


def build_app(state: Icmp | None = None) -> App[Icmp]:
    state = state or Icmp()
    return App(
        state,
        pages=PAGES,
        layout=shell,
        title="icmpx",
        theme=state.theme,
        keys=KEYS,
        on_close=Icmp.shutdown,
        tokens_dark=CHART_DARK,
        css=[MENUBAR_CSS],
        workers=JOB_THREADS,
        size=(1200, 800),
    )


def run() -> None:
    """Open the desktop app. ardor reads `--web` and its other flags from the command line by itself."""
    build_app().run()
