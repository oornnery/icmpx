"""The frame (sidebar, header with the palette trigger and theme toggle) and the App."""

from ardor import (
    App,
    Header,
    NavItem,
    Outlet,
    Page,
    Row,
    SearchButton,
    Sidebar,
    SidebarFooter,
    SidebarTrigger,
    Spacer,
    ThemeToggle,
)

from .commands import KEYS, NAV, PALETTE_KEY, palette
from .pages import mtr_page, multi_page, ping_page, trace_page
from .settings import settings_page
from .state import JOBS, Icmp

PAGES = {"ping": ping_page, "multi": multi_page, "trace": trace_page, "mtr": mtr_page, "settings": settings_page}


def _nav(s: Icmp, page: str) -> NavItem:
    title, icon, _ = NAV[page]
    badge = ("..." if page == "trace" else "live") if page in JOBS and getattr(s, f"{page}_running") else None
    return NavItem(title, icon=icon, to=page, badge=badge)


def shell(s: Icmp):
    with Row(gap=0, grow=True, align="stretch"):
        with Sidebar(title="icmpx", subtitle="ICMP tools", icon="radio-tower", collapsed=s.collapsed):
            for job in JOBS:
                yield _nav(s, job)
            yield SidebarFooter(_nav(s, "settings"))
        with Page():
            with Header(pad=0):  # the trigger lines up with the page content
                yield SidebarTrigger(Icmp.collapsed)
                yield Spacer()
                yield SearchButton("Commands...", shortcut=PALETTE_KEY)
                yield ThemeToggle(on_change=Icmp.set_mode, key="theme-toggle")
            yield Outlet()
    yield palette(s)


def build_app(state: Icmp | None = None) -> App[Icmp]:
    return App(
        state or Icmp(),
        pages=PAGES,
        layout=shell,
        title="icmpx",
        theme="system",
        keys=KEYS,
        on_close=Icmp.shutdown,
        size=(1200, 800),
    )


def run() -> None:
    """Open the desktop app. ardor reads `--web` and its other flags from the command line by itself."""
    build_app().run()
