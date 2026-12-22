"""Pages, keyboard shortcuts and the Ctrl+K command palette, from one table.

Shortcuts are plain keys: ardor leaves a key without Ctrl/Alt/Meta to a focused field or an open dialog, so they
never fire while typing. Ctrl+K (Cmd+K) is the palette's own key in ardor.
"""

from functools import partial

from ardor import CommandPalette, MenuItem, MenuLabel, current_page

from .state import JOBS, Icmp

# page: (title, icon, key)
NAV = {
    "ping": ("Ping", "activity", "1"),
    "multi": ("Multi-ping", "radar", "2"),
    "trace": ("Traceroute", "route", "3"),
    "mtr": ("MTR", "waypoints", "4"),
    "settings": ("Settings", "settings", ","),
}
PALETTE_KEY = "ctrl+k"
TOGGLE_KEY = "s"
SIDEBAR_KEY = "ctrl+b"
KEYS = {key: partial(Icmp.go, page=page) for page, (_, _, key) in NAV.items()} | {
    TOGGLE_KEY: Icmp.toggle_current,
    SIDEBAR_KEY: Icmp.toggle_sidebar,
}
SHORTCUTS = {
    "Commands": [
        (PALETTE_KEY, "Open the command palette"),
        (TOGGLE_KEY, "Start or stop the current tool"),
        (SIDEBAR_KEY, "Collapse or expand the sidebar"),
    ],
    "Go to": [(key, title) for title, _, key in NAV.values()],
}


def _tool_item(s: Icmp, job: str, page: str) -> MenuItem:
    title, icon, _ = NAV[job]
    running = getattr(s, f"{job}_running")
    return MenuItem(
        f"{'Stop' if running else 'Start'} {title}",
        Icmp.toggle,
        value=job,
        icon="square" if running else icon,
        shortcut=TOGGLE_KEY if job == page else None,
        key=f"toggle-{job}",
    )


def palette(s: Icmp):
    page = current_page()
    dark = s.theme == "dark"
    yield CommandPalette(
        open=Icmp.palette,
        placeholder="Type a command or a page...",
        key="palette",
        items=[
            MenuLabel("Go to"),
            *(MenuItem(title, to=name, icon=icon, shortcut=key) for name, (title, icon, key) in NAV.items()),
            MenuLabel("Tools"),
            *(_tool_item(s, job, page) for job in JOBS),
            MenuLabel("Actions"),
            MenuItem("Clear results", Icmp.clear, icon="eraser", disabled=page not in JOBS, key="clear"),
            MenuItem(
                "Expand sidebar" if s.collapsed else "Collapse sidebar",
                Icmp.toggle_sidebar,
                icon="panel-left",
                shortcut=SIDEBAR_KEY,
                key="sidebar",
            ),
            MenuItem("Light theme" if dark else "Dark theme", Icmp.toggle_theme, icon="sun-moon", key="theme"),
        ],
    )
