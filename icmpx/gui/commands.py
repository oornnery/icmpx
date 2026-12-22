"""Keyboard shortcuts, the menu bar and the Ctrl+K command palette, from one command table.

Shortcuts without Ctrl are plain keys: ardor leaves them to a focused field or an open dialog, so they never fire
while typing. Ctrl+K (Cmd+K) is the palette's own key in ardor.
"""

from dataclasses import replace
from functools import partial

from ardor import (
    CommandPalette,
    Menubar,
    MenubarMenu,
    MenuCheck,
    MenuItem,
    MenuLabel,
    MenuRadio,
    MenuSeparator,
    MenuSub,
)

from .state import CHARTS, MAX_SESSIONS, THEMES, TOOLS, Icmp, entry_key

PROJECT_URL = "https://github.com/oornnery/icmpx"

PALETTE_KEY = "ctrl+k"
TOGGLE_KEY = "s"
NEW_KEY = "n"
SETTINGS_KEY = ","
SIDEBAR_KEY = "ctrl+b"
CLOSE_KEY = "w"  # works in --web too, where the browser keeps Ctrl+W to close its own tab
NATIVE_CLOSE_KEY = "ctrl+w"
QUIT_KEY = "ctrl+q"
KEYS = {str(n): partial(Icmp.jump, index=n - 1) for n in range(1, MAX_SESSIONS + 1)} | {
    TOGGLE_KEY: Icmp.toggle,
    NEW_KEY: Icmp.open_like_current,
    SETTINGS_KEY: Icmp.show_settings,
    SIDEBAR_KEY: Icmp.toggle_sidebar,
    CLOSE_KEY: Icmp.close,
    NATIVE_CLOSE_KEY: Icmp.close,
    QUIT_KEY: Icmp.quit,
}

Entry = MenuItem | MenuSeparator | MenuSub | MenuCheck | MenuRadio


def show_key(key: str) -> str:
    return key.title()  # "ctrl+w" -> "Ctrl+W"


SHORTCUTS = {
    "Tabs": [
        ("Enter", "Start, in the target field"),
        (TOGGLE_KEY, "Start or stop the current tab"),
        (f"1 ... {MAX_SESSIONS}", "Go to a tab"),
        (NEW_KEY, "New tab with the same tool"),
        (CLOSE_KEY, "Close the current tab"),
        (NATIVE_CLOSE_KEY, "Close the current tab (desktop window only)"),
    ],
    "App": [
        (PALETTE_KEY, "Open the command palette"),
        (SETTINGS_KEY, "Settings"),
        (SIDEBAR_KEY, "Collapse or expand the sidebar"),
        (QUIT_KEY, "Quit"),
    ],
}


RECENT_IN_PALETTE = 10


def _go(s: Icmp) -> list[MenuItem | MenuLabel]:
    """Every open tab, then the latest runs."""
    tabs = [MenuItem(x.label, Icmp.show, value=x.id, icon=TOOLS[x.tool][1], key=f"go-{x.id}") for x in s.sessions]
    recent = [
        MenuItem(
            f"{TOOLS[tool][0]} {target}",
            Icmp.reopen,
            value=[tool, target],
            icon=TOOLS[tool][1],
            key=f"recent-{entry_key(tool, target)}",
        )
        for tool, target, *_ in s.recent[:RECENT_IN_PALETTE]
    ]
    return [MenuLabel("Tabs"), *tabs, *([MenuLabel("Recent"), *recent] if recent else [])]


def _session_items(s: Icmp) -> tuple[list[Entry], list[Entry]]:
    """File and Session entries for the tab on screen; none when no tab is."""
    x = s.session()
    if x is None:
        return [], []
    file: list[Entry] = []
    if x.rows:
        file.append(MenuItem("Export results as CSV", Icmp.export_csv, icon="download", key="export"))
        if x.tool in CHARTS:
            file.append(MenuItem("Save chart as PNG", Icmp.save_chart, icon="image-down", key="chart"))
    file += [
        MenuItem("Save target", Icmp.save_current, icon="star", key="save-target"),
        MenuItem("Close tab", Icmp.close, icon="x", shortcut=show_key(CLOSE_KEY), key="close"),
    ]
    tools: list[Entry] = [
        MenuItem(
            "Stop" if x.running else "Start",
            Icmp.toggle,
            icon="square" if x.running else "play",
            shortcut=show_key(TOGGLE_KEY),
            key="toggle",
        ),
        MenuItem("Clear results", Icmp.clear, icon="eraser", key="clear"),
        MenuItem(f"New {x.title} tab", Icmp.open_like_current, icon="plus", shortcut=show_key(NEW_KEY), key="again"),
    ]
    return file, tools


def menus(s: Icmp) -> dict[str, list[Entry]]:
    """The command table: the menu bar shows it as is, the palette flattened."""
    file, tools = _session_items(s)
    new = [MenuItem(t, Icmp.open, value=tool, icon=i, key=f"new-{tool}") for tool, (t, i, _) in TOOLS.items()]
    return {
        "File": [
            MenuSub("New", new, icon="plus"),
            *([MenuSeparator(), *file] if file else []),
            MenuItem("Save window as PNG", Icmp.save_page, icon="camera", key="page"),
            MenuSeparator(),
            MenuItem("Settings", Icmp.show_settings, icon="settings", shortcut=show_key(SETTINGS_KEY), key="settings"),
            MenuSeparator(),
            MenuItem("Quit", Icmp.quit, icon="log-out", shortcut=show_key(QUIT_KEY), destructive=True, key="quit"),
        ],
        "View": [
            MenuRadio(s.theme, [(mode, mode.title()) for mode in THEMES], Icmp.set_mode),
            MenuSeparator(),
            MenuCheck("Collapsed sidebar", s.collapsed, Icmp.set_sidebar, icon="panel-left"),
            MenuItem("Clear recent runs", Icmp.clear_recent, icon="history", disabled=not s.recent, key="clear-recent"),
        ],
        **({"Session": tools} if tools else {}),
        "Help": [
            MenuItem("Keyboard shortcuts", Icmp.show_help, icon="keyboard", key="help"),
            MenuItem("Project page", href=PROJECT_URL, icon="external-link", key="project"),
        ],
    }


def menu_bar(s: Icmp) -> Menubar:
    return Menubar(*(MenubarMenu(name, items) for name, items in menus(s).items()), label="Menu", key="menubar")


def _flat(entry: Entry) -> list[MenuItem]:
    """A menu entry as palette items: a submenu's items, a toggle or a choice as plain commands."""
    match entry:
        case MenuItem():
            return [entry]
        case MenuSub():
            return [
                replace(item, text=f"{entry.text} {item.text}") for item in entry.items if isinstance(item, MenuItem)
            ]
        case MenuCheck():
            verb = "Expand" if entry.checked else "Collapse"
            return [
                MenuItem(f"{verb} sidebar", entry.on_change, value=not entry.checked, icon=entry.icon, key="sidebar")
            ]
        case MenuRadio():
            return [
                MenuItem(f"{label} theme", entry.on_change, value=value, icon="sun-moon", key=f"theme-{value}")
                for value, label in entry.options
                if value != entry.value
            ]
        case _:
            return []


def palette(s: Icmp):
    items: list[MenuItem | MenuLabel] = _go(s)
    for name, entries in menus(s).items():
        items += [MenuLabel(name), *(item for entry in entries for item in _flat(entry))]
    yield CommandPalette(
        open=Icmp.palette, placeholder="Type a command, a tab or a recent run...", key="palette", items=items
    )
