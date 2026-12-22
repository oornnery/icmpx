"""The sidebar: a new tab, then saved targets and recent runs, filtered from the top. A click on a saved
target fills a tab in; on a recent run it shows its results.
A target is saved from its tab (the ... menu, File, the palette)."""

import time
from typing import Any

from ardor import Button, Icon, Input, Item, NavItem, Sidebar, SidebarFooter, SidebarGroup, Text

from .state import DAY_S, TOOLS, Icmp, entry_key

SHOWN = 20  # recent runs listed; the palette and the store keep more


def _when(epoch: float) -> str:
    return time.strftime("%H:%M" if time.time() - epoch < DAY_S else "%d %b", time.localtime(epoch))


def _saved(tool: str, target: str, collapsed: bool) -> NavItem | Item:
    entry, name, icon = [tool, target], entry_key(tool, target), TOOLS[tool][1]
    click: dict[str, Any] = {"on_click": Icmp.use_saved, "value": entry, "key": f"saved-{name}"}
    if collapsed:
        return NavItem(target, icon=icon, tooltip=target, **click)
    unsave = Button(
        icon="star-off",
        on_click=Icmp.unsave,
        value=entry,
        variant="ghost",
        size="sm",
        tooltip="Remove",
        key=f"unsave-{name}",
    )
    return Item(title=target, media=Icon(icon), size="sm", actions=[unsave], actions_on_hover=True, **click)


def _recent(tool: str, target: str, when: float, summary: str, collapsed: bool) -> NavItem | Item:
    icon = TOOLS[tool][1]
    click: dict[str, Any] = {
        "on_click": Icmp.reopen,
        "value": [tool, target],
        "key": f"recent-{entry_key(tool, target)}",
    }
    if collapsed:
        return NavItem(target, icon=icon, tooltip=f"{target}: {summary}", **click)
    time_of_day = Text(_when(when), size="sm", muted=True)  # information, not a button: always on screen
    # a plain icon as media: icon= draws it in a box
    return Item(title=target, description=summary, media=Icon(icon), size="sm", actions=[time_of_day], **click)


def sidebar(s: Icmp):
    query = s.query.value.strip().lower()

    def wanted(target: str) -> bool:
        return query in target.lower()

    with Sidebar(title="icmpx", subtitle=f"v{s.version}", icon="radio-tower", collapsed=s.collapsed):
        with SidebarGroup():
            yield NavItem("New tab", icon="plus", on_click=Icmp.new_tab, key="new-tab")
            if not s.collapsed:
                yield Input(s.query, placeholder="Filter", icon="search", clearable=True, key="filter")
        if s.saved:
            with SidebarGroup("Saved"):
                for tool, target in s.saved:
                    if wanted(target):
                        yield _saved(tool, target, s.collapsed)
        with SidebarGroup("Recent"):
            shown = [r for r in s.recent if wanted(r[1])][:SHOWN]
            for tool, target, when, summary, _ in shown:
                yield _recent(tool, target, when, summary, s.collapsed)
            if not shown and not s.collapsed:
                yield Text("No runs yet" if not s.recent else "Nothing matches", muted=True, size="sm", pad=2)
        yield SidebarFooter(NavItem("Settings", icon="settings", on_click=Icmp.show_settings, key="nav-settings"))
