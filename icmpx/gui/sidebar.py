"""The sidebar: a new tab, then saved targets and recent runs, filtered from the top. A click on a saved
target fills a tab in; on a recent run it shows its results.
A target is saved from its tab (the ... menu, File, the palette)."""

import time

from ardor import Button, Icon, Input, Item, NavAction, NavItem, Sidebar, SidebarFooter, SidebarGroup, Text

from .state import DAY_S, TOOLS, Icmp, entry_key

SHOWN = 20  # recent runs listed; the palette and the store keep more


def _when(epoch: float) -> str:
    return time.strftime("%H:%M" if time.time() - epoch < DAY_S else "%d %b", time.localtime(epoch))


def sidebar(s: Icmp):
    query = s.query.value.strip().lower()

    def wanted(target: str) -> bool:
        return query in target.lower()

    with Sidebar(title="icmpx", subtitle="ICMP tools", icon="radio-tower", collapsed=s.collapsed):
        with SidebarGroup():
            yield NavItem("New tab", icon="plus", on_click=Icmp.open_like_current, key="new-tab")
            if not s.collapsed:
                yield Input(s.query, placeholder="Filter", icon="search", clearable=True, key="filter")
        if s.saved:
            with SidebarGroup("Saved"):
                for tool, target in s.saved:
                    if wanted(target):
                        item = NavItem(target, icon=TOOLS[tool][1], on_click=Icmp.use_saved, value=[tool, target])
                        unsave = Button(
                            icon="star-off",
                            on_click=Icmp.unsave,
                            value=[tool, target],
                            variant="ghost",
                            size="sm",
                            tooltip="Remove",
                            key=f"unsave-{entry_key(tool, target)}",
                        )
                        yield NavAction(item, unsave, key=f"saved-{entry_key(tool, target)}")
        with SidebarGroup("Recent"):
            shown = [r for r in s.recent if wanted(r[1])][:SHOWN]
            for tool, target, when, summary, _ in shown:
                if s.collapsed:
                    tip = f"{target}: {summary}"
                    yield NavItem(
                        target,
                        icon=TOOLS[tool][1],
                        on_click=Icmp.reopen,
                        value=[tool, target],
                        tooltip=tip,
                        key=f"recent-{entry_key(tool, target)}",
                    )
                else:
                    yield Item(
                        title=target,
                        description=summary,
                        media=Icon(TOOLS[tool][1]),  # a plain icon: icon= draws it in a box
                        size="sm",
                        on_click=Icmp.reopen,
                        value=[tool, target],
                        actions=[Text(_when(when), size="sm", muted=True)],
                        key=f"recent-{entry_key(tool, target)}",
                    )
            if not shown and not s.collapsed:
                yield Text("No runs yet" if not s.recent else "Nothing matches", muted=True, size="sm", pad=2)
        yield SidebarFooter(NavItem("Settings", icon="settings", on_click=Icmp.show_settings, key="nav-settings"))
