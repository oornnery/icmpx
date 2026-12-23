"""The App: shortcuts (each one a command of the palette and a line of the keys dialog), the menu bar, the header."""

from __future__ import annotations

from functools import partial
from importlib.metadata import PackageNotFoundError, version
from typing import TYPE_CHECKING, Any

from tuitela import (
    App,
    AppKeys,
    Box,
    Clickable,
    Col,
    Footer,
    Header,
    Help,
    Key,
    Menu,
    MenuState,
    Modal,
    Resize,
    Row,
    Spacer,
    Text,
    Update,
    Viewport,
    fx,
)

from . import store
from .settings import open_look, open_settings
from .state import MAX_TABS, OWN_LOOKS, SHORT_HEIGHT, TOOLS, State, opts
from .update import (
    clear,
    clear_history,
    close_tab,
    has_tab,
    new_tab,
    next_tool,
    pin,
    press,
    resized,
    set_tab,
    start_current,
    step_tab,
    stop_current,
    themed,
    toggle_side,
)
from .view import BOX_ROWS, RAIL_WIDTH, SIDE_WIDTH, footer, rail, save_report, sidebar, tabs, view

if TYPE_CHECKING:
    from pathlib import Path

THEME_KEY = "ctrl+t"
LOOK_KEY = "f3"
PALETTE_KEY = "ctrl+p"
HELP_KEY = "?"  # the library's help; text inside a field, so f1 opens the keys dialog from anywhere
SIDE_KEY = "ctrl+b"
TOOL_KEY = "ctrl+o"
PIN_KEY = "alt+s"
CLEAR_HISTORY_KEY = "alt+h"
QUIT_KEYS = ("ctrl+q", "q", "ctrl+c")  # q only when no field has the focus: it is text there
MENU_KEY = "f10"
CLOSE_KEY = "alt+w"  # ctrl+w deletes a word in a field
NEW_KEYS = {"ping": "alt+p", "trace": "alt+t", "mtr": "alt+m"}
# the App's own keys: the palette lists them itself, the keys dialog needs them spelled out
APP_KEYS = ((PALETTE_KEY, "commands"), (HELP_KEY, "help"), ("/".join(QUIT_KEYS), "quit"))
KEYS_WIDTH = 56
# the menu bar: each item runs its key, so the menus, the palette and the keys dialog never disagree. An item
# whose key does nothing now stays lit: tuitela draws a bar's open menu only from a MenuState kept in the model,
# and a copy with greyed items would not be the one the App updates
MENUS = (
    ("File", (
        ("New tab", tuple((name, NEW_KEYS[kind]) for kind, name in TOOLS.items())),
        ("Save report", "ctrl+s"),
        ("Close tab", CLOSE_KEY),
        None,
        ("Quit", QUIT_KEYS[0]),
    )),
    ("View", (("History", SIDE_KEY), ("Clear history", CLEAR_HISTORY_KEY), None, ("Next tab", "ctrl+pgdn"),
              ("Previous tab", "ctrl+pgup"), None, ("Theme", THEME_KEY), ("Look", LOOK_KEY),
              ("Settings", "f2"), ("Keys", "f1"))),
    ("Tools", (("Start / stop", "ctrl+r"), ("Change tool", TOOL_KEY), ("Pin target", PIN_KEY), ("Clear", "ctrl+l"))),
)  # fmt: skip
MENU_WIDTH = sum(len(label) + 2 for label, _ in MENUS)
SEARCHES = (f" ⌕ Commands…{PALETTE_KEY:>12} ", f" ⌕ {PALETTE_KEY} ", " ⌕ ")  # the widest that fits is drawn
MARGIN = 1  # columns at each side of a screen with room to spare
ROOMY_ROWS = 2  # blank rows of that screen: above the header and under it
ROOMY_HEIGHT = SHORT_HEIGHT + BOX_ROWS + ROOMY_ROWS  # rows from which the frame of the tabs and the blank rows fit
HEADER_GAPS = 8  # columns the header leaves at its ends and between its parts

update = Update()  # every key is a ctrl or alt chord, esc or a function key: none of them is text a field would take


def _here(kind: str, running: bool, m: State) -> bool:
    return m.tool.kind == kind and m.running == running


def open_keys(m: State) -> Any:
    pairs = (*update.bindings(m), *APP_KEYS)
    return m, fx.push(pairs, keys_dialog, modal=True)


def keys_dialog(pairs: tuple[tuple[str, str], ...]) -> Modal:
    return Modal(Viewport(Help(pairs, rows=True), focusable=True), title="Keys", width=KEYS_WIDTH)


def open_menu(m: State) -> Any:
    return m, fx.focus("menu")


def pick_theme(m: State) -> Any:
    return m, fx.pick_theme(on_pick=themed)


for _kind, _name in TOOLS.items():
    update.key("ctrl+r", help=f"start {_name}", when=partial(_here, _kind, False))(start_current)
    update.key("ctrl+r", "esc", help=f"stop {_name}", when=partial(_here, _kind, True))(stop_current)
for _kind, _name in TOOLS.items():
    update.key(NEW_KEYS[_kind], help=f"new {_name} tab")(partial(new_tab, kind=_kind))
update.key(CLOSE_KEY, help="close tab")(partial(close_tab, index=None))  # its one argument is not the Key
update.key("ctrl+pgdn", help="next tab")(partial(step_tab, delta=1))
update.key("ctrl+pgup", help="previous tab")(partial(step_tab, delta=-1))
for _i in range(MAX_TABS):
    update.key(f"alt+{_i + 1}", help=f"go to tab {_i + 1}", when=partial(has_tab, _i))(partial(set_tab, index=_i))
update.key("ctrl+s", help="save report", when="finished")(save_report)
update.key("ctrl+l", help="clear", when="ran")(clear)
update.key(TOOL_KEY, help="change tool", when="fresh")(next_tool)
update.key(SIDE_KEY, help="history: enter opens a run")(toggle_side)
update.key(PIN_KEY, help="pin or unpin the target")(pin)
update.key(CLEAR_HISTORY_KEY, help="clear history", when="history")(clear_history)
update.key(THEME_KEY, help="pick theme")(pick_theme)
update.on(Resize)(resized)
update.key("f1", help="keys")(open_keys)
update.key("f2", help="settings")(open_settings)
update.key(LOOK_KEY, help="look: theme, styles, icons, spacing")(open_look)
update.key(MENU_KEY, help="menu")(open_menu)


def _shortcuts(items: tuple[Any, ...] = MENUS) -> dict[str, str]:
    """Each menu label and the key it runs."""
    found: dict[str, str] = {}
    for item in filter(None, items):
        label, rest = item
        found |= _shortcuts(rest) if isinstance(rest, tuple) else {label: rest}
    return found


SHORTCUTS = _shortcuts()


def picked(m: State, label: str) -> Any:
    """A menu item: its key, as if pressed, after the focus goes back to the tab (a dialog then takes it)."""
    key = SHORTCUTS[label]
    if key == QUIT_KEYS[0]:
        fx.quit()
    _, focus = set_tab(m, m.tab)
    result = update(m, Key(key))
    after, cmd = result if isinstance(result, tuple) else (result, [])
    return after, [*focus, *(cmd if isinstance(cmd, list) else [cmd])]


def _version() -> str:
    try:
        return f"v{version('icmpx')}"
    except PackageNotFoundError:  # a frozen build without the package's metadata
        return ""


VERSION = _version()


def _status(m: State) -> Text:
    running = sum(s.running for s in m.tabs)
    return Text(("● ", "$success"), f"{running} running") if running else Text("● Idle", style="$muted")


def _side_button() -> Clickable:
    return Clickable(Text("◧"), on_click=toggle_side, tip=f"sidebar ({SIDE_KEY})", key="toggle-side")


def _theme_button() -> Clickable:
    return Clickable(Text("◐"), on_click=pick_theme, tip=f"theme ({THEME_KEY})", key="theme")


def _search_text(room: int) -> str:
    return next((text for text in SEARCHES if len(text) <= room), SEARCHES[-1])


def _search(room: int) -> Clickable:
    """The field that opens the palette, as wide as `room` allows."""
    text = Text(_search_text(room), style="$muted on $surface", wrap=False)
    return Clickable(text, on_click=press, value=PALETTE_KEY, tip="every command", key="search")


def header(m: State, width: int) -> Box:
    """The sidebar's button and the name; the field that opens the palette; what is running and the theme button.
    In a narrow `width` the version goes first, then the field shrinks to its key and to its icon."""
    status = _status(m)
    room = width - len("◧icmpx◐") - HEADER_GAPS - len(status.plain)
    fits = len(f" · {VERSION}") <= room - len(_search_text(room))
    right = status, _theme_button()
    bar = Header("icmpx", VERSION if fits else None, left=_side_button(), center=_search(room), right=right)
    return Box(bar, padding=(0, 1), width=width)


def toolbar(m: State, width: int) -> Box:
    """The header without the name, over the page: the sidebar beside it has the name."""
    status = _status(m)
    room = width - len("◧ │ ◐") - HEADER_GAPS - len(status.plain)
    parts = _side_button(), Text("│", style="$border"), _search(room), Spacer(), status, _theme_button()
    return Box(Row(*parts, gap=1), padding=(0, 1), width=width)


def screen(m: State) -> Any:
    """The menu bar over the page, with the sidebar beside it: open, folded to its icons or hidden."""
    roomy = m.height >= ROOMY_HEIGHT and not m.compact
    folded, framed = m.rail_open, m.rail_open or (m.side_open and m.height >= SHORT_HEIGHT)
    # the sidebar follows the terminal's own width
    page = m.set(side=m.side_open)
    if roomy:
        page = page.set(width=m.width - MARGIN * 2, height=m.height - ROOMY_ROWS)
    rows = _framed(page, folded, roomy) if framed else _screen(page, roomy)
    yield Box(Col(*rows, grow=1), padding=(0, MARGIN if roomy else 0), grow=1)


def _framed(m: State, folded: bool, roomy: bool) -> Any:
    """The sidebar from the menu bar to the footer, and beside it the toolbar and the tabs."""
    blank = (Text(""),) if roomy else ()
    width = m.width - (RAIL_WIDTH if folded else SIDE_WIDTH) - 1
    page = Col(toolbar(m, width), *blank, tabs(m.set(side=False, width=width), width), grow=1)
    if m.menu is not None:
        yield Menu(m.menu, on_pick=picked, key="menu", width=MENU_WIDTH)
        yield from blank
    yield Row(rail(m) if folded else sidebar(m, VERSION or " "), page, gap=1, grow=1)
    yield Footer(footer(m))


def _screen(m: State, roomy: bool) -> Any:
    if m.menu is not None:
        menu = Menu(m.menu, on_pick=picked, key="menu", width=MENU_WIDTH)
        if m.height < SHORT_HEIGHT:
            yield Row(menu, header(m, m.width - MENU_WIDTH))
        else:
            yield menu
            if roomy:
                yield Text("")
            yield header(m, m.width)
            if roomy:
                yield Text("")
    yield from view(m)


def make(model: State | None = None, file: Path | None = None) -> App:
    """The App as `run` starts it; the tests drive the same one. With `file`, what it keeps is read from there and
    written back as it changes (`store`); without, nothing is kept."""
    keys = AppKeys(quit=QUIT_KEYS, theme=None, help=HELP_KEY, palette=PALETTE_KEY)  # ctrl+t is ours: it saves
    model = model or State()
    if file is not None:
        model = store.load(file, model)
        model = model.set(tabs=(model.tabs[0].set(opts=opts(model.prefs)), *model.tabs[1:]))
    if model.menu is None:
        model = model.set(menu=MenuState(items=MENUS, horizontal=True))
    kept = {key: value for key, value in model.looks if key not in OWN_LOOKS}
    looks: dict[str, Any] = {"input": "box", "tabs": "box"} | kept  # unless the user picked other looks
    # the values were checked against the options tuitela accepts when the file was read (`store._looks`)
    init = [fx.look(theme=model.theme or None, **looks), fx.focus("tabs.0.host")]
    return App(model, update, screen, keys=keys, init=init, hover=True)


def run() -> None:
    make(file=store.path()).run()
