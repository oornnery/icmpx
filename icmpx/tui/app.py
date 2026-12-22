"""The App: shortcuts (each one a command of the palette and a line of the keys dialog), the menu bar, `run`."""

from __future__ import annotations

from functools import partial
from typing import Any

from tuitela import App, AppKeys, Help, Key, Menu, MenuState, Modal, Update, fx

from .settings import open_settings
from .state import MAX_TABS, TOOLS, State
from .update import clear, close_tab, has_tab, new_tab, set_tab, start_current, step_tab, stop_current
from .view import save_report, view

THEME_KEY = "ctrl+t"
PALETTE_KEY = "ctrl+p"
HELP_KEY = "?"  # the library's help; text inside a field, so f1 opens the keys dialog from anywhere
QUIT_KEYS = ("ctrl+q", "q", "ctrl+c")  # q only when no field has the focus: it is text there
MENU_KEY = "f10"
CLOSE_KEY = "alt+w"  # ctrl+w deletes a word in a field
NEW_KEYS = {"ping": "alt+p", "trace": "alt+t", "mtr": "alt+m"}
# the App's own keys: the palette lists them itself, the keys dialog needs them spelled out
APP_KEYS = ((PALETTE_KEY, "commands"), (THEME_KEY, "pick theme"), (HELP_KEY, "help"), ("/".join(QUIT_KEYS), "quit"))
KEYS_WIDTH = 44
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
    ("View", (("Next tab", "ctrl+pgdn"), ("Previous tab", "ctrl+pgup"), None, ("Theme", THEME_KEY),
              ("Settings", "f2"), ("Keys", "f1"))),
    ("Tools", (("Start / stop", "ctrl+r"), ("Clear", "ctrl+l"))),
)  # fmt: skip

update = Update()  # every key is a ctrl or alt chord, esc or a function key: none of them is text a field would take


def _here(kind: str, running: bool, m: State) -> bool:
    return m.tool.kind == kind and m.running == running


def open_keys(m: State) -> Any:
    pairs = (*update.bindings(m), *APP_KEYS)
    return m, fx.push(pairs, keys_dialog, modal=True)


def keys_dialog(pairs: tuple[tuple[str, str], ...]) -> Modal:
    return Modal(Help(pairs, rows=True), title="Keys", width=KEYS_WIDTH)


def open_menu(m: State) -> Any:
    return m, fx.focus("menu")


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
update.key("ctrl+l", help="clear table", when="finished")(clear)
update.key("f1", help="keys")(open_keys)
update.key("f2", help="settings")(open_settings)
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
    if key == THEME_KEY:
        return m, [*focus, fx.pick_theme()]
    result = update(m, Key(key))
    after, cmd = result if isinstance(result, tuple) else (result, [])
    return after, [*focus, *(cmd if isinstance(cmd, list) else [cmd])]


def screen(m: State) -> Any:
    if m.menu is not None:
        yield Menu(m.menu, on_pick=picked, key="menu")
    yield from view(m)


def make(model: State | None = None) -> App:
    """The App as `run` starts it; the tests drive the same one."""
    keys = AppKeys(quit=QUIT_KEYS, theme=THEME_KEY, help=HELP_KEY, palette=PALETTE_KEY)
    init = [fx.look(input="box"), fx.focus("tabs.0.host")]
    model = model or State()
    if model.menu is None:
        model = model.set(menu=MenuState(items=MENUS, horizontal=True))
    return App(model, update, screen, keys=keys, init=init)


def run() -> None:
    make().run()
