"""The App: shortcuts (each one a command of the palette and a line of the keys dialog) and `run`."""

from __future__ import annotations

from functools import partial
from typing import Any

from tuitela import App, AppKeys, Help, Modal, Update, fx

from .settings import open_settings
from .state import TABS, TOOLS, State
from .update import STARTS, clear, set_tab, stop
from .view import save_report, view

THEME_KEY = "ctrl+t"
PALETTE_KEY = "ctrl+p"
HELP_KEY = "?"  # the library's help; text inside a field, so f1 opens the keys dialog from anywhere
QUIT_KEYS = ("q", "ctrl+c")  # q only when no field has the focus: it is text there
# the App's own keys: the palette lists them itself, the keys dialog needs them spelled out
APP_KEYS = ((PALETTE_KEY, "commands"), (THEME_KEY, "pick theme"), (HELP_KEY, "help"), ("q/ctrl+c", "quit"))
KEYS_WIDTH = 44

update = Update()  # every key is a ctrl chord, esc or a function key: none of them is text a field would take


def _here(index: int, running: bool, m: State) -> bool:
    return m.tab == index and m.running == running


def open_keys(m: State) -> Any:
    pairs = (*update.bindings(m), *APP_KEYS)
    return m, fx.push(pairs, keys_dialog, modal=True)


def keys_dialog(pairs: tuple[tuple[str, str], ...]) -> Modal:
    return Modal(Help(pairs, rows=True), title="Keys", width=KEYS_WIDTH)


for _i, _tab in enumerate(TOOLS):
    update.key("ctrl+r", help=f"start {TABS[_i]}", when=partial(_here, _i, False))(STARTS[_tab])
    update.key("ctrl+r", "esc", help=f"stop {TABS[_i]}", when=partial(_here, _i, True))(partial(stop, tab=_tab))
update.key("ctrl+s", help="save report", when="finished")(save_report)
update.key("ctrl+l", help="clear table", when="finished")(clear)
update.key("f1", help="keys")(open_keys)
update.key("f2", help="settings")(open_settings)
for _i, _label in enumerate(TABS):
    update.key(f"alt+{_i + 1}", help=f"go to {_label}")(partial(set_tab, index=_i))


def make(model: State | None = None) -> App:
    """The App as `run` starts it; the tests drive the same one."""
    keys = AppKeys(quit=QUIT_KEYS, theme=THEME_KEY, help=HELP_KEY, palette=PALETTE_KEY)
    init = [fx.look(input="box"), fx.focus("ping.host")]
    return App(model or State(), update, view, keys=keys, init=init)


def run() -> None:
    make().run()
