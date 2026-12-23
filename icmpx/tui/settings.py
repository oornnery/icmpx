"""The settings dialog, its probe values checked on Save, and the Look dialog, applied live."""

from __future__ import annotations

from typing import Any

from tuitela import THEMES, Button, Field, Input, Modal, Model, Row, Setting, Spacer, Switch, Text, fx, look

from .state import LIMITS, LOOKS, NUMBER, Prefs, check
from .update import applied, kept, restyled

DIALOG_WIDTH = 56


class Draft(Model):
    """The settings being edited: text until Save checks it."""

    timeout: Field = Field("")
    size: Field = Field("")
    interval: Field = Field("")
    hops: Field = Field("")
    probes: Field = Field("")
    dns: bool = True
    error: str = ""


def draft(prefs: Prefs) -> Draft:
    fields = {key: Field(f"{getattr(prefs, key):g}", allowed=NUMBER) for key, *_ in LIMITS}
    return Draft(dns=prefs.dns).set(**fields)


def parse(d: Draft) -> Prefs | str:
    """The new Prefs, or what is wrong with the first bad value."""
    values = check({key: getattr(d, key).value for key, *_ in LIMITS})
    return values if isinstance(values, str) else Prefs(**values, dns=d.dns)  # ty: ignore[invalid-argument-type]


def save(d: Draft) -> Any:
    result = parse(d)
    return d.set(error=result) if isinstance(result, str) else (d, fx.pop(result))


def cancel(d: Draft) -> Any:
    return d, fx.pop(None)


def set_dns(d: Draft, on: bool) -> Draft:
    return d.set(dns=on)


def dialog(d: Draft) -> Modal:
    return Modal(
        *(Input(getattr(d, key), label=label, on_submit=save) for key, label, *_ in LIMITS),
        Switch(d.dns, "resolve hop names (traceroute, MTR)", on_change=set_dns),
        Text(d.error or " ", style="$error"),
        Row(
            Spacer(),
            Button("Cancel", on_click=cancel, key="cancel"),
            Button("Save", on_click=save, variant="primary", key="save"),
            gap=1,
        ),
        title="Settings: defaults for new tabs",
        width=DIALOG_WIDTH,
    )


def open_look(m: Any) -> Any:
    """The theme, the style of the components, the icons and the spacing; each change shows on the screen behind."""
    own = {"icons": "large" if m.big_icons else "small", "space": "compact" if m.compact else "roomy"}
    items = [Setting("theme", "Theme", look.theme.name, options=tuple(THEMES), help="the colors")]
    for key, label, options, text in LOOKS:
        now = own[key] if key in own else getattr(look, key)
        items.append(Setting(key, label, now, options=() if isinstance(now, bool) else options, help=text))
    return m, fx.settings(items, title="Look", on_change=restyled, on_close=kept)


def open_settings(m: Any) -> Any:
    """Open the dialog; `applied(m, prefs)` gets the answer."""
    return m, fx.push(draft(m.prefs), dialog, on_close=applied, modal=True)
