"""The settings dialog: probe values checked on Save, and the library's look applied live."""

from __future__ import annotations

from typing import Any

from tuitela import Button, Field, Input, Modal, Model, Row, Setting, Spacer, Switch, Text, fx, look

from .state import MAX_INTERVAL, MIN_INTERVAL, NUMBER, Prefs
from .update import applied

MIN_TIMEOUT = 0.01  # seconds; a timeout must be above zero
MAX_TIMEOUT = 10.0  # seconds; a probe blocks Stop for this long
MAX_PAYLOAD = 65499  # bytes: the largest IPv4 echo payload with a 20-byte IP header

# (Prefs field, label, type, lowest, highest)
LIMITS: tuple[tuple[str, str, type, float, float], ...] = (
    ("timeout", "probe timeout (s)", float, MIN_TIMEOUT, MAX_TIMEOUT),
    ("size", "payload size (bytes)", int, 0, MAX_PAYLOAD),
    ("interval", "default ping interval (s)", float, MIN_INTERVAL, MAX_INTERVAL),
    ("hops", "traceroute max hops", int, 1, 255),
    ("probes", "traceroute probes per hop", int, 1, 10),
)
# the look options that fit this app, as tuitela's look accepts them
LOOKS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("border", "Panel borders", ("square", "rounded", "double", "heavy", "ascii", "dashed", "dotted")),
    ("tabs", "Tabs", ("line", "box", "pill")),
    ("input", "Inputs", ("box", "plain", "underline", "filled")),
    ("grid", "Table lines", ("header", "none", "lines", "full", "rounded")),
    ("colors", "Color depth", ("truecolor", "256", "16", "none")),
)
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
    values: dict[str, Any] = {}
    for key, label, kind, lo, hi in LIMITS:
        try:
            value = kind(getattr(d, key).value)
        except ValueError:
            return f"{label}: not a number"
        if not lo <= value <= hi:
            return f"{label}: between {lo:g} and {hi:g}"
        values[key] = value
    return Prefs(**values, dns=d.dns)


def save(d: Draft) -> Any:
    result = parse(d)
    return d.set(error=result) if isinstance(result, str) else (d, fx.pop(result))


def cancel(d: Draft) -> Any:
    return d, fx.pop(None)


def set_dns(d: Draft, on: bool) -> Draft:
    return d.set(dns=on)


def restyled(d: Draft, change: Any) -> Any:
    return d, fx.look(**{change.key: change.value})


def open_look(d: Draft) -> Any:
    items = [Setting(key, label, getattr(look, key), options=options) for key, label, options in LOOKS]
    return d, fx.settings(items, title="Look", on_change=restyled)


def dialog(d: Draft) -> Modal:
    return Modal(
        *(Input(getattr(d, key), label=label, on_submit=save) for key, label, *_ in LIMITS),
        Switch(d.dns, "resolve hostnames (traceroute, MTR)", on_change=set_dns),
        Text(d.error or " ", style="$error"),
        Row(
            Button("Look…", on_click=open_look, key="look"),
            Spacer(),
            Button("Cancel", on_click=cancel, key="cancel"),
            Button("Save", on_click=save, variant="primary", key="save"),
            gap=1,
        ),
        title="Settings",
        width=DIALOG_WIDTH,
    )


def open_settings(m: Any) -> Any:
    """Open the dialog; `applied(m, prefs)` gets the answer."""
    return m, fx.push(draft(m.prefs), dialog, on_close=applied, modal=True)
