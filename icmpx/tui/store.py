"""What the TUI keeps between runs: history, saved targets, settings and theme, in one small JSON file.

The desktop UI keeps its own data through ardor's store; this file is the terminal's alone.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from .state import LIMITS, MAX_HISTORY, MAX_SAVED, TOOLS, Entry, Prefs, State, check

FILE = "tui.json"


def path() -> Path:
    """%APPDATA%\\icmpx on Windows, $XDG_CONFIG_HOME/icmpx or ~/.config/icmpx elsewhere."""
    if sys.platform == "win32" and os.environ.get("APPDATA"):
        return Path(os.environ["APPDATA"]) / "icmpx" / FILE
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "icmpx" / FILE


def _number(value: Any) -> float | None:
    return float(value) if isinstance(value, int | float) and not isinstance(value, bool) else None


def _entries(items: Any, limit: int) -> tuple[Entry, ...]:
    """The well-formed entries of a list read from the file; anything else is skipped."""
    found: list[Entry] = []
    for item in items if isinstance(items, list) else ():
        if not isinstance(item, dict) or item.get("kind") not in TOOLS or not isinstance(item.get("target"), str):
            continue
        when, loss, avg = (_number(item.get(key)) for key in ("when", "loss", "avg"))
        found.append(Entry(kind=item["kind"], target=item["target"][:200], when=when or 0.0, loss=loss, avg=avg))
    return tuple(found[:limit])


def _prefs(data: Any) -> Prefs:
    """The settings read from the file, each value checked as the dialog checks it; a bad one keeps its default."""
    if not isinstance(data, dict):
        return Prefs()
    values: dict[str, float] = {}
    for key, *_ in LIMITS:
        got = check({key: str(data[key])}) if _number(data.get(key)) is not None else None
        values |= got if isinstance(got, dict) else {}
    dns = data.get("dns")
    return Prefs().set(**values, dns=dns if isinstance(dns, bool) else True)


def load(file: Path, m: State) -> State:
    """`m` with what `file` keeps. A missing, unreadable or malformed file keeps the defaults."""
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    theme = data.get("theme")
    return m.set(
        store=str(file),
        history=_entries(data.get("history"), MAX_HISTORY),
        saved=_entries(data.get("saved"), MAX_SAVED),
        prefs=_prefs(data.get("prefs")),
        theme=theme if isinstance(theme, str) else "",
    )


def _entry(e: Entry) -> dict[str, Any]:
    return {"kind": e.kind, "target": e.target, "when": e.when, "loss": e.loss, "avg": e.avg}


def dump(m: State) -> str:
    prefs = {key: getattr(m.prefs, key) for key, *_ in LIMITS} | {"dns": m.prefs.dns}
    data = {"history": [_entry(e) for e in m.history], "saved": [_entry(e) for e in m.saved], "prefs": prefs,
            "theme": m.theme}  # fmt: skip
    return json.dumps(data, indent=1)


def save(file: str, text: str) -> None:
    """Write through a temporary file, so a crash mid-write never leaves half a file."""
    target = Path(file)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_suffix(".tmp")
    temporary.write_text(text, encoding="utf-8")
    temporary.replace(target)
