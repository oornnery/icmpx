"""What the TUI keeps between runs: history, saved targets, settings, theme and look, in one small JSON file.

The desktop UI keeps its own data through ardor's store; this file is the terminal's alone.
"""

from __future__ import annotations

import json
import math
import os
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from tuitela import THEMES

from .state import KEPT_LOOKS, LIMITS, LOOKS, MAX_HISTORY, MAX_SAVED, TOOLS, Entry, Prefs, State, check

FILE = "tui.json"
DAY = 86400.0  # seconds: a run dated later than a day from now is a broken clock or a broken file
MAX_NUMBER = 1e12  # anything larger in the file is not a value this app wrote
_lock = threading.Lock()  # one write at a time: a cancelled write job still runs in its thread
_known: dict[str, tuple[set[tuple[str, str]], set[tuple[str, str]]]] = {}  # file -> history and saved keys seen


def path() -> Path:
    """%APPDATA%\\icmpx on Windows, ~/Library/Application Support/icmpx on macOS, $XDG_CONFIG_HOME/icmpx (when
    absolute) or ~/.config/icmpx elsewhere."""
    if sys.platform == "win32" and os.environ.get("APPDATA"):
        return Path(os.environ["APPDATA"]) / "icmpx" / FILE
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "icmpx" / FILE
    xdg = Path(os.environ.get("XDG_CONFIG_HOME", ""))
    return (xdg if xdg.is_absolute() else Path.home() / ".config") / "icmpx" / FILE


def _number(value: Any, low: float = -MAX_NUMBER, high: float = MAX_NUMBER) -> float | None:
    """A finite number between `low` and `high`, or None."""
    if not isinstance(value, int | float) or isinstance(value, bool) or not -MAX_NUMBER <= value <= MAX_NUMBER:
        return None
    number = float(value)
    return number if math.isfinite(number) and low <= number <= high else None


def _entries(items: Any, limit: int) -> tuple[Entry, ...]:
    """The well-formed entries of a list read from the file; anything else is skipped."""
    found: list[Entry] = []
    for item in items if isinstance(items, list) else ():
        if not isinstance(item, dict) or item.get("kind") not in TOOLS or not isinstance(item.get("target"), str):
            continue
        when = _number(item.get("when"), 0.0, time.time() + DAY) or 0.0
        loss, avg = _number(item.get("loss"), 0.0, 100.0), _number(item.get("avg"), 0.0)
        found.append(Entry(kind=item["kind"], target=item["target"][:200], when=when, loss=loss, avg=avg))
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


def _looks(data: Any) -> tuple[tuple[str, str], ...]:
    """The kept Look settings whose value tuitela accepts."""
    options = {key: values for key, _, values in LOOKS}
    good = data if isinstance(data, dict) else {}
    return tuple((key, str(good[key])) for key in KEPT_LOOKS if good.get(key) in options[key])


def _read(file: Path) -> dict[str, Any]:
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _keys(entries: tuple[Entry, ...]) -> set[tuple[str, str]]:
    return {(e.kind, e.target) for e in entries}


def load(file: Path, m: State) -> State:
    """`m` with what `file` keeps. A missing, unreadable or malformed file keeps the defaults."""
    data = _read(file)
    theme = data.get("theme")
    history, saved = _entries(data.get("history"), MAX_HISTORY), _entries(data.get("saved"), MAX_SAVED)
    with _lock:
        _known[str(file)] = (_keys(history), _keys(saved))
    return m.set(
        store=str(file),
        history=history,
        saved=saved,
        prefs=_prefs(data.get("prefs")),
        theme=theme if theme in THEMES else "",
        looks=_looks(data.get("looks")),
    )


def _entry(e: Entry) -> dict[str, Any]:
    return {"kind": e.kind, "target": e.target, "when": e.when, "loss": e.loss, "avg": e.avg}


def dump(m: State) -> dict[str, Any]:
    """What `save` writes, as JSON-ready data."""
    prefs = {key: getattr(m.prefs, key) for key, *_ in LIMITS} | {"dns": m.prefs.dns}
    return {"history": [_entry(e) for e in m.history], "saved": [_entry(e) for e in m.saved], "prefs": prefs,
            "theme": m.theme, "looks": dict(m.looks)}  # fmt: skip


def _merge(mine: list[dict[str, Any]], theirs: tuple[Entry, ...], known: set[tuple[str, str]], limit: int,
           by_time: bool) -> tuple[list[dict[str, Any]], set[tuple[str, str]]]:  # fmt: skip
    """Mine, plus the file's entries this instance never held: another instance's (what this one removed stays
    removed). The history sorts newest first; the saved targets keep their order, mine first."""
    have = {(e["kind"], e["target"]) for e in mine}
    added = [_entry(e) for e in theirs if (e.kind, e.target) not in known | have]
    merged = sorted(mine + added, key=lambda e: -e["when"]) if by_time else mine + added
    return merged[:limit], known | have  # what this one held: once it drops an entry, the file's copy goes too


def save(file: str, data: dict[str, Any]) -> None:
    """Merge with the file as it is now, then write through a temporary file of its own, so a crash or a second
    instance mid-write never leaves half a file."""
    target = Path(file)
    with _lock:
        on_disk = _read(target)
        known_history, known_saved = _known.get(file, (set(), set()))
        history, known_history = _merge(data["history"], _entries(on_disk.get("history"), MAX_HISTORY),
                                        known_history, MAX_HISTORY, by_time=True)  # fmt: skip
        saved, known_saved = _merge(data["saved"], _entries(on_disk.get("saved"), MAX_SAVED), known_saved,
                                    MAX_SAVED, by_time=False)  # fmt: skip
        target.parent.mkdir(parents=True, exist_ok=True)
        handle, temporary = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".tmp")
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as out:
                json.dump(data | {"history": history, "saved": saved}, out, indent=1)
            Path(temporary).replace(target)
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise
        _known[file] = (known_history, known_saved)
