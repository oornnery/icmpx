"""What the TUI keeps between runs: history, saved targets, settings, theme and look, in one small JSON file.

The desktop UI keeps its own data through ardor's store; this file is the terminal's alone.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
from dataclasses import astuple
from pathlib import Path
from typing import Any

from tuitela import THEMES

from icmpx._models import Hop, Reply, Stats

from .state import (
    KEPT_LOOKS,
    LIMITS,
    LOOKS,
    MAX_HISTORY,
    MAX_HOSTS,
    MAX_SAVED,
    TOOLS,
    Entry,
    Kept,
    Mtr,
    Opts,
    Ping,
    Prefs,
    Session,
    State,
    Tally,
    Trace,
    check,
    opts,
)

FILE = "tui.json"
DAY = 86400.0  # seconds: a run dated later than a day from now is a broken clock or a broken file
MAX_NUMBER = 1e12  # anything larger in the file is not a value this app wrote
MAX_SQUARES = MAX_NUMBER**2  # a sum of squared times grows faster than the times
MAX_POINTS = 300  # chart points kept per line, the last ones
MAX_TEXT = 255  # characters of an address, a host name or an error
MAX_TARGET = MAX_HOSTS * (MAX_TEXT + 1)  # characters of a target: every host of a Ping and the spaces between
MAX_HOPS = 255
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
    if not isinstance(value, int | float) or isinstance(value, bool) or not low <= value <= high:  # NaN is in no range
        return None
    return float(value)


# ------------------------------------------------------------ the results of a run


def _options(o: Opts) -> dict[str, Any]:
    """A tab's options as numbers; a text that is not a valid one is left out and reads back as the default."""
    checked = [check({key: getattr(o, key).value}) for key, *_ in LIMITS]
    return {key: value for got in checked if isinstance(got, dict) for key, value in got.items()} | {"dns": o.dns}


def _points(replies: tuple[Reply, ...]) -> list[float | None]:
    """A line of the chart: ms in the six digits its axis shows, None for a lost probe."""
    return [None if r.rtt is None else float(f"{r.rtt:.6g}") for r in replies[-MAX_POINTS:]]


def _tally(t: Tally) -> dict[str, Any]:
    return {"addr": t.addr, "name": t.name, "stats": astuple(t.stats)}


def _result(s: Session) -> dict[str, Any]:
    """What a tab needs to show its run again; `_kept` reads it back."""
    data: dict[str, Any] = {"duration": max(0.0, s.ended - s.started), "error": s.error, "opts": _options(s.opts)}
    if isinstance(s, Ping):
        return data | {"hosts": [_tally(t) for _, t in s.tallies], "points": [_points(line) for line in s.history]}
    if isinstance(s, Mtr):
        return data | {"hops": [_tally(t) for t in s.hops], "end": s.end, "points": _points(s.trail)}
    hops = [{"name": h.hostname, "replies": [(r.addr, r.rtt, r.type) for r in h.replies]} for h in s.hops]
    return data | {"hops": hops}


def _need(value: Any, high: float = MAX_NUMBER) -> float:
    number = _number(value, 0.0, high)
    if number is None:
        raise ValueError("not a number in its range")
    return number


def _count(value: Any, high: float = MAX_NUMBER) -> int:
    if not isinstance(value, int):
        raise TypeError("not a whole number")
    return int(_need(value, high))


def _list(value: Any, limit: int) -> list[Any]:
    if not isinstance(value, list) or len(value) > limit:
        raise ValueError("not a list, or a longer one than this app writes")
    return value


def _text(value: Any, limit: int = MAX_TEXT) -> str:
    """The characters of `value` a terminal can show, up to `limit`."""
    if not isinstance(value, str):
        raise TypeError("not a text")
    text: str = value
    return "".join(c for c in text if c.isprintable())[:limit]


def _read_points(data: Any, host: str) -> tuple[Reply, ...]:
    rtts = [None if rtt is None else _need(rtt) for rtt in _list(data, MAX_POINTS)]
    return tuple(Reply(host, seq, rtt=rtt) for seq, rtt in enumerate(rtts))


def _read_tally(data: Any) -> Tally:
    sent, received, *times = _list(data["stats"], 7)
    stats = Stats(_count(sent), _count(received, sent))
    if stats.received:
        *times, squares = times
        last, low, high, total = map(_need, times)
        if not low <= last <= high:
            raise ValueError("the last time is outside the best and the worst")
        stats = Stats(stats.sent, stats.received, last, low, high, total, _need(squares, MAX_SQUARES))
    return Tally(addr=_text(data["addr"]), name=_text(data["name"]), stats=stats)


def _read_hop(ttl: int, data: Any, target: str) -> Hop:
    replies = tuple(
        Reply(target, seq, addr=None if addr is None else _text(addr), rtt=None if rtt is None else _need(rtt),
              type=None if kind is None else _count(kind, MAX_HOPS))
        for seq, (addr, rtt, kind) in enumerate(_list(data["replies"], MAX_HOPS))
    )  # fmt: skip
    return Hop(ttl, replies, None if data["name"] is None else _text(data["name"]))


def _kept(kind: str, target: str, when: float, data: Any) -> Kept | None:
    """The tab a run left, or None: an entry without results, or with malformed ones."""
    if not when or not isinstance(data, dict):
        return None
    try:
        ended = when + _need(data["duration"], time.time() + DAY - when)
        common: dict[str, Any] = {"target": target, "started": when, "ended": ended, "error": _text(data["error"]),
                                  "opts": opts(_prefs(data["opts"]))}  # fmt: skip
        if kind == "ping":
            hosts = target.split()
            tallies = zip(hosts, map(_read_tally, _list(data["hosts"], MAX_HOSTS)), strict=True)
            lines = zip(hosts, _list(data["points"], MAX_HOSTS), strict=True)
            history = tuple(_read_points(line, host) for host, line in lines)
            return Kept(Ping(tallies=tuple(tallies), history=history, **common))
        hops = _list(data["hops"], MAX_HOPS)
        if kind == "mtr":
            trail = _read_points(data["points"], target)
            end = _count(data["end"], len(hops))
            return Kept(Mtr(hops=tuple(map(_read_tally, hops)), end=end, trail=trail, **common))
        return Kept(Trace(hops=tuple(_read_hop(ttl, hop, target) for ttl, hop in enumerate(hops, 1)), **common))
    except (KeyError, TypeError, ValueError):
        return None


# ------------------------------------------------------------ entries, settings, look


def _entries(items: Any, limit: int) -> tuple[Entry, ...]:
    """The well-formed entries of a list read from the file; anything else is skipped."""
    found: list[Entry] = []
    for item in items if isinstance(items, list) else ():
        if not isinstance(item, dict) or item.get("kind") not in tuple(TOOLS):
            continue
        if not isinstance(item.get("target"), str):
            continue
        when = _number(item.get("when"), 0.0, time.time() + DAY) or 0.0
        loss, avg = _number(item.get("loss"), 0.0, 100.0), _number(item.get("avg"), 0.0)
        kind, target = item["kind"], _text(item["target"], MAX_TARGET)
        result = _kept(kind, target, when, item.get("result"))
        found.append(Entry(kind=kind, target=target, when=when, loss=loss, avg=avg, result=result))
        if len(found) == limit:
            break
    return tuple(found)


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


def _looks(data: Any) -> tuple[tuple[str, Any], ...]:
    """The kept Look settings whose value is one of the options."""
    options = {key: values for key, _, values, _ in LOOKS}
    good = data if isinstance(data, dict) else {}
    return tuple((key, good[key]) for key in KEPT_LOOKS if good.get(key) in options[key])


def _read(file: Path) -> dict[str, Any]:
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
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
        theme=theme if theme in tuple(THEMES) else "",
        looks=_looks(data.get("looks")),
    )


def _entry(e: Entry) -> dict[str, Any]:
    data = {"kind": e.kind, "target": e.target, "when": e.when, "loss": e.loss, "avg": e.avg}
    return data if e.result is None else data | {"result": _result(e.result.session)}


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
                json.dump(data | {"history": history, "saved": saved}, out)
            Path(temporary).replace(target)
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise
        _known[file] = (known_history, known_saved)
