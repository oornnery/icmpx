"""A finished run as JSON for the store, and back: what a tab needs to show its results again."""

from dataclasses import astuple
from typing import TYPE_CHECKING, Any

from icmpx import Hop, Reply, Stats

if TYPE_CHECKING:
    from .state import Session

LIMIT = 1e15  # no counter or time (ms) of a real run gets here
MAX_TTL = 255


def pack(s: "Session") -> dict[str, Any]:
    # a row is a tuple of plain values and a Stats (ping, MTR), or a Hop
    rows = [astuple(r) if isinstance(r, Hop) else (*r[:-1], astuple(r[-1])) for r in s.rows]
    history = [[None if rtt is None else round(rtt, 3) for rtt in column] for column in s.history]
    return {"rows": rows, "history": history, "addr": s.addr, "error": s.error, "elapsed": round(s.elapsed, 1)}


def unpack(tool: str, stored: Any) -> dict[str, Any] | None:
    """What `pack` made, checked value by value; None when anything is off."""
    try:
        rows = tuple(ROWS[tool](*row) for row in stored["rows"])
        history = tuple(tuple(_maybe(_number, rtt) for rtt in column) for column in stored["history"])
        # the ping chart draws one line per host
        if tool == "ping" and (bool(rows) != bool(history) or any(len(column) != len(rows) for column in history)):
            return None
        return {
            "rows": rows,
            "history": history,
            "addr": _text(stored["addr"]),
            "error": _text(stored["error"]),
            "elapsed": _number(stored["elapsed"]),
        }
    except (KeyError, TypeError, ValueError):
        return None


def _number(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float) or not 0 <= value <= LIMIT:
        raise ValueError(value)
    return value


def _count(value: Any, high: float = LIMIT) -> int:
    if not isinstance(value, int) or _number(value) > high:
        raise ValueError(value)
    return value


def _text(value: Any) -> str:
    if not isinstance(value, str):
        raise TypeError(value)
    return value


def _maybe(check: Any, value: Any) -> Any:
    return None if value is None else check(value)


def _stats(sent: Any, received: Any, last: Any, low: Any, high: Any, total: Any, squares: Any) -> Stats:
    if _count(received) > _count(sent):
        raise ValueError(received)
    times = (_maybe(_number, value) for value in (last, low, high))
    return Stats(sent, received, *times, _number(total), _number(squares))


def _reply(target: Any, seq: Any, addr: Any, rtt: Any, *codes: Any) -> Reply:
    ttl, kind, code = (_maybe(_count, value) for value in codes)
    return Reply(_text(target), _count(seq), _maybe(_text, addr), _maybe(_number, rtt), ttl, kind, code)


def _ping(host: Any, addr: Any, stats: Any) -> tuple[str, str | None, Stats]:
    return _text(host), None if addr is None else _text(addr), _stats(*stats)


def _hop(ttl: Any, replies: Any, hostname: Any) -> Hop:
    return Hop(_count(ttl, MAX_TTL), tuple(_reply(*reply) for reply in replies), _maybe(_text, hostname))


def _mtr(ttl: Any, addr: Any, hostname: Any, stats: Any) -> tuple[int, str, str, Stats]:
    return _count(ttl, MAX_TTL), _text(addr), _text(hostname), _stats(*stats)


ROWS: dict[str, Any] = {"ping": _ping, "trace": _hop, "mtr": _mtr}
