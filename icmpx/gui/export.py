"""The results on screen as CSV rows, for the Export button and the palette."""

import csv
from pathlib import Path
from typing import TYPE_CHECKING, Any

from icmpx import Stats

if TYPE_CHECKING:
    from .state import Session

STATS_HEADER = ["sent", "received", "loss_pct", "last_ms", "avg_ms", "best_ms", "worst_ms", "stdev_ms"]


def _ms(value: float | None) -> str:
    return "" if value is None else f"{value:.3f}"


def _stats(s: Stats) -> list[Any]:
    return [s.sent, s.received, f"{s.loss:.1f}", *map(_ms, (s.last, s.avg, s.min, s.max, s.stdev))]


def table(s: "Session") -> list[list[Any]]:
    """Header and one row per host (ping) or hop (traceroute, MTR)."""
    if s.tool == "ping":
        return [["host", "address", *STATS_HEADER], *([h, a, *_stats(st)] for h, a, st in s.rows)]
    if s.tool == "mtr":
        return [["hop", "address", "hostname", *STATS_HEADER], *([*row[:3], *_stats(row[3])] for row in s.rows)]
    probes = max((len(h.replies) for h in s.rows), default=0)
    header = ["hop", "address", "hostname", *(f"probe{i}_ms" for i in range(1, probes + 1))]
    return [header, *([h.ttl, h.addr or "", h.hostname or "", *(_ms(r.rtt) for r in h.replies)] for h in s.rows)]


def write_csv(path: str, rows: list[list[Any]]) -> None:
    with Path(path).open("w", newline="", encoding="utf-8") as f:
        csv.writer(f).writerows(rows)
