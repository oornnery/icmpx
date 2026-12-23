"""MTR for the command line: the rounds as a stream of snapshots, and the plain-text table."""

from __future__ import annotations

import time
from dataclasses import dataclass, field, replace
from functools import cache
from typing import TYPE_CHECKING

from ._client import Client, reverse_dns
from ._models import DEST_UNREACHABLE, Reply, Stats

if TYPE_CHECKING:
    from argparse import Namespace
    from collections.abc import Iterator

TIMES = ("Last", "Avg", "Best", "Worst", "StDev")
MAX_TRAIL = 12  # latest replies of a hop kept for its trend


@dataclass(frozen=True, slots=True)
class MtrHop:
    addr: str = "*"
    host: str | None = None
    stats: Stats = field(default_factory=Stats)
    trail: tuple[float | None, ...] = ()  # rtt in ms, None for a lost probe

    def add(self, reply: Reply, dns: bool) -> MtrHop:
        trail = (*self.trail, reply.rtt)[-MAX_TRAIL:]
        hop = replace(self, stats=self.stats.add(reply), trail=trail)
        if reply.addr is None:
            return hop
        return replace(hop, addr=reply.addr, host=_name(reply.addr) if dns else None)

    @property
    def times(self) -> tuple[str, ...]:
        s = self.stats
        return tuple("-" if v is None else f"{v:.1f}" for v in (s.last, s.avg, s.min, s.max, s.stdev))


@dataclass(frozen=True, slots=True)
class Mtr:
    round: int = 0
    hops: tuple[tuple[int, MtrHop], ...] = ()  # (TTL, hop), by TTL
    end: int | None = None  # the TTL where the target answered


@cache  # one lookup per address, not one per round
def _name(addr: str) -> str | None:
    return reverse_dns(addr)


def label(addr: str, host: str | None) -> str:
    return addr if host is None else f"{host} ({addr})"


def rounds(addr: str, args: Namespace) -> Iterator[Mtr]:
    """One probe per hop in each round; a snapshot after every probe."""
    hops: dict[int, MtrHop] = {}
    end: int | None = None
    with Client(timeout=args.timeout) as client:
        for i in range(1, args.count + 1):
            started = time.monotonic()
            for ttl in range(1, args.max_hops + 1):
                reply = client.probe(addr, ttl=ttl, size=args.size)
                hops[ttl] = hops.get(ttl, MtrHop()).add(reply, not args.no_dns)
                last = reply.ok or reply.type == DEST_UNREACHABLE or (ttl == end and reply.timeout)
                if reply.ok:
                    end = ttl
                    hops = {t: hop for t, hop in hops.items() if t <= ttl}  # probed while the target was silent
                yield Mtr(i, tuple(sorted(hops.items())), end)
                if last:
                    break
            if i < args.count:
                time.sleep(max(0.0, args.interval - (time.monotonic() - started)))


def text(mtr: Mtr) -> str:
    names = [label(hop.addr, hop.host) for _, hop in mtr.hops]
    width = max(map(len, names), default=4)
    lines = [f"{'':>2}  {'Host':<{width}}  {'Loss':>5}  {'Sent':>4}" + "".join(f"{c:>7}" for c in TIMES)]
    for (ttl, hop), name in zip(mtr.hops, names, strict=True):
        times = "".join(f"{t:>7}" for t in hop.times)
        lines.append(f"{ttl:>2}  {name:<{width}}  {hop.stats.loss:>4.0f}%  {hop.stats.sent:>4}{times}")
    return "\n".join(lines)
