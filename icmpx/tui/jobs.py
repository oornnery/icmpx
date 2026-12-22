"""Background jobs, one Client each: they read the settings they were started with."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING

from icmpx._client import Client, resolve, reverse_dns
from icmpx._models import DEST_UNREACHABLE, Hop, Reply

if TYPE_CHECKING:
    from collections.abc import Iterator

    from .state import Prefs

MULTI_INTERVAL = 1.0  # seconds between pings to each host
MTR_INTERVAL = 1.0  # seconds between MTR rounds


def ping_job(host: str, interval: float, prefs: Prefs) -> Iterator[Reply]:
    with Client(timeout=prefs.timeout) as client:
        addr = resolve(host)
        while True:
            started = time.monotonic()
            yield client.probe(addr, size=prefs.size)
            time.sleep(max(0.0, interval - (time.monotonic() - started)))


def multi_job(host: str, prefs: Prefs) -> Iterator[Reply]:
    return ping_job(host, MULTI_INTERVAL, prefs)


def _hops(client: Client, addr: str, probes: int, prefs: Prefs, dns: bool) -> Iterator[Hop]:
    for ttl in range(1, prefs.hops + 1):
        hop = Hop(ttl, tuple(client.probe(addr, ttl=ttl, size=prefs.size) for _ in range(probes)))
        yield Hop(ttl, hop.replies, reverse_dns(hop.addr)) if dns and hop.addr is not None else hop
        if any(r.ok or r.type == DEST_UNREACHABLE for r in hop.replies):
            return


def trace_job(host: str, prefs: Prefs) -> Iterator[Hop]:
    with Client(timeout=prefs.timeout) as client:
        yield from _hops(client, resolve(host), prefs.probes, prefs, dns=prefs.dns)


def mtr_job(host: str, prefs: Prefs) -> Iterator[Hop]:
    with Client(timeout=prefs.timeout) as client:
        addr = resolve(host)
        while True:
            started = time.monotonic()
            yield from _hops(client, addr, 1, prefs, dns=False)
            time.sleep(max(0.0, MTR_INTERVAL - (time.monotonic() - started)))
