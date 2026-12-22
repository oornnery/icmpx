"""The three jobs, run in ardor's thread pool. Each owns its Client (a Client is not thread-safe), so `cancel(key)`
stops it at the next yield and closing the generator closes the socket. They take the settings read at start."""

import socket
import time
from collections.abc import Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import ExitStack

from icmpx import Client, Hop, Reply, SocketPermissionError, Stats, resolve, reverse_dns
from icmpx._models import DEST_UNREACHABLE

ROUND_S = 1.0  # pause between MTR passes
MAX_WORKERS = 32  # threads probing one ping round; each host keeps its own Client
DNS_WORKERS = 4  # reverse lookups of one MTR session


def _resolve(host: str) -> str:
    try:
        return resolve(host)
    except socket.gaierror as exc:
        raise socket.gaierror(exc.errno, f"Cannot resolve {host!r}: {exc.strerror}") from exc


def describe(exc: Exception) -> str:
    """The text shown for an expected network error; anything else is a bug and is raised again."""
    if isinstance(exc, SocketPermissionError):
        return str(exc)
    if isinstance(exc, OSError):
        return exc.strerror or str(exc)
    raise exc


def hosts(text: str) -> tuple[str, ...]:
    return tuple(dict.fromkeys(text.replace(",", " ").split()))


def _pause(started: float, seconds: float) -> None:
    time.sleep(max(0.0, seconds - (time.monotonic() - started)))


def ping_job(
    names: tuple[str, ...], interval: float, timeout: float, size: int
) -> Iterator[tuple[tuple[str, str, Reply, Stats], ...]]:
    """One round per interval, every host probed at once: a dead host costs the round one timeout, not one each."""
    addrs = [_resolve(host) for host in names]
    stats = [Stats() for _ in names]
    with ExitStack() as stack:
        clients = [stack.enter_context(Client(timeout=timeout)) for _ in names]
        pool = stack.enter_context(ThreadPoolExecutor(min(len(names), MAX_WORKERS)))
        while True:
            started = time.monotonic()
            replies = list(pool.map(lambda c, addr: c.probe(addr, size=size), clients, addrs))
            stats = [s.add(r) for s, r in zip(stats, replies, strict=True)]
            yield tuple(zip(names, addrs, replies, stats, strict=True))
            _pause(started, interval)


def trace_job(host: str, timeout: float, size: int, max_hops: int, probes: int, names: bool) -> Iterator[Hop]:
    """One hop per yield: `cancel` stops it after the hop being probed, and the table fills as it goes."""
    addr = _resolve(host)
    with Client(timeout=timeout) as client:
        for ttl in range(1, max_hops + 1):
            replies = tuple(client.probe(addr, ttl=ttl, size=size) for _ in range(probes))
            hop = Hop(ttl, replies)
            yield hop if hop.addr is None or not names else Hop(ttl, replies, reverse_dns(hop.addr))
            if any(r.ok or r.type == DEST_UNREACHABLE for r in replies):
                return


MtrRow = tuple[int, str, str, Stats]  # ttl, address ("*" while silent), hostname ("" if unknown), stats


def _hostname(lookup: Future[str | None] | None) -> str:
    return (lookup.result() or "") if lookup is not None and lookup.done() else ""


def mtr_job(
    host: str, timeout: float, size: int, max_hops: int, names: bool
) -> Iterator[tuple[str, tuple[MtrRow, ...]]]:
    """The target address and the hops so far, one probe per yield: `cancel` stops it after the hop being probed.
    Reverse lookups run beside the probes, once per address; a name shows up once its lookup ends."""
    addr = _resolve(host)
    stats: dict[int, Stats] = {}
    addrs: dict[int, str] = {}
    lookups: dict[str, Future[str | None]] = {}
    end: int | None = None  # TTL where the target answered; deeper hops of a failed pass are noise
    dns = ThreadPoolExecutor(DNS_WORKERS)
    try:
        with Client(timeout=timeout) as client:
            while True:
                started = time.monotonic()
                for ttl in range(1, (end or max_hops) + 1):
                    reply = client.probe(addr, ttl=ttl, size=size)
                    stats[ttl] = stats.get(ttl, Stats()).add(reply)
                    addrs[ttl] = reply.addr or addrs.get(ttl, "*")
                    if names and reply.addr is not None and reply.addr not in lookups:
                        lookups[reply.addr] = dns.submit(reverse_dns, reply.addr)
                    if reply.ok:
                        end = ttl
                    rows = (
                        (t, addrs[t], _hostname(lookups.get(addrs[t])), stats[t])
                        for t in sorted(stats)
                        if end is None or t <= end
                    )
                    yield addr, tuple(rows)
                    if reply.ok or reply.type == DEST_UNREACHABLE:
                        break
                _pause(started, ROUND_S)
    finally:
        dns.shutdown(wait=False, cancel_futures=True)  # a slow lookup must not hold up Stop
