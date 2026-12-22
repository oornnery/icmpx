"""The four jobs, run in ardor's thread pool. Each owns its Client (a Client is not thread-safe), so `cancel(key)`
stops it at the next yield and closing the generator closes the socket. They take the settings read at start."""

import socket
import time
from collections.abc import Iterator

from icmpx import Client, Hop, Reply, SocketPermissionError, Stats, resolve, reverse_dns
from icmpx._models import DEST_UNREACHABLE

ROUND_S = 1.0  # pause between multi-ping rounds and MTR passes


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


def ping_job(host: str, interval: float, timeout: float, size: int) -> Iterator[tuple[Reply, Stats]]:
    addr = _resolve(host)
    stats = Stats()
    with Client(timeout=timeout) as client:
        while True:
            started = time.monotonic()
            reply = client.probe(addr, size=size)
            stats = stats.add(reply)
            yield reply, stats
            _pause(started, interval)


def multi_job(names: tuple[str, ...], timeout: float, size: int) -> Iterator[tuple[tuple[str, Stats], ...]]:
    addrs = [_resolve(host) for host in names]
    stats = [Stats() for _ in names]
    with Client(timeout=timeout) as client:
        while True:
            started = time.monotonic()
            stats = [s.add(client.probe(addr, size=size)) for addr, s in zip(addrs, stats, strict=True)]
            yield tuple(zip(names, stats, strict=True))
            _pause(started, ROUND_S)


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


def mtr_job(host: str, timeout: float, size: int, max_hops: int) -> Iterator[tuple[tuple[int, str, Stats], ...]]:
    """One probe per yield: `cancel` stops it after the hop being probed."""
    addr = _resolve(host)
    stats: dict[int, Stats] = {}
    names: dict[int, str] = {}
    end: int | None = None  # TTL where the target answered; deeper hops of a failed pass are noise
    with Client(timeout=timeout) as client:
        while True:
            started = time.monotonic()
            for ttl in range(1, (end or max_hops) + 1):
                reply = client.probe(addr, ttl=ttl, size=size)
                stats[ttl] = stats.get(ttl, Stats()).add(reply)
                names[ttl] = reply.addr or names.get(ttl, "*")
                if reply.ok:
                    end = ttl
                yield tuple((t, names[t], stats[t]) for t in sorted(stats) if end is None or t <= end)
                if reply.ok or reply.type == DEST_UNREACHABLE:
                    break
            _pause(started, ROUND_S)
