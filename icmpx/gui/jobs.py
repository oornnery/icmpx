"""The three jobs, run in ardor's thread pool. Each owns its Client (a Client is not thread-safe), so `cancel(key)`
stops it at the next yield and closing the generator closes the socket. They take the settings read at start.

ardor's `cancel` cannot reach a job that is sleeping or probing, so each job also gets a `threading.Event` that Stop
sets: the job leaves its pause at once and gives its pool thread back."""

import socket
import sys
import threading
import time
from collections.abc import Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import ExitStack

from icmpx import Client, Hop, Reply, SocketPermissionError, Stats, resolve, reverse_dns
from icmpx._models import DEST_UNREACHABLE

ROUND_S = 1.0  # pause between MTR passes
MAX_WORKERS = 32  # threads probing one ping round; each host keeps its own Client
DNS_WORKERS = 4  # reverse lookups of one MTR session
NO_PERMISSION = "no ICMP permission"


def _resolve(host: str) -> str:
    try:
        return resolve(host)
    except socket.gaierror as exc:
        raise socket.gaierror(exc.errno, f"Cannot resolve {host!r}: {exc.strerror}") from exc
    except UnicodeError as exc:  # getaddrinfo's IDNA step: an empty label ("x..y") or one over 63 characters
        raise socket.gaierror(socket.EAI_NONAME, f"Cannot resolve {host!r}: not a valid host name") from exc


def socket_mode() -> str:
    """How this process can send ICMP, for the header's status: the same order Client tries."""
    if sys.platform == "win32":
        return "Windows ICMP API"
    for kind, name in ((socket.SOCK_DGRAM, "ping socket"), (socket.SOCK_RAW, "raw socket")):
        try:
            socket.socket(socket.AF_INET, kind, socket.IPPROTO_ICMP).close()
        except OSError:
            continue
        return name
    return NO_PERMISSION


def describe(exc: Exception) -> str:
    """The text shown for a failed job. Never raises: the handler that shows it must not lose its state change."""
    if isinstance(exc, SocketPermissionError):
        return str(exc)
    if isinstance(exc, OSError):
        return exc.strerror or str(exc)
    return f"Unexpected error ({type(exc).__name__}): {exc}"


def hosts(text: str) -> tuple[str, ...]:
    return tuple(dict.fromkeys(text.replace(",", " ").split()))


def _pause(stop: threading.Event, started: float, seconds: float) -> bool:
    """Wait out the rest of `seconds`; True when Stop came first."""
    return stop.wait(max(0.0, seconds - (time.monotonic() - started)))


def _resolve_all(names: tuple[str, ...]) -> dict[str, str | None]:
    """Each host's address, None for one that does not resolve; raises when none does."""
    addrs: dict[str, str | None] = {}
    first: socket.gaierror | None = None
    for host in names:
        try:
            addrs[host] = _resolve(host)
        except socket.gaierror as exc:
            addrs[host], first = None, first or exc
    if first is not None and not any(addrs.values()):
        raise first
    return addrs


PingRow = tuple[str, str | None, Reply | None, Stats]  # host, address (None: unresolved), last reply, stats


def ping_job(
    names: tuple[str, ...], interval: float, timeout: float, size: int, stop: threading.Event
) -> Iterator[tuple[PingRow, ...]]:
    """One round per interval, every host probed at once: a dead host costs the round one timeout, not one each.
    A host that does not resolve stays in the rows, never probed; the others go on."""
    addrs = _resolve_all(names)
    live = {host: addr for host, addr in addrs.items() if addr is not None}
    stats = dict.fromkeys(names, Stats())
    with ExitStack() as stack:
        clients = {host: stack.enter_context(Client(timeout=timeout)) for host in live}
        pool = stack.enter_context(ThreadPoolExecutor(min(len(live), MAX_WORKERS)))
        while not stop.is_set():
            started = time.monotonic()
            replies = dict(zip(live, pool.map(lambda h: clients[h].probe(live[h], size=size), live), strict=True))
            stats |= {host: stats[host].add(reply) for host, reply in replies.items()}
            yield tuple((host, addrs[host], replies.get(host), stats[host]) for host in names)
            if _pause(stop, started, interval):
                return


def trace_job(
    host: str, timeout: float, size: int, max_hops: int, probes: int, names: bool, stop: threading.Event
) -> Iterator[Hop]:
    """One hop per yield: Stop ends it after the probe in flight, and the table fills as it goes."""
    addr = _resolve(host)
    with Client(timeout=timeout) as client:
        for ttl in range(1, max_hops + 1):
            got: list[Reply] = []
            for _ in range(probes):
                if stop.is_set():
                    return
                got.append(client.probe(addr, ttl=ttl, size=size))
            replies = tuple(got)
            hop = Hop(ttl, replies)
            yield hop if hop.addr is None or not names else Hop(ttl, replies, reverse_dns(hop.addr))
            if any(r.ok or r.type == DEST_UNREACHABLE for r in replies):
                return


MtrRow = tuple[int, str, str, Stats]  # ttl, address ("*" while silent), hostname ("" if unknown), stats


def _hostname(lookup: Future[str | None] | None) -> str:
    return (lookup.result() or "") if lookup is not None and lookup.done() else ""


def mtr_job(
    host: str, timeout: float, size: int, max_hops: int, names: bool, stop: threading.Event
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
            while not stop.is_set():
                started = time.monotonic()
                limit = end or max_hops
                ttl = 0
                while ttl < limit and not stop.is_set():
                    ttl += 1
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
                    if ttl == end and end < max_hops:
                        limit = end + 1  # no answer at the target's hop: the route may have grown, look one deeper
                if _pause(stop, started, ROUND_S):
                    return
    finally:
        dns.shutdown(wait=False, cancel_futures=True)  # a slow lookup must not hold up Stop
