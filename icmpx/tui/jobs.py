"""Background jobs: they read the settings they were started with, and each Client stays in one thread.

The jobs never end by themselves, so they do not run in the event loop's shared thread pool, where nine of them
would leave the report writer waiting: `own_thread` gives each one a thread of its own.
"""

from __future__ import annotations

import asyncio
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from functools import partial
from typing import TYPE_CHECKING, Any

from icmpx._client import Client, resolve, reverse_dns
from icmpx._models import DEST_UNREACHABLE, Hop, Reply

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable, Generator, Iterator

    from .state import Prefs

MTR_INTERVAL = 1.0  # seconds between MTR rounds
END = object()  # what `next` returns when a job's generator is done
Round = tuple[tuple[int, Reply | str], ...]  # (host index, its reply or why it dropped out), one per live host


def own_thread(make: Callable[[], Generator[Any]]) -> Callable[[], AsyncIterator[Any]]:
    """The generator `make()` as an async job (tuitela runs those in its loop) driven on a thread of its own.
    Cancelling it closes the generator in that thread once the step in flight ends: its Clients close there."""

    async def job() -> AsyncIterator[Any]:
        loop = asyncio.get_running_loop()
        with ThreadPoolExecutor(1) as thread:
            steps = await loop.run_in_executor(thread, make)
            try:
                while (value := await loop.run_in_executor(thread, next, steps, END)) is not END:
                    yield value
            finally:
                await asyncio.shield(loop.run_in_executor(thread, steps.close))

    return job


class Failed(str):
    """Why a host dropped out of a ping: the text of the network error it raised."""

    __slots__ = ()


def _failure(fn: Callable[[], Any]) -> Any:
    """`fn()`, or the Failed it raised: one host's network error is not the others'."""
    try:
        return fn()
    except OSError as exc:
        return Failed(f"{type(exc).__name__}: {exc}")


def ping_job(hosts: tuple[str, ...], interval: float, prefs: Prefs) -> Iterator[Round]:
    """One round per interval, every host probed at once with its own Client (as the desktop's `ping_job`): a dead
    host costs the round one timeout, not one each. A host that fails is reported once and drops out; the job
    ends when none is left."""
    with ExitStack() as stack:
        clients = [stack.enter_context(Client(timeout=prefs.timeout)) for _ in hosts]
        pool = stack.enter_context(ThreadPoolExecutor(len(hosts)))
        addrs = list(pool.map(lambda host: _failure(partial(resolve, host)), hosts))
        if lost := tuple((i, addr) for i, addr in enumerate(addrs) if isinstance(addr, Failed)):
            yield lost
        live = [i for i, addr in enumerate(addrs) if not isinstance(addr, Failed)]
        while live:
            started = time.monotonic()
            got = list(pool.map(lambda i: _failure(partial(clients[i].probe, addrs[i], size=prefs.size)), live))
            yield tuple(zip(live, got, strict=True))
            live = [i for i, r in zip(live, got, strict=True) if not isinstance(r, Failed)]
            time.sleep(max(0.0, interval - (time.monotonic() - started)))


def _hops(client: Client, addr: str, probes: int, prefs: Prefs, names: dict[str, str | None] | None) -> Iterator[Hop]:
    """One pass to `addr`. With `names`, each hop gets its reverse DNS, looked up once per address and kept there."""
    for ttl in range(1, prefs.hops + 1):
        hop = Hop(ttl, tuple(client.probe(addr, ttl=ttl, size=prefs.size) for _ in range(probes)))
        if names is not None and hop.addr is not None:
            if hop.addr not in names:
                names[hop.addr] = reverse_dns(hop.addr)
            hop = Hop(ttl, hop.replies, names[hop.addr])
        yield hop
        if any(r.ok or r.type == DEST_UNREACHABLE for r in hop.replies):
            return


def trace_job(host: str, prefs: Prefs) -> Iterator[Hop]:
    with Client(timeout=prefs.timeout) as client:
        yield from _hops(client, resolve(host), prefs.probes, prefs, {} if prefs.dns else None)


def mtr_job(host: str, prefs: Prefs) -> Iterator[Hop]:
    names: dict[str, str | None] | None = {} if prefs.dns else None  # kept across rounds: one lookup per hop
    with Client(timeout=prefs.timeout) as client:
        addr = resolve(host)
        while True:
            started = time.monotonic()
            yield from _hops(client, addr, 1, prefs, names)
            time.sleep(max(0.0, MTR_INTERVAL - (time.monotonic() - started)))
