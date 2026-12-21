"""Terminal interface: ping, multi-ping, traceroute and MTR tabs, built on tuitela."""

from __future__ import annotations

import time
from functools import partial
from typing import TYPE_CHECKING, Any, cast

from tuitela import App, Button, Field, Footer, Input, Model, Panel, Row, Table, Tabs, Text, fx, set_at

from ._client import Client, resolve, reverse_dns
from ._models import DEST_UNREACHABLE, Hop, Reply, Stats

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

TABS = ("Ping", "Multi-ping", "Traceroute", "MTR")
TIMEOUT = 1.0  # seconds to wait for each answer
MIN_INTERVAL = 0.05  # seconds; anything faster floods the target
MAX_INTERVAL = 10.0  # seconds; the job sleeps the whole interval before Stop can reach it
MULTI_INTERVAL = 1.0  # seconds between pings to each host
MTR_INTERVAL = 1.0  # seconds between MTR rounds
MAX_HOPS = 30
TRACE_PROBES = 3
MAX_ROWS = 500  # ping replies kept for the table
DEFAULT_HOST = "1.1.1.1"
PING_COLUMNS = ("seq", "addr", "ttl", "rtt ms", "status")
STATS_COLUMNS = ("loss", "sent", "last", "avg", "best", "worst", "stdev")


class Tally(Model):
    """Replies counted for one host or hop."""

    addr: str = ""
    stats: Stats = Stats()

    def add(self, reply: Reply) -> Tally:
        return self.set(addr=reply.addr or self.addr, stats=self.stats.add(reply))


class Tool(Model):
    running: bool = False
    run: int = 0  # the start a job's answers belong to: a cancelled thread job can still deliver one
    error: str = ""


class Ping(Tool):
    host: Field = Field(DEFAULT_HOST)
    interval: Field = Field("1.0", allowed=r"[0-9.]")
    replies: tuple[Reply, ...] = ()
    tally: Tally = Tally()


class Multi(Tool):
    hosts: Field = Field("1.1.1.1 8.8.8.8 127.0.0.1")
    tallies: tuple[tuple[str, Tally], ...] = ()


class Trace(Tool):
    host: Field = Field(DEFAULT_HOST)
    hops: tuple[Hop, ...] = ()


class Mtr(Tool):
    host: Field = Field(DEFAULT_HOST)
    hops: tuple[Tally, ...] = ()
    end: int = 0  # TTL where the target answered (0: not yet); deeper hops of a failed pass are noise


class State(Model):
    tab: int = 0
    ping: Ping = Ping()
    multi: Multi = Multi()
    trace: Trace = Trace()
    mtr: Mtr = Mtr()


Result = State | tuple[State, Any]  # what an update function returns: the model, or the model and a cmd


# ------------------------------------------------------------ background jobs (one Client each)


def _ping_job(host: str, interval: float) -> Iterator[Reply]:
    with Client(timeout=TIMEOUT) as client:
        addr = resolve(host)
        while True:
            started = time.monotonic()
            yield client.probe(addr)
            time.sleep(max(0.0, interval - (time.monotonic() - started)))


def _hops(client: Client, addr: str, probes: int, dns: bool) -> Iterator[Hop]:
    for ttl in range(1, MAX_HOPS + 1):
        hop = Hop(ttl, tuple(client.probe(addr, ttl=ttl) for _ in range(probes)))
        yield Hop(ttl, hop.replies, reverse_dns(hop.addr)) if dns and hop.addr is not None else hop
        if any(r.ok or r.type == DEST_UNREACHABLE for r in hop.replies):
            return


def _trace_job(host: str) -> Iterator[Hop]:
    with Client(timeout=TIMEOUT) as client:
        yield from _hops(client, resolve(host), TRACE_PROBES, dns=True)


def _mtr_job(host: str) -> Iterator[Hop]:
    with Client(timeout=TIMEOUT) as client:
        addr = resolve(host)
        while True:
            started = time.monotonic()
            yield from _hops(client, addr, 1, dns=False)
            time.sleep(max(0.0, MTR_INTERVAL - (time.monotonic() - started)))


# ------------------------------------------------------------ update


def _tool(m: State, tab: str) -> Tool:
    return cast("Tool", getattr(m, tab))


def _put(m: State, tab: str, **changes: Any) -> State:
    return m.set(**{tab: _tool(m, tab).set(**changes)})


def _begin(m: State, tab: str, **changes: Any) -> tuple[State, int]:
    run = _tool(m, tab).run + 1
    return _put(m, tab, running=True, run=run, error="", **changes), run


def _current(m: State, tab: str, run: int) -> bool:
    tool = _tool(m, tab)
    return tool.running and tool.run == run


def _job(
    fn: Callable[[], Any],
    tab: str,
    run: int,
    on_progress: Callable[..., Any],
    *,
    name: Any = None,
    on_error: Callable[..., Any] | None = None,
) -> Any:
    return fx.work(
        fn,
        name=name or tab,
        on_progress=on_progress,
        on_done=partial(done, tab=tab, run=run),
        on_error=on_error or partial(failed, tab=tab, run=run),
    )


def stop(m: State, *, tab: str) -> tuple[State, list[Any]]:
    names = [("multi", host) for host, _ in m.multi.tallies] if tab == "multi" else [tab]
    return _put(m, tab, running=False), [fx.cancel(name) for name in names]


def done(m: State, *, tab: str, run: int) -> Result:
    """A job of an earlier run that ends late must not stop the current one."""
    return stop(m, tab=tab) if _tool(m, tab).run == run else m


def failed(m: State, error: str, *, tab: str, run: int) -> Result:
    if _tool(m, tab).run != run:
        return m
    m, cancels = stop(m, tab=tab)
    return _put(m, tab, error=error), cancels


def set_tab(m: State, index: int) -> State:
    return m.set(tab=index)


def start_ping(m: State) -> Result:
    host = m.ping.host.value.strip()
    try:
        interval = float(m.ping.interval.value)
    except ValueError:
        interval = 0.0
    if not host or not MIN_INTERVAL <= interval <= MAX_INTERVAL:
        return _put(m, "ping", error=f"enter a host and an interval between {MIN_INTERVAL} and {MAX_INTERVAL} s")
    m, run = _begin(m, "ping", replies=(), tally=Tally())
    return m, _job(partial(_ping_job, host, interval), "ping", run, partial(got_ping, run=run))


def got_ping(m: State, reply: Reply, *, run: int) -> State:
    if not _current(m, "ping", run):
        return m
    return _put(m, "ping", replies=(*m.ping.replies, reply)[-MAX_ROWS:], tally=m.ping.tally.add(reply))


def start_multi(m: State) -> Result:
    hosts = tuple(dict.fromkeys(m.multi.hosts.value.replace(",", " ").split()))
    if not hosts:
        return _put(m, "multi", error="enter one or more hosts, separated by spaces or commas")
    m, cancels = stop(m, tab="multi")
    m, run = _begin(m, "multi", tallies=tuple((host, Tally()) for host in hosts))
    jobs = [
        _job(
            partial(_ping_job, host, MULTI_INTERVAL),
            "multi",
            run,
            partial(got_multi, run=run, index=i),
            name=("multi", host),
            on_error=partial(multi_failed, run=run, host=host),
        )
        for i, host in enumerate(hosts)
    ]
    return m, [*cancels, *jobs]


def got_multi(m: State, reply: Reply, *, run: int, index: int) -> State:
    if not _current(m, "multi", run):
        return m
    host, tally = m.multi.tallies[index]
    return _put(m, "multi", tallies=set_at(m.multi.tallies, index, (host, tally.add(reply))))


def multi_failed(m: State, error: str, *, run: int, host: str) -> State:
    """Only this host's job ended: the other hosts keep going."""
    return _put(m, "multi", error=f"{host}: {error}") if _current(m, "multi", run) else m


def start_trace(m: State) -> Result:
    host = m.trace.host.value.strip()
    if not host:
        return _put(m, "trace", error="enter a host")
    m, run = _begin(m, "trace", hops=())
    return m, _job(partial(_trace_job, host), "trace", run, partial(got_hop, run=run))


def got_hop(m: State, hop: Hop, *, run: int) -> State:
    return _put(m, "trace", hops=(*m.trace.hops, hop)) if _current(m, "trace", run) else m


def start_mtr(m: State) -> Result:
    host = m.mtr.host.value.strip()
    if not host:
        return _put(m, "mtr", error="enter a host")
    m, run = _begin(m, "mtr", hops=(), end=0)
    return m, _job(partial(_mtr_job, host), "mtr", run, partial(got_mtr, run=run))


def got_mtr(m: State, hop: Hop, *, run: int) -> State:
    if not _current(m, "mtr", run) or 0 < m.mtr.end < hop.ttl:
        return m
    end = hop.ttl if hop.replies[0].ok else m.mtr.end
    hops = (m.mtr.hops + (Tally(),) * (hop.ttl - len(m.mtr.hops)))[: end or None]
    return _put(m, "mtr", end=end, hops=set_at(hops, hop.ttl - 1, hops[hop.ttl - 1].add(hop.replies[0])))


# ------------------------------------------------------------ view


def _ms(value: float | None) -> str:
    return "-" if value is None else f"{value:.2f}"


def _stats_cells(s: Stats) -> tuple[str, ...]:
    return f"{s.loss:.0f}%", str(s.sent), _ms(s.last), _ms(s.avg), _ms(s.min), _ms(s.max), _ms(s.stdev)


def _reply_row(r: Reply) -> tuple[str, ...]:
    return str(r.seq), r.addr or "-", "-" if r.ttl is None else str(r.ttl), _ms(r.rtt), "ok" if r.ok else str(r.error)


def _hop_row(h: Hop) -> tuple[str, ...]:
    times = "  ".join("*" if r.rtt is None else f"{r.rtt:.2f}" for r in h.replies)
    return str(h.ttl), h.addr or "*", h.hostname or "", times


def _controls(field: Field, label: str, tool: Tool, tab: str, start: Callable[..., Any], *extra: Any) -> Row:
    toggle = (
        Button("Stop", on_click=partial(stop, tab=tab), variant="error", key=f"{tab}-stop")
        if tool.running
        else Button("Start", on_click=start, variant="primary", key=f"{tab}-start")
    )
    return Row(Input(field, label=label, look="box", on_submit=start, grow=1), *extra, toggle, gap=1, align="center")


def _status(tool: Tool, text: str) -> Iterator[Text]:
    yield Text(text, style="$muted")
    if tool.error:
        yield Text(tool.error, style="$error")


def ping_page(m: State) -> Iterator[Any]:
    p = m.ping
    yield _controls(
        p.host,
        "host",
        p,
        "ping",
        start_ping,
        Input(p.interval, label="interval", look="box", on_submit=start_ping, width=14),
    )
    rows = tuple(_reply_row(r) for r in reversed(p.replies))
    yield Panel(Table(rows, columns=PING_COLUMNS, empty="press Start or enter"), grow=1)
    yield from _status(p, str(p.tally.stats))


def multi_page(m: State) -> Iterator[Any]:
    p = m.multi
    yield _controls(p.hosts, "hosts", p, "multi", start_multi)
    rows = tuple((host, t.addr or "-", *_stats_cells(t.stats)) for host, t in p.tallies)
    yield Panel(
        Table(rows, columns=("host", "addr", *STATS_COLUMNS), empty="hosts separated by spaces or commas"), grow=1
    )
    yield from _status(p, "monitoring" if p.running else "")


def trace_page(m: State) -> Iterator[Any]:
    p = m.trace
    yield _controls(p.host, "host", p, "trace", start_trace)
    rows = tuple(_hop_row(h) for h in p.hops)
    yield Panel(Table(rows, columns=("ttl", "addr", "hostname", "rtt ms"), empty="press Start or enter"), grow=1)
    yield from _status(p, "tracing…" if p.running else f"{len(p.hops)} hops")


def mtr_page(m: State) -> Iterator[Any]:
    p = m.mtr
    yield _controls(p.host, "host", p, "mtr", start_mtr)
    rows = tuple((str(ttl), t.addr or "???", *_stats_cells(t.stats)) for ttl, t in enumerate(p.hops, 1))
    yield Panel(Table(rows, columns=("hop", "addr", *STATS_COLUMNS), empty="press Start or enter"), grow=1)
    yield from _status(p, f"round {max((t.stats.sent for t in p.hops), default=0)}" if p.hops else "")


PAGES = (ping_page, multi_page, trace_page, mtr_page)


def view(m: State) -> Iterator[Any]:
    yield Tabs(TABS, m.tab, on_change=set_tab, body=PAGES[m.tab](m), grow=1)
    yield Footer()


def run() -> None:
    App(State(), view).run()
