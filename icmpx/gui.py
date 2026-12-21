"""Desktop interface on ardor: ping, multi-ping, traceroute and MTR.

    icmpx gui                     native window
    python -m icmpx.gui --web     the same app in the browser

Each job runs as one ardor `background` generator that owns its own Client (a Client is not thread-safe),
so `cancel(key)` stops it at the next yield and closing the generator closes the socket.
"""

import socket
import time
from collections.abc import Iterator
from functools import partial
from typing import Any, Literal

from ardor import (
    Alert,
    App,
    Button,
    Card,
    Empty,
    Field,
    Grid,
    Input,
    LineChart,
    NavItem,
    Number,
    Outlet,
    Page,
    PageHeader,
    Row,
    Sidebar,
    SidebarFooter,
    Spinner,
    Stat,
    State,
    Table,
    TableColumn,
    Text,
    ThemeToggle,
    background,
    cancel,
    toast,
)

from . import Client, Hop, Reply, SocketPermissionError, Stats, resolve, reverse_dns
from ._models import DEST_UNREACHABLE

MAX_REPLIES = 200  # replies kept for the ping table and chart
CHART_POINTS = 60
ROUND_S = 1.0  # pause between multi-ping rounds and MTR passes
MAX_HOPS = 30
TRACE_PROBES = 3
JOBS = ("ping", "multi", "trace", "mtr")


def _resolve(host: str) -> str:
    try:
        return resolve(host)
    except socket.gaierror as exc:
        raise socket.gaierror(exc.errno, f"Cannot resolve {host!r}: {exc.strerror}") from exc


def _describe(exc: Exception) -> str:
    """The text shown for an expected network error; anything else is a bug and is raised again."""
    if isinstance(exc, SocketPermissionError):
        return str(exc)
    if isinstance(exc, OSError):
        return exc.strerror or str(exc)
    raise exc


def _hosts(text: str) -> tuple[str, ...]:
    return tuple(dict.fromkeys(text.replace(",", " ").split()))


def _pause(started: float, seconds: float) -> None:
    time.sleep(max(0.0, seconds - (time.monotonic() - started)))


# ---------------------------------------------------------------- jobs (run in ardor's thread pool)


def _ping_job(host: str, interval: float) -> Iterator[tuple[Reply, Stats]]:
    addr = _resolve(host)
    stats = Stats()
    with Client() as client:
        while True:
            started = time.monotonic()
            reply = client.probe(addr)
            stats = stats.add(reply)
            yield reply, stats
            _pause(started, interval)


def _multi_job(hosts: tuple[str, ...]) -> Iterator[tuple[tuple[str, Stats], ...]]:
    addrs = [_resolve(host) for host in hosts]
    stats = [Stats() for _ in hosts]
    with Client() as client:
        while True:
            started = time.monotonic()
            stats = [s.add(client.probe(addr)) for addr, s in zip(addrs, stats, strict=True)]
            yield tuple(zip(hosts, stats, strict=True))
            _pause(started, ROUND_S)


def _trace_job(host: str) -> Iterator[Hop]:
    """One hop per yield: `cancel` stops it after the hop being probed, and the table fills as it goes."""
    addr = _resolve(host)
    with Client() as client:
        for ttl in range(1, MAX_HOPS + 1):
            replies = tuple(client.probe(addr, ttl=ttl) for _ in range(TRACE_PROBES))
            hop = Hop(ttl, replies)
            yield hop if hop.addr is None else Hop(ttl, replies, reverse_dns(hop.addr))
            if any(r.ok or r.type == DEST_UNREACHABLE for r in replies):
                return


def _mtr_job(host: str) -> Iterator[tuple[tuple[int, str, Stats], ...]]:
    """One probe per yield: `cancel` stops it after the hop being probed."""
    addr = _resolve(host)
    stats: dict[int, Stats] = {}
    names: dict[int, str] = {}
    end: int | None = None  # TTL where the target answered; deeper hops of a failed pass are noise
    with Client() as client:
        while True:
            started = time.monotonic()
            for ttl in range(1, (end or MAX_HOPS) + 1):
                reply = client.probe(addr, ttl=ttl)
                stats[ttl] = stats.get(ttl, Stats()).add(reply)
                names[ttl] = reply.addr or names.get(ttl, "*")
                if reply.ok:
                    end = ttl
                yield tuple((t, names[t], stats[t]) for t in sorted(stats) if end is None or t <= end)
                if reply.ok or reply.type == DEST_UNREACHABLE:
                    break
            _pause(started, ROUND_S)


# ---------------------------------------------------------------- state


class Icmp(State):
    """Each `*_run` counts the starts of a job: an answer from an earlier start, still in the queue, is dropped."""

    ping_host: Field = Field("1.1.1.1")
    ping_interval: float = 1.0
    ping_running: bool = False
    ping_run: int = 0
    ping_error: str = ""
    replies: tuple[Reply, ...] = ()
    ping_stats: Stats | None = None

    multi_hosts: Field = Field("1.1.1.1 8.8.8.8 127.0.0.1")
    multi_running: bool = False
    multi_run: int = 0
    multi_error: str = ""
    multi_rows: tuple[tuple[str, Stats], ...] = ()

    trace_host: Field = Field("1.1.1.1")
    trace_running: bool = False
    trace_run: int = 0
    trace_error: str = ""
    hops: tuple[Hop, ...] = ()

    mtr_host: Field = Field("1.1.1.1")
    mtr_running: bool = False
    mtr_run: int = 0
    mtr_error: str = ""
    mtr_rows: tuple[tuple[int, str, Stats], ...] = ()

    def start_ping(self) -> None:
        host = self.ping_host.value.strip()
        if not host:
            toast("Enter a host to ping", tone="warning")
            return
        self.ping_running, self.ping_error, self.replies, self.ping_stats = True, "", (), None
        self.ping_run = run = self.ping_run + 1
        background(
            _ping_job,
            host,
            self.ping_interval,
            key="ping",
            on_progress=partial(Icmp.ping_reply, run=run),
            on_error=partial(Icmp.ping_failed, run=run),
        )

    def stop_ping(self) -> None:
        cancel("ping")
        self.ping_running = False

    def ping_reply(self, item: tuple[Reply, Stats], *, run: int) -> None:
        if self.ping_running and run == self.ping_run:  # a reply that raced with Stop or a restart is dropped
            self.replies = (*self.replies, item[0])[-MAX_REPLIES:]
            self.ping_stats = item[1]

    def ping_failed(self, exc: Exception, *, run: int) -> None:
        if run == self.ping_run:
            self.ping_running, self.ping_error = False, _describe(exc)

    def start_multi(self) -> None:
        hosts = _hosts(self.multi_hosts.value)
        if not hosts:
            toast("Enter one or more hosts", tone="warning")
            return
        self.multi_running, self.multi_error, self.multi_rows = True, "", ()
        self.multi_run = run = self.multi_run + 1
        background(
            _multi_job,
            hosts,
            key="multi",
            on_progress=partial(Icmp.multi_round, run=run),
            on_error=partial(Icmp.multi_failed, run=run),
        )

    def stop_multi(self) -> None:
        cancel("multi")
        self.multi_running = False

    def multi_round(self, rows: tuple[tuple[str, Stats], ...], *, run: int) -> None:
        if self.multi_running and run == self.multi_run:
            self.multi_rows = rows

    def multi_failed(self, exc: Exception, *, run: int) -> None:
        if run == self.multi_run:
            self.multi_running, self.multi_error = False, _describe(exc)

    def start_trace(self) -> None:
        host = self.trace_host.value.strip()
        if not host:
            toast("Enter a host to trace", tone="warning")
            return
        self.trace_running, self.trace_error, self.hops = True, "", ()
        self.trace_run = run = self.trace_run + 1
        background(
            _trace_job,
            host,
            key="trace",
            on_progress=partial(Icmp.trace_hop, run=run),
            on_done=partial(Icmp.trace_done, run=run),
            on_error=partial(Icmp.trace_failed, run=run),
        )

    def stop_trace(self) -> None:
        cancel("trace")
        self.trace_running = False

    def trace_hop(self, hop: Hop, *, run: int) -> None:
        if self.trace_running and run == self.trace_run:
            self.hops = (*self.hops, hop)

    def trace_done(self, _result: None, *, run: int) -> None:
        if run == self.trace_run:
            self.trace_running = False

    def trace_failed(self, exc: Exception, *, run: int) -> None:
        if run == self.trace_run:
            self.trace_running, self.trace_error = False, _describe(exc)

    def start_mtr(self) -> None:
        host = self.mtr_host.value.strip()
        if not host:
            toast("Enter a host", tone="warning")
            return
        self.mtr_running, self.mtr_error, self.mtr_rows = True, "", ()
        self.mtr_run = run = self.mtr_run + 1
        background(
            _mtr_job,
            host,
            key="mtr",
            on_progress=partial(Icmp.mtr_pass, run=run),
            on_error=partial(Icmp.mtr_failed, run=run),
        )

    def stop_mtr(self) -> None:
        cancel("mtr")
        self.mtr_running = False

    def mtr_pass(self, rows: tuple[tuple[int, str, Stats], ...], *, run: int) -> None:
        if self.mtr_running and run == self.mtr_run:
            self.mtr_rows = rows

    def mtr_failed(self, exc: Exception, *, run: int) -> None:
        if run == self.mtr_run:
            self.mtr_running, self.mtr_error = False, _describe(exc)

    def shutdown(self) -> None:
        for key in JOBS:
            cancel(key)


# ---------------------------------------------------------------- view helpers


def _ms(value: float | None) -> str:
    return "--" if value is None else f"{value:.1f} ms"


def _tone(status: str) -> Literal["success", "destructive", "warning"]:
    return "success" if status == "ok" else "destructive" if status == "timeout" else "warning"


def _stats_row(name: str, s: Stats) -> dict[str, Any]:
    return {
        "name": name,
        "sent": s.sent,
        "loss": f"{s.loss:.0f}%",
        "last": _ms(s.last),
        "avg": _ms(s.avg),
        "best": _ms(s.min),
        "worst": _ms(s.max),
        "stdev": _ms(s.stdev),
    }


STATS_COLUMNS = [
    TableColumn("sent", "Sent", width=80, align="right"),
    TableColumn("loss", "Loss", width=80, align="right"),
    TableColumn("last", "Last", width=90, align="right"),
    TableColumn("avg", "Avg", width=90, align="right"),
    TableColumn("best", "Best", width=90, align="right"),
    TableColumn("worst", "Worst", width=90, align="right"),
]


def _controls(target: Field, key: str, running: bool, start: Any, stop: Any, *extra: Any, **props: Any):
    """Target field, any `extra` fields and the Start/Stop button shared by the four pages."""
    button, props["label"] = props.pop("button", "Start"), props.get("label", "Host")
    with Row(gap=2, align="end"):
        yield Input(target, key=key, on_submit=start, disabled=running, grow=True, **props)
        yield from extra
        if running:
            yield Button("Stop", icon="square", on_click=stop, variant="outline", key=f"{key}-stop")
        else:
            yield Button(button, icon="play", on_click=start, variant="primary", key=f"{key}-start")


def _status(error: str, title: str, running: bool, empty: tuple[str, str, str], waiting: str):
    """Error alert, or the empty / waiting placeholder when a page has no data yet. Yields nothing otherwise."""
    if error:
        yield Alert(title, error, tone="destructive", icon="circle-alert", key="error")
    elif running:
        with Row(gap=2, key="waiting"):
            yield Spinner()
            yield Text(waiting, muted=True)
    else:
        icon, heading, text = empty
        yield Empty(icon=icon, title=heading, description=text, key="empty")


# ---------------------------------------------------------------- pages


def ping_page(s: Icmp):
    yield PageHeader("Ping", description="Echo requests to one host, one per interval.")
    interval = Number(Icmp.ping_interval, min=0.2, max=10, step=0.1, label="Interval (s)", disabled=s.ping_running)
    yield _controls(s.ping_host, "ping-host", s.ping_running, Icmp.start_ping, Icmp.stop_ping, interval)
    if s.ping_error or not s.replies:
        empty = ("activity", "No replies yet", "Enter a host and press Start.")
        yield _status(s.ping_error, "Ping failed", s.ping_running, empty, "Waiting for the first reply...")
    if s.ping_stats:
        yield ping_results(s, s.ping_stats)


def ping_results(s: Icmp, st: Stats):
    with Grid(cols=4, gap=4):
        yield Card(Stat("Sent", st.sent))
        yield Card(Stat("Loss", f"{st.loss:.0f}%", tone="destructive" if st.loss else "success"))
        yield Card(Stat("Average", _ms(st.avg)))
        yield Card(Stat("Min / Max (ms)", "--" if st.min is None else f"{st.min:.1f} / {st.max:.1f}"))
    recent = s.replies[-CHART_POINTS:]
    with Card(title="Latency", description="Round-trip time in ms; gaps are timeouts."):
        yield LineChart({"RTT": [r.rtt for r in recent]}, labels=[r.seq for r in recent], aspect=4, label="Latency")
    rows = [
        {"seq": r.seq, "addr": r.addr or "*", "ttl": r.ttl or "", "rtt": _ms(r.rtt), "status": r.error or "ok"}
        for r in reversed(s.replies)
    ]
    columns = [
        TableColumn("seq", "Seq", width=80, align="right"),
        TableColumn("addr", "Address"),
        TableColumn("ttl", "TTL", width=80, align="right"),
        TableColumn("rtt", "RTT", align="right"),
        TableColumn("status", "Status", badge=_tone),
    ]
    with Card(title="Latest replies"):
        yield Table(tuple(rows), columns=columns)


def multi_page(s: Icmp):
    yield PageHeader("Multi-ping", description="Several hosts at once, one round per second.")
    yield _controls(s.multi_hosts, "multi-hosts", s.multi_running, Icmp.start_multi, Icmp.stop_multi, label="Hosts")
    yield Text("Separate hosts with commas or spaces.", size="sm", muted=True)
    if s.multi_error or not s.multi_rows:
        empty = ("radar", "Not monitoring", "List the hosts and press Start.")
        yield _status(s.multi_error, "Multi-ping failed", s.multi_running, empty, "Pinging...")
    else:
        rows = tuple(_stats_row(host, stats) for host, stats in s.multi_rows)
        yield Table(rows, columns=[TableColumn("name", "Host"), *STATS_COLUMNS], key="multi-table")


def trace_page(s: Icmp):
    yield PageHeader("Traceroute", description="The routers between you and a host, three probes per hop.")
    yield _controls(s.trace_host, "trace-host", s.trace_running, Icmp.start_trace, Icmp.stop_trace, button="Run")
    if s.trace_error or not s.hops:
        empty = ("route", "No route traced", "Enter a host and press Run.")
        yield _status(s.trace_error, "Traceroute failed", s.trace_running, empty, "Tracing the route...")
        return
    probes = ("   ".join("*" if r.rtt is None else _ms(r.rtt) for r in h.replies) for h in s.hops)
    rows = [
        {"ttl": h.ttl, "addr": h.addr or "*", "name": h.hostname or "", "times": times}
        for h, times in zip(s.hops, probes, strict=True)
    ]
    columns = [
        TableColumn("ttl", "Hop", width=70, align="right"),
        TableColumn("addr", "Address"),
        TableColumn("name", "Hostname"),
        TableColumn("times", "Probes"),
    ]
    yield Table(tuple(rows), columns=columns, key="trace-table")


def mtr_page(s: Icmp):
    yield PageHeader("MTR", description="Traceroute that keeps going: loss and latency per hop.")
    yield _controls(s.mtr_host, "mtr-host", s.mtr_running, Icmp.start_mtr, Icmp.stop_mtr)
    if s.mtr_error or not s.mtr_rows:
        empty = ("waypoints", "Not running", "Enter a host and press Start.")
        yield _status(s.mtr_error, "MTR failed", s.mtr_running, empty, "First pass...")
        return
    rows = tuple({"ttl": ttl, **_stats_row(name, stats)} for ttl, name, stats in s.mtr_rows)
    columns = [
        TableColumn("ttl", "Hop", width=70, align="right"),
        TableColumn("name", "Address"),
        *STATS_COLUMNS,
        TableColumn("stdev", "StDev", width=90, align="right"),
    ]
    yield Table(rows, columns=columns, key="mtr-table")


def shell(s: Icmp):
    with Row(gap=0, grow=True, align="stretch"):
        with Sidebar(title="icmpx", subtitle="ICMP tools", icon="radio-tower"):
            yield NavItem("Ping", icon="activity", to="ping", badge="live" if s.ping_running else None)
            yield NavItem("Multi-ping", icon="radar", to="multi", badge="live" if s.multi_running else None)
            yield NavItem("Traceroute", icon="route", to="trace", badge="..." if s.trace_running else None)
            yield NavItem("MTR", icon="waypoints", to="mtr", badge="live" if s.mtr_running else None)
            yield SidebarFooter(ThemeToggle())
        with Page():
            yield Outlet()


PAGES = {"ping": ping_page, "multi": multi_page, "trace": trace_page, "mtr": mtr_page}


def build_app(state: Icmp | None = None) -> App[Icmp]:
    return App(state or Icmp(), pages=PAGES, layout=shell, title="icmpx", on_close=Icmp.shutdown, size=(1200, 800))


def run() -> None:
    """Open the desktop app. ardor reads `--web` and its other flags from the command line by itself."""
    build_app().run()


if __name__ == "__main__":
    run()
