"""The four tool pages: ping, multi-ping, traceroute and MTR."""

from typing import Any, Literal

from ardor import (
    Alert,
    Button,
    Card,
    Empty,
    Field,
    Grid,
    Input,
    LineChart,
    Number,
    PageHeader,
    Row,
    Spinner,
    Stat,
    Table,
    TableColumn,
    Text,
)

from icmpx import Stats

from .state import Icmp

CHART_POINTS = 60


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
    probes = "one probe" if s.trace_probes == 1 else f"{s.trace_probes} probes"
    yield PageHeader("Traceroute", description=f"The routers between you and a host, {probes} per hop.")
    yield _controls(s.trace_host, "trace-host", s.trace_running, Icmp.start_trace, Icmp.stop_trace, button="Run")
    if s.trace_error or not s.hops:
        empty = ("route", "No route traced", "Enter a host and press Run.")
        yield _status(s.trace_error, "Traceroute failed", s.trace_running, empty, "Tracing the route...")
        return
    times = ("   ".join("*" if r.rtt is None else _ms(r.rtt) for r in h.replies) for h in s.hops)
    rows = [
        {"ttl": h.ttl, "addr": h.addr or "*", "name": h.hostname or "", "times": t}
        for h, t in zip(s.hops, times, strict=True)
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
