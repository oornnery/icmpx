"""The three tool pages (ping one or more hosts, traceroute, MTR): each holds its open sessions as tabs."""

from functools import partial
from typing import Any

from ardor import (
    Alert,
    BarChart,
    Button,
    Card,
    CardAction,
    Column,
    Empty,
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
    Workspace,
    WorkspaceTab,
    lazy,
)

from icmpx import Stats

from .jobs import MtrRow
from .state import TOOLS, Icmp, Session

MIN_INTERVAL = 0.2  # seconds between ping rounds, as in the terminal UI
CHART_ASPECT = 4  # width:height of the full-width charts
TIMES = (("last", "Last"), ("avg", "Avg"), ("best", "Best"), ("worst", "Worst"), ("stdev", "StDev"))


def _ms(value: float | None) -> str:
    return "--" if value is None else f"{value:.1f} ms"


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
    TableColumn("sent", "Sent", width=64, align="right"),
    TableColumn("loss", "Loss", width=64, align="right"),
    *(TableColumn(name, title, width=84, align="right") for name, title in TIMES),
]


DESCRIPTIONS = {
    "ping": "Echo requests to every host at once, one round per interval.",
    "trace": "The routers between you and a host.",
    "mtr": "Traceroute that keeps going: loss and latency per hop.",
}


def _tool_page(s: Icmp, tool: str):
    title, icon, _ = TOOLS[tool]
    with PageHeader(title, description=DESCRIPTIONS[tool]):
        yield Button(f"New {title}", icon="plus", on_click=Icmp.open, value=tool, variant="outline", key=f"new-{tool}")
    sessions = [x for x in s.sessions if x.tool == tool]
    tabs = [WorkspaceTab(str(x.id), x.started or "New", icon=icon, dirty=x.running) for x in sessions]
    yield Workspace(
        s.tabs(tool),
        *(lazy(_doc, s, x, key=str(x.id)) for x in sessions),
        tabs=tabs,
        on_change=Icmp.set_tabs,
        empty=f"No {title} open. Press New {title}.",
        variant="flush",
        key=f"{tool}-tabs",
        grow=True,
    )


def _doc(s: Icmp, x: Session):
    with Column(gap=4):
        yield VIEWS[x.tool](s, x)


def ping_page(s: Icmp):
    yield from _tool_page(s, "ping")


def trace_page(s: Icmp):
    yield from _tool_page(s, "trace")


def mtr_page(s: Icmp):
    yield from _tool_page(s, "mtr")


def _controls(x: Session, *extra: Any, label: str = "Host", button: str = "Start"):
    """Target field, any `extra` fields, the Start/Stop button and Export, shared by the three tools."""
    with Row(gap=2, align="end"):
        start, stop = (
            partial(Icmp.start, sid=x.id),
            partial(Icmp.stop, sid=x.id),
        )  # this tab's session, not the focused one
        yield Input(x.target, label=label, key=f"target-{x.id}", on_submit=start, disabled=x.running, grow=True)
        yield from extra
        if x.running:
            yield Button("Stop", icon="square", on_click=stop, variant="outline", key=f"stop-{x.id}")
        else:
            yield Button(button, icon="play", on_click=start, variant="primary", key=f"start-{x.id}")
        export = partial(Icmp.export_csv, sid=x.id)
        yield Button("Export CSV", icon="download", on_click=export, variant="outline", disabled=not x.rows)


def _status(x: Session, empty: tuple[str, str, str], waiting: str):
    """Error alert, or the empty / waiting placeholder when a session has no data yet. Yields nothing otherwise."""
    if x.error:
        yield Alert(f"{x.title} failed", x.error, tone="destructive", icon="circle-alert", key="error")
    elif x.running:
        with Row(gap=2, key="waiting"):
            yield Spinner()
            yield Text(waiting, muted=True)
    else:
        icon, heading, text = empty
        yield Empty(icon=icon, title=heading, description=text, key="empty")


def _chart_card(x: Session, title: str, description: str, chart: Any):
    with Card(title=title, description=description):
        save = Button(
            icon="image-down", on_click=partial(Icmp.save_chart, sid=x.id), variant="ghost", tooltip="Save chart as PNG"
        )
        yield CardAction(save)
        yield chart


def ping_view(s: Icmp, x: Session):
    interval = Number(
        x.interval,
        min=MIN_INTERVAL,
        max=10,
        step=0.1,
        label="Interval (s)",
        disabled=x.running,
        on_change=partial(Icmp.set_interval, sid=x.id),
        key=f"interval-{x.id}",
    )
    yield _controls(x, interval, label="Hosts")
    yield Text("Separate hosts with spaces or commas.", size="sm", muted=True)
    if x.error or not x.rows:
        yield _status(x, ("activity", "No replies yet", "Enter one or more hosts and press Start."), "Pinging...")
    if x.rows:
        yield _ping_cards(x.rows)
        yield _ping_chart(s, x)
        rows = tuple({**_stats_row(host, st), "addr": addr or "cannot resolve"} for host, addr, st in x.rows)
        columns = [TableColumn("name", "Host"), TableColumn("addr", "Address"), *STATS_COLUMNS]
        yield Table(rows, columns=columns, key=f"table-{x.id}")


def _ping_cards(rows: tuple[tuple[str, str, Stats], ...]):
    """Totals for the run; the fastest and slowest host by average, or one host's own average and range."""
    sent, received = sum(st.sent for _, _, st in rows), sum(st.received for _, _, st in rows)
    loss = 100 * (sent - received) / sent if sent else 0.0
    answered = sorted((st.avg, host) for host, _, st in rows if st.avg is not None)
    with Grid(cols=4, gap=4):
        yield Card(Stat("Received", f"{received} / {sent}", delta=f"{len(rows)} hosts" if len(rows) > 1 else None))
        yield Card(Stat("Loss", f"{loss:.0f}%", tone="destructive" if loss else "success"))
        if len(rows) == 1:
            st = rows[0][2]
            yield Card(Stat("Average", _ms(st.avg)))
            yield Card(Stat("Min / Max (ms)", "--" if st.min is None else f"{st.min:.1f} / {st.max:.1f}"))
        else:
            yield _host_stat("Fastest", answered[0] if answered else None)
            yield _host_stat("Slowest", answered[-1] if answered else None)


def _host_stat(label: str, pick: tuple[float, str] | None) -> Card:
    return Card(Stat(label, "--") if pick is None else Stat(label, _ms(pick[0]), delta=pick[1]))


def _ping_chart(s: Icmp, x: Session):
    # ardor's LineChart refuses None, so a lost probe is drawn at the timeout: its RTT was at least that
    lost = s.timeout * 1000
    series = {
        host: [lost if rtt is None else rtt for rtt in column]
        for (host, addr, _), column in zip(x.rows, zip(*x.history, strict=True), strict=True)
        if addr is not None  # an unresolved host was never probed
    }
    last = max(st.sent for _, _, st in x.rows)
    labels = range(last - len(x.history) + 1, last + 1)
    chart = LineChart(
        series, labels=labels, legend=len(series) > 1, aspect=CHART_ASPECT, label="Latency", key=f"chart-{x.id}"
    )
    values = [v for line in series.values() for v in line]
    # shortcut: the installed ardor draws no value axis; drop the range once a release has `y_axis`
    scale = f"Round-trip time, {min(values):.1f} to {max(values):.1f} ms; a lost probe is drawn at the timeout."
    yield _chart_card(x, "Latency", scale, chart)


def trace_view(_s: Icmp, x: Session):
    yield _controls(x, button="Run")
    if x.error or not x.rows:
        yield _status(x, ("route", "No route traced", "Enter a host and press Run."), "Tracing the route...")
        return
    times = ("   ".join("*" if r.rtt is None else _ms(r.rtt) for r in h.replies) for h in x.rows)
    rows = [
        {"ttl": h.ttl, "addr": h.addr or "*", "name": h.hostname or "", "times": t}
        for h, t in zip(x.rows, times, strict=True)
    ]
    columns = [
        TableColumn("ttl", "Hop", width=70, align="right"),
        TableColumn("addr", "Address"),
        TableColumn("name", "Hostname"),
        TableColumn("times", "Probes"),
    ]
    yield Table(tuple(rows), columns=columns, key=f"table-{x.id}")


def mtr_view(_s: Icmp, x: Session):
    yield _controls(x)
    if x.error or not x.rows:
        yield _status(x, ("waypoints", "Not running", "Enter a host and press Start."), "First pass...")
        return
    yield _mtr_cards(x)
    bars = BarChart([(ttl, st.avg or 0) for ttl, _, _, st in x.rows], aspect=CHART_ASPECT, key=f"chart-{x.id}")
    yield _chart_card(x, "Average latency per hop", "In ms; a hop that never answered has no bar.", bars)
    rows = tuple({"ttl": ttl, **_stats_row(addr, st), "host": host} for ttl, addr, host, st in x.rows)
    columns = [
        TableColumn("ttl", "Hop", width=56, align="right"),
        TableColumn("name", "Address"),
        TableColumn("host", "Hostname"),
        *STATS_COLUMNS,
    ]
    yield Table(rows, columns=columns, hidden=("last",), key=f"table-{x.id}")  # room for the address and hostname


def worst_loss(rows: tuple[MtrRow, ...]) -> tuple[float, int | None]:
    """The highest loss among hops that answer at all (silent ones are 100%) and its hop: the shallowest on a tie,
    None when nothing was lost."""
    loss, ttl = max(((st.loss, -ttl) for ttl, addr, _, st in rows if addr != "*"), default=(0.0, 0))
    return loss, -ttl if loss else None


def _mtr_cards(x: Session):
    """Hops, whether the target answered, the lossiest hop that answers at all (silent ones are 100%), target avg."""
    *_, (_, last_addr, _, last) = x.rows
    reached = last_addr == x.addr
    loss, worst = worst_loss(x.rows)
    answering = any(addr != "*" for _, addr, _, _ in x.rows)
    with Grid(cols=4, gap=4):
        yield Card(Stat("Hops", len(x.rows)))
        yield Card(
            Stat("Destination", "Reached" if reached else "Not reached", dot="success" if reached else "warning")
        )
        hop = f"hop {worst}" if worst is not None else None
        yield Card(
            Stat(
                "Worst loss",
                f"{loss:.0f}%" if answering else "--",
                delta=hop,
                tone="destructive" if loss else None,
            )
        )
        yield Card(Stat("End-to-end avg", _ms(last.avg if reached else None)))


VIEWS = {"ping": ping_view, "trace": trace_view, "mtr": mtr_view}
