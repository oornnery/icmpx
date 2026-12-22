"""One tab: the request bar (tool, target, options, Start), a one-line status strip and the results sized to the
window: chart and table for ping and MTR, the hop table for traceroute."""

from functools import partial
from typing import Any

from ardor import (
    Alert,
    Badge,
    BarChart,
    Button,
    Column,
    DropdownMenu,
    Empty,
    Input,
    Kbd,
    LineChart,
    MenuItem,
    MenuSeparator,
    Number,
    Popover,
    Row,
    Spinner,
    Switch,
    Table,
    TableColumn,
    Text,
    ToggleGroup,
)

from icmpx import Stats

from .jobs import MtrRow
from .state import CHARTS, OPTIONS, RANGES, TOOLS, Icmp, Session, totals

CHART_ASPECT = 5  # width:height of the charts: the table below keeps most of the height
ROW_HEIGHT = 32
QUICK = ("1.1.1.1", "8.8.8.8")  # one-click targets of an empty tab
TIMES = (("last", "Last"), ("avg", "Avg"), ("best", "Best"), ("worst", "Worst"), ("stdev", "StDev"))
HINTS = {
    "ping": ("Ping one or more hosts", "Every host at once, one round per interval. Separate hosts with spaces."),
    "trace": ("Trace the route to a host", "Each router on the way and its round-trip times."),
    "mtr": ("Watch every hop of a route", "A traceroute that keeps going: loss and latency per hop."),
}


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


# names and addresses share the space left, never below what they need to be read: then the table scrolls sideways
ADDRESS_WIDTH = "minmax(8rem, 1fr)"
HOST_WIDTH = "minmax(10rem, 2fr)"
PROBE_REM = 4.5  # one "123.4 ms" of a traceroute hop
STATS_COLUMNS = [
    TableColumn("sent", "Sent", width=64, align="right"),
    TableColumn("loss", "Loss", width=64, align="right"),
    *(TableColumn(name, title, width=84, align="right") for name, title in TIMES),
]


def tab_view(x: Session):
    with Column(gap=3, height="100%"):  # the tab's full height, so the table can take what is left
        yield request_bar(x)
        if x.began:
            yield status_strip(x)
        if x.error:
            yield Alert(f"{x.title} failed", x.error, tone="destructive", icon="circle-alert", key="error")
        if x.rows:
            yield RESULTS[x.tool](x)
        elif x.running:
            with Row(gap=2, key="waiting"):
                yield Spinner()
                yield Text("Waiting for the first answers...", muted=True)
        elif not x.error:
            yield empty(x)


def request_bar(x: Session):
    """Tool (while no run is on screen), target, options, the one primary button and the secondary actions.

    A narrow pane gets it in two rows, the target first and full width (`.request-bar` in app.py)."""
    start, stop = partial(Icmp.start, sid=x.id), partial(Icmp.stop, sid=x.id)  # this tab's session
    with Row(gap=2, align="center", cls="request-bar"):
        yield ToggleGroup(
            x.tool,
            [(tool, title, icon) for tool, (title, icon, _) in TOOLS.items()],
            required=True,
            disabled=not x.fresh,
            on_change=partial(Icmp.set_tool, sid=x.id),
            key=f"tool-{x.id}",
        )
        placeholder = "Hosts, separated by spaces" if x.tool == "ping" else "Host name or address"
        yield Input(
            x.target,
            placeholder=placeholder,
            on_submit=start,
            disabled=x.running,
            grow=True,
            cls="target",
            key=f"target-{x.id}",
        )
        yield options(x)
        if x.running:
            yield Button("Stop", icon="square", on_click=stop, variant="outline", cls="run", key=f"stop-{x.id}")
        else:
            yield Button("Start", icon="play", on_click=start, variant="primary", cls="run", key=f"start-{x.id}")
        yield DropdownMenu(
            trigger_icon="ellipsis", variant="ghost", items=actions(x), cls="more", key=f"actions-{x.id}"
        )


def actions(x: Session) -> list[MenuItem | MenuSeparator]:
    nothing = not x.rows
    return [
        MenuItem("Export results as CSV", partial(Icmp.export_csv, sid=x.id), icon="download", disabled=nothing),
        MenuItem(
            "Save chart as PNG",
            partial(Icmp.save_chart, sid=x.id),
            icon="image-down",
            disabled=nothing or x.tool not in CHARTS,
        ),
        MenuItem("Save window as PNG", Icmp.save_page, icon="camera"),
        MenuSeparator(),
        MenuItem("Save target", partial(Icmp.save_current, sid=x.id), icon="star"),
        MenuItem("Clear results", partial(Icmp.clear, sid=x.id), icon="eraser", disabled=nothing and not x.error),
    ]


# per tool: (option, label, step) in the popover; the option's range is its setting's
FIELDS = {
    "ping": (("interval", "Interval (s)", 0.1), ("timeout", "Timeout (s)", 0.1), ("size", "Payload (bytes)", 1)),
    "trace": (
        ("max_hops", "Max hops", 1),
        ("probes", "Probes per hop", 1),
        ("timeout", "Timeout (s)", 0.1),
        ("size", "Payload (bytes)", 1),
    ),
    "mtr": (("max_hops", "Max hops", 1), ("timeout", "Timeout (s)", 0.1), ("size", "Payload (bytes)", 1)),
}


def options(x: Session) -> Popover:
    """The tab's own probe options, started from the settings; the trigger says the one that matters most."""
    fields: list[Any] = []
    for name, label, step in FIELDS[x.tool]:
        low, high = RANGES[OPTIONS[name]]
        change = partial(Icmp.set_option, sid=x.id, name=name)
        value = getattr(x, name)
        fields.append(
            Number(
                value,
                min=low,
                max=high,
                step=step,
                label=label,
                on_change=change,
                disabled=x.running,
                key=f"{name}-{x.id}",
            )
        )
    if x.tool != "ping":
        change = partial(Icmp.set_option, sid=x.id, name="resolve")
        fields.append(
            Switch(x.resolve, "Resolve hostnames", on_change=change, disabled=x.running, key=f"resolve-{x.id}")
        )
    summary = f"Every {x.interval:g} s" if x.tool == "ping" else f"{x.max_hops} hops"
    return Popover(
        Column(*fields, gap=3),
        trigger_text=summary,
        trigger_icon="sliders-horizontal",
        variant="ghost",
        align="end",
        key=f"options-{x.id}",
    )


def _pair(label: str, value: Any) -> Row:
    return Row(Text(label, muted=True, size="sm"), Text(str(value), size="sm", weight="medium"), gap=1)


def _elapsed(seconds: float) -> str:
    minutes, secs = divmod(int(seconds), 60)
    return f"{minutes}:{secs:02d}"


def status_strip(x: Session):
    """State and the run's figures on one line: what the four big cards used to say."""
    state, tone = ("Running", "success") if x.running else ("Failed", "destructive") if x.error else ("Done", "default")
    with Row(gap=4, align="center", wrap=True, cls="strip", key="strip"):
        yield Badge(state, tone=tone, dot=tone != "default", key="state")
        yield from FIGURES[x.tool](x)
        yield _pair("Elapsed", _elapsed(x.elapsed))


def _ping_figures(x: Session):
    sent, received, avg = totals(x.rows)
    loss = 100 * (sent - received) / sent if sent else 0.0
    best = min((st.min for _, _, st in x.rows if st.min is not None), default=None)
    worst = max((st.max for _, _, st in x.rows if st.max is not None), default=None)
    yield _pair("Sent", sent)
    yield _pair("Received", received)
    yield _pair("Loss", f"{loss:.0f}%")
    yield _pair("Avg", _ms(avg))
    yield _pair("Min", _ms(best))
    yield _pair("Max", _ms(worst))


def _trace_figures(x: Session):
    yield _pair("Hops", len(x.rows))


def worst_loss(rows: tuple[MtrRow, ...]) -> tuple[float, int | None]:
    """The highest loss among hops that answer at all (silent ones are 100%) and its hop: the shallowest on a tie,
    None when nothing was lost."""
    loss, ttl = max(((st.loss, -ttl) for ttl, addr, _, st in rows if addr != "*"), default=(0.0, 0))
    return loss, -ttl if loss else None


def _mtr_figures(x: Session):
    last = x.rows[-1] if x.rows else None  # none before the first answer, or when the run failed
    reached = last is not None and last[1] == x.addr
    loss, worst = worst_loss(x.rows)
    answering = any(addr != "*" for _, addr, _, _ in x.rows)
    yield _pair("Hops", len(x.rows))
    yield _pair("Destination", "reached" if reached else "not reached")
    yield _pair(
        "Worst loss", (f"{loss:.0f}%" + (f" at hop {worst}" if worst is not None else "")) if answering else "--"
    )
    yield _pair("End-to-end avg", _ms(last[3].avg if last is not None and reached else None))


FIGURES = {"ping": _ping_figures, "trace": _trace_figures, "mtr": _mtr_figures}


def empty(x: Session):
    """What a fresh tab offers: a few targets to try at once and the keys that matter."""
    title, text = HINTS[x.tool]
    icon = TOOLS[x.tool][1]
    targets = (*QUICK, " ".join(QUICK)) if x.tool == "ping" else QUICK
    with Empty(icon=icon, title=title, description=text, key="empty"), Column(gap=4, align="center"):
        with Row(gap=2, wrap=True, justify="center"):
            for target in targets:
                quick = partial(Icmp.quick, sid=x.id)
                yield Button(target, on_click=quick, value=target, variant="outline", size="sm", key=f"quick-{target}")
        with Row(gap=4, wrap=True, justify="center", cls="hints"):
            for keys, what in (("Enter", "start"), ("S", "start or stop"), ("N", "new tab"), ("Ctrl+K", "commands")):
                yield Row(Kbd(keys), Text(what, muted=True, size="sm"), gap=1)


def ping_results(x: Session):
    # a lost probe is None: the line breaks there; an unresolved host was never probed and has no line
    series = {
        host: list(column)
        for (host, addr, _), column in zip(x.rows, zip(*x.history, strict=True), strict=True)
        if addr is not None
    }
    last = max(st.sent for _, _, st in x.rows)
    labels = range(last - len(x.history) + 1, last + 1)
    yield LineChart(
        series, labels=labels, legend=len(series) > 1, aspect=CHART_ASPECT, label="Latency (ms)", key=f"chart-{x.id}"
    )
    rows = tuple({**_stats_row(host, st), "addr": addr or "cannot resolve"} for host, addr, st in x.rows)
    columns = [
        TableColumn("name", "Host", width=ADDRESS_WIDTH),
        TableColumn("addr", "Address", width=ADDRESS_WIDTH),
        *STATS_COLUMNS,
    ]
    yield Table(rows, columns=columns, row_height=ROW_HEIGHT, grow=True, key=f"table-{x.id}")


def trace_results(x: Session):
    times = ("   ".join("*" if r.rtt is None else _ms(r.rtt) for r in h.replies) for h in x.rows)
    rows = [
        {"ttl": h.ttl, "addr": h.addr or "*", "name": h.hostname or "", "times": t}
        for h, t in zip(x.rows, times, strict=True)
    ]
    probes = max(len(h.replies) for h in x.rows)
    columns = [
        TableColumn("ttl", "Hop", width=70, align="right"),
        TableColumn("addr", "Address", width=ADDRESS_WIDTH),
        TableColumn("name", "Hostname", width=HOST_WIDTH),
        TableColumn("times", "Probes", width=f"minmax({probes * PROBE_REM + 1.5}rem, 1fr)"),
    ]
    yield Table(tuple(rows), columns=columns, row_height=ROW_HEIGHT, grow=True, key=f"table-{x.id}")


def mtr_results(x: Session):
    # a hop that never answered has no average: no bar
    bars = [(ttl, st.avg) for ttl, _, _, st in x.rows]
    yield BarChart(bars, aspect=CHART_ASPECT, label="Average per hop (ms)", key=f"chart-{x.id}")
    rows = tuple({"ttl": ttl, **_stats_row(addr, st), "host": host} for ttl, addr, host, st in x.rows)
    columns = [
        TableColumn("ttl", "Hop", width=56, align="right"),
        TableColumn("name", "Address", width=ADDRESS_WIDTH),
        TableColumn("host", "Hostname", width=HOST_WIDTH),
        *STATS_COLUMNS,
    ]
    # Last hidden: room for the address and the hostname
    yield Table(rows, columns=columns, hidden=("last",), row_height=ROW_HEIGHT, grow=True, key=f"table-{x.id}")


RESULTS = {"ping": ping_results, "trace": trace_results, "mtr": mtr_results}
