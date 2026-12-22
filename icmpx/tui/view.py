"""The view: one page per tab, with its table, its chart and the bar of buttons under it."""

from __future__ import annotations

import math
import time
from functools import partial
from typing import TYPE_CHECKING, Any

from tuitela import (
    BarChart,
    Button,
    Col,
    Footer,
    Input,
    LineChart,
    Panel,
    Row,
    Spinner,
    Table,
    Tabs,
    Text,
    fx,
    look,
    render,
)

from . import report
from .settings import open_settings
from .state import TABS, State, Tool
from .update import STARTS, set_tab, stop

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from tuitela import Field

    from icmpx._models import Hop, Reply, Stats

Rows = tuple[tuple[str, ...], ...]
Sheet = tuple[tuple[str, ...], Rows, str]  # columns, rows and the summary line: the page and the report share it
STATS_COLUMNS = ("loss", "sent", "last", "avg", "best", "worst", "stdev")
CHART_HEIGHT = 8  # rows of the ping latency chart
LINE_COLORS = ("$primary", "$success", "$warning", "$error", "$secondary")  # one per multi-ping host, in turn
BARS_WIDTH = 30  # columns of the average-latency bars beside the MTR table
REPORT_SIZE = (120, 36)  # columns and rows of the SVG of a report


def _ms(value: float | None) -> str:
    return "-" if value is None else f"{value:.2f}"


def _stats_cells(s: Stats) -> tuple[str, ...]:
    return f"{s.loss:.0f}%", str(s.sent), _ms(s.last), _ms(s.avg), _ms(s.min), _ms(s.max), _ms(s.stdev)


def _reply_row(r: Reply) -> tuple[str, ...]:
    return str(r.seq), r.addr or "-", "-" if r.ttl is None else str(r.ttl), _ms(r.rtt), "ok" if r.ok else str(r.error)


def _hop_row(h: Hop) -> tuple[str, ...]:
    times = "  ".join("*" if r.rtt is None else f"{r.rtt:.2f}" for r in h.replies)
    return str(h.ttl), h.addr or "*", h.hostname or "", times


def latency(replies: tuple[Reply, ...]) -> list[float]:
    """The chart's values: rtt in ms, NaN for a lost probe (a gap in the line)."""
    return [math.nan if r.rtt is None else r.rtt for r in replies]


# ------------------------------------------------------------ what each tab shows: columns, rows, summary


def ping_sheet(m: State) -> Sheet:
    rows = tuple(_reply_row(r) for r in reversed(m.ping.replies))
    return ("seq", "addr", "ttl", "rtt ms", "status"), rows, str(m.ping.tally.stats)


def multi_sheet(m: State) -> Sheet:
    rows = tuple((host, t.addr or "-", *_stats_cells(t.stats)) for host, t in m.multi.tallies)
    return ("host", "addr", *STATS_COLUMNS), rows, _multi_summary(m)


def _multi_summary(m: State) -> str:
    """All hosts together, then the fastest and the slowest by average."""
    tallies = m.multi.tallies
    sent = sum(t.stats.sent for _, t in tallies)
    received = sum(t.stats.received for _, t in tallies)
    text = f"{len(tallies)} hosts"
    if not sent:
        return text
    text += f" · {received}/{sent} received, {100 * (sent - received) / sent:.0f}% loss"
    timed = sorted((t.stats.avg, host) for host, t in tallies if t.stats.avg is not None)
    if timed:
        text += f" · fastest {timed[0][1]} {timed[0][0]:.2f} ms · slowest {timed[-1][1]} {timed[-1][0]:.2f} ms"
    return text


def trace_sheet(m: State) -> Sheet:
    hops = m.trace.hops
    return ("ttl", "addr", "hostname", "rtt ms"), tuple(_hop_row(h) for h in hops), f"{len(hops)} hops"


def mtr_sheet(m: State) -> Sheet:
    rows = tuple((str(ttl), t.addr or "???", *_stats_cells(t.stats)) for ttl, t in enumerate(m.mtr.hops, 1))
    rounds = max((t.stats.sent for t in m.mtr.hops), default=0)
    return ("hop", "addr", *STATS_COLUMNS), rows, f"round {rounds}" if rows else ""


SHEETS: dict[str, Callable[[State], Sheet]] = {
    "ping": ping_sheet,
    "multi": multi_sheet,
    "trace": trace_sheet,
    "mtr": mtr_sheet,
}
EMPTY = {"multi": "hosts separated by spaces or commas"}


# ------------------------------------------------------------ actions that need the view


def save_report(m: State) -> Any:
    """Write the open tab's last run as text and as an SVG of the screen, in the background."""
    tool = m.tool
    columns, rows, summary = SHEETS[m.name](m)
    body = report.text(TABS[m.tab], tool.target, (tool.started, tool.ended or time.time()), summary, columns, rows)
    frame = render(Col(*view(m)), *REPORT_SIZE)
    base = report.name(m.name, tool.target, tool.started)
    return m, fx.work(partial(report.write, base, body, frame), name="report", on_done=saved)


def saved(m: State, paths: tuple[str, str]) -> Any:
    return m, fx.toast(" and ".join(paths), "success", "Report saved")


def pick_theme(m: State) -> Any:
    return m, fx.pick_theme()


# ------------------------------------------------------------ pages


def _controls(field: Field, label: str, tool: Tool, tab: str, *extra: Any) -> Row:
    start = STARTS[tab]
    toggle = (
        Button("Stop", on_click=partial(stop, tab=tab), variant="error", key=f"{tab}-stop")
        if tool.running
        else Button("Start", on_click=start, variant="primary", key=f"{tab}-start")
    )
    return Row(Input(field, label=label, on_submit=start, grow=1), *extra, toggle, gap=1, align="center")


def _table(m: State, chart: Any = None) -> Panel | Row:
    columns, rows, _ = SHEETS[m.name](m)
    table = Panel(
        Table(rows, columns=columns, empty=EMPTY.get(m.name, "press Start or enter"), key=f"{m.name}-table"), grow=1
    )
    return table if chart is None else Row(table, Panel(chart, title="avg ms", width=BARS_WIDTH))


def _bars(pairs: Iterator[tuple[str, float | None]]) -> BarChart:
    return BarChart([(label, avg) for label, avg in pairs if avg is not None])


def _status(m: State) -> Row:
    tool = m.tool
    return Row(
        Spinner() if tool.running else Text(""),
        Text(SHEETS[m.name](m)[2], style="$muted", grow=1),
        Text(tool.error, style="$error") if tool.error else Text(""),
        Button("Save report", on_click=save_report, key="report") if m.finished else Text(""),
        gap=1,
        align="center",
    )


def ping_page(m: State) -> Iterator[Any]:
    p = m.ping
    yield _controls(p.host, "host", p, "ping", Input(p.interval, label="interval", on_submit=STARTS["ping"], width=14))
    yield Panel(LineChart([latency(p.replies)], minimum=0), title="rtt ms", height=CHART_HEIGHT + 2)
    yield _table(m)


def multi_page(m: State) -> Iterator[Any]:
    p = m.multi
    yield _controls(p.hosts, "hosts", p, "multi")
    colors = [LINE_COLORS[i % len(LINE_COLORS)] for i in range(len(p.history))]
    lines = LineChart([latency(replies) for replies in p.history] or [[]], colors=colors or LINE_COLORS, minimum=0)
    legend = Row(*(Text(f"━ {host}", style=color) for (host, _), color in zip(p.tallies, colors, strict=True)), gap=2)
    yield Panel(lines, legend, title="rtt ms", height=CHART_HEIGHT + 3)
    yield _table(m)


def trace_page(m: State) -> Iterator[Any]:
    p = m.trace
    yield _controls(p.host, "host", p, "trace")
    yield _table(m)


def mtr_page(m: State) -> Iterator[Any]:
    p = m.mtr
    yield _controls(p.host, "host", p, "mtr")
    yield _table(m, _bars((f"{ttl} {t.addr or '???'}", t.stats.avg) for ttl, t in enumerate(p.hops, 1)))


PAGES = {"ping": ping_page, "multi": multi_page, "trace": trace_page, "mtr": mtr_page}


def _body(m: State) -> Iterator[Any]:
    yield from PAGES[m.name](m)
    yield _status(m)


def view(m: State) -> Iterator[Any]:
    yield Tabs(TABS, m.tab, on_change=set_tab, body=_body(m), grow=1)
    keys = (
        ("ctrl+r", "stop" if m.running else "start"),
        ("ctrl+p", "commands"),
        ("ctrl+t", "theme"),
        ("f2", "settings"),
        ("?", "help"),
        ("q", "quit"),
    )
    yield Row(
        Footer(keys, grow=1),  # the keys worth a glance; f1 and the palette list every one
        Button("Settings", on_click=open_settings, key="settings"),
        Button(f"Theme: {look.theme.name}", on_click=pick_theme, key="theme"),
        gap=1,
    )
