"""The view: the tabs, the open session's page (inputs, chart, table, status) and the footer."""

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
    render,
)

from . import report
from .state import MAX_LABEL, TOOLS, Mtr, Ping, Session, State, Trace
from .update import STARTS, close_tab, set_tab, stop

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from icmpx._models import Hop, Reply, Stats

Rows = tuple[tuple[str, ...], ...]
Sheet = tuple[tuple[str, ...], Rows, str]  # columns, rows and the summary line: the page and the report share it
STATS_COLUMNS = ("loss", "sent", "last", "avg", "best", "worst", "stdev")
CHART_HEIGHT = 8  # rows of the ping latency chart
MTR_CHART_HEIGHT = 5  # rows of the MTR target chart: the hop table needs the room
LINE_COLORS = ("$primary", "$success", "$warning", "$error", "$secondary")  # one per pinged host, in turn
BARS_WIDTH = 22  # columns of the average-latency bars beside the MTR table
HOSTNAME_WIDTH = 20  # longer MTR hostnames are cut: the whole hop row fits in 110 columns
REPORT_SIZE = (120, 36)  # columns and rows of the SVG of a report
# shortcut: tab labels shrink to share a 110-column screen; tuitela's Tabs clip at the edge rather than scroll,
# so a narrower terminal can hide the last tabs (alt+1..9 still reach them)
TABS_ROOM = 108
TAB_CHROME = 6  # columns a tab adds to its label: padding, its close mark and the gap
MIN_LABEL = 6


def _ms(value: float | None) -> str:
    return "-" if value is None else f"{value:.2f}"


def _stats_cells(s: Stats) -> tuple[str, ...]:
    return f"{s.loss:.0f}%", str(s.sent), _ms(s.last), _ms(s.avg), _ms(s.min), _ms(s.max), _ms(s.stdev)


def _hop_row(h: Hop) -> tuple[str, ...]:
    times = "  ".join("*" if r.rtt is None else f"{r.rtt:.2f}" for r in h.replies)
    return str(h.ttl), h.addr or "*", h.hostname or "", times


def latency(replies: tuple[Reply, ...]) -> list[float]:
    """The chart's values: rtt in ms, NaN for a lost probe (a gap in the line)."""
    return [math.nan if r.rtt is None else r.rtt for r in replies]


# ------------------------------------------------------------ what each tab shows: columns, rows, summary


def ping_sheet(s: Ping) -> Sheet:
    rows = tuple((host, t.addr or "-", *_stats_cells(t.stats)) for host, t in s.tallies)
    return ("host", "addr", *STATS_COLUMNS), rows, _ping_summary(s)


def _ping_summary(s: Ping) -> str:
    """All hosts together, then the fastest and the slowest by average; one host reads as plain ping."""
    tallies = s.tallies
    if len(tallies) <= 1:
        return str(tallies[0][1].stats) if tallies else ""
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


def trace_sheet(s: Trace) -> Sheet:
    hops = s.hops
    summary = f"{len(hops)} hops" if s.started else ""
    return ("ttl", "addr", "hostname", "rtt ms"), tuple(_hop_row(h) for h in hops), summary


def mtr_sheet(s: Mtr) -> Sheet:
    rows = tuple((str(ttl), t.addr or "???", t.name, *_stats_cells(t.stats)) for ttl, t in enumerate(s.hops, 1))
    return ("hop", "addr", "hostname", *STATS_COLUMNS), rows, _mtr_summary(s)


def _mtr_summary(s: Mtr) -> str:
    """The round, whether the target answered, the answering hop that loses most, and the target's average."""
    if not s.hops:
        return ""
    text = f"round {max(t.stats.sent for t in s.hops)} · {len(s.hops)} hops · target "
    text += "reached" if s.end else "not reached"
    loss, ttl = max(((t.stats.loss, -ttl) for ttl, t in enumerate(s.hops, 1) if t.addr), default=(0.0, 0))
    if loss:
        text += f" · worst loss hop {-ttl} {loss:.0f}%"
    avg = s.hops[s.end - 1].stats.avg if s.end else None
    return text if avg is None else f"{text} · end-to-end avg {avg:.2f} ms"


SHEETS: dict[str, Callable[[Any], Sheet]] = {"ping": ping_sheet, "trace": trace_sheet, "mtr": mtr_sheet}
EMPTY = {"ping": "hosts separated by spaces or commas"}


def sheet(s: Session) -> Sheet:
    return SHEETS[s.kind](s)


# ------------------------------------------------------------ actions that need the view


def save_report(m: State) -> Any:
    """Write the open tab's last run as text, its table as CSV and an SVG of the screen, in the background."""
    s = m.tool
    columns, rows, summary = sheet(s)
    body = report.text(TOOLS[s.kind], s.target, (s.started, s.ended or time.time()), summary, columns, rows)
    frame = render(Col(*view(m)), *REPORT_SIZE)
    base = report.name(s.kind, s.target, s.started)
    return m, fx.work(partial(report.write, base, body, (columns, *rows), frame), name="report", on_done=saved)


def saved(m: State, paths: tuple[str, ...]) -> Any:
    return m, fx.toast(", ".join(paths), "success", "Report saved")


# ------------------------------------------------------------ pages


def _controls(s: Session, label: str, *extra: Any) -> Row:
    start = STARTS[s.kind]
    toggle = (
        Button("Stop", on_click=partial(stop, sid=s.id), variant="error", key=f"stop-{s.id}")
        if s.running
        else Button("Start", on_click=start, variant="primary", key=f"start-{s.id}")
    )
    return Row(Input(s.host, label=label, on_submit=start, grow=1), *extra, toggle, gap=1, align="center")


def _table(s: Session, chart: Any = None, **options: Any) -> Panel | Row:
    columns, rows, _ = sheet(s)
    empty = EMPTY.get(s.kind, "press Start or enter")
    # keyed by the session: a sorted column must not reach the table of another tab
    table = Panel(Table(rows, columns=columns, empty=empty, key=f"table-{s.id}", **options), grow=1)
    return table if chart is None else Row(table, Panel(chart, title="avg ms", width=BARS_WIDTH))


def _bars(pairs: Iterator[tuple[str, float | None]]) -> BarChart:
    return BarChart([(label, round(avg, 2)) for label, avg in pairs if avg is not None])


def _status(m: State) -> Row:
    s = m.tool
    return Row(
        Spinner() if s.running else Text(""),
        Text(sheet(s)[2], style="$muted", grow=1, wrap=False),  # one line: a second row moves the page
        Text(s.error, style="$error", wrap=False) if s.error else Text(""),
        Button("Save report", on_click=save_report, key="report") if m.finished else Text(""),
        gap=1,
        align="center",
    )


def ping_page(s: Ping) -> Iterator[Any]:
    yield _controls(s, "hosts", Input(s.interval, label="interval", on_submit=STARTS["ping"], width=14))
    colors = [LINE_COLORS[i % len(LINE_COLORS)] for i in range(len(s.history))]
    lines = LineChart([latency(replies) for replies in s.history] or [[]], colors=colors or LINE_COLORS, minimum=0)
    legend = Row(*(Text(f"━ {host}", style=color) for (host, _), color in zip(s.tallies, colors, strict=True)), gap=2)
    yield Panel(lines, legend, title="rtt ms", height=CHART_HEIGHT + 3)
    yield _table(s)


def trace_page(s: Trace) -> Iterator[Any]:
    yield _controls(s, "host")
    yield _table(s)


def mtr_page(s: Mtr) -> Iterator[Any]:
    yield _controls(s, "host")
    yield Panel(LineChart([latency(s.trail)], minimum=0), title="target rtt ms", height=MTR_CHART_HEIGHT + 2)
    bars = _bars((str(ttl), t.stats.avg) for ttl, t in enumerate(s.hops, 1))
    yield _table(s, bars, gap=1, widths=(None, None, HOSTNAME_WIDTH, *(None,) * len(STATS_COLUMNS)))


PAGES: dict[str, Callable[[Any], Iterator[Any]]] = {"ping": ping_page, "trace": trace_page, "mtr": mtr_page}
FOOTER = (
    ("alt+p/t/m", "new tab"),
    ("alt+w", "close tab"),
    ("f10", "menu"),
    ("ctrl+p", "commands"),
    ("f1", "keys"),
    ("ctrl+q", "quit"),
)


def _body(m: State) -> Iterator[Any]:
    yield from PAGES[m.tool.kind](m.tool)
    yield _status(m)


def view(m: State) -> Iterator[Any]:
    room = min(MAX_LABEL, max(MIN_LABEL, TABS_ROOM // len(m.tabs) - TAB_CHROME))
    labels = [s.label(room) for s in m.tabs]
    yield Tabs(labels, m.tab, on_change=set_tab, on_close=close_tab, body=_body(m), grow=1)
    # the keys worth a glance; f1 and the palette list every one
    yield Footer((("ctrl+r", "stop" if m.running else "start"), *FOOTER))
