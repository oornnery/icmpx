"""The view: the sidebar, the tabs and the open session's page (request bar, status strip, results), the
footer. Results fill the page: chart and table side by side on a wide screen, stacked on a narrow one."""

from __future__ import annotations

import math
import time
from functools import partial
from typing import TYPE_CHECKING, Any

from tuitela import (
    BarChart,
    Button,
    Clickable,
    Col,
    Footer,
    Help,
    Input,
    LineChart,
    List,
    ListGroup,
    Panel,
    Row,
    Rule,
    Select,
    Spacer,
    Spinner,
    Switch,
    Table,
    Tabs,
    Text,
    Wrap,
    fx,
    look,
    render,
)

from . import report
from .state import (
    DEFAULT_HOST,
    DEFAULT_HOSTS,
    MAX_LABEL,
    OPTIONS,
    SHORT,
    SHORT_HEIGHT,
    TOOLS,
    WIDE,
    Entry,
    Mtr,
    Ping,
    Session,
    State,
    Trace,
    totals,
)
from .update import STARTS, close_tab, new_tab, open_entry, pick_tool, press, run_entry, set_dns, set_tab, stop

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from icmpx._models import Hop, Reply, Stats

Rows = tuple[tuple[str, ...], ...]
Sheet = tuple[tuple[str, ...], Rows, str]  # columns, rows and the summary line: the page and the report share it
STATS_COLUMNS = ("loss", "sent", "last", "avg", "best", "worst", "stdev")
CHART_HEIGHT = 8  # rows of a stacked chart: the table below needs the room
MTR_CHART_HEIGHT = 5
MTR_SHORT_CHART_HEIGHT = 2  # on a short terminal: the hops need the rows
TABLE_HOSTS = 3  # hosts the table under a ping's chart shows however short the terminal
PING_CHROME = 15  # rows of a short terminal that are neither the chart's panel nor the table's host rows
MIN_CHART_PANEL = 5  # its border, the legend and two rows of lines
LINE_COLORS = ("$primary", "$success", "$warning", "$error", "$secondary")  # one per pinged host, in turn
BARS_WIDTH = 22  # columns of the average-latency bars beside the MTR table
SIDE_CHART_WIDTH = 31  # columns of the MTR chart and bars beside the hop table on a wide screen
HOSTNAME_WIDTH = 20  # longer MTR hostnames are cut: the whole hop row fits in 110 columns
REPORT_SIZE = (120, 36)  # columns and rows of the SVG of a report
SIDE_WIDTH = 38  # columns of the sidebar
RAIL_WIDTH = 9  # and folded to its icons: 5 columns, their margins and the border
MARK = "▀▄ ▄▀\n▄▀ ▀▄"  # an x
# of the folded sidebar: (name, key, the small icon, the large one: 5 by 4 pixels, two in each cell)
RAIL = (
    ("New Ping", "alt+p", "∿", "  ▄ █\n█ █ █"),
    ("New Traceroute", "alt+t", "→", "▀█▄  \n  ▀█▄"),
    ("New MTR", "alt+m", "≡", "▀ ▀▀▀\n▀ ▀▀▀"),
    ("History", "ctrl+b", "↺", "▄█▀█▄\n▀█▄▄▀"),
)
PINNED = (  # at the bottom of the sidebar, open or folded
    ("Theme", "ctrl+t", "◐", "▄█▀  \n▀█▄▄▀"),
    ("Look", "f3", "✦", "▄▄█▄▄\n▄▀▀▀▄"),
    ("Settings", "f2", "⚙", "▀█▀▀▀\n▀▀▀█▀"),
    ("Keys", "f1", "?", " ▀▀█ \n  ▄  "),
)
PANEL_CHROME = 4  # columns a panel's border and padding take
TOOL_WIDTH = 18  # the tool box: its border, the longest name and the select's arrow
BOX_CHROME = 6  # columns a boxed field adds to its label: the corners and the spaces around the title
START_WIDTH = 10  # the Start or Stop button and its gap
MIN_TARGET = 30  # columns the target box keeps before the options move to a row of their own
# tab labels shrink so every tab fits the width: tuitela's Tabs draw what fits and cut the rest
TAB_CHROME = 6  # columns a tab adds to its label: padding, its close mark and the gap
BOX_ROWS = 2  # rows the box look of the tabs takes over the underlined one
PLUS_WIDTH = 3  # the [+] after the last tab
DAY = 86400  # seconds: an older run shows its date, not its time
SUGGESTIONS = 3  # targets on the page of a tab that has not run
LABELS = {"interval": "interval", "timeout": "timeout", "size": "payload", "hops": "hops", "probes": "probes"}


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


def sheet(s: Session) -> Sheet:
    return SHEETS[s.kind](s)


# ------------------------------------------------------------ actions that need the view


def save_report(m: State) -> Any:
    """Write the open tab's last run as text, its table as CSV and an SVG of the screen, in the background."""
    s = m.tool
    columns, rows, summary = sheet(s)
    body = report.text(TOOLS[s.kind], s.target, (s.started, s.ended or time.time()), summary, columns, rows)
    wide = m.set(width=REPORT_SIZE[0], height=REPORT_SIZE[1], side=False)
    frame = render(Col(*view(wide)), *REPORT_SIZE)
    base = report.name(s.kind, s.target, s.started)
    return m, fx.work(partial(report.write, base, body, (columns, *rows), frame), name="report", on_done=saved)


def saved(m: State, paths: tuple[str, ...]) -> Any:
    return m, fx.toast(", ".join(paths), "success", "Report saved")


# ------------------------------------------------------------ the request bar and the status strip


def _request(s: Session, width: int) -> Iterator[Any]:
    """The tool (a select until the tab runs), the target box taking the width, the tool's options as boxes of
    the same height (defaulted from the settings), one Start or Stop: one row, or the options on a second row
    when they would leave the target less than MIN_TARGET columns."""
    start = STARTS[s.kind]
    fresh = not s.started and not s.running
    tool = Select(s.pick, on_change=pick_tool) if fresh else Text(TOOLS[s.kind], style="bold")
    toggle = (
        Button("Stop", on_click=partial(stop, sid=s.id), variant="error", key=f"stop-{s.id}")
        if s.running
        else Button("Start", on_click=start, variant="primary", key=f"start-{s.id}")
    )
    target = Input(s.host, label="hosts" if s.kind == "ping" else "host", on_submit=start, grow=1)
    keys = OPTIONS[s.kind]
    options: list[Any] = [
        Input(getattr(s.opts, key), label=LABELS[key], on_submit=start, width=len(LABELS[key]) + BOX_CHROME)
        for key in keys
    ]
    if s.kind != "ping":
        options.append(
            Panel(
                Switch(s.opts.dns, on_change=set_dns, key=f"names-{s.id}"),
                title="names",
                width=len("names") + BOX_CHROME,
            )
        )
    head = [Panel(tool, title="tool", width=TOOL_WIDTH), target]
    taken = sum(len(LABELS[key]) + BOX_CHROME for key in keys) + (len("names") + BOX_CHROME) * (s.kind != "ping")
    room = width - TOOL_WIDTH - taken - len(options) - START_WIDTH
    if room >= MIN_TARGET:
        yield Row(*head, *options, toggle, gap=1, align="center")
    else:
        yield Row(*head, toggle, gap=1, align="center")
        yield Row(*options, gap=1)


def _elapsed(s: Session) -> str:
    seconds = int((s.ended or time.time()) - s.started)
    return f"{seconds // 60}:{seconds % 60:02d}"


def _counts(s: Session) -> str:
    """A Ping's hosts together (the table has each one); a route's summary line."""
    if not isinstance(s, Ping) or not s.tallies:
        return sheet(s)[2]
    t = totals(s)
    text = f"{len(s.tallies)} host{'s' * (len(s.tallies) > 1)} · {t.received}/{t.sent} received · {t.loss:.0f}% loss"
    return text if t.avg is None else f"{text} · min/avg/max {_ms(t.low)}/{t.avg:.2f}/{_ms(t.high)} ms"


def _status(s: Session, short: bool) -> Iterator[Any]:
    """The state, what the run counts so far and how long it has run; under it the error, or a blank line
    when the terminal has one to spare."""
    if s.running:
        state: Any = Spinner()
    else:
        state = Text("●" if s.started else "○", style="$success" if s.started and not s.error else "$muted")
    words = ("running" if s.running else "stopped" if s.started else "ready", _counts(s))
    line = " · ".join(filter(None, (*words, _elapsed(s) if s.started else "")))
    yield Row(state, Text(line, style="$muted", grow=1, wrap=False), gap=1)  # one line: a second moves the page
    if s.error or not short:
        yield Text(s.error, style="$error", wrap=False)


# ------------------------------------------------------------ results


def _table(s: Session, grow: int = 1, **options: Any) -> Table:
    columns, rows, _ = sheet(s)
    # keyed by the session: a sorted column must not reach the table of another tab
    return Table(rows, columns=columns, key=f"table-{s.id}", grow=grow, **options)


def _bars(pairs: Iterator[tuple[str, float | None]]) -> BarChart:
    return BarChart([(label, round(avg, 2)) for label, avg in pairs if avg is not None])


def _chart_panel_height(s: Ping, height: int) -> int:
    """Rows of the stacked chart's panel: what the table's first hosts leave of `height`, up to the usual."""
    left = height - PING_CHROME - min(len(s.tallies), TABLE_HOSTS) - bool(s.error)
    return max(MIN_CHART_PANEL, min(CHART_HEIGHT + 3, left))


def _ping_results(s: Ping, wide: bool, height: int) -> Iterator[Any]:
    if not any(s.history):
        yield Panel(_table(s), grow=1)
        return
    colors = [LINE_COLORS[i % len(LINE_COLORS)] for i in range(len(s.history))]
    lines = LineChart([latency(replies) for replies in s.history], colors=colors, minimum=0, grow=1)
    legend = Wrap(*(Text(f"━ {host}", style=color) for (host, _), color in zip(s.tallies, colors, strict=True)), gap=2)
    if wide:
        yield Row(Panel(_table(s, grow=0)), Panel(lines, legend, title="rtt ms", grow=1), gap=1, grow=1)
    else:
        yield Panel(lines, legend, title="rtt ms", height=_chart_panel_height(s, height))
        yield Panel(_table(s), grow=1)


def _trace_results(s: Trace, _wide: bool, _height: int) -> Iterator[Any]:
    yield Panel(_table(s), grow=1)


def _mtr_results(s: Mtr, wide: bool, height: int) -> Iterator[Any]:
    table = Panel(_table(s, gap=1, widths=(None, None, HOSTNAME_WIDTH, *(None,) * len(STATS_COLUMNS))), grow=1)
    bars = _bars((str(ttl), t.stats.avg) for ttl, t in enumerate(s.hops, 1))
    chart = LineChart([latency(s.trail)], minimum=0) if s.trail else None
    if wide:
        top = (Panel(chart, title="target rtt ms", height=CHART_HEIGHT + 2),) if chart else ()
        yield Row(table, Col(*top, Panel(bars, title="avg ms", grow=1), width=SIDE_CHART_WIDTH), gap=1, grow=1)
        return
    if chart:
        rows = MTR_SHORT_CHART_HEIGHT if height < SHORT_HEIGHT else MTR_CHART_HEIGHT
        yield Panel(chart, title="target rtt ms", height=rows + 2)
    yield Row(table, Panel(bars, title="avg ms", width=BARS_WIDTH), gap=1, grow=1)


RESULTS: dict[str, Callable[[Any, bool, int], Iterator[Any]]] = {
    "ping": _ping_results, "trace": _trace_results, "mtr": _mtr_results,
}  # fmt: skip


def suggestions(m: State) -> tuple[str, ...]:
    """Targets for a tab that has not run: the saved ones of its tool, then the recent ones, then the defaults."""
    kind = m.tool.kind
    mine = [e.target for e in (*m.saved, *m.history) if e.kind == kind]
    return tuple(dict.fromkeys((*mine, DEFAULT_HOSTS if kind == "ping" else DEFAULT_HOST, "9.9.9.9")))[:SUGGESTIONS]


KEYS = (
    ("enter", "start"),
    ("ctrl+o", "change tool"),
    ("alt+p/t/m", "new tab"),
    ("ctrl+b", "history: enter opens a run"),
    ("ctrl+p", "every command"),
)


def _empty(m: State) -> Iterator[Any]:
    """The page of a tab that has not run: a few targets to run with one press, and the keys that matter."""
    kind = m.tool.kind
    buttons = (Button(_cut(target, MAX_LABEL), on_click=partial(run_entry, entry=Entry(kind=kind, target=target)),
                      key=f"try-{i}") for i, target in enumerate(suggestions(m)))  # fmt: skip
    yield Panel(Wrap(*buttons, gap=1), title="run")
    yield Panel(Help(KEYS, rows=True), title="keys")


def _boxed(m: State) -> bool:
    """Whether the tabs frame the page: only with rows to spare, else the tabs are underlined."""
    return look.tabs == "box" and m.height >= SHORT_HEIGHT + BOX_ROWS


def _page(m: State) -> Iterator[Any]:
    s = m.tool
    frame = PANEL_CHROME if _boxed(m) else 0
    yield from _request(s, m.width - (SIDE_WIDTH + 1 if m.side_open else 0) - frame)
    yield from _status(s, m.height < SHORT_HEIGHT)
    if not s.started and not s.running:
        yield from _empty(m)
        return
    wide = m.width - (SIDE_WIDTH if m.side_open else 0) >= WIDE
    yield from RESULTS[s.kind](s, wide, m.height)


# ------------------------------------------------------------ the sidebar, the footer


def _when(e: Entry) -> str:
    return time.strftime("%H:%M" if time.time() - e.when < DAY else "%d %b", time.localtime(e.when))


def _cut(text: str, room: int) -> str:
    return text if len(text) <= room else f"{text[: room - 1]}…"


def entry_line(e: Entry) -> str:
    """One line of the sidebar: the tool and target, then the time, loss and average of a run."""
    right = "" if not e.when else f"{_when(e)} {'-' if e.loss is None else f'{e.loss:.0f}%':>4}"
    room = SIDE_WIDTH - PANEL_CHROME - 4 - len(right)
    left = f"{SHORT[e.kind]:<5} {e.target}"
    return f"{_cut(left, room):<{room}} {right}".rstrip()


def _side_item(label: str, key: str) -> Clickable:
    """A line of the sidebar that runs `key`, shown at its right."""
    return Clickable(
        Row(Text(label), Spacer(), Text(key, style="$muted")), on_click=press, value=key, key=f"side-{key}"
    )


def _brand(version: str) -> Row:
    name = Col(Text("ICMPX", style="bold $primary"), Text(version, style="$muted"))
    return Row(Text(MARK, style="$primary", wrap=False), name, gap=2)


def _icon(big: bool, name: str, key: str, small: str, large: str, style: str | None = None) -> Clickable:
    text = Text(large if big else f"  {small}  ", style=style, wrap=False)
    return Clickable(text, on_click=press, value=key, tip=f"{name} ({key})", key=f"rail-{key}")


def rail(m: State) -> Panel:
    """The sidebar folded: an icon for each new tab and the history, and at the bottom the theme, Look, Settings
    and Keys."""
    mark = Text(MARK, style="$primary", wrap=False)
    icons = Col(*(_icon(m.big_icons, *x) for x in RAIL), gap=1)
    pinned = Col(*(_icon(m.big_icons, *x, "$muted") for x in PINNED), gap=1)
    return Panel(Col(mark, Rule(), icons, Spacer(), pinned), width=RAIL_WIDTH)


def sidebar(m: State, version: str = "") -> Panel:
    """New tab, the pinned targets and the recent runs, and at the bottom `PINNED`. With a `version`, the
    name is over them."""
    items: list[Any] = []
    if m.saved:
        items += [ListGroup("Saved"), *m.saved]
    if m.history:
        items += [ListGroup("")] * bool(items) + [ListGroup("Recent"), *m.history]
    empty = "no runs yet (alt+s pins one)"
    history = List(tuple(items), render=entry_line, on_pick=open_entry, empty=empty, key="history", grow=1)
    top = (_brand(version), Rule()) if version else ()
    pinned = Rule(), *(_side_item(f"{icon} {name}", key) for name, key, icon, _ in PINNED)
    return Panel(Col(*top, _side_item("+ New tab", "alt+p"), Text(" "), history, *pinned), width=SIDE_WIDTH)


def footer(m: State) -> tuple[tuple[str, str], ...]:
    """The three or four keys that matter now; the header has the palette's, which lists every one."""
    if m.running:
        return ("esc", "stop"), ("alt+p/t/m", "new tab"), ("ctrl+b", "history")
    if m.ran:
        return ("ctrl+r", "again"), ("ctrl+s", "save"), ("ctrl+l", "clear"), ("alt+s", "pin")
    return ("enter", "start"), ("ctrl+o", "tool"), ("ctrl+b", "history"), ("f10", "menu")


def tabs(m: State, width: int) -> Tabs:
    """The tabs over the open one's page, and after the last a `+`: a new Ping tab, as the desktop's."""
    room = min(MAX_LABEL, max(1, (width - 2 - PLUS_WIDTH) // len(m.tabs) - TAB_CHROME))
    labels = [s.label(room) for s in m.tabs]
    plus = Button("+", on_click=partial(new_tab, kind="ping"), variant="primary", key="new-tab", width=PLUS_WIDTH)
    style = "line" if look.tabs == "box" and not _boxed(m) else None  # None: the look picked in Settings
    return Tabs(labels, m.tab, look=style, on_change=set_tab, on_close=close_tab, body=_page(m), trailing=plus, grow=1)


def view(m: State) -> Iterator[Any]:
    page = tabs(m, m.width - (SIDE_WIDTH + 1 if m.side_open else 0))
    yield Row(sidebar(m), page, gap=1, grow=1) if m.side_open else page
    yield Footer(footer(m))
