"""The TUI's model: one State with a session per tab (a Ping, Trace or Mtr) and the user's settings."""

from __future__ import annotations

import functools
from dataclasses import dataclass

from tuitela import Field, MenuState, Model, SelectState

from icmpx._models import Hop, Reply, Stats

TOOLS = {"ping": "Ping", "trace": "Traceroute", "mtr": "MTR"}  # kind -> name
NAMES = tuple(TOOLS.values())
MIN_INTERVAL = 0.2  # seconds; anything faster floods the target (the desktop app has the same floor)
MAX_INTERVAL = 10.0  # seconds
MAX_ROWS = 500  # replies kept per host for the chart
MAX_HOSTS = 10  # hosts in one Ping tab: each is a thread and a line of the chart
MAX_TABS = 9  # alt+1..9 reach every tab
SHORT = {"ping": "Ping", "trace": "Trace", "mtr": "MTR"}  # the tool in a tab label
MAX_LABEL = 24  # characters of a tab label
MIN_LABEL = 6  # with less room a tab label is the tool alone
DEFAULT_HOST = "1.1.1.1"
DEFAULT_HOSTS = "1.1.1.1 8.8.8.8"
NUMBER = r"[0-9.]"  # what a numeric Field accepts
MIN_TIMEOUT = 0.1  # seconds, as the desktop app
MAX_TIMEOUT = 10.0  # seconds; a probe blocks Stop for this long
MAX_PAYLOAD = 65499  # bytes: the largest IPv4 echo payload with a 20-byte IP header
MAX_HISTORY = 50  # runs kept in the history panel and the saved file
MAX_SAVED = 50  # pinned targets, as the desktop app
# the Look dialog, after the theme: (key, label, options, what it changes)
LOOKS: tuple[tuple[str, str, tuple[str | bool, ...], str], ...] = (
    ("border", "Borders", ("square", "rounded", "double", "heavy", "ascii", "dashed", "dotted"), "panels and dialogs"),
    ("solid", "Solid", (False, True), "blocks of color: buttons, switches, the footer"),
    ("tabs", "Tabs", ("line", "box", "pill"), "the tabs of the runs"),
    ("input", "Inputs", ("box", "plain", "underline", "filled"), "the target and the options"),
    ("grid", "Table lines", ("header", "none", "lines", "full", "rounded"), "the results"),
    ("spinner", "Spinner", ("dots", "line", "arc", "circle", "bounce", "grow", "pulse", "clock"), "a run in progress"),
    ("icons", "Icons", ("large", "small"), "the folded sidebar"),
    ("space", "Spacing", ("roomy", "compact"), "the margin and the blank rows of a tall terminal"),
    ("colors", "Color depth", ("truecolor", "256", "16", "none"), "how many colors the terminal gets, for this run"),
)
OWN_LOOKS = ("icons", "space")  # drawn by this app; the others are tuitela's
KEPT_LOOKS = tuple(key for key, *_ in LOOKS if key != "colors")  # the color depth follows the terminal
WIDE = 118  # columns of the page (the sidebar and the margin left out) from which the chart sits beside the table
SHORT_HEIGHT = 30  # rows under which the menu and the header share one and the results give up their spare rows
SIDE_MIN = 120  # columns from which the sidebar shows unless toggled, and then folds to its icons
# (option, label, type, lowest, highest): the settings dialog and each tab's options are checked against these
LIMITS: tuple[tuple[str, str, type, float, float], ...] = (
    ("timeout", "timeout (s)", float, MIN_TIMEOUT, MAX_TIMEOUT),
    ("size", "payload (bytes)", int, 0, MAX_PAYLOAD),
    ("interval", "interval (s)", float, MIN_INTERVAL, MAX_INTERVAL),
    ("hops", "max hops", int, 1, 255),
    ("probes", "probes per hop", int, 1, 10),
)
OPTIONS = {"ping": ("interval", "timeout", "size"), "trace": ("hops", "probes", "timeout", "size"),
           "mtr": ("hops", "timeout", "size")}  # fmt: skip  # the options each tool's tab shows, in order


def check(texts: dict[str, str]) -> dict[str, float] | str:
    """The values of the options in `texts`, or what is wrong with the first bad one."""
    values: dict[str, float] = {}
    for key, label, kind, lo, hi in LIMITS:
        if key not in texts:
            continue
        try:
            value = kind(texts[key])
        except ValueError:
            return f"{label}: not a number"
        if not lo <= value <= hi:
            return f"{label}: between {lo:g} and {hi:g}"
        values[key] = value
    return values


class Prefs(Model):
    """The settings: what a new tab's options start from. Kept between runs (see `store`)."""

    timeout: float = 1.0  # seconds to wait for each answer
    size: int = 0  # payload bytes
    interval: float = 1.0  # default ping interval, seconds
    hops: int = 30  # traceroute and MTR max hops
    probes: int = 3  # traceroute probes per hop
    dns: bool = True  # resolve hop hostnames


class Opts(Model):
    """A tab's options, as typed: Start checks them against LIMITS. `opts(prefs)` makes the ones a tab starts with."""

    interval: Field = Field("1", allowed=NUMBER)
    timeout: Field = Field("1", allowed=NUMBER)
    size: Field = Field("0", allowed=NUMBER)
    hops: Field = Field("30", allowed=NUMBER)
    probes: Field = Field("3", allowed=NUMBER)
    dns: bool = True

    def prefs(self, kind: str) -> Prefs | str:
        """The Prefs a job of `kind` runs with, or what is wrong with the first bad option it reads."""
        values = check({key: getattr(self, key).value for key in OPTIONS[kind]})
        return values if isinstance(values, str) else Prefs().set(**values, dns=self.dns)


def opts(prefs: Prefs) -> Opts:
    fields = {key: Field(f"{getattr(prefs, key):g}", allowed=NUMBER) for key, *_ in LIMITS}
    return Opts(dns=prefs.dns).set(**fields)


class Tally(Model):
    """Replies counted for one host or hop."""

    addr: str = ""
    name: str = ""  # reverse DNS of addr, when looked up
    stats: Stats = Stats()

    def add(self, reply: Reply) -> Tally:
        return self.set(addr=reply.addr or self.addr, stats=self.stats.add(reply))


class Tool(Model):
    """What every session has. `id` names its jobs, its widgets and its answers: positions move when a tab
    closes, ids never come back."""

    kind = ""  # the tool, a key of TOOLS
    id: int = 0
    running: bool = False
    run: int = 0  # the start a job's answers belong to: a cancelled thread job can still deliver one
    error: str = ""
    target: str = ""  # what the last run was started on, for the tab label and the report
    started: float = 0.0  # epoch seconds of the last start (0: never ran)
    ended: float = 0.0
    opts: Opts = Opts()
    pick: SelectState = SelectState(options=NAMES)  # the tool, chosen while the tab has not run

    def label(self, room: int = MAX_LABEL) -> str:
        """The tool, then its first target and how many more ("Ping 1.1.1.1 +1"), in `room` characters."""
        if room < MIN_LABEL:
            return SHORT[self.kind][:room]
        first, *rest = self.target.split() or [""]
        text = f"{SHORT[self.kind]} {first}{f' +{len(rest)}' if rest else ''}".strip()
        return text if len(text) <= room else f"{text[: room - 1]}…"


class Ping(Tool):
    kind = "ping"
    host: Field = Field(DEFAULT_HOSTS)  # one or more hosts
    tallies: tuple[tuple[str, Tally], ...] = ()
    history: tuple[tuple[Reply, ...], ...] = ()  # one line of the chart per host, in the order of `tallies`
    dead: int = 0  # hosts whose job failed: the run is over when every one has


class Trace(Tool):
    kind = "trace"
    host: Field = Field(DEFAULT_HOST)
    pick: SelectState = SelectState(options=NAMES, index=1)
    hops: tuple[Hop, ...] = ()


class Mtr(Tool):
    kind = "mtr"
    host: Field = Field(DEFAULT_HOST)
    pick: SelectState = SelectState(options=NAMES, index=2)
    hops: tuple[Tally, ...] = ()
    end: int = 0  # TTL where the target answered (0: not yet); deeper hops of a failed pass are noise
    trail: tuple[Reply, ...] = ()  # the target's reply of each round since it answered, for the chart


Session = Ping | Trace | Mtr


class Totals(Model):
    """Every host of a Ping together, the target of an MTR, the last hop of a traceroute."""

    sent: int = 0
    received: int = 0
    avg: float | None = None
    low: float | None = None
    high: float | None = None

    @property
    def loss(self) -> float:
        return 100.0 * (self.sent - self.received) / self.sent if self.sent else 0.0


def totals(s: Session) -> Totals:
    if isinstance(s, Ping):
        stats = [t.stats for _, t in s.tallies]
    elif isinstance(s, Mtr):
        stats = [s.hops[s.end - 1].stats] if s.end else []
    else:
        last = s.hops[-1].replies if s.hops and any(r.ok for r in s.hops[-1].replies) else ()
        stats = [functools.reduce(Stats.add, last, Stats())] if last else []
    received = sum(x.received for x in stats)
    timed = [x for x in stats if x.received]
    return Totals(
        sent=sum(x.sent for x in stats),
        received=received,
        avg=sum(x.avg * x.received for x in timed if x.avg is not None) / received if received else None,
        low=min((x.min for x in timed if x.min is not None), default=None),
        high=max((x.max for x in timed if x.max is not None), default=None),
    )


@dataclass(frozen=True, slots=True)
class Kept:
    """The tab as a run left it. Not a Model: tuitela would find its fields here and in the open tab at once."""

    session: Session


class Entry(Model):
    """A run in the history, or a pinned target (`when` 0)."""

    kind: str = "ping"
    target: str = ""
    when: float = 0.0  # epoch seconds it started
    loss: float | None = None  # percent, all hosts together
    avg: float | None = None  # ms: all hosts, or the MTR target
    result: Kept | None = None  # None: pinned, or from a file without results


class State(Model):
    tab: int = 0
    tabs: tuple[Session, ...] = (Ping(),)
    next_id: int = 1  # the id of the next tab opened
    prefs: Prefs = Prefs()
    menu: MenuState | None = None  # the menu bar's marked and open menus; `app.make` puts its items in
    width: int = 110  # the terminal's, from Resize
    height: int = 30
    side: bool | None = None  # the history panel, as toggled (None: shown on a wide enough screen)
    history: tuple[Entry, ...] = ()  # newest first
    saved: tuple[Entry, ...] = ()
    store: str = ""  # the file history, saved targets, settings and theme are kept in ("": none, as in tests)
    theme: str = ""  # picked with ctrl+t ("": the library's)
    looks: tuple[
        tuple[str, str | bool], ...
    ] = ()  # the Look settings kept between runs: (key, value), keys of KEPT_LOOKS

    @property
    def big_icons(self) -> bool:
        return dict(self.looks).get("icons") != "small"

    @property
    def compact(self) -> bool:
        return dict(self.looks).get("space") == "compact"

    @property
    def side_open(self) -> bool:
        return self.side if self.side is not None else self.width >= SIDE_MIN

    @property
    def rail_open(self) -> bool:
        """The sidebar folded to its icons; a small terminal hides it whole."""
        return not self.side_open and self.width >= SIDE_MIN and self.height >= SHORT_HEIGHT

    @property
    def tool(self) -> Session:
        """The open tab's session."""
        return self.tabs[self.tab]

    @property
    def running(self) -> bool:
        return self.tool.running

    @property
    def ran(self) -> bool:
        """The open tab's tool has results: running or stopped."""
        return self.tool.started > 0

    @property
    def fresh(self) -> bool:
        """The open tab has not run: its tool can still change."""
        return not self.tool.running and not self.tool.started

    @property
    def finished(self) -> bool:
        """The open tab's tool ran and stopped: there is a report to save."""
        return not self.tool.running and self.tool.started > 0
