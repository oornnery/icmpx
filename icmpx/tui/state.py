"""The TUI's model: one State with a session per tab (a Ping, Trace or Mtr) and the user's settings."""

from __future__ import annotations

from tuitela import Field, MenuState, Model

from icmpx._models import Hop, Reply, Stats

TOOLS = {"ping": "Ping", "trace": "Traceroute", "mtr": "MTR"}  # kind -> name
MIN_INTERVAL = 0.2  # seconds; anything faster floods the target (the desktop app has the same floor)
MAX_INTERVAL = 10.0  # seconds; the job sleeps the whole interval before Stop can reach it
MAX_ROWS = 500  # replies kept per host for the chart
MAX_HOSTS = 10  # hosts in one Ping tab: each is a thread and a line of the chart
MAX_TABS = 9  # alt+1..9 reach every tab
SHORT = {"ping": "Ping", "trace": "Trace", "mtr": "MTR"}  # the tool in a tab label
MAX_LABEL = 24  # characters of a tab label
DEFAULT_HOST = "1.1.1.1"
DEFAULT_HOSTS = "1.1.1.1 8.8.8.8"
NUMBER = r"[0-9.]"  # what a numeric Field accepts


class Prefs(Model):
    """The settings: what each job reads when it starts. shortcut: kept for the session only, tuitela has no
    documented persistence; save them to a file if users ask."""

    timeout: float = 1.0  # seconds to wait for each answer
    size: int = 0  # payload bytes
    interval: float = 1.0  # default ping interval, seconds
    hops: int = 30  # traceroute and MTR max hops
    probes: int = 3  # traceroute probes per hop
    dns: bool = True  # resolve hop hostnames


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

    def label(self, room: int = MAX_LABEL) -> str:
        """The tool, then its first target and how many more ("Ping 1.1.1.1 +1"), in `room` characters."""
        first, *rest = self.target.split() or [""]
        text = f"{SHORT[self.kind]} {first}{f' +{len(rest)}' if rest else ''}".strip()
        return text if len(text) <= room else f"{text[: room - 1]}…"


class Ping(Tool):
    kind = "ping"
    host: Field = Field(DEFAULT_HOSTS)  # one or more hosts
    interval: Field = Field("1.0", allowed=NUMBER)
    tallies: tuple[tuple[str, Tally], ...] = ()
    history: tuple[tuple[Reply, ...], ...] = ()  # one line of the chart per host, in the order of `tallies`
    dead: int = 0  # hosts whose job failed: the run is over when every one has


class Trace(Tool):
    kind = "trace"
    host: Field = Field(DEFAULT_HOST)
    hops: tuple[Hop, ...] = ()


class Mtr(Tool):
    kind = "mtr"
    host: Field = Field(DEFAULT_HOST)
    hops: tuple[Tally, ...] = ()
    end: int = 0  # TTL where the target answered (0: not yet); deeper hops of a failed pass are noise
    trail: tuple[Reply, ...] = ()  # the target's reply of each round since it answered, for the chart


Session = Ping | Trace | Mtr


class State(Model):
    tab: int = 0
    tabs: tuple[Session, ...] = (Ping(),)
    next_id: int = 1  # the id of the next tab opened
    prefs: Prefs = Prefs()
    menu: MenuState | None = None  # the menu bar's marked and open menus; `app.make` puts its items in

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
    def finished(self) -> bool:
        """The open tab's tool ran and stopped: there is a report to save."""
        return not self.tool.running and self.tool.started > 0
