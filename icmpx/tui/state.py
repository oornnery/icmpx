"""The TUI's model: one State with a sub-model per tool and the user's settings."""

from __future__ import annotations

from typing import cast

from tuitela import Field, Model

from icmpx._models import Hop, Reply, Stats

TABS = ("Ping", "Multi-ping", "Traceroute", "MTR")
TOOLS = ("ping", "multi", "trace", "mtr")  # the State field of each tab
MIN_INTERVAL = 0.05  # seconds; anything faster floods the target
MAX_INTERVAL = 10.0  # seconds; the job sleeps the whole interval before Stop can reach it
MAX_ROWS = 500  # ping replies kept for the table and the chart
DEFAULT_HOST = "1.1.1.1"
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
    stats: Stats = Stats()

    def add(self, reply: Reply) -> Tally:
        return self.set(addr=reply.addr or self.addr, stats=self.stats.add(reply))


class Tool(Model):
    running: bool = False
    run: int = 0  # the start a job's answers belong to: a cancelled thread job can still deliver one
    error: str = ""
    target: str = ""  # what the last run was started on, for the report
    started: float = 0.0  # epoch seconds of the last start (0: never ran)
    ended: float = 0.0


class Ping(Tool):
    host: Field = Field(DEFAULT_HOST)
    interval: Field = Field("1.0", allowed=NUMBER)
    replies: tuple[Reply, ...] = ()
    tally: Tally = Tally()


class Multi(Tool):
    hosts: Field = Field("1.1.1.1 8.8.8.8 127.0.0.1")
    tallies: tuple[tuple[str, Tally], ...] = ()
    history: tuple[tuple[Reply, ...], ...] = ()  # one line of the chart per host, in the order of `tallies`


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
    prefs: Prefs = Prefs()

    @property
    def name(self) -> str:
        """The State field of the open tab."""
        return TOOLS[self.tab]

    @property
    def tool(self) -> Tool:
        return cast("Tool", getattr(self, self.name))

    @property
    def running(self) -> bool:
        return self.tool.running

    @property
    def finished(self) -> bool:
        """The open tab's tool ran and stopped: there is a report to save."""
        return not self.tool.running and self.tool.started > 0
