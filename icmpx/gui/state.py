"""The app state: every field the pages read and every handler they call."""

from functools import partial
from typing import Any

from ardor import Field, State, background, cancel, current_page, navigate, set_theme, toast

from icmpx import Hop, Reply, Stats

from . import jobs

MAX_REPLIES = 200  # replies kept for the ping table and chart
JOBS = ("ping", "multi", "trace", "mtr")
THEMES = ("light", "dark", "system")
CLEARED: dict[str, dict[str, Any]] = {
    "ping": {"replies": (), "ping_stats": None, "ping_error": ""},
    "multi": {"multi_rows": (), "multi_error": ""},
    "trace": {"hops": (), "trace_error": ""},
    "mtr": {"mtr_rows": (), "mtr_error": ""},
}


class Icmp(State):
    """Each `*_run` counts the starts of a job: an answer from an earlier start, still in the queue, is dropped."""

    palette: bool = False
    collapsed: bool = False  # the sidebar shows only its icons
    theme: str = "system"
    # settings: each job reads them when it starts; they last for the session (ardor has no persistence)
    timeout: float = 1.0
    size: int = 0
    ping_interval: float = 1.0
    max_hops: int = 30
    trace_probes: int = 3
    resolve_names: bool = True

    ping_host: Field = Field("1.1.1.1")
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

    # commands and shortcuts

    def go(self, page: str) -> None:
        navigate(page)

    def toggle(self, job: str) -> None:
        """Show the job's page, then start it, or stop it if it runs."""
        navigate(job)
        getattr(self, f"stop_{job}" if getattr(self, f"{job}_running") else f"start_{job}")()

    def toggle_current(self) -> None:
        if (page := current_page()) in JOBS:
            self.toggle(page)

    def clear(self) -> None:
        """Stop the current page's job and empty its results."""
        page = current_page()
        if page not in JOBS:
            return
        if getattr(self, f"{page}_running"):
            getattr(self, f"stop_{page}")()
        for name, value in CLEARED[page].items():
            setattr(self, name, value)

    def set_mode(self, mode: str) -> None:
        if mode in THEMES:  # the value comes from the page
            self.theme = mode
            set_theme(mode)

    def toggle_sidebar(self) -> None:
        self.collapsed = not self.collapsed

    def toggle_theme(self) -> None:
        self.set_mode("light" if self.theme == "dark" else "dark")

    # ping

    def start_ping(self) -> None:
        host = self.ping_host.value.strip()
        if not host:
            toast("Enter a host to ping", tone="warning")
            return
        self.ping_running, self.ping_error, self.replies, self.ping_stats = True, "", (), None
        self.ping_run = run = self.ping_run + 1
        background(
            jobs.ping_job,
            host,
            self.ping_interval,
            self.timeout,
            self.size,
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
            self.ping_running, self.ping_error = False, jobs.describe(exc)

    # multi-ping

    def start_multi(self) -> None:
        names = jobs.hosts(self.multi_hosts.value)
        if not names:
            toast("Enter one or more hosts", tone="warning")
            return
        self.multi_running, self.multi_error, self.multi_rows = True, "", ()
        self.multi_run = run = self.multi_run + 1
        background(
            jobs.multi_job,
            names,
            self.timeout,
            self.size,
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
            self.multi_running, self.multi_error = False, jobs.describe(exc)

    # traceroute

    def start_trace(self) -> None:
        host = self.trace_host.value.strip()
        if not host:
            toast("Enter a host to trace", tone="warning")
            return
        self.trace_running, self.trace_error, self.hops = True, "", ()
        self.trace_run = run = self.trace_run + 1
        background(
            jobs.trace_job,
            host,
            self.timeout,
            self.size,
            self.max_hops,
            self.trace_probes,
            self.resolve_names,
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
            self.trace_running, self.trace_error = False, jobs.describe(exc)

    # MTR

    def start_mtr(self) -> None:
        host = self.mtr_host.value.strip()
        if not host:
            toast("Enter a host", tone="warning")
            return
        self.mtr_running, self.mtr_error, self.mtr_rows = True, "", ()
        self.mtr_run = run = self.mtr_run + 1
        background(
            jobs.mtr_job,
            host,
            self.timeout,
            self.size,
            self.max_hops,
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
            self.mtr_running, self.mtr_error = False, jobs.describe(exc)

    def shutdown(self) -> None:
        for key in JOBS:
            cancel(key)
