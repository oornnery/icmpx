"""The app state: open sessions (one tool each, run in parallel), the settings and every handler the pages call."""

import dataclasses
import threading
from functools import partial
from typing import Any, Literal

from ardor import (
    Field,
    State,
    WorkspaceLayout,
    WorkspacePane,
    background,
    cancel,
    close_doc,
    current_page,
    export_chart,
    navigate,
    open_doc,
    quit_app,
    save_file,
    set_theme,
    toast,
)

from . import export, jobs

# tool: (title, icon, default target)
TOOLS = {
    "ping": ("Ping", "activity", "1.1.1.1 8.8.8.8"),
    "trace": ("Traceroute", "route", "1.1.1.1"),
    "mtr": ("MTR", "waypoints", "1.1.1.1"),
}
CHARTS = ("ping", "mtr")  # tools whose page has a chart
MAX_SESSIONS = 9  # tabs per tool: one per number key
MAX_HOSTS = 10  # per ping, as in the terminal UI
MAX_ROUNDS = 60  # ping rounds kept for the chart, per host
THEMES = ("light", "dark", "system")


class Session(State):
    """One open tool: its target, its job and its results. `run` counts its starts: an answer from an earlier start,
    still in the queue, is dropped."""

    id: int = 0
    tool: str = "ping"
    target: Field = Field("")
    started: str = ""  # the target of the last start, for the label
    running: bool = False
    run: int = 0
    error: str = ""
    rows: tuple[Any, ...] = ()  # ping: (host, address or None, Stats); traceroute: Hop; MTR: jobs.MtrRow
    history: tuple[tuple[float | None, ...], ...] = ()  # ping: one RTT per host per round, None when lost
    addr: str = ""  # MTR: the target's address; the last hop is the destination when it matches
    interval: float = 1.0  # ping: seconds between rounds, from the settings when the tab opens
    halt: threading.Event | None = None  # set by Stop, so the job leaves its pause at once (see jobs)

    @property
    def title(self) -> str:
        return TOOLS[self.tool][0]

    @property
    def label(self) -> str:
        return f"{self.title} {self.started}" if self.started else f"New {self.title}"


def new_session(sid: int, tool: str, interval: float = 1.0) -> Session:
    return Session(id=sid, tool=tool, target=Field(TOOLS[tool][2]), interval=interval)


def _docs(layout: WorkspaceLayout) -> set[str]:
    return {doc for pane in layout.panes for doc in pane.tabs}


def _key(sid: int) -> str:
    return f"session-{sid}"


class Icmp(State):
    palette: bool = False
    help: bool = False  # the shortcuts dialog
    collapsed: bool = False  # the sidebar shows only its icons
    theme: Literal["light", "dark", "system"] = "system"
    # settings: a job reads them when it starts; they last for the session (ardor has no persistence)
    timeout: float = 1.0
    size: int = 0
    ping_interval: float = 1.0
    max_hops: int = 30
    trace_probes: int = 3
    resolve_names: bool = True

    sessions: tuple[Session, ...] = dataclasses.field(default_factory=lambda: (new_session(1, "ping"),))
    # each tool page keeps its open sessions as tabs; a session lives exactly as long as its tab
    ping_tabs: WorkspaceLayout = WorkspaceLayout(WorkspacePane(("1",), "1"))
    trace_tabs: WorkspaceLayout = WorkspaceLayout()
    mtr_tabs: WorkspaceLayout = WorkspaceLayout()
    current: int = 1  # the session keys and menus act on, while its tab shows; 0 when none
    next_id: int = 2

    def find(self, sid: int) -> Session | None:
        return next((x for x in self.sessions if x.id == sid), None)

    def tabs(self, tool: str) -> WorkspaceLayout:
        return {"ping": self.ping_tabs, "trace": self.trace_tabs, "mtr": self.mtr_tabs}[tool]

    def session(self) -> Session | None:
        """The session on screen: the current one if its tab shows, else the first pane's tab. In a view or handler."""
        if (tool := current_page()) not in TOOLS:
            return None
        showing = [int(pane.active) for pane in self.tabs(tool).panes]
        return self.find(self.current if self.current in showing else showing[0]) if showing else None

    def _put(self, sid: int, **changes: Any) -> None:
        self.sessions = tuple(x.set(**changes) if x.id == sid else x for x in self.sessions)

    def _halt(self, s: Session) -> None:
        cancel(_key(s.id))
        if s.halt is not None:
            s.halt.set()

    def _drop(self, sid: int) -> None:
        if (s := self.find(sid)) is not None:
            self._halt(s)
        self.sessions = tuple(x for x in self.sessions if x.id != sid)

    # sessions

    def open(self, tool: str) -> None:
        """A new session of `tool`, in a tab of its page."""
        if tool not in TOOLS:  # the value comes from the page
            return
        if sum(x.tool == tool for x in self.sessions) >= MAX_SESSIONS:
            toast(f"At most {MAX_SESSIONS} {TOOLS[tool][0]} tabs: close one first", tone="warning")
            return
        sid, self.next_id = self.next_id, self.next_id + 1
        self.sessions = (*self.sessions, new_session(sid, tool, self.ping_interval))
        setattr(self, f"{tool}_tabs", open_doc(self.tabs(tool), str(sid)))
        self.current = sid
        navigate(tool)

    def open_like_current(self) -> None:
        tool = current_page()
        self.open(tool if tool in TOOLS else "ping")

    def show(self, sid: int) -> None:
        if (x := self.find(sid)) is not None:
            setattr(self, f"{x.tool}_tabs", open_doc(self.tabs(x.tool), str(sid)))
            self.current = sid
            navigate(x.tool)

    def jump(self, index: int) -> None:
        """The tab number `index` of the page on screen, in reading order."""
        if (tool := current_page()) in TOOLS:
            docs = [doc for pane in self.tabs(tool).panes for doc in pane.tabs]
            if index < len(docs):
                self.show(int(docs[index]))

    def close(self, sid: int | None = None) -> None:
        """Close the session's tab and stop its job."""
        x = self.find(sid) if sid is not None else self.session()
        if x is not None:
            setattr(self, f"{x.tool}_tabs", close_doc(self.tabs(x.tool), str(x.id)))
            self._drop(x.id)

    def set_tabs(self, layout: WorkspaceLayout) -> None:
        """A tab was clicked, moved, split or closed: a closed tab's session stops and goes."""
        if (tool := current_page()) not in TOOLS:
            return
        old = self.tabs(tool)
        for doc in _docs(old) - _docs(layout):
            self._drop(int(doc))
        shown = {pane.active for pane in layout.panes} - {pane.active for pane in old.panes}
        if shown:
            self.current = int(shown.pop())
        setattr(self, f"{tool}_tabs", layout)

    # the current session's tool

    def _job(self, s: Session, halt: threading.Event) -> tuple[Any, tuple[Any, ...], str] | None:
        """The job, its arguments (settings read now) and the label target; None when the target is empty."""
        if s.tool == "ping":
            names = jobs.hosts(s.target.value)
            args = (names, s.interval, self.timeout, self.size, halt)
            return (jobs.ping_job, args, " ".join(names)) if names else None
        if not (host := s.target.value.strip()):
            return None
        if s.tool == "trace":
            args = (host, self.timeout, self.size, self.max_hops, self.trace_probes, self.resolve_names, halt)
            return jobs.trace_job, args, host
        return jobs.mtr_job, (host, self.timeout, self.size, self.max_hops, self.resolve_names, halt), host

    def start(self, sid: int | None = None) -> None:
        """Start that session (its tab's button and Enter), or the one on screen (keys, menus)."""
        if (s := self.session() if sid is None else self.find(sid)) is None or s.running:
            return
        if s.tool == "ping" and len(jobs.hosts(s.target.value)) > MAX_HOSTS:
            toast(f"At most {MAX_HOSTS} hosts per ping", tone="warning")
            return
        halt = threading.Event()
        if (job := self._job(s, halt)) is None:
            toast("Enter one or more hosts" if s.tool == "ping" else "Enter a host", tone="warning")
            return
        fn, args, started = job
        run = s.run + 1
        changes = {"running": True, "error": "", "rows": (), "history": (), "addr": "", "run": run, "halt": halt}
        self._put(s.id, started=started, **changes)
        guard = {"sid": s.id, "run": run}
        background(
            fn,
            *args,
            key=_key(s.id),
            on_progress=partial(Icmp.progress, **guard),
            on_done=partial(Icmp.done, **guard),
            on_error=partial(Icmp.failed, **guard),
        )

    def stop(self, sid: int | None = None) -> None:
        if (s := self.session() if sid is None else self.find(sid)) is not None:
            self._halt(s)
            self._put(s.id, running=False)

    def toggle(self) -> None:
        """Start the session on screen, or stop it if it runs."""
        if (s := self.session()) is not None:
            if s.running:
                self.stop(s.id)
            else:
                self.start(s.id)

    def clear(self) -> None:
        """Stop the session on screen and empty its results."""
        if (s := self.session()) is not None:
            self.stop(s.id)
            self._put(s.id, rows=(), history=(), addr="", error="")

    # answers from the jobs: dropped when they raced with Stop, a restart or a close

    def _live(self, sid: int, run: int) -> Session | None:
        s = self.find(sid)
        return s if s is not None and s.running and s.run == run else None

    def progress(self, item: Any, *, sid: int, run: int) -> None:
        if (s := self._live(sid, run)) is None:
            return
        if s.tool == "ping":
            history = (*s.history, tuple(None if r is None else r.rtt for _, _, r, _ in item))[-MAX_ROUNDS:]
            self._put(sid, rows=tuple((host, addr, stats) for host, addr, _, stats in item), history=history)
        elif s.tool == "trace":
            self._put(sid, rows=(*s.rows, item))
        else:
            self._put(sid, addr=item[0], rows=item[1])

    def done(self, _result: None, *, sid: int, run: int) -> None:
        if self._live(sid, run):
            self._put(sid, running=False)

    def failed(self, exc: Exception, *, sid: int, run: int) -> None:
        if (s := self.find(sid)) is not None and s.run == run:
            self._put(sid, running=False)  # first: whatever the text, the tab gets its Start back
            self._put(sid, error=jobs.describe(exc))

    # export

    def export_csv(self, sid: int | None = None) -> None:
        """Ask where to save the session's results as CSV (native mode: ardor has no save dialog in --web)."""
        if (s := self.session() if sid is None else self.find(sid)) is None or not s.rows:
            toast("Nothing to export yet", tone="warning")
            return
        save_file(partial(Icmp.write_csv, sid=s.id), name=f"icmpx-{s.tool}-{s.id}.csv", types=("CSV (*.csv)",))

    def write_csv(self, path: str, *, sid: int) -> None:
        if (s := self.find(sid)) is None:
            return
        try:
            export.write_csv(path, export.table(s))
        except OSError as exc:
            toast(f"Could not save: {exc.strerror or exc}", tone="destructive")
            return
        toast(f"Saved {path}", tone="success")

    def save_chart(self, sid: int | None = None) -> None:
        """Save the session's chart as a PNG: ardor has no screenshot of a whole page while the app runs."""
        if (s := self.session() if sid is None else self.find(sid)) is None or s.tool not in CHARTS or not s.rows:
            toast("No chart on this page yet", tone="warning")
            return
        export_chart(f"chart-{s.id}", name=f"icmpx-{s.tool}-{s.id}.png")

    # app

    def go(self, page: str) -> None:
        navigate(page)

    def set_mode(self, mode: str) -> None:
        match mode:  # the value comes from the page
            case "light" | "dark" | "system":
                self.theme = mode
                set_theme(mode)
            case _:
                pass

    def toggle_sidebar(self) -> None:
        self.collapsed = not self.collapsed

    def set_sidebar(self, collapsed: bool) -> None:
        self.collapsed = bool(collapsed)

    def show_help(self) -> None:
        self.help = True

    def set_interval(self, value: float, *, sid: int) -> None:
        self._put(sid, interval=value)  # `Number` has clamped it to its range

    def shutdown(self) -> None:
        for s in self.sessions:
            self._halt(s)

    def quit(self) -> None:
        self.shutdown()  # quit_app skips on_close
        quit_app()
