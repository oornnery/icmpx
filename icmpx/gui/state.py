"""The app state: open sessions (one tab each, any tool, run in parallel), recent runs, saved targets, the defaults
for new tabs and every handler the views call."""

import dataclasses
import json
import math
import threading
import time
import zlib
from functools import partial
from pathlib import Path
from typing import Any, Literal

from ardor import (
    Field,
    Look,
    State,
    WorkspaceLayout,
    WorkspacePane,
    background,
    cancel,
    close_doc,
    export_chart,
    export_page,
    open_doc,
    quit_app,
    save_file,
    set_theme,
    toast,
)
from ardor.theme import ACCENTS, BASES, RADII, SCALES

from icmpx import Stats

from . import export, history, jobs

# tool: (title, icon, default target)
TOOLS = {
    "ping": ("Ping", "activity", "1.1.1.1 8.8.8.8"),
    "trace": ("Traceroute", "route", "1.1.1.1"),
    "mtr": ("MTR", "waypoints", "1.1.1.1"),
}
CHARTS = ("ping", "mtr")  # tools whose tab has a chart
MAX_SESSIONS = 9  # open tabs: one per number key
MAX_HOSTS = 10  # per ping, as in the terminal UI
MAX_ROUNDS = 60  # ping rounds kept for the chart, per host
MAX_RECENT = 50  # runs kept in the sidebar and the store
MAX_SAVED = 50
RESULT_BYTES = 256 * 1024  # of one run's results: MAX_RECENT of them fit in the 16 MiB of `App.data`
DAY_S = 86400
MAX_TARGET = 1024  # characters of a target kept in the store: ten long host names
THEMES = ("light", "dark", "system")
LOOKS: dict[str, tuple[Any, ...]] = {  # what the Colors panel offers; its mode is `Icmp.theme`
    "base": tuple(BASES),
    "accent": ("default", *ACCENTS),
    "radius": RADII,
    "scale": SCALES,
    "motion": (True, False),
}
MAX_TIMEOUT = 10.0  # seconds, as in the terminal UI
MAX_PAYLOAD = 65499  # 65535 - IP header (20) - ICMP header (8): the largest echo payload
MIN_INTERVAL = 0.2  # seconds between ping rounds, as in the terminal UI
MAX_INTERVAL = 10.0
RANGES = {  # of the number settings, also the ranges of the dialog and of each tab's options
    "timeout": (0.1, MAX_TIMEOUT),
    "size": (0, MAX_PAYLOAD),
    "ping_interval": (MIN_INTERVAL, MAX_INTERVAL),
    "max_hops": (1, 255),
    "trace_probes": (1, 10),
}
# per-tab options and the setting each one starts from
OPTIONS = {
    "interval": "ping_interval",
    "timeout": "timeout",
    "size": "size",
    "max_hops": "max_hops",
    "probes": "trace_probes",
    "resolve": "resolve_names",
}
SETTINGS = tuple(OPTIONS.values())


class Session(State):
    """One tab: its tool, target, options, job and results. `run` counts its starts: an answer from an earlier start,
    still in the queue, is dropped. The tool can change until the first start."""

    id: int = 0
    tool: str = "ping"
    target: Field = Field("")
    started: str = ""  # the target of the last start, for the tab title
    running: bool = False
    run: int = 0
    error: str = ""
    rows: tuple[Any, ...] = ()  # ping: (host, address or None, Stats); traceroute: Hop; MTR: jobs.MtrRow
    history: tuple[tuple[float | None, ...], ...] = ()  # ping: one RTT per host per round, None when lost
    addr: str = ""  # MTR: the target's address; the last hop is the destination when it matches
    began: float = 0.0  # wall clock of the last start and of its end, for the elapsed time
    ended: float = 0.0
    interval: float = 1.0
    timeout: float = 1.0
    size: int = 0
    max_hops: int = 30
    probes: int = 3
    resolve: bool = True
    halt: threading.Event | None = None  # set by Stop, so the job leaves its pause at once (see jobs)

    @property
    def title(self) -> str:
        return TOOLS[self.tool][0]

    @property
    def label(self) -> str:
        return f"{self.title} {self.started}" if self.started else f"New {self.title}"

    @property
    def fresh(self) -> bool:
        """No run on screen: never started, or stopped and cleared."""
        return not self.running and not self.began

    @property
    def elapsed(self) -> float:
        return ((self.ended if not self.running else time.time()) - self.began) if self.began else 0.0

    @property
    def summary(self) -> str:
        """One line for the sidebar: loss and average (ping), hops (traceroute), hops and worst loss (MTR)."""
        if not self.rows:
            return "no answer" if self.error else "--"
        if self.tool == "ping":
            sent, received, avg = totals(self.rows)
            loss = 100 * (sent - received) / sent if sent else 0.0
            return f"{loss:.0f}% loss · {avg:.1f} ms" if avg is not None else f"{loss:.0f}% loss"
        if self.tool == "trace":
            return f"{len(self.rows)} hops"
        worst = max((st.loss for _, addr, _, st in self.rows if addr != "*"), default=0.0)
        return f"{len(self.rows)} hops · {worst:.0f}% worst"


def totals(rows: tuple[tuple[str, str | None, Stats], ...]) -> tuple[int, int, float | None]:
    """Ping: probes sent and received over every host, and the mean RTT of the answers."""
    sent = sum(st.sent for _, _, st in rows)
    received = sum(st.received for _, _, st in rows)
    weighted = sum((st.avg or 0) * st.received for _, _, st in rows)
    return sent, received, weighted / received if received else None


def new_session(sid: int, tool: str, interval: float = 1.0, **options: Any) -> Session:
    return Session(id=sid, tool=tool, target=Field(TOOLS[tool][2]), interval=interval, **options)


def _docs(layout: WorkspaceLayout) -> set[str]:
    return {doc for pane in layout.panes for doc in pane.tabs}


def _key(sid: int) -> str:
    return f"session-{sid}"


Recent = tuple[str, str, float, str, dict[str, Any] | None]  # tool, target, when, summary, results (`history.pack`)
Saved = tuple[str, str]  # tool, target


class Icmp(State):
    palette: bool = False
    help: bool = False  # the shortcuts dialog
    settings: bool = False  # the settings dialog
    collapsed: bool = False  # the sidebar shows only its icons
    theme: Literal["light", "dark", "system"] = "system"
    look: Look = Look()  # colors, corners, scale and animations
    # defaults for new tabs
    timeout: float = 1.0
    size: int = 0
    ping_interval: float = 1.0
    max_hops: int = 30
    trace_probes: int = 3
    resolve_names: bool = True

    sessions: tuple[Session, ...] = dataclasses.field(default_factory=lambda: (new_session(1, "ping"),))
    tabs: WorkspaceLayout = WorkspaceLayout(WorkspacePane(("1",), "1"))  # a session lives as long as its tab
    current: int = 1  # the session keys and menus act on, while its tab shows; 0 when none
    next_id: int = 2

    recent: tuple[Recent, ...] = ()  # newest first
    saved: tuple[Saved, ...] = ()
    query: Field = Field("")  # the sidebar filter
    prefs: Any = None  # ardor's `app.prefs`: the settings, look and saved targets are written there when they change
    data: Any = None  # ardor's `app.data`: the recent runs with their results
    socket_mode: str = ""  # shown by the header's status
    version: str = ""

    def find(self, sid: int) -> Session | None:
        return next((x for x in self.sessions if x.id == sid), None)

    def session(self) -> Session | None:
        """The session on screen: the current one if its tab shows, else the first pane's tab."""
        showing = [int(pane.active) for pane in self.tabs.panes]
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
            if s.running:
                self._remember(s.set(running=False, ended=time.time()))
        self.sessions = tuple(x for x in self.sessions if x.id != sid)

    # tabs

    def open(self, tool: str, target: str | None = None, pane: int | None = None) -> None:
        """A new tab of `tool`, with the defaults from the settings, in that pane (ardor's choice when None)."""
        if tool not in TOOLS:  # the value comes from the page
            return
        if len(self.sessions) >= MAX_SESSIONS:
            toast(f"At most {MAX_SESSIONS} tabs: close one first", tone="warning")
            return
        sid, self.next_id = self.next_id, self.next_id + 1
        options = {name: getattr(self, setting) for name, setting in OPTIONS.items()}
        x = new_session(sid, tool, **options)
        self.sessions = (*self.sessions, x if target is None else x.set(target=Field(target)))
        self.tabs = open_doc(self.tabs, str(sid), pane)
        self.current = sid

    def new_tab(self) -> None:
        """A Ping tab: the tool is picked in the tab."""
        self.open("ping")

    def new_tab_in(self, pane: int) -> None:
        """The + of that pane. Not a default on `new_tab`: ardor sends a value only to a required parameter."""
        self.open("ping", pane=pane)

    def show(self, sid: int) -> None:
        if self.find(sid) is not None:
            self.tabs = open_doc(self.tabs, str(sid))
            self.current = sid

    def jump(self, index: int) -> None:
        """The tab number `index`, in reading order."""
        docs = [doc for pane in self.tabs.panes for doc in pane.tabs]
        if index < len(docs):
            self.show(int(docs[index]))

    def close(self, sid: int | None = None) -> None:
        """Close the session's tab and stop its job."""
        x = self.find(sid) if sid is not None else self.session()
        if x is not None:
            self.tabs = close_doc(self.tabs, str(x.id))
            self._drop(x.id)

    def set_tabs(self, layout: WorkspaceLayout) -> None:
        """A tab was clicked, moved, split or closed: a closed tab's session stops and goes."""
        for doc in _docs(self.tabs) - _docs(layout):
            self._drop(int(doc))
        shown = {pane.active for pane in layout.panes} - {pane.active for pane in self.tabs.panes}
        if shown:
            self.current = int(shown.pop())
        self.tabs = layout

    def set_tool(self, tool: str, *, sid: int) -> None:
        """Change a tab's tool while it has no run on screen; the target follows when it is still the old default."""
        if (x := self.find(sid)) is None or not x.fresh or tool not in TOOLS:
            return
        target = TOOLS[tool][2] if x.target.value == TOOLS[x.tool][2] else x.target.value
        self._put(sid, tool=tool, target=Field(target))

    def set_option(self, value: Any, *, sid: int, name: str) -> None:
        if name in OPTIONS and self.find(sid) is not None:
            self._put(sid, **{name: value})  # `Number` has clamped it to its range

    # the session's job

    def _job(self, s: Session, halt: threading.Event) -> tuple[Any, tuple[Any, ...], str] | None:
        """The job, its arguments (the tab's options) and the label target; None when the target is empty."""
        if s.tool == "ping":
            names = jobs.hosts(s.target.value)
            return (jobs.ping_job, (names, s.interval, s.timeout, s.size, halt), " ".join(names)) if names else None
        if not (host := s.target.value.strip()):
            return None
        if s.tool == "trace":
            return jobs.trace_job, (host, s.timeout, s.size, s.max_hops, s.probes, s.resolve, halt), host
        return jobs.mtr_job, (host, s.timeout, s.size, s.max_hops, s.resolve, halt), host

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
        self._put(s.id, started=started, began=time.time(), ended=0.0, **changes)
        guard = {"sid": s.id, "run": run}
        background(
            fn,
            *args,
            key=_key(s.id),
            on_progress=partial(Icmp.progress, **guard),
            on_done=partial(Icmp.done, **guard),
            on_error=partial(Icmp.failed, **guard),
        )

    def quick(self, target: str, *, sid: int) -> None:
        """A one-click target of an empty tab: fill it in and start."""
        if (x := self.find(sid)) is not None and not x.running:
            self._put(sid, target=Field(target))
            self.start(sid)

    def stop(self, sid: int | None = None) -> None:
        if (s := self.session() if sid is None else self.find(sid)) is not None:
            self._halt(s)
            if s.running:
                self._end(s.id)

    def toggle(self) -> None:
        """Start the session on screen, or stop it if it runs."""
        if (s := self.session()) is not None:
            if s.running:
                self.stop(s.id)
            else:
                self.start(s.id)

    def clear(self, sid: int | None = None) -> None:
        """Stop that session, or the one on screen, and empty its results."""
        if (s := self.session() if sid is None else self.find(sid)) is not None:
            self.stop(s.id)
            self._put(s.id, rows=(), history=(), addr="", error="", began=0.0, ended=0.0)

    def _end(self, sid: int, **changes: Any) -> None:
        self._put(sid, running=False, ended=time.time(), **changes)
        if (s := self.find(sid)) is not None:
            self._remember(s)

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
            self._end(sid)

    def failed(self, exc: Exception, *, sid: int, run: int) -> None:
        if (s := self.find(sid)) is not None and s.run == run:
            self._put(sid, running=False, ended=time.time())  # first: whatever the text, the tab gets Start back
            self._put(sid, error=jobs.describe(exc))
            if (s := self.find(sid)) is not None:
                self._remember(s)

    # recent runs and saved targets

    def _remember(self, s: Session) -> None:
        """A finished run goes first in the recent list and replaces any older run of the same tool and target."""
        result = {"options": {name: getattr(s, name) for name in OPTIONS}, **history.pack(s)}
        kept = result if len(json.dumps(result)) <= RESULT_BYTES else None
        entry = (s.tool, s.started[:MAX_TARGET], round(s.began or time.time()), s.summary, kept)
        rest = tuple(r for r in self.recent if r[:2] != entry[:2])
        self.recent = (entry, *rest)[:MAX_RECENT]
        self._store("recent", self.recent, self.data)

    def reopen(self, entry: Any) -> None:
        """Show the results of a recent (tool, target) as they were when it ended; Start runs it again."""
        if (pick := _entry(entry)) is None or not self._fill(*pick):
            return
        run = next((r for r in self.recent if r[:2] == pick), None)
        x = self.find(self.current)
        if run is not None and x is not None and (changes := _results(run)) is not None:
            self._put(x.id, started=pick[1], run=x.run + 1, **changes)

    def use_saved(self, entry: Any) -> None:
        """Fill a tab in with a saved (tool, target), ready to start."""
        if (pick := _entry(entry)) is not None:
            self._fill(*pick)

    def _fill(self, tool: str, target: str) -> bool:
        """Put them in the tab on screen when it has no run, else in a new tab; False when there is no room for one."""
        x = self.session()
        if x is None or not x.fresh:
            before = self.next_id
            self.open(tool, target)
            return self.next_id != before
        self._put(x.id, tool=tool, target=Field(target))
        self.current = x.id
        return True

    def _save_target(self, entry: Saved) -> None:
        if entry in self.saved:
            return
        if len(self.saved) >= MAX_SAVED:
            toast(f"At most {MAX_SAVED} saved targets", tone="warning")
            return
        self.saved = (*self.saved, entry)
        self._store("saved", self.saved)

    def save_current(self, sid: int | None = None) -> None:
        """Save the target of that tab, or of the one on screen."""
        if (x := self.session() if sid is None else self.find(sid)) is not None and (target := x.target.value.strip()):
            self._save_target((x.tool, target[:MAX_TARGET]))

    def unsave(self, entry: Any) -> None:
        if (pick := _entry(entry)) in self.saved:
            self.saved = tuple(x for x in self.saved if x != pick)
            self._store("saved", self.saved)

    def clear_recent(self) -> None:
        self.recent = ()
        self._store("recent", (), self.data)
        self._store("recent", ())  # 0.2.4 and older kept them in the prefs

    def _store(self, key: str, value: Any, store: Any = None) -> None:
        """Write to `store`, or to the prefs."""
        if (store := store or self.prefs) is None:
            return
        try:
            store.set(key, value)
        except ValueError as exc:  # too big or not JSON: the values stay in memory
            toast(f"Could not save {key}: {exc}", tone="destructive")

    # export

    def export_csv(self, sid: int | None = None) -> None:
        """Ask where to save the session's results as CSV (a download in --web)."""
        if (s := self.session() if sid is None else self.find(sid)) is None or not s.rows:
            toast("Nothing to export yet", tone="warning")
            return
        save_file(partial(Icmp.write_csv, sid=s.id), name=f"icmpx-{s.tool}-{s.id}.csv", types=("CSV (*.csv)",))

    def write_csv(self, path: str, *, sid: int) -> None:
        if (s := self.find(sid)) is None:
            return
        path = path if Path(path).suffix else f"{path}.csv"
        try:
            export.write_csv(path, export.table(s))
        except OSError as exc:
            toast(f"Could not save: {exc.strerror or exc}", tone="destructive")
            return
        toast(f"Saved {path}", tone="success")

    def save_chart(self, sid: int | None = None) -> None:
        if (s := self.session() if sid is None else self.find(sid)) is None or s.tool not in CHARTS or not s.rows:
            toast("No chart in this tab yet", tone="warning")
            return
        export_chart(f"chart-{s.id}", name=f"icmpx-{s.tool}-{s.id}.png")

    def save_page(self) -> None:
        """A PNG of the whole window (desktop app only)."""
        save_file(Icmp.write_page, name="icmpx.png", types=("PNG image (*.png)",))

    def write_page(self, path: str) -> None:
        # in --web ardor raises NotImplementedError when the picture is taken and shows it as an error
        export_page(path if path.lower().endswith(".png") else f"{path}.png", on_done=Icmp.page_saved)

    def page_saved(self, path: str) -> None:
        toast(f"Saved {path}", tone="success")

    # app

    def set_mode(self, mode: str) -> None:
        match mode:  # the value comes from the page
            case "light" | "dark" | "system":
                self.theme = mode
                set_theme(mode)  # ardor keeps it in the store
            case _:
                pass

    def set_look(self, look: Look) -> None:
        """The Colors panel sends the whole look, already checked by ardor."""
        self.look = look
        self._store("look", {name: getattr(look, name) for name in LOOKS})
        if look.mode != self.theme:
            self.set_mode(look.mode)

    def set_setting(self, value: Any, *, name: str) -> None:
        if name in SETTINGS:
            setattr(self, name, value)  # `Number` has clamped it to its range
            self._store("settings", {key: getattr(self, key) for key in SETTINGS})

    def toggle_sidebar(self) -> None:
        self.set_sidebar(not self.collapsed)

    def set_sidebar(self, collapsed: bool) -> None:
        self.collapsed = bool(collapsed)
        self._store("collapsed", self.collapsed)

    def show_palette(self) -> None:
        self.palette = True

    def show_help(self) -> None:
        self.help = True

    def show_settings(self) -> None:
        self.settings = True

    def shutdown(self) -> None:
        """The app is closing: every run stops and goes to the history, as with Stop."""
        for s in self.sessions:
            self.stop(s.id)

    def quit(self) -> None:
        self.shutdown()  # quit_app skips on_close
        quit_app()


def _stored_runs(prefs: Any, data: Any, default: tuple[Recent, ...]) -> Any:
    """The recent runs from the data; before the first run is stored there, those 0.2.4 and older left in the prefs.
    That old copy goes once the data has been read back from the disk, not before."""
    if not isinstance(runs := data.get("recent"), list):
        return prefs.get("recent", list(default))
    if prefs.get("recent"):
        prefs.set("recent", [])
    return runs


def restore(state: Icmp, prefs: Any, data: Any, theme: str) -> Icmp:
    """The state with what the store kept; the state's own values where it kept nothing. Anything malformed is
    dropped and a number out of range is brought back into it: a broken file is never fatal."""
    latest = time.time() + DAY_S  # a run time past this is not real
    stored = prefs.get("settings", {})
    settings = {k: _setting(k, v) for k, v in stored.items() if k in SETTINGS} if isinstance(stored, dict) else {}
    recent = tuple(
        (tool, target, when, summary, *(result or (None,)))
        for tool, target, when, summary, *result in _rows(_stored_runs(prefs, data, state.recent), 4, 5)
        if tool in TOOLS
        and isinstance(target, str)
        and _number(when)
        and 0 <= when <= latest
        and isinstance(summary, str)
        and (result in ([], [None]) or _results((tool, target, when, summary, *result)) is not None)
    )[:MAX_RECENT]
    saved = tuple(
        (tool, target)
        for tool, target in _rows(prefs.get("saved", list(state.saved)), 2)
        if tool in TOOLS and isinstance(target, str)
    )[:MAX_SAVED]
    collapsed = prefs.get("collapsed", state.collapsed) is True
    mode = theme if theme in THEMES else state.theme
    changes = {k: v for k, v in settings.items() if v is not None}
    look = _look(prefs.get("look"), state.look)
    kept = {"recent": recent, "saved": saved, "collapsed": collapsed, "look": look, "theme": mode}
    s = state.set(prefs=prefs, data=data, **kept, **changes)
    options = {name: getattr(s, setting) for name, setting in OPTIONS.items()}
    return s.set(sessions=tuple(x.set(**options) if not x.run else x for x in s.sessions))


def _number(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool) and math.isfinite(value)


def entry_key(tool: str, target: str) -> str:
    """A key for a recent or saved row that follows the entry, not its place in the list."""
    return f"{tool}-{zlib.crc32(target.encode()):08x}"


def _results(run: Recent) -> dict[str, Any] | None:
    """The tab's fields for the kept results of a run, or None when it has none or they are malformed."""
    tool, _, when, _, stored = run
    if stored is None or (changes := history.unpack(tool, stored)) is None:
        return None
    if not isinstance(kept := stored.get("options"), dict):
        return None
    options = {name: _setting(setting, kept.get(name)) for name, setting in OPTIONS.items()}
    if None in options.values():
        return None
    began = when or 1  # 0 would read as "never ran"
    ended = began + changes.pop("elapsed")
    return {**changes, **options, "began": began, "ended": ended}


def _entry(value: Any) -> Saved | None:
    """A (tool, target) sent by a sidebar row or the palette, or None."""
    if not isinstance(value, list | tuple) or len(value) != 2:
        return None
    tool, target = value
    return (tool, target) if isinstance(tool, str) and tool in TOOLS and isinstance(target, str) else None


def _setting(name: str, value: Any) -> Any:
    """A stored setting in the type and range the dialog gives it, or None."""
    if name == "resolve_names":
        return value if isinstance(value, bool) else None
    if not _number(value):
        return None
    low, high = RANGES[name]
    kind = type(getattr(Icmp(), name))
    return kind(min(max(value, low), high))


def _look(stored: Any, default: Look) -> Look:
    """The stored look, with only the values the panel offers."""
    if not isinstance(stored, dict):
        return default
    kept = {name: next((o for o in options if o == stored.get(name)), None) for name, options in LOOKS.items()}
    return dataclasses.replace(default, **{name: value for name, value in kept.items() if value is not None})


def _rows(value: Any, *widths: int) -> list[list[Any]]:
    if not isinstance(value, list):
        return []
    return [row for row in value if isinstance(row, list | tuple) and len(row) in widths]
