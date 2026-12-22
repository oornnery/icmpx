"""Update functions: open, close and switch tabs; start, stop and fill each session; apply settings.

A job's answers carry the id of its session and the run they belong to: the tab may have closed or started again.
"""

from __future__ import annotations

import time
from functools import partial
from typing import TYPE_CHECKING, Any

from tuitela import Field, fx, remove_at, set_at

from .jobs import mtr_job, ping_job, trace_job
from .state import (
    MAX_HOSTS,
    MAX_INTERVAL,
    MAX_ROWS,
    MAX_TABS,
    MIN_INTERVAL,
    NUMBER,
    TOOLS,
    Mtr,
    Ping,
    Prefs,
    Session,
    State,
    Tally,
    Trace,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from icmpx._models import Hop, Reply

Result = State | tuple[State, Any]  # what an update function returns: the model, or the model and a cmd
JOB = "job"  # first part of a job's name: (JOB, session id) or, for a Ping host, (JOB, session id, host)
NEW = {"ping": Ping, "trace": Trace, "mtr": Mtr}
CLEARED = {
    "ping": {"tallies": (), "history": (), "dead": 0},
    "trace": {"hops": ()},
    "mtr": {"hops": (), "end": 0, "trail": ()},
}


def _index(m: State, sid: int) -> int | None:
    return next((i for i, s in enumerate(m.tabs) if s.id == sid), None)


def _get(m: State, sid: int) -> Session | None:
    i = _index(m, sid)
    return None if i is None else m.tabs[i]


def _put(m: State, sid: int, **changes: Any) -> State:
    i = _index(m, sid)
    return m if i is None else m.set(tabs=set_at(m.tabs, i, m.tabs[i].set(**changes)))


def _begin(m: State, s: Session, target: str) -> tuple[State, int]:
    run = s.run + 1
    changes = {"running": True, "run": run, "error": "", "target": target, "started": time.time(), "ended": 0.0}
    return _put(m, s.id, **changes, **CLEARED[s.kind]), run


def _current(m: State, sid: int, run: int) -> bool:
    s = _get(m, sid)
    return s is not None and s.running and s.run == run


def _job(
    fn: Callable[[], Any],
    sid: int,
    run: int,
    on_progress: Callable[..., Any],
    *,
    name: Any = None,
    on_error: Callable[..., Any] | None = None,
) -> Any:
    return fx.work(
        fn,
        name=name or (JOB, sid),
        on_progress=on_progress,
        on_done=partial(done, sid=sid, run=run),
        on_error=on_error or partial(failed, sid=sid, run=run),
    )


def _focus(m: State, sid: int) -> list[Any]:
    """Focus lands where the next action is: the host field when idle (enter starts), Stop while running. Stop
    also keeps the text cursor hidden while frames come in: a visible one is moved across the screen on each."""
    if m.tool.id != sid:  # a run in another tab ended: leave the focus where the user is
        return []
    return [fx.focus(f"stop-{sid}" if m.running else f"tabs.{m.tab}.host")]


def stop(m: State, *, sid: int) -> tuple[State, list[Any]]:
    s = _get(m, sid)
    if s is None:
        return m, []
    names = [(JOB, sid, host) for host, _ in s.tallies] if isinstance(s, Ping) else [(JOB, sid)]
    m = _put(m, sid, running=False, ended=time.time() if s.running else s.ended)
    return m, [*(fx.cancel(name) for name in names), *_focus(m, sid)]


def stop_current(m: State) -> Result:
    return stop(m, sid=m.tool.id)


def done(m: State, *, sid: int, run: int) -> Result:
    """A job of an earlier run that ends late must not stop the current one."""
    s = _get(m, sid)
    if s is None or not _current(m, sid, run):
        return m
    m, cancels = stop(m, sid=sid)
    return m, [*cancels, fx.toast(f"{TOOLS[s.kind]} {s.target} finished", "success")]


def failed(m: State, error: str, *, sid: int, run: int) -> Result:
    s = _get(m, sid)
    if s is None or s.run != run:
        return m
    m, cancels = stop(m, sid=sid)
    return _put(m, sid, error=error), cancels


# ------------------------------------------------------------ tabs


def set_tab(m: State, index: int) -> tuple[State, list[Any]]:
    m = m.set(tab=index)
    return m, _focus(m, m.tool.id)


def step_tab(m: State, delta: int) -> tuple[State, list[Any]]:
    return set_tab(m, (m.tab + delta) % len(m.tabs))


def has_tab(index: int, m: State) -> bool:
    return index < len(m.tabs)


def new_tab(m: State, kind: str) -> Result:
    if len(m.tabs) >= MAX_TABS:
        return m, fx.toast(f"{MAX_TABS} tabs open: close one first (alt+w)", "warning")
    s = NEW[kind](id=m.next_id)
    if isinstance(s, Ping):
        s = s.set(interval=Field(f"{m.prefs.interval:g}", allowed=NUMBER))
    m = m.set(tabs=(*m.tabs, s), next_id=m.next_id + 1)
    return set_tab(m, len(m.tabs) - 1)


def close_tab(m: State, index: int | None = None) -> Result:
    """Stop the tab's jobs and drop it; the last tab gives way to a fresh Ping."""
    index = m.tab if index is None else index
    m, cancels = stop(m, sid=m.tabs[index].id)
    tabs = remove_at(m.tabs, index)
    m = m.set(tabs=tabs or (Ping(id=m.next_id),), next_id=m.next_id + (not tabs))
    m, focus = set_tab(m, min(m.tab - (index < m.tab), len(m.tabs) - 1))
    return m, [*cancels, *focus]


def clear(m: State) -> State:
    s = m.tool
    return _put(m, s.id, error="", started=0.0, ended=0.0, **CLEARED[s.kind])


def applied(m: State, prefs: Prefs | None = None) -> State:
    """The settings dialog closed: Save gives the new Prefs, esc or Cancel gives None."""
    if prefs is None:
        return m
    interval = f"{prefs.interval:g}"
    tabs = tuple(s.set(interval=Field(interval, allowed=NUMBER)) if isinstance(s, Ping) else s for s in m.tabs)
    return m.set(prefs=prefs, tabs=tabs)


# ------------------------------------------------------------ the tools


def start_current(m: State) -> Result:
    return STARTS[m.tool.kind](m)


def _ping_error(hosts: tuple[str, ...], interval: str) -> str:
    try:
        seconds = float(interval)
    except ValueError:
        seconds = 0.0
    if not hosts or not MIN_INTERVAL <= seconds <= MAX_INTERVAL:
        return f"enter hosts and an interval between {MIN_INTERVAL} and {MAX_INTERVAL} s"
    return f"at most {MAX_HOSTS} hosts in a tab" if len(hosts) > MAX_HOSTS else ""


def start_ping(m: State) -> Result:
    s = m.tool
    if not isinstance(s, Ping):
        return m
    hosts = tuple(dict.fromkeys(s.host.value.replace(",", " ").split()))
    if error := _ping_error(hosts, s.interval.value):
        return _put(m, s.id, error=error)
    m, cancels = stop(m, sid=s.id)  # enter in a field starts again while running
    m, run = _begin(m, s, " ".join(hosts))
    m = _put(m, s.id, tallies=tuple((host, Tally()) for host in hosts), history=((),) * len(hosts))
    jobs = [
        _job(
            partial(ping_job, host, float(s.interval.value), m.prefs),
            s.id,
            run,
            partial(got_ping, sid=s.id, run=run, index=i),
            name=(JOB, s.id, host),
            on_error=partial(ping_failed, sid=s.id, run=run, host=host),
        )
        for i, host in enumerate(hosts)
    ]
    return m, [*cancels, *jobs, *_focus(m, s.id)]


def got_ping(m: State, reply: Reply, *, sid: int, run: int, index: int) -> State:
    s = _get(m, sid)
    if not isinstance(s, Ping) or not _current(m, sid, run):
        return m
    host, tally = s.tallies[index]
    history = set_at(s.history, index, (*s.history[index], reply)[-MAX_ROWS:])
    return _put(m, sid, tallies=set_at(s.tallies, index, (host, tally.add(reply))), history=history)


def ping_failed(m: State, error: str, *, sid: int, run: int, host: str) -> Result:
    """Only this host's job ended: the other hosts keep going, and the run ends with the last one."""
    s = _get(m, sid)
    if not isinstance(s, Ping) or not _current(m, sid, run):
        return m
    m = _put(m, sid, error=f"{host}: {error}", dead=s.dead + 1)
    return stop(m, sid=sid) if s.dead + 1 == len(s.tallies) else m


def _start_route(m: State, job: Callable[..., Any], got: Callable[..., Any]) -> Result:
    """Traceroute and MTR: one host, one job."""
    s = m.tool
    host = s.host.value.strip()
    if not host:
        return _put(m, s.id, error="enter a host")
    m, run = _begin(m, s, host)
    return m, [_job(partial(job, host, m.prefs), s.id, run, partial(got, sid=s.id, run=run)), *_focus(m, s.id)]


def start_trace(m: State) -> Result:
    return _start_route(m, trace_job, got_hop)


def got_hop(m: State, hop: Hop, *, sid: int, run: int) -> State:
    s = _get(m, sid)
    return _put(m, sid, hops=(*s.hops, hop)) if isinstance(s, Trace) and _current(m, sid, run) else m


def start_mtr(m: State) -> Result:
    return _start_route(m, mtr_job, got_mtr)


def got_mtr(m: State, hop: Hop, *, sid: int, run: int) -> State:
    s = _get(m, sid)
    if not isinstance(s, Mtr) or not _current(m, sid, run) or 0 < s.end < hop.ttl:
        return m
    reply = hop.replies[0]
    end = hop.ttl if reply.ok else s.end
    hops = (s.hops + (Tally(),) * (hop.ttl - len(s.hops)))[: end or None]
    tally = hops[hop.ttl - 1].add(reply)
    tally = tally.set(name=hop.hostname or tally.name)
    trail = (*s.trail, reply)[-MAX_ROWS:] if hop.ttl == end else s.trail
    return _put(m, sid, end=end, hops=set_at(hops, hop.ttl - 1, tally), trail=trail)


STARTS = {"ping": start_ping, "trace": start_trace, "mtr": start_mtr}
