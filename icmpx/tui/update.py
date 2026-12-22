"""Update functions: open, close and switch tabs; start, stop and fill each session; apply settings.

A job's answers carry the id of its session and the run they belong to: the tab may have closed or started again.
"""

from __future__ import annotations

import time
from functools import partial
from typing import TYPE_CHECKING, Any

from tuitela import Field, fx, remove_at, set_at

from icmpx._models import TIME_EXCEEDED

from .jobs import Round, mtr_job, own_thread, ping_job, trace_job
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

    from icmpx._models import Hop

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


def _job(fn: Callable[[], Any], sid: int, run: int, on_progress: Callable[..., Any]) -> Any:
    """The session's one job, on a thread of its own (see `own_thread`)."""
    return fx.work(
        own_thread(fn),
        name=(JOB, sid),
        on_progress=on_progress,
        on_done=partial(done, sid=sid, run=run),
        on_error=partial(failed, sid=sid, run=run),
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
    m = _put(m, sid, running=False, ended=time.time() if s.running else s.ended)
    return m, [fx.cancel((JOB, sid)), *_focus(m, sid)]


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


def _fresh(m: State, kind: str) -> Session:
    """A new session with the next id; a Ping takes the interval of the settings."""
    s = NEW[kind](id=m.next_id)
    return s.set(interval=Field(f"{m.prefs.interval:g}", allowed=NUMBER)) if isinstance(s, Ping) else s


def new_tab(m: State, kind: str) -> Result:
    if len(m.tabs) >= MAX_TABS:
        return m, fx.toast(f"{MAX_TABS} tabs open: close one first (alt+w)", "warning")
    m = m.set(tabs=(*m.tabs, _fresh(m, kind)), next_id=m.next_id + 1)
    return set_tab(m, len(m.tabs) - 1)


def close_tab(m: State, index: int | None = None) -> Result:
    """Stop the tab's jobs and drop it; the last tab gives way to a fresh Ping."""
    index = m.tab if index is None else index
    m, cancels = stop(m, sid=m.tabs[index].id)
    tabs = remove_at(m.tabs, index)
    m = m.set(tabs=tabs or (_fresh(m, "ping"),), next_id=m.next_id + (not tabs))
    m, focus = set_tab(m, min(m.tab - (index < m.tab), len(m.tabs) - 1))
    return m, [*cancels, *focus]


def clear(m: State) -> Result:
    """Empty the open tab, stopping its run first (as the desktop does)."""
    s = m.tool
    m, cancels = stop(m, sid=s.id)
    return _put(m, s.id, error="", started=0.0, ended=0.0, **CLEARED[s.kind]), cancels


def applied(m: State, prefs: Prefs | None = None) -> State:
    """The settings dialog closed: Save gives the new Prefs (a new Ping tab takes their interval), esc or Cancel
    gives None. The open tabs keep the interval typed in them."""
    return m if prefs is None else m.set(prefs=prefs)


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
    job = partial(ping_job, hosts, float(s.interval.value), m.prefs)
    return m, [*cancels, _job(job, s.id, run, partial(got_ping, sid=s.id, run=run)), *_focus(m, s.id)]


def got_ping(m: State, replies: Round, *, sid: int, run: int) -> Result:
    """A round: each host's reply, or why it dropped out (the other hosts keep going; the run ends with the last)."""
    s = _get(m, sid)
    if not isinstance(s, Ping) or not _current(m, sid, run):
        return m
    tallies, history, error, dead = s.tallies, s.history, s.error, s.dead
    for i, reply in replies:
        host, tally = tallies[i]
        if isinstance(reply, str):
            error, dead = f"{host}: {reply}", dead + 1
            continue
        tallies = set_at(tallies, i, (host, tally.add(reply)))
        history = set_at(history, i, (*history[i], reply)[-MAX_ROWS:])
    m = _put(m, sid, tallies=tallies, history=history, error=error, dead=dead)
    return stop(m, sid=sid) if dead == len(tallies) else m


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
    """Hops past the target come from a pass whose probe to it was lost: noise. When a router answers where the
    target did, the route grew: the target is unknown again, and that row starts over as the router's."""
    s = _get(m, sid)
    if not isinstance(s, Mtr) or not _current(m, sid, run) or 0 < s.end < hop.ttl:
        return m
    reply = hop.replies[0]
    grew = hop.ttl == s.end and reply.type == TIME_EXCEEDED
    end = hop.ttl if reply.ok else 0 if grew else s.end
    hops = (s.hops + (Tally(),) * (hop.ttl - len(s.hops)))[: end or None]
    tally = (Tally() if grew else hops[hop.ttl - 1]).add(reply)
    tally = tally.set(name=hop.hostname or tally.name)
    trail = (*s.trail, reply)[-MAX_ROWS:] if hop.ttl == end else s.trail
    return _put(m, sid, end=end, hops=set_at(hops, hop.ttl - 1, tally), trail=trail)


STARTS = {"ping": start_ping, "trace": start_trace, "mtr": start_mtr}
