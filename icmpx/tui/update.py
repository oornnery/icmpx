"""Update functions: open, close and switch tabs; start, stop and fill each session; the history panel; settings.

A job's answers carry the id of its session and the run they belong to: the tab may have closed or started again.
"""

from __future__ import annotations

import copy
import time
from functools import partial
from typing import TYPE_CHECKING, Any

from tuitela import Key, fx, remove_at, set_at

from icmpx._models import TIME_EXCEEDED

from . import store
from .jobs import Round, mtr_job, ping_job, trace_job
from .state import (
    KEPT_LOOKS,
    MAX_HISTORY,
    MAX_HOSTS,
    MAX_ROWS,
    MAX_SAVED,
    MAX_TABS,
    NAMES,
    OWN_LOOKS,
    TOOLS,
    Entry,
    Kept,
    Mtr,
    Ping,
    Prefs,
    Session,
    State,
    Tally,
    Trace,
    opts,
    totals,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from tuitela import Resize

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


def _job(fn: Callable[..., Any], sid: int, run: int, on_progress: Callable[..., Any]) -> Any:
    """The session's one job. It never ends by itself, so a thread of its own: in the loop's shared pool, nine
    of them would leave the report writer waiting."""
    return fx.work(
        fn,
        name=(JOB, sid),
        own_thread=True,
        stop=True,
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


def persist(m: State) -> list[Any]:
    """Write what the store keeps, in the background; nothing when the State has no file (tests)."""
    if not m.store:
        return []
    return [fx.work(partial(store.save, m.store, store.dump(m)), name="store", on_error=not_saved)]


def not_saved(m: State, error: str) -> Result:
    return m, fx.toast(error, "error", "Not saved")


def _remember(m: State, s: Session) -> State:
    """The run that just ended, first in the history; an older run of the same tool and target gives way."""
    if not s.target:
        return m
    t = totals(s)
    entry = Entry(kind=s.kind, target=s.target, when=s.started, loss=t.loss if t.sent else None, avg=t.avg,
                  result=Kept(s))  # fmt: skip
    older = (e for e in m.history if (e.kind, e.target) != (s.kind, s.target))
    return m.set(history=(entry, *older)[:MAX_HISTORY])


def stop(m: State, *, sid: int) -> tuple[State, list[Any]]:
    s = _get(m, sid)
    if s is None:
        return m, []
    m = _put(m, sid, running=False, ended=time.time() if s.running else s.ended)
    if not s.running:
        return m, [fx.cancel((JOB, sid)), *_focus(m, sid)]
    m = _remember(m, _get(m, sid) or s)
    return m, [fx.cancel((JOB, sid)), *_focus(m, sid), *persist(m)]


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
    return stop(_put(m, sid, error=error), sid=sid)  # the error first: the history keeps the tab as it ends


# ------------------------------------------------------------ tabs


def set_tab(m: State, index: int) -> tuple[State, list[Any]]:
    m = m.set(tab=index)
    return m, _focus(m, m.tool.id)


def step_tab(m: State, delta: int) -> tuple[State, list[Any]]:
    return set_tab(m, (m.tab + delta) % len(m.tabs))


def has_tab(index: int, m: State) -> bool:
    return index < len(m.tabs)


def _fresh(m: State, kind: str) -> Session:
    """A new session with the next id; its options start from the settings."""
    return NEW[kind](id=m.next_id, opts=opts(m.prefs))


FULL = f"{MAX_TABS} tabs open: close one first (alt+w)"


def _append(m: State, kind: str) -> State:
    """A fresh `kind` after the last tab, open."""
    return m.set(tabs=(*m.tabs, _fresh(m, kind)), next_id=m.next_id + 1, tab=len(m.tabs))


def new_tab(m: State, kind: str) -> Result:
    if len(m.tabs) >= MAX_TABS:
        return m, fx.toast(FULL, "warning")
    return set_tab(_append(m, kind), len(m.tabs))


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


def applied(m: State, prefs: Prefs | None = None) -> Result:
    """The settings dialog closed: Save gives the new Prefs (new tabs start from them), esc or Cancel gives None.
    The open tabs keep the options typed in them."""
    if prefs is None:
        return m
    m = m.set(prefs=prefs)
    return m, persist(m)


def restyled(m: State, change: Any) -> Result:
    """A row of the Look dialog changed: it applies at once, and `kept` writes them all when the dialog closes."""
    if change.key == "theme":
        m = m.set(theme=change.value)
    elif change.key in KEPT_LOOKS:
        m = m.set(looks=tuple((dict(m.looks) | {change.key: change.value}).items()))
    return m if change.key in OWN_LOOKS else (m, fx.look(**{change.key: change.value}))


def themed(m: State, name: str) -> Result:
    m = m.set(theme=name)
    return m, persist(m)


def kept(m: State) -> Result:
    return m, persist(m)


def resized(m: State, msg: Resize) -> State:
    return m.set(width=msg.width, height=msg.height)


def press(m: State, key: str) -> Result:
    """A click that runs a key, as the menus do."""
    return m, fx.send(Key(key))


# ------------------------------------------------------------ the tool of a tab, the history panel


def _switch(m: State, kind: str) -> State:
    """The open tab as a fresh `kind`, keeping its id, options and host (the first one, for a route)."""
    s = m.tool
    text = s.host.value if kind == "ping" else (s.host.value.replace(",", " ").split() or [""])[0]
    new = NEW[kind](id=s.id, opts=s.opts, run=s.run)  # `run` only grows: late answers of an old run stay out
    return m.set(tabs=set_at(m.tabs, m.tab, new.set(host=new.host.set_text(text) if text else new.host)))


def pick_tool(m: State, name: str) -> Result:
    """The tool select of a tab that has not run."""
    if not m.fresh:
        return m
    return _switch(m, list(TOOLS)[NAMES.index(name)]), _focus(m, m.tool.id)


def next_tool(m: State) -> Result:
    kinds = list(TOOLS)
    return pick_tool(m, NAMES[(kinds.index(m.tool.kind) + 1) % len(kinds)])


def toggle_side(m: State) -> Result:
    m = m.set(side=not m.side_open)
    return m, fx.focus("history") if m.side_open else _focus(m, m.tool.id)


def _target(s: Session) -> str:
    return s.target or " ".join(s.host.value.replace(",", " ").split())


def pin(m: State) -> Result:
    """Save the open tab's target, or forget it when it is saved already."""
    s = m.tool
    key = (s.kind, _target(s))
    if not key[1]:
        return m
    kept = tuple(e for e in m.saved if (e.kind, e.target) != key)
    if len(kept) < len(m.saved):
        m, text = m.set(saved=kept), f"{key[1]} unpinned"
    elif len(m.saved) >= MAX_SAVED:
        return m, fx.toast(f"{MAX_SAVED} targets pinned: unpin one first", "warning")
    else:
        m, text = m.set(saved=(Entry(kind=s.kind, target=key[1]), *kept)), f"{key[1]} pinned"
    return m, [fx.toast(text), *persist(m)]


def clear_history(m: State) -> Result:
    """Ask before forgetting the recent runs; the pinned targets stay."""
    question = "Clear the recent runs and their results? Pinned targets stay."
    return m, fx.confirm(question, yes="Clear", danger=True, on_yes=forget_history)


def forget_history(m: State) -> Result:
    m = m.set(history=())
    return m, [fx.toast("History cleared"), *persist(m)]


def set_dns(m: State, on: bool) -> State:
    """The names switch of the open tab."""
    s = m.tool
    return _put(m, s.id, opts=s.opts.set(dns=on))


def _fill(m: State, entry: Entry) -> State:
    """The open tab, which has not run, with the tool, target and results of `entry`."""
    m = _switch(m, entry.kind)
    s = m.tool
    if entry.result is not None:
        kept = entry.result.session  # `run` grows: late answers of this tab's last run stay out
        s = kept.set(id=s.id, run=s.run + 1, host=s.host, pick=s.pick, opts=copy.deepcopy(kept.opts))
    return m.set(tabs=set_at(m.tabs, m.tab, s.set(host=s.host.set_text(entry.target))))


def open_entry(m: State, entry: Entry) -> Result:
    """Show a run of the history as it ended, stopped; a target without results fills the tab in. In the open tab
    while it has not run, else a new one."""
    if not m.fresh:
        if len(m.tabs) >= MAX_TABS:
            return m, fx.toast(FULL, "warning")
        m = _append(m, entry.kind)
    return set_tab(_fill(m, entry), m.tab)


def run_entry(m: State, entry: Entry) -> Result:
    """Run a target of the empty page, in its tab."""
    return start_current(_fill(m, entry)) if m.fresh else m


# ------------------------------------------------------------ the tools


def start_current(m: State) -> Result:
    return STARTS[m.tool.kind](m)


def start_ping(m: State) -> Result:
    s = m.tool
    if not isinstance(s, Ping):
        return m
    hosts = tuple(dict.fromkeys(s.host.value.replace(",", " ").split()))
    prefs = s.opts.prefs("ping")
    error = "enter one or more hosts" if not hosts else f"at most {MAX_HOSTS} hosts in a tab"
    if isinstance(prefs, str) or not 0 < len(hosts) <= MAX_HOSTS:
        return _put(m, s.id, error=prefs if isinstance(prefs, str) else error)
    m, cancels = stop(m, sid=s.id)  # enter in a field starts again while running
    m, run = _begin(m, s, " ".join(hosts))
    m = _put(m, s.id, tallies=tuple((host, Tally()) for host in hosts), history=((),) * len(hosts))
    job = partial(ping_job, hosts, prefs.interval, prefs)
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
    prefs = s.opts.prefs(s.kind)
    if not host or isinstance(prefs, str):
        return _put(m, s.id, error=prefs if isinstance(prefs, str) else "enter a host")
    m, cancels = stop(m, sid=s.id)
    m, run = _begin(m, s, host)
    got = partial(got, sid=s.id, run=run)
    return m, [*cancels, _job(partial(job, host, prefs), s.id, run, got), *_focus(m, s.id)]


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
