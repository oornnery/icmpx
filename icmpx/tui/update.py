"""Update functions: start, stop and fill each tool; switch tabs; apply settings."""

from __future__ import annotations

import time
from functools import partial
from typing import TYPE_CHECKING, Any, cast

from tuitela import Field, fx, set_at

from .jobs import mtr_job, multi_job, ping_job, trace_job
from .state import MAX_INTERVAL, MAX_ROWS, MIN_INTERVAL, NUMBER, TABS, TOOLS, Prefs, State, Tally, Tool

if TYPE_CHECKING:
    from collections.abc import Callable

    from icmpx._models import Hop, Reply

Result = State | tuple[State, Any]  # what an update function returns: the model, or the model and a cmd
INPUTS = {"ping": "ping.host", "multi": "multi.hosts", "trace": "trace.host", "mtr": "mtr.host"}
CLEARED = {"ping": {"replies": (), "tally": Tally()}, "multi": {"tallies": (), "history": ()}, "trace": {"hops": ()},
           "mtr": {"hops": (), "end": 0}}  # fmt: skip


def _tool(m: State, tab: str) -> Tool:
    return cast("Tool", getattr(m, tab))


def _put(m: State, tab: str, **changes: Any) -> State:
    return m.set(**{tab: _tool(m, tab).set(**changes)})


def _begin(m: State, tab: str, target: str) -> tuple[State, int]:
    run = _tool(m, tab).run + 1
    m = _put(m, tab, running=True, run=run, error="", target=target, started=time.time(), ended=0.0, **CLEARED[tab])
    return m, run


def _current(m: State, tab: str, run: int) -> bool:
    tool = _tool(m, tab)
    return tool.running and tool.run == run


def _job(
    fn: Callable[[], Any],
    tab: str,
    run: int,
    on_progress: Callable[..., Any],
    *,
    name: Any = None,
    on_error: Callable[..., Any] | None = None,
) -> Any:
    return fx.work(
        fn,
        name=name or tab,
        on_progress=on_progress,
        on_done=partial(done, tab=tab, run=run),
        on_error=on_error or partial(failed, tab=tab, run=run),
    )


def stop(m: State, *, tab: str) -> tuple[State, list[Any]]:
    names = [("multi", host) for host, _ in m.multi.tallies] if tab == "multi" else [tab]
    tool = _tool(m, tab)
    m = _put(m, tab, running=False, ended=time.time() if tool.running else tool.ended)
    return m, [fx.cancel(name) for name in names]


def stop_current(m: State) -> Result:
    return stop(m, tab=m.name)


def done(m: State, *, tab: str, run: int) -> Result:
    """A job of an earlier run that ends late must not stop the current one."""
    if not _current(m, tab, run):
        return m
    m, cancels = stop(m, tab=tab)
    return m, [*cancels, fx.toast(f"{TABS[TOOLS.index(tab)]} finished", "success")]


def failed(m: State, error: str, *, tab: str, run: int) -> Result:
    if _tool(m, tab).run != run:
        return m
    m, cancels = stop(m, tab=tab)
    return _put(m, tab, error=error), cancels


def set_tab(m: State, index: int) -> Result:
    """Focus lands where the next action is: the host field when idle (enter starts), Stop while running."""
    m = m.set(tab=index)
    return m, fx.focus(f"{m.name}-stop" if m.running else INPUTS[m.name])


def clear(m: State) -> State:
    return _put(m, m.name, error="", started=0.0, ended=0.0, **CLEARED[m.name])


def applied(m: State, prefs: Prefs | None = None) -> State:
    """The settings dialog closed: Save gives the new Prefs, esc or Cancel gives None."""
    if prefs is None:
        return m
    return m.set(prefs=prefs, ping=m.ping.set(interval=Field(f"{prefs.interval:g}", allowed=NUMBER)))


def start_ping(m: State) -> Result:
    host = m.ping.host.value.strip()
    try:
        interval = float(m.ping.interval.value)
    except ValueError:
        interval = 0.0
    if not host or not MIN_INTERVAL <= interval <= MAX_INTERVAL:
        return _put(m, "ping", error=f"enter a host and an interval between {MIN_INTERVAL} and {MAX_INTERVAL} s")
    m, run = _begin(m, "ping", host)
    return m, _job(partial(ping_job, host, interval, m.prefs), "ping", run, partial(got_ping, run=run))


def got_ping(m: State, reply: Reply, *, run: int) -> State:
    if not _current(m, "ping", run):
        return m
    return _put(m, "ping", replies=(*m.ping.replies, reply)[-MAX_ROWS:], tally=m.ping.tally.add(reply))


def start_multi(m: State) -> Result:
    hosts = tuple(dict.fromkeys(m.multi.hosts.value.replace(",", " ").split()))
    if not hosts:
        return _put(m, "multi", error="enter one or more hosts, separated by spaces or commas")
    m, cancels = stop(m, tab="multi")
    m, run = _begin(m, "multi", " ".join(hosts))
    m = _put(m, "multi", tallies=tuple((host, Tally()) for host in hosts), history=((),) * len(hosts))
    jobs = [
        _job(
            partial(multi_job, host, m.prefs),
            "multi",
            run,
            partial(got_multi, run=run, index=i),
            name=("multi", host),
            on_error=partial(multi_failed, run=run, host=host),
        )
        for i, host in enumerate(hosts)
    ]
    return m, [*cancels, *jobs]


def got_multi(m: State, reply: Reply, *, run: int, index: int) -> State:
    if not _current(m, "multi", run):
        return m
    host, tally = m.multi.tallies[index]
    history = set_at(m.multi.history, index, (*m.multi.history[index], reply)[-MAX_ROWS:])
    return _put(m, "multi", tallies=set_at(m.multi.tallies, index, (host, tally.add(reply))), history=history)


def multi_failed(m: State, error: str, *, run: int, host: str) -> State:
    """Only this host's job ended: the other hosts keep going."""
    return _put(m, "multi", error=f"{host}: {error}") if _current(m, "multi", run) else m


def start_trace(m: State) -> Result:
    host = m.trace.host.value.strip()
    if not host:
        return _put(m, "trace", error="enter a host")
    m, run = _begin(m, "trace", host)
    return m, _job(partial(trace_job, host, m.prefs), "trace", run, partial(got_hop, run=run))


def got_hop(m: State, hop: Hop, *, run: int) -> State:
    return _put(m, "trace", hops=(*m.trace.hops, hop)) if _current(m, "trace", run) else m


def start_mtr(m: State) -> Result:
    host = m.mtr.host.value.strip()
    if not host:
        return _put(m, "mtr", error="enter a host")
    m, run = _begin(m, "mtr", host)
    return m, _job(partial(mtr_job, host, m.prefs), "mtr", run, partial(got_mtr, run=run))


def got_mtr(m: State, hop: Hop, *, run: int) -> State:
    if not _current(m, "mtr", run) or 0 < m.mtr.end < hop.ttl:
        return m
    end = hop.ttl if hop.replies[0].ok else m.mtr.end
    hops = (m.mtr.hops + (Tally(),) * (hop.ttl - len(m.mtr.hops)))[: end or None]
    return _put(m, "mtr", end=end, hops=set_at(hops, hop.ttl - 1, hops[hop.ttl - 1].add(hop.replies[0])))


STARTS = {"ping": start_ping, "multi": start_multi, "trace": start_trace, "mtr": start_mtr}
