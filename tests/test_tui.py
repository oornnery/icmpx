"""The terminal UI, driven headless with a fake Client: no network."""

from __future__ import annotations

import socket
from collections.abc import Callable
from typing import Any

import pytest
from tuitela import App, Field
from tuitela.testing import Tester

from icmpx import Reply, tui
from icmpx._models import ECHO_REPLY, TIME_EXCEEDED

Answer = Callable[[str, int, int], Reply]  # (target, ttl, how many probes this client sent) -> reply
BAD_HOST = "bad.host"


def echo(target: str, ttl: int, n: int) -> Reply:
    return Reply(target, n, addr=target, rtt=1.5, ttl=64, type=ECHO_REPLY)


def route(target: str, ttl: int, n: int) -> Reply:
    """Three hops; the second one drops the probes of the first round (3 probes a round)."""
    if ttl == 3:
        return Reply(target, n, addr=target, rtt=3.0, ttl=60, type=ECHO_REPLY)
    if ttl == 2 and n <= 3:
        return Reply(target, n)
    return Reply(target, n, addr=f"10.0.0.{ttl}", rtt=float(ttl), ttl=64, type=TIME_EXCEEDED)


def fake_resolve(host: str) -> str:
    if host == BAD_HOST:
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
    return "192.0.2.1" if not host[0].isdigit() else host


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> Callable[..., list[Any]]:
    """Install a fake Client that answers with `answer` and fails after `limit` probes (0: never)."""

    def install(answer: Answer = echo, limit: int = 0) -> list[Any]:
        clients: list[Any] = []

        class FakeClient:
            def __init__(self, timeout: float = 1.0, ttl: int = 64) -> None:
                self.sent = 0
                self.closed = False
                clients.append(self)

            def __enter__(self) -> FakeClient:
                return self

            def __exit__(self, *exc: object) -> None:
                self.closed = True

            def probe(self, target: str, *, ttl: int | None = None, timeout: float | None = None) -> Reply:
                if limit and self.sent >= limit:
                    raise OSError("Network is unreachable")
                self.sent += 1
                return answer(target, ttl or 64, self.sent)

        monkeypatch.setattr(tui, "Client", FakeClient)
        monkeypatch.setattr(tui, "resolve", fake_resolve)
        monkeypatch.setattr(tui, "reverse_dns", lambda addr: f"name-{addr}")
        monkeypatch.setattr(tui, "MTR_INTERVAL", 0)
        monkeypatch.setattr(tui, "MULTI_INTERVAL", 0)
        return clients

    return install


def drive(model: tui.State) -> Tester:
    return Tester(App(model, tui.view), (100, 24), cmds=True)


def test_starting_a_ping_fills_the_table_and_summary(fake: Callable[..., list[Any]]) -> None:
    fake(limit=3)
    t = drive(tui.State(ping=tui.Ping(host=Field("127.0.0.1"), interval=Field("0.05"))))

    t.click("ping-start")

    screen = t.screen()
    assert [r.seq for r in t.model.ping.replies] == [1, 2, 3]
    assert screen.count("127.0.0.1  64   1.50    ok") == 3
    assert "3 sent, 3 received, 0% loss" in screen
    assert "Network is unreachable" in screen  # the fake ran out: the error shows, the app goes on
    assert not t.model.ping.running


def test_a_bad_host_shows_an_error(fake: Callable[..., list[Any]]) -> None:
    fake()
    t = drive(tui.State(ping=tui.Ping(host=Field(BAD_HOST))))

    t.click("ping-start")

    assert "Name or service not known" in t.screen()
    assert not t.model.ping.running
    t.click("ping-start")  # the Start button is back


@pytest.mark.parametrize("interval", ["0", "10.5"])
def test_an_interval_out_of_range_is_refused(fake: Callable[..., list[Any]], interval: str) -> None:
    clients = fake()
    t = drive(tui.State(ping=tui.Ping(interval=Field(interval))))

    t.click("ping-start")

    assert "interval between 0.05 and 10.0 s" in t.screen()
    assert not clients


def test_mtr_accumulates_per_hop_stats(fake: Callable[..., list[Any]]) -> None:
    fake(route, limit=6)  # two rounds of three hops
    t = drive(tui.State(tab=3, mtr=tui.Mtr(host=Field("192.0.2.1"))))

    t.click("mtr-start")

    hops = t.model.mtr.hops
    assert [h.addr for h in hops] == ["10.0.0.1", "10.0.0.2", "192.0.2.1"]
    assert [h.stats.sent for h in hops] == [2, 2, 2]
    assert [h.stats.loss for h in hops] == [0.0, 50.0, 0.0]
    assert "50%" in t.screen()


def moved(target: str, ttl: int, n: int) -> Reply:
    """The target answers at hop 3 in the first round (3 probes), then drops out and something answers at hop 4."""
    if (ttl == 3 and n <= 3) or ttl == 4:
        return Reply(target, n, addr=target, rtt=3.0, ttl=60, type=ECHO_REPLY)
    if ttl == 3:
        return Reply(target, n)
    return Reply(target, n, addr=f"10.0.0.{ttl}", rtt=float(ttl), ttl=64, type=TIME_EXCEEDED)


def test_mtr_drops_hops_deeper_than_the_target(fake: Callable[..., list[Any]]) -> None:
    fake(moved, limit=7)  # round one: hops 1-3; round two: hops 1-4

    t = drive(tui.State(tab=3, mtr=tui.Mtr(host=Field("192.0.2.1"))))
    t.click("mtr-start")

    hops = t.model.mtr.hops
    assert [h.addr for h in hops] == ["10.0.0.1", "10.0.0.2", "192.0.2.1"]
    assert hops[2].stats.loss == 50.0


def test_a_late_end_of_an_earlier_run_is_ignored() -> None:
    m = tui.State(trace=tui.Trace(running=True, run=2))

    assert tui.done(m, tab="trace", run=1) is m  # the trace that just ended belongs to run 1
    result = tui.done(m, tab="trace", run=2)
    assert isinstance(result, tuple)
    assert not result[0].trace.running


def test_multi_ping_keeps_one_row_per_host(fake: Callable[..., list[Any]]) -> None:
    fake(limit=2)
    t = drive(tui.State(tab=1, multi=tui.Multi(hosts=Field(f"a.host, 127.0.0.1 a.host {BAD_HOST}"))))

    t.click("multi-start")

    assert [(host, tally.stats.sent) for host, tally in t.model.multi.tallies] == [
        ("a.host", 2),
        ("127.0.0.1", 2),
        (BAD_HOST, 0),
    ]
    assert f"{BAD_HOST}: gaierror" in t.screen()


def test_traceroute_lists_each_hop_once(fake: Callable[..., list[Any]]) -> None:
    fake(route)
    t = drive(tui.State(tab=2, trace=tui.Trace(host=Field("192.0.2.1"))))

    t.click("trace-start")

    assert [h.ttl for h in t.model.trace.hops] == [1, 2, 3]
    assert "name-10.0.0.1" in t.screen()
    assert "3 hops" in t.screen()
    assert not t.model.trace.running


def test_stop_stops_the_job(fake: Callable[..., list[Any]]) -> None:
    clients = fake()
    counts: list[int] = []

    async def script(pilot: Any) -> None:
        await pilot.click("ping-start")
        await pilot.pause(0.3)
        await pilot.click("ping-stop")
        await pilot.pause(0.3)  # a reply in flight when Stop was pressed is dropped
        counts.append(pilot.model.ping.tally.stats.sent)
        await pilot.pause(0.3)
        counts.append(pilot.model.ping.tally.stats.sent)

    model = tui.State(ping=tui.Ping(host=Field("127.0.0.1"), interval=Field("0.05")))
    final = App(model, tui.view).run(autopilot=script, headless=True)

    assert counts[0] > 0
    assert counts[0] == counts[1]
    assert not final.ping.running
    assert [c.closed for c in clients] == [True]
