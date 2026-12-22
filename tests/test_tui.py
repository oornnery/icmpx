"""The terminal UI, driven headless with a fake Client: no network."""

from __future__ import annotations

import math
import socket
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

import pytest
from tuitela import Field
from tuitela.testing import Click, Tester

from icmpx import Reply
from icmpx._models import ECHO_REPLY, TIME_EXCEEDED
from icmpx.tui import app, jobs, settings, update, view
from icmpx.tui.state import Mtr, Multi, Ping, Prefs, State, Trace

if TYPE_CHECKING:
    from pathlib import Path

Answer = Callable[[str, int, int], Reply]  # (target, ttl, how many probes this client sent) -> reply
BAD_HOST = "bad.host"
LOCAL = Ping(host=Field("127.0.0.1"), interval=Field("0.05"))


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
                self.timeout = timeout
                self.sizes: list[int] = []
                self.sent = 0
                self.closed = False
                clients.append(self)

            def __enter__(self) -> FakeClient:
                return self

            def __exit__(self, *exc: object) -> None:
                self.closed = True

            def probe(self, target: str, *, ttl: int | None = None, size: int = 0) -> Reply:
                if limit and self.sent >= limit:
                    raise OSError("Network is unreachable")
                self.sent += 1
                self.sizes.append(size)
                return answer(target, ttl or 64, self.sent)

        monkeypatch.setattr(jobs, "Client", FakeClient)
        monkeypatch.setattr(jobs, "resolve", fake_resolve)
        monkeypatch.setattr(jobs, "reverse_dns", lambda addr: f"name-{addr}")
        monkeypatch.setattr(jobs, "MTR_INTERVAL", 0)
        monkeypatch.setattr(jobs, "MULTI_INTERVAL", 0)
        return clients

    return install


def drive(model: State | None = None) -> Tester:
    return Tester(app.make(model), (100, 30), cmds=True)


def test_starting_a_ping_fills_the_table_and_summary(fake: Callable[..., list[Any]]) -> None:
    fake(limit=3)
    t = drive(State(ping=LOCAL))

    t.click("ping-start")

    screen = t.screen()
    assert [r.seq for r in t.model.ping.replies] == [1, 2, 3]
    assert screen.count("127.0.0.1  64   1.50    ok") == 3
    assert "3 sent, 3 received, 0% loss" in screen
    assert "Network is unreachable" in screen  # the fake ran out: the error shows, the app goes on
    assert not t.model.ping.running


def test_the_ping_chart_gets_each_rtt_and_a_gap_for_a_timeout(fake: Callable[..., list[Any]]) -> None:
    def lossy(target: str, ttl: int, n: int) -> Reply:
        return Reply(target, n) if n == 2 else echo(target, ttl, n)

    fake(lossy, limit=3)
    t = drive(State(ping=LOCAL))

    t.press("ctrl+r")

    values = view.latency(t.model.ping.replies)
    assert values[0] == values[2] == 1.5
    assert math.isnan(values[1])


def test_a_bad_host_shows_an_error(fake: Callable[..., list[Any]]) -> None:
    fake()
    t = drive(State(ping=Ping(host=Field(BAD_HOST))))

    t.click("ping-start")

    assert "Name or service not known" in t.screen()
    assert not t.model.ping.running
    t.click("ping-start")  # the Start button is back


@pytest.mark.parametrize("interval", ["0", "10.5"])
def test_an_interval_out_of_range_is_refused(fake: Callable[..., list[Any]], interval: str) -> None:
    clients = fake()
    t = drive(State(ping=Ping(interval=Field(interval))))

    t.click("ping-start")

    assert "interval between 0.05 and 10.0 s" in t.screen()
    assert not clients


def test_mtr_accumulates_per_hop_stats(fake: Callable[..., list[Any]]) -> None:
    fake(route, limit=6)  # two rounds of three hops
    t = drive(State(tab=3, mtr=Mtr(host=Field("192.0.2.1"))))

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

    t = drive(State(tab=3, mtr=Mtr(host=Field("192.0.2.1"))))
    t.click("mtr-start")

    hops = t.model.mtr.hops
    assert [h.addr for h in hops] == ["10.0.0.1", "10.0.0.2", "192.0.2.1"]
    assert hops[2].stats.loss == 50.0


def test_a_late_end_of_an_earlier_run_is_ignored() -> None:
    m = State(trace=Trace(running=True, run=2))

    assert update.done(m, tab="trace", run=1) is m  # the trace that just ended belongs to run 1
    result = update.done(m, tab="trace", run=2)
    assert isinstance(result, tuple)
    assert not result[0].trace.running


def test_multi_ping_keeps_one_row_per_host(fake: Callable[..., list[Any]]) -> None:
    fake(limit=2)
    t = drive(State(tab=1, multi=Multi(hosts=Field(f"a.host, 127.0.0.1 a.host {BAD_HOST}"))))

    t.click("multi-start")

    assert [(host, tally.stats.sent) for host, tally in t.model.multi.tallies] == [
        ("a.host", 2),
        ("127.0.0.1", 2),
        (BAD_HOST, 0),
    ]
    assert f"{BAD_HOST}: gaierror" in t.screen()
    assert [len(replies) for replies in t.model.multi.history] == [2, 2, 0]  # a line of the chart per host
    assert view.multi_sheet(t.model)[2].startswith("3 hosts · 4/4 received, 0% loss · fastest")


def test_the_palette_lists_stop_while_a_tool_runs() -> None:
    t = drive(State(ping=Ping(running=True)))

    t.press("ctrl+p")

    assert "stop Ping" in t.screen()


def test_traceroute_lists_each_hop_once(fake: Callable[..., list[Any]]) -> None:
    fake(route)
    t = drive(State(tab=2, trace=Trace(host=Field("192.0.2.1"))))

    t.click("trace-start")

    assert [h.ttl for h in t.model.trace.hops] == [1, 2, 3]
    assert "name-10.0.0.1" in t.screen()
    assert "3 hops" in t.screen()
    assert not t.model.trace.running
    assert "Traceroute finished" in t.toasts


def _sent_after_stopping(keys: tuple[str, str]) -> tuple[list[int], Any]:
    """Start the ping with the first key and stop it with the second, the host field focused all along."""
    counts: list[int] = []

    async def script(pilot: Any) -> None:
        await pilot.press(keys[0])
        await pilot.pause(0.3)
        await pilot.press(keys[1])
        await pilot.pause(0.3)  # a reply in flight when Stop was pressed is dropped
        counts.append(pilot.model.ping.tally.stats.sent)
        await pilot.pause(0.3)
        counts.append(pilot.model.ping.tally.stats.sent)

    final = app.make(State(ping=LOCAL)).run(autopilot=script, headless=True)
    return counts, final


@pytest.mark.parametrize("stop_key", ["ctrl+r", "esc"])
def test_a_shortcut_starts_and_stops_the_ping(fake: Callable[..., list[Any]], stop_key: str) -> None:
    clients = fake()

    counts, final = _sent_after_stopping(("ctrl+r", stop_key))

    assert counts[0] > 0
    assert counts[0] == counts[1]
    assert not final.ping.running
    assert [c.closed for c in clients] == [True]


def test_the_stop_button_stops_the_job(fake: Callable[..., list[Any]]) -> None:
    clients = fake()
    counts: list[int] = []

    async def script(pilot: Any) -> None:
        await pilot.click("ping-start")
        await pilot.pause(0.3)
        await pilot.click("ping-stop")
        await pilot.pause(0.3)
        counts.append(pilot.model.ping.tally.stats.sent)

    final = app.make(State(ping=LOCAL)).run(autopilot=script, headless=True)

    assert counts[0] > 0
    assert not final.ping.running
    assert [c.closed for c in clients] == [True]


def test_typing_in_the_host_field_does_not_fire_a_shortcut() -> None:
    t = drive()

    t.type("q?")  # q quits and ? is a key elsewhere, but here they are text

    assert t.running
    assert t.model.ping.host.value == "1.1.1.1q?"
    assert t.dialog is None


@pytest.mark.parametrize(("key", "title"), [("f1", "Keys"), ("f2", "Settings"), ("ctrl+p", "Commands"),
                                            ("ctrl+t", "Theme")])  # fmt: skip
def test_each_dialog_opens_with_its_key_and_esc_gives_the_focus_back(key: str, title: str) -> None:
    t = drive()

    t.press(key)
    assert t.dialog is not None
    assert title in t.screen()
    t.press("esc")

    assert t.dialog is None
    assert t.focus == ("ping", "host")


def test_switching_tabs_focuses_the_host_field() -> None:
    t = drive()

    t.press("alt+2")

    assert t.model.tab == 1
    assert t.focus == ("multi", "hosts")


def test_the_palette_runs_a_command() -> None:
    t = drive()

    t.press("ctrl+p")
    t.type("go to mtr")
    t.press("enter")

    assert t.dialog is None
    assert t.model.tab == 3


def _edit(t: Tester, *values: str) -> None:
    """Replace the text of the settings fields, top to bottom."""
    for value in values:
        t.press("ctrl+u")
        t.type(value)
        t.press("tab")


def test_a_setting_changes_what_the_job_uses(fake: Callable[..., list[Any]]) -> None:
    clients = fake(limit=1)
    t = drive(State(ping=LOCAL))

    t.press("f2")
    _edit(t, "2.5", "100")
    t.click("save")
    t.press("ctrl+r")

    assert t.model.prefs.timeout == 2.5
    assert (clients[0].timeout, clients[0].sizes) == (2.5, [100])


def test_an_out_of_range_setting_is_refused() -> None:
    t = drive()

    t.press("f2")
    _edit(t, "0")
    t.click("save")

    assert "probe timeout (s): between 0.01 and 10" in t.screen()
    assert t.dialog is not None
    assert t.model.prefs == Prefs()


@pytest.mark.parametrize(
    ("key", "value"), [("timeout", "0"), ("size", "65500"), ("hops", "0"), ("hops", "256"), ("probes", "11")]
)
def test_settings_outside_their_range_are_refused(key: str, value: str) -> None:
    d = settings.draft(Prefs())

    assert isinstance(settings.parse(d.set(**{key: Field(value)})), str)


def test_saving_a_report_writes_text_and_svg(
    fake: Callable[..., list[Any]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    fake(limit=2)
    t = drive(State(ping=LOCAL))
    t.press("ctrl+r")

    t.press("ctrl+s")

    txt = next(tmp_path.glob("icmpx-ping-127.0.0.1-*.txt"))
    assert txt.with_suffix(".svg").read_text(encoding="utf-8").startswith("<svg")
    lines = txt.read_text(encoding="utf-8").splitlines()
    assert lines[0] == "icmpx Ping report"
    assert "target:  127.0.0.1" in lines
    assert "summary: 2 sent, 2 received, 0% loss, min/avg/max/stdev = 1.50/1.50/1.50/0.00 ms" in lines
    assert lines[-3:] == [
        "seq  addr       ttl  rtt ms  status",
        "2    127.0.0.1  64   1.50    ok",
        "1    127.0.0.1  64   1.50    ok",
    ]
    assert "Report saved" in t.screen()


def test_sorting_a_table_does_not_reach_the_table_of_another_tab() -> None:
    t = drive(State(tab=1))
    lines = t.screen().splitlines()
    row = next(i for i, line in enumerate(lines) if "stdev" in line)

    t.send(Click(lines[row].index("stdev"), row))  # the ninth column; the ping table has five
    t.press("alt+1")

    assert "seq" in t.screen()
