"""The desktop app without a window: ardor's Tester with a fake Client (no network)."""

import socket
import time
from collections.abc import Callable, Iterator
from typing import ClassVar

import pytest

pytest.importorskip("ardor")

from ardor.testing import Tester

from icmpx import Hop, Reply, Stats, gui
from icmpx.gui import jobs, state

WAIT_S = 5.0
HOPS = ("10.0.0.1", None, "192.0.2.9")  # the middle router never answers
PROBE_S = 0.05  # silent_probe: a full trace would take max_hops * trace_probes * PROBE_S = 4.5 s


class FakeClient:
    """Answers every echo at once; the last hop of a traceroute is the target."""

    used: ClassVar[list[tuple[float, int]]] = []  # (timeout, size) of every probe

    def __init__(self, timeout: float = 1.0, **_: object) -> None:
        self.seq = 0
        self.timeout = timeout

    def __enter__(self) -> "FakeClient":
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def probe(self, target: str, *, ttl: int | None = None, size: int = 0, **_: object) -> Reply:
        FakeClient.used.append((self.timeout, size))
        if ttl is not None:
            return _hop_reply(target, ttl)
        self.seq += 1
        return Reply(target, self.seq, addr=target, rtt=float(self.seq), ttl=64, type=0)

    def traceroute(self, target: str, *, probes: int = 3, **_: object) -> list[Hop]:
        return [Hop(ttl, (_hop_reply(target, ttl),) * probes) for ttl in range(1, len(HOPS) + 1)]


def _hop_reply(target: str, ttl: int) -> Reply:
    addr = HOPS[ttl - 1]
    kind = 0 if ttl == len(HOPS) else 11
    return Reply(target, ttl) if addr is None else Reply(target, ttl, addr=addr, rtt=2.0, ttl=60, type=kind)


def silent_probe(_client: FakeClient, target: str, *, ttl: int | None = None, **_: object) -> Reply:
    """No hop ever answers, slowly: a trace would probe every TTL."""
    time.sleep(PROBE_S)
    return Reply(target, ttl or 0)


def _resolve(host: str) -> str:
    if host == "bad.invalid":
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
    return host


@pytest.fixture
def tester(monkeypatch: pytest.MonkeyPatch) -> Iterator[Tester[gui.Icmp]]:
    monkeypatch.setattr(jobs, "Client", FakeClient)
    monkeypatch.setattr(jobs, "resolve", _resolve)
    monkeypatch.setattr(jobs, "reverse_dns", lambda addr: f"name-{addr}")
    monkeypatch.setattr(jobs, "ROUND_S", 0.01)
    monkeypatch.setattr(FakeClient, "used", [])
    t = Tester(gui.build_app(gui.Icmp(ping_interval=0.01)))
    yield t
    t.close()


def press(t: Tester[gui.Icmp], key: str) -> None:
    """Click without `Tester.click`, which waits for every task to end; a running monitor never does."""
    t.session.event(t.find(key).id, "click", None, t.name)


def wait_for(t: Tester[gui.Icmp], check: Callable[[gui.Icmp], bool]) -> None:
    deadline = time.monotonic() + WAIT_S
    while not check(t.state):
        assert time.monotonic() < deadline, "the state never got there"
        t.session.drain()
        time.sleep(0.01)


def test_ping_adds_replies_and_stats(tester: Tester[gui.Icmp]) -> None:
    tester.type("ping-host", "127.0.0.1")
    press(tester, "ping-host-start")
    wait_for(tester, lambda s: len(s.replies) >= 3)
    stats = tester.state.ping_stats
    assert stats is not None
    assert stats.sent >= 3
    assert stats.loss == 0
    assert tester.state.replies[0].addr == "127.0.0.1"
    tester.click("ping-host-stop")


def test_stop_stops_the_ping(tester: Tester[gui.Icmp]) -> None:
    press(tester, "ping-host-start")
    wait_for(tester, lambda s: len(s.replies) >= 2)
    tester.click("ping-host-stop")  # settles: the background job has ended
    count = len(tester.state.replies)
    time.sleep(0.1)
    tester.session.drain()
    assert not tester.state.ping_running
    assert len(tester.state.replies) == count


def test_ping_keeps_a_capped_history(tester: Tester[gui.Icmp], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(state, "MAX_REPLIES", 5)
    press(tester, "ping-host-start")
    wait_for(tester, lambda s: s.ping_stats is not None and s.ping_stats.sent > 8)
    tester.click("ping-host-stop")
    assert len(tester.state.replies) == 5


def test_bad_host_shows_an_error(tester: Tester[gui.Icmp]) -> None:
    tester.type("ping-host", "bad.invalid")
    tester.click("ping-host-start")  # the job fails at once, so waiting for it is fine
    assert not tester.state.ping_running
    assert "bad.invalid" in tester.state.ping_error
    assert tester.find("error").props["title"] == "Ping failed"


def test_multi_ping_has_one_row_per_host(tester: Tester[gui.Icmp]) -> None:
    tester.navigate("multi")
    tester.type("multi-hosts", "127.0.0.1, 10.0.0.1 127.0.0.1")
    press(tester, "multi-hosts-start")
    wait_for(tester, lambda s: bool(s.multi_rows) and s.multi_rows[0][1].sent >= 2)
    tester.click("multi-hosts-stop")
    assert [host for host, _ in tester.state.multi_rows] == ["127.0.0.1", "10.0.0.1"]


def test_traceroute_lists_hops(tester: Tester[gui.Icmp]) -> None:
    tester.navigate("trace")
    tester.click("trace-host-start")
    assert [h.addr for h in tester.state.hops] == list(HOPS)
    assert tester.state.hops[0].hostname == "name-10.0.0.1"
    assert not tester.state.trace_running
    assert tester.find("trace-table")


def test_stop_ends_a_trace_within_a_hop(tester: Tester[gui.Icmp], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(FakeClient, "probe", silent_probe)
    tester.navigate("trace")
    press(tester, "trace-host-start")
    wait_for(tester, lambda s: bool(s.hops))  # the table fills hop by hop
    started = time.monotonic()
    tester.click("trace-host-stop")  # settles: the background job has ended
    assert time.monotonic() - started < tester.state.trace_probes * PROBE_S * 3
    assert len(tester.state.hops) < tester.state.max_hops
    assert not tester.session.tasks


def test_answers_from_an_earlier_run_are_dropped() -> None:
    s = gui.Icmp(ping_running=True, ping_run=2, trace_running=True, trace_run=2).draft()
    s.ping_reply((Reply("127.0.0.1", 1, addr="127.0.0.1", rtt=1.0, type=0), Stats()), run=1)
    s.trace_done(None, run=1)
    assert (s.replies, s.ping_stats) == ((), None)
    assert s.trace_running


def test_mtr_accumulates_per_hop_stats(tester: Tester[gui.Icmp]) -> None:
    tester.navigate("mtr")
    press(tester, "mtr-host-start")
    wait_for(tester, lambda s: bool(s.mtr_rows) and s.mtr_rows[0][2].sent >= 3)
    tester.click("mtr-host-stop")
    rows = {ttl: (name, stats.loss) for ttl, name, stats in tester.state.mtr_rows}
    assert sorted(rows) == [1, 2, 3]
    assert rows[1] == ("10.0.0.1", 0)
    assert rows[2] == ("*", 100)
    assert not tester.state.mtr_running


def test_closing_cancels_running_jobs(tester: Tester[gui.Icmp]) -> None:
    press(tester, "ping-host-start")
    wait_for(tester, lambda s: bool(s.replies))
    assert tester.try_close()
    assert not tester.session.tasks


def test_a_palette_command_starts_a_tool(tester: Tester[gui.Icmp]) -> None:
    tester.send("palette", "item:toggle-trace")  # the trace ends by itself, so waiting for it is fine
    assert tester.page == "trace"
    assert [h.addr for h in tester.state.hops] == list(HOPS)


def test_shortcuts_switch_page_and_run_the_current_tool(tester: Tester[gui.Icmp]) -> None:
    tester.press("3")
    assert tester.page == "trace"
    tester.press("s")
    assert len(tester.state.hops) == len(HOPS)
    tester.press(",")
    assert tester.page == "settings"


def test_a_tool_uses_the_settings(tester: Tester[gui.Icmp]) -> None:
    tester.navigate("settings")
    tester.change("timeout", 2.5)
    tester.change("size", 64)
    tester.change("probes-per-hop", 1)
    tester.change("resolve", False)
    tester.send("palette", "item:toggle-trace")
    assert set(FakeClient.used) == {(2.5, 64)}
    assert len(FakeClient.used) == len(HOPS)  # one probe per hop
    assert tester.state.hops[0].hostname is None


def test_settings_stay_in_range(tester: Tester[gui.Icmp]) -> None:
    tester.navigate("settings")
    tester.change("max-hops", 500)
    tester.change("timeout", 0)
    tester.change("size", 70000)
    assert (tester.state.max_hops, tester.state.timeout, tester.state.size) == (255, 0.1, 65499)


def test_the_theme_setting_changes_the_theme(tester: Tester[gui.Icmp]) -> None:
    assert tester.session.theme == "system"
    tester.navigate("settings")
    tester.change("theme", "dark")
    assert (tester.state.theme, tester.session.theme) == ("dark", "dark")
    tester.change("theme", "neon")  # not an option: ignored
    assert tester.state.theme == "dark"
    tester.send("palette", "item:theme")
    assert tester.session.theme == "light"


def test_the_header_toggle_records_the_theme(tester: Tester[gui.Icmp]) -> None:
    tester.change("theme-toggle", "dark")
    assert (tester.state.theme, tester.session.theme) == ("dark", "dark")


def test_the_sidebar_collapses_from_the_palette_and_back(tester: Tester[gui.Icmp]) -> None:
    assert not tester.state.collapsed
    tester.send("palette", "item:sidebar")
    assert tester.state.collapsed
    tester.send("palette", "item:sidebar")
    assert not tester.state.collapsed
