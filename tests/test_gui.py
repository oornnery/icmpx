"""The desktop app without a window: ardor's Tester with a fake Client (no network)."""

import csv
import json
import socket
import threading
import time
from collections.abc import Callable, Iterator
from functools import partial
from pathlib import Path
from typing import Any, ClassVar

import pytest

pytest.importorskip("ardor")

from ardor import Look, split
from ardor.testing import Tester

from icmpx import Hop, Reply, Stats, gui
from icmpx.gui import jobs, state
from icmpx.gui.commands import KEYS
from icmpx.gui.state import Session, entry_key, new_session, restore
from icmpx.gui.tab import worst_loss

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
    if ".." in host:
        raise UnicodeError("encoding with 'idna' codec failed (label empty or too long)")  # what getaddrinfo raises
    return host


@pytest.fixture
def tester(monkeypatch: pytest.MonkeyPatch) -> Iterator[Tester[gui.Icmp]]:
    monkeypatch.setattr(jobs, "Client", FakeClient)
    monkeypatch.setattr(jobs, "resolve", _resolve)
    monkeypatch.setattr(jobs, "reverse_dns", lambda addr: f"name-{addr}")
    monkeypatch.setattr(jobs, "ROUND_S", 0.01)
    monkeypatch.setattr(FakeClient, "used", [])
    t = Tester(gui.build_app(gui.Icmp(ping_interval=0.01, sessions=(new_session(1, "ping", 0.01),))))
    yield t
    t.close()


def hit(t: Tester[gui.Icmp], combo: str) -> None:
    """`Tester.press` without waiting for the running jobs."""
    t.session.event("app", "key", combo, t.name)
    t.session.drain()


def press(t: Tester[gui.Icmp], key: str, event: str = "click") -> None:
    """Send without `Tester.send`, which waits for every task to end; a running monitor never does."""
    t.session.event(t.find(key).id, event, None, t.name)
    t.session.drain()


def wait_for(t: Tester[gui.Icmp], check: Callable[[gui.Icmp], bool]) -> None:
    deadline = time.monotonic() + WAIT_S
    while not check(t.state):
        assert time.monotonic() < deadline, "the state never got there"
        t.session.drain()
        time.sleep(0.01)


def current(s: gui.Icmp) -> Session:
    x = s.find(s.current)
    assert x is not None
    return x


def _sent(s: gui.Icmp) -> int:
    x = current(s)
    if not x.rows:
        return 0
    stats = x.rows[0][2]
    assert isinstance(stats, Stats)
    return stats.sent


def open_tool(t: Tester[gui.Icmp], tool: str) -> int:
    """Open a new tab of `tool` from the palette; returns its id."""
    press(t, "palette", f"item:new-{tool}")
    assert current(t.state).tool == tool
    return t.state.current


def test_the_app_starts_with_one_ping_session(tester: Tester[gui.Icmp]) -> None:
    [x] = tester.state.sessions
    assert (x.tool, x.target.value, x.label) == ("ping", "1.1.1.1 8.8.8.8", "New Ping")
    assert tester.find("tabs").props["layout"] == {"root": {"tabs": ["1"], "active": "1"}}


def test_ping_one_host_adds_stats_and_history(tester: Tester[gui.Icmp]) -> None:
    tester.type("target-1", "127.0.0.1")
    press(tester, "start-1")
    wait_for(tester, lambda s: _sent(s) >= 3)
    tester.click("stop-1")
    x = current(tester.state)
    [(host, addr, stats)] = x.rows
    assert (host, addr, stats.loss) == ("127.0.0.1", "127.0.0.1", 0)
    assert len(x.history) == stats.sent
    assert x.label == "Ping 127.0.0.1"
    assert tester.find("chart-1")
    assert tester.find("table-1")


def test_ping_has_one_row_and_series_per_host(tester: Tester[gui.Icmp]) -> None:
    tester.type("target-1", "127.0.0.1, 10.0.0.1 127.0.0.1")
    press(tester, "start-1")
    wait_for(tester, lambda s: _sent(s) >= 2)
    tester.click("stop-1")
    x = current(tester.state)
    assert [host for host, _, _ in x.rows] == ["127.0.0.1", "10.0.0.1"]
    assert {len(column) for column in x.history} == {2}


def test_ping_probes_the_hosts_at_once(tester: Tester[gui.Icmp], monkeypatch: pytest.MonkeyPatch) -> None:
    both = threading.Barrier(2, timeout=WAIT_S)  # broken, and the job fails, if the probes come one after another
    plain = FakeClient.probe

    def together(client: FakeClient, target: str, *, size: int = 0, **_: object) -> Reply:
        both.wait()
        return plain(client, target, size=size)

    monkeypatch.setattr(FakeClient, "probe", together)
    tester.type("target-1", "127.0.0.1 10.0.0.1")
    press(tester, "start-1")
    wait_for(tester, lambda s: _sent(s) >= 3 or bool(current(s).error))
    tester.click("stop-1")
    assert current(tester.state).error == ""


def test_stop_stops_the_ping(tester: Tester[gui.Icmp]) -> None:
    press(tester, "start-1")
    wait_for(tester, lambda s: _sent(s) >= 2)
    tester.click("stop-1")  # settles: the background job has ended
    count = _sent(tester.state)
    time.sleep(0.1)
    tester.session.drain()
    assert not current(tester.state).running
    assert _sent(tester.state) == count


def test_ping_keeps_a_capped_history(tester: Tester[gui.Icmp], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(state, "MAX_ROUNDS", 5)
    press(tester, "start-1")
    wait_for(tester, lambda s: _sent(s) > 8)
    tester.click("stop-1")
    assert len(current(tester.state).history) == 5


def test_a_ping_with_no_resolvable_host_fails(tester: Tester[gui.Icmp]) -> None:
    tester.type("target-1", "bad.invalid")
    tester.click("start-1")  # the job fails at once, so waiting for it is fine
    tester.settle()  # the failure is on screen
    x = current(tester.state)
    assert not x.running
    assert "bad.invalid" in x.error
    assert tester.find("error").props["title"] == "Ping failed"


def test_an_invalid_name_fails_and_gives_start_back(tester: Tester[gui.Icmp]) -> None:
    tester.type("target-1", "x..y")
    tester.click("start-1")
    tester.settle()  # the failure is on screen
    x = current(tester.state)
    assert (x.running, "x..y" in x.error) == (False, True)
    assert tester.find("start-1")


def test_an_unresolvable_host_does_not_stop_the_others(tester: Tester[gui.Icmp]) -> None:
    tester.type("target-1", "127.0.0.1 bad.invalid")
    press(tester, "start-1")
    wait_for(tester, lambda s: _sent(s) >= 2)
    press(tester, "stop-1")
    x = current(tester.state)
    assert [(host, addr) for host, addr, _ in x.rows] == [("127.0.0.1", "127.0.0.1"), ("bad.invalid", None)]
    assert (x.error, x.rows[1][2].sent) == ("", 0)


def test_a_ping_takes_at_most_ten_hosts(tester: Tester[gui.Icmp]) -> None:
    tester.type("target-1", " ".join(f"10.0.0.{n}" for n in range(1, state.MAX_HOSTS + 2)))
    tester.click("start-1")
    assert not current(tester.state).running
    assert tester.toasts[-1] == f"At most {state.MAX_HOSTS} hosts per ping"


def test_each_ping_tab_has_its_own_interval(tester: Tester[gui.Icmp]) -> None:
    second = open_tool(tester, "ping")
    tester.change(f"interval-{second}", 3.0)
    assert [x.interval for x in tester.state.sessions] == [0.01, 3.0]


def test_stop_gives_the_thread_back_without_waiting_out_the_interval(tester: Tester[gui.Icmp]) -> None:
    tester.change("interval-1", 10.0)
    press(tester, "start-1")
    wait_for(tester, lambda s: _sent(s) >= 1)  # now in its 10 s pause
    started = time.monotonic()
    tester.click("stop-1")  # settles: waits for the job to end
    assert time.monotonic() - started < 1


def test_more_running_sessions_than_ardors_default_pool(tester: Tester[gui.Icmp]) -> None:
    ids = [1, *(open_tool(tester, "ping") for _ in range(5))]
    for sid in ids:
        hit(tester, str(ids.index(sid) + 1))  # its tab
        press(tester, f"start-{sid}")
    wait_for(tester, lambda s: all(x.rows and x.rows[0][2].sent >= 1 for x in s.sessions))
    assert len(ids) > 4  # ardor's default `workers`


def test_sessions_run_at_once_and_keep_their_own_results(tester: Tester[gui.Icmp]) -> None:
    tester.type("target-1", "127.0.0.1")
    second = open_tool(tester, "ping")
    tester.type(f"target-{second}", "10.0.0.1")
    press(tester, f"start-{second}")
    hit(tester, "1")
    press(tester, "start-1")
    wait_for(tester, lambda s: all(x.running and len(x.rows) == 1 and x.rows[0][2].sent >= 2 for x in s.sessions))
    assert [x.rows[0][0] for x in tester.state.sessions] == ["127.0.0.1", "10.0.0.1"]
    assert tester.find("running").props["text"] == "2 running"
    assert tester.state.tabs.panes[0].tabs == ("1", str(second))
    hit(tester, "2")
    press(tester, f"stop-{second}")
    tester.session.drain()
    assert tester.state.sessions[0].running  # the other one goes on
    hit(tester, "1")
    press(tester, "stop-1")


def test_closing_a_tab_stops_its_job(tester: Tester[gui.Icmp]) -> None:
    second = open_tool(tester, "mtr")
    press(tester, f"start-{second}")
    wait_for(tester, lambda s: bool(current(s).rows))
    tester.session.event(tester.find("tabs").id, "change", {"root": {"tabs": ["1"], "active": "1"}}, tester.name)
    tester.session.drain()
    assert [x.id for x in tester.state.sessions] == [1]
    deadline = time.monotonic() + WAIT_S
    while tester.session.tasks:
        assert time.monotonic() < deadline, "the job never stopped"
        time.sleep(0.01)


def test_close_from_the_menu_leaves_an_empty_workspace(tester: Tester[gui.Icmp]) -> None:
    tester.send("menubar", "item:0:close")
    assert (tester.state.sessions, tester.state.tabs.root) == ((), None)
    tester.click("new-tab")  # the sidebar's New tab
    assert len(tester.state.tabs.panes[0].tabs) == 1


def test_tabs_are_capped(tester: Tester[gui.Icmp]) -> None:
    for _ in range(state.MAX_SESSIONS + 2):
        tester.send("palette", "item:new-trace")
    assert len(tester.state.sessions) == state.MAX_SESSIONS
    assert tester.toasts[-1].startswith("At most")


def test_traceroute_lists_hops(tester: Tester[gui.Icmp]) -> None:
    sid = open_tool(tester, "trace")
    tester.click(f"start-{sid}")
    tester.settle()  # the job's last answer is in
    x = current(tester.state)
    assert [h.addr for h in x.rows] == list(HOPS)
    assert x.rows[0].hostname == "name-10.0.0.1"
    assert not x.running
    assert x.label == "Traceroute 1.1.1.1"
    assert tester.find(f"table-{sid}")


def test_stop_ends_a_trace_within_a_hop(tester: Tester[gui.Icmp], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(FakeClient, "probe", silent_probe)
    sid = open_tool(tester, "trace")
    press(tester, f"start-{sid}")
    wait_for(tester, lambda s: bool(current(s).rows))  # the table fills hop by hop
    started = time.monotonic()
    tester.click(f"stop-{sid}")  # settles: the background job has ended
    assert time.monotonic() - started < tester.state.trace_probes * PROBE_S * 3
    assert len(current(tester.state).rows) < tester.state.max_hops
    assert not tester.session.tasks


def test_answers_from_an_earlier_run_are_dropped() -> None:
    s = gui.Icmp().draft()
    s._put(1, running=True, run=2)
    reply = Reply("127.0.0.1", 1, addr="127.0.0.1", rtt=1.0, type=0)
    s.progress((("127.0.0.1", "127.0.0.1", reply, Stats()),), sid=1, run=1)
    s.done(None, sid=1, run=1)
    s.progress((), sid=7, run=1)  # a closed session
    x = current(s)
    assert (x.rows, x.history, x.running) == ((), (), True)


def test_mtr_accumulates_per_hop_stats(tester: Tester[gui.Icmp]) -> None:
    sid = open_tool(tester, "mtr")
    press(tester, f"start-{sid}")
    wait_for(tester, lambda s: bool(current(s).rows) and current(s).rows[0][3].sent >= 3 and current(s).rows[0][2])
    tester.click(f"stop-{sid}")
    x = current(tester.state)
    rows = {ttl: (addr, host, stats.loss) for ttl, addr, host, stats in x.rows}
    assert sorted(rows) == [1, 2, 3]
    assert rows[1] == ("10.0.0.1", "name-10.0.0.1", 0)
    assert rows[2] == ("*", "", 100)
    assert x.addr == "1.1.1.1"
    assert not x.running
    assert tester.find(f"chart-{sid}")


def test_mtr_lookups_do_not_hold_up_the_probes(tester: Tester[gui.Icmp], monkeypatch: pytest.MonkeyPatch) -> None:
    slow = threading.Event()
    monkeypatch.setattr(jobs, "reverse_dns", lambda addr: slow.wait(WAIT_S) and f"name-{addr}")
    sid = open_tool(tester, "mtr")
    press(tester, f"start-{sid}")
    wait_for(tester, lambda s: bool(current(s).rows) and current(s).rows[0][3].sent >= 3)  # no lookup has ended
    assert current(tester.state).rows[0][2] == ""
    slow.set()
    wait_for(tester, lambda s: current(s).rows[0][2] == "name-10.0.0.1")
    tester.click(f"stop-{sid}")


def test_mtr_follows_a_route_that_grows(tester: Tester[gui.Icmp], monkeypatch: pytest.MonkeyPatch) -> None:
    sid = open_tool(tester, "mtr")
    press(tester, f"start-{sid}")
    wait_for(tester, lambda s: len(current(s).rows) == len(HOPS) and current(s).rows[0][3].sent >= 2)
    monkeypatch.setitem(globals(), "HOPS", ("10.0.0.1", None, "10.0.0.7", "192.0.2.9"))  # one router more
    wait_for(tester, lambda s: len(current(s).rows) == 4 and current(s).rows[3][1] == "192.0.2.9")
    press(tester, f"stop-{sid}")


def test_worst_loss_needs_a_loss_and_picks_the_shallowest_hop() -> None:
    lossy, clean, silent = Stats(sent=4, received=2), Stats(sent=4, received=4), Stats(sent=4)
    assert worst_loss(((1, "a", "", clean), (2, "*", "", silent), (3, "b", "", clean))) == (0.0, None)
    assert worst_loss(((1, "a", "", clean), (2, "b", "", lossy), (3, "c", "", lossy))) == (50.0, 2)


def test_mtr_skips_hostnames_when_the_setting_is_off(tester: Tester[gui.Icmp]) -> None:
    tester.press(",")
    tester.change("resolve", False)
    sid = open_tool(tester, "mtr")
    press(tester, f"start-{sid}")
    wait_for(tester, lambda s: len(current(s).rows) == len(HOPS) and current(s).rows[0][3].sent >= 2)
    tester.click(f"stop-{sid}")
    assert {host for _, _, host, _ in current(tester.state).rows} == {""}


def test_export_saves_the_results_as_csv(tester: Tester[gui.Icmp], tmp_path: Path) -> None:
    assert "item:export" not in tester.find("palette").events  # nothing to export yet: left out
    sid = open_tool(tester, "trace")
    tester.send("palette", "item:toggle")
    tester.settle()  # the job's last answer is in
    target = tmp_path / "trace.csv"
    tester.transport.file_answers.append(str(tmp_path / "trace"))  # no extension: .csv is added
    tester.send("palette", "item:export")
    wait_for(tester, lambda _: f"Saved {target}" in tester.toasts)  # the dialog answers from another thread
    rows = list(csv.reader(target.open(encoding="utf-8")))
    assert rows[0] == ["hop", "address", "hostname", "probe1_ms", "probe2_ms", "probe3_ms"]
    assert rows[1] == ["1", "10.0.0.1", "name-10.0.0.1", "2.000", "2.000", "2.000"]
    assert rows[2][:4] == ["2", "", "", ""]
    assert len(rows) == 1 + len(HOPS)
    assert tester.state.current == sid


def test_closing_the_app_cancels_running_jobs(tester: Tester[gui.Icmp]) -> None:
    press(tester, "start-1")
    wait_for(tester, lambda s: bool(current(s).rows))
    assert tester.try_close()
    assert not tester.session.tasks


def test_quit_is_in_the_palette_and_the_menu_bar(tester: Tester[gui.Icmp]) -> None:
    assert "Quit" in [item.get("text") for item in tester.find("palette").props["items"]]
    bar = tester.find("menubar").props["menus"]
    menus = {menu["label"]: [item.get("text") for item in menu["items"]] for menu in bar}
    assert list(menus) == ["File", "View", "Session", "Help"]
    assert "Quit" in menus["File"]
    assert {"ctrl+q", "ctrl+w", "w"} <= set(KEYS)  # w: Ctrl+W never reaches the page in a browser
    tester.send("menubar", "item:0:0:new-mtr")
    assert current(tester.state).tool == "mtr"


def test_shortcuts_jump_to_sessions_and_run_the_current_one(tester: Tester[gui.Icmp]) -> None:
    first = open_tool(tester, "trace")
    second = open_tool(tester, "trace")
    tester.press("2")  # the first tab is the ping one
    assert tester.state.current == first
    tester.press("3")
    assert tester.state.current == second
    tester.press("s")
    tester.settle()  # the job's last answer is in
    assert len(current(tester.state).rows) == len(HOPS)
    tester.press("n")
    assert current(tester.state).tool == "ping"  # a new tab is a Ping, whatever tab is open
    tester.press(",")
    assert tester.state.settings


def test_a_new_tab_uses_the_settings(tester: Tester[gui.Icmp]) -> None:
    tester.press(",")
    tester.change("timeout", 2.5)
    tester.change("size", 64)
    tester.change("probes-per-hop", 1)
    tester.change("resolve", False)
    open_tool(tester, "trace")
    tester.send("palette", "item:toggle")
    tester.settle()  # the job's last answer is in
    assert set(FakeClient.used) == {(2.5, 64)}
    assert len(FakeClient.used) == len(HOPS)  # one probe per hop
    assert current(tester.state).rows[0].hostname is None


def test_settings_stay_in_range(tester: Tester[gui.Icmp]) -> None:
    tester.press(",")
    tester.change("max-hops", 500)
    tester.change("timeout", 0)
    tester.change("size", 70000)
    assert (tester.state.max_hops, tester.state.timeout, tester.state.size) == (255, 0.1, 65499)


def test_the_theme_setting_changes_the_theme(tester: Tester[gui.Icmp]) -> None:
    assert tester.session.theme == "system"
    tester.press(",")
    tester.change("theme", "dark")
    assert (tester.state.theme, tester.session.theme) == ("dark", "dark")
    tester.change("theme", "neon")  # not an option: ignored
    assert tester.state.theme == "dark"
    tester.send("palette", "item:theme-light")
    assert tester.session.theme == "light"
    tester.send("menubar", "item:1:0:1")  # View > Dark, a radio
    assert tester.state.theme == "dark"


def test_the_sidebar_collapses_from_the_palette_and_back(tester: Tester[gui.Icmp]) -> None:
    assert not tester.state.collapsed
    tester.send("palette", "item:sidebar")
    assert tester.state.collapsed
    tester.send("palette", "item:sidebar")
    assert not tester.state.collapsed


def test_the_tool_of_a_tab_changes_while_no_run_is_on_screen(tester: Tester[gui.Icmp]) -> None:
    tester.change("tool-1", "mtr")
    assert (current(tester.state).tool, current(tester.state).target.value) == ("mtr", "1.1.1.1")  # its default
    tester.type("target-1", "127.0.0.1")
    tester.change("tool-1", "trace")
    assert current(tester.state).target.value == "127.0.0.1"  # typed: kept
    tester.click("start-1")
    tester.settle()  # the job's last answer is in
    tester.change("tool-1", "ping")
    assert current(tester.state).tool == "trace"
    tester.send("palette", "item:clear")
    tester.change("tool-1", "ping")  # cleared: free again
    assert current(tester.state).tool == "ping"


@pytest.mark.parametrize("tool", ["ping", "trace", "mtr"])
@pytest.mark.parametrize(
    "changes", [{"running": True}, {"error": "no route"}, {}], ids=["running", "failed", "stopped"]
)
def test_a_started_tab_draws_with_no_rows(tool: str, changes: dict[str, Any]) -> None:
    x = new_session(1, tool).set(started="192.0.2.1", run=1, began=time.time(), ended=time.time(), **changes)
    t = Tester(gui.build_app(gui.Icmp(sessions=(x,))))
    figures = [row.children[1].props["text"] for row in t.find("strip").children[1:]]
    t.close()
    expected = {
        "ping": ["0", "0", "0%", "--", "--", "--"],
        "trace": ["0"],
        "mtr": ["0", "not reached", "--", "--"],
    }
    assert figures == [*expected[tool], "0:00"]


def test_a_quick_target_fills_the_tab_and_starts(tester: Tester[gui.Icmp]) -> None:
    press(tester, "quick-8.8.8.8")
    wait_for(tester, lambda s: _sent(s) >= 1)
    press(tester, "stop-1")
    assert current(tester.state).target.value == "8.8.8.8"


def _on_screen(x: Session) -> tuple[object, ...]:
    return x.tool, x.target.value, x.started, x.rows, x.history, x.addr, x.error, x.timeout, x.max_hops, x.summary


@pytest.mark.parametrize("tool", ["ping", "trace", "mtr"])
def test_a_recent_run_opens_with_its_results_and_does_not_start(tester: Tester[gui.Icmp], tool: str) -> None:
    sid = open_tool(tester, tool)
    tester.type(f"target-{sid}", "192.0.2.9")
    tester.change(f"timeout-{sid}", 2.5)
    press(tester, f"start-{sid}")
    wait_for(tester, lambda s: len(current(s).rows) >= (1 if tool == "ping" else len(HOPS)))
    if tool != "trace":
        press(tester, f"stop-{sid}")
    tester.settle()  # the job's last answer is in
    ran, probes = current(tester.state), len(FakeClient.used)
    assert tester.state.data.get("recent") == tester.state.recent  # stored
    assert tester.state.prefs.get("recent") is None
    stored = json.loads(json.dumps(tester.state.recent))
    assert restored({}, {"recent": stored}).recent[0][:4] == tester.state.recent[0][:4]

    tester.click(f"recent-{entry_key(tool, '192.0.2.9')}")  # this tab ran: a new tab
    tester.settle()
    x = current(tester.state)
    assert (len(tester.state.sessions), x.id != sid, x.running) == (3, True, False)
    assert _on_screen(x) == _on_screen(ran)
    assert x.elapsed == pytest.approx(ran.elapsed, abs=0.1)
    assert len(FakeClient.used) == probes
    assert tester.find(f"table-{x.id}")
    press(tester, f"start-{x.id}")
    wait_for(tester, lambda _: len(FakeClient.used) > probes)


def test_a_recent_run_opens_in_a_tab_that_has_not_run(tester: Tester[gui.Icmp]) -> None:
    sid = open_tool(tester, "trace")
    tester.click(f"start-{sid}")
    tester.settle()
    fresh = open_tool(tester, "mtr")
    tester.send("palette", f"item:recent-{entry_key('trace', '1.1.1.1')}")
    x = current(tester.state)
    assert (len(tester.state.sessions), x.id, x.tool, len(x.rows)) == (3, fresh, "trace", len(HOPS))


def test_a_run_without_results_and_a_saved_target_fill_a_tab_in(tester: Tester[gui.Icmp]) -> None:
    old: dict[str, object] = {
        "recent": [["trace", "192.0.2.9", 1.0, "3 hops"]],
        "saved": [["mtr", "192.0.2.1"]],
    }  # as 0.2.3 stored it
    tester.session.state = restored(old, state=tester.state)
    for handler, tool, target in (
        (state.Icmp.reopen, "trace", "192.0.2.9"),
        (state.Icmp.use_saved, "mtr", "192.0.2.1"),
    ):
        tester.session.app.post(handler, [tool, target])
        tester.settle()
        x = current(tester.state)
        assert (x.id, x.tool, x.target.value, x.fresh, x.rows) == (1, tool, target, True, ())
    assert FakeClient.used == []


def test_a_failed_run_opens_with_its_error(tester: Tester[gui.Icmp]) -> None:
    tester.type("target-1", "bad.invalid")
    tester.click("start-1")
    tester.settle()
    tester.click(f"recent-{entry_key('ping', 'bad.invalid')}")
    x = current(tester.state)
    assert (x.id, x.running, "bad.invalid" in x.error) == (2, False, True)
    assert tester.find("error")


def test_a_recent_run_needs_room_for_a_tab(tester: Tester[gui.Icmp]) -> None:
    sid = open_tool(tester, "trace")
    tester.click(f"start-{sid}")
    tester.settle()
    while len(tester.state.sessions) < state.MAX_SESSIONS:
        open_tool(tester, "ping")
    hit(tester, "2")  # the tab that ran
    before = tester.state.sessions
    tester.click(f"recent-{entry_key('trace', '1.1.1.1')}")
    assert tester.state.sessions == before
    assert tester.toasts[-1].startswith(f"At most {state.MAX_SESSIONS} tabs")


def test_a_run_too_big_to_keep_stays_in_the_list_without_its_results(
    tester: Tester[gui.Icmp], monkeypatch: pytest.MonkeyPatch
) -> None:
    sid = open_tool(tester, "trace")
    for target, limit in (("192.0.2.1", state.RESULT_BYTES), ("192.0.2.2", 100)):
        monkeypatch.setattr(state, "RESULT_BYTES", limit)
        tester.type(f"target-{sid}", target)
        tester.click(f"start-{sid}")
        tester.settle()
    assert [(r[1], r[4] is not None) for r in tester.state.recent] == [("192.0.2.2", False), ("192.0.2.1", True)]


GOOD_STATS = [2, 1, 1.0, 1.0, 1.0, 1.0, 1.0]
OPTIONS = {"interval": 1.0, "timeout": 1.0, "size": 0, "max_hops": 30, "probes": 3, "resolve": True}
GOOD = {
    "options": OPTIONS,
    "rows": [["192.0.2.1", "192.0.2.1", GOOD_STATS]],
    "history": [[1.0], [None]],
    "addr": "",
    "error": "",
    "elapsed": 2.0,
}


@pytest.mark.parametrize(
    "broken",
    [
        "text",
        {},
        {**GOOD, "options": None},
        {**GOOD, "options": OPTIONS | {"timeout": float("nan")}},
        {**GOOD, "rows": 3},
        {**GOOD, "rows": [["192.0.2.1", 5, GOOD_STATS]]},
        {**GOOD, "rows": [["192.0.2.1", None, [1, 2, *GOOD_STATS[2:]]]]},  # more answers than probes
        {**GOOD, "rows": [["192.0.2.1", None, [10**400, *GOOD_STATS[1:]]]]},
        {**GOOD, "history": []},
        {**GOOD, "history": [[1.0, 2.0]]},  # two hosts, one row
        {**GOOD, "history": [[float("inf")]]},
        {**GOOD, "elapsed": -1},
        {k: v for k, v in GOOD.items() if k != "options"},
    ],
)
def test_restore_drops_a_run_with_malformed_results(broken: object) -> None:
    runs: dict[str, object] = {"recent": [["ping", "bad", 1.0, "--", broken], ["ping", "good", 1.0, "--", GOOD]]}
    for s in (restored({}, runs), restored(runs)):  # from the data, and from the prefs of 0.2.4
        assert [r[1] for r in s.recent] == ["good"]


def test_a_run_replaces_every_older_entry_of_its_target(tester: Tester[gui.Icmp]) -> None:
    sid = open_tool(tester, "trace")
    for target in ("127.0.0.1", "192.0.2.1", "127.0.0.1"):
        tester.type(f"target-{sid}", target)
        tester.click(f"start-{sid}")
        tester.settle()
    assert [r[1] for r in tester.state.recent] == ["127.0.0.1", "192.0.2.1"]


def test_a_row_acts_on_its_own_entry_when_the_list_moves(tester: Tester[gui.Icmp]) -> None:
    for target in ("127.0.0.1", "192.0.2.1"):
        tester.type("target-1", target)
        tester.send("palette", "item:save-target")
    stale = tester.find(f"unsave-{entry_key('ping', '127.0.0.1')}")
    tester.click(f"unsave-{entry_key('ping', '127.0.0.1')}")
    tester.session.event(stale.id, "click", None, tester.name)  # a second click on the row that went
    tester.session.drain()
    assert tester.state.saved == (("ping", "192.0.2.1"),)


def test_targets_are_saved_and_removed(tester: Tester[gui.Icmp]) -> None:
    tester.send("palette", "item:save-target")
    tester.send("palette", "item:save-target")  # once only
    assert tester.state.saved == tester.state.prefs.get("saved") == (("ping", "1.1.1.1 8.8.8.8"),)
    tester.click(f"unsave-{entry_key('ping', '1.1.1.1 8.8.8.8')}")
    assert tester.state.saved == ()


def test_the_filter_narrows_the_sidebar(tester: Tester[gui.Icmp]) -> None:
    sid = open_tool(tester, "trace")
    for target in ("127.0.0.1", "192.0.2.1"):
        tester.type(f"target-{sid}", target)
        tester.click(f"start-{sid}")
        tester.settle()  # the job's last answer is in
        if target == "127.0.0.1":
            tester.send("palette", "item:save-target")
    tester.type("filter", "192")
    tester.find(f"recent-{entry_key('trace', '192.0.2.1')}")
    for gone in (f"recent-{entry_key('trace', '127.0.0.1')}", f"saved-{entry_key('trace', '127.0.0.1')}"):
        with pytest.raises(LookupError):
            tester.find(gone)


class FakePrefs:
    def __init__(self, values: dict[str, object]) -> None:
        self.values = values

    def get(self, key: str, default: object = None) -> object:
        return self.values.get(key, default)

    def set(self, key: str, value: object) -> None:
        self.values[key] = value


def restored(
    prefs: dict[str, object], data: dict[str, object] | None = None, *, state: gui.Icmp | None = None
) -> gui.Icmp:
    return restore(state or gui.Icmp(), FakePrefs(prefs), FakePrefs(data or {}), "dark")


def test_restore_keeps_what_is_valid_and_drops_the_rest() -> None:
    s = restored(
        {
            "settings": {"timeout": 99, "size": "big", "max_hops": 12, "resolve_names": False, "other": 1},
            "saved": [["mtr", "9.9.9.9"], [1, 2]],
            "collapsed": "yes",
        },
        {"recent": [["ping", "1.1.1.1", 1.0, "--"], ["telnet", "x", 1, "--"], ["mtr", "x"], "junk"]},
    )
    assert (s.timeout, s.size, s.max_hops, s.resolve_names) == (state.MAX_TIMEOUT, 0, 12, False)
    assert (s.recent, s.saved, s.collapsed, s.theme) == (
        (("ping", "1.1.1.1", 1.0, "--", None),),
        (("mtr", "9.9.9.9"),),
        False,
        "dark",
    )
    assert current(s).max_hops == 12  # the open tab starts from the stored settings
    assert restored({"recent": {"not": "a list"}}, {"recent": "text"}).recent == ()


def test_restore_drops_numbers_that_are_not_finite_or_runs_from_the_future() -> None:
    s = restored(
        {"settings": {"size": float("nan"), "timeout": float("inf"), "max_hops": 10**30}},
        {
            "recent": [
                ["ping", "a", float("nan"), "--"],
                ["ping", "b", time.time() + 10 * 86400, "--"],
                ["ping", "c", -1, "--"],
            ],
        },
    )
    assert (s.size, s.timeout, s.max_hops, s.recent) == (0, 1.0, 255, ())


def test_a_setting_is_stored_when_it_changes(tester: Tester[gui.Icmp]) -> None:
    tester.press(",")
    tester.change("max-hops", 20)
    assert tester.state.prefs.get("settings")["max_hops"] == 20


def test_the_trigger_collapses_the_sidebar_and_back(tester: Tester[gui.Icmp]) -> None:
    tester.change("sidebar-trigger", True)
    assert tester.state.collapsed
    assert tester.state.prefs.get("collapsed") is True
    tester.change("sidebar-trigger", False)
    assert not tester.state.collapsed


@pytest.mark.parametrize(
    ("mode", "text", "dot"),
    [("ping socket", "Idle", "default"), (jobs.NO_PERMISSION, jobs.NO_PERMISSION, "destructive")],
)
def test_the_status_says_when_nothing_can_run(monkeypatch: pytest.MonkeyPatch, mode: str, text: str, dot: str) -> None:
    monkeypatch.setattr(jobs, "socket_mode", lambda: mode)
    status = Tester(gui.build_app()).find("running").props
    assert (status["text"], status["dot"], status["tooltip"]) == (text, dot, f"ICMP: {mode}")


def test_the_commands_button_opens_the_palette(tester: Tester[gui.Icmp]) -> None:
    assert tester.find("commands").props["shortcut"] == "ctrl+k"
    tester.click("commands")
    assert tester.state.palette


def test_the_moon_changes_the_theme(tester: Tester[gui.Icmp]) -> None:
    tester.change("theme-toggle", "dark")
    assert (tester.state.theme, tester.session.theme, tester.find("look").props["mode"]) == ("dark", "dark", "dark")


def test_a_color_is_applied_and_kept(tester: Tester[gui.Icmp]) -> None:
    picked = {"mode": "dark", "base": "slate", "accent": "violet", "radius": 0.5, "scale": 100, "motion": True}
    tester.change("look", picked)
    assert tester.state.look == Look("dark", "slate", "violet", 0.5)
    assert (tester.state.theme, tester.find("look").props["accent"]) == ("dark", "violet")
    kept = tester.state.prefs.get("look")
    assert restored({"look": kept}).look == Look(base="slate", accent="violet", radius=0.5)


def test_restore_drops_a_color_that_is_not_offered() -> None:
    broken = {"base": ["slate"], "accent": "neon", "radius": 9, "scale": 110}
    assert restored({"look": broken}).look == Look(scale=110)
    assert restored({"look": "violet"}).look == Look()


def test_the_plus_opens_a_ping_tab_in_its_own_pane(tester: Tester[gui.Icmp]) -> None:
    second = open_tool(tester, "mtr")
    tester.send("tabs", "new", 0)
    third = tester.state.current
    assert [pane.tabs for pane in tester.state.tabs.panes] == [("1", str(second), str(third))]
    right = split(tester.state.tabs, str(second), "horizontal")
    tester.session.app.post(gui.Icmp.set_tabs, right)
    tester.settle()
    tester.send("tabs", "new", 1)
    fourth = tester.state.current
    assert [pane.tabs for pane in tester.state.tabs.panes] == [("1", str(third)), (str(second), str(fourth))]
    assert [x.tool for x in tester.state.sessions] == ["ping", "mtr", "ping", "ping"]


def test_a_running_tab_says_so(tester: Tester[gui.Icmp]) -> None:
    def busy() -> bool:
        [tab] = tester.find("tabs").children[0].props["tabs"]
        return bool(tab.get("running"))

    assert not busy()
    press(tester, "start-1")
    assert busy()
    press(tester, "stop-1")
    assert not busy()


def test_the_remove_button_of_a_saved_target_shows_on_hover(tester: Tester[gui.Icmp]) -> None:
    tester.send("palette", "item:save-target")
    row = f"saved-{entry_key('ping', '1.1.1.1 8.8.8.8')}"
    assert tester.find(row).props["actions_on_hover"]
    tester.send("palette", "item:sidebar")
    tester.click(row)  # collapsed: an icon that still fills a tab in
    assert current(tester.state).target.value == "1.1.1.1 8.8.8.8"


def test_save_window_asks_for_a_png(tester: Tester[gui.Icmp], tmp_path: Path) -> None:
    tester.transport.file_answers.append(str(tmp_path / "shot"))
    tester.send("menubar", "item:0:page")
    wait_for(tester, lambda _: any(m.get("op") == "export_page" for m in tester.transport.messages))
    [message] = [m for m in tester.transport.messages if m.get("op") == "export_page"]
    assert message["path"] == str(tmp_path / "shot.png")


@pytest.fixture
def config(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    for name in ("XDG_CONFIG_HOME", "APPDATA", "HOME"):  # where ardor keeps its files on each system
        monkeypatch.setenv(name, str(tmp_path))
    path = gui.build_app(store="icmpx-test").prefs.path
    assert path is not None
    assert path.is_relative_to(tmp_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    return path.parent


def _kept(file: Path) -> dict[str, Any]:
    return json.loads(file.read_text(encoding="utf-8"))["prefs"]


def test_the_history_of_0_2_4_moves_out_of_the_prefs(tester: Tester[gui.Icmp], config: Path) -> None:
    old = {
        "saved": [["mtr", "192.0.2.1"]],
        "settings": {"max_hops": 12},
        "collapsed": True,
        "recent": [["ping", "192.0.2.1", 1, "50% loss", GOOD], ["trace", "192.0.2.9", 1, "3 hops"]],
    }
    (config / "prefs.json").write_text(json.dumps({"theme": "dark", "prefs": old}), encoding="utf-8")
    targets = [("ping", "192.0.2.1"), ("trace", "192.0.2.9")]

    first = Tester(gui.build_app(store="icmpx-test"))
    s = first.state
    assert (s.saved, s.max_hops, s.collapsed, s.theme) == ((("mtr", "192.0.2.1"),), 12, True, "dark")
    assert [r[:2] for r in s.recent] == targets
    first.click(f"recent-{entry_key('ping', '192.0.2.1')}")
    assert current(first.state).rows == (("192.0.2.1", "192.0.2.1", Stats(2, 1, 1.0, 1.0, 1.0, 1.0, 1.0)),)
    sid = open_tool(first, "mtr")
    press(first, f"start-{sid}")
    wait_for(first, lambda s: bool(current(s).rows))
    first.close()
    assert len(_kept(config / "data.json")["recent"]) == 3
    assert len(_kept(config / "prefs.json")["recent"]) == 2  # the old copy stays until the new file is read back

    second = Tester(gui.build_app(store="icmpx-test"))
    assert [r[:2] for r in second.state.recent] == [("mtr", "1.1.1.1"), *targets]
    assert second.state.saved == (("mtr", "192.0.2.1"),)
    assert _kept(config / "prefs.json")["recent"] == []
    second.send("palette", "item:clear-recent")
    second.close()
    assert gui.build_app(store="icmpx-test").state.recent == ()


def test_clearing_the_history_also_clears_the_old_copy(config: Path) -> None:
    old = {"recent": [["ping", "192.0.2.1", 1, "50% loss", GOOD]]}
    (config / "prefs.json").write_text(json.dumps({"theme": "dark", "prefs": old}), encoding="utf-8")
    t = Tester(gui.build_app(store="icmpx-test"))
    t.send("palette", "item:clear-recent")
    t.close()
    assert (_kept(config / "prefs.json")["recent"], _kept(config / "data.json")["recent"]) == ([], [])


def test_a_new_app_restores_what_the_last_one_left_on_disk(tester: Tester[gui.Icmp], config: Path) -> None:
    """`tester` only for its fake network: the two apps here share real files, as two runs of `icmpx gui` do."""
    first = Tester(gui.build_app(store="icmpx-test"))
    first.session.app.post(gui.Icmp.set_look, Look("light", accent="violet"))
    first.session.app.post(gui.Icmp.set_sidebar, True)
    first.session.app.post(partial(gui.Icmp.open, tool="mtr", target="192.0.2.9"))
    first.session.drain()
    press(first, f"start-{first.state.current}")
    wait_for(first, lambda s: bool(current(s).rows))
    first.close()  # the window closes with the run still going
    rows = current(first.state).rows
    assert "recent" not in _kept(config / "prefs.json")
    assert [r[:2] for r in _kept(config / "data.json")["recent"]] == [["mtr", "192.0.2.9"]]

    second = Tester(gui.build_app(store="icmpx-test"))
    try:
        s = second.state
        assert (s.theme, s.look.accent, s.collapsed) == ("light", "violet", True)
        assert [r[:2] for r in s.recent] == [("mtr", "192.0.2.9")]
        press(second, f"recent-{entry_key('mtr', '192.0.2.9')}")
        assert current(second.state).rows == rows
        assert not current(second.state).running
    finally:
        second.close()
