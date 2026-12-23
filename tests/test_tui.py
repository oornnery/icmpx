"""The terminal UI, driven headless with a fake Client: no network."""

from __future__ import annotations

import asyncio
import csv
import functools
import json
import math
import socket
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest
from tuitela import Field, Text, look, render
from tuitela.testing import Click, Tester

from icmpx import Reply
from icmpx._models import ECHO_REPLY, TIME_EXCEEDED, Stats
from icmpx.tui import app, jobs, report, settings, store, update, view
from icmpx.tui.state import MAX_SAVED, MAX_TABS, OPTIONS, Entry, Kept, Mtr, Opts, Ping, Prefs, State, Trace

if TYPE_CHECKING:
    from pathlib import Path

Answer = Callable[[str, int, int], Reply]  # (target, ttl, how many probes this client sent) -> reply
BAD_HOST = "bad.host"
LOCAL = Ping(host=Field("127.0.0.1"), opts=Opts(interval=Field("0.2")))
TARGET = Field("192.0.2.1")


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
        monkeypatch.setattr(jobs, "MTR_INTERVAL", 0.01)  # at 0 the instant probes flood the loop, which never ends
        return clients

    return install


def one(session: Any, **changes: Any) -> State:
    """A State with this session as its only tab."""
    return State(tabs=(session,), **changes)


def drive(model: State | None = None) -> Tester:
    return Tester(app.make(model), (100, 30), cmds=True)


def test_starting_a_ping_fills_the_table_and_summary(fake: Callable[..., list[Any]]) -> None:
    fake(limit=3)
    t = drive(one(LOCAL))

    t.click("start-0")

    screen = t.screen()
    [(host, tally)] = t.model.tool.tallies
    assert (host, tally.stats.sent) == ("127.0.0.1", 3)
    assert "1 host · 3/3 received · 0% loss · min/avg/max 1.50/1.50/1.50 ms" in screen  # the status strip
    assert "Network is unreachable" in screen  # the fake ran out: the error shows, the app goes on
    assert not t.model.tool.running  # its only host failed: the run is over
    t.click("start-0")  # the Start button is back


def test_the_ping_chart_gets_each_rtt_and_a_gap_for_a_timeout(fake: Callable[..., list[Any]]) -> None:
    def lossy(target: str, ttl: int, n: int) -> Reply:
        return Reply(target, n) if n == 2 else echo(target, ttl, n)

    fake(lossy, limit=3)
    t = drive(one(LOCAL))

    t.press("ctrl+r")

    values = view.latency(t.model.tool.history[0])
    assert values[0] == values[2] == 1.5
    assert math.isnan(values[1])


def test_ping_keeps_one_row_per_host_and_a_bad_host_does_not_stop_the_others(
    fake: Callable[..., list[Any]],
) -> None:
    fake(limit=2)
    t = drive(one(LOCAL.set(host=Field(f"a.host, 127.0.0.1 a.host {BAD_HOST}"))))

    t.click("start-0")

    assert [(host, tally.stats.sent) for host, tally in t.model.tool.tallies] == [
        ("a.host", 2),
        ("127.0.0.1", 2),
        (BAD_HOST, 0),
    ]
    assert t.model.tool.dead == 3  # the fake ran out for the other two after two rounds: the run is over
    assert not t.model.tool.running
    assert [len(replies) for replies in t.model.tool.history] == [2, 2, 0]  # a line of the chart per host
    assert view.ping_sheet(t.model.tool)[2].startswith("3 hosts · 4/4 received, 0% loss · fastest")


@pytest.mark.parametrize("interval", ["0.1", "10.5"])
def test_an_interval_out_of_range_is_refused(fake: Callable[..., list[Any]], interval: str) -> None:
    clients = fake()
    t = drive(one(Ping(opts=Opts(interval=Field(interval)))))

    t.click("start-0")

    assert "interval (s): between 0.2 and 10" in t.screen()
    assert not clients


def test_mtr_accumulates_per_hop_stats(fake: Callable[..., list[Any]]) -> None:
    fake(route, limit=6)  # two rounds of three hops
    t = drive(one(Mtr(host=TARGET)))

    t.click("start-0")

    hops = t.model.tool.hops
    assert [h.addr for h in hops] == ["10.0.0.1", "10.0.0.2", "192.0.2.1"]
    assert [h.name for h in hops] == ["name-10.0.0.1", "name-10.0.0.2", "name-192.0.2.1"]
    assert [h.stats.sent for h in hops] == [2, 2, 2]
    assert [h.stats.loss for h in hops] == [0.0, 50.0, 0.0]
    assert view.latency(t.model.tool.trail) == [3.0, 3.0]  # the target's line on the chart
    summary = "round 2 · 3 hops · target reached · worst loss hop 2 50% · end-to-end avg 3.00 ms"
    assert view.mtr_sheet(t.model.tool)[2] == summary
    assert "round 2 · 3 hops · target reached" in t.screen()  # one line, cut beside the fake's error
    assert "name-10.0.0.2" in t.screen()


def moved(target: str, ttl: int, n: int) -> Reply:
    """The target answers at hop 3 in the first round (3 probes), then drops out and something answers at hop 4."""
    if (ttl == 3 and n <= 3) or ttl == 4:
        return Reply(target, n, addr=target, rtt=3.0, ttl=60, type=ECHO_REPLY)
    if ttl == 3:
        return Reply(target, n)
    return Reply(target, n, addr=f"10.0.0.{ttl}", rtt=float(ttl), ttl=64, type=TIME_EXCEEDED)


def test_mtr_drops_hops_deeper_than_the_target(fake: Callable[..., list[Any]]) -> None:
    fake(moved, limit=7)  # round one: hops 1-3; round two: hops 1-4

    t = drive(one(Mtr(host=TARGET)))
    t.click("start-0")

    hops = t.model.tool.hops
    assert [h.addr for h in hops] == ["10.0.0.1", "10.0.0.2", "192.0.2.1"]
    assert hops[2].stats.loss == 50.0
    values = view.latency(t.model.tool.trail)  # the target's lost answer is a gap
    assert values[0] == 3.0
    assert math.isnan(values[1])


def test_mtr_skips_reverse_dns_when_it_is_off(fake: Callable[..., list[Any]]) -> None:
    fake(route, limit=3)

    t = drive(one(Mtr(host=TARGET, opts=Opts(dns=False))))
    t.click("start-0")

    assert [h.name for h in t.model.tool.hops] == ["", "", ""]
    assert view.mtr_sheet(t.model.tool)[2] == "round 1 · 3 hops · target reached · end-to-end avg 3.00 ms"


def test_a_late_end_of_an_earlier_run_is_ignored() -> None:
    m = one(Trace(running=True, run=2))

    assert update.done(m, sid=0, run=1) is m  # the trace that just ended belongs to run 1
    assert update.done(m, sid=7, run=2) is m  # its tab is gone
    result = update.done(m, sid=0, run=2)
    assert isinstance(result, tuple)
    assert not result[0].tool.running


def test_the_palette_lists_stop_while_a_tool_runs() -> None:
    t = drive(one(Ping(running=True)))

    t.press("ctrl+p")

    assert "stop Ping" in t.screen()


def test_traceroute_lists_each_hop_once(fake: Callable[..., list[Any]]) -> None:
    fake(route)
    t = drive(one(Trace(host=TARGET)))

    t.click("start-0")

    assert [h.ttl for h in t.model.tool.hops] == [1, 2, 3]
    assert "name-10.0.0.1" in t.screen()
    assert "3 hops" in t.screen()
    assert not t.model.tool.running
    assert "Traceroute 192.0.2.1 finished" in t.toasts


def _sent(m: State) -> int:
    s = m.tool
    return sum(tally.stats.sent for _, tally in s.tallies) if isinstance(s, Ping) else 0


def _sent_after_stopping(keys: tuple[str, str]) -> tuple[list[int], Any]:
    """Start the ping with the first key and stop it with the second, the host field focused all along."""
    counts: list[int] = []

    async def script(pilot: Any) -> None:
        await pilot.press(keys[0])
        await pilot.pause(0.3)
        await pilot.press(keys[1])
        await pilot.pause(0.3)  # a reply in flight when Stop was pressed is dropped
        counts.append(_sent(pilot.model))
        await pilot.pause(0.3)
        counts.append(_sent(pilot.model))

    final = app.make(one(LOCAL)).run(autopilot=script, headless=True)
    return counts, final


@pytest.mark.parametrize("stop_key", ["ctrl+r", "esc"])
def test_a_shortcut_starts_and_stops_the_ping(fake: Callable[..., list[Any]], stop_key: str) -> None:
    clients = fake()

    counts, final = _sent_after_stopping(("ctrl+r", stop_key))

    assert counts[0] > 0
    assert counts[0] == counts[1]
    assert not final.tool.running
    assert [c.closed for c in clients] == [True]


def test_the_stop_button_stops_the_job(fake: Callable[..., list[Any]]) -> None:
    clients = fake()
    counts: list[int] = []

    async def script(pilot: Any) -> None:
        await pilot.click("start-0")
        await pilot.pause(0.3)
        await pilot.click("stop-0")
        await pilot.pause(0.3)
        counts.append(_sent(pilot.model))

    final = app.make(one(LOCAL)).run(autopilot=script, headless=True)

    assert counts[0] > 0
    assert not final.tool.running
    assert [c.closed for c in clients] == [True]


def test_typing_in_the_host_field_does_not_fire_a_shortcut() -> None:
    t = drive()

    t.type("q?")  # q quits and ? is a key elsewhere, but here they are text

    assert t.running
    assert t.model.tool.host.value == "1.1.1.1 8.8.8.8q?"
    assert t.dialog is None


@pytest.mark.parametrize(("key", "title"), [("f1", "Keys"), ("f2", "Settings"), ("f3", "Look"), ("ctrl+p", "Commands"),
                                            ("ctrl+t", "Theme")])  # fmt: skip
def test_each_dialog_opens_with_its_key_and_esc_gives_the_focus_back(key: str, title: str) -> None:
    t = drive()

    t.press(key)
    assert t.dialog is not None
    assert title in t.screen()
    t.press("esc")

    assert t.dialog is None
    assert t.focus == ("tabs", 0, "host")


def test_a_new_tab_opens_with_its_own_inputs_and_the_focus() -> None:
    t = drive()

    t.press("alt+t")
    assert [s.kind for s in t.model.tabs] == ["ping", "trace"]
    assert [s.id for s in t.model.tabs] == [0, 1]
    assert (t.model.tab, t.focus) == (1, ("tabs", 1, "host"))
    t.press("alt+1")
    assert (t.model.tab, t.focus) == (0, ("tabs", 0, "host"))
    t.press("ctrl+pgup")  # previous, from the first: the last

    assert t.model.tab == 1


def test_the_palette_runs_a_command() -> None:
    t = drive()

    t.press("ctrl+p")
    t.type("new mtr tab")
    t.press("enter")

    assert t.dialog is None
    assert (t.model.tab, t.model.tool.kind) == (1, "mtr")


def test_a_tab_is_named_by_its_tool_and_target() -> None:
    tabs = (Ping(), Ping(target="1.1.1.1 8.8.8.8"), Mtr(target="192.0.2.1"), Trace(target="a" * 30))

    assert [s.label() for s in tabs] == ["Ping", "Ping 1.1.1.1 +1", "MTR 192.0.2.1", f"Trace {'a' * 17}…"]
    assert tabs[2].label(8) == "MTR 192…"
    assert tabs[3].label(3) == "Tra"
    t = drive(State(tabs=tabs, next_id=4))
    assert "Ping 1.1.1.1 +1" in t.screen()


def test_the_tabs_stop_at_the_cap_and_say_so() -> None:
    t = drive()

    for _ in range(MAX_TABS):
        t.press("alt+p")

    assert len(t.model.tabs) == MAX_TABS
    assert any(f"{MAX_TABS} tabs open" in toast for toast in t.toasts)


CLOSE = "\N{MULTIPLICATION SIGN}"  # the close mark of a tab


def test_the_plus_after_the_last_tab_opens_one_more_until_the_cap() -> None:
    t = drive(one(Mtr(host=TARGET)))

    t.click("new-tab")  # through the row the tabs take: it must not land on them

    assert [(s.kind, s.started) for s in t.model.tabs] == [("mtr", 0.0), ("ping", 0.0)]  # Ping, whatever tab is open
    assert (t.model.tab, t.focus) == (1, ("tabs", 1, "host"))
    for _ in range(MAX_TABS):
        t.click("new-tab")
    assert len(t.model.tabs) == MAX_TABS
    assert any(f"{MAX_TABS} tabs open" in toast for toast in t.toasts)


@pytest.mark.parametrize("look", ["line", "box", "pill"])
@pytest.mark.parametrize("count", [1, 4, MAX_TABS])
@pytest.mark.parametrize(("width", "side"), [(130, True), (110, False), (80, False)])
def test_the_plus_follows_the_last_tab_and_every_close_mark_stays(
    width: int, side: bool, count: int, look: str
) -> None:
    tabs = tuple(Ping(id=i, target=f"192.0.2.{i} 192.0.2.99", started=1.0, ended=2.0) for i in range(count))
    m = State(tabs=tabs, next_id=count, looks=(("tabs", look),), side=side)
    t = Tester(app.make(m), (width, 30), cmds=True)

    [row] = [line for line in t.screen().splitlines() if CLOSE in line]

    assert row.count(CLOSE) == count
    assert row[row.rindex(CLOSE) + 1 :].strip("│▌ ") == "[+]"
    t.click("new-tab")
    assert len(t.model.tabs) == min(count + 1, MAX_TABS)


@pytest.mark.parametrize("look", ["line", "box", "pill"])
def test_the_plus_stays_whole_when_the_tabs_scroll(look: str) -> None:
    tabs = tuple(Ping(id=i, target=f"192.0.2.{i}", started=1.0, ended=2.0) for i in range(MAX_TABS))
    m = State(tabs=tabs, next_id=MAX_TABS, looks=(("tabs", look),), side=False)

    assert "[+]" in Tester(app.make(m), (60, 30), cmds=True).screen()


@pytest.mark.parametrize(
    ("height", "looks", "above"),
    [(32, (), "┐"), (31, (), "icmpx"), (24, (), "File"), (33, (("tabs", "line"),), "icmpx")],
)
def test_the_tabs_are_a_box_unless_the_terminal_is_short_or_another_look_is_kept(
    height: int, looks: tuple[tuple[str, str], ...], above: str
) -> None:
    lines = Tester(app.make(State(side=False, looks=looks)), (110, height), cmds=True).screen().splitlines()

    row = next(i for i, line in enumerate(lines) if "[+]" in line)

    assert above in lines[row - 1]


@pytest.mark.parametrize(("height", "roomy"), [(34, True), (33, False)])
def test_a_tall_terminal_gives_the_header_blank_rows_and_a_margin(height: int, roomy: bool) -> None:
    t = Tester(app.make(State()), (120, height), cmds=True)
    lines = t.screen().splitlines()

    row = next(i for i, line in enumerate(lines) if "⌕" in line)

    assert (not lines[row - 1].strip()) is roomy
    assert lines[row].startswith(" ┌" if roomy else "┌")
    assert ("Ping" in lines[row + 2]) is not roomy
    assert "New tab" in t.screen()  # the margin does not hide the sidebar of a terminal just wide enough for it
    assert lines[-1].strip()  # the footer is still on the last row


def test_closing_the_last_tab_leaves_a_fresh_ping() -> None:
    t = drive(one(Mtr(target="192.0.2.1", started=1.0)))

    t.press("alt+w")

    assert [(s.kind, s.id, s.target) for s in t.model.tabs] == [("ping", 1, "")]
    assert t.focus == ("tabs", 0, "host")


def test_sessions_run_side_by_side_and_closing_a_tab_stops_only_its_job(fake: Callable[..., list[Any]]) -> None:
    clients = fake(route)
    seen: list[tuple[int, int, bool]] = []
    closed: list[list[bool]] = []

    async def script(pilot: Any) -> None:
        await pilot.press("ctrl+r")  # the Ping in tab 1
        await pilot.pause(0.1)  # its client first: `closed` lists them in that order
        await pilot.press("alt+m")
        await pilot.press("ctrl+r")  # the MTR in tab 2
        await pilot.pause(0.4)
        ping, mtr = pilot.model.tabs
        seen.append((_sent(pilot.model.set(tab=0)), len(mtr.hops), ping.running and mtr.running))
        await pilot.press("alt+1")
        await pilot.press("alt+w")  # closes the Ping: its job ends, the MTR goes on
        await pilot.pause(0.3)
        closed.append([c.closed for c in clients])
        rounds = pilot.model.tool.hops[0].stats.sent
        await pilot.pause(0.3)
        seen.append((len(pilot.model.tabs), pilot.model.tool.hops[0].stats.sent - rounds, pilot.model.running))

    app.make(one(LOCAL.set(host=Field("192.0.2.1")))).run(autopilot=script, headless=True)

    sent, hops, both = seen[0]
    assert sent > 0
    assert hops == 3
    assert both
    tabs, more_rounds, running = seen[1]
    assert (tabs, running) == (1, True)
    assert more_rounds > 0
    assert closed == [[True, False]]  # the Ping's client, then the MTR's


def test_quit_is_a_command_with_its_key() -> None:
    t = drive()

    t.press("ctrl+p")
    t.type("quit")
    assert "ctrl+q" in t.screen()
    assert "quit" in t.screen()
    t.press("esc")
    t.press("ctrl+q")

    assert not t.running


def test_the_menu_bar_runs_the_key_of_each_item() -> None:
    after = app.picked(State(), "MTR")[0]  # File > New tab > MTR

    assert [s.kind for s in after.tabs] == ["ping", "mtr"]
    assert app.picked(State(), "Save report")[0] == State()  # its key does nothing before a run


def test_the_menu_opens_with_its_key_and_picks_with_enter() -> None:
    t = drive()

    t.press("f10")
    assert t.focus == ("menu",)
    t.press("enter")
    assert "Save report" in t.screen()  # File is open
    for key in ("enter", "down", "enter"):  # New tab, Traceroute
        t.press(key)

    assert [s.kind for s in t.model.tabs] == ["ping", "trace"]
    assert t.focus == ("tabs", 1, "host")


def _edit(t: Tester, *values: str) -> None:
    """Replace the text of the settings fields, top to bottom."""
    for value in values:
        t.press("ctrl+u")
        t.type(value)
        t.press("tab")


def test_a_setting_changes_what_the_job_uses(fake: Callable[..., list[Any]]) -> None:
    clients = fake(limit=1)
    t = drive(one(LOCAL))

    t.press("f2")
    _edit(t, "2.5", "100")
    t.click("save")
    t.press("ctrl+r")
    assert (clients[0].timeout, clients[0].sizes) == (1.0, [0])  # the open tab keeps its options

    t.press("alt+t", "ctrl+r")

    assert t.model.prefs.timeout == 2.5
    assert (clients[-1].timeout, clients[-1].sizes[0]) == (2.5, 100)


def test_a_tab_runs_with_its_own_options(fake: Callable[..., list[Any]]) -> None:
    clients = fake(limit=1)
    t = drive(one(LOCAL.set(opts=Opts(timeout=Field("0.5"), size=Field("64"))), prefs=Prefs(timeout=3.0)))

    t.press("ctrl+r")

    assert (clients[0].timeout, clients[0].sizes) == (0.5, [64])


def test_an_out_of_range_setting_is_refused() -> None:
    t = drive()

    t.press("f2")
    _edit(t, "0")
    t.click("save")

    assert "timeout (s): between 0.1 and 10" in t.screen()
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
    t = drive(one(LOCAL))
    t.press("ctrl+r")

    t.press("ctrl+s")

    txt = next(tmp_path.glob("icmpx-ping-127.0.0.1-*.txt"))
    assert txt.with_suffix(".svg").read_text(encoding="utf-8").startswith("<svg")
    assert txt.with_suffix(".csv").read_text(encoding="utf-8").splitlines() == [
        "host,addr,loss,sent,last,avg,best,worst,stdev",
        "127.0.0.1,127.0.0.1,0%,2,1.50,1.50,1.50,1.50,0.00",
    ]
    lines = txt.read_text(encoding="utf-8").splitlines()
    assert lines[0] == "icmpx Ping report"
    assert "target:  127.0.0.1" in lines
    assert "summary: 2 sent, 2 received, 0% loss, min/avg/max/stdev = 1.50/1.50/1.50/0.00 ms" in lines
    assert lines[-2:] == [
        "host       addr       loss  sent  last  avg   best  worst  stdev",
        "127.0.0.1  127.0.0.1  0%    2     1.50  1.50  1.50  1.50   0.00",
    ]
    assert "Report saved" in t.screen()


def test_an_mtr_report_keeps_the_hostname_column(
    fake: Callable[..., list[Any]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    fake(route, limit=3)
    t = drive(one(Mtr(host=TARGET)))
    t.press("ctrl+r")

    t.press("ctrl+s")

    rows = next(tmp_path.glob("icmpx-mtr-192.0.2.1-*.csv")).read_text(encoding="utf-8").splitlines()
    assert rows[0] == "hop,addr,hostname,loss,sent,last,avg,best,worst,stdev"
    assert rows[3].startswith("3,192.0.2.1,name-192.0.2.1,0%,1,")
    txt = next(tmp_path.glob("icmpx-mtr-192.0.2.1-*.txt")).read_text(encoding="utf-8")
    assert "summary: round 1 · 3 hops · target reached" in txt


def test_a_run_moves_the_focus_to_stop_and_back_to_the_hosts_when_it_ends() -> None:
    t = drive(one(Ping(running=True)))
    t.press("alt+1")
    assert t.focus == ("stop-0",)  # no text cursor while frames come in

    t.press("esc")

    assert t.focus == ("tabs", 0, "host")


def test_sorting_a_table_does_not_reach_the_table_of_another_tab() -> None:
    t = drive(State(tabs=(Ping(started=1.0, ended=2.0), Trace(id=1, started=1.0, ended=2.0)), next_id=2))
    lines = t.screen().splitlines()
    row = next(i for i, line in enumerate(lines) if "stdev" in line)

    t.send(Click(lines[row].index("stdev"), row))  # the ninth column; the traceroute table has four
    t.press("alt+2")

    assert "hostname" in t.screen()


def test_a_bad_host_shows_its_error_while_the_others_go_on() -> None:
    hosts = (("a.host", update.Tally()), (BAD_HOST, update.Tally()))
    m = one(Ping(running=True, run=1, started=1.0, tallies=hosts, history=((), ())))

    m = update.got_ping(m, ((1, "gaierror: [Errno -2] Name or service not known"),), sid=0, run=1)
    assert isinstance(m, State)
    assert (m.tool.running, m.tool.error) == (True, f"{BAD_HOST}: gaierror: [Errno -2] Name or service not known")
    m = update.got_ping(m, ((0, echo("192.0.2.1", 64, 1)),), sid=0, run=1)

    assert isinstance(m, State)
    assert isinstance(m.tool, Ping)
    assert [t.stats.sent for _, t in m.tool.tallies] == [1, 0]
    assert m.tool.running


def test_more_hosts_than_the_cap_are_refused(fake: Callable[..., list[Any]]) -> None:
    clients = fake()
    t = drive(one(LOCAL.set(host=Field(" ".join(f"10.0.0.{i}" for i in range(11))))))

    t.click("start-0")

    assert "at most 10 hosts" in t.screen()
    assert not clients


def test_long_jobs_leave_the_shared_thread_pool_to_the_report(
    fake: Callable[..., list[Any]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With one worker in the loop's pool, ten pinged hosts and a traceroute still all run, and a report saves."""
    monkeypatch.chdir(tmp_path)
    fake(route)
    sent: list[list[int]] = []

    async def script(pilot: Any) -> None:
        asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(1))
        await pilot.press("ctrl+r")  # ten hosts in one Ping tab
        await pilot.press("alt+t")
        await pilot.press("ctrl+r")  # a traceroute, which ends by itself
        await pilot.pause(0.6)
        await pilot.press("ctrl+s")  # its report: the writer needs the pool's one worker
        await pilot.pause(0.3)
        ping = pilot.model.tabs[0]
        assert isinstance(ping, Ping)
        sent.append([t.stats.sent for _, t in ping.tallies])

    hosts = Field(" ".join(f"10.0.1.{i}" for i in range(10)))
    app.make(one(LOCAL.set(host=hosts))).run(autopilot=script, headless=True)

    assert len(sent[0]) == 10
    assert all(n > 0 for n in sent[0])
    assert list(tmp_path.glob("icmpx-trace-*.csv"))


def test_saving_the_settings_keeps_the_options_of_each_open_tab() -> None:
    m = State(tabs=(Ping(opts=Opts(interval=Field("0.2"))), Ping(id=1, opts=Opts(interval=Field("5")))), next_id=2)

    m, _ = update.applied(m, Prefs(dns=False, interval=2.0))  # ty: ignore[not-iterable]

    assert [s.opts.interval.value for s in m.tabs] == ["0.2", "5"]
    result = update.new_tab(m, "mtr")
    assert isinstance(result, tuple)
    assert result[0].tool.opts.interval.value == "2"
    assert not result[0].tool.opts.dns


def test_the_ping_that_replaces_the_last_tab_takes_the_settings_interval() -> None:
    t = drive(one(Mtr(), prefs=Prefs(interval=2.5)))

    t.press("alt+w")

    assert isinstance(t.model.tool, Ping)
    assert t.model.tool.opts.interval.value == "2.5"


def grows(target: str, ttl: int, n: int) -> Reply:
    """The target answers at hop 3 in the first round (3 probes); then the route is one hop longer."""
    if (ttl == 3 and n <= 3) or ttl == 4:
        return Reply(target, n, addr=target, rtt=4.0, ttl=60, type=ECHO_REPLY)
    return Reply(target, n, addr=f"10.0.0.{ttl}", rtt=float(ttl), ttl=64, type=TIME_EXCEEDED)


def test_mtr_follows_the_target_when_the_route_gets_longer(fake: Callable[..., list[Any]]) -> None:
    fake(grows, limit=7)  # round one: hops 1-3; round two: hops 1-4

    t = drive(one(Mtr(host=TARGET)))
    t.click("start-0")

    s = t.model.tool
    assert isinstance(s, Mtr)
    assert [h.addr for h in s.hops] == ["10.0.0.1", "10.0.0.2", "10.0.0.3", "192.0.2.1"]
    assert s.end == 4
    assert [h.stats.sent for h in s.hops] == [2, 2, 1, 1]  # hop 3 counts only the router: no mixed average
    assert s.hops[2].stats.avg == 3.0
    assert view.latency(s.trail) == [4.0, 4.0]
    assert view.mtr_sheet(s)[2] == "round 2 · 4 hops · target reached · end-to-end avg 4.00 ms"


def test_mtr_follows_the_target_when_the_route_gets_shorter(fake: Callable[..., list[Any]]) -> None:
    def shrinks(target: str, ttl: int, n: int) -> Reply:
        if ttl == 3 or (ttl == 2 and n > 3):
            return Reply(target, n, addr=target, rtt=2.0, ttl=60, type=ECHO_REPLY)
        return Reply(target, n, addr=f"10.0.0.{ttl}", rtt=1.0, ttl=64, type=TIME_EXCEEDED)

    fake(shrinks, limit=5)  # round one: hops 1-3; round two: hops 1-2

    t = drive(one(Mtr(host=TARGET)))
    t.click("start-0")

    assert isinstance(t.model.tool, Mtr)
    assert (t.model.tool.end, len(t.model.tool.hops)) == (2, 2)


def test_csv_cells_that_a_spreadsheet_would_run_are_quoted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    table = [("host", "avg"), ("=HYPERLINK(x)", "-"), ("+1", "@a"), ("-2", "1.50")]

    report.write("r", "body", table, render(Text("x"), 1, 1))

    rows = list(csv.reader((tmp_path / "r.csv").open(encoding="utf-8")))
    assert rows == [["host", "avg"], ["'=HYPERLINK(x)", "-"], ["'+1", "'@a"], ["'-2", "1.50"]]


def test_clear_stops_a_running_tab_first() -> None:
    t = drive(one(Ping(running=True, run=1, started=1.0, tallies=(("a.host", update.Tally()),), history=((),))))

    t.press("ctrl+p")
    assert "clear" in t.screen()
    t.press("esc")
    t.press("ctrl+l")

    assert (t.model.tool.running, t.model.tool.started, t.model.tool.tallies) == (False, 0.0, ())


# ------------------------------------------------------------ history, saved targets, the store, the layout


def test_a_run_that_ends_goes_first_in_the_history_and_into_the_file(
    fake: Callable[..., list[Any]], tmp_path: Path
) -> None:
    fake(limit=2)
    file = tmp_path / "tui.json"
    old = Entry(kind="ping", target="127.0.0.1", when=1.0)
    t = drive(one(LOCAL, history=(old, Entry(kind="mtr", target="x")), store=str(file)))

    t.click("start-0")

    [first, second] = t.model.history  # the older run of the same target gave way
    assert (first.kind, first.target, first.loss, first.avg) == ("ping", "127.0.0.1", 0.0, 1.5)
    assert second.target == "x"
    again = store.load(file, State())
    assert store.dump(again)["history"] == store.dump(t.model)["history"]
    assert again.history[0].result is not None


def test_the_store_keeps_the_defaults_when_the_file_is_missing_or_broken(tmp_path: Path) -> None:
    assert store.load(tmp_path / "none.json", State()).history == ()
    broken = tmp_path / "broken.json"
    broken.write_text('{"history": [{"kind": "rm", "target": 1}, {"kind": "mtr", "target": "a"}], "prefs": '
                      '{"timeout": 99, "hops": 12, "dns": "no"}, "theme": 3', encoding="utf-8")  # fmt: skip
    assert store.load(broken, State()) == State(store=str(broken))  # not JSON at all
    broken.write_text(broken.read_text(encoding="utf-8") + "}", encoding="utf-8")

    m = store.load(broken, State())

    assert [(e.kind, e.target) for e in m.history] == [("mtr", "a")]
    assert (m.prefs.timeout, m.prefs.hops, m.prefs.dns, m.theme) == (1.0, 12, True, "")


def test_settings_theme_and_pins_survive_a_restart(tmp_path: Path) -> None:
    file = tmp_path / "icmpx" / "tui.json"
    m = State(store=str(file), tabs=(Mtr(host=TARGET),))
    m, _ = update.pin(m)  # ty: ignore[not-iterable]
    m, _ = update.themed(m, "nord")  # ty: ignore[not-iterable]
    m, _ = update.applied(m, Prefs(hops=9))  # ty: ignore[not-iterable]
    store.save(m.store, store.dump(m))

    t = Tester(app.make(None, file), (100, 30), cmds=True)

    assert [(e.kind, e.target) for e in t.model.saved] == [("mtr", "192.0.2.1")]
    assert (t.model.theme, t.model.prefs.hops, t.model.tool.opts.hops.value) == ("nord", 9, "9")


def test_pinning_twice_forgets_the_target() -> None:
    t = drive(one(Ping(host=Field("192.0.2.1,  192.0.2.2"))))

    t.press("alt+s")
    assert [e.target for e in t.model.saved] == ["192.0.2.1 192.0.2.2"]
    t.press("alt+s")

    assert t.model.saved == ()


def test_the_tool_of_a_tab_changes_until_it_runs() -> None:
    t = drive(one(Ping(host=Field("192.0.2.1 192.0.2.2"), opts=Opts(timeout=Field("3")))))

    t.press("ctrl+o")

    assert isinstance(t.model.tool, Trace)
    assert (t.model.tool.id, t.model.tool.host.value, t.model.tool.opts.timeout.value) == (0, "192.0.2.1", "3")
    t.press("ctrl+o", "ctrl+o")
    assert isinstance(t.model.tool, Ping)
    t = drive(one(Ping(started=1.0)))
    t.press("ctrl+o")
    assert isinstance(t.model.tool, Ping)  # it ran: its results belong to its tool


def test_an_entry_without_results_fills_the_open_tab_in_and_starts_nothing(fake: Callable[..., list[Any]]) -> None:
    clients = fake(route, limit=3)
    entry = Entry(kind="mtr", target="192.0.2.1")
    t = drive(one(Ping(), history=(entry,), side=True))
    assert t.focus == ("tabs", 0, "host")

    t.press("ctrl+b")  # closes the panel: it was open
    t.press("ctrl+b")
    assert t.focus == ("history",)
    t.press("down", "enter")

    assert [(s.kind, s.host.value, s.started) for s in t.model.tabs] == [("mtr", "192.0.2.1", 0.0)]
    assert not clients
    assert t.focus == ("tabs", 0, "host")
    t.press("enter")  # the target is filled in: enter starts it
    assert t.model.tool.target == "192.0.2.1"
    t.press("ctrl+b", "ctrl+b", "enter")  # the MTR ran: the entry opens in a tab of its own
    assert [s.kind for s in t.model.tabs] == ["mtr", "mtr"]


def _shown(m: State) -> tuple[Any, ...]:
    """What the open tab shows of its run: the table, the status line, the chart (NaN as None), the options."""
    s = m.tool
    lines = s.history if isinstance(s, Ping) else (s.trail,) if isinstance(s, Mtr) else ()
    chart = [[None if math.isnan(ms) else ms for ms in view.latency(line)] for line in lines]
    options = [getattr(s.opts, key).value for key in OPTIONS[s.kind]]
    return view.sheet(s), view._counts(s), view._elapsed(s), s.error, chart, options, s.opts.dns, s.host.value


def _lossy_route(target: str, ttl: int, n: int) -> Reply:
    return Reply(target, n) if n == 2 else route(target, ttl, n)


OPTS = Opts(interval=Field("0.2"), timeout=Field("0.5"), size=Field("64"), dns=False)


@pytest.mark.parametrize("restart", [False, True])
@pytest.mark.parametrize("session", [Ping(host=Field("192.0.2.1 192.0.2.2"), opts=OPTS), Mtr(host=TARGET, opts=OPTS),
                                     Trace(host=TARGET, opts=OPTS)])  # fmt: skip
def test_opening_a_run_shows_its_results_and_starts_nothing(
    fake: Callable[..., list[Any]], tmp_path: Path, session: Any, restart: bool
) -> None:
    clients = fake(_lossy_route, limit=9)
    file = tmp_path / "tui.json"
    t = drive(one(session, store=str(file)))
    t.press("ctrl+r")
    before, jobs_run = _shown(t.model), len(clients)
    tabs = 2
    if restart:
        t, tabs = Tester(app.make(None, file), (100, 30), cmds=True), 1  # its fresh tab takes the run

    t.press("ctrl+b", "enter")

    assert (len(t.model.tabs), t.model.tab) == (tabs, tabs - 1)
    assert _shown(t.model) == before
    assert not t.model.tool.running
    assert "stopped" in t.screen()
    assert len(clients) == jobs_run
    t.press("ctrl+b", "ctrl+b", "enter")  # the same run once more: a tab with fields of its own
    assert len(t.model.tabs) == tabs + 1
    t.press("ctrl+r")
    assert len(clients) > jobs_run  # started again, with the options of that run
    assert (clients[-1].timeout, clients[-1].sizes[0]) == (0.5, 64)


def test_opening_a_run_with_every_tab_taken_says_so() -> None:
    entry = Entry(kind="ping", target="192.0.2.1", when=1.0)
    m = State(tabs=tuple(Ping(id=i, started=1.0) for i in range(MAX_TABS)), next_id=MAX_TABS, history=(entry,))
    t = drive(m)

    t.press("ctrl+b", "enter")

    assert len(t.model.tabs) == MAX_TABS
    assert any(f"{MAX_TABS} tabs open" in toast for toast in t.toasts)


def test_a_failed_run_opens_with_its_error(fake: Callable[..., list[Any]], tmp_path: Path) -> None:
    fake()
    file = tmp_path / "tui.json"
    drive(one(Trace(host=Field(BAD_HOST)), store=str(file))).press("ctrl+r")
    t = Tester(app.make(None, file), (100, 30), cmds=True)

    t.press("ctrl+b", "enter")

    assert "Name or service not known" in t.screen()


def _run_in_file() -> dict[str, Any]:
    """A ping of one host, as the file keeps it."""
    stats = [2, 2, 1.0, 1.0, 2.0, 3.0, 5.0]
    host = {"addr": "192.0.2.1", "name": "", "stats": stats}
    result = {"duration": 2.0, "error": "", "opts": {"interval": 0.5}, "hosts": [host], "points": [[2.0, 1.0]]}
    return {"kind": "ping", "target": "192.0.2.1", "when": 5.0, "loss": 0.0, "avg": 1.5, "result": result}


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ((), []),
        ((), {}),
        (("duration",), -1),
        (("duration",), 1e11),
        (("error",), None),
        (("hosts",), []),
        (("hosts",), {"a": 1}),
        (("hosts", 0), "x"),
        (("hosts", 0, "addr"), 7),
        (("hosts", 0, "stats"), [2, 2]),
        (("hosts", 0, "stats", 0), 1.5),
        (("hosts", 0, "stats", 1), 3),  # more received than sent
        (("hosts", 0, "stats", 2), None),
        (("hosts", 0, "stats", 2), 9.0),  # the last above the worst
        (("hosts", 0, "stats", 6), float("inf")),
        (("points",), [[1.0], [1.0]]),
        (("points", 0), "abc"),
        (("points", 0, 1), float("nan")),
        (("points", 0, 1), True),
        (("points", 0), [1.0] * (store.MAX_POINTS + 1)),
    ],
)
def test_a_malformed_result_is_dropped_and_its_entry_stays(tmp_path: Path, path: tuple[Any, ...], value: Any) -> None:
    file = tmp_path / "tui.json"
    good, bad = _run_in_file(), _run_in_file()
    *parents, last = ("result", *path)
    functools.reduce(lambda found, key: found[key], parents, bad)[last] = value
    file.write_text(json.dumps({"history": [bad, good]}), encoding="utf-8")

    history = store.load(file, State()).history

    assert [(e.target, e.avg, e.result is None) for e in history] == [
        ("192.0.2.1", 1.5, True),
        ("192.0.2.1", 1.5, False),
    ]


def test_a_list_where_a_name_belongs_does_not_stop_the_file_from_loading(tmp_path: Path) -> None:
    file = tmp_path / "tui.json"
    rows = [{"kind": ["ping"], "target": "a"}, {"kind": "ping", "target": "b"}]
    file.write_text(json.dumps({"history": rows, "theme": ["nord"]}), encoding="utf-8")

    m = store.load(file, State())

    assert ([e.target for e in m.history], m.theme) == (["b"], "")


def test_a_malformed_route_is_dropped(tmp_path: Path) -> None:
    file = tmp_path / "tui.json"
    common = {"duration": 1.0, "error": "", "opts": {}}
    hop = {"name": None, "replies": [["192.0.2.1", 1.0, 0]]}
    tally = {"addr": "", "name": "", "stats": [1, 0, None, None, None, 0, 0]}
    results = [
        ("trace", {"hops": [hop]}),
        ("trace", {"hops": [hop | {"replies": [["192.0.2.1", 1.0]]}]}),
        ("trace", {"hops": [hop] * 256}),
        ("mtr", {"hops": [tally], "end": 1, "points": [None]}),
        ("mtr", {"hops": [tally], "end": 2, "points": []}),  # the target past the last hop
    ]
    rows = [{"kind": kind, "target": "x", "when": 5.0, "result": common | result} for kind, result in results]
    file.write_text(json.dumps({"history": rows}), encoding="utf-8")

    m = store.load(file, State())

    assert [e.result is not None for e in m.history] == [True, False, False, True, False]
    for entry in (m.history[0], m.history[3]):
        assert "stopped" in drive(update.open_entry(m, entry)[0]).screen()  # ty: ignore[not-subscriptable]


def test_the_file_keeps_the_last_points_of_a_chart_and_another_instances_results(tmp_path: Path) -> None:
    file = tmp_path / "tui.json"
    m = store.load(file, State())  # opened before the other instance wrote its run
    file.write_text(json.dumps({"history": [_run_in_file()]}), encoding="utf-8")
    line = tuple(Reply("192.0.2.2", n, rtt=float(n)) for n in range(store.MAX_POINTS + 5))
    s = Ping(target="192.0.2.2", started=9.0, ended=10.0, tallies=(("192.0.2.2", update.Tally()),), history=(line,))
    m = m.set(history=(Entry(target=s.target, when=9.0, result=Kept(s)),))

    store.save(str(file), store.dump(m))

    mine, theirs = store.load(file, State()).history
    assert mine.result is not None
    assert isinstance(mine.result.session, Ping)
    points = view.latency(mine.result.session.history[0])
    assert (len(points), points[0], points[-1]) == (store.MAX_POINTS, 5.0, store.MAX_POINTS + 4.0)
    assert theirs.result is not None
    assert view.sheet(theirs.result.session)[1][0][:4] == ("192.0.2.1", "192.0.2.1", "0%", "2")


def test_a_fresh_tab_offers_targets_and_keys_instead_of_empty_results(fake: Callable[..., list[Any]]) -> None:
    fake(limit=1)
    t = drive(one(Ping(), saved=(Entry(kind="ping", target="192.0.2.9"), Entry(kind="mtr", target="192.0.2.8"))))
    screen = t.screen()
    assert "192.0.2.9" in screen
    assert "192.0.2.8" not in screen  # another tool's target
    assert "ctrl+o" in screen
    assert "stdev" not in screen

    t.click("try-0")

    assert t.model.tool.target == "192.0.2.9"


@pytest.mark.parametrize(("width", "side", "beside"), [(100, False, False), (130, True, False), (160, True, True)])
def test_the_layout_follows_the_width(width: int, side: bool, beside: bool) -> None:
    replies = tuple(Reply("192.0.2.1", n, addr="192.0.2.1", rtt=1.0, type=ECHO_REPLY) for n in range(3))
    tally = update.Tally(addr="192.0.2.1", stats=functools.reduce(Stats.add, replies, Stats()))
    s = Ping(started=1.0, ended=2.0, target="192.0.2.1", tallies=(("192.0.2.1", tally),), history=(replies,))
    t = Tester(app.make(one(s)), (width, 30), cmds=True)

    assert t.model.side_open is side
    lines = t.screen().splitlines()
    row = next(i for i, line in enumerate(lines) if "stdev" in line)
    assert ("rtt ms" in lines[row - 1]) is beside  # the chart's panel starts on the table's panel row


def test_the_header_opens_the_palette_the_themes_and_the_sidebar() -> None:
    t = drive()

    for control, title in (("search", "Commands"), ("theme", "Theme")):
        t.click(control)
        assert t.dialog is not None
        assert title in t.screen()
        t.press("esc")
        assert (t.dialog, t.focus) == (None, ("tabs", 0, "host"))
    t.click("toggle-side")
    assert (t.model.side_open, t.focus) == (True, ("history",))
    t.click("toggle-side")
    assert (t.model.side_open, t.focus) == (False, ("tabs", 0, "host"))


def test_a_wide_terminal_folds_the_sidebar_to_icons_that_work() -> None:
    t = Tester(app.make(State()), (130, 36), cmds=True)
    assert "ICMPX" in t.screen()

    t.click("toggle-side")
    assert "New tab" not in t.screen()
    assert "▀█▄" in t.screen()
    t.click("rail-alt+m")
    assert t.model.tool.kind == "mtr"
    t.click("rail-ctrl+b")

    assert "New tab" in t.screen()
    assert t.focus == ("history",)


@pytest.mark.parametrize("size", [(119, 36), (130, 29)])
def test_a_small_terminal_hides_the_folded_sidebar(size: tuple[int, int]) -> None:
    t = Tester(app.make(State(side=False)), size, cmds=True)

    assert "▀█▄" not in t.screen()
    assert "icmpx" in t.screen()  # the header has the name


def test_the_whole_mtr_row_fits_beside_the_chart_with_the_sidebar_folded() -> None:
    reply = Reply("192.0.2.1", 0, addr="192.0.2.1", rtt=18.25, type=ECHO_REPLY)
    hop = update.Tally(addr="198.51.100.1", name="core1.example.net", stats=Stats().add(reply))
    m = one(Mtr(started=1.0, ended=2.0, target="192.0.2.1", hops=(hop,), end=1), side=False)

    assert "stdev" in Tester(app.make(m), (130, 36), cmds=True).screen()


def test_the_header_counts_the_running_tabs() -> None:
    tabs = (Ping(running=True, started=1.0), Trace(id=1), Mtr(id=2, running=True, started=1.0))

    assert "● 2 running" in drive(State(tabs=tabs, next_id=3, tab=1)).screen()
    assert "● Idle" in drive().screen()


@pytest.mark.parametrize(("size", "search", "titled"), [
    ((110, 34), "⌕ Commands…", True), ((80, 24), "⌕ Commands…", True), ((60, 24), "⌕ ctrl+p", False),
    ((50, 24), "⌕", False), ((56, 34), "⌕ Commands…", False),
])  # fmt: skip
def test_the_header_fits_the_terminal_and_shares_the_menus_row_on_a_short_one(
    size: tuple[int, int], search: str, titled: bool
) -> None:
    t = Tester(app.make(State(tabs=(Ping(running=True, started=1.0),))), size, cmds=True)

    lines = t.screen().splitlines()
    row = next(line for line in lines if "icmpx" in line)

    assert ("File" in row) is (size[1] == 24)
    assert search in row
    assert (app.VERSION in row) is titled
    assert row.rstrip().endswith("● 1 running ◐")


def test_the_sidebar_opens_a_tab_the_settings_and_the_keys() -> None:
    t = drive(State(side=True))

    for item, title in (("side-f3", "Spacing"), ("side-f2", "Settings: defaults"), ("side-f1", "previous tab")):
        t.click(item)
        assert title in t.screen()
        t.press("esc")
    t.click("side-alt+p")

    assert [s.kind for s in t.model.tabs] == ["ping", "ping"]
    assert t.focus == ("tabs", 1, "host")


def test_the_names_switch_of_a_tab_turns_hop_names_off(fake: Callable[..., list[Any]]) -> None:
    fake(route, limit=3)
    t = drive(one(Mtr(host=TARGET)))

    t.click("names-0")
    t.press("ctrl+r")

    assert not t.model.tool.opts.dns
    assert [h.name for h in t.model.tool.hops] == ["", "", ""]


def test_an_unknown_theme_or_look_in_the_file_is_dropped(tmp_path: Path) -> None:
    file = tmp_path / "tui.json"
    file.write_text('{"theme": "no-such-theme", "looks": {"border": "rounded", "grid": "zigzag", "colors": "16"}}',
                    encoding="utf-8")  # fmt: skip

    t = Tester(app.make(None, file), (100, 30), cmds=True)  # starts: an unknown theme name used to crash it

    assert (t.model.theme, t.model.looks) == ("", (("border", "rounded"),))


def test_numbers_out_of_range_in_the_file_are_dropped(tmp_path: Path) -> None:
    file = tmp_path / "tui.json"
    item = '{"kind": "ping", "target": "%s", "when": %s, "loss": %s, "avg": %s}'
    rows = [item % ("a", "NaN", "1" + "0" * 400, "Infinity"), item % ("b", "9e15", "150", "-1"), item % ("c", 5, 2, 3)]
    file.write_text(f'{{"history": [{", ".join(rows)}]}}', encoding="utf-8")

    m = store.load(file, State())

    assert [(e.target, e.when, e.loss, e.avg) for e in m.history] == [
        ("a", 0.0, None, None), ("b", 0.0, None, None), ("c", 5.0, 2.0, 3.0)
    ]  # fmt: skip
    assert view.entry_line(m.history[0]).startswith("Ping  a")


def test_writes_from_many_threads_never_overlap(tmp_path: Path) -> None:
    file = tmp_path / "tui.json"
    m = store.load(file, State()).set(history=tuple(Entry(target=f"h{i}", when=float(i)) for i in range(50)))
    data = store.dump(m)

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda _: store.save(str(file), data), range(200)))  # each would raise on a shared temp file

    assert len(store.load(file, State()).history) == 50
    assert [p.name for p in tmp_path.iterdir()] == ["tui.json"]


def test_two_instances_keep_each_others_pins_and_removals(tmp_path: Path) -> None:
    file = tmp_path / "tui.json"
    a = store.load(file, State(tabs=(Ping(host=Field("192.0.2.1")),)))
    other = {"saved": [{"kind": "ping", "target": "192.0.2.2"}], "history": [{"kind": "mtr", "target": "x"}]}
    file.write_text(json.dumps(other), encoding="utf-8")  # another instance wrote meanwhile

    a, _ = update.pin(a)  # ty: ignore[not-iterable]
    store.save(str(file), store.dump(a))
    on_disk = json.loads(file.read_text(encoding="utf-8"))
    assert [e["target"] for e in on_disk["saved"]] == ["192.0.2.1", "192.0.2.2"]
    assert [e["target"] for e in on_disk["history"]] == ["x"]

    a, _ = update.pin(a)  # ty: ignore[not-iterable]  # unpinned here: it must not come back from the file
    store.save(str(file), store.dump(a))

    assert [e["target"] for e in json.loads(file.read_text(encoding="utf-8"))["saved"]] == ["192.0.2.2"]


def test_a_pin_past_the_cap_is_refused() -> None:
    saved = tuple(Entry(target=f"192.0.2.{i}") for i in range(MAX_SAVED))
    t = drive(one(Ping(host=Field("198.51.100.1")), saved=saved))

    t.press("alt+s")

    assert t.model.saved == saved
    assert any("unpin one first" in toast for toast in t.toasts)


def test_changing_the_tool_keeps_the_run_count() -> None:
    t = drive(one(Ping(run=4)))

    t.press("ctrl+o")

    assert (t.model.tool.kind, t.model.tool.run) == ("trace", 4)


def test_clear_history_keeps_the_pins(tmp_path: Path) -> None:
    file = tmp_path / "tui.json"
    m = State(store=str(file), history=(Entry(target="a", when=1.0),), saved=(Entry(target="b"),))
    t = drive(m)

    t.press("alt+h")
    assert t.dialog is not None
    t.click("yes")

    assert (t.model.history, [e.target for e in t.model.saved]) == ((), ["b"])
    assert store.load(file, State()).history == ()


def test_clear_history_asks_first_from_every_path_and_not_when_empty() -> None:
    history = (Entry(target="192.0.2.1", when=1.0),)
    t = drive(State(history=history))

    t.press("alt+h", "esc")
    assert (t.dialog, t.model.history) == (None, history)
    t.press("ctrl+p")
    t.type("clear history")
    t.press("enter")
    assert t.dialog is not None
    assert t.model.history == history
    assert app.SHORTCUTS["Clear history"] == app.CLEAR_HISTORY_KEY  # the menu item runs the same key

    empty = drive()
    empty.press("alt+h")
    assert empty.dialog is None


def _finished_ping(hosts: int) -> State:
    names = tuple(f"192.0.2.{i}" for i in range(1, hosts + 1))
    lines = tuple(tuple(Reply(h, n, addr=h, rtt=float(n), type=ECHO_REPLY) for n in range(3)) for h in names)
    tallies = tuple((h, update.Tally(addr=h, stats=functools.reduce(Stats.add, line, Stats())))
                    for h, line in zip(names, lines, strict=True))  # fmt: skip
    return one(Ping(started=1.0, ended=2.0, target=" ".join(names), tallies=tallies, history=lines))


@pytest.mark.parametrize(("width", "hosts", "error"), [(80, 1, ""), (80, 3, ""), (80, 5, ""), (60, 1, ""),
                                                       (80, 3, "192.0.2.9: unreachable")])  # fmt: skip
def test_a_short_terminal_shows_the_ping_chart_and_the_hosts_rows(width: int, hosts: int, error: str) -> None:
    m = _finished_ping(hosts)
    screen = Tester(app.make(m.set(tabs=(m.tool.set(error=error),))), (width, 24), cmds=True).screen()

    rows = [line for line in screen.splitlines() if line.startswith("│ 192.0.2.")]

    assert "rtt ms" in screen
    assert "stdev" in screen or width < 80
    assert len(rows) == min(hosts, 3)


def test_a_short_terminal_shows_several_mtr_hops() -> None:
    line = tuple(Reply("192.0.2.1", n, rtt=1.0, type=ECHO_REPLY) for n in range(3))
    tally = update.Tally(addr="192.0.2.1", stats=functools.reduce(Stats.add, line, Stats()))
    m = one(Mtr(started=1.0, ended=2.0, target="192.0.2.1", hops=(tally,) * 12, end=12, trail=line))
    screen = Tester(app.make(m), (80, 24), cmds=True).screen()

    assert "target rtt ms" in screen
    assert screen.count("192.0.2.1  ") >= 5


def test_the_keys_dialog_reaches_its_last_line_on_a_short_terminal() -> None:
    t = Tester(
        app.make(State(tabs=tuple(Ping(id=i, started=1.0) for i in range(MAX_TABS)), next_id=MAX_TABS)),
        (80, 24),
        cmds=True,
    )

    t.press("f1", "end")

    assert "quit" in t.screen()


@pytest.mark.parametrize("session", [LOCAL.set(opts=Opts(interval=Field("10"))), Mtr(host=TARGET)])
def test_stop_closes_the_client_without_waiting_for_the_next_round(
    fake: Callable[..., list[Any]], monkeypatch: pytest.MonkeyPatch, session: Any
) -> None:
    clients = fake()
    monkeypatch.setattr(jobs, "MTR_INTERVAL", 10)
    closed: list[list[bool]] = []

    async def script(pilot: Any) -> None:
        await pilot.press("ctrl+r")
        await pilot.pause(0.3)  # the first round is over: the job waits for the next
        await pilot.press("esc")
        await pilot.pause(0.3)
        closed.append([c.closed for c in clients])

    app.make(one(session)).run(autopilot=script, headless=True)

    assert closed == [[True]]


def test_the_look_dialog_changes_the_theme_the_styles_and_the_layout_and_keeps_them(tmp_path: Path) -> None:
    file = tmp_path / "tui.json"
    t = Tester(app.make(State(side=False), file), (130, 36), cmds=True)
    before = (look.theme.name, look.solid)

    t.press("f3")
    for row in ("theme", "border", "solid", "tabs", "input", "grid", "spinner", "icons", "space"):
        t.press("right", "down")
        assert t.dialog is not None, row
    t.press("esc")

    looks = dict(t.model.looks)
    assert (look.theme.name, look.solid) == (t.model.theme, looks["solid"]) != before
    assert (look.border, look.tabs, look.spinner) == (looks["border"], looks["tabs"], looks["spinner"])
    assert (looks["icons"], looks["space"]) == ("small", "compact")
    screen = t.screen()
    assert "≡" in screen  # the small icons
    assert screen.splitlines()[1].strip()  # no blank row under the menu
    again = store.load(file, State())
    assert (again.theme, dict(again.looks)) == (t.model.theme, looks)


def test_the_color_depth_is_not_kept() -> None:
    m, _ = update.restyled(State(), SimpleNamespace(key="colors", value="16"))  # ty: ignore[not-iterable]

    assert m.looks == ()


@pytest.mark.parametrize(
    ("platform", "xdg", "expected"),
    [("linux", "relative/dir", ".config/icmpx"), ("linux", "", ".config/icmpx"),
     ("darwin", "/x", "Library/Application Support/icmpx")],
)  # fmt: skip
def test_the_store_file_lives_in_the_platforms_config_dir(
    monkeypatch: pytest.MonkeyPatch, platform: str, xdg: str, expected: str
) -> None:
    monkeypatch.setattr(store.sys, "platform", platform)
    monkeypatch.setenv("XDG_CONFIG_HOME", xdg)

    assert store.path() == store.Path.home() / expected / "tui.json"
