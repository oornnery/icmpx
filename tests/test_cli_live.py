"""The live tables of `icmpx mtr` and `icmpx trace`, driven headless: no network."""

from __future__ import annotations

from functools import partial
from typing import TYPE_CHECKING

import pytest
from tuitela.testing import Tester

from icmpx import Hop, Reply
from icmpx._live import fits, make, mtr_sheet, trace_sheet
from icmpx._mtr import Mtr, MtrHop

if TYPE_CHECKING:
    from collections.abc import Iterator

TARGET = "192.0.2.9"


def hop(addr: str, host: str | None = None, rtt: float | None = 10.0) -> MtrHop:
    return MtrHop(addr, host).add(Reply(TARGET, 1, rtt=rtt), dns=False)


def shot(*hops: MtrHop) -> Mtr:
    return Mtr(1, tuple(enumerate(hops, 1)), len(hops))


def drive(steps: Iterator[Mtr], size: tuple[int, int] = (80, 24)) -> Tester:
    return Tester(make("host", steps, Mtr(), partial(mtr_sheet, count=1)), size, cmds=True)


def test_the_last_frame_keeps_the_table_and_says_how_it_ended() -> None:
    t = drive(iter([shot(hop("192.0.2.1")), shot(hop("192.0.2.1"), hop(TARGET, "a.example"))]))

    screen = t.screen()
    assert "round 1/1 · target at hop 2" in screen
    assert f"a.example ({TARGET})" in screen
    assert not t.model.running
    assert "ctrl+c" not in screen


def test_a_name_that_does_not_fit_gives_way_to_its_address() -> None:
    screen = drive(iter([shot(hop(TARGET, "a-very-long-name.of-a-router.example"))])).screen()

    assert TARGET in screen
    assert "a-very" not in screen


@pytest.mark.parametrize(("addr", "size"), [("2001:db8:1111:2222:3333:4444:5555:6666", (80, 24)), (TARGET, (80, 3))])
def test_a_table_that_does_not_fit_is_left_to_the_plain_text(addr: str, size: tuple[int, int]) -> None:
    t = drive(iter([shot(hop("192.0.2.1"), hop(addr))]), size)

    assert not fits(t.model, mtr_sheet(t.model.shot, size[0], count=1))
    assert "Host" not in t.screen()


def test_a_wide_terminal_adds_the_trend() -> None:
    steps = [shot(hop(TARGET), hop(TARGET, rtt=None))]
    assert "Trend" in drive(iter(steps), (110, 24)).screen()
    assert "Trend" not in drive(iter(steps)).screen()


def test_a_network_error_ends_the_table_and_is_kept() -> None:
    def steps() -> Iterator[Mtr]:
        yield shot(hop("192.0.2.1"))
        raise OSError("Network is unreachable")

    t = drive(steps())
    assert isinstance(t.model.error, OSError)
    assert "192.0.2.1" in t.screen()


def test_trace_shows_each_probe_of_a_hop() -> None:
    hops = (Hop(1, (Reply(TARGET, 1, addr=TARGET, rtt=1.25), Reply(TARGET, 2), Reply(TARGET, 3))),)
    t = Tester(make("host", iter([hops]), (), partial(trace_sheet, probes=3)), (80, 24), cmds=True)

    assert t.screen().splitlines()[2].split() == ["1", TARGET, "1.25", "*", "*"]
