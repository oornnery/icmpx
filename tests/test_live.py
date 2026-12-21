"""Real packets to loopback: the only check of each platform's transport. CI must not skip it."""

import os

import pytest

from icmpx import Client, SocketPermissionError


@pytest.fixture
def client():
    with Client(timeout=2.0) as c:
        try:
            c.probe("127.0.0.1")
        except SocketPermissionError:
            if os.environ.get("CI") is not None:
                raise
            pytest.skip("no permission to open an ICMP socket")
        yield c


def test_pings_loopback(client: Client) -> None:
    replies = client.ping("127.0.0.1", 3, interval=0)
    assert [r.ok for r in replies] == [True, True, True]
    assert all(r.addr == "127.0.0.1" and r.rtt is not None and r.rtt < 2000 for r in replies)


def test_traceroute_to_loopback_is_one_hop(client: Client) -> None:
    hops = client.traceroute("127.0.0.1", probes=1)
    assert [h.addr for h in hops] == ["127.0.0.1"]
