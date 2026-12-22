import socket
import struct
import sys

import pytest

from icmpx import Client, Hop, Reply, Stats
from icmpx._client import build_echo, checksum, parse_reply, resolve

ADDR, IDENT, SEQ = "10.0.0.1", 0x1234, 7


def ip_packet(
    icmp: bytes,
    src: str = ADDR,
    dest: str = "10.0.0.2",
    ttl: int = 57,
    options: bytes = b"",
) -> bytes:
    ihl = 5 + len(options) // 4
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x40 | ihl,
        0,
        20 + len(options) + len(icmp),
        0,
        0,
        ttl,
        1,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dest),
    )
    return header + options + icmp


def icmp_message(kind: int, code: int, rest: bytes, ident: int = 0, seq: int = 0) -> bytes:
    body = struct.pack("!BBHHH", kind, code, 0, ident, seq) + rest
    return body[:2] + struct.pack("!H", checksum(body)) + body[4:]


def echo_reply(ident: int = IDENT, seq: int = SEQ, src: str = ADDR) -> bytes:
    return ip_packet(icmp_message(0, 0, b"", ident, seq), src=src)


def time_exceeded(ident: int = IDENT, seq: int = SEQ, options: bytes = b"", dest: str = ADDR) -> bytes:
    original = ip_packet(build_echo(ident, seq), src="10.0.0.2", dest=dest, options=options)
    return ip_packet(icmp_message(11, 0, original), src="192.168.0.1")


def test_echo_request_has_a_valid_checksum() -> None:
    assert checksum(build_echo(IDENT, SEQ, size=33)) == 0


def test_parses_an_echo_reply() -> None:
    assert parse_reply(echo_reply(), ADDR, IDENT, SEQ) == ("10.0.0.1", 57, 0, 0)


def test_parses_an_error_by_the_request_it_quotes() -> None:
    assert parse_reply(time_exceeded(), ADDR, IDENT, SEQ) == ("192.168.0.1", 57, 11, 0)


def test_parses_an_error_quoting_a_request_with_ip_options() -> None:
    assert parse_reply(time_exceeded(options=b"\x01" * 4), ADDR, IDENT, SEQ) is not None


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"\x45" * 10,
        echo_reply(ident=IDENT + 1),
        echo_reply(seq=SEQ + 1),
        time_exceeded(seq=SEQ + 1),
        echo_reply(src="10.0.0.9"),  # same id and seq, another host: someone else's ping
        time_exceeded(dest="10.0.0.9"),
        ip_packet(build_echo(IDENT, SEQ)),  # our own request, seen on loopback
        echo_reply()[:-1] + b"\xff",  # trailing garbage breaks the checksum
        ip_packet(icmp_message(11, 0, b"\x45" * 8)),  # error with a truncated quote
    ],
)
def test_ignores_what_does_not_answer_the_request(raw: bytes) -> None:
    assert parse_reply(raw, ADDR, IDENT, SEQ) is None


class FakeSocket:
    """Answers each request sent through it with the packets `answer` builds for it."""

    def __init__(self, answer) -> None:
        self.answer = answer
        self.pending: list[bytes] = []
        self.ttls: list[int] = []

    def setsockopt(self, level: int, option: int, value: int) -> None:
        self.ttls.append(value)

    def sendto(self, data: bytes, addr: tuple[str, int]) -> None:
        _, _, _, ident, seq = struct.unpack("!BBHHH", data[:8])
        self.pending = list(self.answer(ident, seq, self.ttls[-1]))

    def settimeout(self, timeout: float) -> None:
        pass

    def recv(self, size: int) -> bytes:
        if not self.pending:
            raise TimeoutError
        return self.pending.pop(0)

    def close(self) -> None:
        pass


@pytest.fixture
def client():
    if sys.platform == "win32":
        pytest.skip("Windows uses the system ICMP API, not a socket; tests/test_live.py covers it")

    def make(answer) -> Client:
        c = Client(timeout=0.05, privileged=True)
        c._sock = FakeSocket(answer)  # ty: ignore[invalid-assignment]
        return c

    return make


def test_probe_returns_the_reply(client) -> None:
    reply = client(lambda i, s, t: [echo_reply(i + 1, s), echo_reply(i, s)]).probe("10.0.0.1")
    assert reply.ok
    assert reply.addr == "10.0.0.1"
    assert reply.ttl == 57
    assert reply.rtt is not None
    assert reply.error is None


def test_probe_times_out(client) -> None:
    reply = client(lambda i, s, t: []).probe("10.0.0.1")
    assert reply.timeout
    assert reply.rtt is None
    assert reply.error == "timeout"


def test_ping_sends_count_requests_with_increasing_sequence(client) -> None:
    replies = client(lambda i, s, t: [echo_reply(i, s)]).ping("10.0.0.1", 3, interval=0)
    assert [r.seq for r in replies] == [1, 2, 3]


def test_traceroute_stops_when_the_target_is_unreachable(client) -> None:
    def unreachable(ident: int, seq: int, ttl: int):
        quoted = ip_packet(build_echo(ident, seq), dest=ADDR)
        return [ip_packet(icmp_message(3, 1, quoted), src="192.168.0.1")]

    assert len(client(unreachable).traceroute(ADDR, probes=1)) == 1


def test_traceroute_stops_at_the_target(client) -> None:
    def answer(ident: int, seq: int, ttl: int):
        return [echo_reply(ident, seq)] if ttl == 3 else [time_exceeded(ident, seq)]

    hops = client(answer).traceroute("10.0.0.1", probes=2)
    assert [h.ttl for h in hops] == [1, 2, 3]
    assert [h.addr for h in hops] == ["192.168.0.1", "192.168.0.1", "10.0.0.1"]
    assert hops[0].replies[0].error == "time_exceeded(code=0)"


@pytest.mark.parametrize(("ttl", "size"), [(0, 0), (256, 0), (64, -1), (64, 70000)])
def test_rejects_out_of_range_ttl_and_size(client, ttl: int, size: int) -> None:
    with pytest.raises(ValueError, match="must be between"):
        client(lambda i, s, t: []).probe("10.0.0.1", ttl=ttl, size=size)


def test_stats() -> None:
    stats = Stats()
    for rtt in (10.0, None, 30.0, None):
        stats = stats.add(Reply("10.0.0.1", 1, rtt=rtt))
    assert (stats.sent, stats.received, stats.loss) == (4, 2, 50.0)
    assert (stats.min, stats.avg, stats.max, stats.last, stats.stdev) == (10.0, 20.0, 30.0, 30.0, 10.0)
    assert Stats().loss == 0.0
    assert Stats().avg is None


def test_hop_formats_timeouts_as_stars() -> None:
    assert str(Hop(2, (Reply("10.0.0.1", 1), Reply("10.0.0.1", 2)))) == " 2  *  *  *"


def test_a_malformed_host_name_fails_as_unresolvable() -> None:
    with pytest.raises(socket.gaierror, match="not a valid host name"):
        resolve("x..y")
