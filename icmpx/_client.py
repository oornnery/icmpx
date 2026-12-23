from __future__ import annotations

import itertools
import secrets
import socket
import struct
import sys
import time
from typing import TYPE_CHECKING

from ._exceptions import SocketPermissionError
from ._models import (
    DEST_UNREACHABLE,
    ECHO_REPLY,
    ECHO_REQUEST,
    PARAMETER_PROBLEM,
    REDIRECT,
    TIME_EXCEEDED,
    Hop,
    Reply,
)

if sys.platform == "win32":
    from . import _windows

if TYPE_CHECKING:
    from collections.abc import Iterator
    from types import TracebackType

_ICMP_HEADER = struct.Struct("!BBHHH")  # type, code, checksum, identifier, sequence
_IP_MIN_HEADER = 20
_MAX_PAYLOAD = 65507 - _ICMP_HEADER.size
_RECV_BUFFER = 65535

# Linux: the kernel drops every ICMP type whose bit is set, so the socket only queues answers.
_SOL_RAW, _ICMP_FILTER = 255, 1
_ANSWER_TYPES = (
    ECHO_REPLY,
    DEST_UNREACHABLE,
    REDIRECT,
    TIME_EXCEEDED,
    PARAMETER_PROBLEM,
)
_FILTER = struct.pack("I", ~sum(1 << t for t in _ANSWER_TYPES) & 0xFFFFFFFF)

# Linux ping sockets (SOCK_DGRAM) need no privilege when net.ipv4.ping_group_range allows the group.
# The kernel sets the identifier, strips the IP header and only delivers this socket's answers.
_IP_RECVERR, _IP_RECVTTL, _IP_TTL = 11, 12, 2
_EXTENDED_ERR = struct.Struct("IBBBBII")  # sock_extended_err: errno, origin, type, code, pad, info, data
_ORIGIN_ICMP = 2
_ANCILLARY_SIZE = 256

_Answer = tuple[str, int | None, int, int]  # source address, ttl, icmp type, icmp code

# One counter for the process: clients in different threads never share an identifier.
_idents = itertools.count(secrets.randbits(16))


def resolve(host: str) -> str:
    """The IPv4 address of `host`. Raises `socket.gaierror` when it has none."""
    try:
        return str(socket.getaddrinfo(host, None, socket.AF_INET)[0][4][0])
    except UnicodeError as exc:  # getaddrinfo's IDNA step: an empty label ("x..y") or one over 63 characters
        raise socket.gaierror(socket.EAI_NONAME, f"{host!r} is not a valid host name") from exc


def reverse_dns(addr: str) -> str | None:
    try:
        return socket.gethostbyaddr(addr)[0]
    except OSError:
        return None


def checksum(data: bytes) -> int:
    """RFC 1071 internet checksum."""
    if len(data) % 2:
        data += b"\x00"
    total: int = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total >> 16) + (total & 0xFFFF)
    return ~total & 0xFFFF


def build_echo(ident: int, seq: int, size: int = 0) -> bytes:
    """An ICMP echo request with `size` zero bytes of payload."""
    payload = bytes(size)
    header = _ICMP_HEADER.pack(ECHO_REQUEST, 0, 0, ident, seq)
    return _ICMP_HEADER.pack(ECHO_REQUEST, 0, checksum(header + payload), ident, seq) + payload


def _icmp_offset(data: bytes) -> int | None:
    """Where the ICMP header starts in an IPv4 datagram, or None if it does not fit."""
    if len(data) < _IP_MIN_HEADER or data[0] >> 4 != 4:
        return None
    offset = (data[0] & 0x0F) * 4
    if offset < _IP_MIN_HEADER or len(data) < offset + _ICMP_HEADER.size:
        return None
    return offset


def parse_reply(raw: bytes, addr: str, ident: int, seq: int) -> _Answer | None:
    """Read an IPv4 datagram as the answer to echo request (`ident`, `seq`) sent to `addr`.

    Returns (source address, ttl, icmp type, icmp code), or None when the datagram is
    malformed, fails its checksum, or answers some other request.
    """
    offset = _icmp_offset(raw)
    if offset is None:
        return None
    icmp = raw[offset:]
    kind, code, _, got_ident, got_seq = _ICMP_HEADER.unpack_from(icmp)
    if kind == ECHO_REQUEST or checksum(icmp) != 0:  # our own request on loopback, or corrupt
        return None
    src = socket.inet_ntoa(raw[12:16])
    dest = src  # an echo reply comes from the address the request went to
    if kind != ECHO_REPLY:
        # An error carries the IP header and first 8 bytes of the request that caused it.
        inner = icmp[_ICMP_HEADER.size :]
        inner_offset = _icmp_offset(inner)
        if inner_offset is None:
            return None
        inner_kind, _, _, got_ident, got_seq = _ICMP_HEADER.unpack_from(inner, inner_offset)
        if inner_kind != ECHO_REQUEST:
            return None
        dest = socket.inet_ntoa(inner[16:20])
    if (dest, got_ident, got_seq) != (addr, ident, seq):
        return None
    return src, raw[8], int(kind), int(code)


def _recv_unprivileged(sock: socket.socket, addr: str, seq: int) -> _Answer | None:
    """Read one message from a ping socket as the answer to request `seq` sent to `addr`."""
    try:
        data, ancillary, _, src = sock.recvmsg(_RECV_BUFFER, _ANCILLARY_SIZE)
    except TimeoutError:
        raise
    except OSError:  # an ICMP error is waiting: the queue holds our request and who rejected it
        return _recv_error(sock, seq)
    if len(data) < _ICMP_HEADER.size or src[0] != addr:
        return None
    kind, code, _, _, got_seq = _ICMP_HEADER.unpack_from(data)
    if kind != ECHO_REPLY or got_seq != seq:
        return None
    ttls = [v for level, option, v in ancillary if (level, option) == (socket.IPPROTO_IP, _IP_TTL)]
    return addr, int.from_bytes(ttls[0][:4], sys.byteorder) if ttls else None, int(kind), int(code)


def _recv_error(sock: socket.socket, seq: int) -> _Answer | None:
    try:
        data, ancillary, _, _ = sock.recvmsg(_RECV_BUFFER, _ANCILLARY_SIZE, socket.MSG_ERRQUEUE)
    except OSError:
        return None
    if len(data) < _ICMP_HEADER.size or _ICMP_HEADER.unpack_from(data)[4] != seq:
        return None
    for level, option, value in ancillary:
        if (level, option) != (socket.IPPROTO_IP, _IP_RECVERR) or len(value) < _EXTENDED_ERR.size + 8:
            continue
        _, origin, kind, code, *_ = _EXTENDED_ERR.unpack_from(value)
        if origin == _ORIGIN_ICMP:
            offender = value[_EXTENDED_ERR.size + 4 : _EXTENDED_ERR.size + 8]  # sockaddr_in.sin_addr
            return socket.inet_ntoa(offender), None, int(kind), int(code)
    return None


class Client:
    """ICMP echo over one IPv4 socket.

    Linux and macOS use an unprivileged ping socket when the kernel allows one, and a raw
    socket (root or CAP_NET_RAW) otherwise; `privileged=True` asks for the raw socket.
    Windows uses the system ICMP API, which needs no privilege and ignores `source`.
    The socket opens on first use and stays open until `close()` or the end of the
    `with` block. A client is not thread-safe: use one per thread.
    """

    def __init__(
        self, timeout: float = 1.0, ttl: int = 64, source: str | None = None, privileged: bool = False
    ) -> None:
        self.timeout = timeout
        self.ttl = ttl
        self.source = source
        self.privileged = privileged
        self._sock: socket.socket | None = None
        self._handle: int | None = None  # Windows ICMP handle
        self._kernel_matched = False  # Linux ping socket: the kernel matches answers and strips the IP header
        self._ident = next(_idents) & 0xFFFF
        self._seq = 0

    def __enter__(self) -> Client:
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        self.close()

    def close(self) -> None:
        if self._sock is not None:
            self._sock.close()
            self._sock = None
        if sys.platform == "win32" and self._handle is not None:
            _windows.close_handle(self._handle)
            self._handle = None

    def _open(self) -> socket.socket:
        if sys.platform in ("linux", "darwin") and not self.privileged:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
            except PermissionError:
                pass  # ping sockets are closed to this group: fall back to a raw socket
            else:
                if sys.platform == "linux":  # macOS delivers what a raw socket would, IP header included
                    sock.setsockopt(socket.IPPROTO_IP, _IP_RECVERR, 1)
                    sock.setsockopt(socket.IPPROTO_IP, _IP_RECVTTL, 1)
                    self._kernel_matched = True
                return sock
        self.privileged = True
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        except PermissionError as exc:
            raise SocketPermissionError(
                "ICMP needs a ping socket (sysctl net.ipv4.ping_group_range), root or CAP_NET_RAW."
            ) from exc
        if sys.platform == "linux":
            sock.setsockopt(_SOL_RAW, _ICMP_FILTER, _FILTER)
        return sock

    def _socket(self) -> socket.socket:
        if self._sock is None:
            sock = self._open()
            if self.source is not None:
                sock.bind((self.source, 0))
            self._sock = sock
        return self._sock

    def _echo(self, addr: str, ttl: int, timeout: float, size: int) -> Reply:
        if not 1 <= ttl <= 255:
            raise ValueError(f"ttl must be between 1 and 255, got {ttl}")
        if not 0 <= size <= _MAX_PAYLOAD:
            raise ValueError(f"size must be between 0 and {_MAX_PAYLOAD}, got {size}")
        self._seq = (self._seq + 1) & 0xFFFF
        seq = self._seq
        if sys.platform == "win32":
            if self._handle is None:
                self._handle = _windows.open_handle()
            found = _windows.echo(self._handle, addr, ttl, timeout, size)
        else:
            found = self._exchange(addr, seq, ttl, timeout, size)
        if found is None:
            return Reply(addr, seq)
        src, reply_ttl, kind, code, rtt = found
        return Reply(addr, seq, addr=src, rtt=rtt, ttl=reply_ttl, type=kind, code=code)

    def _exchange(
        self, addr: str, seq: int, ttl: int, timeout: float, size: int
    ) -> tuple[str, int | None, int, int, float] | None:
        """Send one request on the socket and wait for its answer: (*answer, rtt in ms), or None on a timeout."""
        sock = self._socket()
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
        sent_at = time.monotonic()
        sock.sendto(build_echo(self._ident, seq, size), (addr, 0))
        deadline = sent_at + timeout
        while (remaining := deadline - time.monotonic()) > 0:
            sock.settimeout(remaining)
            try:
                if self._kernel_matched:
                    answer = _recv_unprivileged(sock, addr, seq)
                else:
                    answer = parse_reply(sock.recv(_RECV_BUFFER), addr, self._ident, seq)
            except TimeoutError:
                break
            if answer is not None:
                return (*answer, (time.monotonic() - sent_at) * 1000)
        return None

    def probe(
        self,
        target: str,
        *,
        ttl: int | None = None,
        timeout: float | None = None,
        size: int = 0,
    ) -> Reply:
        """Send one echo request and wait for its answer."""
        return self._echo(
            resolve(target),
            self.ttl if ttl is None else ttl,
            self.timeout if timeout is None else timeout,
            size,
        )

    def ping(
        self,
        target: str,
        count: int = 4,
        *,
        interval: float = 1.0,
        timeout: float | None = None,
        size: int = 0,
    ) -> list[Reply]:
        """Send `count` echo requests, one every `interval` seconds."""
        addr = resolve(target)
        wait = self.timeout if timeout is None else timeout
        replies: list[Reply] = []
        for i in range(count):
            started = time.monotonic()
            replies.append(self._echo(addr, self.ttl, wait, size))
            pause = interval - (time.monotonic() - started)
            if pause > 0 and i < count - 1:
                time.sleep(pause)
        return replies

    def traceroute(
        self,
        target: str,
        *,
        max_hops: int = 30,
        probes: int = 3,
        timeout: float | None = None,
        size: int = 0,
        resolve_dns: bool = False,
    ) -> list[Hop]:
        """Probe each TTL from 1 up, stopping where the target answers or is reported unreachable."""
        return list(
            self.hops(target, max_hops=max_hops, probes=probes, timeout=timeout, size=size, resolve_dns=resolve_dns)
        )

    def hops(
        self,
        target: str,
        *,
        max_hops: int = 30,
        probes: int = 3,
        timeout: float | None = None,
        size: int = 0,
        resolve_dns: bool = False,
    ) -> Iterator[Hop]:
        """`traceroute`, each hop as soon as it is measured."""
        addr = resolve(target)
        wait = self.timeout if timeout is None else timeout
        for ttl in range(1, max_hops + 1):
            replies = tuple(self._echo(addr, ttl, wait, size) for _ in range(probes))
            hop = Hop(ttl, replies)
            if resolve_dns and hop.addr is not None:
                hop = Hop(ttl, replies, reverse_dns(hop.addr))
            yield hop
            if any(r.type in (ECHO_REPLY, DEST_UNREACHABLE) for r in replies):
                return


def probe(target: str, *, ttl: int = 64, timeout: float = 1.0, size: int = 0) -> Reply:
    """Send one echo request on a socket opened for this call."""
    with Client(timeout, ttl) as client:
        return client.probe(target, size=size)


def ping(
    target: str,
    count: int = 4,
    *,
    interval: float = 1.0,
    timeout: float = 1.0,
    size: int = 0,
) -> list[Reply]:
    """Ping on a socket opened for this call."""
    with Client(timeout) as client:
        return client.ping(target, count, interval=interval, size=size)


def traceroute(
    target: str,
    *,
    max_hops: int = 30,
    probes: int = 3,
    timeout: float = 1.0,
    size: int = 0,
    resolve_dns: bool = False,
) -> list[Hop]:
    """Traceroute on a socket opened for this call."""
    with Client(timeout) as client:
        return client.traceroute(target, max_hops=max_hops, probes=probes, size=size, resolve_dns=resolve_dns)
