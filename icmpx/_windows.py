"""Windows: echo through the ICMP helper API (iphlpapi), which needs no administrator rights."""

from __future__ import annotations

import ctypes
import socket
import struct
import sys
import time

from ._models import DEST_UNREACHABLE, ECHO_REPLY, PARAMETER_PROBLEM, TIME_EXCEEDED

# Narrows the platform for type checkers.
assert sys.platform == "win32"  # noqa: S101  # nosec B101

_TIMED_OUT = 11010
# IP_STATUS -> (icmp type, icmp code)
_STATUS = {
    0: (ECHO_REPLY, 0),
    11002: (DEST_UNREACHABLE, 0),  # net
    11003: (DEST_UNREACHABLE, 1),  # host
    11004: (DEST_UNREACHABLE, 2),  # protocol
    11005: (DEST_UNREACHABLE, 3),  # port
    11013: (TIME_EXCEEDED, 0),  # ttl expired in transit
    11014: (TIME_EXCEEDED, 1),  # ttl expired in reassembly
    11015: (PARAMETER_PROBLEM, 0),
}
_ERROR_ROOM = 8  # the API wants space for one ICMP error after the reply


class _Options(ctypes.Structure):
    _fields_ = (
        ("ttl", ctypes.c_ubyte),
        ("tos", ctypes.c_ubyte),
        ("flags", ctypes.c_ubyte),
        ("size", ctypes.c_ubyte),
        ("data", ctypes.c_void_p),
    )


class _EchoReply(ctypes.Structure):
    _fields_ = (
        ("address", ctypes.c_uint32),
        ("status", ctypes.c_uint32),
        ("rtt", ctypes.c_uint32),
        ("data_size", ctypes.c_uint16),
        ("reserved", ctypes.c_uint16),
        ("data", ctypes.c_void_p),
        ("options", _Options),
    )


_api = ctypes.WinDLL("iphlpapi", use_last_error=True)
_api.IcmpCreateFile.restype = ctypes.c_void_p
_api.IcmpCloseHandle.argtypes = (ctypes.c_void_p,)
_api.IcmpSendEcho.restype = ctypes.c_uint32
_api.IcmpSendEcho.argtypes = (
    ctypes.c_void_p,  # handle
    ctypes.c_uint32,  # destination, in network byte order
    ctypes.c_char_p,  # request data
    ctypes.c_uint16,  # request size
    ctypes.POINTER(_Options),
    ctypes.c_void_p,  # reply buffer
    ctypes.c_uint32,  # reply size
    ctypes.c_uint32,  # timeout in milliseconds
)


def open_handle() -> int:
    handle = _api.IcmpCreateFile()
    if not handle or handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    return int(handle)


def close_handle(handle: int) -> None:
    _api.IcmpCloseHandle(handle)


def echo(handle: int, addr: str, ttl: int, timeout: float, size: int) -> tuple[str, int | None, int, int, float] | None:
    """Send one echo request. Returns (source, ttl, icmp type, icmp code, rtt in ms), or None on a timeout."""
    buffer = ctypes.create_string_buffer(ctypes.sizeof(_EchoReply) + size + _ERROR_ROOM)
    options = _Options(ttl=ttl)
    destination = struct.unpack("=I", socket.inet_aton(addr))[0]
    started = time.perf_counter()
    count = _api.IcmpSendEcho(
        handle, destination, bytes(size), size, ctypes.byref(options), buffer, len(buffer), max(1, int(timeout * 1000))
    )
    rtt = (time.perf_counter() - started) * 1000  # the API only reports whole milliseconds
    reply = _EchoReply.from_buffer(buffer)
    status = reply.status if count else ctypes.get_last_error()
    if status == _TIMED_OUT:
        return None
    if status not in _STATUS:
        raise ctypes.WinError(status)
    kind, code = _STATUS[status]
    source = socket.inet_ntoa(struct.pack("=I", reply.address)) if reply.address else addr
    return source, reply.options.ttl or None, kind, code, rtt
