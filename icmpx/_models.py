from __future__ import annotations

import math
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # ty checks against 3.11, where typing has no override
    from typing_extensions import override
else:
    try:
        from typing import override
    except ImportError:  # Python 3.11: a no-op stands in

        def override(method):
            return method


ECHO_REPLY = 0
DEST_UNREACHABLE = 3
REDIRECT = 5
ECHO_REQUEST = 8
TIME_EXCEEDED = 11
PARAMETER_PROBLEM = 12

_ERROR_NAMES = {
    DEST_UNREACHABLE: "dest_unreachable",
    REDIRECT: "redirect",
    TIME_EXCEEDED: "time_exceeded",
    PARAMETER_PROBLEM: "parameter_problem",
}


@dataclass(frozen=True, slots=True)
class Reply:
    """The answer to one echo request. `rtt` is None on a timeout."""

    target: str  # address the request was sent to
    seq: int
    addr: str | None = None  # who answered: the target, or a router on the way
    rtt: float | None = None  # milliseconds
    ttl: int | None = None  # TTL of the answering packet
    type: int | None = None  # ICMP type of the answer
    code: int | None = None

    @property
    def ok(self) -> bool:
        """True when the target itself answered the echo."""
        return self.type == ECHO_REPLY

    @property
    def timeout(self) -> bool:
        return self.type is None

    @property
    def error(self) -> str | None:
        """None on an echo reply; otherwise `timeout` or the ICMP error name."""
        if self.ok:
            return None
        if self.type is None:
            return "timeout"
        name = _ERROR_NAMES.get(self.type, f"icmp_type_{self.type}")
        return f"{name}(code={self.code})"

    @override
    def __str__(self) -> str:
        if self.rtt is None:
            return f"{self.target} seq={self.seq} timeout"
        text = f"{self.addr} seq={self.seq} ttl={self.ttl} rtt={self.rtt:.2f} ms"
        return text if self.ok else f"{text} {self.error}"


@dataclass(frozen=True, slots=True)
class Hop:
    """One TTL of a traceroute."""

    ttl: int
    replies: tuple[Reply, ...]
    hostname: str | None = None

    @property
    def addr(self) -> str | None:
        return next((r.addr for r in self.replies if r.addr is not None), None)

    @override
    def __str__(self) -> str:
        times = "  ".join("*" if r.rtt is None else f"{r.rtt:.2f} ms" for r in self.replies)
        name = f" ({self.hostname})" if self.hostname is not None else ""
        return f"{self.ttl:>2}  {self.addr or '*'}{name}  {times}"


@dataclass(frozen=True, slots=True)
class Stats:
    """Running statistics over replies, in constant memory. Any answer with an rtt counts as received.

    Immutable: `add` returns the next value, so `stats = stats.add(reply)`.
    """

    sent: int = 0
    received: int = 0
    last: float | None = None
    min: float | None = None
    max: float | None = None
    _sum: float = 0.0
    _squares: float = 0.0

    def add(self, reply: Reply) -> Stats:
        rtt = reply.rtt
        if rtt is None:
            return replace(self, sent=self.sent + 1)
        return Stats(
            self.sent + 1,
            self.received + 1,
            rtt,
            rtt if self.min is None or rtt < self.min else self.min,
            rtt if self.max is None or rtt > self.max else self.max,
            self._sum + rtt,
            self._squares + rtt * rtt,
        )

    @property
    def loss(self) -> float:
        """Lost packets, in percent."""
        return 100.0 * (self.sent - self.received) / self.sent if self.sent else 0.0

    @property
    def avg(self) -> float | None:
        return self._sum / self.received if self.received else None

    @property
    def stdev(self) -> float | None:
        """Population standard deviation."""
        if not self.received:
            return None
        mean = self._sum / self.received
        return math.sqrt(max(0.0, self._squares / self.received - mean * mean))

    @override
    def __str__(self) -> str:
        text = f"{self.sent} sent, {self.received} received, {self.loss:.0f}% loss"
        if not self.received:
            return text
        return f"{text}, min/avg/max/stdev = {self.min:.2f}/{self.avg:.2f}/{self.max:.2f}/{self.stdev:.2f} ms"
