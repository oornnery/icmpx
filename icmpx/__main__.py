"""Command line: `icmpx [tui | gui | ping HOST | trace HOST | mtr HOST]`."""

from __future__ import annotations

import argparse
import socket
import sys
import time
from collections import deque
from contextlib import suppress
from functools import partial
from itertools import accumulate
from typing import TYPE_CHECKING

from . import Client, Hop, Stats, resolve
from ._mtr import Mtr, rounds, text

if TYPE_CHECKING:
    from collections.abc import Iterator

PROBES = 3  # per hop of a trace
TREND = 40  # latest replies in the trend of a ping


def _ping(args: argparse.Namespace) -> int:
    """A line per reply and, in a terminal, the trend under them: each reply is written over it, then it is redrawn."""
    stats, line = Stats(), ""
    rtts: deque[float | None] = deque(maxlen=TREND)
    shown = _on_terminal()
    with Client(timeout=args.timeout) as client:
        try:
            for _ in range(args.count):
                reply = client.ping(args.host, 1, size=args.size)[0]
                stats = stats.add(reply)
                rtts.append(reply.rtt)
                print("\r" * bool(line) + str(reply).ljust(len(line)), flush=True)
                if shown:
                    from ._live import trend

                    line = f"Trend  {trend(rtts)}"
                    print(line, end="", flush=True)
                if stats.sent < args.count:
                    time.sleep(args.interval)
        except KeyboardInterrupt:
            pass
        finally:
            if line:
                print()
    print(stats)
    return 0 if stats.received else 1


def _on_terminal() -> bool:
    return all(stream.isatty() for stream in (sys.stdin, sys.stdout))


def _title(host: str, addr: str) -> str:
    return addr if host == addr else f"{host} ({addr})"


def _trace(args: argparse.Namespace) -> int:
    addr = resolve(args.host)
    steps = _hops(addr, args)
    hops: tuple[Hop, ...] = ()
    shown = _on_terminal()
    if shown:
        from ._live import follow, trace_sheet

        shots = accumulate(steps, lambda seen, hop: (*seen, hop), initial=hops)
        hops, shown = follow(_title(args.host, addr), shots, hops, partial(trace_sheet, probes=PROBES))
        steps = iter(hops)
    if not shown:
        printed: list[Hop] = []
        with suppress(KeyboardInterrupt):
            for hop in steps:
                print(hop, flush=True)
                printed.append(hop)
        hops = tuple(printed)
    return 0 if hops and any(r.ok for r in hops[-1].replies) else 1


def _hops(addr: str, args: argparse.Namespace) -> Iterator[Hop]:
    with Client(timeout=args.timeout) as client:
        yield from client.hops(addr, max_hops=args.max_hops, probes=PROBES, resolve_dns=not args.no_dns)


def _mtr(args: argparse.Namespace) -> int:
    addr = resolve(args.host)
    steps = rounds(addr, args)
    last, shown = Mtr(), _on_terminal()
    if shown:
        from ._live import follow, mtr_sheet

        last, shown = follow(_title(args.host, addr), steps, last, partial(mtr_sheet, count=args.count))
    else:
        with suppress(KeyboardInterrupt):
            for shot in steps:
                last = shot
    if not shown:
        print(text(last))
    return 0 if last.end is not None else 1


def _tui(_: argparse.Namespace) -> int:
    from .tui import run

    run()
    return 0


def _gui(_: argparse.Namespace) -> int:
    try:
        from .gui import run
    except ImportError:
        print(
            "The desktop app needs Python 3.14+ and: pip install 'icmpx[desktop]'",
            file=sys.stderr,
        )
        return 1
    run()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="icmpx", description="ICMP ping, traceroute and MTR.")
    parser.set_defaults(run=_tui)
    sub = parser.add_subparsers(title="commands")

    sub.add_parser("tui", help="terminal interface (the default)").set_defaults(run=_tui)
    sub.add_parser("gui", help="desktop interface").set_defaults(run=_gui)

    ping = sub.add_parser("ping", help="ping a host")
    ping.add_argument("host")
    ping.add_argument("-c", "--count", type=int, default=4)
    ping.add_argument("-i", "--interval", type=float, default=1.0)
    ping.add_argument("-s", "--size", type=int, default=0)
    ping.set_defaults(run=_ping)

    trace = sub.add_parser("trace", help="trace the route to a host")
    trace.add_argument("host")
    trace.add_argument("-m", "--max-hops", type=int, default=30)
    trace.add_argument("-n", "--no-dns", action="store_true", help="do not resolve hop names")
    trace.set_defaults(run=_trace)

    mtr = sub.add_parser("mtr", help="trace the route again and again, with loss and latency per hop")
    mtr.add_argument("host")
    mtr.add_argument("-c", "--count", type=int, default=10, help="rounds")
    mtr.add_argument("-i", "--interval", type=float, default=1.0)
    mtr.add_argument("-s", "--size", type=int, default=0)
    mtr.add_argument("-m", "--max-hops", type=int, default=30)
    mtr.add_argument("-n", "--no-dns", action="store_true", help="do not resolve hop names")
    mtr.set_defaults(run=_mtr)

    for command in (ping, trace, mtr):
        command.add_argument("-W", "--timeout", type=float, default=1.0)

    args, extra = parser.parse_known_args(argv)
    if extra and args.run is not _gui:  # ardor reads its own flags (--web, --port) from sys.argv
        parser.error(f"unrecognized arguments: {' '.join(extra)}")
    try:
        return int(args.run(args))
    except socket.gaierror as exc:
        print(f"Cannot resolve host: {exc}", file=sys.stderr)
    except (OSError, ValueError) as exc:  # no permission, no route, a size or ttl out of range
        print(exc, file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
