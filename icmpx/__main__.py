"""Command line: `icmpx [tui | gui | ping HOST | trace HOST | mtr HOST]`."""

from __future__ import annotations

import argparse
import socket
import sys
import time
from functools import cache
from typing import TYPE_CHECKING

from . import Client, Reply, Stats, resolve, reverse_dns
from ._models import DEST_UNREACHABLE

if TYPE_CHECKING:
    from collections.abc import Iterator

_MTR_TIMES = ("Last", "Avg", "Best", "Worst", "StDev")
_ALT_SCREEN_ON, _ALT_SCREEN_OFF, _CLEAR = "\x1b[?1049h", "\x1b[?1049l", "\x1b[H\x1b[J"


def _ping(args: argparse.Namespace) -> int:
    stats = Stats()
    with Client(timeout=args.timeout) as client:
        try:
            for _ in range(args.count):
                reply = client.ping(args.host, 1, size=args.size)[0]
                stats = stats.add(reply)
                print(reply)
                if stats.sent < args.count:
                    time.sleep(args.interval)
        except KeyboardInterrupt:
            pass
    print(stats)
    return 0 if stats.received else 1


def _trace(args: argparse.Namespace) -> int:
    with Client(timeout=args.timeout) as client:
        hops = client.traceroute(args.host, max_hops=args.max_hops, resolve_dns=not args.no_dns)
    for hop in hops:
        print(hop)
    return 0 if hops and any(r.ok for r in hops[-1].replies) else 1


def _ms(value: float | None) -> str:
    return f"{'-' if value is None else f'{value:.1f}':>7}"


@cache  # one lookup per address, not one per round
def _named(addr: str) -> str:
    host = reverse_dns(addr)
    return addr if host is None else f"{host} ({addr})"


def _mtr_table(hops: dict[int, tuple[str, Stats]]) -> str:
    width = max([len(name) for name, _ in hops.values()], default=4)
    lines = [f"{'':>2}  {'Host':<{width}}  {'Loss':>5}  {'Sent':>4}" + "".join(f"{c:>7}" for c in _MTR_TIMES)]
    for ttl, (name, s) in sorted(hops.items()):
        times = "".join(map(_ms, (s.last, s.avg, s.min, s.max, s.stdev)))
        lines.append(f"{ttl:>2}  {name:<{width}}  {s.loss:>4.0f}%  {s.sent:>4}{times}")
    return "\n".join(lines)


def _mtr_round(
    client: Client, addr: str, end: int | None, args: argparse.Namespace, hops: dict[int, tuple[str, Stats]]
) -> Iterator[tuple[int, Reply]]:
    """One probe per hop, counted in `hops` and yielded. `end` is the TTL where the target answered before."""
    for ttl in range(1, args.max_hops + 1):
        reply = client.probe(addr, ttl=ttl, size=args.size)
        name, stats = hops.get(ttl, ("*", Stats()))
        if reply.addr is not None:
            name = reply.addr if args.no_dns else _named(reply.addr)
        hops[ttl] = name, stats.add(reply)
        if reply.ok:
            for deeper in [t for t in hops if t > ttl]:  # probed while the target was silent
                del hops[deeper]
        yield ttl, reply
        if reply.ok or reply.type == DEST_UNREACHABLE or (ttl == end and reply.timeout):
            return


def _mtr(args: argparse.Namespace) -> int:
    addr = resolve(args.host)
    hops: dict[int, tuple[str, Stats]] = {}
    end: int | None = None
    live = sys.stdout.isatty()
    if live:
        print(_ALT_SCREEN_ON, end="")
    try:
        with Client(timeout=args.timeout) as client:
            for i in range(args.count):
                started = time.monotonic()
                for ttl, reply in _mtr_round(client, addr, end, args, hops):
                    if reply.ok:
                        end = ttl
                    if live:
                        title = f"{args.host} ({addr})  round {i + 1}/{args.count}  ctrl+c stops"
                        print(f"{_CLEAR}{title}\n\n{_mtr_table(hops)}", flush=True)
                if i < args.count - 1:
                    time.sleep(max(0.0, args.interval - (time.monotonic() - started)))
    except KeyboardInterrupt:
        pass
    finally:
        if live:
            print(_ALT_SCREEN_OFF, end="", flush=True)
    print(_mtr_table(hops))
    return 0 if end is not None else 1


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
