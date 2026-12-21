"""Command line: `icmpx [tui | gui | ping HOST | trace HOST]`."""

from __future__ import annotations

import argparse
import socket
import sys
import time

from . import Client, Stats


def _ping(args: argparse.Namespace) -> int:
    stats = Stats()
    with Client(timeout=args.timeout) as client:
        try:
            for _ in range(args.count):
                reply = client.ping(args.host, 1, size=args.size)[0]
                stats = stats.add(reply)
                print(reply)
                if stats.sent < args.count:
                    # shortcut: sleeps the full interval after the answer, not from the send; fine for a CLI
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
    parser = argparse.ArgumentParser(prog="icmpx", description="ICMP ping and traceroute.")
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

    for command in (ping, trace):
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
