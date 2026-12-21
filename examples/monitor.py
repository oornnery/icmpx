"""Ping several hosts in turn until Ctrl+C, then print the statistics of each."""

import sys
import time

from icmpx import Client, Stats

INTERVAL = 1.0  # seconds between rounds


def main(hosts: list[str]) -> None:
    stats = dict.fromkeys(hosts, Stats())
    with Client() as client:
        try:
            while True:
                for host in hosts:
                    reply = client.probe(host)
                    stats[host] = stats[host].add(reply)
                    print(f"{host:<20} {reply.error or f'{reply.rtt:.2f} ms'}")
                time.sleep(INTERVAL)
        except KeyboardInterrupt:
            print()
    for host, result in stats.items():
        print(f"{host:<20} {result}")


if __name__ == "__main__":
    main(sys.argv[1:] or ["1.1.1.1", "8.8.8.8"])
