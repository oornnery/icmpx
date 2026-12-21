from icmpx import Client


def main() -> None:
    with Client() as client:
        for hop in client.traceroute("1.1.1.1", resolve_dns=True):
            print(hop)


if __name__ == "__main__":
    main()
