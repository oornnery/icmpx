from icmpx import Client


def main() -> None:
    with Client() as client:
        for reply in client.ping("1.1.1.1", count=3):
            print(reply)


if __name__ == "__main__":
    main()
