# Architecture

[Português](architecture-PT-BR.md)

How icmpx is built, from the socket to the screen. To use the library, start with the [README](../README.md).

## Overview

One class, `Client`, sends ICMP echo requests and waits for the answers. Everything else uses it: the functions
`ping`, `traceroute` and `probe`, the command line, the terminal UI and the desktop UI.

```mermaid
flowchart TD
    script["Your script"] --> api["ping · traceroute · probe"]
    api --> client["Client<br/>_client.py"]
    script --> client
    cli["Command line<br/>__main__.py"] --> client
    tui["Terminal UI<br/>tui/"] --> client
    gui["Desktop UI<br/>gui/"] --> client
    client --> sock["ICMP socket<br/>Linux and macOS"]
    client --> win["_windows.py<br/>system ICMP API"]
```

| Path                 | What it does                                                                             |
| -------------------- | ---------------------------------------------------------------------------------------- |
| `icmpx/_client.py`   | `Client`, the three functions, name lookups, building requests and reading answers       |
| `icmpx/_windows.py`  | the same echo through the Windows ICMP API                                               |
| `icmpx/_models.py`   | `Reply`, `Hop` and `Stats`: immutable results, no network code                           |
| `icmpx/__main__.py`  | the `icmpx` command and its options                                                      |
| `icmpx/_mtr.py`      | the MTR rounds of the command line, and its plain table                                  |
| `icmpx/_live.py`     | the tables that `trace` and `mtr` draw in a terminal, with tuitela                       |
| `icmpx/tui/`         | the terminal UI, on [tuitela](https://pypi.org/project/tuitela/)                         |
| `icmpx/gui/`         | the desktop UI, on [ardor](https://pypi.org/project/pyardor/), with the `desktop` extra  |
| `packaging/`         | the Windows installer, the AppImage and the portable folders                             |

`import icmpx` loads only the library. The command line imports tuitela and ardor when a command needs them.

## One probe

A probe is one request and its answer. Ping, traceroute and MTR are all made of probes.

```mermaid
sequenceDiagram
    participant C as Client
    participant K as System
    participant N as Network
    C->>K: set the TTL
    C->>K: send echo request (sequence n)
    K->>N: ICMP packet
    alt the target answers
        N-->>K: echo reply
        K-->>C: answer to n
        Note over C: Reply with rtt and ok = True
    else a router rejects it
        N-->>K: time exceeded, unreachable…
        K-->>C: error about n
        Note over C: Reply with rtt and error
    else nothing arrives in time
        Note over C: Reply with rtt = None, error = "timeout"
    end
```

- A timeout or an ICMP error is a normal `Reply`, not an exception. Exceptions are for what stops a probe from being
  sent: no permission, a name that does not resolve, no route.
- `rtt` is measured in Python with a monotonic clock, from just before the send to just after the answer is read.
- An answer to another request is ignored, and the wait goes on with the time that is left.
- The socket opens on the first probe and stays open until `close()` or the end of the `with` block. A `Client` is
  not thread-safe: use one per thread.

## Which socket

Sending ICMP may need privileges, so `Client` picks the way in that asks for the least.

```mermaid
flowchart TD
    start["First probe"] --> os{"System?"}
    os -->|Windows| api["System ICMP API<br/>no administrator"]
    os -->|"Linux, macOS"| priv{"privileged=True?"}
    priv -->|no| dgram{"Ping socket<br/>allowed?"}
    dgram -->|yes| ping["Ping socket<br/>no root"]
    dgram -->|no| raw{"Raw socket<br/>allowed?"}
    priv -->|yes| raw
    raw -->|yes| rawsock["Raw socket<br/>root or CAP_NET_RAW"]
    raw -->|no| err["SocketPermissionError"]
```

Each one tells `Client` whose answer it got in its own way:

| Way in            | How an answer is matched to its request                                                          |
| ----------------- | ------------------------------------------------------------------------------------------------ |
| Linux ping socket | the kernel delivers only this socket's answers; ICMP errors come from the socket's error queue   |
| macOS ping socket | `parse_reply` checks the checksum, the address, the identifier and the sequence number           |
| Raw socket        | also `parse_reply`; on Linux a kernel filter first drops the ICMP types that are never an answer |
| Windows ICMP API  | the system matches it and returns a status, which becomes an ICMP type and code                  |

An ICMP error carries the start of the packet that caused it. `parse_reply` reads the identifier and the sequence
number from there.

How to allow the ping socket on Linux is in [Permissions](../README.md#permissions).

## Traceroute and MTR

Every router lowers the TTL by one. The one that brings it to zero drops the packet and answers "time exceeded",
which gives away its address. Traceroute sends probes with TTL 1, 2, 3 and so on, and each one stops a hop further.

```mermaid
sequenceDiagram
    participant C as Client
    participant R1 as Router 1
    participant R2 as Router 2
    participant T as Target
    C->>R1: TTL 1
    R1-->>C: time exceeded
    C->>R1: TTL 2
    R1->>R2: TTL 1
    R2-->>C: time exceeded
    C->>R1: TTL 3
    R1->>R2: TTL 2
    R2->>T: TTL 1
    T-->>C: echo reply
```

It ends when the target answers, when an answer says the destination is unreachable, or at `max_hops`.
`Client.hops()` gives each hop as soon as it is measured; `Client.traceroute()` returns the whole list.

MTR repeats that path, one probe per hop in each round, and keeps a `Stats` per hop. `Stats` holds only counters and
sums, so an MTR that runs for hours uses the same memory for its numbers.

## The two UIs

Both work the same way. Each tab runs its tool in a background thread, so the screen never waits for the network.

```mermaid
sequenceDiagram
    actor U as You
    participant S as State
    participant J as Job (thread)
    participant C as Client
    U->>S: Start
    S->>J: run n, with the tab's options
    loop each round or hop
        J->>C: probe
        C-->>J: Reply
        J-->>S: results of run n
        S-->>U: table and chart
    end
    U->>S: Stop
    S->>J: stop event
    J->>C: close
```

- **Jobs** (`jobs.py`) are generators: they probe, yield a result and wait for the next round. They never touch the
  screen. Stop sets an event that ends the wait at once; a probe already sent finishes first.
- **State** (`state.py`) holds the tabs, the settings and the history. Each start has a number, and results from an
  earlier start are dropped.
- **Views** (`tui/view.py`, `gui/tab.py`) draw the state.
- A ping with several hosts sends to all of them at the same time, with one `Client` per host. A host that is down
  delays the round by one timeout, not one per host.

Settings and history are kept in `~/.config/icmpx` on Linux, `~/Library/Application Support/icmpx` on macOS and
`%APPDATA%\icmpx` on Windows. The terminal UI writes `tui.json`; the desktop UI writes `prefs.json` and `data.json`.
Each UI has its own history.

## Tests and releases

Most tests replace the network with fake answers and run without a screen. `tests/test_live.py` sends real probes.
`uv run task check` runs everything that CI runs.

```mermaid
flowchart TD
    dev["dev"] -->|pull request| ci["lint and test<br/>Linux, Windows, macOS"]
    ci --> main["main"]
    main -->|"tag vX.Y.Z"| pub["publish"]
    main -->|"tag vX.Y.Z"| build["build"]
    pub --> pypi["PyPI"]
    build --> rel["GitHub release<br/>.msi, .zip, .AppImage, .tar.gz"]
```
