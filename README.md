# icmpx

[![lint](https://img.shields.io/github/actions/workflow/status/oornnery/icmpx/lint.yml?branch=main&label=lint)](https://github.com/oornnery/icmpx/actions/workflows/lint.yml)
[![test](https://img.shields.io/github/actions/workflow/status/oornnery/icmpx/test.yml?branch=main&label=test)](https://github.com/oornnery/icmpx/actions/workflows/test.yml)
[![release](https://img.shields.io/github/v/release/oornnery/icmpx)](https://github.com/oornnery/icmpx/releases/latest)
[![PyPI](https://img.shields.io/pypi/v/icmpx)](https://pypi.org/project/icmpx/)
[![Python](https://img.shields.io/pypi/pyversions/icmpx)](https://pypi.org/project/icmpx/)
[![PyPI downloads](https://img.shields.io/pypi/dm/icmpx)](https://pypistats.org/packages/icmpx)
[![Total PyPI downloads](https://static.pepy.tech/badge/icmpx)](https://pepy.tech/project/icmpx)
[![GitHub downloads](https://img.shields.io/github/downloads/oornnery/icmpx/total)](https://github.com/oornnery/icmpx/releases)
[![license](https://img.shields.io/github/license/oornnery/icmpx)](https://github.com/oornnery/icmpx/blob/main/LICENSE)

ICMP ping and traceroute for Python on Linux, Windows and macOS. Plain functions for scripts, a `Client`
for loops, and a command line with a terminal UI and a desktop UI.

[Português](https://github.com/oornnery/icmpx/blob/main/README-PT-BR.md) · [Architecture](https://github.com/oornnery/icmpx/blob/main/docs/architecture.md)

![The desktop UI in the dark theme, after a ping](https://raw.githubusercontent.com/oornnery/icmpx/main/docs/gui.png)

![The terminal UI after a ping](https://raw.githubusercontent.com/oornnery/icmpx/main/docs/tui.svg)

## Run without installing

With [uv](https://docs.astral.sh/uv/), every command runs straight from PyPI:

```bash
uvx icmpx@latest                                        # terminal UI
uvx icmpx@latest ping 1.1.1.1 -c 4
uvx icmpx@latest trace 1.1.1.1
uvx icmpx@latest mtr 1.1.1.1
uvx --python 3.14 --from 'icmpx[desktop]@latest' icmpx gui  # desktop UI
```

## Install

```bash
pip install icmpx
```

The desktop UI needs Python 3.14 or newer and the `desktop` extra:

```bash
pip install 'icmpx[desktop]'
```

Requires Python 3.11 or newer.

### Without Python

On Windows, with winget:

```powershell
winget install oornnery.icmpx
```

On Arch Linux, with makepkg (`icmpx` is the terminal UI and the command line, `icmpx-gui` the desktop UI):

```bash
curl -fsSL --create-dirs -o ~/icmpx-bin/PKGBUILD https://raw.githubusercontent.com/oornnery/icmpx/dev/packaging/aur/PKGBUILD
```

```bash
makepkg -si -D ~/icmpx-bin
```

The [latest release](https://github.com/oornnery/icmpx/releases/latest) has 64-bit builds with everything inside,
desktop UI included:

| System  | File        | How to use it                                                                            |
| ------- | ----------- | ---------------------------------------------------------------------------------------- |
| Windows | `.msi`      | installs the desktop UI, with a Start menu shortcut                                      |
| Windows | `.zip`      | portable folder: `icmpx-gui.exe` is the desktop UI, `icmpx.exe` the command line         |
| Linux   | `.AppImage` | `chmod +x` and run it: the desktop UI; with arguments (`ping 1.1.1.1`), the command line |
| Linux   | `.tar.gz`   | portable folder: `icmpx-gui` is the desktop UI, `icmpx` the command line                 |

## Quick start

Three functions. Each one opens its own socket and closes it when it returns.

```python
import icmpx

for reply in icmpx.ping("1.1.1.1", count=3):
    print(reply)

for hop in icmpx.traceroute("1.1.1.1"):
    print(hop)

reply = icmpx.probe("1.1.1.1")
print(reply.rtt, reply.error)
```

For several calls, use `Client`. It keeps one socket open until the `with` block ends:

```python
from icmpx import Client, Stats

with Client(timeout=2.0) as client:
    stats = Stats()
    for reply in client.ping("8.8.8.8", count=5, interval=0.5):
        stats = stats.add(reply)
    print(stats)
```

## Results

| Type    | Main fields                                                                   |
| ------- | ----------------------------------------------------------------------------- |
| `Reply` | `target`, `addr`, `rtt` (ms, `None` on timeout), `ttl`, `type`, `ok`, `error` |
| `Hop`   | `ttl`, `replies`, `addr`, `hostname` (with `resolve_dns=True`)                |
| `Stats` | `sent`, `received`, `loss` (%), `min`, `avg`, `max`, `stdev`; `add(reply)`    |

`resolve(host)` returns the IPv4 address of a host. `reverse_dns(addr)` returns a name or `None`.

## Command line

```bash
icmpx                          # terminal UI (the default)
icmpx tui                      # terminal UI
icmpx gui                      # desktop UI (needs icmpx[desktop])
icmpx ping HOST [-c 4] [-i 1.0] [-s 0] [-W 1.0]
icmpx trace HOST [-m 30] [-n] [-W 1.0]
icmpx mtr HOST [-c 10] [-i 1.0] [-m 30] [-n] [-s 0] [-W 1.0]
```

In a terminal, `trace` and `mtr` fill a table in below the prompt as the answers come, and leave it there: what was
on screen stays. Piped, `trace` prints a line per hop and `mtr` its final table. `ping` prints a line per reply and,
in a terminal, keeps the trend of the latest ones under them. `ctrl+c` stops early.

`-c` pings or MTR rounds, `-i` seconds between them, `-s` payload bytes, `-W` timeout in seconds,
`-m` maximum hops, `-n` skips reverse DNS.

A ping:

![icmpx ping: a line per reply and the trend under them](https://raw.githubusercontent.com/oornnery/icmpx/main/docs/cli-ping.svg)

A trace:

![The icmpx trace table below the prompt](https://raw.githubusercontent.com/oornnery/icmpx/main/docs/cli-trace.svg)

The same trace sent to a pipe:

```console
$ icmpx trace www.example.com | cat
 1  192.0.2.1 (gateway.example.net)  2.21 ms  1.29 ms  1.21 ms
 2  *  *  *  *
 3  198.51.100.5  2.96 ms  3.01 ms  3.29 ms
 4  198.51.100.17 (core1.example.net)  4.40 ms  *  4.62 ms
 5  203.0.113.10 (www.example.com)  4.06 ms  4.03 ms  4.13 ms
```

An MTR while it runs:

![The icmpx mtr table below the prompt](https://raw.githubusercontent.com/oornnery/icmpx/main/docs/cli-mtr.svg)

## Terminal UI

Ping, Traceroute and MTR in tabs that run side by side. Each tab has a request bar (tool, target, its own
options, Start), a status line, a chart and a table. The header has the sidebar button, the command palette,
how many tabs are running and the theme picker. The sidebar has New tab, pinned targets, recent runs, Theme,
Look, Settings and Keys; in a terminal of 120 columns by 30 rows or more it folds to icons. Settings, theme, look and history are kept between runs. Built on [tuitela](https://pypi.org/project/tuitela/).

| Key                     | Action                                                    |
| ----------------------- | --------------------------------------------------------- |
| `enter`                 | start, from the target field                              |
| `ctrl+r`                | start or stop the open tab                                |
| `esc`                   | stop a running tool; close a dialog                       |
| `alt+p` `alt+t` `alt+m` | new Ping, Traceroute or MTR tab                           |
| `ctrl+o`                | change the tool of a tab that has not run                 |
| `alt+w`                 | close the tab                                             |
| `alt+1`..`9`            | go to a tab                                               |
| `ctrl+pgdn` `ctrl+pgup` | next or previous tab                                      |
| `ctrl+b`                | open or fold the sidebar; `enter` opens a recent run      |
| `alt+s`                 | pin or unpin the target                                   |
| `alt+h`                 | clear the history                                         |
| `ctrl+s`                | save a report of the last run (`.txt`, `.csv` and `.svg`) |
| `ctrl+l`                | clear the results                                         |
| `f10`                   | menu bar                                                  |
| `ctrl+p`                | command palette                                           |
| `ctrl+t`                | theme picker                                              |
| `f1`                    | keys                                                      |
| `f2`                    | settings: the defaults of a new tab                       |
| `f3`                    | look: theme, borders, tabs, inputs, icon size, spacing    |
| `ctrl+q`, `ctrl+c`      | quit                                                      |

## Desktop UI

One workspace of tabs for the three tools; tabs can be dragged into split panes. Each tab has a request bar
(tool, target, options, Start), a status line, a latency chart and a table. The sidebar lists saved targets
and recent runs; a click on a run shows its results again. Export as CSV, the chart or the whole window as
PNG. Settings, theme, colors and history are kept between runs. Built on [ardor](https://pypi.org/project/pyardor/).

| Key           | Action                        |
| ------------- | ----------------------------- |
| `Ctrl+K`      | command palette               |
| `n`           | new tab                       |
| `s`           | start or stop the current tab |
| `1`..`9`      | go to a tab                   |
| `w`, `Ctrl+W` | close the current tab         |
| `Ctrl+B`      | collapse the sidebar to icons |
| `,`           | settings                      |
| `Ctrl+Q`      | quit                          |

## Screenshots

Dark is the default look of both UIs.

| Desktop, light theme                                                                                       | Desktop, settings                                                                                          |
| ---------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| ![Desktop UI in the light theme](https://raw.githubusercontent.com/oornnery/icmpx/main/docs/gui-light.png) | ![Desktop UI settings dialog](https://raw.githubusercontent.com/oornnery/icmpx/main/docs/gui-settings.png) |

| Terminal, `catppuccin-latte` (light)                                                                      | Terminal, `gruvbox`                                                                                             |
| --------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| ![Terminal UI in a light theme](https://raw.githubusercontent.com/oornnery/icmpx/main/docs/tui-light.svg) | ![Terminal UI in the gruvbox theme](https://raw.githubusercontent.com/oornnery/icmpx/main/docs/tui-gruvbox.svg) |

The terminal UI ships 13 themes (`ctrl+t`): tokyo-night, catppuccin-mocha, gruvbox, nord, light, rose-pine,
dracula, kanagawa, everforest, solarized-dark, solarized-light, catppuccin-latte and one-dark.

## Examples

Runnable scripts in [`examples/`](https://github.com/oornnery/icmpx/tree/main/examples):

| Script                                                                                | What it shows                                            |
| ------------------------------------------------------------------------------------- | -------------------------------------------------------- |
| [`ping.py`](https://github.com/oornnery/icmpx/blob/main/examples/ping.py)             | `Client.ping` and printing each `Reply`                  |
| [`traceroute.py`](https://github.com/oornnery/icmpx/blob/main/examples/traceroute.py) | `Client.traceroute` and printing each `Hop`              |
| [`monitor.py`](https://github.com/oornnery/icmpx/blob/main/examples/monitor.py)       | several hosts in a loop, with `Stats` per host on Ctrl+C |

```bash
uv run python examples/monitor.py 1.1.1.1 8.8.8.8
```

## Permissions

**Windows** uses the system ICMP API: no administrator rights. **macOS** uses its unprivileged
ICMP socket: no root. **Linux** needs no root on most systems. It tries, in order:

1. **Unprivileged ping socket.** Allowed when your group is in `net.ipv4.ping_group_range`:

   ```bash
   sysctl net.ipv4.ping_group_range            # check
   sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"
   ```

   Add the line to `/etc/sysctl.d/` to keep it after a reboot.

2. **Raw socket.** Used when the first option is closed. It needs root or `CAP_NET_RAW`.
   Prefer the sysctl above: `setcap` on the Python interpreter gives raw sockets to every
   script that interpreter runs.

If neither works, the library raises `SocketPermissionError`. `Client(privileged=True)`
skips the ping socket and always uses a raw socket.

## Development

[Architecture](https://github.com/oornnery/icmpx/blob/main/docs/architecture.md) explains how the code is laid out and how a probe works.
[Design](https://github.com/oornnery/icmpx/blob/main/DESIGN.md) has the rules of the two interfaces.

```bash
uv sync                  # install dependencies, including the dev group
uv sync --extra desktop  # also install the desktop UI (Python 3.14 or newer)
uv run task check        # format, lint, markdown, types, security, tests
uv run task fmt          # apply formatting and fixes
uv run pytest            # tests only
uv build                 # sdist and wheel in dist/
```

## Migrating from 0.1

0.2 replaces the 0.1 objects. Nothing from 0.1 is kept as an alias.

| 0.1                                                                                                     | 0.2                                         |
| ------------------------------------------------------------------------------------------------------- | ------------------------------------------- |
| `client.ping()` returns `EchoResult`                                                                    | returns `list[Reply]`                       |
| `result.reply.rtt`                                                                                      | `reply.rtt` (`None` on timeout, was `inf`)  |
| `result.request.addr`                                                                                   | `reply.target`                              |
| `result.reply.received_packet.ip_header.src_addr`                                                       | `reply.addr`                                |
| `result.error`                                                                                          | `reply.error`                               |
| `client.traceroute()` returns `TracerouteResult`                                                        | returns `list[Hop]`                         |
| `hop.probes`                                                                                            | `hop.replies`                               |
| `Client(resolve_dns_default=True)`                                                                      | `client.traceroute(host, resolve_dns=True)` |
| `AsyncClient`                                                                                           | removed; call `Client` from a thread        |
| `Client.use_socket`                                                                                     | removed                                     |
| `EchoRequest`, `EchoReply`, `ICMPPacket`, `IPHeader`, `SentPacket`, `ReceivedPacket`, `TracerouteEntry` | removed; see `Reply` and `Hop`              |
| `icmpx --bootstrap-cap`                                                                                 | removed; see [Permissions](#permissions)    |
| `examples/mtr.py`, `examples/multiping.py`                                                              | removed; use `icmpx tui` or `icmpx gui`     |

## License

MIT. See [LICENSE](https://github.com/oornnery/icmpx/blob/main/LICENSE).
