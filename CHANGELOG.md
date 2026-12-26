# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

## [0.2.13] - 2026-12-26

### Changed

- The Windows and Linux downloads of the GitHub release carry `pyardor` 0.0.57.

### Documentation

- Both READMEs show the lint and test status, the latest release and the GitHub downloads, and the license link works on
  the PyPI page.

## [0.2.12] - 2026-12-23

### Fixed

- Desktop UI on Windows: Quit (`ctrl+q`, the menu and the command palette) closes the app instead of freezing it. The
  desktop extra needs `pyardor>=0.0.55`.

## [0.2.11] - 2026-12-23

### Added

- Python 3.15, tested on Linux and Windows.
- Arch Linux package `icmpx-bin` (`packaging/aur/PKGBUILD`) and winget package `oornnery.icmpx`, from the files of the
  GitHub release.

### Changed

- The Windows `.msi` goes from 197 MB to 26 MB and the `.zip` from 228 MB to 27 MB: they no longer carry Qt, which only
  the Linux window uses.
- The desktop extra needs `pyardor>=0.0.51`.

### Documentation

- `DESIGN.md`: the rules of the terminal and desktop interfaces, in English and Portuguese.

## [0.2.10] - 2026-12-23

### Added

- Terminal UI: a Look dialog (`f3`) with the theme, borders, solid blocks, tabs, inputs, table lines, spinner, size of
  the sidebar's icons, spacing and color depth. Each change shows at once and all but the color depth are kept.

### Changed

- Terminal UI: the sidebar starts with the name, goes from the menu bar to the footer and folds to icons: a new tab of
  each tool, the history, Theme, Look, Settings and Keys. The command field, the status and the theme button are over the
  page. In a terminal under 120 columns or 30 rows it still hides whole.
- Terminal UI: a margin at the sides and blank rows around the header, from 34 rows up.
- Terminal UI: Look left the Settings dialog.
- tuitela 0.3.10.

## [0.2.9] - 2026-12-23

### Added

- `icmpx ping` in a terminal: the trend of the latest 40 replies, under them.

### Documentation

- An architecture page with diagrams, in English and Portuguese.
- README: command line examples with their output, and how to use the builds that need no Python.

## [0.2.8] - 2026-12-23

### Added

- `Client.hops()`: `traceroute()` as an iterator, each hop as soon as it is measured.

### Changed

- Terminal UI: a new frame. A header under the menus has the sidebar button, the version, a Commands field that opens
  the palette, how many tabs are running and a theme button; on a short terminal it shares the menus' row. The history
  panel is now a sidebar with New tab on top and Settings and Keys at the bottom.
- Terminal UI: the tabs frame their page, the `box` look, by default. Settings still has `line` and `pill`, and a short
  terminal keeps `line`.
- Terminal UI: clearing the history asks first.
- Terminal UI: on a short terminal (80x24) a ping shows its chart and its table together, and an MTR more hops.
- `icmpx mtr` draws its table below the prompt instead of taking over the terminal, with a trend per hop from 100
  columns on.
- `icmpx trace` shows each hop as it is measured, in a table when in a terminal.

### Fixed

- `ctrl+c` ends `icmpx trace` with the hops found so far.
- Terminal UI: Stop ends a run at once instead of after the interval.
- Terminal UI: the keys dialog scrolls on a short terminal, down to its last line.

## [0.2.7] - 2026-12-22

### Added

- `icmpx mtr HOST`: loss and latency of every hop on the command line, live in a terminal, with the final table left
  there or sent to a pipe.

### Changed

- Needs `tuitela>=0.3.8`.

### Fixed

- Terminal UI: the `+` after the last tab stays whole in a narrow terminal with many tabs open.

## [0.2.6] - 2026-12-22

### Changed

- Desktop UI: a new frame. The menus are alone on the top row, the sidebar sits on the window's background with the
  version under the name, and the tabs are in one rounded panel. The panel's header has the sidebar button, Commands,
  what is running, the light/dark toggle and Colors; the status bar is gone, and the kind of ICMP socket in use is the
  tooltip of the running status.

## [0.2.5] - 2026-12-22

### Changed

- A new tab (`+`, New tab, `n`) is always a Ping tab; the tool is picked in the tab.
- Desktop UI: every split pane has its own `+`, which opens the tab in that pane, and a running tab shows a spinner.
- Desktop UI: the results of all 50 recent runs are kept, in `data.json` beside `prefs.json`; older results no longer
  give way to newer ones. The history saved by earlier versions is moved there.
- The desktop extra needs `pyardor>=0.0.43`.

### Fixed

- Linux builds: the desktop UI printed a page of `Fontconfig warning` lines at start; the builds use the system's
  fontconfig.

## [0.2.4] - 2026-12-22

### Added

- Desktop UI: one row on top with a button that collapses the sidebar, the menus, a Commands button, the light/dark
  toggle and a Colors panel (base color, accent, corners, scale), kept between runs; a `+` beside the last tab.
- Terminal UI: a `+` after the last tab opens a new tab with the same tool; tabs shrink to stay on screen beside it.

### Changed

- Opening a run of the history shows its results (table, chart, status, options) as they were when it ended,
  instead of running it again; the results are kept between runs. A saved target fills a tab in without starting.

### Fixed

- A malformed host name (`x..y`) is reported as a host that cannot be resolved, in the CLI and the terminal UI.
- Terminal UI: a list in place of a tool or theme name in the saved file no longer stops the app from starting.
- Desktop UI: an MTR tab with no hops yet, or whose run failed, draws its status line instead of an error.
- Desktop UI: in a narrow window or split pane the request bar takes two rows (three in the narrowest) instead of
  overlapping itself, and table names and addresses stay readable while the table scrolls sideways.
- Desktop UI: a run still going when the app closes is kept in the history.

## [0.2.3] - 2026-12-22

### Added

- Session tabs in both UIs: open several pings, traceroutes and MTRs and run them side by side; in the desktop
  UI the tabs can be dragged into split panes.
- A request bar in every tab: tool, target, the tab's own options and Start/Stop, with a status line under it.
- History and saved targets in a side panel; a run opens again with a click or `enter`.
- Settings, theme, history and saved targets are kept between runs.
- A menu bar at the top of both UIs, and a Quit command (`ctrl+q`).
- MTR: hostname column (reverse DNS), a summary (hops, destination reached, worst loss, end-to-end average) and
  a chart.
- Export: the terminal report (`ctrl+s`) also writes a `.csv`; the desktop UI exports results as CSV and saves
  a chart or the window as PNG.
- Desktop UI: one workspace of tabs for every tool, settings as a dialog, a status bar, a value axis on the
  charts.
- Standalone builds attached to each release: AppImage and `.tar.gz` for Linux, `.msi` and `.zip` for Windows.

### Changed

- Ping takes one or more hosts and shows per-host metrics and one chart line per host; the Multi-ping tab is
  gone. The desktop UI probes the hosts concurrently. A lost probe is a break in the chart line.
- Desktop UI: the sidebar holds saved targets and recent runs.
- The desktop extra needs `pyardor>=0.0.41`.

### Fixed

- Tables flickered on every update in both UIs.

## [0.2.2] - 2026-12-21

### Added

- Terminal UI: the multi-ping tab draws one latency line per host, each in its own color, with a legend and a
  summary of all hosts (received, loss, fastest and slowest).
- Terminal UI: `?` opens the help again, and the footer names the palette, theme, settings and help keys.

### Fixed

- Terminal UI: sorting a table by a column and switching to a tab with fewer columns crashed with `IndexError`.

## [0.2.1] - 2026-12-21

### Added

- Terminal UI: keyboard shortcuts for every action, a dedicated stop key, a command palette, dialogs for keys,
  settings and themes, live latency charts, look settings, and reports of a run saved as `.txt` and `.svg`.
- Desktop UI: command palette (`Ctrl+K`), shortcuts, a settings page, light, dark and system themes, and a
  sidebar that collapses to icons (`Ctrl+B`).
- Settings in both UIs: probe timeout, payload size, ping interval, traceroute hops and probes, hostname lookup.
- README: badges, commands through `uvx`, screenshots in dark and light themes, key tables, and an examples
  section with the new `examples/monitor.py`.

### Changed

- `icmpx.tui` and `icmpx.gui` are packages.

## [0.2.0] - 2026-12-21

### Changed

- Rewritten API (breaking): `ping`, `traceroute` and `probe` return `Reply`, `Hop` and `Stats` objects.
- No root needed on Linux: unprivileged ping sockets first, raw socket as fallback. `Client(privileged=True)` forces raw.
- `icmpx` opens the terminal UI by default; the TUI is built on tuitela.
- The package is typed (`py.typed`) and built with setuptools 77+, using an SPDX license expression.
- Dependencies: only `tuitela`.
- `RawSocketPermissionError` is now `SocketPermissionError`.

### Added

- `icmpx.ping`, `icmpx.traceroute`, `icmpx.probe` and `Client` as the public API, with `resolve` and `reverse_dns`.
- `Client` as a context manager that keeps one socket open.
- `icmpx gui`: desktop UI built on ardor, installed with `pip install 'icmpx[desktop]'` on Python 3.14+.
- Windows (system ICMP API, no administrator) and macOS (unprivileged ICMP socket) support.
- CI: lint, tests on Python 3.11 to 3.14 on Linux and Windows and 3.14 on macOS, and PyPI publishing by trusted publishing on `v*` tags.

### Removed

- `EchoResult`, `EchoRequest`, `EchoReply`, `ICMPPacket`, `IPHeader`, `SentPacket`, `ReceivedPacket`.
- `TracerouteResult`, `TracerouteEntry`, `AsyncClient`, `Client.use_socket`.
- `icmpx --bootstrap-cap`, and the Rich and Textual dependencies.
- The Textual demos (`examples/mtr.py`, `examples/multiping.py`) and their screenshots in `docs/`.

See the migration table in the README.

## [0.1.6] - 2025-10-15

### What's New

- Randomize the ICMP identifier with a UUID so concurrent client instances no longer collide on PID-derived IDs.
- Add interval controls across the ping, multi-ping, and mtr demos, defaulting to 200 ms for faster feedback while still honoring longer pauses.
- Rework multi-ping into a continuous monitor with start/stop controls that keep stats and tables responsive without manual reruns.
- Tighten Textual styling so action buttons share sizing and form inputs gain consistent padding.

## [0.1.4] - 2025-10-14

### Highlights

- Added a `--bootstrap-cap` flag so `uvx icmpx` can grant `CAP_NET_RAW` to the active interpreter automatically.
- Standardized the raw socket permission error message to English to match the CLI guidance.
- Extended official support to Python 3.11–3.14 while preferring Python 3.14 when present.
- Updated packaging metadata to use an SPDX license expression and satisfy modern setuptools warnings.
- The bootstrap flow now re-verifies `CAP_NET_RAW`, auto-launches the demo on success, and regular runs preflight permission checks.
- CLI feedback now uses Rich panels and colors to highlight errors, warnings, and next steps.

## [0.1.3] - 2025-10-14

### Added

- Console script entry point so `uvx icmpx` launches the Textual demo without cloning the repo.

### Changed

- Moved the Textual TUI into the `icmpx` package and export a `run()` helper for reuse.
- Ship the `style.tcss` stylesheet with the package to keep the UI styled after installation.

### Documentation

- Updated both READMEs with the new `uvx icmpx` usage instructions and refreshed references to the packaged demo.

## [0.1.2] - 2025-09-08

- Previous public release.
