"""Settings: probe values, appearance and the shortcut list. ardor's `Number` keeps each value in its range."""

from ardor import Card, Column, Grid, Number, PageHeader, Shortcuts, Switch, ToggleGroup

from .commands import SHORTCUTS
from .state import Icmp

MAX_TIMEOUT = 10.0  # seconds, as in the terminal UI
MAX_PAYLOAD = 65499  # 65535 - IP header (20) - ICMP header (8): the largest echo payload


def settings_page(s: Icmp):
    yield PageHeader("Settings", description="A tool reads these when it starts. They last until the app closes.")
    with Grid(cols=2, gap=4):
        with Column(gap=4):
            with Card(title="Probes", description="Used by every tool.", key="probes"):
                yield Number(Icmp.timeout, min=0.1, max=MAX_TIMEOUT, step=0.1, label="Timeout (s)", key="timeout")
                yield Number(Icmp.size, min=0, max=MAX_PAYLOAD, step=1, label="Payload size (bytes)", key="size")
                yield Number(
                    Icmp.ping_interval,
                    min=0.2,
                    max=10,
                    step=0.1,
                    label="Ping interval for new tabs (s)",
                    key="interval",
                )
            with Card(title="Traceroute and MTR", key="trace"):
                yield Number(Icmp.max_hops, min=1, max=255, step=1, label="Max hops", key="max-hops")
                yield Number(Icmp.trace_probes, min=1, max=10, step=1, label="Probes per hop", key="probes-per-hop")
                yield Switch(
                    Icmp.resolve_names,
                    "Resolve hostnames",
                    description="Look up the name of each traceroute hop.",
                    key="resolve",
                )
        with Column(gap=4):
            with Card(title="Appearance", key="appearance"):
                yield ToggleGroup(
                    s.theme,
                    [("light", "Light", "sun"), ("dark", "Dark", "moon"), ("system", "System", "monitor")],
                    label="Theme",
                    required=True,
                    on_change=Icmp.set_mode,
                    key="theme",
                )
            with Card(title="Keyboard shortcuts", description="Not active while typing in a field.", key="keys"):
                yield Shortcuts(SHORTCUTS)
