"""The Settings dialog: the defaults each new tab starts from, and the theme. Kept between runs.
ardor's `Number` keeps each value in its range before the handler runs."""

from functools import partial

from ardor import Column, Dialog, Grid, Number, Separator, Switch, ToggleGroup

from .state import RANGES, Icmp


def settings_dialog(s: Icmp):
    def number(name: str, label: str, step: float, key: str) -> Number:
        low, high = RANGES[name]
        change = partial(Icmp.set_setting, name=name)
        return Number(getattr(s, name), min=low, max=high, step=step, label=label, on_change=change, key=key)

    with (
        Dialog(
            open=Icmp.settings, title="Settings", description="New tabs start from these. Each tab can change them."
        ),
        Column(gap=4),
    ):
        with Grid(cols=2, gap=4):
            yield number("timeout", "Timeout (s)", 0.1, "timeout")
            yield number("size", "Payload (bytes)", 1, "size")
            yield number("ping_interval", "Ping interval (s)", 0.1, "interval")
            yield number("max_hops", "Max hops", 1, "max-hops")
            yield number("trace_probes", "Traceroute probes per hop", 1, "probes-per-hop")
        yield Switch(
            s.resolve_names,
            "Resolve hostnames",
            description="Look up the name of each traceroute and MTR hop.",
            on_change=partial(Icmp.set_setting, name="resolve_names"),
            key="resolve",
        )
        yield Separator()
        yield ToggleGroup(
            s.theme,
            [("light", "Light", "sun"), ("dark", "Dark", "moon"), ("system", "System", "monitor")],
            label="Theme",
            required=True,
            on_change=Icmp.set_mode,
            key="theme",
        )
