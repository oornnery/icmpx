"""Desktop interface on ardor: ping (one or more hosts), traceroute and MTR in tabs, with recent runs, saved targets,
a command palette, shortcuts, settings kept between runs and CSV export.

icmpx gui                     native window
python -m icmpx.gui --web     the same app in the browser
"""

from .app import build_app, run
from .state import Icmp

__all__ = ["Icmp", "build_app", "run"]
