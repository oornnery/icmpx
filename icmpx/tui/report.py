"""Run reports: a plain-text summary, the table as CSV and an SVG of the screen, written where icmpx runs."""

from __future__ import annotations

import csv
import re
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from tuitela import save_frame

if TYPE_CHECKING:
    from collections.abc import Sequence

STAMP = "%Y%m%d-%H%M%S"
WHEN = "%Y-%m-%d %H:%M:%S"
MAX_SLUG = 40  # characters of the target kept in the file name
FORMULA = ("=", "+", "-", "@", "\t", "\r")  # a spreadsheet runs a cell starting so as a formula


def slug(target: str) -> str:
    """The target as a file name piece: hosts and addresses keep their letters, digits, dots and dashes."""
    return re.sub(r"[^A-Za-z0-9.-]+", "_", target).strip("._")[:MAX_SLUG] or "run"


def text(
    tool: str,
    target: str,
    span: tuple[float, float],
    summary: str,
    columns: Sequence[str],
    rows: Sequence[Sequence[str]],
) -> str:
    widths = [max([len(c), *(len(r[i]) for r in rows)]) for i, c in enumerate(columns)]
    lines = [
        f"icmpx {tool} report",
        f"target:  {target}",
        f"started: {time.strftime(WHEN, time.localtime(span[0]))}",
        f"ended:   {time.strftime(WHEN, time.localtime(span[1]))}",
        f"summary: {summary}",
        "",
        "  ".join(c.ljust(w) for c, w in zip(columns, widths, strict=True)).rstrip(),
        *("  ".join(cell.ljust(w) for cell, w in zip(row, widths, strict=True)).rstrip() for row in rows),
    ]
    return "\n".join(lines) + "\n"


def write(base: str, body: str, table: Sequence[Sequence[str]], frame: Any) -> tuple[str, str, str]:
    """Write `base`.txt, `base`.csv (`table`: the columns, then the rows) and `base`.svg (the frame, through
    tuitela's exporter) in the current directory."""
    txt, sheet, svg = Path(f"{base}.txt"), Path(f"{base}.csv"), Path(f"{base}.svg")
    txt.write_text(body, encoding="utf-8")
    with sheet.open("w", newline="", encoding="utf-8") as f:
        csv.writer(f).writerows([_cell(cell) for cell in row] for row in table)
    save_frame(frame, svg)
    return str(txt), str(sheet), str(svg)


def _cell(text: str) -> str:
    """A CSV cell a spreadsheet shows as text: a host typed as "=HYPERLINK(...)" gets a leading quote. The lone
    "-" of a missing value is no formula and stays as it is."""
    return f"'{text}" if text.startswith(FORMULA) and text != "-" else text


def name(tool: str, target: str, when: float) -> str:
    return f"icmpx-{tool}-{slug(target)}-{time.strftime(STAMP, time.localtime(when))}"
