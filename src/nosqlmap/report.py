"""Console summary and JSON report."""

from __future__ import annotations

import datetime
import json
from pathlib import Path

from rich.table import Table

from nosqlmap import __version__, output
from nosqlmap.detect import Finding


def print_findings(findings: list[Finding]) -> None:
    if not findings:
        return
    table = Table(title="Injection points", show_lines=True)
    for col in ("Parameter(s)", "Technique", "Title", "Payload (TRUE)", "Backend"):
        table.add_column(col, overflow="fold")
    for f in findings:
        payload = "\n".join(f"{p.name}={pl.describe()}" for p, pl in f.true_inj)
        table.add_row(", ".join(p.name for p in f.points), f.technique, f.title, payload,
                      f.backend or (f.test.backend if f.test else "?"))
    output.console.print(table)


def print_rows(cols: list[str], rows: list[dict], title: str = "Dumped data") -> None:
    table = Table(title=f"{title} ({len(rows)} rows)")
    for c in cols:
        table.add_column(c, overflow="fold")
    for r in rows:
        table.add_row(*[str(r.get(c, "")) for c in cols])
    output.console.print(table)


def write_json(path: str, results: list[dict], duration: float) -> None:
    doc = {
        "tool": f"nosqlmap {__version__}",
        "date": datetime.datetime.now().isoformat(timespec="seconds"),
        "duration": round(duration, 1),
        "targets": [{
            "target": r["target"],
            "requests": r.get("requests", 0),
            "error": r["error"],
            "findings": [f.to_dict() for f in r["findings"]],
            "dump": r["dump"],
        } for r in results],
    }
    Path(path).write_text(json.dumps(doc, indent=2, ensure_ascii=False))
    output.info(f"report written to {path}")
