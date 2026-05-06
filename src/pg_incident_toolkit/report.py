"""Render Finding lists into Markdown / JSON for human + agent."""
from __future__ import annotations

import datetime as dt
import json
from typing import Any

from .detectors import Finding


def to_json(findings: list[Finding]) -> str:
    return json.dumps(
        [f.to_dict() for f in findings],
        indent=2,
        default=str,
    )


def to_markdown(findings: list[Finding], db_label: str = "(unknown)") -> str:
    by_sev: dict[str, list[Finding]] = {}
    for f in findings:
        by_sev.setdefault(f.severity, []).append(f)

    out: list[str] = []
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    out.append(f"# Postgres incident report — {now}\n")
    out.append(f"- DB: `{db_label}`")
    out.append(f"- Findings: "
               f"{len(by_sev.get('critical', []))} critical · "
               f"{len(by_sev.get('warning', []))} warning · "
               f"{len(by_sev.get('info', []))} info\n")

    for sev in ("critical", "warning", "info"):
        items = by_sev.get(sev, [])
        if not items:
            continue
        out.append(f"## {sev.upper()}\n")
        for f in items:
            out.append(f"### `{f.detector}` — {f.summary}\n")
            for k, v in f.detail.items():
                if v is None or v == "":
                    continue
                if isinstance(v, dict):
                    v = json.dumps(v, default=str)
                v_str = str(v).replace("\n", " ")[:300]
                out.append(f"- **{k}**: `{v_str}`")
            out.append("")
    return "\n".join(out) + "\n"
