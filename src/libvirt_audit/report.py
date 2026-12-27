"""Render findings as a text table or JSON."""

from __future__ import annotations

import json
from collections.abc import Sequence
from itertools import groupby

from . import __version__
from .checks import Finding, Severity
from .models import Inventory


def summary(findings: Sequence[Finding]) -> dict[str, int]:
    counts = {sev.label: 0 for sev in sorted(Severity, reverse=True)}
    for f in findings:
        counts[f.severity.label] += 1
    return counts


def render_json(inv: Inventory, findings: Sequence[Finding]) -> str:
    doc = {
        "tool": "libvirt-audit",
        "version": __version__,
        "uri": inv.uri,
        "host": {
            "hostname": inv.host.hostname,
            "memory_kib": inv.host.memory_kib,
            "cpus": inv.host.cpus,
        },
        "counts": {
            "domains": len(inv.domains),
            "running": sum(1 for d in inv.domains if d.active),
            "pools": len(inv.pools),
            "networks": len(inv.networks),
        },
        "summary": summary(findings),
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(doc, indent=2, sort_keys=False) + "\n"


def _table(rows: list[tuple[str, str, str]]) -> list[str]:
    widths = [max(len(r[i]) for r in rows) for i in range(2)]
    return [f"  {r[0]:<{widths[0]}}  {r[1]:<{widths[1]}}  {r[2]}".rstrip() for r in rows]


def render_text(inv: Inventory, findings: Sequence[Finding]) -> str:
    running = sum(1 for d in inv.domains if d.active)
    lines = [
        f"libvirt-audit {__version__}  {inv.uri}",
        f"host {inv.host.hostname or '?'}: {inv.host.cpus} CPUs, "
        f"{inv.host.memory_kib / 1024 / 1024:.1f} GiB RAM; "
        f"{len(inv.domains)} domains ({running} running), "
        f"{len(inv.pools)} pools, {len(inv.networks)} networks",
        "",
    ]
    if not findings:
        lines.append("No findings.")
        return "\n".join(lines) + "\n"

    def key(f: Finding) -> tuple[str, str]:
        return (f.scope, f.subject)

    for (scope, subject), group in groupby(findings, key=key):
        items = list(group)
        lines.append(f"[{scope}] {subject}")
        lines.extend(_table([(f.severity.label.upper(), f.check_id, f.message) for f in items]))
        lines.append("")
    counts = summary(findings)
    lines.append(
        f"{len(findings)} findings: " + ", ".join(f"{n} {label}" for label, n in counts.items())
    )
    return "\n".join(lines) + "\n"
