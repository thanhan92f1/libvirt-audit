from __future__ import annotations

from libvirt_audit.checks import Config, run_checks
from libvirt_audit.report import render_text, summary
from libvirt_audit.source import build_inventory

from .conftest import NOW, sample_hypervisor


def test_summary_counts_every_severity() -> None:
    inv = build_inventory(sample_hypervisor())
    items = run_checks(inv, Config(now=NOW))
    counts = summary(items)
    assert list(counts) == ["high", "medium", "low", "info"]
    assert sum(counts.values()) == len(items)


def test_text_table_columns_align() -> None:
    inv = build_inventory(sample_hypervisor())
    text = render_text(inv, run_checks(inv, Config(now=NOW)))
    block = text.split("[domain] db-bad\n", 1)[1].split("\n\n", 1)[0].splitlines()
    starts = {line.index("LV0") for line in block}
    assert len(starts) == 1
    assert block[0].lstrip().startswith("HIGH")
