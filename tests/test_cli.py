from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from libvirt_audit.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, main
from libvirt_audit.source import Hypervisor

from .conftest import NOW, FakeHypervisor, sample_hypervisor


def run(argv: list[str], hv: FakeHypervisor | None = None) -> int:
    fake = hv or sample_hypervisor()

    def connect(uri: str | None) -> Hypervisor:
        return fake

    return main(argv, connect=connect, now=lambda: NOW)


def test_text_output_grouped_by_domain(capsys: pytest.CaptureFixture[str]) -> None:
    code = run([])
    out = capsys.readouterr().out
    assert code == EXIT_FINDINGS
    assert "test:///fake" in out
    assert "host kvm1.example.net: 8 CPUs, 32.0 GiB RAM; 4 domains (3 running)" in out
    assert "[domain] db-bad" in out
    assert "[pool] default" in out
    assert "[network] isolated" in out
    assert "HIGH" in out
    assert "LV005" in out
    assert out.rstrip().splitlines()[-1].startswith(f"{out.count('  LV')} findings: ")


def test_json_output(capsys: pytest.CaptureFixture[str]) -> None:
    code = run(["--format", "json", "--fail-on", "never"])
    doc = json.loads(capsys.readouterr().out)
    assert code == EXIT_OK
    assert doc["tool"] == "libvirt-audit"
    assert doc["uri"] == "test:///fake"
    assert doc["counts"] == {"domains": 4, "running": 3, "pools": 2, "networks": 3}
    assert doc["host"]["cpus"] == 8
    assert sum(doc["summary"].values()) == len(doc["findings"])
    first = doc["findings"][0]
    assert set(first) == {"check", "name", "severity", "scope", "subject", "message"}


def test_min_severity_filters_output_not_exit_code(capsys: pytest.CaptureFixture[str]) -> None:
    code = run(["--format", "json", "--min-severity", "high", "--fail-on", "medium"])
    doc = json.loads(capsys.readouterr().out)
    assert {f["severity"] for f in doc["findings"]} == {"high"}
    assert code == EXIT_FINDINGS


def test_fail_on_threshold() -> None:
    hv = sample_hypervisor()
    hv.raw_domains = hv.raw_domains[:1]  # only the well configured domain
    hv.raw_pools = []
    hv.raw_networks = []
    # web-good still has old snapshots (low) and infos.
    assert run(["--fail-on", "medium"], hv) == EXIT_OK
    assert run(["--fail-on", "low"], hv) == EXIT_FINDINGS
    assert run(["--fail-on", "low", "--ignore", "LV002"], hv) == EXIT_OK


def test_ignore_comma_separated(capsys: pytest.CaptureFixture[str]) -> None:
    run(["--format", "json", "--ignore", "LV020,cpu-mode", "--ignore", "LV001"])
    doc = json.loads(capsys.readouterr().out)
    checks = {f["check"] for f in doc["findings"]}
    assert not checks & {"LV020", "LV012", "LV001"}


def test_unknown_ignore_is_an_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["--ignore", "LV999"]) == EXIT_ERROR
    assert "unknown check" in capsys.readouterr().err


def test_connection_error(capsys: pytest.CaptureFixture[str]) -> None:
    def broken(uri: str | None) -> Hypervisor:
        raise RuntimeError(f"cannot connect to {uri}")

    code = main(["-c", "qemu+ssh://root@kvm.example.net/system"], connect=broken)
    assert code == EXIT_ERROR
    assert "cannot connect to qemu+ssh://root@kvm.example.net/system" in capsys.readouterr().err


def test_list_checks(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--list-checks"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "LV001" in out
    assert "LV020" in out
    assert "duplicate-mac" in out


def test_no_findings(capsys: pytest.CaptureFixture[str]) -> None:
    code = run([], FakeHypervisor())
    assert code == EXIT_OK
    assert "No findings." in capsys.readouterr().out


def test_threshold_arguments(capsys: pytest.CaptureFixture[str]) -> None:
    run(["--format", "json", "--pool-threshold", "95", "--vcpu-ratio", "1"])
    checks = {f["check"] for f in json.loads(capsys.readouterr().out)["findings"]}
    assert "LV016" not in checks
    assert "LV015" in checks


def test_invalid_threshold_rejected() -> None:
    with pytest.raises(SystemExit) as exc:
        run(["--pool-threshold", "0"])
    assert exc.value.code == 2


def test_backup_pattern(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    fresh = tmp_path / "web-good" / "2026-12-31.qcow2"
    fresh.parent.mkdir()
    fresh.write_text("x")
    os.utime(fresh, (NOW - 3600, NOW - 3600))
    stale = tmp_path / "db-bad" / "old.qcow2"
    stale.parent.mkdir()
    stale.write_text("x")
    os.utime(stale, (NOW - 30 * 86400, NOW - 30 * 86400))
    pattern = str(tmp_path / "{name}" / "*.qcow2")
    run(["--format", "json", "--backup-pattern", pattern])
    found = {
        f["subject"]: f["message"]
        for f in json.loads(capsys.readouterr().out)["findings"]
        if f["check"] == "LV018"
    }
    assert "web-good" not in found
    assert found["db-bad"] == "newest backup is 30 days old (limit 7)"
    assert found["bare"] == "no backup file matches the backup pattern"
