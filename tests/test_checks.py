from __future__ import annotations

from dataclasses import replace

import pytest

from libvirt_audit.checks import CHECKS, Config, Finding, Severity, find_check, run_checks
from libvirt_audit.models import HostInfo, Inventory
from libvirt_audit.source import build_inventory

from .conftest import NOW, sample_hypervisor


def inventory() -> Inventory:
    return build_inventory(sample_hypervisor())


def findings(cfg: Config | None = None, inv: Inventory | None = None) -> list[Finding]:
    return run_checks(inv or inventory(), cfg or Config(now=NOW))


def ids_for(items: list[Finding], subject: str) -> set[str]:
    return {f.check_id for f in items if f.subject == subject}


def messages(items: list[Finding], check_id: str) -> list[str]:
    return [f"{f.subject}: {f.message}" for f in items if f.check_id == check_id]


def test_registry_is_complete_and_unique() -> None:
    ids = [c.check_id for c in CHECKS]
    names = [c.name for c in CHECKS]
    assert ids == sorted(ids)
    assert len(ids) == len(set(ids)) == 20
    assert len(names) == len(set(names))
    for c in CHECKS:
        assert c.title
        assert len(c.explanation) > 40


def test_find_check_by_id_or_name() -> None:
    assert find_check("lv005") is find_check("disk-cache-unsafe")
    assert find_check("nope") is None


def test_good_domain_has_only_snapshot_and_shared_mac_findings() -> None:
    assert ids_for(findings(), "web-good") == {"LV002", "LV003", "LV019"}


def test_bad_domain_findings() -> None:
    assert ids_for(findings(), "db-bad") == {
        "LV001",
        "LV004",
        "LV005",
        "LV006",
        "LV007",
        "LV008",
        "LV009",
        "LV010",
        "LV011",
        "LV012",
        "LV013",
        "LV019",
        "LV020",
    }


def test_windows_domain_skips_virtio_checks() -> None:
    assert ids_for(findings(), "win-app") == {"LV007", "LV020"}


def test_unknown_os_needs_assume_linux() -> None:
    base = ids_for(findings(), "bare")
    assert "LV008" not in base
    assert "LV009" not in base
    assumed = ids_for(findings(Config(now=NOW, assume_linux=True)), "bare")
    assert {"LV008", "LV009"} <= assumed


def test_inactive_domain_not_flagged_for_autostart() -> None:
    assert "LV001" not in ids_for(findings(), "bare")


def test_snapshot_messages() -> None:
    items = findings()
    old = messages(items, "LV002")
    assert any("before-upgrade" in m and "limit 30" in m for m in old)
    assert messages(items, "LV003") == ["web-good: external snapshots: overlay-1"]
    relaxed = findings(Config(now=NOW, snapshot_max_age_days=10000))
    assert messages(relaxed, "LV002") == []


def test_backing_chain_threshold() -> None:
    assert messages(findings(), "LV004") == [
        "db-bad: disk hda has a backing chain of depth 4 (limit 3)"
    ]
    assert messages(findings(Config(now=NOW, max_backing_depth=4)), "LV004") == []
    assert len(messages(findings(Config(now=NOW, max_backing_depth=0)), "LV004")) == 2


def test_disk_bus_messages() -> None:
    msgs = messages(findings(), "LV008")
    assert "db-bad: disk hda uses bus 'ide'" in msgs
    assert any("sdb is on a SCSI controller" in m for m in msgs)


def test_nic_messages() -> None:
    msgs = messages(findings(), "LV009")
    assert "db-bad: interface 52:54:00:bb:00:01 uses model 'e1000'" in msgs
    assert "db-bad: interface 52:54:00:aa:00:01 uses model 'unset'" in msgs


def test_discard_targets_thin_disks() -> None:
    msgs = messages(findings(), "LV007")
    assert any(m.startswith("db-bad: disk hda") for m in msgs)
    assert any(m.startswith("win-app: disk sda is thin (rbd)") for m in msgs)
    assert any(m.startswith("bare: disk sda is thin (pool ceph)") for m in msgs)
    assert not any("sdb" in m for m in msgs)  # raw block device is not thin


def test_graphics_severity_depends_on_password_knowledge() -> None:
    items = [f for f in findings() if f.check_id == "LV011"]
    by_subject = {f.subject: f for f in items}
    assert set(by_subject) == {"db-bad", "bare"}
    assert by_subject["db-bad"].severity is Severity.MEDIUM
    assert "cannot be verified" in by_subject["db-bad"].message

    hv = sample_hypervisor()
    hv.raw_domains[1] = replace(hv.raw_domains[1], secure=True)
    secure = [f for f in run_checks(build_inventory(hv), Config(now=NOW)) if f.check_id == "LV011"]
    db = next(f for f in secure if f.subject == "db-bad")
    assert db.severity is Severity.HIGH
    assert db.message == "vnc listens on 0.0.0.0 without a password"


def test_balloon_messages() -> None:
    assert messages(findings(), "LV013") == ["db-bad: memory balloon device is disabled"]
    inv = inventory()
    next(d for d in inv.domains if d.name == "db-bad").balloon_model = "virtio"
    assert messages(findings(inv=inv), "LV013") == ["db-bad: ballooned to 8.0 GiB of 16.0 GiB"]


def test_duplicate_mac() -> None:
    msgs = messages(findings(), "LV019")
    assert sorted(msgs) == [
        "db-bad: MAC 52:54:00:aa:00:01 also used by web-good",
        "web-good: MAC 52:54:00:aa:00:01 also used by db-bad",
    ]


def test_duplicate_mac_within_one_domain() -> None:
    inv = inventory()
    dom = next(d for d in inv.domains if d.name == "db-bad")
    dom.interfaces.append(dom.interfaces[0])
    msgs = messages(findings(inv=inv), "LV019")
    assert any("more than one interface" in m for m in msgs)


def test_firmware_messages() -> None:
    msgs = messages(findings(), "LV020")
    assert "db-bad: boots with legacy BIOS" in msgs
    assert (
        "win-app: UEFI without Secure Boot (NVRAM /var/lib/libvirt/qemu/nvram/win-app_VARS.fd)"
        in msgs
    )


def test_memory_overcommit() -> None:
    # Running: 4 + 16 + 8 GiB = 28 GiB on a 32 GiB host -> fine at ratio 1.0.
    assert messages(findings(), "LV014") == []
    inv = inventory()
    inv.host = HostInfo(hostname="small.example.net", memory_kib=16 * 1024**2, cpus=8)
    msgs = messages(findings(inv=inv), "LV014")
    assert msgs == [
        "small.example.net: running domains may use 28.0 GiB of 16.0 GiB host RAM "
        "(ratio 1.75, limit 1.00)"
    ]
    assert messages(findings(Config(now=NOW, memory_overcommit_ratio=2.0), inv), "LV014") == []


def test_memory_overcommit_unknown_host_memory() -> None:
    inv = inventory()
    inv.host = HostInfo(hostname="", memory_kib=0, cpus=0)
    items = findings(inv=inv)
    assert messages(items, "LV014") == []
    assert messages(items, "LV015") == []


def test_vcpu_overcommit() -> None:
    # Running vCPUs: 2 + 6 + 4 = 12 on 8 CPUs.
    assert messages(findings(), "LV015") == []
    msgs = messages(findings(Config(now=NOW, vcpu_overcommit_ratio=1.0)), "LV015")
    assert msgs == ["kvm1.example.net: 12 vCPUs on 8 host CPUs (ratio 1.50, limit 1.00)"]
    inv = inventory()
    inv.host = HostInfo(hostname="tiny.example.net", memory_kib=64 * 1024**2, cpus=4)
    msgs = messages(findings(inv=inv), "LV015")
    assert "db-bad: 6 vCPUs but the host has only 4 CPUs" in msgs


def test_pool_near_full() -> None:
    items = [f for f in findings() if f.check_id == "LV016"]
    assert len(items) == 1
    assert items[0].subject == "default"
    assert items[0].severity is Severity.MEDIUM
    assert items[0].message.startswith("90.0% used (10.0 GiB free")
    hv = sample_hypervisor()
    hv.raw_pools[0] = replace(hv.raw_pools[0], allocation=97 * 1024**3, available=3 * 1024**3)
    full = [f for f in run_checks(build_inventory(hv), Config(now=NOW)) if f.check_id == "LV016"]
    assert full[0].severity is Severity.HIGH
    assert messages(findings(Config(now=NOW, pool_full_percent=91)), "LV016") == []


def test_autostart_inactive() -> None:
    assert sorted(messages(findings(), "LV017")) == [
        "ceph: autostart is enabled but the pool is inactive",
        "isolated: autostart is enabled but the network is inactive",
    ]


def test_backup_check_only_with_pattern() -> None:
    assert messages(findings(), "LV018") == []
    cfg = Config(
        now=NOW,
        backup_pattern="/srv/backup/{name}/*.qcow2",
        backup_times={"web-good": NOW - 3600, "db-bad": NOW - 10 * 86400},
    )
    assert sorted(messages(findings(cfg), "LV018")) == [
        "bare: no backup file matches the backup pattern",
        "db-bad: newest backup is 10 days old (limit 7)",
        "win-app: no backup file matches the backup pattern",
    ]


def test_ignore_by_id_and_name() -> None:
    items = run_checks(inventory(), Config(now=NOW), ignore=["LV020", "cpu-mode"])
    ids = {f.check_id for f in items}
    assert "LV020" not in ids
    assert "LV012" not in ids
    assert "LV005" in ids


def test_ordering_host_first_then_grouped() -> None:
    inv = inventory()
    inv.host = HostInfo(hostname="small.example.net", memory_kib=1024**2, cpus=1)
    items = findings(inv=inv)
    assert items[0].scope == "host"
    keys = [(f.scope, f.subject) for f in items]
    # every (scope, subject) group is contiguous
    seen: list[tuple[str, str]] = []
    for k in keys:
        if not seen or seen[-1] != k:
            assert k not in seen
            seen.append(k)


@pytest.mark.parametrize("label", ["info", "LOW", " medium ", "High"])
def test_severity_parse(label: str) -> None:
    assert Severity.parse(label).label == label.strip().lower()


def test_severity_parse_error() -> None:
    with pytest.raises(ValueError, match="unknown severity"):
        Severity.parse("urgent")


def test_finding_to_dict() -> None:
    f = findings()[0]
    d = f.to_dict()
    assert set(d) == {"check", "name", "severity", "scope", "subject", "message"}
