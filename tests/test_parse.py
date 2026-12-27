from __future__ import annotations

import pytest

from libvirt_audit.models import OsFamily
from libvirt_audit.parse import ParseError, parse_domain, parse_pool_type, parse_snapshot, to_bytes

from .conftest import load


def test_parse_good_domain() -> None:
    dom = parse_domain(load("linux_good.xml"), active=True, autostart=True)
    assert dom.name == "web-good"
    assert dom.uuid.startswith("8c2a0d6e")
    assert dom.memory_kib == 4194304
    assert dom.current_memory_kib == 4194304
    assert dom.vcpus == 2
    assert dom.cpu_mode == "host-passthrough"
    assert dom.os_family is OsFamily.LINUX
    assert dom.has_guest_agent
    assert dom.balloon_model == "virtio"
    assert dom.firmware.efi
    assert dom.firmware.secure_boot
    assert dom.firmware.nvram.endswith("web-good_VARS.fd")
    assert [d.target for d in dom.disks] == ["vda", "sda"]
    vda, cdrom = dom.disks
    assert (vda.bus, vda.driver_type) == ("virtio", "qcow2")
    assert (vda.cache, vda.discard) == ("none", "unmap")
    assert vda.backing_depth == 1
    assert cdrom.device == "cdrom"
    assert cdrom.readonly
    assert dom.interfaces[0].mac == "52:54:00:aa:00:01"  # normalised to lower case
    assert dom.interfaces[0].model == "virtio"
    assert dom.interfaces[0].source == "default"
    gfx = dom.graphics[0]
    assert gfx.gtype == "vnc"
    assert gfx.listen_addresses == ("127.0.0.1",)
    assert gfx.password is None


def test_parse_bad_domain_units_and_chain() -> None:
    dom = parse_domain(load("linux_bad.xml"), active=True, autostart=False)
    assert dom.memory_kib == 16 * 1024 * 1024
    assert dom.current_memory_kib == 8 * 1024 * 1024
    assert dom.vcpus == 6  # current= wins over the maximum
    assert dom.cpu_mode == ""
    assert not dom.firmware.efi
    assert not dom.has_guest_agent
    assert dom.balloon_model == "none"
    assert dom.disks[0].backing_depth == 4
    assert dom.disks[1].disk_type == "block"
    assert dom.disks[1].source == "/dev/vg0/db-bad-data"
    assert dom.scsi_controller_models == ["lsilogic"]
    assert dom.interfaces[1].model == ""
    assert dom.graphics[0].listen_addresses == ("0.0.0.0",)


def test_parse_windows_domain() -> None:
    dom = parse_domain(load("windows.xml"), active=True, autostart=True, secure=True)
    assert dom.os_family is OsFamily.WINDOWS
    assert dom.memory_kib == 8192 * 1024
    assert dom.current_memory_kib == dom.memory_kib  # missing currentMemory
    assert dom.firmware.efi
    assert not dom.firmware.secure_boot
    disk = dom.disks[0]
    assert disk.disk_type == "network"
    assert disk.network_protocol == "rbd"
    assert disk.source == "vms/win-app-disk0"
    gfx = dom.graphics[0]
    assert gfx.listen_addresses == ("::",)
    assert gfx.password is True


def test_secure_xml_without_passwd_means_no_password() -> None:
    dom = parse_domain(load("linux_bad.xml"), active=True, autostart=False, secure=True)
    assert dom.graphics[0].password is False


def test_parse_minimal_domain() -> None:
    dom = parse_domain(load("minimal.xml"), active=False, autostart=False)
    assert dom.os_family is OsFamily.UNKNOWN
    assert dom.vcpus == 0
    assert dom.memory_kib == 1048576  # no unit means KiB
    disk = dom.disks[0]
    assert disk.source_pool == "ceph"
    assert disk.source == "ceph/bare-root"


@pytest.mark.parametrize(
    ("os_id", "family"),
    [
        ("http://microsoft.com/win/2k22", OsFamily.WINDOWS),
        ("http://freebsd.org/freebsd/14.0", OsFamily.BSD),
        ("http://oracle.com/solaris/11", OsFamily.OTHER),
        ("http://almalinux.org/almalinux/9", OsFamily.LINUX),
    ],
)
def test_os_family_from_libosinfo(os_id: str, family: OsFamily) -> None:
    xml = f"""<domain><name>x</name><metadata>
      <libosinfo:libosinfo xmlns:libosinfo="http://libosinfo.org/xmlns/libvirt/domain/1.0">
        <libosinfo:os id="{os_id}"/></libosinfo:libosinfo></metadata></domain>"""
    assert parse_domain(xml, active=False, autostart=False).os_family is family


def test_hyperv_features_imply_windows() -> None:
    xml = "<domain><name>x</name><features><hyperv/></features></domain>"
    assert parse_domain(xml, active=False, autostart=False).os_family is OsFamily.WINDOWS


def test_secure_boot_feature_disabled_overrides_loader() -> None:
    xml = """<domain><name>x</name><os firmware='efi'>
      <firmware><feature enabled='no' name='secure-boot'/></firmware>
      <loader secure='yes' type='pflash'>/x.fd</loader></os></domain>"""
    fw = parse_domain(xml, active=False, autostart=False).firmware
    assert fw.efi
    assert not fw.secure_boot


def test_parse_errors() -> None:
    with pytest.raises(ParseError):
        parse_domain("<domain>", active=False, autostart=False)
    with pytest.raises(ParseError):
        parse_domain("<pool/>", active=False, autostart=False)


def test_parse_snapshots() -> None:
    internal = parse_snapshot(load("snapshot_internal.xml"))
    assert internal.name == "before-upgrade"
    assert internal.creation_time == 1700000000
    assert not internal.external
    assert internal.state == "running"
    external = parse_snapshot(load("snapshot_external.xml"))
    assert external.external
    memory_only = parse_snapshot(
        "<domainsnapshot><name>m</name><memory snapshot='external' file='/m'/></domainsnapshot>"
    )
    assert memory_only.external
    assert memory_only.creation_time == 0


def test_pool_type() -> None:
    assert parse_pool_type(load("pool_dir.xml")) == "dir"
    assert parse_pool_type(load("pool_rbd.xml")) == "rbd"


@pytest.mark.parametrize(
    ("value", "unit", "expected"),
    [
        ("1", "KiB", 1024),
        ("2", "G", 2 * 1024**3),
        ("1", "GB", 10**9),
        ("5", None, 5),
        ("x", "KiB", 0),
        ("1", "parsec", 0),
        (None, "KiB", 0),
    ],
)
def test_to_bytes(value: str | None, unit: str | None, expected: int) -> None:
    assert to_bytes(value, unit) == expected
