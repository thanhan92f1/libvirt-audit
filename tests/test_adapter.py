"""Exercise the adapter against a stand-in for the libvirt module."""

from __future__ import annotations

import sys
from types import ModuleType
from typing import Any, cast

import pytest

from libvirt_audit.adapter import AdapterError, LibvirtHypervisor
from libvirt_audit.source import build_inventory

from .conftest import load


class FakeError(Exception):
    pass


class FakeSnapshot:
    def __init__(self, xml: str, broken: bool = False) -> None:
        self.xml = xml
        self.broken = broken

    def getXMLDesc(self, flags: int) -> str:
        if self.broken:
            raise FakeError("gone")
        return self.xml


class FakeDomain:
    def __init__(
        self, xml: str, active: bool, autostart: bool | None, snaps: list[FakeSnapshot]
    ) -> None:
        self.xml = xml
        self.active = active
        self.auto = autostart
        self.snaps = snaps
        self.flags_seen: list[int] = []

    def XMLDesc(self, flags: int) -> str:
        self.flags_seen.append(flags)
        if flags & FakeLibvirt.VIR_DOMAIN_XML_SECURE:
            raise FakeError("read-only connection")
        return self.xml

    def isActive(self) -> int:
        return int(self.active)

    def autostart(self) -> int:
        if self.auto is None:
            raise FakeError("unsupported")
        return int(self.auto)

    def listAllSnapshots(self, flags: int) -> list[FakeSnapshot]:
        if not self.snaps:
            raise FakeError("snapshots unsupported")
        return self.snaps


class FakePool:
    def __init__(self, name: str, xml: str, active: bool) -> None:
        self._name = name
        self.xml = xml
        self.active = active

    def name(self) -> str:
        return self._name

    def isActive(self) -> int:
        return int(self.active)

    def info(self) -> list[int]:
        return [2, 100, 90, 10]

    def XMLDesc(self, flags: int) -> str:
        return self.xml

    def autostart(self) -> int:
        return 1


class FakeNetwork:
    def name(self) -> str:
        return "default"

    def isActive(self) -> int:
        return 0

    def autostart(self) -> int:
        return 1


class FakeConn:
    def __init__(self) -> None:
        self.closed = False
        self.doms = [
            FakeDomain(
                load("linux_good.xml"),
                True,
                True,
                [FakeSnapshot(load("snapshot_internal.xml")), FakeSnapshot("", broken=True)],
            ),
            FakeDomain(load("minimal.xml"), False, None, []),
        ]

    def getURI(self) -> str:
        return "test:///default"

    def getInfo(self) -> list[Any]:
        return ["x86_64", 8192, 4, 2400, 1, 1, 4, 1]

    def getHostname(self) -> str:
        raise FakeError("no hostname")

    def listAllDomains(self, flags: int) -> list[FakeDomain]:
        return self.doms

    def listAllStoragePools(self, flags: int) -> list[FakePool]:
        return [
            FakePool("default", load("pool_dir.xml"), True),
            FakePool("ceph", load("pool_rbd.xml"), False),
        ]

    def listAllNetworks(self, flags: int) -> list[FakeNetwork]:
        return [FakeNetwork()]

    def close(self) -> None:
        self.closed = True


class FakeLibvirt:
    VIR_DOMAIN_XML_SECURE = 1
    libvirtError = FakeError

    def __init__(self) -> None:
        self.conn = FakeConn()
        self.uris: list[str | None] = []
        self.fail = False

    def registerErrorHandler(self, handler: Any, ctx: Any) -> None:
        handler(None, None)  # must be a harmless no-op

    def openReadOnly(self, uri: str | None) -> FakeConn:
        self.uris.append(uri)
        if self.fail:
            raise FakeError("connection refused")
        return self.conn


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeLibvirt:
    mod = FakeLibvirt()
    monkeypatch.setitem(sys.modules, "libvirt", cast(ModuleType, mod))
    return mod


def test_adapter_reads_everything(fake: FakeLibvirt) -> None:
    hv = LibvirtHypervisor("test:///default")
    assert fake.uris == ["test:///default"]
    assert hv.uri == "test:///default"
    host = hv.host()
    assert host.memory_kib == 8192 * 1024
    assert host.cpus == 4
    assert host.hostname == ""

    domains = hv.domains()
    assert [d.active for d in domains] == [True, False]
    assert [d.autostart for d in domains] == [True, False]
    assert not domains[0].secure  # SECURE flag refused, fell back to plain XML
    assert fake.conn.doms[0].flags_seen == [1, 0]
    assert len(domains[0].snapshot_xmls) == 1  # the broken snapshot is skipped
    assert domains[1].snapshot_xmls == ()

    pools = hv.pools()
    assert [(p.name, p.capacity, p.allocation, p.available) for p in pools] == [
        ("default", 100, 90, 10),
        ("ceph", 0, 0, 0),
    ]
    nets = hv.networks()
    assert nets[0].name == "default"
    assert nets[0].autostart
    assert not nets[0].active

    inv = build_inventory(hv)
    assert [d.name for d in inv.domains] == ["bare", "web-good"]
    assert inv.pools[1].pool_type == "dir"

    hv.close()
    assert fake.conn.closed


def test_adapter_connection_failure(fake: FakeLibvirt) -> None:
    fake.fail = True
    with pytest.raises(AdapterError, match="cannot connect to default URI"):
        LibvirtHypervisor(None)
