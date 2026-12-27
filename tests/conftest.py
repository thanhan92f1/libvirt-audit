from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import pytest

from libvirt_audit.models import HostInfo, Network
from libvirt_audit.source import RawDomain, RawPool

FIXTURES = Path(__file__).parent / "fixtures"

# 2027-01-01T00:00:00Z, a fixed "now" so snapshot and backup ages are stable.
NOW = 1798761600.0


def load(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


@dataclass
class FakeHypervisor:
    uri: str = "test:///fake"
    host_info: HostInfo = field(
        default_factory=lambda: HostInfo(
            hostname="kvm1.example.net", memory_kib=32 * 1024**2, cpus=8
        )
    )
    raw_domains: list[RawDomain] = field(default_factory=list)
    raw_pools: list[RawPool] = field(default_factory=list)
    raw_networks: list[Network] = field(default_factory=list)

    def host(self) -> HostInfo:
        return self.host_info

    def domains(self) -> list[RawDomain]:
        return self.raw_domains

    def pools(self) -> list[RawPool]:
        return self.raw_pools

    def networks(self) -> list[Network]:
        return self.raw_networks


def sample_hypervisor() -> FakeHypervisor:
    gib = 1024**3
    return FakeHypervisor(
        raw_domains=[
            RawDomain(
                xml=load("linux_good.xml"),
                active=True,
                autostart=True,
                snapshot_xmls=(load("snapshot_internal.xml"), load("snapshot_external.xml")),
            ),
            RawDomain(xml=load("linux_bad.xml"), active=True, autostart=False),
            RawDomain(xml=load("windows.xml"), active=True, autostart=True, secure=True),
            RawDomain(xml=load("minimal.xml"), active=False, autostart=False),
        ],
        raw_pools=[
            RawPool(
                name="default",
                xml=load("pool_dir.xml"),
                active=True,
                autostart=True,
                capacity=100 * gib,
                allocation=90 * gib,
                available=10 * gib,
            ),
            RawPool(
                name="ceph",
                xml=load("pool_rbd.xml"),
                active=False,
                autostart=True,
                capacity=0,
                allocation=0,
                available=0,
            ),
        ],
        raw_networks=[
            Network(name="default", active=True, autostart=True),
            Network(name="isolated", active=False, autostart=True),
            Network(name="lab", active=False, autostart=False),
        ],
    )


@pytest.fixture
def hv() -> FakeHypervisor:
    return sample_hypervisor()
