"""The boundary between libvirt and the rest of the tool.

:class:`Hypervisor` is a tiny protocol that returns raw XML documents and a
few flags. The real implementation lives in :mod:`libvirt_audit.adapter`;
tests use an in-memory fake. :func:`build_inventory` turns whatever the
protocol returns into parsed models.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from .models import HostInfo, Inventory, Network, Pool
from .parse import parse_domain, parse_pool_type, parse_snapshot


@dataclass(frozen=True)
class RawDomain:
    xml: str
    active: bool
    autostart: bool
    # True when the XML was fetched with VIR_DOMAIN_XML_SECURE.
    secure: bool = False
    snapshot_xmls: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class RawPool:
    name: str
    xml: str
    active: bool
    autostart: bool
    capacity: int
    allocation: int
    available: int


class Hypervisor(Protocol):
    """Read-only view of one libvirt connection."""

    @property
    def uri(self) -> str: ...

    def host(self) -> HostInfo: ...

    def domains(self) -> list[RawDomain]: ...

    def pools(self) -> list[RawPool]: ...

    def networks(self) -> list[Network]: ...


def build_inventory(hv: Hypervisor) -> Inventory:
    domains = []
    for raw in hv.domains():
        snapshots = [parse_snapshot(x) for x in raw.snapshot_xmls]
        domains.append(
            parse_domain(
                raw.xml,
                active=raw.active,
                autostart=raw.autostart,
                secure=raw.secure,
                snapshots=snapshots,
            )
        )
    pools = [
        Pool(
            name=p.name,
            pool_type=parse_pool_type(p.xml),
            active=p.active,
            autostart=p.autostart,
            capacity=p.capacity,
            allocation=p.allocation,
            available=p.available,
        )
        for p in hv.pools()
    ]
    return Inventory(
        uri=hv.uri,
        host=hv.host(),
        domains=sorted(domains, key=lambda d: d.name),
        pools=sorted(pools, key=lambda p: p.name),
        networks=sorted(hv.networks(), key=lambda n: n.name),
    )
