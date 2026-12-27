"""Thin read-only adapter over libvirt-python.

This is the only module that imports :mod:`libvirt`. Every value coming out of
the bindings is converted to a plain Python type right here, so the rest of
the code base stays fully typed.
"""

from __future__ import annotations

from typing import Any

from .models import HostInfo, Network
from .source import RawDomain, RawPool


class AdapterError(RuntimeError):
    """Raised when libvirt is unavailable or a connection fails."""


def _import_libvirt() -> Any:
    try:
        import libvirt
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise AdapterError(
            "the 'libvirt' Python module is not installed; install the "
            "distribution package (python3-libvirt) or 'pip install libvirt-python'"
        ) from exc
    # Keep libvirt from printing errors to stderr on its own; we report them.
    libvirt.registerErrorHandler(lambda _ctx, _err: None, None)
    return libvirt


class LibvirtHypervisor:
    """Implements :class:`libvirt_audit.source.Hypervisor` with a read-only connection."""

    def __init__(self, uri: str | None) -> None:
        self._lv = _import_libvirt()
        try:
            self._conn = self._lv.openReadOnly(uri)
        except self._lv.libvirtError as exc:
            raise AdapterError(f"cannot connect to {uri or 'default URI'}: {exc}") from exc
        if self._conn is None:  # pragma: no cover - very old bindings
            raise AdapterError(f"cannot connect to {uri or 'default URI'}")
        self._uri = str(self._conn.getURI())

    @property
    def uri(self) -> str:
        return self._uri

    def close(self) -> None:
        self._conn.close()

    def host(self) -> HostInfo:
        info = self._conn.getInfo()
        try:
            hostname = str(self._conn.getHostname())
        except self._lv.libvirtError:
            hostname = ""
        # getInfo() reports memory in MiB.
        return HostInfo(hostname=hostname, memory_kib=int(info[1]) * 1024, cpus=int(info[2]))

    def _domain_xml(self, dom: Any) -> tuple[str, bool]:
        try:
            return str(dom.XMLDesc(self._lv.VIR_DOMAIN_XML_SECURE)), True
        except self._lv.libvirtError:
            # Read-only connections are not allowed to see secrets.
            return str(dom.XMLDesc(0)), False

    def _snapshots(self, dom: Any) -> tuple[str, ...]:
        try:
            snaps = dom.listAllSnapshots(0)
        except self._lv.libvirtError:
            return ()
        out = []
        for snap in snaps:
            try:
                out.append(str(snap.getXMLDesc(0)))
            except self._lv.libvirtError:
                continue
        return tuple(out)

    def domains(self) -> list[RawDomain]:
        result = []
        for dom in self._conn.listAllDomains(0):
            xml, secure = self._domain_xml(dom)
            try:
                autostart = bool(dom.autostart())
            except self._lv.libvirtError:
                autostart = False
            result.append(
                RawDomain(
                    xml=xml,
                    active=bool(dom.isActive()),
                    autostart=autostart,
                    secure=secure,
                    snapshot_xmls=self._snapshots(dom),
                )
            )
        return result

    def pools(self) -> list[RawPool]:
        result = []
        for pool in self._conn.listAllStoragePools(0):
            active = bool(pool.isActive())
            capacity = allocation = available = 0
            if active:
                _state, capacity, allocation, available = (int(v) for v in pool.info())
            result.append(
                RawPool(
                    name=str(pool.name()),
                    xml=str(pool.XMLDesc(0)),
                    active=active,
                    autostart=bool(pool.autostart()),
                    capacity=capacity,
                    allocation=allocation,
                    available=available,
                )
            )
        return result

    def networks(self) -> list[Network]:
        return [
            Network(name=str(n.name()), active=bool(n.isActive()), autostart=bool(n.autostart()))
            for n in self._conn.listAllNetworks(0)
        ]
