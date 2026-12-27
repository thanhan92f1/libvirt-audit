"""Turn libvirt XML documents into :mod:`libvirt_audit.models` objects."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from .models import Disk, Domain, Firmware, Graphics, Interface, OsFamily, Snapshot

LIBOSINFO_NS = "http://libosinfo.org/xmlns/libvirt/domain/1.0"

_UNIT_FACTORS: dict[str, int] = {
    "b": 1,
    "bytes": 1,
    "kb": 1000,
    "k": 1024,
    "kib": 1024,
    "mb": 1000**2,
    "m": 1024**2,
    "mib": 1024**2,
    "gb": 1000**3,
    "g": 1024**3,
    "gib": 1024**3,
    "tb": 1000**4,
    "t": 1024**4,
    "tib": 1024**4,
}

_WINDOWS_MARKERS = ("microsoft.com",)
_BSD_MARKERS = ("freebsd", "openbsd", "netbsd", "dragonfly")
_OTHER_MARKERS = ("solaris", "illumos", "haiku", "freedos", "reactos", "apple.com")


class ParseError(ValueError):
    """Raised when an XML document cannot be parsed."""


def _root(xml: str, expected: str) -> ET.Element:
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise ParseError(f"invalid {expected} XML: {exc}") from exc
    if root.tag != expected:
        raise ParseError(f"expected <{expected}> root element, got <{root.tag}>")
    return root


def to_bytes(value: str | None, unit: str | None, default_unit: str = "bytes") -> int:
    """Convert a libvirt scaled integer to bytes; unknown values give 0."""
    if value is None:
        return 0
    try:
        number = int(value.strip())
    except ValueError:
        return 0
    factor = _UNIT_FACTORS.get((unit or default_unit).strip().lower())
    if factor is None:
        return 0
    return number * factor


def _memory_kib(elem: ET.Element | None) -> int:
    if elem is None:
        return 0
    return to_bytes(elem.text, elem.get("unit"), default_unit="KiB") // 1024


def _int(text: str | None, default: int = 0) -> int:
    if text is None:
        return default
    try:
        return int(text.strip())
    except ValueError:
        return default


def _yes(value: str | None) -> bool:
    return (value or "").strip().lower() in ("yes", "on", "true", "1")


def guess_os_family(root: ET.Element) -> OsFamily:
    """Infer the guest OS family from libosinfo metadata and Hyper-V hints."""
    os_elem = root.find(f"./metadata/{{{LIBOSINFO_NS}}}libosinfo/{{{LIBOSINFO_NS}}}os")
    os_id = (os_elem.get("id", "") if os_elem is not None else "").lower()
    if os_id:
        if any(marker in os_id for marker in _WINDOWS_MARKERS):
            return OsFamily.WINDOWS
        if any(marker in os_id for marker in _BSD_MARKERS):
            return OsFamily.BSD
        if any(marker in os_id for marker in _OTHER_MARKERS):
            return OsFamily.OTHER
        return OsFamily.LINUX
    if root.find("./features/hyperv") is not None:
        return OsFamily.WINDOWS
    return OsFamily.UNKNOWN


def _backing_depth(disk: ET.Element) -> int:
    depth = 0
    node = disk.find("backingStore")
    while node is not None and (node.get("type") or node.find("source") is not None):
        depth += 1
        node = node.find("backingStore")
    return depth


def _parse_disk(elem: ET.Element) -> Disk:
    driver = elem.find("driver")
    target = elem.find("target")
    source = elem.find("source")
    disk_type = elem.get("type", "file")
    src = ""
    pool = ""
    protocol = ""
    if source is not None:
        if disk_type == "volume":
            pool = source.get("pool", "")
            src = f"{pool}/{source.get('volume', '')}"
        elif disk_type == "network":
            protocol = source.get("protocol", "")
            src = source.get("name", "")
        else:
            src = source.get("file") or source.get("dev") or source.get("dir") or ""
    return Disk(
        target=target.get("dev", "") if target is not None else "",
        device=elem.get("device", "disk"),
        disk_type=disk_type,
        bus=target.get("bus", "") if target is not None else "",
        driver_type=driver.get("type", "") if driver is not None else "",
        cache=driver.get("cache", "") if driver is not None else "",
        discard=driver.get("discard", "") if driver is not None else "",
        readonly=elem.find("readonly") is not None,
        source=src,
        source_pool=pool,
        network_protocol=protocol,
        backing_depth=_backing_depth(elem),
    )


def _parse_interface(elem: ET.Element) -> Interface:
    mac = elem.find("mac")
    model = elem.find("model")
    source = elem.find("source")
    src = ""
    if source is not None:
        src = source.get("network") or source.get("bridge") or source.get("dev") or ""
    return Interface(
        mac=(mac.get("address", "") if mac is not None else "").lower(),
        model=model.get("type", "") if model is not None else "",
        iface_type=elem.get("type", ""),
        source=src,
    )


def _parse_graphics(elem: ET.Element, secure: bool) -> Graphics:
    addresses: list[str] = []
    attr = elem.get("listen")
    if attr is not None:
        addresses.append(attr)
    for listen in elem.findall("listen"):
        address = listen.get("address")
        if address is not None and address not in addresses:
            addresses.append(address)
    password: bool | None
    if elem.get("passwd") is not None:
        password = True
    elif secure:
        password = False
    else:
        password = None
    return Graphics(
        gtype=elem.get("type", ""), listen_addresses=tuple(addresses), password=password
    )


def _parse_firmware(root: ET.Element) -> Firmware:
    os_elem = root.find("os")
    if os_elem is None:
        return Firmware(efi=False, secure_boot=False)
    loader = os_elem.find("loader")
    nvram = os_elem.find("nvram")
    efi = (
        os_elem.get("firmware", "") == "efi"
        or (loader is not None and loader.get("type", "") == "pflash")
        or nvram is not None
    )
    secure = loader is not None and _yes(loader.get("secure"))
    for feature in os_elem.findall("firmware/feature"):
        if feature.get("name") == "secure-boot":
            secure = _yes(feature.get("enabled"))
    nvram_path = ""
    if nvram is not None:
        nvram_path = (nvram.text or "").strip() or nvram.get("template", "")
    return Firmware(
        efi=efi,
        secure_boot=efi and secure,
        loader=(loader.text or "").strip() if loader is not None else "",
        nvram=nvram_path,
    )


def _has_guest_agent(devices: ET.Element) -> bool:
    return any(
        target is not None
        and target.get("type") == "virtio"
        and target.get("name") == "org.qemu.guest_agent.0"
        for target in (channel.find("target") for channel in devices.findall("channel"))
    )


def parse_domain(
    xml: str,
    *,
    active: bool,
    autostart: bool,
    secure: bool = False,
    snapshots: list[Snapshot] | None = None,
) -> Domain:
    """Parse a ``<domain>`` document (as returned by ``virDomainGetXMLDesc``)."""
    root = _root(xml, "domain")
    devices = root.find("devices")
    if devices is None:
        devices = ET.Element("devices")
    vcpu_elem = root.find("vcpu")
    vcpus = 0
    if vcpu_elem is not None:
        vcpus = _int(vcpu_elem.get("current"), _int(vcpu_elem.text, 0))
    cpu = root.find("cpu")
    balloon = devices.find("memballoon")
    memory = _memory_kib(root.find("memory"))
    current = _memory_kib(root.find("currentMemory")) or memory
    return Domain(
        name=(root.findtext("name") or "").strip(),
        uuid=(root.findtext("uuid") or "").strip(),
        active=active,
        autostart=autostart,
        memory_kib=memory,
        current_memory_kib=current,
        vcpus=vcpus,
        cpu_mode=cpu.get("mode", "custom") if cpu is not None else "",
        os_family=guess_os_family(root),
        firmware=_parse_firmware(root),
        balloon_model=balloon.get("model", "") if balloon is not None else "",
        has_guest_agent=_has_guest_agent(devices),
        disks=[_parse_disk(d) for d in devices.findall("disk")],
        interfaces=[_parse_interface(i) for i in devices.findall("interface")],
        graphics=[_parse_graphics(g, secure) for g in devices.findall("graphics")],
        scsi_controller_models=[
            c.get("model", "") for c in devices.findall("controller") if c.get("type") == "scsi"
        ],
        snapshots=list(snapshots or []),
    )


def parse_snapshot(xml: str) -> Snapshot:
    root = _root(xml, "domainsnapshot")
    memory = root.find("memory")
    external = memory is not None and memory.get("snapshot") == "external"
    for disk in root.findall("disks/disk"):
        if disk.get("snapshot") == "external":
            external = True
    return Snapshot(
        name=(root.findtext("name") or "").strip(),
        creation_time=_int(root.findtext("creationTime"), 0),
        external=external,
        state=(root.findtext("state") or "").strip(),
    )


def parse_pool_type(xml: str) -> str:
    return _root(xml, "pool").get("type", "")
