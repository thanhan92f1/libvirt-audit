"""Plain data models that every check operates on.

Nothing in this module talks to libvirt; the adapter and the XML parser fill
these dataclasses so that checks stay pure functions that are easy to test.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class OsFamily(str, Enum):
    """Guest operating system family as far as we can infer it."""

    LINUX = "linux"
    WINDOWS = "windows"
    BSD = "bsd"
    OTHER = "other"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class HostInfo:
    hostname: str
    memory_kib: int
    cpus: int


@dataclass(frozen=True)
class Disk:
    target: str
    device: str  # disk, cdrom, floppy, lun
    disk_type: str  # file, block, network, volume, dir
    bus: str
    driver_type: str  # raw, qcow2, ...
    cache: str  # "" when the hypervisor default is used
    discard: str  # "" when unset
    readonly: bool
    source: str  # path, network name or pool/volume
    source_pool: str = ""
    network_protocol: str = ""
    backing_depth: int = 0


@dataclass(frozen=True)
class Interface:
    mac: str
    model: str  # "" when unset
    iface_type: str  # network, bridge, direct, hostdev, user, ...
    source: str = ""


@dataclass(frozen=True)
class Graphics:
    gtype: str  # vnc, spice, ...
    listen_addresses: tuple[str, ...]
    # True/False when the XML was fetched with secure flags, None when the
    # connection could not see secrets (read-only connections never can).
    password: bool | None


@dataclass(frozen=True)
class Firmware:
    efi: bool
    secure_boot: bool
    loader: str = ""
    nvram: str = ""


@dataclass(frozen=True)
class Snapshot:
    name: str
    creation_time: int  # unix seconds, 0 when unknown
    external: bool
    state: str = ""


@dataclass
class Domain:
    name: str
    uuid: str
    active: bool
    autostart: bool
    memory_kib: int
    current_memory_kib: int
    vcpus: int
    cpu_mode: str  # "" when no <cpu> element (hypervisor default model)
    os_family: OsFamily
    firmware: Firmware
    balloon_model: str  # "" when absent, "none" when disabled
    has_guest_agent: bool
    disks: list[Disk] = field(default_factory=list)
    interfaces: list[Interface] = field(default_factory=list)
    graphics: list[Graphics] = field(default_factory=list)
    scsi_controller_models: list[str] = field(default_factory=list)
    snapshots: list[Snapshot] = field(default_factory=list)


@dataclass(frozen=True)
class Pool:
    name: str
    pool_type: str
    active: bool
    autostart: bool
    capacity: int  # bytes
    allocation: int  # bytes
    available: int  # bytes


@dataclass(frozen=True)
class Network:
    name: str
    active: bool
    autostart: bool


@dataclass
class Inventory:
    uri: str
    host: HostInfo
    domains: list[Domain] = field(default_factory=list)
    pools: list[Pool] = field(default_factory=list)
    networks: list[Network] = field(default_factory=list)
