"""Audit checks: pure functions from an :class:`Inventory` to findings."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from enum import IntEnum

from .models import Disk, Domain, Inventory, OsFamily


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError:
            raise ValueError(f"unknown severity {value!r}") from None


@dataclass(frozen=True)
class Finding:
    check_id: str
    check_name: str
    severity: Severity
    scope: str  # host, domain, pool, network
    subject: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "check": self.check_id,
            "name": self.check_name,
            "severity": self.severity.label,
            "scope": self.scope,
            "subject": self.subject,
            "message": self.message,
        }


@dataclass
class Config:
    """Thresholds and external facts the checks need.

    ``now`` and ``backup_times`` are injected so that checks never read the
    clock or the file system themselves.
    """

    now: float
    snapshot_max_age_days: int = 30
    max_backing_depth: int = 3
    memory_overcommit_ratio: float = 1.0
    vcpu_overcommit_ratio: float = 4.0
    pool_full_percent: float = 85.0
    assume_linux: bool = False
    backup_pattern: str = ""
    backup_max_age_days: int = 7
    # Latest backup mtime per domain name, None when nothing matched.
    backup_times: dict[str, float | None] = field(default_factory=dict)


CheckFunc = Callable[["Check", Inventory, Config], Iterator[Finding]]


@dataclass(frozen=True)
class Check:
    check_id: str
    name: str
    severity: Severity
    title: str
    explanation: str
    func: CheckFunc

    def finding(
        self, scope: str, subject: str, message: str, severity: Severity | None = None
    ) -> Finding:
        return Finding(
            check_id=self.check_id,
            check_name=self.name,
            severity=self.severity if severity is None else severity,
            scope=scope,
            subject=subject,
            message=message,
        )

    def run(self, inv: Inventory, cfg: Config) -> Iterator[Finding]:
        return self.func(self, inv, cfg)


CHECKS: list[Check] = []


def check(
    check_id: str, name: str, severity: Severity, title: str, explanation: str
) -> Callable[[CheckFunc], CheckFunc]:
    def register(func: CheckFunc) -> CheckFunc:
        CHECKS.append(Check(check_id, name, severity, title, explanation, func))
        return func

    return register


def _gib(kib: int) -> str:
    return f"{kib / 1024 / 1024:.1f} GiB"


def _linux_like(dom: Domain, cfg: Config) -> bool:
    return dom.os_family is OsFamily.LINUX or (
        cfg.assume_linux and dom.os_family is OsFamily.UNKNOWN
    )


def _real_disks(dom: Domain) -> Iterable[Disk]:
    return (d for d in dom.disks if d.device in ("disk", "lun"))


# ---------------------------------------------------------------- domain checks


@check(
    "LV001",
    "domain-autostart",
    Severity.INFO,
    "Running domain is not set to autostart",
    "The domain is running now but will stay off after the host reboots. "
    "That is fine for test machines; production guests usually want "
    "'virsh autostart <domain>'.",
)
def _autostart(c: Check, inv: Inventory, cfg: Config) -> Iterator[Finding]:
    for dom in inv.domains:
        if dom.active and not dom.autostart:
            yield c.finding("domain", dom.name, "running but autostart is disabled")


@check(
    "LV002",
    "snapshot-old",
    Severity.LOW,
    "Old snapshots",
    "Snapshots are not backups. Old internal snapshots keep qcow2 images growing; "
    "old external snapshots leave long backing chains that slow down I/O.",
)
def _old_snapshots(c: Check, inv: Inventory, cfg: Config) -> Iterator[Finding]:
    limit = cfg.snapshot_max_age_days * 86400
    for dom in inv.domains:
        for snap in dom.snapshots:
            if snap.creation_time <= 0:
                continue
            age = cfg.now - snap.creation_time
            if age > limit:
                yield c.finding(
                    "domain",
                    dom.name,
                    f"snapshot '{snap.name}' is {int(age // 86400)} days old "
                    f"(limit {cfg.snapshot_max_age_days})",
                )


@check(
    "LV003",
    "snapshot-external",
    Severity.INFO,
    "External snapshots present",
    "External snapshots create overlay files. Reverting and deleting them needs "
    "a recent libvirt and care; forgotten overlays build up backing chains.",
)
def _external_snapshots(c: Check, inv: Inventory, cfg: Config) -> Iterator[Finding]:
    for dom in inv.domains:
        names = [s.name for s in dom.snapshots if s.external]
        if names:
            yield c.finding("domain", dom.name, "external snapshots: " + ", ".join(sorted(names)))


@check(
    "LV004",
    "backing-chain-depth",
    Severity.MEDIUM,
    "Deep backing-file chain",
    "Every layer in a qcow2 backing chain adds a lookup on reads and another "
    "file that must stay intact. Commit or pull the chain (virsh blockcommit/"
    "blockpull) to flatten it.",
)
def _backing_depth(c: Check, inv: Inventory, cfg: Config) -> Iterator[Finding]:
    for dom in inv.domains:
        for disk in dom.disks:
            if disk.backing_depth > cfg.max_backing_depth:
                yield c.finding(
                    "domain",
                    dom.name,
                    f"disk {disk.target} has a backing chain of depth {disk.backing_depth} "
                    f"(limit {cfg.max_backing_depth})",
                )


@check(
    "LV005",
    "disk-cache-unsafe",
    Severity.HIGH,
    "Disk uses cache='unsafe'",
    "cache='unsafe' ignores flush requests from the guest. A host crash or power "
    "loss can corrupt the guest file system. Only use it for throw-away guests.",
)
def _cache_unsafe(c: Check, inv: Inventory, cfg: Config) -> Iterator[Finding]:
    for dom in inv.domains:
        for disk in _real_disks(dom):
            if disk.cache == "unsafe":
                yield c.finding("domain", dom.name, f"disk {disk.target} uses cache='unsafe'")


@check(
    "LV006",
    "disk-cache-writeback",
    Severity.LOW,
    "Disk uses cache='writeback'",
    "With cache='writeback' writes land in the host page cache and only become "
    "durable when the guest issues a flush. Guests with barriers disabled or "
    "old drivers can lose data on a host crash; cache='none' is the usual "
    "choice for production.",
)
def _cache_writeback(c: Check, inv: Inventory, cfg: Config) -> Iterator[Finding]:
    for dom in inv.domains:
        for disk in _real_disks(dom):
            if disk.cache == "writeback" and not disk.readonly:
                yield c.finding(
                    "domain",
                    dom.name,
                    f"disk {disk.target} uses cache='writeback' (durability depends on guest "
                    "flushes)",
                )


_THIN_PROTOCOLS = {"rbd", "gluster", "sheepdog", "vxhs"}
_THIN_POOL_TYPES = {"rbd", "gluster", "zfs", "sheepdog"}


@check(
    "LV007",
    "disk-discard",
    Severity.INFO,
    "Thin-provisioned disk without discard='unmap'",
    "Without discard='unmap' blocks freed inside the guest (fstrim) are never "
    "returned to thin storage such as qcow2 files or Ceph RBD.",
)
def _discard(c: Check, inv: Inventory, cfg: Config) -> Iterator[Finding]:
    pool_types = {p.name: p.pool_type for p in inv.pools}
    for dom in inv.domains:
        for disk in _real_disks(dom):
            if disk.readonly or disk.discard == "unmap":
                continue
            if disk.driver_type == "qcow2":
                reason = "qcow2"
            elif disk.network_protocol in _THIN_PROTOCOLS:
                reason = disk.network_protocol
            elif pool_types.get(disk.source_pool, "") in _THIN_POOL_TYPES:
                reason = f"pool {disk.source_pool}"
            else:
                continue
            yield c.finding(
                "domain",
                dom.name,
                f"disk {disk.target} is thin ({reason}) but discard is not 'unmap'",
            )


_VIRTIO_SCSI = {"virtio-scsi", "virtio-transitional", "virtio-non-transitional"}
_VIRTIO_NICS = {"virtio", "virtio-transitional", "virtio-non-transitional"}


@check(
    "LV008",
    "disk-bus-emulated",
    Severity.MEDIUM,
    "Emulated disk bus on a Linux guest",
    "IDE, SATA and USB disks are fully emulated and much slower than virtio-blk "
    "or virtio-scsi, which every current Linux kernel supports.",
)
def _disk_bus(c: Check, inv: Inventory, cfg: Config) -> Iterator[Finding]:
    for dom in inv.domains:
        if not _linux_like(dom, cfg):
            continue
        virtio_scsi = any(m in _VIRTIO_SCSI for m in dom.scsi_controller_models)
        for disk in _real_disks(dom):
            if disk.bus in ("ide", "sata", "usb", "fdc"):
                yield c.finding("domain", dom.name, f"disk {disk.target} uses bus '{disk.bus}'")
            elif disk.bus == "scsi" and not virtio_scsi:
                yield c.finding(
                    "domain",
                    dom.name,
                    f"disk {disk.target} is on a SCSI controller that is not virtio-scsi",
                )


@check(
    "LV009",
    "nic-model-emulated",
    Severity.MEDIUM,
    "Emulated NIC model on a Linux guest",
    "e1000 and rtl8139 NICs are emulated and cost much more CPU per packet "
    "than virtio-net. A missing <model> leaves the choice to the hypervisor, "
    "which is often an emulated card.",
)
def _nic_model(c: Check, inv: Inventory, cfg: Config) -> Iterator[Finding]:
    for dom in inv.domains:
        if not _linux_like(dom, cfg):
            continue
        for iface in dom.interfaces:
            if iface.iface_type in ("hostdev", "vdpa") or iface.model in _VIRTIO_NICS:
                continue
            model = iface.model or "unset"
            yield c.finding(
                "domain", dom.name, f"interface {iface.mac or '?'} uses model '{model}'"
            )


@check(
    "LV010",
    "guest-agent-missing",
    Severity.LOW,
    "No qemu-guest-agent channel",
    "Without the org.qemu.guest_agent.0 virtio channel libvirt cannot freeze "
    "file systems for consistent snapshots, report guest IP addresses or shut "
    "the guest down cleanly when ACPI is ignored.",
)
def _guest_agent(c: Check, inv: Inventory, cfg: Config) -> Iterator[Finding]:
    for dom in inv.domains:
        if not dom.has_guest_agent:
            yield c.finding("domain", dom.name, "no org.qemu.guest_agent.0 channel defined")


_WILDCARDS = {"0.0.0.0", "::", "[::]", "*", "0:0:0:0:0:0:0:0"}


@check(
    "LV011",
    "graphics-public",
    Severity.HIGH,
    "Graphics console listens on all addresses",
    "A VNC or SPICE console bound to 0.0.0.0 or :: is reachable from every "
    "network the host is on. Without a password anyone who can reach the port "
    "gets keyboard and screen access. Bind to 127.0.0.1 and tunnel over SSH.",
)
def _graphics(c: Check, inv: Inventory, cfg: Config) -> Iterator[Finding]:
    for dom in inv.domains:
        for gfx in dom.graphics:
            public = [a for a in gfx.listen_addresses if a.strip() in _WILDCARDS]
            if not public or gfx.password is True:
                continue
            where = ", ".join(public)
            if gfx.password is False:
                yield c.finding(
                    "domain", dom.name, f"{gfx.gtype} listens on {where} without a password"
                )
            else:
                yield c.finding(
                    "domain",
                    dom.name,
                    f"{gfx.gtype} listens on {where}; password cannot be verified on a "
                    "read-only connection",
                    Severity.MEDIUM,
                )


_HOST_CPU_MODES = {"host-model", "host-passthrough", "maximum"}


@check(
    "LV012",
    "cpu-mode",
    Severity.INFO,
    "CPU model is not host-model or host-passthrough",
    "The default or a custom CPU model may hide instruction set extensions "
    "(AES-NI, AVX, ...) from the guest. host-model keeps live migration "
    "possible; host-passthrough gives the best performance.",
)
def _cpu_mode(c: Check, inv: Inventory, cfg: Config) -> Iterator[Finding]:
    for dom in inv.domains:
        if dom.cpu_mode not in _HOST_CPU_MODES:
            mode = dom.cpu_mode or "hypervisor default"
            yield c.finding("domain", dom.name, f"CPU mode is '{mode}'")


@check(
    "LV013",
    "memory-balloon",
    Severity.INFO,
    "Memory balloon state",
    "With <memballoon model='none'/> the host cannot reclaim memory or read "
    "guest memory statistics. A domain whose current memory is below its "
    "maximum has been ballooned down and may run short of memory.",
)
def _balloon(c: Check, inv: Inventory, cfg: Config) -> Iterator[Finding]:
    for dom in inv.domains:
        if dom.balloon_model == "none":
            yield c.finding("domain", dom.name, "memory balloon device is disabled")
        elif 0 < dom.current_memory_kib < dom.memory_kib:
            yield c.finding(
                "domain",
                dom.name,
                f"ballooned to {_gib(dom.current_memory_kib)} of {_gib(dom.memory_kib)}",
            )


@check(
    "LV018",
    "backup-missing",
    Severity.MEDIUM,
    "No recent backup found",
    "Only runs with --backup-pattern. The newest file matching the pattern "
    "(placeholders {name} and {uuid}) must be younger than --backup-max-age days.",
)
def _backups(c: Check, inv: Inventory, cfg: Config) -> Iterator[Finding]:
    if not cfg.backup_pattern:
        return
    limit = cfg.backup_max_age_days * 86400
    for dom in inv.domains:
        latest = cfg.backup_times.get(dom.name)
        if latest is None:
            yield c.finding("domain", dom.name, "no backup file matches the backup pattern")
        elif cfg.now - latest > limit:
            days = int((cfg.now - latest) // 86400)
            yield c.finding(
                "domain",
                dom.name,
                f"newest backup is {days} days old (limit {cfg.backup_max_age_days})",
            )


@check(
    "LV019",
    "duplicate-mac",
    Severity.HIGH,
    "Duplicate MAC address",
    "Two interfaces with the same MAC address on one layer-2 segment cause "
    "intermittent connectivity and ARP flapping. This usually comes from "
    "copying domain XML by hand.",
)
def _duplicate_mac(c: Check, inv: Inventory, cfg: Config) -> Iterator[Finding]:
    owners: dict[str, list[str]] = defaultdict(list)
    for dom in inv.domains:
        for iface in dom.interfaces:
            if iface.mac:
                owners[iface.mac].append(dom.name)
    for mac, names in sorted(owners.items()):
        if len(names) < 2:
            continue
        for name in sorted(set(names)):
            others = sorted({n for n in names if n != name})
            detail = (
                "also used by " + ", ".join(others)
                if others
                else "used by more than one interface of this domain"
            )
            yield c.finding("domain", name, f"MAC {mac} {detail}")


@check(
    "LV020",
    "firmware",
    Severity.INFO,
    "Firmware and Secure Boot",
    "Reports guests that boot with legacy BIOS or with UEFI but without "
    "Secure Boot. Purely informational: Secure Boot needs a signed boot chain "
    "and an OVMF build with SMM.",
)
def _firmware(c: Check, inv: Inventory, cfg: Config) -> Iterator[Finding]:
    for dom in inv.domains:
        fw = dom.firmware
        if not fw.efi:
            yield c.finding("domain", dom.name, "boots with legacy BIOS")
        elif not fw.secure_boot:
            nvram = f" (NVRAM {fw.nvram})" if fw.nvram else ""
            yield c.finding("domain", dom.name, f"UEFI without Secure Boot{nvram}")


# ------------------------------------------------------------------ host checks


@check(
    "LV014",
    "memory-overcommit",
    Severity.MEDIUM,
    "Memory overcommitted",
    "The maximum memory of all running domains exceeds host RAM times the "
    "allowed ratio. If guests actually use their memory the host will swap or "
    "the OOM killer will stop a guest.",
)
def _memory_overcommit(c: Check, inv: Inventory, cfg: Config) -> Iterator[Finding]:
    if inv.host.memory_kib <= 0:
        return
    total = sum(d.memory_kib for d in inv.domains if d.active)
    ratio = total / inv.host.memory_kib
    if ratio > cfg.memory_overcommit_ratio:
        yield c.finding(
            "host",
            inv.host.hostname or "host",
            f"running domains may use {_gib(total)} of {_gib(inv.host.memory_kib)} host RAM "
            f"(ratio {ratio:.2f}, limit {cfg.memory_overcommit_ratio:.2f})",
        )


@check(
    "LV015",
    "vcpu-overcommit",
    Severity.MEDIUM,
    "vCPUs overcommitted",
    "A high ratio of virtual to physical CPUs increases steal time and latency. "
    "A single domain with more vCPUs than the host has threads performs badly "
    "under load.",
)
def _vcpu_overcommit(c: Check, inv: Inventory, cfg: Config) -> Iterator[Finding]:
    cpus = inv.host.cpus
    if cpus <= 0:
        return
    total = sum(d.vcpus for d in inv.domains if d.active)
    ratio = total / cpus
    if ratio > cfg.vcpu_overcommit_ratio:
        yield c.finding(
            "host",
            inv.host.hostname or "host",
            f"{total} vCPUs on {cpus} host CPUs (ratio {ratio:.2f}, "
            f"limit {cfg.vcpu_overcommit_ratio:.2f})",
        )
    for dom in inv.domains:
        if dom.vcpus > cpus:
            yield c.finding(
                "domain", dom.name, f"{dom.vcpus} vCPUs but the host has only {cpus} CPUs"
            )


@check(
    "LV016",
    "pool-near-full",
    Severity.MEDIUM,
    "Storage pool nearly full",
    "Thin images and snapshots keep growing. A full pool pauses guests with "
    "I/O errors (or corrupts them when the error policy is 'ignore').",
)
def _pool_full(c: Check, inv: Inventory, cfg: Config) -> Iterator[Finding]:
    for pool in inv.pools:
        if not pool.active or pool.capacity <= 0:
            continue
        used = pool.allocation / pool.capacity * 100
        if used >= cfg.pool_full_percent:
            severity = Severity.HIGH if used >= 95 else None
            yield c.finding(
                "pool",
                pool.name,
                f"{used:.1f}% used ({pool.available / 1024**3:.1f} GiB free, "
                f"limit {cfg.pool_full_percent:g}%)",
                severity,
            )


@check(
    "LV017",
    "autostart-inactive",
    Severity.LOW,
    "Inactive pool or network set to autostart",
    "The object is marked to start with libvirtd but is not running now, which "
    "usually means it failed to start. Domains that depend on it will fail.",
)
def _autostart_inactive(c: Check, inv: Inventory, cfg: Config) -> Iterator[Finding]:
    for pool in inv.pools:
        if pool.autostart and not pool.active:
            yield c.finding("pool", pool.name, "autostart is enabled but the pool is inactive")
    for net in inv.networks:
        if net.autostart and not net.active:
            yield c.finding(
                "network", net.name, "autostart is enabled but the network is inactive"
            )


CHECKS.sort(key=lambda ch: ch.check_id)


def find_check(key: str) -> Check | None:
    wanted = key.strip().lower()
    for ch in CHECKS:
        if ch.check_id.lower() == wanted or ch.name == wanted:
            return ch
    return None


def run_checks(inv: Inventory, cfg: Config, ignore: Iterable[str] = ()) -> list[Finding]:
    skipped = {key.strip().lower() for key in ignore}
    findings: list[Finding] = []
    for ch in CHECKS:
        if ch.check_id.lower() in skipped or ch.name in skipped:
            continue
        findings.extend(ch.run(inv, cfg))
    findings.sort(key=lambda f: (f.scope != "host", f.scope, f.subject, -f.severity, f.check_id))
    return findings
