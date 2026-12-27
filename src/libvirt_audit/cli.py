"""Command-line entry point."""

from __future__ import annotations

import argparse
import sys
import time
from collections.abc import Callable, Sequence

from . import __version__
from .backups import latest_backup_times
from .checks import CHECKS, Config, Severity, find_check, run_checks
from .report import render_json, render_text
from .source import Hypervisor, build_inventory

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

SEVERITY_CHOICES = [s.label for s in Severity]


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError("must be >= 0")
    return number


def _positive_float(value: str) -> float:
    number = float(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be > 0")
    return number


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="libvirt-audit",
        description="Read-only audit of a KVM/QEMU host managed by libvirt.",
        epilog="Exit codes: 0 = nothing at or above --fail-on, 1 = findings at or above "
        "--fail-on, 2 = usage or connection error.",
    )
    p.add_argument(
        "-c",
        "--connect",
        metavar="URI",
        default=None,
        help="libvirt URI, e.g. qemu:///system or qemu+ssh://root@host.example.com/system "
        "(default: libvirt's default URI)",
    )
    p.add_argument("-f", "--format", choices=["text", "json"], default="text")
    p.add_argument(
        "--min-severity",
        choices=SEVERITY_CHOICES,
        default="info",
        help="hide findings below this severity in the output (default: info)",
    )
    p.add_argument(
        "--fail-on",
        choices=[*SEVERITY_CHOICES, "never"],
        default="medium",
        help="exit with status 1 when a finding has at least this severity (default: medium)",
    )
    p.add_argument(
        "--ignore",
        metavar="CHECK",
        action="append",
        default=[],
        help="skip a check by ID or name (repeatable, comma-separated allowed)",
    )
    p.add_argument("--list-checks", action="store_true", help="list all checks and exit")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    t = p.add_argument_group("thresholds")
    t.add_argument("--snapshot-max-age", type=_positive_int, default=30, metavar="DAYS")
    t.add_argument("--max-backing-depth", type=_positive_int, default=3, metavar="N")
    t.add_argument(
        "--memory-ratio",
        type=_positive_float,
        default=1.0,
        metavar="R",
        help="allowed ratio of running domains' max memory to host RAM (default: 1.0)",
    )
    t.add_argument(
        "--vcpu-ratio",
        type=_positive_float,
        default=4.0,
        metavar="R",
        help="allowed ratio of running vCPUs to host CPUs (default: 4.0)",
    )
    t.add_argument(
        "--pool-threshold",
        type=_positive_float,
        default=85.0,
        metavar="PERCENT",
        help="storage pool usage that triggers a finding (default: 85)",
    )
    t.add_argument(
        "--assume-linux",
        action="store_true",
        help="treat guests without libosinfo metadata as Linux for virtio checks",
    )
    b = p.add_argument_group("backups (optional)")
    b.add_argument(
        "--backup-pattern",
        default="",
        metavar="GLOB",
        help="glob for backup files on this machine, with {name}/{uuid} placeholders, "
        "e.g. '/srv/backup/{name}/*.qcow2'",
    )
    b.add_argument("--backup-max-age", type=_positive_int, default=7, metavar="DAYS")
    return p


def list_checks() -> str:
    lines = []
    for ch in CHECKS:
        lines.append(f"{ch.check_id}  {ch.name:<22} {ch.severity.label:<7} {ch.title}")
        lines.append(f"       {ch.explanation}")
    return "\n".join(lines) + "\n"


def _default_connect(uri: str | None) -> Hypervisor:
    from .adapter import LibvirtHypervisor

    return LibvirtHypervisor(uri)


def main(
    argv: Sequence[str] | None = None,
    connect: Callable[[str | None], Hypervisor] = _default_connect,
    now: Callable[[], float] = time.time,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_checks:
        sys.stdout.write(list_checks())
        return EXIT_OK

    ignore: list[str] = []
    for item in args.ignore:
        for key in item.split(","):
            if not key.strip():
                continue
            if find_check(key) is None:
                print(f"libvirt-audit: unknown check {key!r}", file=sys.stderr)
                return EXIT_ERROR
            ignore.append(key)

    try:
        hv = connect(args.connect)
        inv = build_inventory(hv)
    except Exception as exc:  # adapter and parse errors end up here
        print(f"libvirt-audit: {exc}", file=sys.stderr)
        return EXIT_ERROR

    cfg = Config(
        now=now(),
        snapshot_max_age_days=args.snapshot_max_age,
        max_backing_depth=args.max_backing_depth,
        memory_overcommit_ratio=args.memory_ratio,
        vcpu_overcommit_ratio=args.vcpu_ratio,
        pool_full_percent=args.pool_threshold,
        assume_linux=args.assume_linux,
        backup_pattern=args.backup_pattern,
        backup_max_age_days=args.backup_max_age,
    )
    if cfg.backup_pattern:
        cfg.backup_times = latest_backup_times(inv.domains, cfg.backup_pattern)

    findings = run_checks(inv, cfg, ignore)
    shown_min = Severity.parse(args.min_severity)
    shown = [f for f in findings if f.severity >= shown_min]
    out = render_json(inv, shown) if args.format == "json" else render_text(inv, shown)
    sys.stdout.write(out)

    if args.fail_on == "never":
        return EXIT_OK
    threshold = Severity.parse(args.fail_on)
    return EXIT_FINDINGS if any(f.severity >= threshold for f in findings) else EXIT_OK


def run() -> None:  # pragma: no cover - thin wrapper for the console script
    sys.exit(main())


if __name__ == "__main__":  # pragma: no cover
    run()
