# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-27

### Added

- Read-only libvirt adapter (`openReadOnly`, any URI including `qemu+ssh://`)
  behind a small `Hypervisor` protocol; domain, snapshot and pool XML parsed
  with `xml.etree` into typed dataclasses.
- 20 checks (LV001-LV020): autostart, old and external snapshots, backing
  chain depth, `cache='unsafe'`/`writeback`, missing `discard='unmap'` on thin
  storage, emulated disk buses and NIC models on Linux guests, missing guest
  agent channel, public VNC/SPICE listeners, CPU mode, memory balloon, memory
  and vCPU overcommit, nearly full pools, inactive autostart pools/networks,
  missing backups (`--backup-pattern`), duplicate MAC addresses and
  firmware/Secure Boot information.
- Text output grouped by host/domain/pool/network, JSON output,
  `--min-severity`, `--fail-on` exit codes, `--ignore` by ID or name and
  `--list-checks`.
- CI: unit tests on Python 3.10-3.13, ruff, mypy `--strict`, gitleaks, and an
  integration job against libvirt's test driver (`test:///default` and a
  custom node file) with PyPI and distribution bindings.
- Release workflow that builds a wheel and sdist with `SHA256SUMS`.

[0.1.0]: https://github.com/thanhan92f1/libvirt-audit/releases/tag/v0.1.0
