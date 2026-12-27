# libvirt-audit

[![CI](https://github.com/thanhan92f1/libvirt-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhan92f1/libvirt-audit/actions/workflows/ci.yml)

A read-only audit CLI for KVM/QEMU hosts managed by libvirt. It connects with
`virConnectOpenReadOnly`, reads domain, snapshot, storage pool and network
definitions, and reports common configuration mistakes: unsafe disk caching,
emulated devices on Linux guests, VNC consoles open to the world, duplicate MAC
addresses, deep qcow2 backing chains, nearly full pools, memory and vCPU
overcommit, missing backups and more.

It is the libvirt counterpart of
[pve-audit](https://github.com/thanhan92f1/pve-audit) (which targets Proxmox VE),
written from scratch for plain libvirt hosts such as Debian, Ubuntu, RHEL or
Arch machines running `virsh`/`virt-manager`.

## Why

libvirt accepts almost any domain XML. A guest copied from a template years ago
may still use `cache='unsafe'`, an IDE disk and an `e1000` NIC, and nobody
notices until the host crashes or the guest is slow. `libvirt-audit` gives you a
quick list of such issues per domain, as text for humans or JSON for
monitoring, with an exit code you can use in cron or CI.

## Install

Python 3.10 or newer and the libvirt Python bindings are required. The bindings
are not pulled in by default, because most distributions ship them as a package
and building them from PyPI needs the libvirt headers.

```sh
# Option 1: distribution bindings (Debian/Ubuntu shown)
sudo apt install python3-libvirt pipx
pipx install --system-site-packages \
  git+https://github.com/thanhan92f1/libvirt-audit

# Option 2: build the bindings from PyPI
sudo apt install libvirt-dev pkg-config
pip install "libvirt-audit[libvirt] @ git+https://github.com/thanhan92f1/libvirt-audit"
```

Wheels and source archives with a `SHA256SUMS` file are attached to every
[GitHub release](https://github.com/thanhan92f1/libvirt-audit/releases). The
package is not published on PyPI.

```sh
sha256sum -c SHA256SUMS --ignore-missing
pip install ./libvirt_audit-0.1.0-py3-none-any.whl libvirt-python
```

Only Linux is supported and tested (there is no Windows or macOS CI).
libvirt-python is effectively a Linux library; you can still audit a remote
host from any Linux machine with a `qemu+ssh://` URI.

## Usage

```sh
# local system instance
libvirt-audit -c qemu:///system

# remote host over SSH (read-only, uses your SSH keys)
libvirt-audit -c qemu+ssh://root@kvm1.example.net/system

# JSON for monitoring, only medium and above, fail on high
libvirt-audit -c qemu:///system --format json --min-severity medium --fail-on high

# skip checks you do not care about (ID or name, repeatable, comma-separated)
libvirt-audit --ignore LV012,firmware --ignore domain-autostart

# check for backups on a local or mounted backup directory
libvirt-audit --backup-pattern '/srv/backup/{name}/*.qcow2' --backup-max-age 2

# list every check with its explanation
libvirt-audit --list-checks
```

Example output (shortened, from the CI test node):

```text
libvirt-audit 0.1.0  test:///.../tests/integration/node.xml
host kvm.example.net: 2 CPUs, 8.0 GiB RAM; 4 domains (3 running), 1 pools, 1 networks

[host] kvm.example.net
  MEDIUM  LV014  running domains may use 14.0 GiB of 8.0 GiB host RAM (ratio 1.75, limit 1.00)
  MEDIUM  LV015  12 vCPUs on 2 host CPUs (ratio 6.00, limit 4.00)

[domain] db01
  HIGH    LV005  disk hda uses cache='unsafe'
  HIGH    LV019  MAC 52:54:00:10:00:01 also used by web01
  MEDIUM  LV008  disk hda uses bus 'ide'
  MEDIUM  LV009  interface 52:54:00:10:00:01 uses model 'e1000'
  MEDIUM  LV011  vnc listens on 0.0.0.0; password cannot be verified on a read-only connection
  ...
```

### Options

| Option | Default | Meaning |
| --- | --- | --- |
| `-c, --connect URI` | libvirt default | Any libvirt URI: `qemu:///system`, `qemu+ssh://...`, `test:///default` |
| `-f, --format` | `text` | `text` (grouped by host/domain/pool/network) or `json` |
| `--min-severity` | `info` | Hide findings below this level in the output |
| `--fail-on` | `medium` | Exit 1 if any finding has at least this severity (`never` disables) |
| `--ignore CHECK` | | Skip a check by ID (`LV005`) or name (`disk-cache-unsafe`) |
| `--snapshot-max-age DAYS` | 30 | Age at which a snapshot counts as old |
| `--max-backing-depth N` | 3 | Allowed number of backing files below a disk |
| `--memory-ratio R` | 1.0 | Allowed ratio of running domains' maximum memory to host RAM |
| `--vcpu-ratio R` | 4.0 | Allowed ratio of running vCPUs to host CPUs |
| `--pool-threshold PERCENT` | 85 | Pool usage that triggers a finding (95 % and above is high) |
| `--assume-linux` | off | Treat guests without libosinfo metadata as Linux |
| `--backup-pattern GLOB` | | Glob with `{name}` / `{uuid}` placeholders, evaluated on the machine running the tool |
| `--backup-max-age DAYS` | 7 | Maximum age of the newest backup file |

Exit codes: `0` nothing at or above `--fail-on`, `1` findings at or above
`--fail-on`, `2` usage error or failure to connect.

## Checks

| ID | Name | Severity | What it looks for |
| --- | --- | --- | --- |
| LV001 | domain-autostart | info | Running domain that will not start after a host reboot |
| LV002 | snapshot-old | low | Snapshots older than `--snapshot-max-age` days |
| LV003 | snapshot-external | info | External snapshots (overlay files) |
| LV004 | backing-chain-depth | medium | Disk backing chain deeper than `--max-backing-depth` |
| LV005 | disk-cache-unsafe | high | `cache='unsafe'` (guest flushes are ignored) |
| LV006 | disk-cache-writeback | low | `cache='writeback'` (durability depends on guest flushes) |
| LV007 | disk-discard | info | qcow2, Ceph RBD/Gluster or thin-pool disk without `discard='unmap'` |
| LV008 | disk-bus-emulated | medium | IDE/SATA/USB disk, or SCSI without virtio-scsi, on a Linux guest |
| LV009 | nic-model-emulated | medium | Non-virtio or unset NIC model on a Linux guest |
| LV010 | guest-agent-missing | low | No `org.qemu.guest_agent.0` channel |
| LV011 | graphics-public | high / medium | VNC/SPICE on `0.0.0.0` or `::` without (verifiable) password |
| LV012 | cpu-mode | info | CPU mode other than host-model, host-passthrough or maximum |
| LV013 | memory-balloon | info | Balloon disabled, or domain ballooned below its maximum |
| LV014 | memory-overcommit | medium | Running domains' maximum memory exceeds host RAM × `--memory-ratio` |
| LV015 | vcpu-overcommit | medium | vCPU/CPU ratio above `--vcpu-ratio`, or a domain with more vCPUs than the host |
| LV016 | pool-near-full | medium / high | Active pool above `--pool-threshold` % (high from 95 %) |
| LV017 | autostart-inactive | low | Pool or network marked autostart but not active |
| LV018 | backup-missing | medium | No file matching `--backup-pattern`, or newest older than `--backup-max-age` |
| LV019 | duplicate-mac | high | The same MAC address on more than one interface |
| LV020 | firmware | info | Legacy BIOS, or UEFI without Secure Boot (with NVRAM path) |

Linux guests are recognised from the libosinfo metadata that virt-install and
virt-manager write (`<libosinfo:os id="..."/>`). Guests with Hyper-V
enlightenments or a Microsoft libosinfo ID are treated as Windows and skipped
by the virtio checks.

## Design

```
libvirt  ->  adapter.py (only module importing libvirt, returns XML strings)
         ->  source.py  (Hypervisor protocol, build_inventory)
         ->  parse.py   (xml.etree -> dataclasses in models.py)
         ->  checks.py  (pure functions: Inventory + Config -> Findings)
         ->  report.py  (text / JSON)
```

Checks never touch libvirt, the clock or the file system; the current time and
backup file timestamps are passed in through `Config`. Unit tests feed XML
fixtures through an in-memory implementation of the `Hypervisor` protocol. A
separate CI job installs real libvirt bindings (both from PyPI and the Ubuntu
`python3-libvirt` package) and audits libvirt's built-in test driver, both
`test:///default` and the custom node file
[`tests/integration/node.xml`](tests/integration/node.xml), which describes
several domains and a pool with deliberate problems.

## Limitations

1. Strictly read-only: the tool only calls getters on a read-only connection.
   It never changes, refreshes or starts anything.
2. Read-only connections cannot see secrets, so VNC/SPICE passwords are
   reported as "cannot be verified" (medium) instead of missing (high).
3. Checks are heuristics. A `writeback` cache or an emulated NIC can be a
   deliberate choice; use `--ignore` or `--min-severity` to tune the output.
4. Guest OS detection depends on libosinfo metadata. Hand-written domains
   without it are only checked for virtio when you pass `--assume-linux`.
5. Backing chains are only visible for running domains (libvirt fills in
   `<backingStore>` when the domain starts).
6. Storage pool figures come from libvirt's last refresh; the tool does not
   trigger a refresh because that is a write operation.
7. Memory overcommit compares the configured maximum memory of running
   domains with host RAM; it does not measure actual guest usage, KSM or
   hugepages.
8. `--backup-pattern` is evaluated on the machine running the tool, not on the
   remote libvirt host.

## Development

```sh
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest --cov
ruff check .
mypy
```

## License

Apache-2.0, see [LICENSE](LICENSE).
