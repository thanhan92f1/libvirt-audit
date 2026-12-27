from __future__ import annotations

import os
from pathlib import Path

from libvirt_audit.backups import expand_pattern, latest_backup_times
from libvirt_audit.parse import parse_domain


def test_expand_pattern_escapes_glob_characters() -> None:
    d = parse_domain(
        "<domain><name>odd[1]</name><uuid>abc</uuid></domain>", active=False, autostart=False
    )
    assert expand_pattern("/b/{name}/{uuid}-*.img", d) == "/b/odd[[]1]/abc-*.img"


def test_latest_backup_times(tmp_path: Path) -> None:
    a = parse_domain("<domain><name>a</name></domain>", active=True, autostart=True)
    b = parse_domain("<domain><name>b</name></domain>", active=True, autostart=True)
    (tmp_path / "a-1.tar").write_text("1")
    (tmp_path / "a-2.tar").write_text("2")
    (tmp_path / "a-dir.tar").mkdir()  # directories are ignored
    os.utime(tmp_path / "a-1.tar", (1000, 1000))
    os.utime(tmp_path / "a-2.tar", (2000, 2000))
    times = latest_backup_times([a, b], str(tmp_path / "{name}-*.tar"))
    assert times == {"a": 2000.0, "b": None}
