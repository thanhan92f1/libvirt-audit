"""Look up backup files on the local file system (optional feature)."""

from __future__ import annotations

import glob
import os
from collections.abc import Iterable

from .models import Domain


def expand_pattern(pattern: str, dom: Domain) -> str:
    """Substitute {name} and {uuid}; glob metacharacters in names are escaped."""
    return pattern.replace("{name}", glob.escape(dom.name)).replace(
        "{uuid}", glob.escape(dom.uuid)
    )


def latest_backup_times(domains: Iterable[Domain], pattern: str) -> dict[str, float | None]:
    """Return the newest mtime of files matching ``pattern`` for every domain."""
    result: dict[str, float | None] = {}
    for dom in domains:
        newest: float | None = None
        for path in glob.glob(expand_pattern(pattern, dom), recursive=True):
            try:
                if not os.path.isfile(path):
                    continue
                mtime = os.path.getmtime(path)
            except OSError:
                continue
            if newest is None or mtime > newest:
                newest = mtime
        result[dom.name] = newest
    return result
