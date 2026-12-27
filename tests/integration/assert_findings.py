"""Assert the findings libvirt-audit reports for tests/integration/node.xml.

Usage: python assert_findings.py report.json
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict

EXPECTED: dict[str, set[str]] = {
    "domain/web01": {"LV001", "LV002", "LV003", "LV019"},
    "domain/db01": {
        "LV001",
        "LV005",
        "LV006",
        "LV007",
        "LV008",
        "LV009",
        "LV010",
        "LV011",
        "LV012",
        "LV013",
        "LV015",
        "LV019",
        "LV020",
    },
    "domain/win01": {"LV001", "LV020"},
    "pool/images": {"LV016"},
}
HOST_EXPECTED = {"LV014", "LV015"}
MUST_NOT = {"domain/old01": {"LV001"}}


def main(path: str) -> int:
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    got: dict[str, set[str]] = defaultdict(set)
    for f in doc["findings"]:
        key = "host" if f["scope"] == "host" else f"{f['scope']}/{f['subject']}"
        got[key].add(f["check"])

    errors = []
    if doc["counts"]["domains"] != 4 or doc["counts"]["running"] != 3:
        errors.append(f"unexpected domain counts: {doc['counts']}")
    if doc["host"]["cpus"] != 2 or doc["host"]["memory_kib"] != 8 * 1024 * 1024:
        errors.append(f"unexpected host info: {doc['host']}")
    for key, wanted in EXPECTED.items():
        missing = wanted - got.get(key, set())
        if missing:
            errors.append(f"{key}: missing {sorted(missing)} (got {sorted(got.get(key, set()))})")
    missing_host = HOST_EXPECTED - got.get("host", set())
    if missing_host:
        errors.append(f"host: missing {sorted(missing_host)}")
    for key, banned in MUST_NOT.items():
        unexpected = banned & got.get(key, set())
        if unexpected:
            errors.append(f"{key}: unexpected {sorted(unexpected)}")

    for line in errors:
        print("FAIL:", line)
    if not errors:
        print(f"OK: {len(doc['findings'])} findings match the expectations")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
