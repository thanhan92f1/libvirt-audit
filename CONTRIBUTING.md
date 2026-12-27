# Contributing

Thanks for taking the time to improve libvirt-audit.

## Ground rules

1. The tool must stay read-only. Only use libvirt calls that work on a
   read-only connection and never change state (no `refresh`, `create`,
   `define`, `setAutostart`, ...).
2. Checks are pure functions in `src/libvirt_audit/checks.py`. They receive an
   `Inventory` and a `Config` and must not import libvirt, read the clock or
   touch the file system. Anything external is gathered beforehand and passed
   in through `Config`.
3. New XML fields go into `models.py` and `parse.py`, with a fixture under
   `tests/fixtures/` that shows the real libvirt XML.
4. Use documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
   2001:db8::/32) and example.com/example.net names in tests and docs.

## Adding a check

1. Pick the next free `LVxxx` ID and a short kebab-case name.
2. Register it with the `@check(...)` decorator, including a severity and an
   explanation that tells the reader why it matters and what to do.
3. Add unit tests for the positive and negative case.
4. If the libvirt test driver can express the problem, add it to
   `tests/integration/node.xml` and `tests/integration/assert_findings.py`.
5. Document it in the table in `README.md` and in `CHANGELOG.md`.

## Development setup

```sh
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest --cov
ruff check .
mypy
```

For a real end-to-end run install the libvirt bindings
(`pip install libvirt-python` with `libvirt-dev`, or your distribution's
`python3-libvirt`) and run:

```sh
libvirt-audit -c "test://$PWD/tests/integration/node.xml"
```

Pull requests need a green CI run (tests, ruff, mypy, integration, gitleaks).
