<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Contributing to rsk

Use Python 3.12 or later for development. The CLI supports Python 3.10 and later.
For a source build of PC/SC bindings on Debian, install `build-essential python3-dev
swig libpcsclite-dev libudev-dev libusb-1.0-0-dev`. Use a virtual environment.
The tests substitute transports and require no USB devices.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pip install -e '.[test]'
ruff format --check rsk examples
ruff check rsk examples
python -m mypy -p rsk --exclude 'test_.*'
python -m pytest -q
python -m build --no-isolation
rsk --help
```

With uv, run `uv sync --locked --extra test` before installing the development
requirements. Use `.venv/bin/python` for the checks. The lockfile describes the
application and test dependencies. Update it when those change.

## Test a command

Add a failing test beside the affected group. Check the parser, exit code,
stderr and machine-readable stdout. Use a transport stub to assert the exact
operations sent and the absence of writes on rejection. Run the
[compatibility checks](CONTRACTS.md) for user-facing or firmware changes.

Build a wheel and source archive. Install the wheel in a new environment,
run `rsk --help` and use `rsk status --json` against a disposable virtual key.
Keep hardware provisioning and real credentials out of CI.

## Versioning

Change `rsk.__version__` for a new CLI build. Keep patch releases compatible.
Document changes to flags, JSON, prompts and required firmware versions in
[CHANGELOG.md](CHANGELOG.md). State how a script should migrate before changing
an existing machine-readable result. In a pull request list the tested
platforms, dependencies and any checks that still need a device.

## Pre-commit checks

Install [Betterleaks 2.0.3](https://github.com/betterleaks/betterleaks/releases/tag/v2.0.3)
on your PATH and enable the [hook](.githooks/pre-commit) once per clone.

```sh
git config --local core.hooksPath .githooks
git hook run pre-commit
```

The hook scans the staged snapshot for secrets, redacts findings and
checks the diff for whitespace errors. Unstaged edits stay out of the checks.

Install the development and test dependencies above. The hook runs Ruff
formatting and lint checks and the device-free pytest suite. It uses
`.venv` if present, or the Python environment on your PATH.
