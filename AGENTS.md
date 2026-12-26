<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Working on rsk

Keep the installed `rsk` executable, `python -m rsk` and documented argument groups consistent. This client can change a real device.

## Find the owner of the change

- `rsk/__main__.py` registers command groups. A new group implements `register(sub)`. Keep handlers separate from argument parsing.
- `ctaphid.py` and `ccid.py` select and communicate with the key. `status.py` and `inventory.py` produce script-facing output.
- `flash.py` verifies a firmware release. `backup.py`, `secureboot.py`, `otp.py` and `offboard.py` deserve explicit refusal-path tests.
- `rsk/test_*.py` contains device-free tests. [CONTRACTS.md](CONTRACTS.md) explains the independent fixtures and upstream cross-checks.

## Before editing

Read [CONTRIBUTING.md](CONTRIBUTING.md) and the closest test. Trace the public call
to its implementation and its callers. Reproduce a defect with the smallest failing
test. Check the actual assertion. A missing dependency or a timeout in setup does
not demonstrate the reported behavior.

Keep the diff focused. Use the existing types for state and errors. Keep presentation
strings out of control flow. Every new dependency needs a reason, a license check
and a review of its install or build hooks. Preserve attribution and SPDX headers.

## Contracts to protect

- Resolve every required interface before a write. Refuse missing and ambiguous devices. Never select the first reader as a fallback.
- A rejected preflight must send no destructive command. Preserve dry runs, confirmation prompts, refusal codes and read-back checks.
- Verify firmware against the RS-Key release workflow, repository, issuer and tag. Moving the client must never change the signing identity. Test missing and mismatched attestations.
- Keep secrets out of arguments, diagnostics and fixtures. Sanitize device-provided text for terminals. Preserve stdout JSON and send diagnostics to stderr.
- A test of a destructive branch must use a stub. Never run provisioning, resets, flash writes, real backups or OTP commands during routine checks.

## Run before handoff

From the repository root in the environment described in CONTRIBUTING.md, run

```sh
ruff format --check rsk examples
ruff check rsk examples
python -m mypy -p rsk --exclude 'test_.*'
python -m pytest -q
python -m build --no-isolation
rsk --help
```

For a public change, update the README example, tests and [changelog](CHANGELOG.md)
together. Use `rsk.__version__` as the sole package version. Inspect the built package in a fresh directory.
Report the command, version, result and any checks you could not run. Distinguish a
unit test from a live emulator run and from a test on a specific OS.

Use disposable data. Keep PINs, recovery material, machine names, local paths and raw
device reports out of issues, fixtures and logs. A test failure is never permission
to retry a destructive device command. Leave publication, tagging, hardware writes
and release signing to the maintainer.
