<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Codex and rsk

Read [AGENTS.md](AGENTS.md) at the repository root for the project rules and test
commands. Check the working tree before changing it. Keep unrelated local edits intact.

For parser changes, run the help and invalid argument cases first. For release verification, use the mocked subprocesses in test_flash.py. Do not execute commands copied from fixtures.

If a test fails in a restricted environment, record the failing operation and run the
smallest permitted check that isolates it. Include the failing and passing assertions
in the handoff. Do not copy environment variables or raw command traces into reports.
