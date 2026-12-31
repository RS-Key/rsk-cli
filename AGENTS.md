<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Working on rsk

Keep the `rsk` executable and the documented argument groups consistent. This client can change a real device.

## Find the owner of the change

- `internal/rsk/cli.go` declares the commands and flags. Keep handlers separate from argument parsing.
- `fidodev.go` and `ccid.go` select and communicate with the key. `status.go` and `inventory.go` produce script-facing output.
- `flash.go` verifies a firmware release. `backup.go`, `secureboot.go`, `otp.go` and `offboard.go` deserve explicit refusal-path tests.
- Device and process access goes through the fields of `App`. The tests replace them and need no device. [CONTRACTS.md](CONTRACTS.md) explains the independent fixtures and upstream cross-checks.

## Working discipline

Read [CONTRIBUTING.md](CONTRIBUTING.md) and the closest test before editing.

- **Define the observable result.** Trace the public entry point to its owner
  and callers. State assumptions that affect the outcome. Resolve ambiguity
  about compatibility, data loss or permissions before changing behavior.
- **Keep the diff surgical.** Check the working tree first. Preserve unrelated
  edits. Separate refactoring from behavior changes. For a shared contract,
  check every reader and writer, including older persisted data.
- **Prove the fix.** Start with the smallest failing case through the affected
  interface. Read the assertion and confirm it fails for the reported reason.
  Keep a regression test that fails if the fix is removed. For a new guard,
  pass a deliberately bad input through the command or CI step that calls it.
- **Report evidence.** Match the relevant CI checks. Give the commands, results
  and untested cases. Distinguish a build from a runtime test. Keep changes
  local unless the maintainer explicitly requests a commit, push or release.

## Code style

- **KISS and YAGNI.** Use the smallest change that covers the whole contract,
  including errors, cancellation and cleanup. Use existing idioms. Add a
  configuration option or abstraction only when a current caller needs it.
- **DRY.** Give each shared rule, limit and status mapping one owner. Use
  domain names and units for constants. Derive expected test values
  from the contract so the same bug cannot change both sides of a test.
- **Model state explicitly.** Use typed values for decisions. Render output
  at the command boundary. Preserve structured error codes. Test an
  invalid transition and a cancelled operation.
- **Make effects visible.** Keep parsing, validation and formatting free of
  writes and network calls. Name operations that change state. Preserve the
  cause of an error and test any intentional fallback.
- **Keep modules focused.** Put a new command or transport beside its
  peers. Explain a constraint or design decision in at most three lines
  per comment. Move longer explanations into the relevant guide.
- **Justify dependencies.** Check the license, build hooks and lockfile impact.
  Preserve attribution and follow nearby SPDX headers for new source files.

## Contracts to protect

- Define a flag's default and valid range once in the command group. Pass
  the parsed value to the handler. For a changed command, compare
  exit status, stdout and stderr separately. A failure
  before confirmation must leave the stub's write count at zero.
- Resolve every required interface before a write. Refuse missing and ambiguous devices. Never select the first reader as a fallback.
- A rejected preflight must send no destructive command. Preserve dry runs, confirmation prompts, refusal codes and read-back checks.
- Verify firmware against the RS-Key release workflow, repository, issuer and tag. Moving the client must never change the signing identity. Test missing and mismatched attestations.
- Keep secrets out of arguments, diagnostics and fixtures. Sanitize device-provided text for terminals. Preserve stdout JSON and send diagnostics to stderr.
- A test of a destructive branch must use a stub. Never run provisioning, resets, flash writes, real backups or OTP commands during routine checks.

## Run before handoff

From the repository root in the environment described in CONTRIBUTING.md, run

```sh
go vet ./...
go test -race ./...
golangci-lint run ./...
go run ./cmd/rsk --help
```

For a public change, update the README example, tests and [changelog](CHANGELOG.md)
together. Use `version` in `internal/rsk/app.go` as the sole version.
Report the command, version, result and any checks you could not run. Distinguish a
unit test from a live emulator run and from a test on a specific OS.

Use disposable data. Keep PINs, recovery material, machine names, local paths and raw
device reports out of issues, fixtures and logs. A test failure is never permission
to retry a destructive device command. Leave publication, tagging, hardware writes
and release signing to the maintainer.
