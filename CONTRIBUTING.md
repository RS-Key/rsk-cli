<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Contributing to rsk

Use the Go version in `go.mod` and [golangci-lint](https://golangci-lint.run)
2.15. The tests substitute transports and need no USB devices.

```sh
go vet ./...
go test -race ./...
golangci-lint run ./...
go run ./cmd/rsk --help
```

To build the release archives, run `goreleaser release --snapshot --clean`.
After a dependency change, update `vendorHash` in `flake.nix`.

## Test a command

Add a failing test beside the affected group. Check the parser, exit code,
stderr and machine-readable stdout. Use a transport stub to assert the exact
operations sent and the absence of writes on rejection. Run the
[compatibility checks](CONTRACTS.md) for user-facing or firmware changes.

Build the CLI and use `rsk status --json` against a disposable virtual key.
Keep hardware provisioning and real credentials out of CI.

## Versioning

Change `version` in `internal/rsk/app.go` for a new CLI build. Keep patch releases compatible.
Document changes to flags, JSON, prompts and required firmware versions in
[CHANGELOG.md](CHANGELOG.md). State how a script should migrate before changing
an existing machine-readable result. In a pull request list the tested
platforms, dependencies and any checks that still need a device.

A `vX.Y.Z` tag that matches the version builds the archives, attests them and
creates a draft release.

## Pre-commit checks

Install [Betterleaks 2.0.3](https://github.com/betterleaks/betterleaks/releases/tag/v2.0.3)
on your PATH and enable the [hook](.githooks/pre-commit) once per clone.

```sh
git config --local core.hooksPath .githooks
git hook run pre-commit
```

The hook scans the staged snapshot for secrets, redacts findings and
checks the diff for whitespace errors. Unstaged edits stay out of the checks.

The hook also runs golangci-lint and the tests.
