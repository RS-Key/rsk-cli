<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# rsk

Use `rsk` to inspect an RS-Key security key, manage its applications and check a
firmware image before an update. The CLI talks to the device over FIDO HID and
PC/SC. It also works with a locally attached
[RS-Key Emulator](https://docs.rskey.dev/emulator/overview.html).

## Install

Build from a checkout with the Go version in `go.mod`. Check which copy
of `rsk` runs if you also have the Python command on your PATH.

```sh
go install ./cmd/rsk
rsk --version
rsk --help
```

`rsk` is one binary for Linux, macOS and Windows. On Linux, card commands need
the PC/SC service, and your user must be allowed to open the HID interfaces.

## With Nix

The flake targets Apple silicon and Linux on x86-64 or ARM64. The default
package and app are called `rsk`.

```sh
nix run . -- --help
nix flake check
nix develop
```

## Read one key

rsk 0.5.1 works with RS-Key 0.5.2 and 0.5.3. You can update the CLI
before the firmware. Run `rsk status` and check that the backup state
appears. On RS-Key 0.5.3, `rsk hw --firmware-version info` reads the build,
default, active and stored versions without changing the key.

The last Python package was [0.4.0](https://github.com/RS-Key/rsk-cli/tree/b3f60601fb9edc4a2a044561b866cfc50d5bc9bc).
Keep it in a separate environment for scripts that import `rsk`.
The Go executable replaces `python -m rsk` for terminal use.

Start a disposable emulator with local USB attached, or connect one intended
test key. Disconnect other authenticators. Check the selection before making
any changes. The following commands read status and list the available options.

```sh
rsk status
rsk status --json
rsk fido --help
rsk inventory --help
rsk led --help
rsk hw --help
rsk storage status
rsk storage --help
rsk openpgp --help
rsk flash --help
```

If the key reports that storage needs recovery, `rsk storage status`
also prints the step that failed to stderr on firmware 0.5.3 or later.
Both status queries are read-only.

For a script, use `rsk status --json`. Treat the full JSON as private device
information.
A missing smart card interface can leave the serial number unavailable.

## Upload a display theme

Run `rsk theme example > theme.json` and edit the five colors. The first
command below checks the file offline. For the other two, connect one
RS-Key with display firmware.

```sh
rsk theme upload theme.json --check
rsk theme upload theme.json
rsk theme show
```

Confirm the upload on the key. Reconnect it, open **Settings → Display →
Theme** and select **Custom** on the second page. Uploading replaces the
single custom slot. The built-in palettes stay available. The show command prints
the stored palette as JSON, or `null` if the slot is empty.

## Verify a download

Keep the release image, `SHA256SUMS` and `SHA256SUMS.sigstore.json` together.
Older releases through `v0.4.10` use `SHA256SUMS.cosign.bundle`.
The CLI checks an archived checksum file against its original digest before
selecting the old publisher. A failed signature stops verification.
Install cosign and the GitHub CLI. Use the actual image filename in
`rsk flash --dry-run <file.uf2>`. The dry run verifies the release without
writing the device. See the [release verification guide](https://docs.rskey.dev/supply-chain.html)
for the expected workflow, issuer and tag. A local development build has a
different trust model. Never use a local-build override to suppress a failed
release check.

## Troubleshooting

| Symptom | First check |
| --- | --- |
| No FIDO device | Check the selected key, host permissions and local USB attachment |
| Reader unavailable | Check that the PC/SC service is running and CCID is enabled |
| Several keys match | Disconnect the others. Never pick an arbitrary reader for a write |
| Signature or provenance check fails | Stop and obtain a fresh matching release set from the firmware project |

Backups can contain the master seed. Avoid shell history, recordings and shared
terminals when working with secrets. Read the [firmware guides](https://github.com/RS-Key/RS-Key/tree/dev/docs/guides)
before provisioning. Some operations cannot be undone.

[Contributing](CONTRIBUTING.md) · [Compatibility](CONTRACTS.md) ·
[Security](SECURITY.md) · [Changes](CHANGELOG.md) · [AGPL-3.0-only](LICENSE)
