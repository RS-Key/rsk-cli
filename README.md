<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# rsk

Use `rsk` to inspect an RS-Key security key, manage its applications and check a
firmware image before an update. The CLI talks to the device over FIDO HID and
PC/SC. It also works with a locally attached
[RS-Key Emulator](https://docs.rskey.dev/emulator/overview.html).

## With Nix

The flake targets Apple silicon and Linux on x86-64 or ARM64.
Run the CLI without installing a Python package.

```sh
nix run . -- --help
nix flake check
nix develop
```

The default package and app are also called `rsk`. To import the CLI
modules in another Nix project, include `rsk-python` in
`python3.withPackages`. These modules can change between CLI releases.

Nix uses the same Python dependencies as the firmware development shell.
Some are older than the minimum versions in `pyproject.toml`. Use
`uv sync --locked` to test against the Python package's locked versions.

## Install from a checkout

Use Python 3.10 or later. On Linux, install the PC/SC service and allow your user to
open the HID interfaces. If your Python platform needs to build the bindings, install
the Python, PC/SC, libusb and udev development headers, a C compiler and SWIG.
On Windows activate the environment with `.venv\Scripts\Activate.ps1`.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
rsk --help
```

With uv, use `uv run --locked rsk --help` in the project directory.
The command and the Python distribution are both named `rsk`.

## Read one key

With rsk 0.4.0, use RS-Key 0.5.3 or later for vendor operations.
For firmware 0.5.2, keep rsk 0.3.65. After updating both, run
`rsk status` and check that the backup state appears.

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

For a script, [read the JSON keys](examples/status.py) with
`python examples/status.py`. Treat the full JSON as private device information.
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
