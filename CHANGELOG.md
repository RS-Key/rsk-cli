<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Changelog

## Unreleased

- Support `rsk hw --firmware-version info`, `X.Y.Z` and `default` over CCID
  and FIDO on RS-Key 0.5.3. The CLI checks support before writing and reads
  the setting back. Reboot for the reported version to take effect.

### 0.5.0

- Rewrite the CLI in Go for 0.5.0. It is one binary for Linux, macOS and Windows and
  needs no Python, C compiler or libusb. Commands and flags are unchanged.
  The spacing of the JSON output differs, so parse it instead of matching text.
- Remove the Python package. `pip install`, `python -m rsk`, `import rsk` and
  the `rsk-python` Nix package no longer work. Use the `rsk` executable
  and parse JSON fields by name in scripts. The last importable version
  was 0.4.0.

### 0.4.0

- Update the CLI before upgrading a key. This version works with RS-Key
  0.5.2 and 0.5.3. Each connection uses USB `bcdDevice` to select `0x41`
  below `0x0C1B` or `0x52` starting at `0x0C1B` for both the request and
  PIN authentication. The CLI never retries with the other command.
- If the USB release number is unavailable or the key rejects the command,
  `rsk status --json` keeps the standard FIDO fields and reports the
  problem in `fido.error`.
- `rsk inventory list` now checks the HID report descriptor when Linux
  reports a zero usage page. This lets it find the same keys as `rsk status`.

### 0.3.65

- In recovery mode, `rsk storage status` reports the failed storage step
  on stderr when firmware supplies it (RS-Key 0.5.3 or later). The status
  line on stdout and the setup commands are unchanged.

### 0.3.64

- Create, validate, upload and read back a custom display palette with
  `rsk theme`. The key asks for confirmation before replacing the slot.
- Verify new firmware from `RS-Key/RS-Key`. Match earlier releases against their original checksum file and source commit before using the former publisher.

### 0.3.63

- Install the CLI independently from the firmware project. Missing-dependency messages now refer to the installed package.
- Check command examples, dashboard hints, certificate limits and release identities from a standalone source archive.
