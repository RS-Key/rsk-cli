<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Changelog

## Unreleased

### 0.4.0

- Vendor operations require RS-Key 0.5.3 or later. Update the firmware
  and CLI together. Stay on rsk 0.3.65 for RS-Key 0.5.2.
- Requests and PIN authentication now use CTAP command `0x52`. The client
  never retries with `0x41`. On an older key, `rsk status --json` keeps
  the standard FIDO fields and reports the mismatch in `fido.error`.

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
