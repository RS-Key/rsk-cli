<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Changelog

## Unreleased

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
