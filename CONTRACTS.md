<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Compatibility checks

The files in `contracts/` contain parser inputs from
[RS-Key at 2d0f490f](https://github.com/RS-Key/RS-Key/tree/2d0f490faaf8400d262d667bef9ac0a3675c9033).
The release verification examples follow the current [firmware guide](https://docs.rskey.dev/supply-chain.html).
The other fixtures preserve firmware constants,
example arguments and dashboard hints. Key paths use synthetic filenames. Treat them as data. Never execute the
commands in the fixtures. Some describe irreversible operations.

For a live comparison, set `RS_KEY_SOURCE` to a matching RS-Key checkout and
`RSK_TUI_SOURCE` to a dashboard checkout. Run `go test ./internal/rsk` again.
The tests then read the original definitions, command examples and hints.
Refresh fixtures only after reviewing any changes in the original specification.
Keep the firmware repository, tag and workflow pins in the release verifier.
