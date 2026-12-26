// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

"Auth-changing writes stay in the CLI:\n  rsk fido set-pin   (sets or changes it)",
"Resident-credential enumeration needs the PIN + credMgmt:\n  rsk fido list-passkeys --pin …",
"Destructive — blocks the PINs, then TERMINATE + ACTIVATE:\n  rsk openpgp reset",
"Slot programming is a write — use ykman (VIDPID=Yubikey5 build):\n  ykman otp …\n(`rsk otp` burns OTP fuses; it never touches the slots.)",
"Recombining SLIP-39 shares to restore stays in the CLI:\n  rsk backup restore --scheme slip39",
"rsk audit verify cross-checks the exported window against the\nsigned head and can pin the key with --expect-key.",
"Enable / unlock / disable the seed soft-lock:\n  rsk lock enable | unlock | disable",
"Import / clear an org attestation key + chain:\n  rsk fido attestation import | clear",
"Irreversible production rituals stay CLI-only:\n  rsk secure-boot …   rsk otp …\nSee docs/production.md before running any of these.",
