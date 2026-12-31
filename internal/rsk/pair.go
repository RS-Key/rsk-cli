// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"context"
	"strings"
)

type pairMember struct {
	role, serial string
	firmware     string
	clientPIN    *bool
	hasSeed      *bool
}

// pairVerdict tells a swapped key from the same key plugged in twice.
func pairVerdict(primary, backup string) string {
	switch {
	case primary == "" || backup == "":
		return "unknown"
	case primary == backup:
		return "same-device"
	default:
		return "ok"
	}
}

func (a *App) readPairMember(ctx context.Context, role string) (pairMember, error) {
	if _, err := a.readLine(ctx, "\nPlug in ONLY your "+role+" RS-Key, then press Enter… "); err != nil {
		return pairMember{}, err
	}

	records := a.inventory(ctx)
	if len(records) == 0 {
		return pairMember{}, die("no RS-Key detected for the %s step — plug it in and retry.", role)
	}

	if len(records) > 1 {
		return pairMember{}, die("more than one key detected — for the %s step plug in ONLY that key.", role)
	}

	rec := records[0]
	member := pairMember{role: strings.ToLower(role), serial: rec.serial(), firmware: "?"}

	if h := rec.hid; h != nil {
		if h.info != nil {
			member.clientPIN = &h.info.clientPIN

			if h.info.firmware != nil {
				member.firmware = *h.info.firmware
			}
		}

		if h.state != nil {
			member.hasSeed = &h.state.backup.hasSeed
		}
	}

	return member, nil
}

func pyOptBool(v *bool) string {
	if v == nil {
		return "None"
	}

	return pyBool(*v)
}

func (a *App) printPairMember(m pairMember) {
	serial := m.serial
	if serial == "" {
		serial = "? (no CCID reader)"
	}

	a.printf("  %-7s: serial %s  fw %s  PIN %s  has_seed %s\n",
		m.role, serial, m.firmware, pyOptBool(m.clientPIN), pyOptBool(m.hasSeed))
}

func (a *App) pair(ctx context.Context, asJSON bool) error {
	a.println("RS-Key pairing — a PRIMARY + a BACKUP key, each with its OWN seed.")
	a.println("Register BOTH everywhere; if one is lost or breaks, the other already works.")

	primary, err := a.readPairMember(ctx, "PRIMARY")
	if err != nil {
		return err
	}

	backup, err := a.readPairMember(ctx, "BACKUP")
	if err != nil {
		return err
	}

	a.println("\nDevices:")
	a.printPairMember(primary)
	a.printPairMember(backup)

	verdict := pairVerdict(primary.serial, backup.serial)

	switch verdict {
	case "same-device":
		return die("that is the SAME physical key both times (identical serial) — use two devices.")
	case "unknown":
		a.println("\nnote: couldn't read a chip serial (no CCID reader?), so I can't confirm these")
		a.println("are two different keys — make sure you physically swapped to the OTHER key.")
	default:
		a.println("\ntwo distinct devices ✓")
	}

	a.println(`
Each RS-Key made its OWN seed on first boot, so these identities are already
independent. Do NOT ` + "`rsk backup restore`" + ` the same mnemonic onto both — that turns
them into clones (one seed leak breaks both) and defeats the point of a backup.

Set-up checklist:
  1. Give each device its own PIN (browser / OS security-key settings).
  2. Back up each seed SEPARATELY — independent seeds means two phrases:
       rsk backup export   (per device) → write it down → rsk backup finalize
  3. Register BOTH keys on every important account (Google, GitHub, Microsoft…):
       in each account's security-key settings, add the primary AND the backup.
  4. Store the backup key in a different physical location from the primary.
  5. Test the backup: sign in once using only the backup key.`)

	if asJSON {
		return a.printJSON(object{
			{"primary", object{{"serial", nullable(primary.serial)}}},
			{"backup", object{{"serial", nullable(backup.serial)}}},
			{"distinct", verdict == "ok"},
		}, "")
	}

	state := "DISTINCT DEVICES"
	if verdict != "ok" {
		state = strings.ToUpper(verdict)
	}

	a.println("\n=== pair record (keep with your account inventory) ===")
	a.printf("  primary : serial %s\n", orUnknown(primary.serial))
	a.printf("  backup  : serial %s\n", orUnknown(backup.serial))
	a.printf("  status  : %s\n", state)

	return nil
}

func orUnknown(s string) string {
	if s == "" {
		return "?"
	}

	return s
}
