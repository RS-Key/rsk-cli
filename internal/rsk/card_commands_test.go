// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"bytes"
	"encoding/hex"
	"slices"
	"testing"
)

func storageCard(state, result []byte) *fakeCard {
	return &fakeCard{answer: func(apdu []byte) []byte {
		switch apdu[1] {
		case 0xa4:
			return ok()
		case insRescueRead:
			return ok(state...)
		}

		return result
	}}
}

func TestStorageActions(t *testing.T) {
	for _, tc := range []struct{ action, apdu string }{
		{"initialize", "8020000006" + hex.EncodeToString([]byte("INITV2"))},
		{"import-legacy", "8020010008" + hex.EncodeToString([]byte("IMPORTV2"))},
	} {
		c := storageCard([]byte{2, 0}, ok())
		h := newHarness(t)
		h.cards["RS-Key 00"] = c
		h.run(t, 0, "storage", tc.action)
		h.wantOut(t, "storage operation complete")

		if len(c.seen) != 3 || hex.EncodeToString(c.seen[1]) != "801e080000" || hex.EncodeToString(c.seen[2]) != tc.apdu {
			t.Errorf("%s sent %x", tc.action, c.seen)
		}

		if !c.closed {
			t.Error("the card stayed open")
		}

		h.cards["RS-Key 00"] = storageCard([]byte{2, 0}, sw(0x6985))
		h.run(t, 1, "storage", tc.action)
		h.wantErr(t, "declined")
		h.cards["RS-Key 00"] = storageCard([]byte{2, 0}, sw(0x6581))
		h.run(t, 1, "storage", tc.action)
		h.wantErr(t, "keep the flash image for recovery")

		if h.out.Len() != 0 {
			t.Errorf("claimed completion: %s", h.out)
		}
	}
}

func TestStorageActionNeedsARecoverableState(t *testing.T) {
	for _, state := range [][]byte{{}, {2}, {3, 0}, {2, 2}, {2, 1}, {2, 0, 0}} {
		c := storageCard(state, ok())
		h := newHarness(t)
		h.cards["RS-Key 00"] = c
		h.run(t, 1, "storage", "initialize")

		if c.sent(insStorage) || !c.closed {
			t.Errorf("% x: sent %x, closed %v", state, c.seen, c.closed)
		}
	}
}

// openpgpCard holds two unknown PINs with tries left each, as the firmware does.
type openpgpCard struct {
	left       map[byte]int
	pins       map[byte]string
	terminated bool
	keepPINs   bool // ACTIVATE does not restore the defaults
}

func (o *openpgpCard) card() *fakeCard {
	return &fakeCard{answer: func(apdu []byte) []byte {
		switch apdu[1] {
		case insTerminate:
			if o.left[modePW3] > 0 {
				return sw(0x6982)
			}

			o.terminated = true
		case insActivate:
			if !o.keepPINs {
				o.left = map[byte]int{modePW1: 3, modePW3: 3}
				o.pins = map[byte]string{modePW1: "123456", modePW3: "12345678"}
			}
		case insVerify:
			mode := apdu[3]
			if o.left[mode] == 0 {
				return sw(0x6983)
			}

			if string(apdu[5:]) != o.pins[mode] {
				if o.left[mode]--; o.left[mode] == 0 {
					return sw(0x6983)
				}

				return sw(0x6982)
			}
		}

		return ok()
	}}
}

func TestOpenPGPResetBlocksAnyNumberOfTries(t *testing.T) {
	for _, tries := range []int{1, 3, 6, 25, 255} {
		o := &openpgpCard{left: map[byte]int{modePW1: tries, modePW3: tries}}
		c := o.card()
		h := newHarness(t)
		h.cards["RS-Key 00"] = c
		h.In = bytes.NewBufferString("OPENPGP RESET\n")
		h.run(t, 0, "openpgp", "reset")
		h.wantOut(t, "reset to factory defaults")

		verifies := 0

		for _, apdu := range c.seen {
			if apdu[1] == insVerify {
				verifies++
			}
		}

		// Blocking stops at the first 6983; the two defaults are checked at the end.
		if !o.terminated || verifies != 2*tries+2 {
			t.Errorf("%d tries: terminated %v after %d VERIFYs", tries, o.terminated, verifies)
		}
	}
}

func TestOpenPGPResetFailures(t *testing.T) {
	o := &openpgpCard{left: map[byte]int{modePW1: 3, modePW3: 3}, keepPINs: true}
	c := o.card()
	h := newHarness(t)
	h.cards["RS-Key 00"] = c
	h.In = bytes.NewBufferString("no\n")
	h.run(t, 1, "openpgp", "reset")
	h.wantErr(t, "confirmation mismatch")

	if c.sent(insVerify) {
		t.Error("spent PIN tries before the confirmation")
	}

	h.lines, h.In = nil, bytes.NewBufferString("OPENPGP RESET\n")
	h.run(t, 1, "openpgp", "reset")
	h.wantErr(t, "default PINs do not verify")

	h.cards["RS-Key 00"] = &fakeCard{answer: func([]byte) []byte { return sw(0x6a82) }}
	h.run(t, 1, "openpgp", "reset")
	h.wantErr(t, "no OpenPGP application on the selected card (6A82)")
}

func TestReboot(t *testing.T) {
	for _, tc := range []struct {
		target string
		p1     byte
		status uint16
		code   int
		want   string
	}{
		{"app", 0, 0x9000, 0, ""},
		{"bootsel", 1, 0x9000, 0, ""},
		{"bootsel", 1, 0x6985, 1, "declined on the device"},
		{"app", 0, 0x6d00, 1, "reboot-to-app refused: 6D00"},
	} {
		c := &fakeCard{answer: func(apdu []byte) []byte {
			if apdu[1] == insVendorReboot {
				return sw(tc.status)
			}

			return ok()
		}}
		h := newHarness(t)
		h.cards["RS-Key 00"] = c
		h.run(t, tc.code, "reboot", tc.target)
		h.wantErr(t, tc.want)

		if last := c.seen[len(c.seen)-1]; !slices.Equal(last[:3], []byte{0, insVendorReboot, tc.p1}) {
			t.Errorf("%s sent % x", tc.target, last)
		}
	}
}
