// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2027 RS-Key contributors

package rsk

import (
	"bytes"
	"testing"
)

func TestFirmwareVersionCCID(t *testing.T) {
	var writes int

	saved := []byte{tagLEDGPIO, 1, 21}
	card := &fakeCard{answer: func(p []byte) []byte {
		switch p[1] {
		case insRescueRead:
			if p[2] == 0x0a && p[3] == 0 {
				return ok(0, 5, 3, 0, 5, 3, 0, 5, 3, 0x0c, 0x1f)
			}

			return ok(saved...)
		case insRescueWrite:
			writes++

			if p[2] != 1 || p[3] != 0 {
				t.Fatal("wrong write target")
			}

			block := p[5 : 5+int(p[4])]
			if writes == 1 && !bytes.Equal(block, []byte{0x10, 3, 5, 8, 0}) ||
				writes == 2 && !bytes.Equal(block, []byte{0x10, 0}) {
				t.Fatalf("unexpected patch %x", block)
			}

			saved = []byte{tagLEDGPIO, 1, 21}
			if writes == 1 {
				saved = append(saved, block...)
			}
		}

		return ok()
	}}
	h := newHarness(t)
	h.cards["RS-Key 00"] = card
	h.run(t, 0, "hw", "--firmware-version", "info")
	h.wantOut(t, "build 0.5.3")
	h.wantOut(t, "active 0.5.3")
	h.run(t, 0, "hw", "--firmware-version", "5.8.0", "--no-reboot")
	h.wantOut(t, "5.8.0")
	h.run(t, 0, "hw", "--firmware-version", "default", "--no-reboot")
	h.wantOut(t, "default")

	if writes != 2 || card.sent(insVendorReboot) {
		t.Fatalf("writes %d, reboot %v", writes, card.sent(insVendorReboot))
	}
}

func TestFirmwareVersionRefusals(t *testing.T) {
	for _, v := range []string{"", "1.2", "1.2.3.4", "255.0.256", "-1.0.1", "1.2.x", " 5.8.0", "5.8.0", "default"} {
		c := configCard(0x9000)
		h := newHarness(t)
		h.cards["RS-Key 00"] = c
		h.run(t, 1, "hw", "--firmware-version", v)

		if c.sent(insRescueWrite) || c.sent(insVendorReboot) || h.out.Len() != 0 || h.err.Len() == 0 {
			t.Errorf("unsafe failure for %q", v)
		}
	}
}

func TestFirmwareVersionFIDO(t *testing.T) {
	key := releaseKey(t, 0x0c1f, 0x52)
	key.pin = testPIN
	key.config[4] = []byte{0, 5, 3, 4, 2, 19, 5, 8, 0, 0x0c, 0x1f}
	key.config[configTargetPHY] = []byte{}
	h := newHarness(t, key)
	h.run(t, 0, "hw", "--transport", "fido", "--firmware-version", "info")
	h.wantOut(t, "build 0.5.3")
	h.wantOut(t, "default 4.2.19")
	h.wantOut(t, "active 5.8.0")
	h.wantOut(t, "bcdDevice 0x0C1F")
	h.run(t, 0, "hw", "--transport", "fido", "--firmware-version", "255.0.255", "--pin", testPIN)

	if got := key.config[configTargetPHY]; !bytes.Equal(got, []byte{0x10, 3, 255, 0, 255}) {
		t.Fatalf("sent %x", got)
	}

	h.run(t, 0, "hw", "--transport", "fido", "--firmware-version", "default", "--pin", testPIN)

	if got := key.config[configTargetPHY]; !bytes.Equal(got, []byte{0x10, 0}) {
		t.Fatalf("sent %x", got)
	}

	key.config[configTargetPHY] = nil

	h.run(t, 1, "hw", "--transport", "fido", "--firmware-version", "info")
	h.wantErr(t, "malformed CONFIG_READ")
	old := releaseKey(t, 0x0c1a, 0x41)
	h = newHarness(t, old)
	h.run(t, 1, "hw", "--transport", "fido", "--firmware-version", "5.8.0")

	if _, ok := old.config[configTargetPHY]; ok {
		t.Fatal("write to old firmware")
	}
}

func TestFirmwareVersionInconsistentDevice(t *testing.T) {
	for _, report := range [][]byte{{}, {0, 5, 3, 0, 5, 3, 0, 5, 3}, {0, 5, 3, 0, 5, 3, 0, 5, 3, 0, 0}, {0, 5, 3, 0, 5, 3, 0, 5, 3, 0x0c, 0x20}} {
		key := releaseKey(t, 0x0c1f, 0x52)
		key.config[4] = report
		key.pin = testPIN
		h := newHarness(t, key)
		h.run(t, 1, "hw", "--transport", "fido", "--firmware-version", "default", "--pin", testPIN)

		if _, ok := key.config[configTargetPHY]; ok || h.out.Len() != 0 || h.err.Len() == 0 {
			t.Fatal("unverified write")
		}
	}
}

func TestFirmwareVersionInvalidStored(t *testing.T) {
	for _, bad := range [][]byte{{0x10, 3, 1}, {0x10}, {0x10, 1, 1}, {0x10, 2, 1, 2}, {0x10, 4, 0, 1, 2, 3}, {0x10, 3, 5, 8, 0, 0x10, 3, 0, 5, 3}} {
		key := releaseKey(t, 0x0c1f, 0x52)
		key.config[4] = []byte{0, 5, 3, 0, 5, 3, 0, 5, 3, 0x0c, 0x1f}
		key.config[configTargetPHY] = bad
		h := newHarness(t, key)
		h.run(t, 1, "hw", "--transport", "fido", "--firmware-version", "info")
		h.wantErr(t, "PHY record")
	}
}

func TestFirmwareVersionRequiresReadback(t *testing.T) {
	card := &fakeCard{answer: func(p []byte) []byte {
		if p[1] == insRescueRead && p[2] == 0x0a {
			return ok(0, 5, 3, 0, 5, 3, 0, 5, 3, 0x0c, 0x1f)
		}

		return ok()
	}}
	h := newHarness(t)
	h.cards["RS-Key 00"] = card
	h.run(t, 1, "hw", "--firmware-version", "1.2.3")
	h.wantErr(t, "read back")

	if !card.sent(insRescueWrite) || card.sent(insVendorReboot) {
		t.Fatal("unexpected write or reboot")
	}
}
