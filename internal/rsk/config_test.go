// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

func TestPHYRecord(t *testing.T) {
	record := []byte{0x00, 4, 0x10, 0x50, 0x04, 0x07, tagUSBProduct, 4, 'K', 'e', 'y', 0, 0x06, 2, 0, 0, tagLEDGPIO, 1, 16}
	p := parsePHY(record)

	if !bytes.Equal(p.bytes(), record) {
		t.Errorf("round trip = % x", p.bytes())
	}

	p.set(tagLEDGPIO, 22)
	p.set(tagLEDDriver, ledDrivers["ws2812"])

	if err := p.setString(tagUSBManufacturer, "Acme"); err != nil {
		t.Fatal(err)
	}

	want := slices.Concat(record[:len(record)-1], []byte{22, tagLEDDriver, 1, 3, tagUSBManufacturer, 5}, []byte("Acme\x00"))
	if !bytes.Equal(p.bytes(), want) {
		t.Errorf("record = % x, want % x", p.bytes(), want)
	}

	// The firmware stops at a TLV that runs past the end.
	if got := parsePHY([]byte{0x06, 2, 0, 0, tagLEDGPIO, 4, 1, 2}).bytes(); !bytes.Equal(got, []byte{0x06, 2, 0, 0}) {
		t.Errorf("cut record = % x", got)
	}
}

func TestPHYNumbersMatchTheFirmware(t *testing.T) {
	if ledDrivers["gpio"] != 1 || ledDrivers["pimoroni"] != 2 || ledDrivers["ws2812"] != 3 || len(ledDrivers) != 3 {
		t.Errorf("drivers = %v", ledDrivers)
	}

	if ledOrders["rgb"] != 0 || ledOrders["grb"] != 1 || len(ledOrders) != 2 {
		t.Errorf("orders = %v", ledOrders)
	}
}

// configCard holds a phy and an LED record and answers a write with status.
func configCard(status uint16) *fakeCard {
	return &fakeCard{answer: func(apdu []byte) []byte {
		switch {
		case apdu[0] == 0x80 && apdu[1] == insRescueRead:
			return ok(tagLEDGPIO, 1, 16)
		case apdu[1] == insGetLED:
			return ok(make([]byte, ledConfLen)...)
		case apdu[1] == insRescueWrite, apdu[1] == insSetLED:
			return sw(status)
		}

		return ok()
	}}
}

func (c *fakeCard) sent(ins byte) bool {
	return slices.ContainsFunc(c.seen, func(apdu []byte) bool { return apdu[1] == ins })
}

func TestHWRefusesBadValues(t *testing.T) {
	for _, args := range [][]string{
		{"--led-pin", "30"}, {"--led-pin", "-1"}, {"--led-num", "0"}, {"--led-num", "256"},
		{"--touch-timeout", "9"}, {"--touch-timeout", "256"}, {"--product", ""}, {"--manufacturer", strings.Repeat("x", 31)},
	} {
		c := configCard(0x9000)
		h := newHarness(t)
		h.cards["RS-Key 00"] = c
		h.run(t, 1, append([]string{"hw"}, args...)...)

		if c.sent(insRescueWrite) {
			t.Errorf("%q was written", args)
		}
	}
}

func TestHWShow(t *testing.T) {
	c := &fakeCard{answer: func(apdu []byte) []byte {
		if apdu[1] == insRescueRead {
			return ok(slices.Concat([]byte{tagLEDDriver, 1, 3, tagUSBProduct, 14}, []byte("\x1b]0;pwn\x07evil\x00\x00"), []byte{tagPresenceTimeout, 1, 45})...)
		}

		return ok()
	}}
	h := newHarness(t)
	h.cards["RS-Key 00"] = c
	h.run(t, 0, "hw", "--get")
	h.wantOut(t, "driver  ws2812")
	h.wantOut(t, "evil")
	h.wantOut(t, "touch   45s")
	h.wantOut(t, "mfr     (build/VID default)")

	if strings.Contains(h.out.String(), "\x1b") || c.sent(insRescueWrite) {
		t.Errorf("stdout = %q", h.out)
	}
}

func TestFixedLEDDriverIsShownNotWritten(t *testing.T) {
	key := newFakeKey(t)
	stored := []byte{tagLEDDriver, 1, 3}
	key.answers[vendorConfigRead] = fields{1: stored, 2: fields{tagLEDDriver: romuLEDDriver}}
	h := newHarness(t, key)
	h.run(t, 0, "hw", "--transport", "fido")
	h.wantOut(t, "driver  rgb_gpio")
	h.wantOut(t, "pin     (fixed by board)")

	h.run(t, 0, "hw", "--transport", "fido", "--touch-timeout", "45")

	if got := key.config[configTargetPHY]; !bytes.Equal(got, append(stored, tagPresenceTimeout, 1, 45)) {
		t.Errorf("wrote % x", got)
	}
}

func TestLEDBlockChangesOneStatus(t *testing.T) {
	var b ledBlock
	if err := b.apply(ledOptions{status: 2, color: "blue", brightness: new(200)}); err != nil {
		t.Fatal(err)
	}

	if want := (ledBlock{10: ledColors["blue"], 11: 200}); b != want {
		t.Errorf("block = % x, want % x", b, want)
	}

	if err := b.apply(ledOptions{steady: true}); err != nil || b[0] != 1 {
		t.Errorf("steady: %v, %d", err, b[0])
	}

	if err := b.apply(ledOptions{blink: true}); err != nil || b[0] != 0 {
		t.Errorf("blink: %v, %d", err, b[0])
	}

	for _, o := range []ledOptions{{brightness: new(256)}, {brightness: new(-1)}, {speed: new(-1)}, {speed: new(256)}} {
		if b.apply(o) == nil {
			t.Errorf("accepted %+v", o)
		}
	}
}

func TestConfigWritesNameTheLock(t *testing.T) {
	const locked = "configuration lock is set. Clear it with its code (`" + clearConfigLock + "`)"

	for _, tc := range []struct {
		args   []string
		record string
		write  byte
		target int64
	}{
		{[]string{"hw", "--led-pin", "22"}, "phy", insRescueWrite, configTargetPHY},
		{[]string{"led", "--color", "red"}, "LED", insSetLED, configTargetLED},
	} {
		for _, status := range []uint16{0x9000, 0x6986, 0x6f00} {
			c := configCard(status)
			h := newHarness(t)
			h.cards["RS-Key 00"] = c
			h.run(t, map[uint16]int{0x9000: 0, 0x6986: 1, 0x6f00: 1}[status], tc.args...)

			if !c.sent(tc.write) {
				t.Errorf("%s: nothing written", tc.record)
			}

			if status != 0x9000 && c.sent(insVendorReboot) {
				t.Errorf("%s: rebooted after a refusal", tc.record)
			}

			switch status {
			case 0x6986:
				h.wantErr(t, tc.record+" write refused (6986)")
				h.wantErr(t, locked)
			case 0x6f00:
				h.wantErr(t, "6F00")
			}

			if status != 0x6986 && strings.Contains(h.err.String(), "configuration lock") {
				t.Errorf("%s, %04x: blamed the lock", tc.record, status)
			}
		}

		for _, status := range []byte{0, stNotAllowed, stOperationDenied} {
			key := newFakeKey(t)
			key.config[configTargetPHY] = []byte{tagLEDGPIO, 1, 16}
			key.config[configTargetLED] = make([]byte, ledConfLen)
			before := bytes.Clone(key.config[tc.target])
			h := newHarness(t, key)

			if status != 0 {
				key.refuse[vendorConfigWrite] = status
			}

			h.run(t, min(int(status), 1), append(tc.args, "--transport", "fido")...)

			switch status {
			case 0:
				if bytes.Equal(key.config[tc.target], before) {
					t.Errorf("%s: nothing written over FIDO", tc.record)
				}
			case stNotAllowed:
				h.wantErr(t, tc.record+" write refused (0x30)")
				h.wantErr(t, locked)
			default:
				h.wantErr(t, "denied")
			}

			if status != stNotAllowed && strings.Contains(h.err.String(), "configuration lock") {
				t.Errorf("%s, %#x: blamed the lock", tc.record, status)
			}
		}
	}
}

func TestHWRebootsOnlyWhenAsked(t *testing.T) {
	for _, tc := range []struct {
		args   []string
		reboot bool
	}{{nil, true}, {[]string{"--no-reboot"}, false}} {
		c := configCard(0x9000)
		h := newHarness(t)
		h.cards["RS-Key 00"] = c
		h.run(t, 0, append([]string{"hw", "--led-pin", "22"}, tc.args...)...)

		if c.sent(insVendorReboot) != tc.reboot {
			t.Errorf("%q: reboot = %v", tc.args, !tc.reboot)
		}
	}
}
