// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
)

// releaseKey is firmware with the given bcdDevice that knows only command.
func releaseKey(t *testing.T, release uint16, command byte) *fakeKey {
	t.Helper()

	key := newFakeKey(t)
	key.release, key.command = release, command

	return key
}

// The fake checks the PIN authentication of every request over its own command.
func TestVendorCommandFollowsTheRelease(t *testing.T) {
	for release, command := range map[uint16]byte{
		0x0c16: 0x41, 0x0c1a: 0x41, 0x0c1b: 0x52, 0x0c1c: 0x52, 0xffff: 0x52,
	} {
		key := releaseKey(t, release, command)
		key.pin = testPIN
		key.config[configTargetLED] = make([]byte, ledConfLen)
		h := newHarness(t, key)
		h.run(t, 0, "led", "--transport", "fido", "--color", "red", "--pin", testPIN)
		h.run(t, 0, "backup", "export", "--pin", testPIN)

		if key.config[configTargetLED][2] != ledColors["red"] {
			t.Errorf("%#04x: nothing written", release)
		}

		if len(slices.Compact(key.vendorSeen)) != 1 || key.vendorSeen[0] != command {
			t.Errorf("%#x: sent commands %#x, want only %#x", release, key.vendorSeen, command)
		}
	}
}

func TestRejectedVendorCommandIsNotRetried(t *testing.T) {
	for _, tc := range []struct {
		release        uint16
		sent, accepted byte
		want           string
	}{
		{0x0c1a, 0x41, 0x52, "error: vendor command 0x41 rejected"},
		{0x0c1b, 0x52, 0x41, "error: vendor command 0x52 rejected"},
	} {
		key := releaseKey(t, tc.release, tc.accepted)
		h := newHarness(t, key)
		h.run(t, 1, "backup", "finalize")
		h.wantErr(t, tc.want)

		if !bytes.Equal(key.vendorSeen, []byte{tc.sent}) || key.sealed || h.out.Len() != 0 {
			t.Errorf("%#x: sent %#x, stdout %q", tc.release, key.vendorSeen, h.out)
		}
	}
}

func TestUnknownReleaseSendsNothing(t *testing.T) {
	key := releaseKey(t, 0, 0x52)
	key.pin = testPIN
	h := newHarness(t, key)
	h.run(t, 1, "backup", "finalize", "--pin", testPIN)
	h.wantErr(t, "bcdDevice")

	if len(key.vendorSeen) != 0 || len(key.permissions) != 0 {
		t.Errorf("sent %#x and asked for %d tokens", key.vendorSeen, len(key.permissions))
	}
}

func TestStatusKeepsGetInfoWithoutTheVendorCommand(t *testing.T) {
	for release, want := range map[uint16]string{0: "bcdDevice", 0x0c1a: "0x41 rejected", 0x0c1b: "0x52 rejected"} {
		h := newHarness(t, releaseKey(t, release, 0x7e))
		h.run(t, 0, "status")
		h.wantOut(t, "FIDO_2_1")
		h.wantErr(t, want)

		if strings.Contains(h.out.String(), "backup   :") {
			t.Errorf("%#x: invented a backup state", release)
		}

		h.run(t, 0, "status", "--json")
		h.wantOut(t, `"versions":["FIDO_2_0","FIDO_2_1","FIDO_2_3"]`)
		h.wantOut(t, `"error":"vendor command`)
	}
}

func TestInventoryUsesTheReleaseOfEachKey(t *testing.T) {
	current, unknown, old := releaseKey(t, 0x0c1b, 0x52), releaseKey(t, 0, 0x52), releaseKey(t, 0x0c16, 0x41)
	h := newHarness(t, current, unknown, old)
	h.run(t, 0, "inventory", "list", "--json")

	lines := strings.Split(strings.TrimSpace(h.out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("records = %q", lines)
	}

	for i, want := range []string{`"bcd_device":"0x0c1b"`, "cannot read USB bcdDevice", `"bcd_device":"0x0c16"`} {
		if !strings.Contains(lines[i], want) || !strings.Contains(lines[i], "FIDO_2_1") ||
			strings.Contains(lines[i], `"org_attestation"`) != (i != 1) {
			t.Errorf("record %d = %s", i, lines[i])
		}
	}

	if !bytes.Equal(current.vendorSeen, []byte{0x52, 0x52}) || len(unknown.vendorSeen) != 0 || !bytes.Equal(old.vendorSeen, []byte{0x41, 0x41}) {
		t.Errorf("sent %#x, %#x, %#x", current.vendorSeen, unknown.vendorSeen, old.vendorSeen)
	}
}

// A key may come back from a replug with other firmware.
func TestReplugReadsTheReleaseAgain(t *testing.T) {
	h := newHarness(t, newFakeKey(t))
	polls := [][]hidInfo{{{Path: "0", Release: 0x0c16}}, {}, {{Path: "0", Release: 0x0c1b}}}
	h.ListHID = func(context.Context) ([]hidInfo, error) {
		found := polls[0]
		polls = polls[1:]

		return found, nil
	}

	if s := h.awaitReplug(t.Context()); s == nil || s.release != 0x0c1b {
		t.Errorf("session = %+v", s)
	}
}
