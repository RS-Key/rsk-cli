// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/telesma-app/iso7816"
)

func fromHex(t *testing.T, text string) []byte {
	t.Helper()

	data, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}

	return data
}

func bootCard(t *testing.T, boot string) *fakeCard {
	t.Helper()

	answers := map[string][]byte{
		"00a4040008a0583fc19b7e4f2100": rescueInfo,
		"801e030100":                   ok(fromHex(t, boot)...),
		"801e060000":                   ok(1, 4, 48),
		"801e020000":                   ok(make([]byte, 20)...),
	}

	return &fakeCard{answer: func(apdu []byte) []byte {
		answer, known := answers[hex.EncodeToString(apdu)]
		if !known {
			t.Errorf("unexpected APDU %x", apdu)
		}

		return answer
	}}
}

func TestStatusSeparatesPageLocksFromHardening(t *testing.T) {
	h := newHarness(t)
	h.cards["RS-Key 00"] = bootCard(t, "010000010100")
	h.run(t, 0, "status")
	h.wantOut(t, "serial     : "+fakeSerial)
	h.wantOut(t, "ENABLED (policy unconfirmed)")
	h.wantOut(t, "page 1: complete, page 2: complete")
	h.wantOut(t, "hardening: incomplete")
	h.wantOut(t, "rollback : required  boot version 4/48")

	h.run(t, 0, "status", "--json")

	var got map[string]any
	if err := json.Unmarshal(h.out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}

	if got["serial"] != fakeSerial {
		t.Errorf("serial = %v", got["serial"])
	}

	h.wantOut(t, `"policy":{"page1_lock_complete":true,"page2_lock_complete":true,"hardening_complete":false}`)
	h.wantOut(t, `"rollback":{"required":true,"version":4,"capacity":48}`)

	h.run(t, 0, "inventory", "list")
	h.wantOut(t, "hardening: incomplete")
}

func TestStatusWithoutCCID(t *testing.T) {
	h := newHarness(t, newFakeKey(t))
	h.run(t, 0, "status", "--json")
	h.wantOut(t, `"secure_boot":null,"serial":null`)
}

func TestBootPolicyText(t *testing.T) {
	for data, want := range map[string][]string{
		"010000":       {"ENABLED", "details unavailable"},
		"010100":       {"LOCKED", "details unavailable"},
		"000000":       {"not enabled"},
		"010000ff0001": {"ENABLED", "page 1: unknown, page 2: incomplete", "hardening: complete"},
		"010100010101": {"LOCKED", "page 1: complete, page 2: complete"},
	} {
		h := newHarness(t)

		boot := parseSecureBoot(iso7816.Response{Data: fromHex(t, data), Status: swOK})
		if boot == nil {
			t.Errorf("%s: refused", data)
			continue
		}

		h.printSecureBoot(boot, "")

		for _, text := range want {
			h.wantOut(t, text)
		}

		if strings.Contains(h.out.String(), "LOCKED") != (data[2:4] == "01") {
			t.Errorf("%s: %s", data, h.out)
		}
	}
}

func TestContradictoryBootReportIsUnavailable(t *testing.T) {
	for _, data := range []string{
		"", "0101", "000100", "020100", "01000001", "0100000101", "010100010100", "010100ff0101",
		"010000010201", "010000010102", "01010001010100",
	} {
		if boot := parseSecureBoot(iso7816.Response{Data: fromHex(t, data), Status: swOK}); boot != nil {
			t.Errorf("%s: accepted as %+v", data, boot)
		}
	}
}

func TestRescueSerial(t *testing.T) {
	data := rescueInfo[:12]

	for _, tc := range []struct {
		response iso7816.Response
		want     string
	}{
		{iso7816.Response{Data: data, Status: swOK}, fakeSerial},
		{iso7816.Response{Data: data[:11], Status: swOK}, ""},
		{iso7816.Response{Data: data, Status: 0x6a82}, ""},
	} {
		if got := rescueSerial(tc.response); got != tc.want {
			t.Errorf("serial = %q, want %q", got, tc.want)
		}
	}
}

// Absent members mean older firmware and must not read as false.
func TestDeviceStateMembers(t *testing.T) {
	const at = "scrub re-arm was REFUSED"

	for _, tc := range []struct {
		state   fields
		want    string
		refused bool
	}{
		{fields{1: true, 2: true}, `"backup":{"sealed":true,"has_seed":true}}`, false},
		{fields{1: false, 2: true, 3: true, 4: false}, `"backup":{"sealed":false,"has_seed":true},"lock":{"locked":true,"unlocked":false}}`, false},
		{fields{1: false, 2: true, 3: false, 4: true, 5: false}, `"lock":{"locked":false,"unlocked":true},"rescrub_refused":false}`, false},
		{fields{1: false, 2: true, 3: false, 4: false, 5: true}, `"rescrub_refused":true}`, true},
	} {
		key := newFakeKey(t)
		key.answers[vendorState] = tc.state
		h := newHarness(t, key)
		h.run(t, 0, "status", "--json")
		h.wantOut(t, tc.want)
		h.run(t, 0, "status")

		if strings.Contains(h.out.String(), at) != tc.refused || strings.Contains(h.out.String(), "at-rest") != tc.refused {
			t.Errorf("%v: %s", tc.state, h.out)
		}
	}
}

func TestInventoryShowsTheAttestation(t *testing.T) {
	hash := make([]byte, 32)
	hash[0] = 0xab

	for _, tc := range []struct {
		answer fields
		want   string
	}{
		{fields{1: true, 2: hash}, "installed  chain sha256 ab00000000000000…"},
		{fields{1: true}, "installed  chain UNUSABLE (see `rsk fido attestation status`)"},
		{fields{1: false}, "not installed"},
		{fields{1: false, 3: true}, "P-256 not installed  PQ records present"},
	} {
		key := newFakeKey(t)
		key.answers[vendorAttState] = tc.answer
		h := newHarness(t, key)
		h.run(t, 0, "inventory", "list")

		lines := strings.Split(strings.TrimSpace(h.out.String()), "\n")
		if got := lines[len(lines)-1]; got != "  org attest : "+tc.want {
			t.Errorf("last line = %q, want %q", got, tc.want)
		}
	}
}

func TestInventoryMergesOnlyOneKey(t *testing.T) {
	h := newHarness(t, newFakeKey(t))
	h.cards["RS-Key 00"] = bootCard(t, "010000")
	h.run(t, 0, "inventory", "list")
	h.wantOut(t, "device "+fakeSerial+"  (ccid+hid)")

	h.cards["RS-Key 01"] = bootCard(t, "010000")
	h.run(t, 0, "inventory", "list")
	h.wantOut(t, "several keys connected")

	if strings.Contains(h.out.String(), "ccid+hid") {
		t.Error("guessed which card belongs to the key")
	}

	h = newHarness(t)
	h.run(t, 1, "inventory", "list")
	h.wantErr(t, "no RS-Key found")
}
