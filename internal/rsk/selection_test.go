// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"context"
	"strings"
	"testing"
)

func TestResolvePIN(t *testing.T) {
	for name, tc := range map[string]struct {
		flag     string
		hasPIN   *bool
		noTTY    bool
		entered  string
		required bool
		want     string
		fails    bool
		prompts  int
	}{
		"the flag wins":               {flag: "1234", hasPIN: new(true), want: "1234"},
		"the flag wins without PIN":   {flag: "1234", hasPIN: new(false), required: true, want: "1234"},
		"no PIN on the key":           {hasPIN: new(false)},
		"no PIN but required":         {hasPIN: new(false), required: true, fails: true},
		"prompted":                    {hasPIN: new(true), entered: "s3cret", want: "s3cret", prompts: 1},
		"prompted on unknown state":   {entered: "abcd", want: "abcd", prompts: 1},
		"empty answer":                {hasPIN: new(true), prompts: 1},
		"empty answer but required":   {hasPIN: new(true), required: true, fails: true, prompts: 1},
		"not a terminal":              {hasPIN: new(true), noTTY: true},
		"not a terminal but required": {hasPIN: new(true), noTTY: true, required: true, fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			var prompts []string

			h := newHarness(t)
			h.IsTTY = func() bool { return !tc.noTTY }
			h.ReadPassword = func(_ context.Context, prompt string) (string, error) {
				prompts = append(prompts, prompt)
				return tc.entered, nil
			}

			got, err := h.resolvePIN(t.Context(), tc.flag, tc.hasPIN, "Current PIN: ", tc.required)
			if got != tc.want || (err != nil) != tc.fails {
				t.Errorf("got %q, %v", got, err)
			}

			if len(prompts) != tc.prompts || (tc.prompts == 1 && prompts[0] != "Current PIN: ") {
				t.Errorf("prompts = %q", prompts)
			}
		})
	}
}

func TestConfirmTakesOnlyTheToken(t *testing.T) {
	for typed, ok := range map[string]bool{
		"REVOKE-BOOTKEY\n": true, "  REVOKE-BOOTKEY \n": true, "REVOKE-BOOTKEY": true,
		"": false, "\n": false, "y\n": false, "yes\n": false, "revoke-bootkey\n": false,
		"REVOKE-BOOTKEY!\n": false, "REVOKE\n": false, "REVOKE-BOOTKEY REVOKE-BOOTKEY\n": false,
	} {
		h := newHarness(t)
		h.In = strings.NewReader(typed)

		if err := h.confirm(t.Context(), "REVOKE-BOOTKEY"); (err == nil) != ok {
			t.Errorf("%q: %v", typed, err)
		}

		h.wantOut(t, "irreversible. Type exactly  REVOKE-BOOTKEY")
	}
}

func TestSanitize(t *testing.T) {
	for text, want := range map[string]string{
		"FIDO_2_0, U2F_V2":        "FIDO_2_0, U2F_V2",
		"\x1b]0;pwn\x07\x1b[2Jok": "\ufffd]0;pwn\ufffd\ufffd[2Jok",
		"alice\u202e0.2_ODIF":     "alice\ufffd0.2_ODIF",
		"ключ é":                  "ключ é",
	} {
		if got := sanitize(text); got != want {
			t.Errorf("sanitize(%q) = %q, want %q", text, got, want)
		}
	}
}

// Reads may take the first of two keys; the refusing half is
// TestDestructiveCommandsRefuseTwoDevices.
func TestReadsWorkWithTwoDevices(t *testing.T) {
	for _, args := range [][]string{
		{"audit", "log"}, {"audit", "status"}, {"backup", "status"}, {"lock", "status"}, {"storage", "status"},
		{"led"}, {"led", "--get", "--color", "red"}, {"led", "--transport", "fido", "--get"},
		{"fido", "attestation", "status"}, {"fido", "list-passkeys", "--pin", testPIN}, {"bench", "sign"}, {"status"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			h := newHarness(t, lockedKey(t), lockedKey(t))
			h.cards["RS-Key 00"] = &fakeCard{answer: func([]byte) []byte { return sw(0x6a82) }}
			h.cards["RS-Key 01"] = &fakeCard{answer: func([]byte) []byte { t.Error("used the second reader"); return sw(0x6a82) }}

			h.Main(t.Context(), args)

			if len(h.binds) == 0 || strings.Contains(h.err.String(), "more than one") {
				t.Errorf("refused a read: %s", h.err)
			}
		})
	}
}

func TestNoDevice(t *testing.T) {
	h := newHarness(t)
	h.run(t, 1, "lock", "status")
	h.wantErr(t, "no FIDO HID device")
	h.run(t, 1, "led")
	h.wantErr(t, "no PC/SC readers")
}

func TestReaderSelection(t *testing.T) {
	foreign := []string{"Some Vendor CCID 00 00", "Some Vendor CCID (12345678) 00 00"}

	for _, tc := range []struct {
		readers []string
		want    string // the reader an exclusive command takes
		problem string
	}{
		{append(foreign, "RS-Key Security Key 01 00"), "RS-Key Security Key 01 00", ""},
		{append(foreign, "RSK Security Key 00 00"), "RSK Security Key 00 00", ""},
		{append(foreign, "Some Vendor CCID (rs-key-0001) 00 00"), "Some Vendor CCID (rs-key-0001) 00 00", ""},
		{[]string{"RS-Key Security Key 00 00", "RS-Key Security Key 01 00"}, "", "more than one"},
		{[]string{"RS-Key Security Key 00 00", "Some Vendor CCID (rs-key-0001) 01 00"}, "", "more than one"},
		{foreign, "", "no RS-Key PC/SC reader"},
		{[]string{"Some Vendor CCID (rs-key-00010) 00 00"}, "", "no RS-Key PC/SC reader"},
	} {
		h := newHarness(t)
		h.ListReaders = func() ([]string, error) { return tc.readers, nil }

		got, err := h.findReader(true)
		if got != tc.want || (err != nil) != (tc.problem != "") || (err != nil && !strings.Contains(err.Error(), tc.problem)) {
			t.Errorf("%q: got %q, %v", tc.readers, got, err)
		}

		if tc.problem == "more than one" {
			if got, err := h.findReader(false); got != tc.readers[0] || err != nil {
				t.Errorf("a read got %q, %v", got, err)
			}
		}
	}
}
