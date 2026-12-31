// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestMSEChannelRetry(t *testing.T) {
	for name, tc := range map[string]struct {
		mse, load *byte // forced statuses
		busy      int
		log       []byte
		want      string
	}{
		"free":                {log: []byte{vendorMSE, vendorExport}},
		"abandoned":           {busy: 1, log: []byte{vendorMSE, vendorLoad, vendorMSE, vendorExport}},
		"live":                {mse: new(byte(stNotAllowed)), log: []byte{vendorMSE, vendorLoad, vendorMSE}, want: "MSE channel busy"},
		"missing parameter":   {mse: new(byte(stMissingParameter)), log: []byte{vendorMSE}, want: "MSE failed"},
		"denied":              {mse: new(byte(stOperationDenied)), log: []byte{vendorMSE}, want: "MSE failed"},
		"PIN required":        {mse: new(byte(stPINRequired)), log: []byte{vendorMSE}, want: "MSE failed"},
		"cleanup accepted":    {mse: new(byte(stNotAllowed)), load: new(byte(0)), log: []byte{vendorMSE, vendorLoad}, want: "cleanup failed"},
		"cleanup denied":      {mse: new(byte(stNotAllowed)), load: new(byte(stOperationDenied)), log: []byte{vendorMSE, vendorLoad}, want: "cleanup failed"},
		"cleanup not allowed": {mse: new(byte(stNotAllowed)), load: new(byte(stNotAllowed)), log: []byte{vendorMSE, vendorLoad}, want: "cleanup failed"},
		"cleanup needs a PIN": {mse: new(byte(stNotAllowed)), load: new(byte(stPINRequired)), log: []byte{vendorMSE, vendorLoad}, want: "cleanup failed"},
	} {
		t.Run(name, func(t *testing.T) {
			key := newFakeKey(t)
			key.busyMSE = tc.busy

			if tc.mse != nil {
				key.refuse[vendorMSE] = *tc.mse
			}

			if tc.load != nil {
				key.refuse[vendorLoad] = *tc.load
			}

			h := newHarness(t, key)
			h.run(t, min(len(tc.want), 1), "backup", "export")
			h.wantErr(t, tc.want)

			if !slices.Equal(key.log, tc.log) {
				t.Errorf("sent %#x, want %#x", key.log, tc.log)
			}
		})
	}
}

func TestBackupRefusals(t *testing.T) {
	key := newFakeKey(t)
	h := newHarness(t, key)

	key.refuse[vendorExport] = stNotAllowed

	h.run(t, 1, "backup", "export")
	h.wantErr(t, "already sealed")

	for _, args := range [][]string{
		{"backup", "restore", "--mnemonic", strings.Repeat("abandon ", 24)},
		{"backup", "restore", "--mnemonic", strings.Repeat("abandon ", 11) + "about"}, // a valid 16-byte phrase
		{"backup", "export", "--scheme", "slip39", "--threshold", "4", "--shares", "3"},
		{"backup", "export", "--scheme", "slip39", "--threshold", "1", "--shares", "3"},
	} {
		h.binds = nil
		h.run(t, 1, args...)

		if len(h.binds) != 0 {
			t.Errorf("%q opened the key", args)
		}
	}

	h.run(t, 0, "backup", "status")
	h.wantOut(t, "sealed   : False\nhas_seed : True\n")
}

func TestLockEnableTakesOnlyThePhrase(t *testing.T) {
	for typed, locks := range map[string]bool{
		"": false, "y": false, "yes": false, "lock-seed": false, "LOCK": false, "LOCK-SEED!": false, "LOCK-SEED": true,
	} {
		key := lockedKey(t)
		h := newHarness(t, key)
		h.In = strings.NewReader(typed + "\n")
		code := h.Main(t.Context(), []string{"lock", "enable", "--pin", testPIN})

		if (code == 0) != locks || (key.lockKey != nil) != locks {
			t.Errorf("%q: status %d, lock key %x", typed, code, key.lockKey)
		}
	}
}

func TestLockEnableNeedsAnUnlockedSeed(t *testing.T) {
	for want, state := range map[string]fields{
		"already locked": {1: false, 2: false, 3: true, 4: false},
		"no seed":        {1: false, 2: false, 3: false, 4: false},
		"too old":        {1: false, 2: true},
	} {
		key := lockedKey(t)
		key.answers[vendorState] = state
		h := newHarness(t, key)
		h.In = strings.NewReader("LOCK-SEED\n")
		h.run(t, 1, "lock", "enable", "--pin", testPIN)
		h.wantErr(t, want)

		if key.lockKey != nil || strings.Contains(h.out.String(), "LOCK KEY") {
			t.Errorf("%s: went on", want)
		}
	}
}

func TestLockKeyFileIsPrivate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lock.key")
	key := lockedKey(t)
	h := newHarness(t, key)
	h.In = strings.NewReader("LOCK-SEED\n")
	h.run(t, 0, "lock", "enable", "--pin", testPIN, "--key-out", path)

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if want := hex.EncodeToString(key.lockKey) + "\n"; string(data) != want {
		t.Error("the file does not hold the lock key")
	}

	h.run(t, 0, "lock", "unlock", "--key-hex", strings.TrimSpace(string(data)))
	h.run(t, 1, "lock", "unlock", "--key-hex", strings.Repeat("00", 32))
	h.wantErr(t, "wrong key?")

	if runtime.GOOS == "windows" {
		return // no Unix modes, and symlinks need a privilege
	}

	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, %v", info.Mode(), err)
	}

	target, link := filepath.Join(dir, "victim"), filepath.Join(dir, "link")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	if err := writeSecretFile(link, []byte("x")); err == nil {
		t.Error("wrote through a symlink")
	}

	if data, err := os.ReadFile(target); err != nil || !bytes.Equal(data, []byte("keep")) {
		t.Errorf("target = %q, %v", data, err)
	}
}
