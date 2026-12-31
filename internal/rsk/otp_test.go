// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

func TestOTPBurnSequence(t *testing.T) {
	b := &otpBoard{rows: map[int]uint32{}}
	h := newBoard(t, b, "BURN-OTP-PAGE58")
	h.run(t, 0, "otp", "burn")

	writes := h.otpWrites()
	if len(writes) != 4 || slices.ContainsFunc(writes, func(w string) bool { return strings.HasPrefix(w, "set") }) {
		t.Errorf("writes = %q, want four loads: the firmware seals page 58, not the host", writes)
	}

	if last := h.tools[len(h.tools)-1]; !slices.Equal(last, []string{"picotool", "reboot", "-a"}) {
		t.Errorf("last call = %q, want the reboot", last)
	}

	for _, row := range []string{"0xe80", "0xe8f", "0xe90", "0xe9f"} {
		if !slices.ContainsFunc(h.tools, func(args []string) bool {
			return slices.Equal(args[1:], []string{"otp", "get", "-e", "-n", row})
		}) {
			t.Errorf("key row %s was not read back", row)
		}
	}
}

func TestOTPBurnStopsAtTheFirstBadReadback(t *testing.T) {
	for name, tc := range map[string]struct{ row, loads int }{
		"device key": {devkRow, 1}, "master key": {mkekRow + 15, 2},
		"first chaff": {devkRow + chaffOffset, 3}, "second chaff": {mkekRow + chaffOffset, 4},
	} {
		t.Run(name, func(t *testing.T) {
			b := &otpBoard{rows: map[int]uint32{}, tear: func(row int, v uint32) uint32 {
				if row == tc.row {
					return v ^ 1
				}

				return v
			}}
			h := newBoard(t, b, "BURN-OTP-PAGE58")
			h.run(t, 1, "otp", "burn")
			h.wantErr(t, "OTP readback failed")

			if got := len(h.otpWrites()); got != tc.loads {
				t.Errorf("%d loads, want %d", got, tc.loads)
			}

			if strings.Contains(h.out.String(), "independently read back") ||
				slices.ContainsFunc(h.tools, func(args []string) bool { return args[1] == "reboot" }) {
				t.Error("went on after a failed readback")
			}
		})
	}
}

func TestOTPBurnWritesNothingUnlessConfirmed(t *testing.T) {
	h := newBoard(t, &otpBoard{rows: map[int]uint32{}}, "")
	h.run(t, 0, "otp", "burn", "--dry-run")

	if h.wrote() || h.prompted() {
		t.Error("a dry run prompted or wrote")
	}

	h = newBoard(t, &otpBoard{rows: map[int]uint32{}}, "BURN")
	h.run(t, 1, "otp", "burn")
	h.wantErr(t, "confirmation mismatch")

	if h.wrote() {
		t.Error("burned without the confirmation")
	}
}

func TestOTPBurnNeedsEveryRowBlank(t *testing.T) {
	for _, row := range []int{
		devkRow, mkekRow + 15, devkRow + chaffOffset, mkekRow + chaffOffset + 15, page58Lock - 1, page58Lock,
	} {
		h := newBoard(t, &otpBoard{rows: map[int]uint32{row: 0x123456}}, "BURN-OTP-PAGE58")
		h.run(t, 1, "otp", "burn")
		h.wantErr(t, "is not blank")

		if h.wrote() || h.prompted() {
			t.Errorf("got past a used row %#x", row)
		}

		if text := h.out.String() + h.err.String(); strings.Contains(text, "123456") {
			t.Errorf("printed a key word: %s", text)
		}
	}

	h := newHarness(t)
	h.tool = func(args []string) execResult {
		if args[1] == "info" {
			return execResult{}
		}

		return execResult{Code: 1}
	}
	h.run(t, 1, "otp", "burn")
	h.wantErr(t, "unreadable")
}

func TestPreOTPActions(t *testing.T) {
	if got := preOTPActions(0); len(got) != 0 {
		t.Errorf("nothing left, but actions = %q", got)
	}

	// FIDO, device key, PIV, OATH, OTP and storage bits of rsk-rescue.
	for i, want := range []string{"FIDO", "device key", "PIV", "OATH", "OTP slots", "storage authority"} {
		if got := preOTPActions(1 << i); len(got) != 1 || !strings.HasPrefix(got[0], want) {
			t.Errorf("bit %d = %q, want one %q action", i, got, want)
		}
	}

	if got := preOTPActions(0x09); len(got) != 2 {
		t.Errorf("two bits = %q", got)
	}

	if got := preOTPActions(0xffff); len(got) != 1 || !strings.Contains(got[0], "rsk otp burn") {
		t.Errorf("unchecked boot = %q", got)
	}

	if got := preOTPActions(0xfffe); len(got) != 1 || !strings.Contains(got[0], "replug") || strings.Contains(got[0], "rsk otp burn") {
		t.Errorf("unreadable key = %q", got)
	}
}

const (
	latchedRow = 0x3d3d3d
	oldLockRow = 0x3c3c3c
)

// rescueApplet answers as rsk-rescue does: key, lock row, then the pre-burn
// verdict, all before the touch.
type rescueApplet struct {
	left       uint16
	row        int
	noKey      bool
	unreadable bool
	burnt      bool
	short      bool // no serial in the SELECT response
}

func sw(status uint16) []byte { return binary.BigEndian.AppendUint16(nil, status) }

func (r *rescueApplet) card(t *testing.T) *fakeCard {
	t.Helper()

	return &fakeCard{answer: func(apdu []byte) []byte {
		switch {
		case apdu[1] == 0xa4 && r.short:
			return ok()
		case apdu[1] == 0xa4:
			return rescueInfo
		case bytes.Equal(apdu, []byte{0x80, 0x1e, 0x07, 0, 0}):
			return append(binary.BigEndian.AppendUint16(nil, r.left), 0x90, 0)
		case !bytes.Equal(apdu, lockAPDU):
			t.Errorf("unexpected APDU % x", apdu)
			return sw(0x6d00)
		case r.noKey:
			return sw(0x6985)
		case r.unreadable:
			return sw(0x6400)
		case r.row == latchedRow:
			return ok()
		case r.row != 0 && r.row != oldLockRow, r.left != 0:
			return sw(0x6985)
		}

		r.row, r.burnt = latchedRow, true

		return ok()
	}}
}

var lockAPDU = []byte{0x80, 0x1b, 0x58, 0, 6, 'L', 'O', 'C', 'K', '5', '8', 0}

func (c *fakeCard) count(apdu []byte) int {
	n := 0

	for _, seen := range c.seen {
		if bytes.Equal(seen, apdu) {
			n++
		}
	}

	return n
}

// typist checks what had been sent by the time the operator answered.
type typist struct {
	io.Reader
	before func()
}

func (r *typist) Read(p []byte) (int, error) {
	r.before()
	return r.Reader.Read(p)
}

func TestLockPage58WhileRecordsRemain(t *testing.T) {
	for name, tc := range map[string]struct {
		applet rescueApplet
		code   int
		want   []string
		absent []string
	}{
		// A planted legacy OTP-PIN keeps READ 1E/07 at 0008 on a latched key.
		"latched":          {rescueApplet{left: 8, row: latchedRow}, 0, []string{"already locked and latched", "0008"}, nil},
		"blank row":        {rescueApplet{left: 1}, 2, []string{"replug once"}, nil},
		"old lock":         {rescueApplet{left: 1, row: oldLockRow}, 2, []string{"replug once"}, nil},
		"storage":          {rescueApplet{left: 0x20, row: oldLockRow}, 2, []string{"storage authority"}, nil},
		"unreadable key":   {rescueApplet{left: preOTPKeyUnreadable, row: latchedRow, noKey: true}, 2, []string{"fused key read", "rsk storage status"}, []string{"locked away"}},
		"unreadable latch": {rescueApplet{left: 4, row: latchedRow, unreadable: true}, 2, []string{"6400", "EXEC_ERROR"}, []string{"already locked"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			c := tc.applet.card(t)
			h.cards["RS-Key 00"] = c
			h.run(t, tc.code, "otp", "lock-page58")

			for _, text := range tc.want {
				h.wantOut(t, text)
			}

			for _, text := range tc.absent {
				if strings.Contains(h.out.String(), text) {
					t.Errorf("stdout contains %q: %s", text, h.out)
				}
			}

			if h.prompted() || tc.applet.burnt || c.count(lockAPDU) != 1 {
				t.Error("want one harmless OTP_LOCK and no prompt")
			}

			if !c.closed {
				t.Error("the card stayed open")
			}
		})
	}
}

func TestLockPage58SendsNothingBeforeTheConfirmation(t *testing.T) {
	for typed, want := range map[string]int{"no": 1, fakeSerial: 0} {
		applet := &rescueApplet{}
		h := newHarness(t)
		c := applet.card(t)
		h.cards["RS-Key 00"] = c
		h.In = &typist{strings.NewReader(typed + "\n"), func() {
			if c.count(lockAPDU) != 0 {
				t.Error("OTP_LOCK went out before the confirmation")
			}
		}}
		h.run(t, want, "otp", "lock-page58")

		if burnt := want == 0; applet.burnt != burnt || (c.count(lockAPDU) == 1) != burnt {
			t.Errorf("typed %q: burnt = %v", typed, applet.burnt)
		}
	}

	// Without a serial the operator types the fixed token.
	applet := &rescueApplet{short: true}
	h := newHarness(t)
	h.cards["RS-Key 00"] = applet.card(t)
	h.In = strings.NewReader("LOCK-PAGE58\n")
	h.run(t, 0, "otp", "lock-page58")
	h.wantOut(t, "serial unavailable")
}

func TestLockPage58DryRunSendsNoLock(t *testing.T) {
	for left, code := range map[uint16]int{0: 0, 8: 2} {
		h := newHarness(t)
		c := (&rescueApplet{left: left, row: latchedRow}).card(t)
		h.cards["RS-Key 00"] = c
		h.run(t, code, "otp", "lock-page58", "--dry-run")

		if c.count(lockAPDU) != 0 || h.prompted() {
			t.Errorf("left %#x: a dry run sent OTP_LOCK or prompted", left)
		}

		if left != 0 {
			h.wantOut(t, "cannot tell whether page 58")
		}
	}
}

func TestRollbackRequire(t *testing.T) {
	rollbackAPDU := []byte{0x80, 0x1b, 0x48, 0, 6, 'R', 'O', 'L', 'L', 'B', 'K', 0}

	for name, tc := range map[string]struct {
		state  []byte
		lock   uint16
		typed  string
		args   []string
		code   int
		locks  int
		output string
	}{
		"fuses":        {[]byte{0, 4, 48, 0x90, 0}, 0x9000, fakeSerial, nil, 0, 1, "boot version 4/48"},
		"wrong token":  {[]byte{0, 4, 48, 0x90, 0}, 0x9000, "ROLLBACK-REQUIRED", nil, 1, 0, ""},
		"dry run":      {[]byte{0, 4, 48, 0x90, 0}, 0x9000, "", []string{"--dry-run"}, 0, 0, "dry-run"},
		"already":      {[]byte{1, 4, 48, 0x90, 0}, 0x9000, "", nil, 0, 0, "already fused"},
		"refused":      {[]byte{0, 4, 48, 0x90, 0}, 0x6985, fakeSerial, nil, 2, 1, "secure boot is not enabled"},
		"old firmware": {[]byte{0x6a, 0x86}, 0x9000, "", nil, 1, 0, ""},
		"short state":  {[]byte{0, 4, 0x90, 0}, 0x9000, "", nil, 1, 0, ""},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			c := &fakeCard{answer: func(apdu []byte) []byte {
				switch apdu[1] {
				case 0xa4:
					return rescueInfo
				case insRescueRead:
					return tc.state
				}

				return sw(tc.lock)
			}}
			h.cards["RS-Key 00"] = c
			h.In = strings.NewReader(tc.typed + "\n")
			h.run(t, tc.code, append([]string{"otp", "rollback-require"}, tc.args...)...)
			h.wantOut(t, tc.output)

			if got := c.count(rollbackAPDU); got != tc.locks {
				t.Errorf("%d OTP_LOCK commands, want %d", got, tc.locks)
			}
		})
	}
}

// sealCard answers the read-only status queries and fails the test on any other.
func sealCard(t *testing.T, state []byte) *fakeCard {
	t.Helper()

	return &fakeCard{answer: func(apdu []byte) []byte {
		if apdu[1] == 0xa4 {
			return rescueInfo
		}

		if !bytes.Equal(apdu, []byte{0x80, 0x1e, 0x09, 0, 0}) {
			t.Errorf("status sent % x", apdu)
		}

		return append(slices.Clone(state), 0x90, 0)
	}}
}

func TestOTPStatus(t *testing.T) {
	for name, tc := range map[string]struct {
		state        []byte
		code         int
		want, absent []string
	}{
		"sealed":         {[]byte{1, 2, 0, 0}, 0, []string{"sealed:"}, nil},
		"migration":      {[]byte{1, 3, 0, 9}, 2, []string{"FIDO", "OATH"}, nil},
		"storage":        {[]byte{1, 3, 0, 0x20}, 2, []string{"rsk storage status"}, []string{"locked away", "rsk otp burn"}},
		"unreadable key": {[]byte{1, 3, 0xff, 0xfe}, 2, []string{"rsk storage status"}, []string{"locked away", "rsk otp burn"}},
		"partial latch":  {[]byte{1, 10, 0, 0}, 2, []string{"redundancy incomplete"}, nil},
		"torn lock":      {[]byte{1, 11, 0xff, 0xfe}, 2, []string{"recovery required"}, []string{"sealed"}},
		"empty":          {nil, 1, nil, []string{"device"}},
		"other version":  {[]byte{2, 2, 0, 0}, 1, nil, []string{"device"}},
		"unknown state":  {[]byte{1, 0xff, 0, 0}, 1, nil, []string{"device"}},
		"too long":       {[]byte{1, 2, 0, 0, 0}, 1, nil, []string{"device"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			c := sealCard(t, tc.state)
			h.cards["RS-Key 00"] = c
			h.run(t, tc.code, "otp", "status")

			for _, text := range tc.want {
				h.wantOut(t, text)
			}

			for _, text := range tc.absent {
				if strings.Contains(h.out.String(), text) {
					t.Errorf("stdout contains %q: %s", text, h.out)
				}
			}

			if !c.closed {
				t.Error("the card stayed open")
			}
		})
	}
}

// The reader name proves nothing either way; only the rescue applet's answer does.
func TestOTPStatusFindsTheKeyByItsAnswer(t *testing.T) {
	h := newHarness(t)
	key := sealCard(t, []byte{1, 2, 0, 0})
	foreign := &fakeCard{answer: func([]byte) []byte { return ok() }}
	h.cards["Yubico YubiKey OTP+FIDO+CCID (rs-key-0001) 00 00"] = foreign
	h.cards["Some Vendor Reader"] = key
	h.cards["Busy"] = nil

	open := h.OpenCard
	h.OpenCard = func(reader string) (card, error) {
		if reader == "Busy" {
			return nil, errors.New("reader unavailable")
		}

		return open(reader)
	}
	h.run(t, 0, "otp", "status")

	if !key.closed || !foreign.closed {
		t.Error("a reader stayed open")
	}

	second := sealCard(t, []byte{1, 2, 0, 0})
	h.cards["Another"] = second
	key.closed = false

	h.run(t, 1, "otp", "status")
	h.wantErr(t, "exactly one RS-Key")

	if !key.closed || !second.closed {
		t.Error("a reader stayed open after the refusal")
	}
}
