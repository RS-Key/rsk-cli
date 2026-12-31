// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const enforcing = hardenMask | secureBootEnableBit

// otpWrites lists the picotool calls that change fuses, without the shared prefix.
func (h *harness) otpWrites() []string {
	var out []string

	for _, args := range h.tools {
		if len(args) > 2 && args[1] == "otp" && args[2] != "get" {
			out = append(out, strings.Join(args[2:], " "))
		}
	}

	return out
}

func (h *harness) prompted() bool { return strings.Contains(h.out.String(), "Type exactly") }

func newBoard(t *testing.T, b *otpBoard, typed string) *harness {
	t.Helper()

	h := newHarness(t)
	h.tool = b.tool(t)
	h.In = strings.NewReader(typed + "\n")

	return h
}

func (b *otpBoard) state(t *testing.T) *bootState {
	t.Helper()

	s, err := newBoard(t, b, "").readBootState(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	return s
}

func TestBootVersionIsTheHighestMajorityBit(t *testing.T) {
	for _, tc := range []struct {
		low, high uint32
		want      int
	}{
		{0, 0, 0}, {7, 0, 3}, {8, 0, 4}, {0x10, 0, 5}, {0x18, 0, 5},
		{0x800000, 0, 24}, {0, 1, 25}, {0x10, 8, 28}, {0, 0x800000, 48},
	} {
		b := board(0, 0, 0)
		// The first copy of each word is torn; the other two outvote it.
		b.rows[rowBootVersion0], b.rows[rowBootVersion1] = 0x400000, 0x400000
		b.fill(rowBootVersion0+1, 2, tc.low)
		b.fill(rowBootVersion1+1, 2, tc.high)

		h := newBoard(t, b, "")
		h.run(t, 0, "secure-boot", "status")
		h.wantOut(t, fmt.Sprintf("boot version %d/48\n", tc.want))
	}
}

func TestSlotRows(t *testing.T) {
	for slot, want := range []int{0x80, 0x90, 0xa0, 0xb0} {
		if got := slotRow(slot); got != want {
			t.Errorf("slotRow(%d) = %#x, want %#x", slot, got, want)
		}
	}
}

func TestSecureBootRefusesASlotOutOfRange(t *testing.T) {
	seal := sealJSON(t, 32)

	for _, slot := range []string{"-1", "4", "99"} {
		for _, args := range [][]string{
			{"load-key", seal, "--slot=" + slot}, {"rotate", seal, "--slot=" + slot}, {"revoke", "--", slot},
		} {
			h := newBoard(t, board(0, 3, 0), "")
			if code := h.Main(t.Context(), append([]string{"secure-boot"}, args...)); code == 0 {
				t.Errorf("%q accepted", args)
			}

			if h.wrote() || h.prompted() {
				t.Errorf("%q got past the range check", args)
			}
		}
	}
}

func TestSealJSONMustHoldASHA256(t *testing.T) {
	numbers := func(n int, last string) string {
		return "[" + strings.Repeat("0,", n-1) + last + "]"
	}

	for name, text := range map[string]string{
		"missing":      `{"boot_flags1": {}}`,
		"two bytes":    `{"bootkey0": [170, 187]}`,
		"31 bytes":     `{"bootkey0": ` + numbers(31, "1") + `}`,
		"64 bytes":     `{"bootkey0": ` + numbers(64, "1") + `}`,
		"out of range": `{"bootkey0": ` + numbers(32, "256") + `}`,
		"null":         `{"bootkey0": ` + numbers(32, "null") + `}`,
		"a string":     `{"bootkey0": "` + strings.Repeat("0", 64) + `"}`,
		"an object":    `{"bootkey0": {"0": 1}}`,
		"not JSON":     `bootkey0`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "otp.json")
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}

			h := newBoard(t, board(0, 0, 0), "LOAD-BOOTKEY")
			h.run(t, 1, "secure-boot", "load-key", path)

			if h.wrote() || h.prompted() {
				t.Error("got past a malformed fingerprint")
			}
		})
	}
}

// The seal file enables enforcement; only the key and its valid bit may reach OTP.
func TestLoadKeyDropsEnforcementFromTheSealFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "otp.json")
	numbers := strings.Trim(strings.Repeat("7,", 32), ",")

	text := `{"bootkey0": [` + numbers + `], "boot_flags1": {"key_valid": 1}, "crit1": {"secure_boot_enable": 1}}`
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}

	var loaded string

	b := board(0, 1, 0)
	h := newBoard(t, b, "LOAD-BOOTKEY")
	tool := h.tool
	h.tool = func(args []string) execResult {
		if len(args) == 4 && args[2] == "load" {
			data, err := os.ReadFile(args[3])
			if err != nil {
				t.Fatal(err)
			}

			loaded = string(data)
		}

		return tool(args)
	}
	h.run(t, 0, "secure-boot", "load-key", path, "--slot", "1")

	if want := `{"bootkey1":[` + numbers + `],"boot_flags1":{"key_valid":3}}`; loaded != want {
		t.Errorf("loaded %s, want %s", loaded, want)
	}

	if b.state(t).enabled() {
		t.Error("load-key enabled enforcement")
	}
}

func TestLoadKeyReadsBackTheFingerprint(t *testing.T) {
	// picotool repeats a short key over the slot: every row is set and KEY_VALID
	// takes, so only the comparison catches it.
	b := board(0, 0, 0)
	b.tear = func(row int, v uint32) uint32 {
		if row >= slotRow(0) && row < slotRow(1) {
			return 0xbbaa
		}

		return v
	}
	h := newBoard(t, b, "LOAD-BOOTKEY")
	h.run(t, 1, "secure-boot", "load-key", sealJSON(t, 32))
	h.wantErr(t, "reads back")
	h.wantErr(t, "do NOT enable enforcement")

	b = board(0, 0, 0)
	b.stuck = map[int]bool{rowBootFlags1: true, rowBootFlags1 + 1: true}
	h = newBoard(t, b, "LOAD-BOOTKEY")
	h.run(t, 1, "secure-boot", "load-key", sealJSON(t, 32))
	h.wantErr(t, "KEY_VALID for slot 0 did not take")
}

func TestBootKeyReadIgnoresParity(t *testing.T) {
	want := make([]byte, bootKeyLen)
	b := board(0, 0, 0)

	for i := range want {
		want[i] = byte(i)
	}

	for i := range bootKeyLen / 2 {
		b.rows[slotRow(1)+i] = 0x22<<16 | uint32(want[2*i+1])<<8 | uint32(want[2*i])
	}

	r := &otpReader{ctx: t.Context(), app: newBoard(t, b, "").App}
	if got := r.bootKey(1); r.err != nil || !bytes.Equal(got, want) {
		t.Errorf("bootKey = %x, %v; want %x", got, r.err, want)
	}
}

func TestLoadKeyNeedsAFreeSlot(t *testing.T) {
	seal := sealJSON(t, 32)

	present := board(0, 0, 0)
	present.rows[slotRow(1)] = 1

	for name, b := range map[string]*otpBoard{
		"holds a key": present, "valid": board(0, 2, 0),
		// KEY_INVALID wins in the bootrom, so a key burned here is never trusted.
		"revoked": board(0, 1, 2),
	} {
		for _, command := range []string{"load-key", "rotate"} {
			t.Run(name+" "+command, func(t *testing.T) {
				h := newBoard(t, b, "LOAD-BOOTKEY")
				h.run(t, 1, "secure-boot", command, seal, "--slot", "1")
				h.wantErr(t, "slot 1 is not free")

				if h.wrote() || h.prompted() {
					t.Error("got past the free slot check")
				}
			})
		}
	}
}

func TestRotatePicksTheFirstFreeSlot(t *testing.T) {
	seal := sealJSON(t, 32)

	b := board(enforcing, 0b0001, 0b0100)
	h := newBoard(t, b, "LOAD-BOOTKEY")
	h.run(t, 0, "secure-boot", "rotate", seal)
	h.wantOut(t, "into free slot 1.")
	h.wantOut(t, "rsk secure-boot revoke 0\n")

	if s := b.state(t); s.trusted() != 0b0011 || s.keyInvalid != 0b0100 {
		t.Errorf("trusted %#b, revoked %#b", s.trusted(), s.keyInvalid)
	}

	h = newBoard(t, board(enforcing, allSlots, 0), "LOAD-BOOTKEY")
	h.run(t, 1, "secure-boot", "rotate", seal)
	h.wantErr(t, "all four are used or revoked")
}

func TestPageLocksCloseTheKeyCommands(t *testing.T) {
	if !pageWriteLocked(pageLockReadOnly) || !pageWriteLocked(0x001010) {
		t.Error("a bootloader lock was missed")
	}

	// LOCK_NS alone does not stop BOOTSEL, and one copy is outvoted.
	for _, raw := range []uint32{0, 0x040404, 0x000010} {
		if pageWriteLocked(raw) {
			t.Errorf("pageWriteLocked(%#x) = true", raw)
		}
	}

	for _, page := range []int{rowPage1Lock, rowPage2Lock} {
		for _, args := range [][]string{{"load-key", sealJSON(t, 32)}, {"rotate", sealJSON(t, 32)}, {"revoke", "0"}} {
			b := board(hardenMask, 3, 0)
			b.rows[page] = pageLockReadOnly
			b.rows[rowPage1Lock+rowPage2Lock-page] = 0x040404

			h := newBoard(t, b, "")
			h.run(t, 1, append([]string{"secure-boot"}, args...)...)
			h.wantErr(t, "bootloader-locked")

			if h.wrote() || h.prompted() {
				t.Errorf("%s got past the lock on page row %#x", args[0], page)
			}
		}
	}
}

func TestLockMaskNeverClearsAFuse(t *testing.T) {
	for valid := range uint32(16) {
		for invalid := range uint32(16) {
			b := board(enforcing, valid, invalid)
			h := newBoard(t, b, "LOCK-SECURE-BOOT")
			trusted := valid &^ invalid

			if len(slotsIn(trusted)) != 1 {
				h.run(t, 1, "secure-boot", "lock")
				h.wantErr(t, "refusing:")

				if h.wrote() || h.prompted() {
					t.Fatalf("valid %#x, invalid %#x: got past the guard", valid, invalid)
				}

				continue
			}

			h.run(t, 0, "secure-boot", "lock")

			if s := b.state(t); s.trusted() != trusted || s.keyInvalid != trusted^allSlots || !s.locked() {
				t.Fatalf("valid %#x, invalid %#x: trusted %#x, revoked %#x", valid, invalid, s.trusted(), s.keyInvalid)
			}
		}
	}
}

func TestSecureBootWrites(t *testing.T) {
	for _, tc := range []struct {
		command, token string
		board          func() *otpBoard
		args           []string
		want           []string
	}{
		{"revoke", "REVOKE-BOOTKEY", func() *otpBoard { return board(0, 3, 0) }, []string{"0"}, []string{
			"set OTP_DATA_BOOT_FLAGS1.KEY_INVALID 0x1",
		}},
		{"enable", "ENABLE-SECURE-BOOT", func() *otpBoard { return board(hardenMask, 1, 0) }, nil, []string{
			"set OTP_DATA_CRIT1.SECURE_BOOT_ENABLE 1",
		}},
		{"lock", "LOCK-SECURE-BOOT", func() *otpBoard { return board(enforcing, 3, 1) }, nil, []string{
			"set OTP_DATA_BOOT_FLAGS1.KEY_INVALID 0xd",
			"set -r OTP_DATA_PAGE1_LOCK1 0x141414",
			"set -r OTP_DATA_PAGE2_LOCK1 0x141414",
		}},
		{"harden", "HARDEN-SECURE-BOOT", func() *otpBoard {
			b := board(hardenMask, 1, 0)
			b.rows[rowCrit1+2] = 0

			return b
		}, nil, []string{"set -r 0x42 0x76"}},
		{"load-key", "LOAD-BOOTKEY", func() *otpBoard { return board(0, 0, 0) }, []string{sealJSON(t, 32)}, nil},
	} {
		t.Run(tc.command, func(t *testing.T) {
			args := append([]string{"secure-boot", tc.command}, tc.args...)

			for _, typed := range []string{"", "yes", strings.ToLower(tc.token), tc.token + "S"} {
				h := newBoard(t, tc.board(), typed)
				h.run(t, 1, args...)
				h.wantErr(t, "confirmation mismatch")

				if h.wrote() {
					t.Errorf("wrote after %q", typed)
				}
			}

			h := newBoard(t, tc.board(), "")
			h.run(t, 0, append(args, "--dry-run")...)

			if h.wrote() || h.prompted() {
				t.Error("a dry run prompted or wrote")
			}

			h = newBoard(t, tc.board(), tc.token)
			h.run(t, 0, args...)

			if got := h.otpWrites(); tc.want != nil && !slices.Equal(got, tc.want) {
				t.Errorf("writes = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestEnableNeedsATrustedKey(t *testing.T) {
	for want, b := range map[string]*otpBoard{
		"no slot is both KEY_VALID and non-revoked": board(hardenMask, 1, 1),
		"no bootkey": board(hardenMask, 0, 0),
	} {
		h := newBoard(t, b, "ENABLE-SECURE-BOOT")
		h.run(t, 1, "secure-boot", "enable")
		h.wantErr(t, want)

		if h.wrote() || h.prompted() {
			t.Error("got past the guard")
		}
	}
}

func TestLockNeedsEnforcement(t *testing.T) {
	h := newBoard(t, board(hardenMask, 1, 0), "LOCK-SECURE-BOOT")
	h.run(t, 1, "secure-boot", "lock")
	h.wantErr(t, "SECURE_BOOT_ENABLE not set")

	if h.wrote() {
		t.Error("locked a board without enforcement")
	}
}

func TestSecureBootReportsAFuseThatDidNotTake(t *testing.T) {
	for _, tc := range []struct {
		command, token, want string
		board                *otpBoard
		stuck                []int
	}{
		{"revoke 0", "REVOKE-BOOTKEY", "KEY_INVALID bit did not take", board(0, 3, 0), []int{rowBootFlags1, rowBootFlags1 + 1}},
		{"enable", "ENABLE-SECURE-BOOT", "SECURE_BOOT_ENABLE did not take", board(hardenMask, 1, 0), []int{0x40, 0x41, 0x42, 0x43, 0x44, 0x45}},
		{"lock", "LOCK-SECURE-BOOT", "KEY_INVALID did not take", board(enforcing, 1, 0), []int{rowBootFlags1, rowBootFlags1 + 1}},
		{"lock", "LOCK-SECURE-BOOT", "page locks are incomplete", board(enforcing, 1, 0), []int{rowPage1Lock}},
		{"lock", "LOCK-SECURE-BOOT", "page locks are incomplete", board(enforcing, 1, 0), []int{rowPage2Lock}},
	} {
		tc.board.stuck = map[int]bool{}
		for _, row := range tc.stuck {
			tc.board.stuck[row] = true
		}

		h := newBoard(t, tc.board, tc.token)
		h.run(t, 1, append([]string{"secure-boot"}, strings.Fields(tc.command)...)...)
		h.wantErr(t, tc.want)
	}

	// Two of the three copies of a page lock are not a complete lock either.
	b := board(enforcing, 1, 0)
	b.tear = func(row int, v uint32) uint32 {
		if row == rowPage2Lock {
			return 0x1414
		}

		return v
	}
	h := newBoard(t, b, "LOCK-SECURE-BOOT")
	h.run(t, 1, "secure-boot", "lock")
	h.wantErr(t, "page locks are incomplete")
}

func TestBootselMustHoldExactlyOneBoard(t *testing.T) {
	for want, answer := range map[string]execResult{
		"more than one":                  {Stdout: "Multiple RP-series devices in BOOTSEL mode found:\n RP2350\n RP2350\n"},
		"no RP-series":                   {Stdout: "type: RP2040"},
		"no RP-series device in BOOTSEL": {Code: 1},
	} {
		h := newHarness(t)
		h.tool = func([]string) execResult { return answer }
		h.run(t, 1, "secure-boot", "status")
		h.wantErr(t, want)

		if len(h.tools) != 1 {
			t.Errorf("ran %q after the refusal", h.tools[1:])
		}
	}
}

func TestHardenKeepsUnrelatedBits(t *testing.T) {
	b := board(0, 1, 0)
	b.rows[rowCrit1], b.rows[rowCrit1+1] = 1, 8

	h := newBoard(t, b, "HARDEN-SECURE-BOOT")
	h.run(t, 0, "secure-boot", "harden")

	want := [crit1Copies]uint32{0x77, 0x7e, 0x76, 0x76, 0x76, 0x76, 0x76, 0x76}
	if s := b.state(t); s.crit1Copies != want || s.enabled() || !s.hardened() {
		t.Errorf("CRIT1 = %#x, enabled %v", s.crit1Copies, s.enabled())
	}

	// A finished board is left alone, even once page 1 is closed.
	b.rows[rowPage1Lock] = pageLockReadOnly
	h = newBoard(t, b, "HARDEN-SECURE-BOOT")
	h.run(t, 0, "secure-boot", "harden")

	if h.wrote() {
		t.Error("burned a complete row again")
	}
}

func TestHardenResumesAfterAPowerCut(t *testing.T) {
	for cut := 1; cut < crit1Copies; cut++ {
		b := board(0, 1, 0)
		b.cut = cut
		newBoard(t, b, "HARDEN-SECURE-BOOT").run(t, 1, "secure-boot", "harden")

		b.cut = 0
		newBoard(t, b, "HARDEN-SECURE-BOOT").run(t, 0, "secure-boot", "harden")

		if s := b.state(t); !s.hardened() || b.writes != crit1Copies {
			t.Errorf("cut after %d rows: hardened %v with %d writes", cut, s.hardened(), b.writes)
		}
	}
}

func TestHardenChecksEveryBitOfEveryCopy(t *testing.T) {
	for _, missing := range []uint32{0x02, 0x04, 0x10, 0x20, 0x40} {
		for _, row := range []int{rowCrit1, rowCrit1 + 7} {
			b := board(0, 1, 0)
			b.tear = func(r int, v uint32) uint32 {
				if r == row {
					return v &^ missing
				}

				return v
			}
			h := newBoard(t, b, "HARDEN-SECURE-BOOT")
			h.run(t, 1, "secure-boot", "harden")
			h.wantErr(t, "did not take")

			if b.state(t).hardened() {
				t.Errorf("bit %#x missing from row %#x passed", missing, row)
			}
		}
	}
}

func TestHardenAndPageLocks(t *testing.T) {
	for name, tc := range map[string]struct {
		page    int
		lock    uint32
		blocked bool
	}{
		"page 1 locked":     {rowPage1Lock, pageLockReadOnly, true},
		"page 1 majority":   {rowPage1Lock, 0x001010, true},
		"page 1 single bit": {rowPage1Lock, 0x000010, false},
		"page 2 locked":     {rowPage2Lock, pageLockReadOnly, false},
	} {
		t.Run(name, func(t *testing.T) {
			b := board(0, 1, 0)
			b.rows[tc.page] = tc.lock
			h := newBoard(t, b, "HARDEN-SECURE-BOOT")

			if !tc.blocked {
				h.run(t, 0, "secure-boot", "harden")
				return
			}

			h.run(t, 1, "secure-boot", "harden")
			h.wantErr(t, hardeningBlockedText)

			if h.wrote() || h.prompted() {
				t.Error("prompted for a write BOOTSEL cannot make")
			}
		})
	}

	h := newBoard(t, board(0, 0, 0), "HARDEN-SECURE-BOOT")
	h.run(t, 1, "secure-boot", "harden")
	h.wantErr(t, "no bootkey present")
}

func TestLockReadsKeyFlagsByMajority(t *testing.T) {
	b := board(enforcing, 0, 0)
	b.rows[slotRow(0)] = 1
	b.rows[rowBootFlags1] = 0x001
	b.fill(rowBootFlags1+1, 2, 0x102)

	h := newBoard(t, b, "")
	h.run(t, 0, "secure-boot", "lock", "--dry-run")
	h.wantOut(t, "revoke every slot but 1")
}

func TestLockNeedsBothDebugDisables(t *testing.T) {
	for _, missing := range []uint32{debugBit, secureDebugBit} {
		h := newBoard(t, board(enforcing&^missing, 1, 0), "LOCK-SECURE-BOOT")
		h.run(t, 1, "secure-boot", "lock")
		h.wantErr(t, "run `harden`")

		if h.wrote() || h.prompted() {
			t.Error("locked page 1 before hardening was complete")
		}
	}
}

func TestStatusExplainsHardeningBehindAClosedPage(t *testing.T) {
	b := board(enforcing&^secureDebugBit, 1, 0xe)
	b.rows[rowPage1Lock], b.rows[rowPage2Lock] = pageLockReadOnly, pageLockReadOnly

	h := newBoard(t, b, "")
	h.run(t, 0, "secure-boot", "status")

	for _, want := range []string{
		"secure boot ENABLED", "page 1: complete, page 2: complete",
		"hardening copies complete: False", hardeningBlockedText,
	} {
		h.wantOut(t, want)
	}

	h = newBoard(t, b, "LOCK-SECURE-BOOT")
	h.run(t, 1, "secure-boot", "lock")
	h.wantErr(t, hardeningBlockedText)

	if strings.Contains(h.err.String(), "run `harden`") || h.wrote() {
		t.Errorf("advised an impossible step: %s", h.err)
	}
}

func TestStatusSaysLockedOnlyWhenEverythingIs(t *testing.T) {
	status := func(change func(b *otpBoard)) string {
		b := board(enforcing, 1, 0xe)
		b.rows[rowPage1Lock], b.rows[rowPage2Lock] = pageLockReadOnly, pageLockReadOnly
		change(b)

		h := newBoard(t, b, "")
		h.run(t, 0, "secure-boot", "status")

		return h.out.String()
	}

	if out := status(func(*otpBoard) {}); !strings.Contains(out, "secure boot LOCKED") {
		t.Errorf("a locked board reads as %s", out)
	}

	changes := map[string]func(b *otpBoard){
		"one torn hardening copy": func(b *otpBoard) { b.rows[rowCrit1+7] &^= secureDebugBit },
		"a slot left open":        func(b *otpBoard) { b.fill(rowBootFlags1, 3, 1|0x6<<8) },
	}

	for _, page := range []int{rowPage1Lock, rowPage2Lock} {
		for _, raw := range []uint32{0, 0x14, 0x1414, 0x101010} {
			changes[fmt.Sprintf("row %#x = %#x", page, raw)] = func(b *otpBoard) { b.rows[page] = raw }
		}
	}

	for name, change := range changes {
		if out := status(change); strings.Contains(out, "LOCKED") {
			t.Errorf("%s still reads as locked", name)
		}
	}
}

func TestCRIT1NeedsThreeOfEightCopies(t *testing.T) {
	for _, count := range []int{0, 1, 2, 3, 4, 7} {
		b := board(0, 1, 0)
		b.fill(rowCrit1+1, count, enforcing)

		s := b.state(t)
		if want := count >= 3; s.enabled() != want || (s.crit1&hardenMask == hardenMask) != want {
			t.Errorf("%d copies: CRIT1 = %#x", count, s.crit1)
		}

		if s.hardened() {
			t.Errorf("%d copies pass for complete hardening", count)
		}
	}
}
