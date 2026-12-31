// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/bits"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	rowCrit1        = 0x40
	rowBootFlags0   = 0x48
	rowBootFlags1   = 0x4b
	rowBootVersion0 = 0x4e
	rowBootVersion1 = 0x51
	rowBootKey0     = 0x80
	rowPage1Lock    = 0xf83
	rowPage2Lock    = 0xf85

	crit1Copies    = 8
	crit1Threshold = 3

	secureBootEnableBit = 1 << 0
	secureDebugBit      = 1 << 1
	debugBit            = 1 << 2
	glitchEnableBit     = 1 << 4
	hardenMask          = secureDebugBit | debugBit | glitchEnableBit | 3<<5
	rollbackRequiredBit = 1 << 11

	keySlots      = 4
	bootKeyStride = 0x10
	bootKeyLen    = 32
	allSlots      = 1<<keySlots - 1

	// pageLockReadOnly makes a page bootloader/non-secure read-only, x3 majority.
	// The bootrom still has to read pages 1 and 2, so not inaccessible.
	pageLockReadOnly = 0x141414

	hardeningBlockedText = "Page 1 is bootloader-locked. BOOTSEL cannot complete hardening."
)

var otpValue = regexp.MustCompile(`VALUE\s+0x([0-9a-fA-F]+)`)

func (a *App) requireBootsel(ctx context.Context) error {
	r := a.Exec(ctx, "picotool", "info")
	if r.Code != 0 || !strings.Contains(r.Stdout, "RP2350") {
		return die("no RP-series device in BOOTSEL mode (reboot first: `rsk reboot bootsel`)")
	}

	if strings.Contains(r.Stdout, "Multiple RP-series devices") {
		return die("more than one RP-series device in BOOTSEL mode — unplug the others; " +
			"this tool will not guess which one to read or burn")
	}

	return nil
}

func parseOTPValue(stdout string) (uint32, bool) {
	m := otpValue.FindStringSubmatch(stdout)
	if m == nil {
		return 0, false
	}

	v, err := strconv.ParseUint(m[1], 16, 32)

	return uint32(v), err == nil
}

// otpReader reads raw rows and keeps the first failure: an unreadable row must
// never pass for a blank fuse.
type otpReader struct {
	ctx context.Context
	app *App
	err error
}

func (r *otpReader) raw(row int) uint32 {
	if r.err != nil {
		return 0
	}

	out := r.app.Exec(r.ctx, "picotool", "otp", "get", "-r", "-n", fmt.Sprintf("%#x", row))
	if out.Code != 0 {
		r.err = die("row %#x unreadable — is exactly one RP2350 in BOOTSEL mode?", row)
		return 0
	}

	v, ok := parseOTPValue(out.Stdout)
	if !ok {
		r.err = die("row %#x unparseable — picotool output format changed?", row)
	}

	return v & 0xffffff
}

func majority(a, b, c uint32) uint32 { return a&b | a&c | b&c }

func (r *otpReader) majority3(row int) uint32 {
	return majority(r.raw(row), r.raw(row+1), r.raw(row+2))
}

// bootKey reads a slot's fingerprint; the third byte of a raw row is ECC parity.
func (r *otpReader) bootKey(slot int) []byte {
	var out []byte
	for i := range bootKeyLen / 2 {
		out = binary.LittleEndian.AppendUint16(out, uint16(r.raw(slotRow(slot)+i)))
	}

	return out
}

func slotRow(slot int) int { return rowBootKey0 + slot*bootKeyStride }

type bootState struct {
	crit1            uint32
	crit1Copies      [crit1Copies]uint32
	keyValid         uint32
	keyInvalid       uint32
	present          [keySlots]bool
	page1Lock        uint32
	page2Lock        uint32
	rollbackRequired bool
	bootVersion      int
}

func (a *App) readBootState(ctx context.Context) (*bootState, error) {
	r := &otpReader{ctx: ctx, app: a}
	s := &bootState{}

	for i := range s.crit1Copies {
		s.crit1Copies[i] = r.raw(rowCrit1 + i)
	}

	// CRIT1 uses a 3-of-8 threshold, not the 2-of-3 majority of the flag rows.
	for bit := range 24 {
		n := 0

		for _, row := range s.crit1Copies {
			n += int(row >> bit & 1)
		}

		if n >= crit1Threshold {
			s.crit1 |= 1 << bit
		}
	}

	flags1 := r.majority3(rowBootFlags1)
	s.keyValid, s.keyInvalid = flags1&allSlots, flags1>>8&allSlots

	// The ROM takes the highest programmed position, even after a version jump.
	s.bootVersion = bits.Len64(uint64(r.majority3(rowBootVersion0)) | uint64(r.majority3(rowBootVersion1))<<24)

	for n := range s.present {
		s.present[n] = r.raw(slotRow(n)) != 0 || r.raw(slotRow(n)+1) != 0
	}

	s.page1Lock, s.page2Lock = r.raw(rowPage1Lock), r.raw(rowPage2Lock)
	s.rollbackRequired = r.majority3(rowBootFlags0)&rollbackRequiredBit != 0

	return s, r.err
}

func (s *bootState) enabled() bool { return s.crit1&secureBootEnableBit != 0 }

// trusted is the mask the bootrom honours: valid and not revoked.
func (s *bootState) trusted() uint32 { return s.keyValid &^ s.keyInvalid & allSlots }

func (s *bootState) hardened() bool {
	for _, row := range s.crit1Copies {
		if row&hardenMask != hardenMask {
			return false
		}
	}

	return true
}

func (s *bootState) hardeningBlocked() bool { return !s.hardened() && pageWriteLocked(s.page1Lock) }

func (s *bootState) pagesLocked() bool {
	return pageWriteLocked(s.page1Lock) || pageWriteLocked(s.page2Lock)
}

func (s *bootState) pagesSealed() bool {
	return pageLockComplete(s.page1Lock) && pageLockComplete(s.page2Lock)
}

func (s *bootState) free(slot int) bool {
	return !s.present[slot] && (s.keyValid|s.keyInvalid)&(1<<slot) == 0
}

func (s *bootState) locked() bool {
	return s.enabled() && s.hardened() && s.pagesSealed() &&
		bits.OnesCount32(s.trusted()) == 1 && s.trusted()|s.keyInvalid == allSlots
}

func pageWriteLocked(raw uint32) bool  { return majority(raw, raw>>8, raw>>16)&0x30 != 0 }
func pageLockComplete(raw uint32) bool { return raw&pageLockReadOnly == pageLockReadOnly }

func copyStatus(complete *bool) string {
	switch {
	case complete == nil:
		return "unknown"
	case *complete:
		return "complete"
	default:
		return "incomplete"
	}
}

func pageLockText(page1, page2 *bool) string {
	return fmt.Sprintf("BL/NS locks: page 1: %s, page 2: %s", copyStatus(page1), copyStatus(page2))
}

func slotsIn(mask uint32) []int {
	var out []int

	for n := range keySlots {
		if mask&(1<<n) != 0 {
			out = append(out, n)
		}
	}

	return out
}

func joinInts(items []int, sep string) string {
	text := make([]string, len(items))
	for i, n := range items {
		text[i] = strconv.Itoa(n)
	}

	return strings.Join(text, sep)
}

func (a *App) printBootState(s *bootState) {
	mark := func(on bool, letter string) string {
		if on {
			return letter
		}

		return "."
	}

	slots := make([]string, keySlots)
	for n := range slots {
		slots[n] = fmt.Sprintf("[%d]%s%s%s", n, mark(s.present[n], "K"),
			mark(s.keyValid&(1<<n) != 0, "V"), mark(s.keyInvalid&(1<<n) != 0, "X"))
	}

	a.printf("  boot-key slots  : %s   (K=key V=valid X=revoked)\n", strings.Join(slots, "  "))
	a.printf("  KEY_VALID/INVALID : %s / %s\n", pyHex(s.keyValid), pyHex(s.keyInvalid))
	a.printf("  DEBUG_DISABLE   : %s\n", pyBool(s.crit1&debugBit != 0))
	a.printf("  SECURE_DEBUG_DISABLE: %s\n", pyBool(s.crit1&secureDebugBit != 0))
	a.printf("  %s\n", pageLockText(new(pageLockComplete(s.page1Lock)), new(pageLockComplete(s.page2Lock))))
	a.printf("  hardening copies complete: %s\n", pyBool(s.hardened()))

	if s.hardeningBlocked() {
		a.printf("  %s\n", hardeningBlockedText)
	}

	state := "NOT enabled"

	switch {
	case s.locked():
		state = "LOCKED"
	case s.enabled():
		state = "ENABLED"
	}

	a.printf("  GLITCH enable/sens: %s / %d\n", pyBool(s.crit1&glitchEnableBit != 0), s.crit1>>5&3)
	a.printf("  SECURE_BOOT_ENABLE: %s   <-- enforcement\n", pyBool(s.enabled()))
	a.printf("  ROLLBACK_REQUIRED : %s   boot version %d/48\n", pyBool(s.rollbackRequired), s.bootVersion)
	a.printf("  => secure boot %s\n", state)
}

// pyHex prints 0 as 0x0, which %#x already does for integers.
func pyHex(v uint32) string { return fmt.Sprintf("%#x", v) }

// bootselState is the shared opening of every secure-boot command.
func (a *App) bootselState(ctx context.Context) (*bootState, error) {
	if err := a.requireBootsel(ctx); err != nil {
		return nil, err
	}

	return a.readBootState(ctx)
}

func (a *App) confirmUnlessDry(ctx context.Context, token string, dry bool) error {
	if dry {
		return nil
	}

	return a.confirm(ctx, token)
}

func (a *App) otpWrite(ctx context.Context, dry bool, args ...string) error {
	a.println("   picotool otp", strings.Join(args, " "))

	if dry {
		return nil
	}

	_, err := a.picotool(ctx, append([]string{"otp"}, args...)...)

	return err
}

func (a *App) secureBootStatus(ctx context.Context) error {
	s, err := a.bootselState(ctx)
	if err != nil {
		return err
	}

	a.println("Secure-boot OTP state:")
	a.printBootState(s)

	return nil
}

func validSlot(slot int) error {
	if slot < 0 || slot >= keySlots {
		return die("slot must be 0..%d (got %d)", keySlots-1, slot)
	}

	return nil
}

// sealFingerprint reads bootkey0 from a `picotool seal` otp.json. picotool would
// replicate a short key across the block and burn a fingerprint of nothing.
func sealFingerprint(path string) ([]byte, error) {
	data, err := readFile(path)
	if err != nil {
		return nil, err
	}

	var seal struct {
		BootKey0 json.RawMessage `json:"bootkey0"`
	}

	if err := json.Unmarshal(data, &seal); err != nil {
		return nil, die("%s is not valid JSON: %v", path, err)
	}

	if seal.BootKey0 == nil {
		return nil, die("otp.json is missing bootkey0 — not a `picotool seal` otp.json?")
	}

	var numbers []*uint8
	if err := json.Unmarshal(seal.BootKey0, &numbers); err != nil || len(numbers) != bootKeyLen {
		numbers = nil
	}

	fingerprint := make([]byte, 0, bootKeyLen)

	for _, n := range numbers {
		if n != nil {
			fingerprint = append(fingerprint, *n)
		}
	}

	if len(fingerprint) != bootKeyLen {
		return nil, die("otp.json bootkey0 is not %d bytes 0..255 — refusing to "+
			"burn a fingerprint that cannot be a SHA-256 hash", bootKeyLen)
	}

	return fingerprint, nil
}

// slotJSON is a `picotool otp load` file for one slot. valid is the accumulated
// mask: an antifuse never loses a bit.
func slotJSON(fingerprint []byte, slot int, valid uint32) ([]byte, error) {
	numbers := make([]int, len(fingerprint))
	for i, b := range fingerprint {
		numbers[i] = int(b)
	}

	return json.Marshal(object{
		{fmt.Sprintf("bootkey%d", slot), numbers},
		{"boot_flags1", object{{"key_valid", valid}}},
	})
}

func (a *App) provisionSlot(ctx context.Context, path string, slot int, dry bool, stage string) error {
	path = expandHome(path)
	if _, err := os.Stat(path); err != nil {
		return die("%s not found (the otp.json `picotool seal` produced)", path)
	}

	s, err := a.bootselState(ctx)
	if err != nil {
		return err
	}

	if s.pagesLocked() {
		return die("key pages are bootloader-locked (full `lock` was run) — BOOTSEL can no " +
			"longer write boot keys. Rotation needs a board that reserved a free slot.")
	}

	if !s.free(slot) {
		return die("slot %d is not free (holds a key / is KEY_VALID / revoked) — pick another.", slot)
	}

	want, err := sealFingerprint(path)
	if err != nil {
		return err
	}

	valid := s.keyValid | 1<<slot

	data, err := slotJSON(want, slot, valid)
	if err != nil {
		return err
	}

	a.printf("%s: bootkey %x -> slot %d, KEY_VALID %#x -> %#x (non-enforcing):\n", stage, want, slot, s.keyValid, valid)

	if err := a.confirmUnlessDry(ctx, "LOAD-BOOTKEY", dry); err != nil {
		return err
	}

	dir, err := os.MkdirTemp("", "rsk-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()

	file := filepath.Join(dir, fmt.Sprintf("bootkey_slot%d.json", slot))
	if err := os.WriteFile(file, data, 0o600); err != nil {
		return err
	}

	if err := a.otpWrite(ctx, dry, "load", file); err != nil || dry {
		return err
	}

	// This is the last checkable step before `enable` makes the board refuse what
	// it cannot validate, so compare every row.
	r := &otpReader{ctx: ctx, app: a}

	burned := r.bootKey(slot)
	if r.err != nil {
		return r.err
	}

	if !bytes.Equal(burned, want) {
		return die("verify failed: slot %d reads back %x, expected %x — do NOT enable enforcement on this board",
			slot, burned, want)
	}

	if s, err = a.readBootState(ctx); err != nil {
		return err
	}

	if s.keyValid&(1<<slot) == 0 {
		return die("verify failed: KEY_VALID for slot %d did not take", slot)
	}

	a.printBootState(s)

	return nil
}

func (a *App) secureBootLoadKey(ctx context.Context, path string, slot int, dry bool) error {
	if err := validSlot(slot); err != nil {
		return err
	}

	if err := a.provisionSlot(ctx, path, slot, dry, fmt.Sprintf("Stage A — load-key slot %d", slot)); err != nil {
		return err
	}

	if slot == 0 {
		a.println("\nNEXT: reflash the SIGNED UF2, confirm it boots, then `rsk secure-boot harden`")
	} else {
		a.println("\nNEXT: reflash a UF2 signed by THIS key, confirm it boots, then revoke the " +
			"old slot (`rsk secure-boot revoke <old>`)")
	}

	return nil
}

func (a *App) secureBootRevoke(ctx context.Context, slot int, dry bool) error {
	if err := validSlot(slot); err != nil {
		return err
	}

	s, err := a.bootselState(ctx)
	if err != nil {
		return err
	}

	if s.pagesLocked() {
		return die("the BOOT_FLAGS1 page is bootloader-locked (full `lock` was run) — KEY_INVALID " +
			"can no longer be written from BOOTSEL.")
	}

	bit := uint32(1) << slot
	if s.keyInvalid&bit != 0 {
		a.printf("slot %d is already revoked (KEY_INVALID bit set). Nothing to do.\n", slot)
		return nil
	}

	if s.trusted()&^bit == 0 {
		return die("refusing: revoking slot %d would leave NO valid, non-revoked key — the "+
			"board would boot nothing. Provision and PROVE a replacement first "+
			"(`rsk secure-boot load-key --slot <free>`).", slot)
	}

	if s.keyValid&bit == 0 {
		a.printf("note: slot %d is not currently KEY_VALID — revoking anyway (harmless).\n", slot)
	}

	invalid := s.keyInvalid | bit
	a.printf("Revoke boot-key slot %d: KEY_INVALID %#x -> %#x.\n", slot, s.keyInvalid, invalid)
	a.println("Images signed ONLY by that slot's key stop booting. Make sure the replacement key")
	a.println("is provisioned AND was proven to boot before you do this.")

	if err := a.confirmUnlessDry(ctx, "REVOKE-BOOTKEY", dry); err != nil {
		return err
	}

	if err := a.otpWrite(ctx, dry, "set", "OTP_DATA_BOOT_FLAGS1.KEY_INVALID", pyHex(invalid)); err != nil {
		return err
	}

	if !dry {
		if s, err = a.readBootState(ctx); err != nil {
			return err
		}

		if s.keyInvalid&bit == 0 {
			return die("verify failed: KEY_INVALID bit did not take")
		}

		a.printBootState(s)
	}

	a.printf("\nDONE. Slot %d revoked.\n", slot)

	return nil
}

func (a *App) secureBootRotate(ctx context.Context, path string, slot *int, dry bool) error {
	s, err := a.bootselState(ctx)
	if err != nil {
		return err
	}

	if s.pagesLocked() {
		return die("key pages are bootloader-locked (full `lock` was run) — no rotation is possible " +
			"on this board; a fresh board is the only path.")
	}

	target := -1

	if slot != nil {
		if err := validSlot(*slot); err != nil {
			return err
		}

		if !s.free(*slot) {
			return die("slot %d is not free (has a key / is valid / revoked) — pick another.", *slot)
		}

		target = *slot
	} else {
		for n := keySlots - 1; n >= 0; n-- {
			if s.free(n) {
				target = n
			}
		}

		if target < 0 {
			return die("no free boot-key slot — all four are used or revoked; rotation needs a fresh board.")
		}
	}

	old := slotsIn(s.trusted())
	trusted, revoke := "none", "<old-slot>"

	if len(old) > 0 {
		trusted, revoke = "["+joinInts(old, ", ")+"]", joinInts(old, "/")
	}

	a.printf("Key rotation — provisioning the NEW key into free slot %d.\n", target)
	a.printf("Currently-trusted (old) slot(s): %s\n", trusted)

	if err := a.provisionSlot(ctx, path, target, dry, fmt.Sprintf("Rotate — load-key slot %d", target)); err != nil {
		return err
	}

	a.println("\nNEXT (in order — do NOT skip the boot proof; both keys are trusted until step 3):")
	a.println("  1. Re-sign your firmware AND rsk-wipe with the NEW key.")
	a.println("  2. Flash the new signed image; CONFIRM the board boots and works.")
	a.printf("  3. Only then revoke the old key:  rsk secure-boot revoke %s\n", revoke)

	return nil
}

func (a *App) secureBootHarden(ctx context.Context, dry bool) error {
	before, err := a.bootselState(ctx)
	if err != nil {
		return err
	}

	if before.present == [keySlots]bool{} {
		return die("no bootkey present — run `load-key` first.")
	}

	if before.hardeningBlocked() {
		return die(hardeningBlockedText)
	}

	a.println("Stage B — DEBUG_DISABLE + SECURE_DEBUG_DISABLE + GLITCH_DETECTOR " +
		"(non-enforcing; disables debug; BOOTSEL stays enabled):")

	if err := a.confirmUnlessDry(ctx, "HARDEN-SECURE-BOOT", dry); err != nil {
		return err
	}

	for i, current := range before.crit1Copies {
		target := current | hardenMask
		if current == target {
			continue
		}

		row := rowCrit1 + i
		if err := a.otpWrite(ctx, dry, "set", "-r", pyHex(uint32(row)), pyHex(target)); err != nil {
			return err
		}

		if dry {
			continue
		}

		r := &otpReader{ctx: ctx, app: a}
		if got := r.raw(row); r.err != nil {
			return r.err
		} else if got != target {
			return die("verify failed: hardening row %#x did not take; rerun `harden`", row)
		}
	}

	if !dry {
		s, err := a.readBootState(ctx)
		if err != nil {
			return err
		}

		if !s.hardened() {
			return die("verify failed: hardening fuses did not take")
		}

		a.printBootState(s)
	}

	a.println("\nNEXT: power-cycle, confirm boot and debug denial, then `rsk secure-boot enable`")

	return nil
}

func (a *App) secureBootEnable(ctx context.Context, dry bool) error {
	s, err := a.bootselState(ctx)
	if err != nil {
		return err
	}

	if !s.present[0] {
		return die("no bootkey — run `load-key`/`harden` first.")
	}

	if s.trusted() == 0 {
		return die("refusing: no slot is both KEY_VALID and non-revoked — enabling " +
			"enforcement now would leave the board unable to validate any image.")
	}

	if s.enabled() {
		return die("SECURE_BOOT_ENABLE already set.")
	}

	a.println("Stage C — SECURE_BOOT_ENABLE = 1. THE IRREVERSIBLE ENFORCEMENT BIT.")
	a.println("Make sure a SIGNED image is flashed and was proven to boot.")

	if err := a.confirmUnlessDry(ctx, "ENABLE-SECURE-BOOT", dry); err != nil {
		return err
	}

	if err := a.otpWrite(ctx, dry, "set", "OTP_DATA_CRIT1.SECURE_BOOT_ENABLE", "1"); err != nil {
		return err
	}

	if !dry {
		if s, err = a.readBootState(ctx); err != nil {
			return err
		}

		if !s.enabled() {
			return die("verify failed: SECURE_BOOT_ENABLE did not take")
		}

		a.printBootState(s)
	}

	a.println("\nNEXT: prove signed boots; negative-test an UNSIGNED UF2 is rejected; then `lock`")

	return nil
}

func (a *App) secureBootLock(ctx context.Context, dry bool) error {
	s, err := a.bootselState(ctx)
	if err != nil {
		return err
	}

	if !s.enabled() {
		return die("SECURE_BOOT_ENABLE not set — run `enable` and verify it first.")
	}

	if s.hardeningBlocked() {
		return die(hardeningBlockedText)
	}

	if !s.hardened() {
		return die("hardening incomplete — run `harden` and verify both debug disables " +
			"before making page 1 read-only")
	}

	keep := slotsIn(s.trusted())

	switch len(keep) {
	case 0:
		return die("refusing: no slot is both KEY_VALID and non-revoked — the board would " +
			"not boot any image after the lock. Provision a key first.")
	case 1:
	default:
		return die("refusing: slots [%s] are both trusted, so `lock` cannot tell which one "+
			"to keep. Run `revoke <old slot>` first (it carries the last-valid-key guard).", joinInts(keep, ", "))
	}

	// A superset of the current mask, computed from the slot the board really boots
	// on: after a rotation that is not slot 0.
	invalid := ^s.trusted() & allSlots
	a.printf("Stage D — KEY_INVALID=%#x (revoke every slot but %d) + PAGE1/PAGE2 read-only:\n", invalid, keep[0])
	a.println("This forecloses key rotation (no free slot left). Skip it to keep a rotation slot.")

	if err := a.confirmUnlessDry(ctx, "LOCK-SECURE-BOOT", dry); err != nil {
		return err
	}

	for _, args := range [][]string{
		{"set", "OTP_DATA_BOOT_FLAGS1.KEY_INVALID", pyHex(invalid)},
		{"set", "-r", "OTP_DATA_PAGE1_LOCK1", pyHex(pageLockReadOnly)},
		{"set", "-r", "OTP_DATA_PAGE2_LOCK1", pyHex(pageLockReadOnly)},
	} {
		if err := a.otpWrite(ctx, dry, args...); err != nil {
			return err
		}
	}

	if !dry {
		if s, err = a.readBootState(ctx); err != nil {
			return err
		}

		if s.keyInvalid != invalid {
			return die("verify failed: KEY_INVALID did not take")
		}

		if s.trusted() == 0 {
			return die("verify failed: no trusted boot key survived the lock")
		}

		if !s.pagesSealed() {
			return die("verify failed: page locks are incomplete — do not report this device as LOCKED")
		}

		a.printBootState(s)
	}

	a.println("\nDONE. Every future reflash must be a `picotool seal --sign`-ed UF2. Back up the key.")
	a.println("Optional next: anti-rollback — seal with `--rollback`, then `rsk otp rollback-require`")
	a.println("(docs/production.md, stage 3).")

	return nil
}
