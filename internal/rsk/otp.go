// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"

	"github.com/telesma-app/iso7816"
)

const (
	devkRow     = 0xe80
	mkekRow     = 0xe90
	keyRows     = 16
	chaffOffset = 0x20
	page58Lock  = 0xff5

	insOTPLock      = 0x1b
	otpLockPage58   = 0x58
	otpLockRollback = 0x48

	sealUnchecked        = 0
	sealSealed           = 2
	sealMigrationPending = 3

	preOTPUnchecked     = 0xffff
	preOTPKeyUnreadable = 0xfffe
)

var (
	k256Order, _ = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)

	lockPage58Command = iso7816.Command{CLA: 0x80, INS: insOTPLock, P1: otpLockPage58, Data: []byte("LOCK58"), Le: leMax}
	rollbackCommand   = iso7816.Command{CLA: 0x80, INS: insOTPLock, P1: otpLockRollback, Data: []byte("ROLLBK"), Le: leMax}

	lockPage58Status = map[iso7816.StatusWord]string{
		swOK: "OK — page 58 is locked and latched (or already was)",
		swCondNotSatisfied: "CONDITIONS_NOT_SATISFIED — keys not provisioned, records still " +
			"under the pre-burn key (see --dry-run), the lock row already " +
			"holds a foreign value, or the touch was declined",
		swDataInvalid:   "DATA_INVALID — wrong magic payload",
		swIncorrectP1P2: "INCORRECT_P1P2",
		swExecError:     "EXEC_ERROR — OTP read/write failed or did not verify",
	}
	rollbackStatus = map[iso7816.StatusWord]string{
		swOK: "OK — ROLLBACK_REQUIRED is now fused (or was already)",
		swCondNotSatisfied: "CONDITIONS_NOT_SATISFIED — secure boot is not enabled; the flag " +
			"does nothing without enforcement, so the firmware refused",
		swDataInvalid:   "DATA_INVALID — wrong magic payload",
		swIncorrectP1P2: "INCORRECT_P1P2 — firmware too old (no anti-rollback support)?",
		swExecError:     "EXEC_ERROR — OTP read/write failed or did not verify",
	}

	sealLabels = [...]string{
		sealUnchecked:        "automatic sealing was not checked by this backend",
		1:                    "OTP keys are not provisioned",
		sealSealed:           "sealed: BOOTSEL/non-secure access closed, migration latch set",
		sealMigrationPending: "migration pending; complete the actions below, then restart",
		4:                    "flash scrub incomplete; restart to retry, preserve storage if it persists",
		5:                    "OTP provisioning incomplete or invalid; automatic seal refused; do not repeat burn",
		6:                    "OTP read failed; automatic seal could not be verified",
		7:                    "unexpected OTP lock bits; automatic seal refused",
		8:                    "OTP seal write/readback failed; restart to retry",
		9:                    "test-key firmware: real OTP sealing is disabled",
		10:                   "access sealed, latch redundancy incomplete; ROM refuses further writes; do not repeat burn",
		11:                   "torn access lock: Secure writes closed too early; recovery required, do not repeat burn",
	}

	preOTPSteps = []struct {
		bit  uint16
		text string
	}{
		{0x0001, "FIDO seed, attestation key or grant: replug once; a seed wrapped by a PIN set " +
			"before the burn moves at its first FIDO PIN use — use it, then replug (a " +
			"forgotten PIN: `ykman fido reset`, which drops every passkey)"},
		{0x0002, "device key: replug once"},
		{0x0004, "PIV keys: replug once"},
		{0x0008, "OATH: replug once; a legacy OTP-PIN moves at its next VERIFY — verify it, " +
			"then replug (a forgotten or blocked one: `ykman oath access change` drops it, " +
			"or `ykman oath reset`)"},
		{0x0010, "OTP slots: replug once"},
		{0x0020, "storage authority unavailable or migration pending. Check `rsk storage status` " +
			"and preserve the flash image if recovery is required"},
	}
)

// preOTPActions lists what must happen before page 58 can lock.
func preOTPActions(left uint16) []string {
	switch left {
	case preOTPUnchecked:
		return []string{"this boot had no fused key to check with: burn it first (`rsk otp burn`); " +
			"if it is burned, the boot could not read it — replug"}
	case preOTPKeyUnreadable:
		return []string{"seal checks skipped. Older firmware also reports storage recovery here. " +
			"Check `rsk storage status` first. If storage is ready, unplug and replug " +
			"the key to retry the fused key read"}
	}

	var out []string

	for _, step := range preOTPSteps {
		if left&step.bit != 0 {
			out = append(out, step.text)
		}
	}

	return out
}

// readOTPRow reads one row through picotool. ok is false when it is unreadable.
func (a *App) readOTPRow(ctx context.Context, row int, ecc bool) (value uint32, ok bool, err error) {
	mode, limit := "-r", uint32(0xffffff)
	if ecc {
		mode, limit = "-e", 0xffff
	}

	r := a.Exec(ctx, "picotool", "otp", "get", mode, "-n", fmt.Sprintf("%#x", row))
	if r.Code != 0 {
		return 0, false, nil
	}

	value, ok = parseOTPValue(r.Stdout)
	if !ok {
		return 0, false, die("unparseable OTP readback at row %#x", row)
	}

	if value > limit {
		return 0, false, die("out-of-range OTP readback at row %#x", row)
	}

	return value, true, nil
}

func (a *App) verifyOTPRows(ctx context.Context, row int, data []byte, ecc bool) error {
	size := 4
	if ecc {
		size = 2
	}

	for offset := 0; offset < len(data); offset += size {
		expected := uint32(0)
		for i, b := range data[offset : offset+size] {
			expected |= uint32(b) << (8 * i)
		}

		address := row + offset/size

		value, ok, err := a.readOTPRow(ctx, address, ecc)
		if err != nil {
			return err
		}

		if !ok || value != expected {
			return die("OTP readback failed at row %#x; provisioning stopped, no reboot", address)
		}
	}

	return nil
}

func newDeviceKey() []byte {
	key := make([]byte, 32)

	for {
		rand.Read(key)

		if n := new(big.Int).SetBytes(key); n.Sign() > 0 && n.Cmp(k256Order) < 0 {
			return key
		}
	}
}

// otpBurner loads key material through short-lived files: picotool takes a path.
type otpBurner struct {
	app *App
	dir string
}

func (b *otpBurner) load(ctx context.Context, row int, name string, data []byte, ecc bool) (err error) {
	// picotool picks the format by extension.
	path := filepath.Join(b.dir, name+".bin")
	if err := writeSecretFile(path, data); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, shred(path)) }()

	mode := "-r"
	if ecc {
		mode = "-e"
	}

	if _, err := b.app.picotool(ctx, "otp", "load", mode, "-s", fmt.Sprintf("%#x", row), path); err != nil {
		return err
	}

	return b.app.verifyOTPRows(ctx, row, data, ecc)
}

func shred(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}

	info, err := f.Stat()
	if err == nil {
		_, err = f.Write(make([]byte, info.Size()))
	}

	return errors.Join(err, f.Sync(), f.Close(), os.Remove(path))
}

// scratchDir prefers RAM: overwriting does not reliably erase on a copy-on-write
// filesystem or behind wear levelling.
func scratchDir() (string, error) {
	if dir, err := os.MkdirTemp("/dev/shm", "rsk-"); err == nil {
		return dir, nil
	}

	return os.MkdirTemp("", "rsk-")
}

func (a *App) otpBurn(ctx context.Context, dry bool) error {
	if _, err := a.picotool(ctx, "info"); err != nil {
		return err
	}

	var rows []int

	for _, base := range []int{devkRow, mkekRow, devkRow + chaffOffset, mkekRow + chaffOffset} {
		for i := range keyRows {
			rows = append(rows, base+i)
		}
	}

	rows = append(rows, page58Lock-1, page58Lock)

	for _, row := range rows {
		v, ok, err := a.readOTPRow(ctx, row, false)
		if err != nil {
			return err
		}

		if !ok {
			return die("row %#x unreadable — page already locked?", row)
		}

		if v != 0 {
			return die("row %#x is not blank — board already provisioned; do not repeat burn", row)
		}
	}

	a.printf("preflight: %d rows blank ✓\n", len(rows))

	if dry {
		a.println("dry-run: would write DEVK@0xE80 + MKEK@0xE90 (ECC) + chaff; no OTP touched")
		return nil
	}

	a.println("This PERMANENTLY burns MKEK + DEVK; firmware then seals page 58 automatically. No undo.")

	if err := a.confirm(ctx, "BURN-OTP-PAGE58"); err != nil {
		return err
	}

	if err := a.burnKeys(ctx); err != nil {
		return err
	}

	a.println("\nkeys + chaff independently read back and verified ✓")
	a.println("Restarting into firmware for migration, scrubbing and automatic page-58 sealing.")

	if _, err := a.picotool(ctx, "reboot", "-a"); err != nil {
		return err
	}

	a.println("The first boot may take longer and restart once after sealing. Wait for USB.")
	a.println("Check `rsk otp status`: it reports sealed, or the migration/error that prevents it.")
	a.println("Older firmware without automatic sealing must be upgraded to finish this step.")

	return nil
}

func (a *App) burnKeys(ctx context.Context) (err error) {
	dir, err := scratchDir()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()

	burner := &otpBurner{app: a, dir: dir}
	devk, mkek := newDeviceKey(), make([]byte, 32)
	rand.Read(mkek)

	defer clear(devk)
	defer clear(mkek)

	keys := []struct {
		row  int
		name string
		key  []byte
	}{{devkRow, "devk", devk}, {mkekRow, "mkek", mkek}}

	for _, k := range keys {
		if err := burner.load(ctx, k.row, k.name, k.key, true); err != nil {
			return err
		}

		a.printf("%s @ %#x written + verified ✓\n", k.name, k.row)
	}

	for _, k := range keys {
		// The chaff is the raw complement of the key, so it is just as secret.
		chaff := make([]byte, 0, 4*keyRows)

		for i := range keyRows {
			v, ok, err := a.readOTPRow(ctx, k.row+i, false)
			if err != nil {
				return err
			}

			if !ok {
				return die("cannot read key row %#x; provisioning stopped", k.row+i)
			}

			chaff = binary.LittleEndian.AppendUint32(chaff, v^0xffffff)
		}

		err := burner.load(ctx, k.row+chaffOffset, k.name+"_chaff", chaff, false)
		clear(chaff)

		if err != nil {
			return err
		}

		a.printf("%s_chaff @ %#x written ✓\n", k.name, k.row+chaffOffset)
	}

	return nil
}

// connectRescue finds the one RS-Key by a read-only SELECT on every reader:
// neither a reader label nor a VID is proof.
func (a *App) connectRescue(ctx context.Context) (card, string, error) {
	readers, err := a.ListReaders()
	if err != nil {
		return nil, "", quit("cannot list PC/SC readers: %v", err)
	}

	type responder struct {
		card   card
		serial string
	}

	var found []responder

	for _, reader := range readers {
		c, err := a.OpenCard(reader)
		if err != nil {
			continue // an unavailable reader is not a responder
		}

		r, err := selectApplet(ctx, c, rescueAID)
		if err == nil && r.Status == swOK && len(r.Data) == rescueSelectResponse &&
			bytes.HasPrefix(r.Data, []byte{0x01, 0x02, 0x08, 0x06}) {
			found = append(found, responder{c, rescueSerial(r)})
			continue
		}

		_ = c.Close()
	}

	if len(found) != 1 {
		for _, f := range found {
			_ = f.card.Close()
		}

		return nil, "", die("expected exactly one RS-Key rescue responder; disconnect other RS-Keys and retry")
	}

	return found[0].card, found[0].serial, nil
}

func (a *App) otpStatus(ctx context.Context) error {
	c, serial, err := a.connectRescue(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()

	r, err := rescueRead(ctx, c, 0x09, 0)
	if err != nil {
		return err
	}

	switch {
	case r.Status == swIncorrectP1P2:
		return die("firmware has no automatic OTP sealing status; upgrade it to complete sealing")
	case r.Status != swOK:
		return die("OTP seal status failed: %s", swHex(r.Status))
	case len(r.Data) != 4 || r.Data[0] != 1:
		return die("unsupported OTP seal status response")
	case int(r.Data[1]) >= len(sealLabels):
		return die("unknown OTP seal status")
	}

	state := r.Data[1]
	a.printf("device %s: %s\n", serial, sealLabels[state])

	if state == sealMigrationPending {
		for _, action := range preOTPActions(binary.BigEndian.Uint16(r.Data[2:])) {
			a.printf("  - %s\n", action)
		}
	}

	if state != sealSealed {
		return exitCode(2)
	}

	return nil
}

// selectRescue names the device an irreversible fuse burn is about to hit; the
// operator confirms against its serial.
func (a *App) selectRescue(ctx context.Context, c card) (string, error) {
	r, err := selectApplet(ctx, c, rescueAID)
	if err != nil {
		return "", err
	}

	if r.Status != swOK {
		return "", die("SELECT rescue AID failed: %s (firmware too old?)", swHex(r.Status))
	}

	serial := rescueSerial(r)

	shown := serial
	if shown == "" {
		shown = "serial unavailable"
	}

	a.printf("rescue applet selected ✓  device %s\n", shown)

	return serial, nil
}

func (a *App) sendOTPLock(ctx context.Context, c card, command iso7816.Command, meanings map[iso7816.StatusWord]string) error {
	r, err := transmit(ctx, c, command)
	if err != nil {
		return err
	}

	a.printOTPLock(r.Status, meanings)

	if r.Status != swOK {
		return exitCode(2)
	}

	return nil
}

func (a *App) printOTPLock(status iso7816.StatusWord, meanings map[iso7816.StatusWord]string) {
	meaning, ok := meanings[status]
	if !ok {
		meaning = "unknown status"
	}

	a.printf("OTP_LOCK → SW %s: %s\n", swHex(status), meaning)
}

func (a *App) otpLockPage58(ctx context.Context, dry bool) error {
	c, err := a.connectCard(true)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()

	serial, err := a.selectRescue(ctx, c)
	if err != nil {
		return err
	}

	r, err := rescueRead(ctx, c, 0x07, 0)
	if err != nil {
		return err
	}

	switch {
	case r.Status == swIncorrectP1P2:
		a.println("warning: this firmware predates the pre-burn-key check (READ 1E/07)")
	case r.Status != swOK || len(r.Data) < 2:
		return die("pre-burn-key state read failed: SW %s", swHex(r.Status))
	default:
		left := binary.BigEndian.Uint16(r.Data)
		if actions := preOTPActions(left); len(actions) > 0 {
			return a.reportPreOTP(ctx, c, left, actions, dry)
		}

		a.println("every device-sealed record is on the fused key ✓")
	}

	if dry {
		a.println("dry-run: would send OTP_LOCK (80 1B 58 00 06 'LOCK58' 00)")
		return nil
	}

	a.println("This PERMANENTLY locks OTP page 58 away from BOOTSEL / non-secure. No undo.")

	if serial == "" {
		serial = "LOCK-PAGE58"
	}

	if err := a.confirm(ctx, serial); err != nil {
		return err
	}

	if err := a.sendOTPLock(ctx, c, lockPage58Command, lockPage58Status); err != nil {
		return err
	}

	a.println("done. From BOOTSEL `picotool otp get -r 0xe90` must now fail (permission);\n" +
		"the latch closes the pre-burn key from the next boot on.")

	return nil
}

func (a *App) reportPreOTP(ctx context.Context, c card, left uint16, actions []string, dry bool) error {
	if !dry {
		// Safe to send here: with work left the firmware refuses any burn before its
		// touch, and only an already latched row answers 9000.
		r, err := transmit(ctx, c, lockPage58Command)
		if err != nil {
			return err
		}

		if r.Status == swOK {
			a.printf("page 58 is already locked and latched: nothing to burn (READ 1E/07 = %04X) ✓\n", left)
			return nil
		}

		if r.Status != swCondNotSatisfied {
			a.printOTPLock(r.Status, lockPage58Status)
		}
	}

	a.println("the firmware will not lock page 58 until a boot moves these off the pre-burn key:")

	for _, action := range actions {
		a.printf("  - %s\n", action)
	}

	if dry {
		a.println("(a dry run sends no OTP_LOCK, so it cannot tell whether page 58 " +
			"already holds the latch; without --dry-run it asks)")
	}

	return exitCode(2)
}

func (a *App) otpRollbackRequire(ctx context.Context, dry bool) error {
	c, err := a.connectCard(true)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()

	serial, err := a.selectRescue(ctx, c)
	if err != nil {
		return err
	}

	r, err := rescueRead(ctx, c, 0x06, 0)
	if err != nil {
		return err
	}

	if r.Status != swOK || len(r.Data) < 3 {
		return die("anti-rollback state read failed: SW %s — firmware too old?", swHex(r.Status))
	}

	required := r.Data[0] != 0
	a.printf("anti-rollback state: ROLLBACK_REQUIRED=%s, boot version %d/%d\n", pyBool(required), r.Data[1], r.Data[2])

	if required {
		a.println("already fused — nothing to do ✓")
		return nil
	}

	if dry {
		a.println("dry-run: would send OTP_LOCK (80 1B 48 00 06 'ROLLBK' 00)")
		return nil
	}

	a.println("This PERMANENTLY makes the bootrom refuse any image WITHOUT a rollback")
	a.println("version — including every UF2 sealed before this feature (the old")
	a.println("firmware-signed.uf2, an unsealed-era rsk-wipe). Re-seal those with")
	a.println("`--rollback` first. See docs/production.md, \"Anti-rollback\". No undo.")

	if serial == "" {
		serial = "ROLLBACK-REQUIRED"
	}

	if err := a.confirm(ctx, serial); err != nil {
		return err
	}

	if err := a.sendOTPLock(ctx, c, rollbackCommand, rollbackStatus); err != nil {
		return err
	}

	a.println("done. Negative-test: a signed-but-versionless UF2 must now refuse to boot")
	a.println("(falls back to BOOTSEL); the current image keeps booting.")

	return nil
}
