// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	ctaptransport "github.com/telesma-app/ctap/transport"
)

const testPIN = "correct horse"

func phraseIn(t *testing.T, output, marker string) string {
	t.Helper()

	_, rest, ok := strings.Cut(output, marker+"\n")
	if !ok {
		t.Fatalf("no %s in %q", marker, output)
	}

	line, _, _ := strings.Cut(rest, "\n")

	return line
}

func TestBackupRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name, pin string
		classic   bool
		busy      int
	}{
		{"hybrid channel", "", false, 0},
		{"classical channel with a PIN", testPIN, true, 0},
		{"hybrid channel with a PIN after an abandoned one", testPIN, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := newFakeKey(t)
			key.pin, key.classic, key.busyMSE = tc.pin, tc.classic, tc.busy
			seed := bytes.Clone(key.seed)
			h := newHarness(t, key)

			var pin []string
			if tc.pin != "" {
				pin = []string{"--pin", tc.pin}
			}

			h.run(t, 0, append([]string{"backup", "export"}, pin...)...)
			phrase := phraseIn(t, h.out.String(), "[phrase]")

			if tc.pin != "" && strings.Contains(h.out.String(), tc.pin) {
				t.Error("the export block echoes the PIN")
			}

			key.seed = nil

			h.run(t, 0, append([]string{"backup", "restore", "--mnemonic", phrase}, pin...)...)

			if !bytes.Equal(key.seed, seed) {
				t.Errorf("restored seed %x, want %x", key.seed, seed)
			}

			h.run(t, 0, append([]string{"backup", "finalize"}, pin...)...)

			if !key.sealed {
				t.Error("finalize did not seal the window")
			}
		})
	}
}

func TestGatedCommandReportsAWrongOrMissingPIN(t *testing.T) {
	key := newFakeKey(t)
	key.pin = testPIN
	h := newHarness(t, key)

	h.run(t, 1, "backup", "export", "--pin", "wrong")
	h.wantErr(t, "wrong PIN? do not guess")
	h.run(t, 1, "backup", "export")
	h.wantErr(t, "device requires a PIN")
}

func TestSLIP39SharesRestoreTheLock(t *testing.T) {
	key := newFakeKey(t)
	key.pin = testPIN
	h := newHarness(t, key)

	h.In = strings.NewReader("LOCK-SEED\n")
	h.run(t, 0, "lock", "enable", "--scheme", "slip39", "--threshold", "2", "--shares", "3", "--pin", testPIN)

	if key.lockKey == nil {
		t.Fatal("the key was not locked")
	}

	shares := phraseIn(t, h.out.String(), "[share 1/3]") + "\n" + phraseIn(t, h.out.String(), "[share 3/3]") + "\n\n"

	h.lines, h.In = nil, strings.NewReader(shares)
	h.run(t, 0, "lock", "unlock", "--scheme", "slip39")

	if !key.unlocked {
		t.Error("two of three shares did not unlock")
	}

	h.run(t, 0, "lock", "disable", "--pin", testPIN)

	if key.lockKey != nil {
		t.Error("disable left the lock on")
	}
}

func TestLockKeyFileRefusesToOverwrite(t *testing.T) {
	key := newFakeKey(t)
	key.pin = testPIN
	h := newHarness(t, key)
	path := filepath.Join(t.TempDir(), "key")

	if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	h.run(t, 1, "lock", "enable", "--pin", testPIN, "--key-out", path)
	h.wantErr(t, "cannot write --key-out")

	if key.lockKey != nil {
		t.Error("locked although the key could not be saved")
	}
}

func TestEARPIDsReachTheDevice(t *testing.T) {
	key := newFakeKey(t)
	key.pin = testPIN
	h := newHarness(t, key)

	h.run(t, 0, "fido", "attestation", "set-rpids", "a.example", "b.example", "--pin", testPIN)

	if !slices.Equal(key.eaRPIDs, []any{"a.example", "b.example"}) {
		t.Errorf("rp ids = %v", key.eaRPIDs)
	}

	h.run(t, 0, "fido", "attestation", "set-rpids", "--clear", "--pin", testPIN)

	if key.eaRPIDs == nil || len(key.eaRPIDs) != 0 {
		t.Errorf("rp ids after --clear = %#v, want an empty array", key.eaRPIDs)
	}
}

func TestAuditVerify(t *testing.T) {
	key := newFakeKey(t)
	key.addEntry(0x01)
	key.addEntry(0x03)
	h := newHarness(t, key)

	h.run(t, 0, "audit", "verify", "--expect-key", fingerprint(key.checkpoint(nil)[4].([]byte)))
	h.wantOut(t, "journal authentic ✓")
	h.wantOut(t, "GET_ASSERTION")

	h.run(t, 1, "audit", "verify", "--expect-key", "0000000000000000")
	h.wantErr(t, "MISMATCH")
}

func TestThemeAndLEDOverFIDO(t *testing.T) {
	key := newFakeKey(t)
	key.config[configTargetLED] = make([]byte, ledConfLen)
	h := newHarness(t, key)
	path := filepath.Join(t.TempDir(), "theme.json")

	h.run(t, 0, "theme", "example")

	if err := os.WriteFile(path, h.out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	h.run(t, 0, "theme", "upload", path)

	if !bytes.Equal(key.config[configTargetTheme], themeExample) {
		t.Errorf("stored theme = %x", key.config[configTargetTheme])
	}

	h.run(t, 0, "led", "--transport", "fido", "--status", "touch", "--color", "red", "--speed", "9", "--steady")

	want := make([]byte, ledConfLen)
	want[0], want[10], want[12] = 1, 1, 9

	if !bytes.Equal(key.config[configTargetLED], want) {
		t.Errorf("led block = %x, want %x", key.config[configTargetLED], want)
	}
}

func TestThemeRejectsBadFiles(t *testing.T) {
	const good = `"background":"#151624","surface":"#1b1d2d","key":"#252739","text":"#d6daf1","accent":"#82b4f6"`

	for name, text := range map[string]string{
		"duplicate":  `{` + good + `,"key":"#252739"}`,
		"unknown":    `{` + good + `,"x":"#252739"}`,
		"missing":    `{"key":"#252739"}`,
		"red accent": `{` + strings.Replace(good, "#82b4f6", "#ff0000", 1) + `}`,
		"trailing":   `{` + good + `} {}`,
		"array":      `[]`,
	} {
		if _, err := decodeTheme([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func ok(data ...byte) []byte { return append(data, 0x90, 0x00) }

func TestLEDOverCCIDFramesTheEffect(t *testing.T) {
	c := &fakeCard{answer: func(apdu []byte) []byte {
		if apdu[1] == insGetLED {
			return ok(make([]byte, ledConfLen)...)
		}

		return ok()
	}}
	h := newHarness(t)
	h.cards["RS-Key 00"] = c

	h.run(t, 0, "led", "--effect", "flow", "--speed", "7", "--brightness", "5")

	want := []byte{0x00, insSetLED, 5, 0, 2, 3, 7}
	if got := c.seen[len(c.seen)-1]; !bytes.Equal(got, want) {
		t.Errorf("SET LED = % x, want % x", got, want)
	}

	c.seen = nil

	h.run(t, 0, "led", "--get", "--color", "red")

	for _, apdu := range c.seen {
		if apdu[1] == insSetLED {
			t.Error("--get wrote to the device")
		}
	}
}

func TestHWKeepsUnknownFields(t *testing.T) {
	record := []byte{0x77, 1, 0xaa, tagLEDGPIO, 1, 3}
	c := &fakeCard{answer: func(apdu []byte) []byte {
		if apdu[1] == insRescueRead {
			return ok(record...)
		}

		return ok()
	}}
	h := newHarness(t)
	h.cards["RS-Key 00"] = c

	h.run(t, 0, "hw", "--led-pin", "9", "--product", "Key", "--no-reboot")

	want := slices.Concat([]byte{0x80, 0x1c, 1, 0, 12, 0x77, 1, 0xaa, tagLEDGPIO, 1, 9, tagUSBProduct, 4}, []byte("Key\x00\x00"))
	if got := c.seen[len(c.seen)-1]; !bytes.Equal(got, want) {
		t.Errorf("WRITE phy = % x, want % x", got, want)
	}
}

func TestDestructiveCommandsRefuseTwoDevices(t *testing.T) {
	keyPath, _ := p256KeyFile(t)
	file := writeTemp(t, "file", make([]byte, 32))
	leaf := writeTemp(t, "leaf", pqLeaf(t, pqTestKey(t, mldsa.MLDSA44()), func(*x509.Certificate) {}))

	for _, args := range [][]string{
		{"backup", "export"}, {"backup", "restore", "--mnemonic", zeroPhrase(t)}, {"backup", "finalize"},
		{"lock", "enable"}, {"lock", "unlock"}, {"lock", "disable"},
		{"audit", "enable"}, {"audit", "disable"}, {"audit", "verify"}, {"inventory", "verify"},
		{"fido", "set-pin", "--new-pin", "12345"}, {"fido", "pin-policy"},
		{"fido", "attestation", "clear"}, {"fido", "attestation", "pq", "status"},
		{"fido", "attestation", "import", "--key", keyPath, "--chain", file}, {"fido", "attestation", "set-rpids", "a.example"},
		{"fido", "attestation", "pq", "clear"}, {"fido", "attestation", "pq", "install", "--cert", leaf},
		{"fido", "attestation", "pq", "request", "--challenge", file, "--out", file + ".out"},
		{"theme", "upload", writeTemp(t, "theme", []byte(goodTheme))}, {"hw", "--product", "x"}, {"hw", "--transport", "fido", "--product", "x"},
		{"theme", "show"}, {"led", "--transport", "fido", "--color", "red"}, {"hw", "--transport", "fido"},
		{"hw"}, {"led", "--color", "red"}, {"openpgp", "reset"}, {"offboard"}, {"reboot", "app"},
		{"otp", "lock-page58"}, {"otp", "rollback-require"}, {"storage", "initialize"}, {"storage", "import-legacy"},
	} {
		t.Run(strings.Join(args[:min(len(args), 4)], " "), func(t *testing.T) {
			h := newHarness(t, newFakeKey(t), newFakeKey(t))
			h.cards["RS-Key 00"], h.cards["RS-Key 01"] = &fakeCard{}, &fakeCard{}
			h.run(t, 1, args...)

			if len(h.binds) != 0 {
				t.Errorf("opened %v although two keys are attached", h.binds)
			}
		})
	}
}

func zeroPhrase(t *testing.T) string {
	t.Helper()

	phrase, err := toBIP39(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}

	return phrase
}

func TestForeignReaderIsNeverUsed(t *testing.T) {
	h := newHarness(t)
	h.cards["Yubico YubiKey"] = &fakeCard{}
	h.run(t, 1, "openpgp", "reset")
	h.wantErr(t, "no RS-Key PC/SC reader found")

	if len(h.binds) != 0 {
		t.Error("opened a foreign reader")
	}
}

// otpBoard emulates picotool over a map of raw OTP rows.
type otpBoard struct {
	rows  map[int]uint32
	stuck map[int]bool // rows that silently ignore writes
	// tear changes what a write leaves in a row, though picotool reports success.
	tear func(row int, v uint32) uint32
	// cut fails every write after this many rows, as a power loss does; 0 is off.
	cut, writes int
}

// board returns a provisioned board: one key, valid, hardened, pages open.
func board(crit1, valid, invalid uint32) *otpBoard {
	b := &otpBoard{rows: map[int]uint32{}}

	for _, slot := range slotsIn(valid) {
		b.rows[slotRow(slot)] = 1
	}

	b.fill(rowBootFlags1, 3, valid|invalid<<8)
	b.fill(rowCrit1, crit1Copies, crit1)

	return b
}

func (b *otpBoard) fill(row, count int, v uint32) {
	for i := range count {
		b.rows[row+i] = v
	}
}

// otpFields are the named fields picotool resolves itself: row, copies, shift.
var otpFields = map[string][3]int{
	"OTP_DATA_BOOT_FLAGS1.KEY_INVALID":  {rowBootFlags1, 3, 8},
	"OTP_DATA_CRIT1.SECURE_BOOT_ENABLE": {rowCrit1, crit1Copies, 0},
	"OTP_DATA_PAGE1_LOCK1":              {rowPage1Lock, 1, 0},
	"OTP_DATA_PAGE2_LOCK1":              {rowPage2Lock, 1, 0},
}

func (b *otpBoard) tool(t *testing.T) func([]string) execResult {
	number := func(s string) int {
		n, err := strconv.ParseInt(s, 0, 32)
		if err != nil {
			t.Fatalf("picotool number %q", s)
		}

		return int(n)
	}

	write := func(row int, v uint32) {
		if b.stuck[row] {
			return
		}

		if b.tear != nil {
			v = b.tear(row, v)
		}

		b.rows[row] |= v
	}

	set := func(name string, v uint32) execResult {
		if b.cut > 0 && b.writes == b.cut {
			return execResult{Code: 1, Stderr: "power cut"}
		}

		b.writes++

		field, named := otpFields[name]
		if !named {
			row := number(name)
			if b.rows[row]&^v != 0 {
				t.Errorf("writing %#x to row %#x would clear a fuse", v, row)
			}

			field = [3]int{row, 1, 0}
		}

		for i := range field[1] {
			write(field[0]+i, v<<field[2])
		}

		return execResult{}
	}

	return func(args []string) execResult {
		switch {
		case args[1] == "info":
			return execResult{Stdout: "type: RP2350"}
		case args[1] == "reboot":
			return execResult{}
		case args[2] == "get":
			v := b.rows[number(args[5])]
			if args[3] == "-e" {
				v &= 0xffff
			}

			return execResult{Stdout: fmt.Sprintf("VALUE 0x%06x\n", v)}
		case args[2] == "set" && args[3] == "-r":
			return set(args[4], uint32(number(args[5])))
		case args[2] == "set":
			return set(args[3], uint32(number(args[4])))
		case args[2] == "load" && len(args) == 7:
			data, err := os.ReadFile(args[6])
			if err != nil {
				t.Fatal(err)
			}

			size := 4
			if args[3] == "-e" {
				size = 2
			}

			for i := 0; i < len(data); i += size {
				v := uint32(data[i]) | uint32(data[i+1])<<8
				if size == 4 {
					v |= uint32(data[i+2]) << 16
				} else {
					v |= 0xab0000 // stands in for the ECC byte
				}

				write(number(args[5])+i/size, v)
			}

			return execResult{}
		case args[2] == "load":
			data, err := os.ReadFile(args[3])
			if err != nil {
				t.Fatal(err)
			}

			var file map[string]json.RawMessage
			if err := json.Unmarshal(data, &file); err != nil {
				t.Fatal(err)
			}

			for slot := range keySlots {
				var fp []int
				if json.Unmarshal(file[fmt.Sprintf("bootkey%d", slot)], &fp) != nil {
					continue
				}

				for i := 0; i < len(fp); i += 2 {
					write(slotRow(slot)+i/2, uint32(fp[i]|fp[i+1]<<8))
				}
			}

			var flags struct {
				Valid uint32 `json:"key_valid"`
			}
			if err := json.Unmarshal(file["boot_flags1"], &flags); err != nil {
				t.Fatal(err)
			}

			for i := range 3 {
				write(rowBootFlags1+i, flags.Valid)
			}

			return execResult{}
		}

		t.Fatalf("unexpected picotool call %q", args)

		return execResult{}
	}
}

func (h *harness) wrote() bool {
	return slices.ContainsFunc(h.tools, func(args []string) bool {
		return slices.Contains(args, "load") || slices.Contains(args, "set")
	})
}

func sealJSON(t *testing.T, length int) string {
	t.Helper()

	numbers := make([]int, length)
	for i := range numbers {
		numbers[i] = i + 1
	}

	data, err := json.Marshal(map[string]any{"bootkey0": numbers})
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "otp.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

func TestSecureBootLoadKey(t *testing.T) {
	path := sealJSON(t, 32)

	t.Run("dry run writes nothing", func(t *testing.T) {
		h := newHarness(t)
		h.tool = (&otpBoard{rows: map[int]uint32{}}).tool(t)
		h.run(t, 0, "secure-boot", "load-key", path, "--dry-run")

		if h.wrote() {
			t.Error("dry run called a write command")
		}
	})

	t.Run("burns and verifies", func(t *testing.T) {
		h := newHarness(t)
		h.tool = (&otpBoard{rows: map[int]uint32{}}).tool(t)
		h.In = strings.NewReader("LOAD-BOOTKEY\n")
		h.run(t, 0, "secure-boot", "load-key", path)
		h.wantOut(t, "[0]KV.")
	})

	t.Run("reports a fuse that did not take", func(t *testing.T) {
		h := newHarness(t)
		h.tool = (&otpBoard{rows: map[int]uint32{}, stuck: map[int]bool{slotRow(0) + 5: true}}).tool(t)
		h.In = strings.NewReader("LOAD-BOOTKEY\n")
		h.run(t, 1, "secure-boot", "load-key", path)
		h.wantErr(t, "do NOT enable enforcement")
	})

	t.Run("refuses a short fingerprint", func(t *testing.T) {
		h := newHarness(t)
		h.tool = (&otpBoard{rows: map[int]uint32{}}).tool(t)
		h.run(t, 1, "secure-boot", "load-key", sealJSON(t, 16))
		h.wantErr(t, "refusing to burn a fingerprint")
	})
}

func TestSecureBootGuards(t *testing.T) {
	for _, tc := range []struct {
		name  string
		board *otpBoard
		args  []string
		want  string
	}{
		{"revoking the last key", board(hardenMask|secureBootEnableBit, 1, 0), []string{"revoke", "0"}, "would leave NO valid"},
		{"locking with two trusted keys", board(hardenMask|secureBootEnableBit, 3, 0), []string{"lock"}, "are both trusted"},
		{"locking with no trusted key", board(hardenMask|secureBootEnableBit, 1, 1), []string{"lock"}, "no slot is both"},
		{"enabling twice", board(hardenMask|secureBootEnableBit, 1, 0), []string{"enable"}, "already set"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.tool = tc.board.tool(t)
			h.run(t, 1, append([]string{"secure-boot"}, tc.args...)...)
			h.wantErr(t, tc.want)

			if h.wrote() {
				t.Error("wrote to OTP")
			}
		})
	}

	// After a rotation the live key is in slot 1; lock must keep it.
	h := newHarness(t)
	h.tool = board(hardenMask|secureBootEnableBit, 3, 1).tool(t)
	h.run(t, 0, "secure-boot", "lock", "--dry-run")
	h.wantOut(t, "KEY_INVALID=0xd (revoke every slot but 1)")
}

func TestUnreadableRowIsNotBlank(t *testing.T) {
	h := newHarness(t)
	h.tool = func(args []string) execResult {
		if args[1] == "info" {
			return execResult{Stdout: "RP2350"}
		}

		return execResult{Code: 1}
	}
	h.run(t, 1, "secure-boot", "status")
	h.wantErr(t, "unreadable")
}

func TestOTPBurn(t *testing.T) {
	h := newHarness(t)
	board := &otpBoard{rows: map[int]uint32{}}
	h.tool = board.tool(t)
	h.In = strings.NewReader("BURN-OTP-PAGE58\n")
	h.run(t, 0, "otp", "burn")

	for _, base := range []int{devkRow, mkekRow} {
		for i := range keyRows {
			if board.rows[base+i]^board.rows[base+chaffOffset+i] != 0xffffff {
				t.Fatalf("chaff row %#x is not the complement", base+i)
			}
		}
	}

	for _, args := range h.tools {
		if len(args) == 7 && args[2] == "load" {
			if _, err := os.Stat(args[6]); !os.IsNotExist(err) {
				t.Errorf("key file %s survived", args[6])
			}
		}
	}

	h.tools = nil
	h.run(t, 1, "otp", "burn")
	h.wantErr(t, "already provisioned")

	if h.wrote() {
		t.Error("burned a provisioned board")
	}

	h.tool = (&otpBoard{rows: map[int]uint32{}, stuck: map[int]bool{mkekRow + 3: true}}).tool(t)
	h.tools, h.lines, h.In = nil, nil, strings.NewReader("BURN-OTP-PAGE58\n")
	h.run(t, 1, "otp", "burn")
	h.wantErr(t, "OTP readback failed")

	if slices.ContainsFunc(h.tools, func(args []string) bool { return args[1] == "reboot" }) {
		t.Error("rebooted after a failed burn")
	}
}

// offboardCard answers like a provisioned key whose OpenPGP PINs block and reset.
func offboardCard() *fakeCard {
	reset := false

	return &fakeCard{answer: func(apdu []byte) []byte {
		switch {
		case apdu[1] == 0xa4 && bytes.Contains(apdu, rescueAID):
			return rescueInfo
		case apdu[1] == insTerminate:
			reset = true
		case apdu[1] == insVerify && (apdu[3] == modePW1 || apdu[3] == modePW3) && !reset:
			return []byte{0x69, 0x83}
		}

		return ok()
	}}
}

func TestOffboardReceipt(t *testing.T) {
	key := newFakeKey(t)
	key.addEntry(0x01)
	h := newHarness(t, key)
	h.cards["RS-Key 00"] = offboardCard()
	h.In = strings.NewReader("OFFBOARD " + fakeSerial + "\n")
	path := filepath.Join(t.TempDir(), "receipt.json")

	h.run(t, 0, "offboard", "--report", path)
	h.run(t, 0, "offboard", "--verify", path, "--expect-key", fingerprint(key.checkpoint(nil)[4].([]byte)))
	h.wantOut(t, "signed by the enrolled key ✓")
	h.run(t, 1, "offboard", "--verify", path, "--expect-key", "00")

	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	for name, edit := range map[string][2]string{
		"failed reset":  {`"fido_reset": "ok"`, `"fido_reset": "failed"`},
		"missing steps": {`"steps"`, `"gone"`},
		"unsigned":      {`"signed": true`, `"signed": false`},
		"other window":  {`"seq": 1`, `"seq": 2`},
		"old version":   {`"receipt_version": 2`, `"receipt_version": 1`},
	} {
		edited := strings.ReplaceAll(string(original), edit[0], edit[1])
		if edited == string(original) {
			t.Fatalf("%s: the edit did not apply", name)
		}

		if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
			t.Fatal(err)
		}

		if code := h.Main(t.Context(), []string{"offboard", "--verify", path}); code != 1 {
			t.Errorf("%s: an edited receipt verified", name)
		}
	}
}

func TestOffboardStopsBeforeWiping(t *testing.T) {
	for name, prepare := range map[string]func(h *harness, k *fakeKey){
		"no confirmation": func(h *harness, _ *fakeKey) { h.In = strings.NewReader("OFFBOARD wrong\n") },
		"audit off":       func(_ *harness, k *fakeKey) { k.audit = false },
		"unknown state":   func(_ *harness, k *fakeKey) { k.refuse[vendorAttState] = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			key := newFakeKey(t)
			h := newHarness(t, key)
			c := offboardCard()
			h.cards["RS-Key 00"] = c
			prepare(h, key)
			h.run(t, 1, "offboard")

			if len(c.seen) != 1 {
				t.Errorf("sent %d APDUs before stopping, want only the SELECT", len(c.seen))
			}
		})
	}
}

func releaseDir(t *testing.T, digest string) string {
	t.Helper()

	dir := t.TempDir()
	image := filepath.Join(dir, "rs-key-v1.0.0-std.uf2")

	if err := os.WriteFile(image, []byte("image"), 0o600); err != nil {
		t.Fatal(err)
	}

	if digest == "" {
		var err error
		if digest, err = sha256File(image); err != nil {
			t.Fatal(err)
		}
	}

	sums := digest + "  ./rs-key-v1.0.0-std.uf2\n" + strings.Repeat("0", 64) + " *rs-key-v1.0.0-sbom.cdx.json\n"

	for name, text := range map[string]string{sumsFile: sums, bundleFile: "{}"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	return image
}

func TestDeviceTextIsSanitized(t *testing.T) {
	key := newFakeKey(t)
	h := newHarness(t, key)
	h.ListHID = func(context.Context) ([]hidInfo, error) {
		return []hidInfo{{Path: "0", Product: new("evil\x1b[2J\u202e\u009b")}}, nil
	}

	for _, args := range [][]string{{"inventory", "list"}, {"identify"}, {"inventory", "list", "--json"}} {
		h.run(t, 0, args...)

		if strings.ContainsAny(h.out.String(), "\x1b\u202e\u009b") {
			t.Errorf("rsk %v printed raw control characters: %q", args, h.out)
		}
	}
}

func TestStatusJSON(t *testing.T) {
	key := newFakeKey(t)
	h := newHarness(t, key)
	h.run(t, 0, "status", "--json")

	var got struct {
		FIDO struct {
			FW     string          `json:"fw"`
			Backup map[string]bool `json:"backup"`
		} `json:"fido"`
	}
	if err := json.Unmarshal(h.out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}

	if got.FIDO.FW != "5.7.1" || !got.FIDO.Backup["has_seed"] {
		t.Errorf("status = %+v", got)
	}
}

func TestVersionMatchesInstallGuideWithoutDevice(t *testing.T) {
	h := newHarness(t)
	h.run(t, 0, "--version")

	want := "rsk " + version
	if h.out.String() != want+"\n" || h.err.Len() != 0 || len(h.binds) != 0 {
		t.Fatalf("stdout %q, stderr %q, interfaces %v", h.out, h.err, h.binds)
	}

	if !strings.Contains(readContract(t, "../../README.md"), want+" ") {
		t.Fatalf("README.md does not identify %s", want)
	}
}

func TestUsageErrorsExitWithTwo(t *testing.T) {
	for _, args := range [][]string{
		{}, {"nope"}, {"lock"}, {"led", "--color", "pink"}, {"led", "--steady", "--blink"},
		{"fido", "pin-policy", "--min-length", "3"}, {"reboot"}, {"storage", "wipe"},
		{"secure-boot", "revoke", "x"}, {"status", "extra"}, {"fido", "attestation", "import"},
	} {
		h := newHarness(t)
		h.run(t, 2, args...)
		h.wantErr(t, "usage:")
	}
}

type deadlineTransport struct {
	*fakeKey
	left time.Duration
}

func (d *deadlineTransport) CBOR(ctx context.Context, _ []byte) (ctaptransport.CBORResponse, error) {
	if deadline, ok := ctx.Deadline(); ok {
		d.left = time.Until(deadline)
	}

	return ctaptransport.CBORResponse{}, nil
}

func TestExchangeHasDeadline(t *testing.T) {
	device := &deadlineTransport{fakeKey: newFakeKey(t)}

	if _, err := (timedTransport{device}).CBOR(t.Context(), []byte{0x04}); err != nil {
		t.Fatal(err)
	}

	if device.left <= 0 || device.left > exchangeTimeout {
		t.Errorf("deadline in %v, want within %v", device.left, exchangeTimeout)
	}
}

func TestForeignKeyGetsNoVendorCommand(t *testing.T) {
	key := newFakeKey(t)
	key.versions = []string{"FIDO_2_0", "FIDO_2_1_PRE"}
	key.release = 0x0543
	h := newHarness(t, key)

	h.run(t, 0, "status", "--json")
	h.wantErr(t, "vendor command 0x41 rejected")
	h.run(t, 0, "inventory", "list", "--json")

	if len(key.vendorSeen) != 0 {
		t.Errorf("vendor commands sent: %x", key.vendorSeen)
	}

	if !strings.Contains(h.out.String(), "FIDO_2_1_PRE") {
		t.Errorf("inventory lost getInfo: %s", h.out.String())
	}
}

func TestUnreadableGetInfoKeepsHIDRecord(t *testing.T) {
	key := newFakeKey(t)
	key.versions = nil // getInfo fails
	h := newHarness(t, key)

	h.run(t, 0, "inventory", "list", "--json")

	if out := h.out.String(); !strings.Contains(out, "0x0c1b") || !strings.Contains(out, "authenticatorGetInfo") {
		t.Errorf("inventory = %s", out)
	}

	if !key.closed {
		t.Error("the connection was left open")
	}
}

func TestStorageStatusNamesTheFailedRecoveryStep(t *testing.T) {
	const ready, recovery = "storage v2: ready\n", "storage v2: recovery required\n"

	tests := map[string]struct {
		state   []byte
		stage   []byte
		exit    int
		wantOut string
		wantErr string
	}{
		"ready":                 {state: []byte{2, 1, 0x90, 0}, wantOut: ready},
		"firmware before 0.5.3": {state: []byte{2, 0, 0x90, 0}, stage: []byte{0x6a, 0x86}, wantOut: recovery},
		"first stage":           {state: []byte{2, 0, 0x90, 0}, stage: []byte{2, 0, 0, 0x90, 0}, wantOut: recovery, wantErr: "recovery stage: unavailable\n"},
		"last stage":            {state: []byte{2, 0, 0x90, 0}, stage: []byte{2, 0, 7, 0x90, 0}, wantOut: recovery, wantErr: "recovery stage: mounting authenticated storage\n"},
		"unknown stage":         {state: []byte{2, 0, 0x90, 0}, stage: []byte{2, 0, 8, 0x90, 0}, exit: 1, wantOut: recovery, wantErr: "unsupported recovery stage response\n"},
		"wrong format":          {state: []byte{2, 0, 0x90, 0}, stage: []byte{3, 0, 3, 0x90, 0}, exit: 1, wantOut: recovery, wantErr: "unsupported recovery stage response\n"},
		"ready in the stage":    {state: []byte{2, 0, 0x90, 0}, stage: []byte{2, 1, 3, 0x90, 0}, exit: 1, wantOut: recovery, wantErr: "unsupported recovery stage response\n"},
		"short":                 {state: []byte{2, 0, 0x90, 0}, stage: []byte{2, 0, 0x90, 0}, exit: 1, wantOut: recovery, wantErr: "unsupported recovery stage response\n"},
		"long":                  {state: []byte{2, 0, 0x90, 0}, stage: []byte{2, 0, 3, 0, 0x90, 0}, exit: 1, wantOut: recovery, wantErr: "unsupported recovery stage response\n"},
		"read error":            {state: []byte{2, 0, 0x90, 0}, stage: []byte{0x65, 0x81}, exit: 1, wantOut: recovery, wantErr: "recovery stage failed: 6581\n"},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			c := &fakeCard{answer: func(apdu []byte) []byte {
				switch {
				case apdu[1] == 0xa4:
					return []byte{0x90, 0}
				case bytes.HasPrefix(apdu, []byte{0x80, 0x1e, 8, 0}):
					return test.state
				case bytes.HasPrefix(apdu, []byte{0x80, 0x1e, 8, 1}) && test.stage != nil:
					return test.stage
				}

				t.Errorf("unexpected APDU %x", apdu)

				return []byte{0x6d, 0}
			}}

			h := newHarness(t)
			h.cards["RS-Key 00"] = c
			h.run(t, test.exit, "storage", "status")

			if got := h.out.String(); got != test.wantOut {
				t.Errorf("stdout = %q, want %q", got, test.wantOut)
			}

			if got := h.err.String(); got != test.wantErr {
				t.Errorf("stderr = %q, want %q", got, test.wantErr)
			}

			if !c.closed {
				t.Error("the card stayed open")
			}
		})
	}
}
