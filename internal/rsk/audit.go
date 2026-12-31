// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
)

const (
	auditEntryLen     = 20
	auditTag          = "RSK-AUDIT-CKPT-v1"
	evtReset          = 0x04
	evtConfigWrite    = 0x15
	runRepeatsAt      = auditEntryLen - 2
	auditQuery        = 2
	auditDisable      = 0
	auditEnable       = 1
	fingerprintLength = 16
)

var (
	auditEvents = map[byte]string{
		0x01: "BOOT", 0x02: "MAKE_CREDENTIAL", 0x03: "GET_ASSERTION", 0x04: "RESET",
		0x05: "PIN_SET", 0x06: "PIN_CHANGE", 0x07: "PIN_LOCKOUT", 0x08: "CFG_MIN_PIN",
		0x09: "CFG_ENTERPRISE_ATT", 0x0a: "LOCK_ENGAGE", 0x0b: "LOCK_RELEASE",
		0x0c: "BACKUP_EXPORT", 0x0d: "BACKUP_LOAD", 0x0e: "BACKUP_FINALIZE",
		0x0f: "U2F_REGISTER", 0x10: "U2F_AUTH", 0x11: "CHECKPOINT", 0x12: "ATT_IMPORT",
		0x13: "ATT_CLEAR", 0x14: "CFG_ALWAYS_UV", 0x15: "CONFIG_WRITE", 0x16: "AUDIT_CFG",
		0x17: "CFG_EA_RPIDS",
	}

	auditConfigTargets = []string{"dev-conf", "phy", "led", "theme"}
)

func auditEventName(code byte) string {
	if name, ok := auditEvents[code]; ok {
		return name
	}

	return fmt.Sprintf("0x%02x", code)
}

type auditEntry []byte

func (e auditEntry) seq() uint32      { return binary.LittleEndian.Uint32(e) }
func (e auditEntry) uptimeMS() uint32 { return binary.LittleEndian.Uint32(e[4:]) }
func (e auditEntry) event() byte      { return e[8] }
func (e auditEntry) aux() byte        { return e[9] }

// occurrences counts a run the device coalesced into this one slot.
func (e auditEntry) occurrences() int { return int(binary.LittleEndian.Uint16(e[runRepeatsAt:])) + 1 }

func (e auditEntry) detail() string {
	if e.event() != evtConfigWrite {
		text := hex.EncodeToString(e[10:18])
		if n := e.occurrences(); n > 1 {
			text += fmt.Sprintf(" ×%d", n)
		}

		return text
	}

	// CONFIG_WRITE counts inside its own detail: repeats(2 LE) ‖ targets(1).
	var targets []string

	for bit, name := range auditConfigTargets {
		if e[12]&(1<<bit) != 0 {
			targets = append(targets, name)
		}
	}

	hit := strings.Join(targets, "+")
	if hit == "" {
		hit = "unknown"
	}

	return fmt.Sprintf("%d× write (%s)", int(binary.LittleEndian.Uint16(e[10:]))+1, hit)
}

// journal is an exported window of the audit ring; epoch absorbs older history.
type journal struct {
	start, next uint32
	epoch       []byte
	raw         []byte
}

func (j *journal) entries() []auditEntry {
	var out []auditEntry
	for e := range slices.Chunk(j.raw, auditEntryLen) {
		out = append(out, auditEntry(e))
	}

	return out
}

// head folds the window onto the epoch: h = SHA-256(h ‖ entry).
func (j *journal) head() []byte {
	h := slices.Clone(j.epoch)
	for _, e := range j.entries() {
		sum := sha256.Sum256(append(h, e...))
		h = sum[:]
	}

	return h
}

type checkpoint struct {
	head      []byte
	seq       uint32
	signature []byte
	publicKey []byte
}

func fingerprint(publicKey []byte) string {
	sum := sha256.Sum256(publicKey)
	return hex.EncodeToString(sum[:])[:fingerprintLength]
}

func (c *checkpoint) fingerprint() string { return fingerprint(c.publicKey) }

func (c *checkpoint) matches(expect string) bool {
	expect = normalizeKey(expect)
	return expect == c.fingerprint() || expect == hex.EncodeToString(c.publicKey)
}

// verify checks the signature over tag ‖ head ‖ seq ‖ challenge.
func (c *checkpoint) verify(challenge []byte, distrust, badSignature string) error {
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), c.publicKey)
	if err != nil {
		return die("malformed checkpoint fields — %s", distrust)
	}

	message := slices.Concat([]byte(auditTag), c.head, binary.LittleEndian.AppendUint32(nil, c.seq), challenge)
	digest := sha256.Sum256(message)

	if !ecdsa.VerifyASN1(key, digest[:], c.signature) {
		return die("%s", badSignature)
	}

	return nil
}

func parseCheckpoint(m reply, challenge []byte, distrust, badSignature string) (*checkpoint, error) {
	head, ok1 := m.bytes(1)
	seq, ok2 := m.uint32(2)
	signature, ok3 := m.bytes(3)
	publicKey, ok4 := m.bytes(4)

	if !ok1 || !ok2 || !ok3 || !ok4 {
		return nil, die("malformed checkpoint response — %s", distrust)
	}

	c := &checkpoint{head: head, seq: seq, signature: signature, publicKey: publicKey}

	return c, c.verify(challenge, distrust, badSignature)
}

func (s *fidoSession) readJournal(ctx context.Context, pin string) (*journal, error) {
	if pin == "" {
		s.app.notef("touch the device (BOOTSEL) to read the journal…")
	}

	status, m, err := s.gatedVendor(ctx, vendorAuditRead, nil, pin)
	if err != nil {
		return nil, err
	}

	if err := dieGated(status); err != nil {
		return nil, err
	}

	if status != stOK {
		return nil, die("audit read failed: %#x", status)
	}

	start, ok1 := m.uint32(1)
	next, ok2 := m.uint32(2)
	epoch, ok3 := m.bytes(3)
	raw, ok4 := m.bytes(4)

	if !ok1 || !ok2 || !ok3 || !ok4 {
		return nil, die("malformed audit response")
	}

	if len(raw)%auditEntryLen != 0 || int64(len(raw)) != (int64(next)-int64(start))*auditEntryLen {
		return nil, die("export length does not match the window — corrupt journal?")
	}

	return &journal{start: start, next: next, epoch: epoch, raw: raw}, nil
}

func (a *App) printJournal(j *journal) {
	a.printf("%6s  %10s  %-18s aux  detail\n", "seq", "uptime", "event")

	for _, e := range j.entries() {
		a.printf("%6d  %9.1fs  %-18s %3d  %s\n",
			e.seq(), float64(e.uptimeMS())/1000, auditEventName(e.event()), e.aux(), e.detail())
	}
}

func (a *App) auditLog(ctx context.Context, pinFlag string) error {
	s, err := a.connectFIDO(ctx, false)
	if err != nil {
		return err
	}
	defer s.Close()

	pin, err := s.resolvePIN(ctx, pinFlag, false)
	if err != nil {
		return err
	}

	j, err := s.readJournal(ctx, pin)
	if err != nil {
		return err
	}

	a.printf("window [%d, %d)  —  %d entries, %d folded into the epoch\n", j.start, j.next, j.next-j.start, j.start)
	a.printf("epoch : %x\n", j.epoch)
	a.printf("head  : %x  (chain over the window — OK)\n\n", j.head())
	a.printJournal(j)

	return nil
}

func onOff(v bool) string {
	if v {
		return "ON"
	}

	return "OFF"
}

// auditOn is the ungated status query.
func (s *fidoSession) auditOn(ctx context.Context) (bool, error) {
	status, m, err := s.vendor(ctx, fields{1: vendorAuditConfig, 2: fields{1: auditQuery}})
	if err != nil {
		return false, err
	}

	if status != stOK {
		return false, die("audit status failed: %#x", status)
	}

	return m.truthy(1), nil
}

func (a *App) auditStatus(ctx context.Context) error {
	s, err := a.connectFIDO(ctx, false)
	if err != nil {
		return err
	}
	defer s.Close()

	on, err := s.auditOn(ctx)
	if err != nil {
		return err
	}

	a.printf("audit journalling: %s\n", onOff(on))

	return nil
}

func (a *App) auditSet(ctx context.Context, pinFlag string, target int, verb string) error {
	s, err := a.connectFIDO(ctx, true)
	if err != nil {
		return err
	}
	defer s.Close()

	pin, err := s.resolvePIN(ctx, pinFlag, false)
	if err != nil {
		return err
	}

	a.notef("touch the device (BOOTSEL) to confirm…")

	status, m, err := s.gatedVendor(ctx, vendorAuditConfig, fields{1: target}, pin)
	if err != nil {
		return err
	}

	if err := dieGated(status); err != nil {
		return err
	}

	if status != stOK {
		return die("audit %s failed: %#x", verb, status)
	}

	a.printf("audit journalling: %s — %sd ✓\n", onOff(m.truthy(1)), verb)

	return nil
}

func (a *App) auditVerify(ctx context.Context, pinFlag, expectKey string) error {
	s, err := a.connectFIDO(ctx, true)
	if err != nil {
		return err
	}
	defer s.Close()

	pin, err := s.resolvePIN(ctx, pinFlag, false)
	if err != nil {
		return err
	}

	j, err := s.readJournal(ctx, pin)
	if err != nil {
		return err
	}

	challenge := make([]byte, 16)
	rand.Read(challenge)

	a.notef("touch the device (BOOTSEL) to sign the checkpoint…")

	status, m, err := s.gatedVendor(ctx, vendorAuditCheckpoint, fields{1: challenge}, pin)
	if err != nil {
		return err
	}

	if status == stNotAllowed {
		return die("checkpoint refused — no OTP DEVK provisioned (see docs/production.md)")
	}

	if err := dieTouchDenied(status); err != nil {
		return err
	}

	if status != stOK {
		return die("checkpoint failed: %#x", status)
	}

	ckpt, err := parseCheckpoint(m, challenge, "do not trust this journal",
		"checkpoint SIGNATURE INVALID — do not trust this journal")
	if err != nil {
		return err
	}

	if !bytes.Equal(ckpt.head, j.head()) {
		return die("signed head differs from the exported window — the journal changed " +
			"between read and checkpoint; rerun, and if it persists: TAMPER")
	}

	if expectKey != "" && !ckpt.matches(expectKey) {
		return die("attestation key MISMATCH — this is not the enrolled device")
	}

	a.printJournal(j)
	a.printf("\nchain   : OK — head %x\n", ckpt.head)
	a.printf("sig     : OK — checkpoint over seq_next=%d, fresh challenge\n", ckpt.seq)
	a.printf("att key : %x\n", ckpt.publicKey)
	a.printf("          fingerprint %s — record this; pin later runs with --expect-key\n", ckpt.fingerprint())

	if expectKey != "" {
		a.println("verdict : journal authentic ✓ (signed by the pinned key)")
	} else {
		// The key came out of the response being checked: self-consistency only.
		a.println("verdict : chain + signature OK — the key is NOT pinned, so this " +
			"does not prove which device signed it")
	}

	return nil
}
