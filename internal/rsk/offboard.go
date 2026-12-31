// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/telesma-app/iso7816"
)

const (
	otpConfigLen     = 52 + 6 // configuration ‖ access code
	pivResetRetry    = 0x2c
	pivReset         = 0xfb
	pivBlockAttempts = 8

	// resetWindow is how soon after power-up a screenless key takes a reset
	// (CTAP 2.1 §6.6).
	resetWindow   = 10 * time.Second
	replugTimeout = 60 * time.Second
	replugPoll    = 200 * time.Millisecond

	receiptVersion = 2
)

// defect says why a receipt fails to certify a wipe. Consumers branch on code.
type defect struct{ code, detail string }

// offboarding collects the outcome of every step: once the first applet is wiped
// nothing may end the run without a receipt.
type offboarding struct {
	app    *App
	steps  object
	failed []string
}

func (o *offboarding) record(name string, ok bool, detail string) {
	o.steps.set(name, detail)

	if !ok {
		o.failed = append(o.failed, name+": "+detail)
	}
}

func (o *offboarding) outcome(name string) string {
	for _, f := range o.steps {
		if f.key == name {
			return f.value.(string)
		}
	}

	return ""
}

// wipeApplet runs one CCID wipe and turns an I/O failure into a recorded step.
func (o *offboarding) wipeApplet(ctx context.Context, c card, name, title string, aid []byte, wipe func() (string, error)) {
	o.app.printf("wiping %s… ", title)

	ok, detail := true, "ok"

	r, err := selectApplet(ctx, c, aid)
	if err == nil && r.Status != swOK {
		detail = "applet absent"
	} else if err == nil {
		var problem string
		if problem, err = wipe(); problem != "" {
			ok, detail = false, problem
		}
	}

	if err != nil {
		ok, detail = false, "failed: "+err.Error()
	}

	o.record(name, ok, detail)
	o.app.println(sanitize(detail))
}

// wipeOTPSlots deletes slots 1-4: an all-zero configuration is the protocol's delete.
func wipeOTPSlots(ctx context.Context, c card) (string, error) {
	var blocked []int

	for slot := range 4 {
		r, err := transmit(ctx, c, iso7816.Command{INS: 0x01, P1: 0x01, P2: byte(slot), Data: make([]byte, otpConfigLen)})
		if err != nil {
			return "", err
		}

		switch r.Status {
		case swOK:
		case swSecurityStatus:
			blocked = append(blocked, slot+1)
		default:
			return fmt.Sprintf("slot %d: SW %s", slot+1, swHex(r.Status)), nil
		}
	}

	if len(blocked) > 0 {
		return fmt.Sprintf("slots [%s] protected by access codes — NOT wiped", joinInts(blocked, ", ")), nil
	}

	return "", nil
}

func finalReset(ctx context.Context, c card, command iso7816.Command) (string, error) {
	r, err := transmit(ctx, c, command)
	if err != nil || r.Status == swOK {
		return "", err
	}

	return "RESET: SW " + swHex(r.Status), nil
}

// wipePIV blocks PIN and PUK with two distinct wrong values, so that a matching
// first guess cannot keep the counter alive, then resets.
func wipePIV(ctx context.Context, c card) (string, error) {
	for _, step := range []struct {
		ins    byte
		length int
	}{{insVerify, 8}, {pivResetRetry, 16}} {
		for _, digit := range []byte("01") {
			for range pivBlockAttempts {
				if _, err := transmit(ctx, c, iso7816.Command{
					INS: step.ins, P2: 0x80, Data: bytes.Repeat([]byte{digit}, step.length),
				}); err != nil {
					return "", err
				}
			}
		}
	}

	return finalReset(ctx, c, iso7816.Command{INS: pivReset})
}

func attestationBlocker(status byte, m reply) string {
	_, okInstalled := m[1].(bool)
	pq, okPQ := m[3].(bool)

	if status != stOK || !okInstalled || (m.has(3) && !okPQ) {
		return "cannot confirm FIDO attestation state"
	}

	if pq {
		return "PQ records remain. Run `rsk fido attestation pq clear` on PQ firmware before offboarding."
	}

	return ""
}

// offboardPreflight runs before anything is wiped: a FIDO reset removes the PIN
// that clearing a PQ key needs.
func (a *App) offboardPreflight(ctx context.Context, receipt bool) error {
	s, err := a.connectFIDO(ctx, true)
	if err != nil {
		return err
	}
	defer s.Close()

	status, m, err := s.vendor(ctx, fields{1: vendorAttState})
	if err != nil {
		return err
	}

	if reason := attestationBlocker(status, m); reason != "" {
		return die("%s", reason)
	}

	if !receipt {
		return nil
	}

	on, err := s.auditOn(ctx)
	if err != nil {
		return err
	}

	if !on {
		return die("audit journalling is OFF on this device, so the wipe cannot be " +
			"attested — enable it first (rsk audit enable), or re-run with " +
			"--no-receipt to wipe without a signed receipt")
	}

	return nil
}

// awaitReplug waits for the key to leave and come back. nil means the operator
// walked away.
func (a *App) awaitReplug(ctx context.Context) *fidoSession {
	for deadline := a.Now().Add(replugTimeout); ; {
		found, err := a.ListHID(ctx)
		if err == nil && len(found) == 0 {
			break
		}

		if a.Now().After(deadline) || a.Sleep(ctx, replugPoll) != nil {
			return nil
		}
	}

	a.notef("unplugged — plug it back in…")

	warned := false

	for deadline := a.Now().Add(replugTimeout); a.Now().Before(deadline); {
		found, _ := a.ListHID(ctx)

		// The bus is changing on purpose right now, which is exactly when a second
		// key could take the reset.
		switch {
		case len(found) > 1 && !warned:
			a.notef("%d FIDO devices attached — unplug all but the one being offboarded; waiting…", len(found))

			warned = true
		case len(found) == 1:
			if s, err := a.openSession(ctx, found[0]); err == nil {
				return s
			}
		}

		if a.Sleep(ctx, replugPoll) != nil {
			return nil
		}
	}

	return nil
}

// fidoReset returns the live session, or nil when the key never came back.
func (a *App) fidoReset(ctx context.Context, s *fidoSession) (*fidoSession, bool, string) {
	reset := func() (byte, error) {
		return deviceStatus(s.device.Reset(ctx))
	}

	a.notef("\nFIDO factory reset — touch the device (BOOTSEL)…")

	status, err := reset()
	if err == nil && status == stNotAllowed {
		s.Close()
		a.notef("\nthe key refuses a reset this long after power-up (CTAP 2.1 §6.6):"+
			"\nUNPLUG it now and plug it straight back in — it must be the only"+
			"\nFIDO key attached, and the reset lands within %.0fs of"+
			"\npower-up. Waiting up to %.0fs…", resetWindow.Seconds(), replugTimeout.Seconds())

		if s = a.awaitReplug(ctx); s == nil {
			return nil, false, "aborted: the key was not replugged in time"
		}

		a.notef("FIDO factory reset — touch the device (BOOTSEL)…")

		status, err = reset()
	}

	if err != nil {
		return s, false, "failed: " + err.Error()
	}

	if status != stOK {
		return s, false, fmt.Sprintf("failed: %#x", status)
	}

	return s, true, "ok"
}

func (o *offboarding) clearAttestation(ctx context.Context, s *fidoSession) {
	const step = "org_attestation"

	fail := func(err error) { o.record(step, false, "clear failed: "+err.Error()) }

	status, m, err := s.vendor(ctx, fields{1: vendorAttState})
	if err != nil {
		fail(err)
		return
	}

	if reason := attestationBlocker(status, m); reason != "" {
		o.record(step, false, reason)
		return
	}

	if !m.truthy(1) {
		o.record(step, true, "none")
		return
	}

	if _, err := s.mseHandshake(ctx); err != nil {
		fail(err)
		return
	}

	o.app.notef("removing the org attestation — touch the device (BOOTSEL)…")

	status, _, err = s.gatedVendor(ctx, vendorAttClear, nil, "")
	if err != nil {
		fail(err)
		return
	}

	if status != stOK {
		o.record(step, false, fmt.Sprintf("clear failed: %#x", status))
		return
	}

	o.record(step, true, "cleared")
}

// windowDefect checks that the signed head folds from the recorded window, that
// the window OPENS with RESET, and that this run produced it. A successful reset
// folds the old window away and then appends RESET, so a RESET anywhere else is a
// previous one.
func windowDefect(j *journal, head []byte, resetStep string) *defect {
	if !bytes.Equal(head, j.head()) {
		return &defect{"head-mismatch", "signed head differs from the recorded window — TAMPER"}
	}

	if entries := j.entries(); len(entries) == 0 || entries[0].event() != evtReset {
		return &defect{"no-reset-event", "signed window does not OPEN with the RESET event — " +
			"it does not record a reset completed in this window"}
	}

	if resetStep != "ok" {
		return &defect{"reset-not-this-run", fmt.Sprintf("the FIDO reset did not succeed in this run "+
			"(fido_reset=%q) — the RESET in the window is a previous one", resetStep)}
	}

	return nil
}

func (j *journal) observed() []object {
	out := []object{}
	for _, e := range j.entries() {
		out = append(out, object{
			{"seq", e.seq()},
			{"uptime_ms", e.uptimeMS()},
			{"event", auditEventName(e.event())},
			{"aux", e.aux()},
			{"detail", hex.EncodeToString(e[10:18])},
			{"occurrences", e.occurrences()},
		})
	}

	return out
}

type receipt struct {
	document    object
	fingerprint string // empty when unsigned
	defect      *defect
}

// signWindow asks the device to certify its post-wipe journal.
func (s *fidoSession) signWindow(ctx context.Context) (*journal, []byte, *checkpoint, *defect) {
	j, err := s.readJournal(ctx, "")
	if err != nil {
		return &journal{}, nil, nil, &defect{"journal-unread", "could not read the journal to certify the wipe: " + err.Error()}
	}

	challenge := make([]byte, 16)
	rand.Read(challenge)
	s.app.notef("signing the wipe receipt — touch the device (BOOTSEL)…")

	status, m, err := s.gatedVendor(ctx, vendorAuditCheckpoint, fields{1: challenge}, "")
	if err != nil {
		return j, nil, nil, &defect{"journal-unread", "could not sign the journal: " + err.Error()}
	}

	if status == stNotAllowed {
		return j, nil, nil, &defect{"no-devk", "no OTP DEVK provisioned — receipt is UNSIGNED"}
	}

	if status != stOK {
		return j, nil, nil, &defect{"checkpoint-failed", fmt.Sprintf("checkpoint failed (%#x) — receipt is UNSIGNED", status)}
	}

	ckpt, err := parseCheckpoint(m, challenge, "do not trust this device",
		"receipt SIGNATURE INVALID — do not trust this device")
	if err != nil {
		return j, nil, nil, &defect{"checkpoint-failed", fmt.Sprintf("checkpoint rejected (%s) — receipt is UNSIGNED", err)}
	}

	return j, challenge, ckpt, nil
}

func (o *offboarding) receipt(ctx context.Context, s *fidoSession, serial string) *receipt {
	j, problem := &journal{}, &defect{"no-session", "no FIDO session to sign with — receipt is UNSIGNED"}

	var (
		challenge []byte
		ckpt      *checkpoint
	)

	if s != nil {
		j, challenge, ckpt, problem = s.signWindow(ctx)
	}

	out := &receipt{}

	var attested object

	if ckpt != nil {
		out.fingerprint = ckpt.fingerprint()
		problem = windowDefect(j, ckpt.head, o.outcome("fido_reset"))
		attested = object{
			{"signed_head", hex.EncodeToString(ckpt.head)},
			{"seq", ckpt.seq},
			{"signature", hex.EncodeToString(ckpt.signature)},
			{"attestation_pubkey", hex.EncodeToString(ckpt.publicKey)},
			{"fingerprint", out.fingerprint},
			{"challenge", hex.EncodeToString(challenge)},
			{"epoch", hex.EncodeToString(j.epoch)},
			{"entries", hex.EncodeToString(j.raw)},
		}
	}

	notes := []object{}
	if problem != nil {
		notes = append(notes, object{{"code", problem.code}, {"detail", problem.detail}})
		o.app.notef("warning: %s", sanitize(problem.detail))
	}

	out.defect = problem
	out.document = object{
		{"receipt_version", receiptVersion},
		{"signed", ckpt != nil},
		{"reset_attested", problem == nil},
		{"notes", notes},
		{"host_observations", object{
			{"device", serial},
			{"timestamp", o.app.Now().Format("2006-01-02T15:04:05-07:00")},
			{"steps", o.steps},
			{"journal_window", j.observed()},
		}},
	}

	if attested != nil {
		out.document.set("attested", attested)
	}

	return out
}

func (a *App) offboardSerial(ctx context.Context) (string, card, error) {
	c, err := a.connectCard(true)
	if err != nil {
		return "", nil, err
	}

	r, err := selectApplet(ctx, c, rescueAID)
	if err != nil {
		_ = c.Close()
		return "", nil, err
	}

	serial := rescueSerial(r)
	if serial == "" {
		_ = c.Close()
		return "", nil, die("rescue applet did not answer — cannot identify the device")
	}

	return serial, c, nil
}

func (a *App) offboard(ctx context.Context, reportPath string, noReceipt bool) error {
	serial, c, err := a.offboardSerial(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()

	if err := a.offboardPreflight(ctx, !noReceipt); err != nil {
		return err
	}

	a.printf("device serial : %s\n", serial)
	a.println("\nThis clears OTP slots, OATH credentials, PIV user keys, OpenPGP keys,")
	a.println("the FIDO seed, passkeys, PINs and P-256 org attestation.")
	a.println("PIV reset preserves the F9 attestation key and certificate on firmware")
	a.println("0x0BFD and later. Revoke or replace a managed F9 before reassignment.")
	a.println("A screenless key will ask to be replugged before the FIDO reset.")

	if err := a.confirm(ctx, "OFFBOARD "+serial); err != nil {
		return err
	}

	o := &offboarding{app: a}

	a.println()
	o.wipeApplet(ctx, c, "otp", "OTP slots", otpAID, func() (string, error) { return wipeOTPSlots(ctx, c) })
	o.wipeApplet(ctx, c, "oath", "OATH", oathAID, func() (string, error) {
		return finalReset(ctx, c, iso7816.Command{INS: 0x04, P1: 0xde, P2: 0xad})
	})
	o.wipeApplet(ctx, c, "piv", "PIV (block PIN+PUK, then factory reset)", pivAID,
		func() (string, error) { return wipePIV(ctx, c) })

	_ = c.Close() // openpgpReset opens its own connection

	a.println("wiping OpenPGP…")

	if err := a.openpgpReset(ctx, false); err != nil {
		o.record("openpgp", false, "failed: "+err.Error())
	} else {
		o.record("openpgp", true, "ok")
	}

	s, err := a.connectFIDO(ctx, true)
	if err != nil {
		o.record("fido_reset", false, "failed: "+err.Error())
	} else {
		var (
			ok     bool
			detail string
		)

		s, ok, detail = a.fidoReset(ctx, s)
		o.record("fido_reset", ok, detail)
	}

	if s == nil {
		o.record("org_attestation", false, "not attempted — no FIDO session")
	} else {
		defer s.Close()

		o.clearAttestation(ctx, s)
	}

	var report *receipt

	if noReceipt {
		a.println("\nno receipt (--no-receipt) — this wipe leaves no signed record")
	} else {
		report = o.receipt(ctx, s, serial)

		if reportPath == "" {
			reportPath = fmt.Sprintf("offboard-%s-%s.json", serial, a.Now().Format("20060102-150405"))
		}

		if err := a.saveReceipt(report, reportPath); err != nil {
			return err
		}
	}

	return a.offboardVerdict(o, report, reportPath)
}

func (a *App) saveReceipt(r *receipt, path string) error {
	text, err := asciiJSON(r.document, "  ")
	if err != nil {
		return err
	}

	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		// The wipe cannot be repeated, so its only record must not be lost.
		a.println(text)
		return die("cannot write the receipt (%v) — it is printed above, save it", err)
	}

	a.printf("\nreceipt : %s\n", path)

	return nil
}

func (a *App) offboardVerdict(o *offboarding, r *receipt, path string) error {
	signed := r != nil && r.fingerprint != ""
	if signed {
		a.printf("identity: fingerprint %s — match it against your inventory record\n", r.fingerprint)
		a.printf("re-check: rsk offboard --verify %s --expect-key <ENROLLED-FP>\n", path)
		a.println("          <ENROLLED-FP> is the fingerprint recorded when the key was " +
			"enrolled;\n          pinning the one above checks the receipt against " +
			"itself and proves nothing")
	}

	if len(o.failed) > 0 {
		saved := ""
		if r != nil {
			saved = "receipt saved; "
		}

		return die("offboard finished WITH FAILURES: {%s} — %sre-run rsk offboard (every wipe step is idempotent)",
			sanitize(strings.Join(o.failed, ", ")), saved)
	}

	if signed && r.defect != nil {
		return die("wipe NOT attested (%s) — receipt saved", r.defect.code)
	}

	a.println("device offboarded ✓ — applets reset. Check PIV F9 before reassignment.")

	return nil
}

type hexBytes []byte

func (h *hexBytes) UnmarshalJSON(data []byte) error {
	var text *string
	if err := json.Unmarshal(data, &text); err != nil {
		return err
	}

	if text == nil {
		return fmt.Errorf("expected a hex string")
	}

	decoded, err := hex.DecodeString(*text)
	*h = decoded

	if decoded == nil {
		*h = hexBytes{}
	}

	return err
}

// offboardVerify redoes the checks of a saved receipt offline. The file is
// untrusted: its own strings are never echoed.
func (a *App) offboardVerify(path, expectKey string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return die("cannot read the receipt: %v", err)
	}

	var header struct {
		Version any  `json:"receipt_version"`
		Signed  bool `json:"signed"`
	}

	if !json.Valid(data) {
		return die("cannot read the receipt: not valid JSON")
	}

	if err := json.Unmarshal(data, &header); err != nil || header.Version != float64(receiptVersion) {
		return die("not a v%d receipt — earlier receipts do not record the "+
			"epoch, so their window cannot be bound to the signature", receiptVersion)
	}

	if !header.Signed {
		return die("receipt is UNSIGNED — nothing to verify; read its `notes` for why")
	}

	var body struct {
		ResetAttested bool `json:"reset_attested"`
		Attested      struct {
			Head      hexBytes `json:"signed_head"`
			Seq       *uint32  `json:"seq"`
			Signature hexBytes `json:"signature"`
			PublicKey hexBytes `json:"attestation_pubkey"`
			Challenge hexBytes `json:"challenge"`
			Epoch     hexBytes `json:"epoch"`
			Entries   hexBytes `json:"entries"`
		} `json:"attested"`
		Host struct {
			Steps map[string]any `json:"steps"`
		} `json:"host_observations"`
	}

	if err := json.Unmarshal(data, &body); err != nil {
		return die("malformed receipt")
	}

	at := body.Attested
	if at.Head == nil || at.Seq == nil || at.Signature == nil || at.PublicKey == nil ||
		at.Challenge == nil || at.Epoch == nil || at.Entries == nil {
		return die("malformed receipt: an attested field is missing")
	}

	if len(at.Entries)%auditEntryLen != 0 {
		return die("malformed receipt: the recorded window is not whole journal entries")
	}

	ckpt := &checkpoint{head: at.Head, seq: *at.Seq, signature: at.Signature, publicKey: at.PublicKey}
	if err := ckpt.verify(at.Challenge, "do not trust this receipt",
		"receipt SIGNATURE INVALID — do not trust this receipt"); err != nil {
		return err
	}

	// A genuine receipt always records the steps; without them a failed reset
	// could be laundered into a clean verdict.
	if body.Host.Steps == nil {
		return die("malformed receipt: host_observations.steps is missing — " +
			"this receipt cannot be checked against the run that produced it")
	}

	resetStep, _ := body.Host.Steps["fido_reset"].(string)
	if d := windowDefect(&journal{epoch: at.Epoch, raw: at.Entries}, at.Head, resetStep); d != nil {
		return die("%s — this receipt does not certify a wipe", d.detail)
	}

	if !body.ResetAttested {
		return die("the receipt does not claim reset_attested — it does not certify a wipe")
	}

	a.printf("fingerprint : %s\n", ckpt.fingerprint())
	a.printf("att key     : %x\n", ckpt.publicKey)

	if expectKey == "" {
		a.println("verdict     : signature and RESET event OK — the key is NOT " +
			"pinned, so this does not prove which device it was")
	} else if !ckpt.matches(expectKey) {
		return die("attestation key MISMATCH — this is NOT the enrolled device")
	} else {
		a.println("verdict     : FIDO applet reset, signed by the enrolled key ✓")
	}

	a.println("note        : the OTP/OATH/PIV/OpenPGP steps are host observations, " +
		"never attested by the device")

	return nil
}
