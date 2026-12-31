// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
)

func journalEntry(event byte, detail []byte, repeats uint16) auditEntry {
	e := make(auditEntry, auditEntryLen)
	e[8] = event
	copy(e[10:], detail)
	binary.LittleEndian.PutUint16(e[runRepeatsAt:], repeats)

	return e
}

func TestAuditUptimeUsesMilliseconds(t *testing.T) {
	record := journalEntry(evtReset, nil, 0)
	binary.LittleEndian.PutUint32(record, 7)
	binary.LittleEndian.PutUint32(record[4:], 12_300)
	record[9] = 3

	h := newHarness(t)
	h.printJournal(&journal{raw: record})

	lines := strings.Split(strings.TrimSpace(h.out.String()), "\n")
	if len(lines) != 2 || !strings.HasPrefix(strings.Join(strings.Fields(lines[0]), " "), "seq uptime event aux ") ||
		!strings.HasPrefix(strings.Join(strings.Fields(lines[1]), " "), "7 12.3s RESET 3 ") {
		t.Errorf("journal = %q", h.out.String())
	}
}

func TestAuditEntryDetail(t *testing.T) {
	probe := bytes.Repeat([]byte{0xaa}, 8)

	for want, e := range map[string]auditEntry{
		"1× write (led)":         journalEntry(evtConfigWrite, []byte{0, 0, 0b100}, 0),
		"300× write (phy+led)":   journalEntry(evtConfigWrite, []byte{0x2b, 1, 0b110}, 0),
		"1× write (unknown)":     journalEntry(evtConfigWrite, nil, 0),
		"aabb000000000000":       journalEntry(evtReset, []byte{0xaa, 0xbb}, 0),
		"aaaaaaaaaaaaaaaa ×4000": journalEntry(0x03, probe, 3999),
		"aaaaaaaaaaaaaaaa":       journalEntry(0x03, probe, 0),
	} {
		if got := e.detail(); got != want {
			t.Errorf("detail = %q, want %q", got, want)
		}
	}
}

func TestAuditVerifyPins(t *testing.T) {
	key := newFakeKey(t)
	key.addEntry(evtReset)
	public := key.checkpoint(nil)[4].([]byte)
	h := newHarness(t, key)

	h.run(t, 0, "audit", "verify")
	h.wantOut(t, "chain   : OK")
	h.wantOut(t, "NOT pinned")

	for _, pin := range []string{fingerprint(public), hex.EncodeToString(public), "  " + strings.ToUpper(fingerprint(public)) + "  "} {
		h.run(t, 0, "audit", "verify", "--expect-key", pin)
		h.wantOut(t, "journal authentic ✓ (signed by the pinned key)")
	}
}

func TestAuditVerifyRejects(t *testing.T) {
	for name, tc := range map[string]struct {
		prepare func(k *fakeKey)
		want    string
	}{
		"another journal": {func(k *fakeKey) {
			k.answers[vendorAuditRead] = fields{1: 0, 2: 1, 3: k.epoch, 4: []byte(journalEntry(1, nil, 0))}
		}, "TAMPER"},
		"a replayed checkpoint": {func(k *fakeKey) {
			k.answers[vendorAuditCheckpoint] = k.checkpoint(make([]byte, 16))
		}, "SIGNATURE INVALID"},
		"a cut window": {func(k *fakeKey) {
			k.answers[vendorAuditRead] = fields{1: 0, 2: 2, 3: k.epoch, 4: []byte(journalEntry(1, nil, 0))}
		}, "does not match the window"},
		"no device key": {func(k *fakeKey) { k.refuse[vendorAuditCheckpoint] = stNotAllowed }, "no OTP DEVK provisioned"},
	} {
		key := newFakeKey(t)
		key.addEntry(evtReset)
		tc.prepare(key)
		h := newHarness(t, key)
		h.run(t, 1, "audit", "verify")
		h.wantErr(t, tc.want)

		if strings.Contains(h.out.String(), "verdict") {
			t.Errorf("%s: printed a verdict", name)
		}
	}
}

func TestAuditLogAndSwitch(t *testing.T) {
	key := newFakeKey(t)
	key.addEntry(0x01)
	h := newHarness(t, key)
	h.run(t, 0, "audit", "log")
	h.wantOut(t, "window [0, 1)  —  1 entries, 0 folded into the epoch")
	h.wantOut(t, "BOOT")

	h.run(t, 0, "audit", "disable")

	if key.audit {
		t.Error("journalling stayed on")
	}

	h.run(t, 0, "audit", "status")
	h.wantOut(t, "audit journalling: OFF")
	h.run(t, 0, "audit", "enable")
	h.wantOut(t, "audit journalling: ON — enabled ✓")
}

func TestInventoryVerify(t *testing.T) {
	key := newFakeKey(t)
	h := newHarness(t, key)
	h.cards["RS-Key 00"] = serialCard(0xaa)
	h.run(t, 0, "inventory", "verify", "--expect-key", fingerprint(key.checkpoint(nil)[4].([]byte)))
	h.wantOut(t, "serial      : aaaaaaaaaaaaaaaa")
	h.wantOut(t, "identity verified ✓")

	h.cards["RS-Key 01"] = serialCard(0xbb)
	h.run(t, 0, "inventory", "verify")
	h.wantOut(t, "ambiguous — 2 cards attached")

	h.run(t, 1, "inventory", "verify", "--expect-key", "0000000000000000")
	h.wantErr(t, "MISMATCH")
}
