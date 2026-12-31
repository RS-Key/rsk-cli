// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

type flashUsage struct{ free, used, kvTotal, files, chip uint32 }

type cardRecord struct {
	reader, serial, sdk string
	boot                *secureBoot
	flash               *flashUsage
	err                 error
}

type hidRecord struct {
	product     *string
	release     string
	info        *fidoInfo
	state       *deviceState
	attestation *orgAttestation
	err         error
}

type record struct {
	transport string
	card      *cardRecord
	hid       *hidRecord
}

// cardRecords returns one record per reader whose card answers the rescue SELECT.
func (a *App) cardRecords(ctx context.Context) []*cardRecord {
	readers, err := a.ListReaders()
	if err != nil {
		return nil
	}

	var out []*cardRecord

	for _, reader := range readers {
		if rec := a.cardRecord(ctx, reader); rec != nil {
			out = append(out, rec)
		}
	}

	return out
}

func (a *App) cardRecord(ctx context.Context, reader string) *cardRecord {
	c, err := a.OpenCard(reader)
	if err != nil {
		return nil
	}
	defer func() { _ = c.Close() }()

	selected, err := selectApplet(ctx, c, rescueAID)
	if err != nil {
		return nil
	}

	serial := rescueSerial(selected)
	if serial == "" {
		return nil // not an RS-Key
	}

	rec := &cardRecord{
		reader: reader,
		serial: serial,
		sdk:    fmt.Sprintf("%d.%d", selected.Data[2], selected.Data[3]),
	}

	if rec.boot, rec.err = readSecureBoot(ctx, c); rec.err != nil {
		return rec
	}

	r, err := rescueRead(ctx, c, 0x02, 0)
	if err != nil {
		rec.err = err
		return rec
	}

	if d := r.Data; r.Status == swOK && len(d) >= 20 {
		rec.flash = &flashUsage{
			free:    binary.BigEndian.Uint32(d),
			used:    binary.BigEndian.Uint32(d[4:]),
			kvTotal: binary.BigEndian.Uint32(d[8:]),
			files:   binary.BigEndian.Uint32(d[12:]),
			chip:    binary.BigEndian.Uint32(d[16:]),
		}
	}

	return rec
}

func (a *App) hidRecords(ctx context.Context) []*hidRecord {
	found, err := a.ListHID(ctx)
	if err != nil {
		return nil
	}

	out := make([]*hidRecord, 0, len(found))
	for _, info := range found {
		out = append(out, a.hidRecord(ctx, info))
	}

	return out
}

func (a *App) hidRecord(ctx context.Context, info hidInfo) *hidRecord {
	rec := &hidRecord{product: info.Product, release: fmt.Sprintf("0x%04x", info.Release)}

	s, err := a.openSession(ctx, info)
	if err != nil {
		rec.err = err
		return rec
	}
	defer s.Close()

	fido, _ := s.device.GetInfoCached()
	rec.info = newFIDOInfo(fido)

	status, m, err := s.vendor(ctx, fields{1: vendorState})
	if err != nil {
		rec.err = err
		return rec
	}

	if status == stOK && m != nil {
		rec.state = parseDeviceState(m)
	}

	status, m, err = s.vendor(ctx, fields{1: vendorAttState})
	if err != nil {
		rec.err = err
		return rec
	}

	if status == stOK && m != nil {
		rec.attestation = parseOrgAttestation(m)
	}

	return rec
}

// inventory merges the two transports only when exactly one record of each
// exists; with several keys nothing ties a reader to a HID device.
func (a *App) inventory(ctx context.Context) []record {
	cards, hids := a.cardRecords(ctx), a.hidRecords(ctx)
	if len(cards) == 1 && len(hids) == 1 {
		return []record{{transport: "ccid+hid", card: cards[0], hid: hids[0]}}
	}

	var out []record
	for _, c := range cards {
		out = append(out, record{transport: "ccid", card: c})
	}

	for _, h := range hids {
		out = append(out, record{transport: "hid", hid: h})
	}

	return out
}

func (r record) err() error {
	if r.hid != nil && r.hid.err != nil {
		return r.hid.err
	}

	if r.card != nil {
		return r.card.err
	}

	return nil
}

func (r record) serial() string {
	if r.card == nil {
		return ""
	}

	return r.card.serial
}

func (r record) fields() object {
	out := object{{"transport", r.transport}}

	if c := r.card; c != nil {
		out.set("reader", c.reader)
		out.set("serial", c.serial)
		out.set("sdk", c.sdk)

		if c.boot != nil {
			out.set("secure_boot", c.boot.fields())
		}

		if f := c.flash; f != nil {
			out.set("flash", object{
				{"free", f.free}, {"used", f.used}, {"kv_total", f.kvTotal}, {"files", f.files}, {"chip", f.chip},
			})
		}
	}

	if h := r.hid; h != nil {
		out.set("product", h.product)
		out.set("bcd_device", h.release)

		if h.info != nil {
			out.set("fw", h.info.firmware)
			out.set("versions", h.info.versions)
			out.set("aaguid", h.info.aaguid)
			out.set("client_pin", h.info.clientPIN)
		}

		if h.state != nil {
			out.set("backup", h.state.backup.fields())

			if h.state.lock != nil {
				out.set("lock", h.state.lock.fields())
			}
		}

		if h.attestation != nil {
			out.set("org_attestation", h.attestation.fields())
		}
	}

	if err := r.err(); err != nil {
		out.set("error", err.Error())
	}

	return out
}

func (a *App) printRecord(r record) {
	name := r.serial()
	if name == "" && r.hid != nil && r.hid.product != nil {
		name = *r.hid.product
	}

	if name == "" {
		name = "?"
	}

	a.printf("device %s  (%s)\n", sanitize(name), r.transport)

	if err := r.err(); err != nil {
		a.printf("  error      : %s\n", sanitize(err.Error()))
	}

	if h := r.hid; h != nil {
		firmware := "?"
		if h.info != nil && h.info.firmware != nil {
			firmware = *h.info.firmware
		}

		a.printf("  firmware   : %s  bcdDevice %s", firmware, h.release)

		if r.card != nil {
			a.printf("  sdk %s", r.card.sdk)
		}

		a.println()
	}

	if c := r.card; c != nil {
		if c.boot != nil {
			a.printSecureBoot(c.boot, "  ")
		}

		if f := c.flash; f != nil {
			a.printf("  flash      : %d/%d B used, %d files\n", f.used, f.kvTotal, f.files)
		}
	}

	if h := r.hid; h != nil {
		a.printHIDRecord(h)
	}
}

func (a *App) printHIDRecord(h *hidRecord) {
	if h.info != nil && h.info.versions != nil {
		a.printf("  fido       : %s  clientPin=%s\n", sanitizeJoin(h.info.versions), pyBool(h.info.clientPIN))
	}

	if s := h.state; s != nil {
		lock := "n/a"

		switch {
		case s.lock != nil && s.lock.locked:
			lock = "LOCKED"
		case s.lock != nil:
			lock = "off"
		}

		a.printf("  backup     : sealed=%s has_seed=%s  seed lock: %s\n",
			pyBool(s.backup.sealed), pyBool(s.backup.hasSeed), lock)
	}

	if att := h.attestation; att != nil {
		state := "not installed"

		switch {
		case att.chainUnusable():
			state = "installed  chain UNUSABLE (see `rsk fido attestation status`)"
		case att.installed:
			state = fmt.Sprintf("installed  chain sha256 %.16s…", hex.EncodeToString(att.chainHash))
		}

		if att.pqRecords {
			state = "P-256 " + state + "  PQ records present"
		}

		a.printf("  org attest : %s\n", state)
	}
}

func (a *App) inventoryList(ctx context.Context, asJSON bool) error {
	records := a.inventory(ctx)
	if err := ctx.Err(); err != nil {
		return err
	}

	if asJSON {
		for _, r := range records {
			if err := a.printJSON(r.fields(), ""); err != nil {
				return err
			}
		}

		return nil
	}

	if len(records) == 0 {
		return die("no RS-Key found (neither FIDO HID nor CCID answered)")
	}

	for i, r := range records {
		if i > 0 {
			a.println()
		}

		a.printRecord(r)
	}

	if len(records) > 1 {
		a.println("\nnote: several keys connected — CCID and HID records cannot be " +
			"matched to each other; plug keys in one at a time for merged records")
	}

	return nil
}

// inventoryVerify makes the device sign a fresh challenge with its attestation key.
func (a *App) inventoryVerify(ctx context.Context, pinFlag, expectKey string) error {
	s, err := a.connectFIDO(ctx, true)
	if err != nil {
		return err
	}
	defer s.Close()

	pin, err := s.resolvePIN(ctx, pinFlag, false)
	if err != nil {
		return err
	}

	challenge := make([]byte, 16)
	rand.Read(challenge)

	a.notef("touch the device (BOOTSEL) to sign the challenge…")

	status, m, err := s.gatedVendor(ctx, vendorAuditCheckpoint, fields{1: challenge}, pin)
	if err != nil {
		return err
	}

	if status == stNotAllowed {
		return die("refused — no OTP DEVK provisioned (see docs/production.md)")
	}

	if err := dieGated(status); err != nil {
		return err
	}

	if status != stOK {
		return die("challenge signing failed: %#x", status)
	}

	ckpt, err := parseCheckpoint(m, challenge, "do not trust this device",
		"SIGNATURE INVALID — this device cannot prove its identity")
	if err != nil {
		return err
	}

	var serials []string
	for _, rec := range a.cardRecords(ctx) {
		serials = append(serials, rec.serial)
	}

	switch len(serials) {
	case 0:
	case 1:
		a.printf("serial      : %s\n", serials[0])
	default:
		// Nothing proves which card owns the key that just signed.
		a.printf("serial      : (ambiguous — %d cards attached)\n", len(serials))
	}

	a.printf("fingerprint : %s\n", ckpt.fingerprint())
	a.printf("att key     : %x\n", ckpt.publicKey)

	if expectKey == "" {
		a.println("verdict     : signature OK — record the fingerprint and pin future runs with --expect-key")
		return nil
	}

	if !ckpt.matches(expectKey) {
		return die("attestation key MISMATCH — this is NOT the enrolled device")
	}

	a.println("verdict     : identity verified ✓ (matches --expect-key)")

	return nil
}

func normalizeKey(expect string) string { return strings.TrimSpace(strings.ToLower(expect)) }
