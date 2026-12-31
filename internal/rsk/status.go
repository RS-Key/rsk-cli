// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"context"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"

	"github.com/telesma-app/ctap/protocol"
	"github.com/telesma-app/iso7816"
)

type bootPolicy struct {
	page1, page2 *bool // nil: the device could not read the lock row
	hardened     bool
}

type secureBoot struct {
	enabled, locked bool
	bootkey         byte
	policy          *bootPolicy
}

// parseSecureBoot decodes a rescue READ 03 answer; nil when it is malformed or
// self-contradictory. Older firmware sends three bytes and no policy.
func parseSecureBoot(r iso7816.Response) *secureBoot {
	d := r.Data
	if r.Status != swOK || (len(d) != 3 && len(d) != 6) {
		return nil
	}

	if d[0] > 1 || d[1] > 1 || d[1] > d[0] {
		return nil
	}

	boot := &secureBoot{enabled: d[0] == 1, locked: d[1] == 1, bootkey: d[2]}
	if len(d) == 3 {
		return boot
	}

	page1, ok1 := triState(d[3])
	page2, ok2 := triState(d[4])

	if !ok1 || !ok2 || d[5] > 1 {
		return nil
	}

	if boot.locked && (d[3] != 1 || d[4] != 1 || d[5] != 1) {
		return nil
	}

	boot.policy = &bootPolicy{page1: page1, page2: page2, hardened: d[5] == 1}

	return boot
}

func triState(b byte) (*bool, bool) {
	switch b {
	case 0, 1:
		return new(b == 1), true
	case 0xff:
		return nil, true
	default:
		return nil, false
	}
}

// readSecureBoot asks for the policy checks with P2=1, which older firmware ignores.
func readSecureBoot(ctx context.Context, c card) (*secureBoot, error) {
	response, err := rescueRead(ctx, c, 0x03, 1)
	if err != nil {
		return nil, err
	}

	return parseSecureBoot(response), nil
}

func (b *secureBoot) fields() object {
	out := object{{"enabled", b.enabled}, {"locked", b.locked}, {"bootkey", b.bootkey}}
	if b.policy == nil {
		return append(out, field{"policy", nil})
	}

	return append(out, field{"policy", object{
		{"page1_lock_complete", b.policy.page1},
		{"page2_lock_complete", b.policy.page2},
		{"hardening_complete", b.policy.hardened},
	}})
}

func (a *App) printSecureBoot(b *secureBoot, indent string) {
	state := "not enabled"

	switch {
	case b.locked:
		state = "LOCKED"
	case b.enabled:
		state = "ENABLED (policy unconfirmed)"
	}

	a.printf("%ssecure boot: %s  (bootkey %#x)\n", indent, state, b.bootkey)

	if b.policy == nil {
		a.printf("%s  policy   : details unavailable on this firmware\n", indent)
		return
	}

	a.printf("%s  %s\n", indent, pageLockText(b.policy.page1, b.policy.page2))
	a.printf("%s  hardening: %s\n", indent, copyStatus(&b.policy.hardened))
}

type backupState struct{ sealed, hasSeed bool }

func (b backupState) fields() object {
	return object{{"sealed", b.sealed}, {"has_seed", b.hasSeed}}
}

type lockState struct{ locked, unlocked bool }

func (l lockState) fields() object {
	return object{{"locked", l.locked}, {"unlocked", l.unlocked}}
}

// deviceState is a decoded BACKUP_STATE. Fields newer firmware added stay nil
// when absent: absence is an old device, not "false".
type deviceState struct {
	backup         backupState
	lock           *lockState
	rescrubRefused *bool
}

func parseDeviceState(m reply) *deviceState {
	state := &deviceState{backup: backupState{sealed: m.truthy(1), hasSeed: m.truthy(2)}}
	if m.has(3) {
		state.lock = &lockState{locked: m.truthy(3), unlocked: m.truthy(4)}
	}

	if m.has(5) {
		state.rescrubRefused = new(m.truthy(5))
	}

	return state
}

type fidoInfo struct {
	versions  []string
	aaguid    *string
	firmware  *string
	clientPIN bool
	options   []string
}

func newFIDOInfo(info protocol.AuthenticatorGetInfoResponse) *fidoInfo {
	out := &fidoInfo{clientPIN: info.Options[protocol.OptionClientPIN], options: []string{}}
	for _, v := range info.Versions {
		out.versions = append(out.versions, string(v))
	}

	out.aaguid = new(hex.EncodeToString(info.AAGUID[:]))

	if v := info.FirmwareVersion; v != nil {
		out.firmware = new(fmt.Sprintf("%d.%d.%d", *v>>16&0xff, *v>>8&0xff, *v&0xff))
	}

	for _, option := range slices.Sorted(maps.Keys(info.Options)) {
		if info.Options[option] {
			out.options = append(out.options, string(option))
		}
	}

	return out
}

type fidoStatus struct {
	present bool
	info    *fidoInfo
	state   *deviceState
	err     error
}

func (a *App) fidoStatus(ctx context.Context) fidoStatus {
	found, err := a.ListHID(ctx)
	if err != nil || len(found) == 0 {
		return fidoStatus{err: err}
	}

	out := fidoStatus{present: true}

	s, err := a.openSession(ctx, found[0])
	if err != nil {
		out.err = err
		return out
	}
	defer s.Close()

	info, _ := s.device.GetInfoCached()
	out.info = newFIDOInfo(info)

	status, m, err := s.vendor(ctx, fields{1: vendorState})
	if err != nil {
		out.err = err
	}

	if err == nil && status == stOK && m != nil {
		out.state = parseDeviceState(m)
	}

	return out
}

func (f fidoStatus) fields() object {
	out := object{{"present", f.present}}

	if f.info != nil {
		out.set("versions", f.info.versions)
		out.set("aaguid", f.info.aaguid)
		out.set("fw", f.info.firmware)
		out.set("clientPin", f.info.clientPIN)
		out.set("options", f.info.options)
	}

	if f.state != nil {
		out.set("backup", f.state.backup.fields())

		if f.state.lock != nil {
			out.set("lock", f.state.lock.fields())
		}

		if f.state.rescrubRefused != nil {
			out.set("rescrub_refused", *f.state.rescrubRefused)
		}
	}

	if f.err != nil {
		out.set("error", f.err.Error())
	}

	return out
}

type rollbackState struct {
	required          bool
	version, capacity byte
}

type bootStatus struct {
	boot     *secureBoot
	serial   string
	rollback *rollbackState
	err      error
}

// bootStatus reads secure-boot state over CCID; nil when CCID is unavailable.
func (a *App) bootStatus(ctx context.Context) *bootStatus {
	c, err := a.connectCard(false)
	if err != nil {
		return nil
	}
	defer func() { _ = c.Close() }()

	selected, err := selectApplet(ctx, c, rescueAID)
	if err != nil {
		return &bootStatus{err: err}
	}

	if selected.Status != swOK {
		return &bootStatus{}
	}

	boot, err := readSecureBoot(ctx, c)
	if err != nil || boot == nil {
		return &bootStatus{err: err}
	}

	out := &bootStatus{boot: boot, serial: rescueSerial(selected)}

	r, err := rescueRead(ctx, c, 0x06, 0)
	if err != nil {
		return &bootStatus{err: err}
	}

	if r.Status == swOK && len(r.Data) >= 3 {
		out.rollback = &rollbackState{required: r.Data[0] != 0, version: r.Data[1], capacity: r.Data[2]}
	}

	return out
}

func (b *bootStatus) fields() any {
	if b == nil {
		return nil
	}

	out := object{{"available", b.boot != nil}}

	if b.boot != nil {
		out = append(out, b.boot.fields()...)
		out.set("serial", nullable(b.serial))

		if b.rollback != nil {
			out.set("rollback", object{
				{"required", b.rollback.required},
				{"version", b.rollback.version},
				{"capacity", b.rollback.capacity},
			})
		}
	}

	if b.err != nil {
		out.set("error", b.err.Error())
	}

	return out
}

func nullable(s string) *string {
	if s == "" {
		return nil
	}

	return &s
}

func (a *App) status(ctx context.Context, asJSON bool) error {
	boot := a.bootStatus(ctx)
	fido := a.fidoStatus(ctx)

	if err := ctx.Err(); err != nil {
		return err
	}

	var serial string
	if boot != nil {
		serial = boot.serial
	}

	if fido.err != nil {
		a.notef("%s", sanitize(fido.err.Error()))
	}

	if asJSON {
		return a.printJSON(object{
			{"fido", fido.fields()},
			{"secure_boot", boot.fields()},
			{"serial", nullable(serial)},
		}, "")
	}

	if serial != "" {
		a.printf("serial     : %s\n", serial)
	}

	a.printFIDOStatus(fido)

	if boot == nil || boot.boot == nil {
		a.println("secure boot: (CCID unavailable)")
		return nil
	}

	a.printSecureBoot(boot.boot, "")

	if rb := boot.rollback; rb != nil {
		state := "not required (versionless images still boot)"
		if rb.required {
			state = "required"
		}

		a.printf("  rollback : %s  boot version %d/%d\n", state, rb.version, rb.capacity)
	}

	return nil
}

func (a *App) printFIDOStatus(f fidoStatus) {
	if !f.present {
		a.println("FIDO HID   : not found")
		return
	}

	info := f.info
	if info == nil {
		info = &fidoInfo{}
	}

	aaguid := ""
	if info.aaguid != nil {
		aaguid = (*info.aaguid)[:16]
	}

	a.printf("FIDO HID   : present  fw %s  aaguid %s…\n", orNone(info.firmware), aaguid)

	a.printf("  versions : %s\n", sanitizeJoin(info.versions))
	a.printf("  clientPin: %s\n", pyBool(info.clientPIN))

	if f.state == nil {
		return
	}

	a.printf("  backup   : sealed=%s  has_seed=%s\n", pyBool(f.state.backup.sealed), pyBool(f.state.backup.hasSeed))

	if lock := f.state.lock; lock != nil {
		state := "off"

		switch {
		case lock.locked && lock.unlocked:
			state = "LOCKED (unlocked this session)"
		case lock.locked:
			state = "LOCKED — FIDO ops disabled"
		}

		a.printf("  seed lock: %s\n", state)
	}

	if refused := f.state.rescrubRefused; refused != nil && *refused {
		a.println("  at-rest  : a scrub re-arm was REFUSED this power cycle (flash fault)")
	}
}
