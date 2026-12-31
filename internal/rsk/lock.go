// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/telesma-app/ctap/protocol"
)

const (
	configAutEnable  protocol.VendorCommandID = 0x03e43f56b34285e2
	configAutDisable protocol.VendorCommandID = 0x1831a40f04a25ed9
	configEARPIDs    protocol.VendorCommandID = 0x0e6841934e719be7

	lockTouchHint = "touch the device (BOOTSEL) to authorise…"
)

func (s *fidoSession) lockState(ctx context.Context) (*deviceState, error) {
	status, m, err := s.vendor(ctx, fields{1: vendorState})
	if err != nil {
		return nil, err
	}

	if status != stOK {
		return nil, die("state read failed: %#x", status)
	}

	if !m.has(3) {
		return nil, die("firmware too old — no soft-lock support (need bcdDevice >= 0x0742)")
	}

	return parseDeviceState(m), nil
}

func (d *deviceState) String() string {
	return fmt.Sprintf("{sealed: %s, has_seed: %s, locked: %s, unlocked: %s}",
		pyBool(d.backup.sealed), pyBool(d.backup.hasSeed), pyBool(d.lock.locked), pyBool(d.lock.unlocked))
}

type lockKeyOptions struct{ scheme, mnemonic, keyHex string }

func (a *App) readLockKey(ctx context.Context, opts lockKeyOptions) ([]byte, error) {
	var (
		key []byte
		err error
	)

	switch {
	case opts.keyHex != "":
		key, err = parseKeyHex(opts.keyHex)
	case opts.scheme == schemeHex:
		var line string
		if line, err = a.readLine(ctx, "lock key (64 hex chars): "); err == nil {
			key, err = parseKeyHex(line)
		}
	case opts.scheme == schemeSLIP39:
		key, err = a.readSLIP39(ctx)
	default:
		key, err = a.readBIP39(ctx, opts.mnemonic)
	}

	if err != nil {
		return nil, err
	}

	if len(key) != seedLen {
		return nil, die("lock key is %d bytes, expected %d", len(key), seedLen)
	}

	return key, nil
}

func parseKeyHex(text string) ([]byte, error) {
	key, err := hex.DecodeString(strings.TrimSpace(text))
	if err != nil {
		return nil, die("the lock key is not valid hex")
	}

	return key, nil
}

func (s *fidoSession) unlock(ctx context.Context, key []byte) error {
	channel, err := s.mseHandshake(ctx)
	if err != nil {
		return err
	}

	blob, err := channel.seal(key)
	if err != nil {
		return err
	}

	status, _, err := s.vendor(ctx, fields{1: vendorUnlock, 2: fields{1: blob}})
	if err != nil {
		return err
	}

	if status == stNotLocked {
		return die("device is not locked")
	}

	if status != stOK {
		return die("unlock failed: %#x (wrong key?)", status)
	}

	return nil
}

func (a *App) lockStatus(ctx context.Context) error {
	s, err := a.connectFIDO(ctx, false)
	if err != nil {
		return err
	}
	defer s.Close()

	state, err := s.lockState(ctx)
	if err != nil {
		return err
	}

	a.printf("sealed   : %s\n", pyBool(state.backup.sealed))
	a.printf("has_seed : %s\n", pyBool(state.backup.hasSeed))
	a.printf("locked   : %s\n", pyBool(state.lock.locked))
	a.printf("unlocked : %s\n", pyBool(state.lock.unlocked))

	return nil
}

// writeSecretFile creates path 0600 and refuses an existing file or symlink.
func writeSecretFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}

	return f.Close()
}

func (a *App) showLockKey(key []byte, opts shareOptions, keyOut string) error {
	a.println("\n=== LOCK KEY — WRITE THIS DOWN, IT IS SHOWN ONLY NOW ===")

	switch opts.scheme {
	case schemeBIP39:
		phrase, err := toBIP39(key)
		if err != nil {
			return err
		}

		a.printf("\n[phrase]\n%s\n", phrase)
	case schemeSLIP39:
		shares, err := toSLIP39(key, opts.threshold, opts.shares)
		if err != nil {
			return err
		}

		for i, share := range shares {
			a.printf("\n[share %d/%d]\n%s\n", i+1, len(shares), share)
		}

		a.printf("\n(any %d of %d shares reconstruct the key)\n", opts.threshold, opts.shares)
	default:
		a.printf("\n[key hex]\n%x\n", key)
	}

	if keyOut != "" {
		if err := writeSecretFile(keyOut, []byte(hex.EncodeToString(key)+"\n")); err != nil {
			return die("cannot write --key-out %s: %v", keyOut, err)
		}

		a.printf("\n(key hex also written to %s)\n", keyOut)
	}

	return nil
}

func (a *App) lockEnable(ctx context.Context, pinFlag string, opts shareOptions, keyOut string) error {
	if opts.scheme == schemeSLIP39 {
		if err := checkShares(opts.threshold, opts.shares); err != nil {
			return err
		}
	}

	s, err := a.connectFIDO(ctx, true)
	if err != nil {
		return err
	}
	defer s.Close()

	state, err := s.lockState(ctx)
	if err != nil {
		return err
	}

	if state.lock.locked {
		return die("already locked")
	}

	if !state.backup.hasSeed {
		return die("no seed on the device")
	}

	pin, err := s.resolvePIN(ctx, pinFlag, true)
	if err != nil {
		return err
	}

	key := make([]byte, seedLen)

	rand.Read(key)
	defer clear(key)

	if err := a.showLockKey(key, opts, keyOut); err != nil {
		return err
	}

	a.println(`
After enabling:
  * EVERY power-cycle needs ` + "`rsk lock unlock`" + ` before ANY FIDO operation —
    ssh-sk login stops being plug-and-touch until you unlock.
  * Losing the lock key means the ONLY recovery is a FIDO factory reset,
    which permanently destroys this identity (ssh keys, U2F registrations).`)

	answer, err := a.readLine(ctx, "\nType LOCK-SEED to engage the lock: ")
	if err != nil {
		return err
	}

	if strings.TrimSpace(answer) != "LOCK-SEED" {
		return die("aborted")
	}

	channel, err := s.mseHandshake(ctx)
	if err != nil {
		return err
	}

	blob, err := channel.seal(key)
	if err != nil {
		return err
	}

	a.notef(lockTouchHint)

	status, err := s.vendorConfig(ctx, pin, configAutEnable, map[uint64]any{2: blob})
	if err != nil {
		return err
	}

	if status != stOK {
		return die("AUT_ENABLE failed: %#x", status)
	}

	if state, err = s.lockState(ctx); err != nil {
		return err
	}

	if !state.lock.locked || state.backup.hasSeed {
		return die("post-enable state unexpected: %s", state)
	}

	a.println("locked ✓ — plaintext seed erased; unlock with `rsk lock unlock`")

	return nil
}

func (a *App) lockUnlock(ctx context.Context, opts lockKeyOptions) error {
	s, err := a.connectFIDO(ctx, true)
	if err != nil {
		return err
	}
	defer s.Close()

	key, err := a.readLockKey(ctx, opts)
	if err != nil {
		return err
	}
	defer clear(key)

	if err := s.unlock(ctx, key); err != nil {
		return err
	}

	a.println("unlocked ✓ — FIDO operations work until power-off")

	return nil
}

func (a *App) lockDisable(ctx context.Context, pinFlag string, opts lockKeyOptions) error {
	s, err := a.connectFIDO(ctx, true)
	if err != nil {
		return err
	}
	defer s.Close()

	state, err := s.lockState(ctx)
	if err != nil {
		return err
	}

	if !state.lock.locked {
		return die("not locked")
	}

	pin, err := s.resolvePIN(ctx, pinFlag, true)
	if err != nil {
		return err
	}

	if !state.lock.unlocked {
		key, err := a.readLockKey(ctx, opts)
		if err != nil {
			return err
		}
		defer clear(key)

		if err := s.unlock(ctx, key); err != nil {
			return err
		}
	}

	a.notef(lockTouchHint)

	status, err := s.vendorConfig(ctx, pin, configAutDisable, nil)
	if err != nil {
		return err
	}

	if status != stOK {
		return die("AUT_DISABLE failed: %#x", status)
	}

	if state, err = s.lockState(ctx); err != nil {
		return err
	}

	if state.lock.locked || !state.backup.hasSeed {
		return die("post-disable state unexpected: %s", state)
	}

	a.println("unlocked permanently ✓ — plaintext seed restored")

	return nil
}
