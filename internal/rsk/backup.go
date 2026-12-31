// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"context"
	"strings"

	"github.com/shurlinet/go-slip39"
	"github.com/tyler-smith/go-bip39"
)

const (
	schemeBIP39  = "bip39"
	schemeSLIP39 = "slip39"
	schemeHex    = "hex"
	seedLen      = 32
	maxShares    = 16
)

func toBIP39(secret []byte) (string, error) { return bip39.NewMnemonic(secret) }

func fromBIP39(phrase string) ([]byte, error) {
	secret, err := bip39.EntropyFromMnemonic(strings.Join(strings.Fields(phrase), " "))
	if err != nil {
		return nil, die("invalid BIP-39 phrase (checksum failed)")
	}

	return secret, nil
}

// checkShares rejects impossible splits before a device is opened.
func checkShares(threshold, shares int) error {
	if threshold < 1 || shares < threshold || shares > maxShares {
		return die("need 1 <= --threshold <= --shares <= %d", maxShares)
	}

	if threshold == 1 && shares > 1 {
		return die("a threshold of 1 with several shares only copies the secret — use --shares 1")
	}

	return nil
}

func toSLIP39(secret []byte, threshold, shares int) ([]string, error) {
	groups, err := slip39.Split(
		secret, nil,
		slip39.WithGroups([]slip39.Group{{Threshold: threshold, Count: shares}}),
		slip39.WithExtendable(true),
		slip39.WithIterationExponent(0),
	)
	if err != nil {
		return nil, die("cannot split the secret: %v", err)
	}

	return groups[0], nil
}

func fromSLIP39(lines []string) ([]byte, error) {
	// The library matches words exactly; shares typed in capitals stay valid.
	shares := make([]string, len(lines))
	for i, line := range lines {
		shares[i] = strings.ToLower(line)
	}

	secret, err := slip39.Combine(shares, nil)
	if err != nil {
		return nil, die("invalid SLIP-39 shares: %v", err)
	}

	return secret, nil
}

func (a *App) backupStatus(ctx context.Context) error {
	s, err := a.connectFIDO(ctx, false)
	if err != nil {
		return err
	}
	defer s.Close()

	status, m, err := s.vendor(ctx, fields{1: vendorState})
	if err != nil {
		return err
	}

	if status != stOK {
		return die("status failed: %#x", status)
	}

	if m == nil {
		return die("malformed status response")
	}

	a.printf("sealed   : %s\n", pyBool(m.truthy(1)))
	a.printf("has_seed : %s\n", pyBool(m.truthy(2)))

	return nil
}

func (s *fidoSession) readSeed(ctx context.Context, pin string) ([]byte, error) {
	channel, err := s.mseHandshake(ctx)
	if err != nil {
		return nil, err
	}

	request, err := s.gated(ctx, vendorExport, nil, pin, channel.public)
	if err != nil {
		return nil, err
	}

	status, m, err := s.vendor(ctx, request)
	if err != nil {
		return nil, err
	}

	if err := diePINRequired(status); err != nil {
		return nil, err
	}

	if status == stNotAllowed {
		return nil, die("export refused — already sealed (run after a reset)")
	}

	if status != stOK {
		return nil, die("export failed: %#x", status)
	}

	blob, _ := m.bytes(1)

	seed, err := channel.open(blob)
	if err != nil {
		return nil, err
	}

	if len(seed) != seedLen {
		return nil, die("unexpected seed length")
	}

	return seed, nil
}

type shareOptions struct {
	scheme            string
	threshold, shares int
}

func (a *App) backupExport(ctx context.Context, pinFlag string, opts shareOptions) error {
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

	pin, err := s.resolvePIN(ctx, pinFlag, false)
	if err != nil {
		return err
	}

	a.notef("touch the device (BOOTSEL) to authorise the export…")

	seed, err := s.readSeed(ctx, pin)
	if err != nil {
		return err
	}
	defer clear(seed)

	var mnemonics []string

	if opts.scheme == schemeBIP39 {
		phrase, err := toBIP39(seed)
		if err != nil {
			return err
		}

		mnemonics = []string{phrase}
	} else if mnemonics, err = toSLIP39(seed, opts.threshold, opts.shares); err != nil {
		return err
	}

	a.println("\n=== WRITE THIS DOWN — the only backup of your FIDO seed ===")

	for i, mnemonic := range mnemonics {
		if len(mnemonics) > 1 {
			a.printf("\n[share %d/%d]\n%s\n", i+1, len(mnemonics), mnemonic)
		} else {
			a.printf("\n[phrase]\n%s\n", mnemonic)
		}
	}

	if opts.scheme == schemeSLIP39 {
		a.printf("\n(any %d of %d shares reconstruct the seed)\n", opts.threshold, opts.shares)
	}

	// Never echo the PIN: this block is what the user was told to write down.
	hint := ""
	if pinFlag != "" {
		hint = " (pass your PIN again)"
	}

	a.printf("\nAfter recording it, seal the window:  rsk backup finalize%s\n", hint)

	return nil
}

func (a *App) readSLIP39(ctx context.Context) ([]byte, error) {
	a.println("Enter SLIP-39 shares, one per line, blank line to finish:")

	lines, err := a.readLines(ctx)
	if err != nil {
		return nil, err
	}

	return fromSLIP39(lines)
}

func (a *App) readBIP39(ctx context.Context, phrase string) ([]byte, error) {
	if phrase == "" {
		var err error
		if phrase, err = a.readLine(ctx, "BIP-39 phrase: "); err != nil {
			return nil, err
		}
	}

	return fromBIP39(phrase)
}

func (a *App) backupRestore(ctx context.Context, pinFlag, scheme, mnemonic string) error {
	var (
		seed []byte
		err  error
	)

	if scheme == schemeBIP39 {
		seed, err = a.readBIP39(ctx, mnemonic)
	} else {
		seed, err = a.readSLIP39(ctx)
	}

	if err != nil {
		return err
	}

	defer clear(seed)

	if len(seed) != seedLen {
		return die("reconstructed secret is %d bytes, expected %d", len(seed), seedLen)
	}

	s, err := a.connectFIDO(ctx, true)
	if err != nil {
		return err
	}
	defer s.Close()

	pin, err := s.resolvePIN(ctx, pinFlag, false)
	if err != nil {
		return err
	}

	a.notef("touch the device (BOOTSEL) to authorise the restore…")

	channel, err := s.mseHandshake(ctx)
	if err != nil {
		return err
	}

	blob, err := channel.seal(seed)
	if err != nil {
		return err
	}

	status, _, err := s.gatedVendor(ctx, vendorLoad, fields{1: blob}, pin)
	if err != nil {
		return err
	}

	if err := diePINRequired(status); err != nil {
		return err
	}

	if status != stOK {
		return die("restore failed: %#x", status)
	}

	a.println("seed restored ✓ — the FIDO identity now matches the backup")

	return nil
}

func (a *App) backupFinalize(ctx context.Context, pinFlag string) error {
	s, err := a.connectFIDO(ctx, true)
	if err != nil {
		return err
	}
	defer s.Close()

	pin, err := s.resolvePIN(ctx, pinFlag, false)
	if err != nil {
		return err
	}

	a.notef("touch the device (BOOTSEL) to seal the export window…")

	status, _, err := s.gatedVendor(ctx, vendorFinalize, nil, pin)
	if err != nil {
		return err
	}

	if status != stOK {
		return die("finalize failed: %#x", status)
	}

	a.println("export window sealed ✓ (a factory reset reopens it)")

	return nil
}
