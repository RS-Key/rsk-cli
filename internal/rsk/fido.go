// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"strconv"
	"unicode/utf8"

	"github.com/telesma-app/ctap/authenticator"
	"github.com/telesma-app/ctap/protocol"
	ctaptransport "github.com/telesma-app/ctap/transport"
)

const (
	// attChainMax mirrors rsk_fido::cert::ATT_CHAIN_MAX.
	attChainMax = 2132
	maxEARPIDs  = 8
)

// pinError turns a refused clientPIN operation into an operator-facing message.
func pinError(ctx context.Context, dev *authenticator.Device, err error) error {
	if err == nil {
		return nil
	}

	status, ok := ctapStatus(err)
	if !ok {
		return die("%s", sanitize(err.Error()))
	}

	switch ctaptransport.StatusCode(status) {
	case ctaptransport.CTAP2_ERR_PIN_INVALID:
		if retries, _, err := dev.GetPINRetries(ctx); err == nil {
			return die("wrong PIN — %d attempt(s) left before it blocks", retries)
		}

		return die("wrong PIN")
	case ctaptransport.CTAP2_ERR_PIN_AUTH_BLOCKED:
		return die("too many wrong PINs this session — unplug and replug the device, then try again")
	case ctaptransport.CTAP2_ERR_PIN_BLOCKED:
		return die("PIN blocked by too many wrong attempts — reset the FIDO app to set a PIN again")
	case ctaptransport.CTAP2_ERR_PIN_POLICY_VIOLATION:
		return die("new PIN rejected by the device (too long, or a forbidden/too-simple value)")
	default:
		return die("PIN operation failed (CTAP status %#02x)", status)
	}
}

type pinPolicyOptions struct {
	minLength   *uint
	rpIDs       []string
	forceChange bool
	complexity  bool
}

func (o pinPolicyOptions) changing() bool {
	return o.minLength != nil || len(o.rpIDs) > 0 || o.forceChange || o.complexity
}

func (a *App) fidoPINPolicy(ctx context.Context, pinFlag string, opts pinPolicyOptions) error {
	dev, err := a.connectAuthenticator(ctx, true)
	if err != nil {
		return err
	}
	defer func() { _ = dev.Close() }()

	if opts.changing() {
		info, _ := dev.GetInfoCached()
		if !info.Options[protocol.OptionClientPIN] {
			return die("set a FIDO2 PIN before configuring its policy")
		}

		pin, err := a.resolvePIN(ctx, pinFlag, new(true), "FIDO2 PIN: ", true)
		if err != nil {
			return err
		}

		token, err := dev.GetPinUvAuthTokenUsingPIN(ctx, pin, protocol.PermissionAuthenticatorConfiguration, "")
		if err != nil {
			return pinError(ctx, dev, err)
		}
		defer clear(token)

		if err := dev.SetMinPINLength(ctx, token, protocol.SetMinPINLengthConfigSubCommandParams{
			NewMinPINLength:     opts.minLength,
			MinPINLengthRPIDs:   opts.rpIDs,
			ForceChangePIN:      opts.forceChange,
			PINComplexityPolicy: opts.complexity,
		}); err != nil {
			return pinError(ctx, dev, err)
		}
	}

	info, err := dev.GetInfo(ctx)
	if err != nil {
		return err
	}

	complexity, change := "disabled", "no"
	if info.PinComplexityPolicy != nil && *info.PinComplexityPolicy {
		complexity = "enabled"
	}

	if info.ForcePINChange {
		change = "yes"
	}

	a.printf("Minimum PIN length: %d code points\n", info.EffectiveMinPINLength())
	a.printf("PIN complexity policy: %s\n", complexity)
	a.printf("PIN change required: %s\n", change)

	return nil
}

func (a *App) fidoSetPIN(ctx context.Context, pinFlag, newPIN string) error {
	dev, err := a.connectAuthenticator(ctx, true)
	if err != nil {
		return err
	}
	defer func() { _ = dev.Close() }()

	info, _ := dev.GetInfoCached()

	hasPIN, supported := info.Options[protocol.OptionClientPIN]
	if !supported {
		return die("device does not support clientPin")
	}

	if newPIN == "" {
		if newPIN, err = a.promptNewPIN(ctx); err != nil {
			return err
		}
	}

	if utf8.RuneCountInString(newPIN) < 4 {
		return die("PIN too short (min 4)")
	}

	if hasPIN {
		current, err := a.resolvePIN(ctx, pinFlag, new(true), "Current PIN: ", true)
		if err != nil {
			return err
		}

		if err := dev.ChangePIN(ctx, current, newPIN); err != nil {
			return pinError(ctx, dev, err)
		}

		a.println("FIDO2 PIN changed.")
	} else {
		if err := dev.SetPIN(ctx, newPIN); err != nil {
			return pinError(ctx, dev, err)
		}

		a.println("FIDO2 PIN set.")
	}

	if info, err = dev.GetInfo(ctx); err != nil {
		return err
	}

	a.println("clientPin now:", pyBool(info.Options[protocol.OptionClientPIN]))

	return nil
}

func (a *App) promptNewPIN(ctx context.Context) (string, error) {
	if !a.IsTTY() {
		return "", die("pass --new-pin (stdin is not a terminal)")
	}

	pin, err := a.ReadPassword(ctx, "New FIDO2 PIN (4-63 chars): ")
	if err != nil {
		return "", err
	}

	again, err := a.ReadPassword(ctx, "Repeat new PIN: ")
	if err != nil {
		return "", err
	}

	if pin != again {
		return "", die("PINs do not match")
	}

	return pin, nil
}

func pyOption(info protocol.AuthenticatorGetInfoResponse, option protocol.Option) string {
	v, ok := info.Options[option]
	if !ok {
		return "None"
	}

	return pyBool(v)
}

func countText(v *uint) string {
	if v == nil {
		return "?"
	}

	return strconv.FormatUint(uint64(*v), 10)
}

func (a *App) fidoListPasskeys(ctx context.Context, pinFlag string) error {
	dev, err := a.connectAuthenticator(ctx, false)
	if err != nil {
		return err
	}
	defer func() { _ = dev.Close() }()

	info, _ := dev.GetInfoCached()
	a.printf("credMgmt: %s | clientPin: %s\n",
		pyOption(info, protocol.OptionCredentialManagement), pyOption(info, protocol.OptionClientPIN))

	if !info.Options[protocol.OptionClientPIN] {
		return die("no FIDO2 PIN set — set one first (rsk fido set-pin)")
	}

	pin, err := a.resolvePIN(ctx, pinFlag, new(true), "FIDO2 PIN: ", true)
	if err != nil {
		return err
	}

	token, err := dev.GetPinUvAuthTokenUsingPIN(ctx, pin, protocol.PermissionCredentialManagement, "")
	if err != nil {
		return pinError(ctx, dev, err)
	}
	defer clear(token)

	meta, err := dev.GetCredsMetadata(ctx, token)
	if err != nil {
		return err
	}

	a.printf("\ndiscoverable credentials: %s  (free slots: %s)\n",
		countText(meta.ExistingResidentCredentialsCount),
		countText(meta.MaxPossibleRemainingResidentCredentialsCount))

	if n := meta.ExistingResidentCredentialsCount; n != nil && *n == 0 {
		a.println("  → none. An SSH `-O resident` key would show here.")
		return nil
	}

	// Device holds its mutex while yielding: collect the RPs before asking for
	// credentials, or the nested call deadlocks.
	var rps []protocol.AuthenticatorCredentialManagementResponse

	for rp, err := range dev.EnumerateRPs(ctx, token) {
		if err != nil {
			return err
		}

		rps = append(rps, rp)
	}

	for _, rp := range rps {
		a.printf("\nRP: %s\n", sanitize(rp.RP.ID))

		for cred, err := range dev.EnumerateCredentials(ctx, token, rp.RPIDHash) {
			if err != nil {
				return err
			}

			a.printf("   user=%s  credId=%.24s…\n", sanitize(userName(cred)), hex.EncodeToString(cred.CredentialID.ID))
		}
	}

	return nil
}

func userName(cred protocol.AuthenticatorCredentialManagementResponse) string {
	switch {
	case cred.User.Name != "":
		return cred.User.Name
	case cred.User.DisplayName != "":
		return cred.User.DisplayName
	default:
		return hex.EncodeToString(cred.User.ID)
	}
}

func readFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, die("cannot read %s", err)
	}

	return data, nil
}

// attestationScalar reads the raw P-256 private scalar from a PEM key.
func attestationScalar(path string) ([]byte, error) {
	data, err := readFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(data)

	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		var key any

		switch block.Type {
		case "PRIVATE KEY":
			key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		case "EC PRIVATE KEY":
			key, err = x509.ParseECPrivateKey(block.Bytes)
		default:
			continue
		}

		if err != nil {
			return nil, die("cannot parse the attestation key %s", path)
		}

		if key, ok := key.(*ecdsa.PrivateKey); ok && key.Curve == elliptic.P256() {
			return key.Bytes()
		}

		if key, ok := key.(*ecdh.PrivateKey); ok && key.Curve() == ecdh.P256() {
			return key.Bytes(), nil
		}

		return nil, die("attestation key must be P-256")
	}

	return nil, die("no unencrypted PEM private key in %s", path)
}

// attestationChain returns the chain as concatenated DER, leaf first.
func attestationChain(path string) ([]byte, error) {
	data, err := readFile(path)
	if err != nil {
		return nil, err
	}

	if !bytes.Contains(data, []byte("-----BEGIN")) {
		return data, nil
	}

	var chain []byte

	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if block.Type != "CERTIFICATE" {
			continue
		}

		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, die("cannot parse a certificate in %s: %v", path, err)
		}

		chain = append(chain, block.Bytes...)
	}

	if len(chain) == 0 {
		return nil, die("no certificate in %s", path)
	}

	return chain, nil
}

func (a *App) attestationImport(ctx context.Context, pinFlag, keyPath, chainPath string) error {
	scalar, err := attestationScalar(keyPath)
	if err != nil {
		return err
	}
	defer clear(scalar)

	chain, err := attestationChain(chainPath)
	if err != nil {
		return err
	}

	if len(chain) > attChainMax {
		return die("chain too large (%d B, max %d)", len(chain), attChainMax)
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

	channel, err := s.mseHandshake(ctx)
	if err != nil {
		return err
	}

	blob, err := channel.seal(scalar)
	if err != nil {
		return err
	}

	a.notef("touch the device (BOOTSEL) to authorise the import…")

	status, _, err := s.gatedVendor(ctx, vendorAttImport, fields{1: blob, 2: chain}, pin)
	if err != nil {
		return err
	}

	if err := diePINRequired(status); err != nil {
		return err
	}

	if status != stOK {
		return die("import failed: %#x", status)
	}

	a.println("P-256 org attestation installed. An installed PQ identity takes priority for FIDO2 EA.")

	return nil
}

func (a *App) attestationClear(ctx context.Context, pinFlag string) error {
	s, err := a.connectFIDO(ctx, true)
	if err != nil {
		return err
	}
	defer s.Close()

	pin, err := s.resolvePIN(ctx, pinFlag, false)
	if err != nil {
		return err
	}

	// The device requires an open channel for this command, though it carries no secret.
	if _, err := s.mseHandshake(ctx); err != nil {
		return err
	}

	a.notef("touch the device (BOOTSEL) to remove the attestation…")

	status, _, err := s.gatedVendor(ctx, vendorAttClear, nil, pin)
	if err != nil {
		return err
	}

	if err := diePINRequired(status); err != nil {
		return err
	}

	if status != stOK {
		return die("clear failed: %#x", status)
	}

	a.println("P-256 org attestation removed. PQ records are unchanged.")

	return nil
}

func (a *App) attestationSetRPIDs(ctx context.Context, pinFlag string, rpIDs []string, clearAll bool) error {
	// The device has no read path for this list, so an empty argv must not clear it.
	if (len(rpIDs) > 0) == clearAll {
		return die("give the rp ids to allow, or --clear to remove them all")
	}

	if len(rpIDs) > maxEARPIDs {
		return die("%d rp ids, max %d (the device refuses the whole list)", len(rpIDs), maxEARPIDs)
	}

	s, err := a.connectFIDO(ctx, true)
	if err != nil {
		return err
	}
	defer s.Close()

	pin, err := s.resolvePIN(ctx, pinFlag, true)
	if err != nil {
		return err
	}

	if rpIDs == nil {
		rpIDs = []string{} // an empty array on the wire, not null
	}

	status, err := s.vendorConfig(ctx, pin, configEARPIDs, map[uint64]any{4: rpIDs})
	if err != nil {
		return err
	}

	if status == stKeyStoreFull {
		return die("device refused the list as too long (CTAP2_ERR_KEY_STORE_FULL)")
	}

	if status != stOK {
		return die("set-rpids failed: %#x", status)
	}

	if clearAll {
		a.println("enterprise rp list cleared ✓ — type-1 EA now qualifies no RP")
		return nil
	}

	a.printf("enterprise rp list set ✓ — %d RP(s) get type-1 EA\n", len(rpIDs))
	a.println("(enterpriseAttestation must also be enabled by the managed platform)")

	return nil
}

// orgAttestation is an ATT_STATE answer. The device hashes only a chain it reads
// back whole, so an installed key without a hash has an unusable chain.
type orgAttestation struct {
	installed bool
	chainHash []byte
	pqRecords bool
}

func parseOrgAttestation(m reply) *orgAttestation {
	att := &orgAttestation{installed: m.truthy(1), pqRecords: m.truthy(3)}
	if att.installed {
		att.chainHash, _ = m.bytes(2)
	}

	return att
}

func (o *orgAttestation) chainUnusable() bool { return o.installed && len(o.chainHash) == 0 }

func (o *orgAttestation) fields() object {
	out := object{{"installed", o.installed}, {"chain_unusable", o.chainUnusable()}}
	if o.pqRecords {
		out.set("pq_records", true)
	}

	if len(o.chainHash) > 0 {
		out.set("chain_sha256", hex.EncodeToString(o.chainHash))
	}

	return out
}

func (a *App) attestationStatus(ctx context.Context) error {
	s, err := a.connectFIDO(ctx, false)
	if err != nil {
		return err
	}
	defer s.Close()

	status, m, err := s.vendor(ctx, fields{1: vendorAttState})
	if err != nil {
		return err
	}

	if status != stOK {
		return die("status failed: %#x", status)
	}

	att := parseOrgAttestation(m)
	if att.pqRecords {
		a.println("PQ records present. Check `rsk fido attestation pq status`. The status below covers P-256 only.")
	}

	switch {
	case !att.installed && att.pqRecords:
		a.println("org attestation : not installed")
	case !att.installed:
		a.println("org attestation : not installed (self-signed device cert in use)")
	case !att.chainUnusable():
		a.printf("org attestation : installed\nchain hash      : %x\n", att.chainHash)
	default:
		a.printf(`org attestation : installed
chain           : missing, unreadable or over the %d-byte cap
EA fallback     : device certificate, no `+"`ep`"+` flag (registrations fail while
                  the chain is unreadable, and on bcdDevice < 0x0A6A)
repair          : re-import key and chain with `+"`rsk fido attestation import`"+`,
                  or drop the key with `+"`rsk fido attestation clear`\n", attChainMax)
	}

	return nil
}
