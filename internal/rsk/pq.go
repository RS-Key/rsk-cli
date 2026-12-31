// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"slices"
	"strings"
)

const (
	pqFirstPart = 2048
	pqMaxLeaf   = 4044
	pqProof     = "RS-Key ML-DSA-44 enrollment v1\x00"
)

// pqCommand sends one gated PQ step on its own MSE channel, as the device demands.
func (s *fidoSession) pqCommand(ctx context.Context, pin string, subcommand byte, params fields, action string) (reply, error) {
	if _, err := s.mseHandshake(ctx); err != nil {
		return nil, err
	}

	request, err := s.gated(ctx, subcommand, params, pin, nil)
	if err != nil {
		return nil, err
	}

	s.app.notef("Confirm on the key to %s.", action)

	status, m, err := s.vendor(ctx, request)
	if err != nil {
		return nil, err
	}

	if err := dieGated(status); err != nil {
		return nil, err
	}

	if status != stOK {
		return nil, die("could not %s (CTAP %#02x)", action, status)
	}

	return m, nil
}

func (s *fidoSession) pqGenerate(ctx context.Context, pin string, challenge []byte) (fields, error) {
	m, err := s.pqCommand(ctx, pin, vendorPQGenerate, fields{1: challenge}, "generate a pending PQ key")
	if err != nil {
		return nil, err
	}

	encoded, _ := m.bytes(1)
	proof, _ := m.bytes(2)

	key, err := mldsa.NewPublicKey(mldsa.MLDSA44(), encoded)
	if err != nil {
		return nil, die("invalid ML-DSA proof of possession (%v)", err)
	}

	digest := sha256.Sum256(encoded)
	if err := mldsa.Verify(key, slices.Concat([]byte(pqProof), challenge, digest[:]), proof, nil); err != nil {
		return nil, die("invalid ML-DSA proof of possession (%v)", err)
	}

	return fields{1: encoded, 2: proof, 3: challenge}, nil
}

func (s *fidoSession) pqInstall(ctx context.Context, pin string, der []byte) error {
	if len(der) <= pqFirstPart || len(der) > pqMaxLeaf {
		return die("expected a single ML-DSA-44 leaf of %d to %d bytes", pqFirstPart+1, pqMaxLeaf)
	}

	digest := sha256.Sum256(der)
	if _, err := s.pqCommand(ctx, pin, vendorPQStage,
		fields{1: digest[:], 2: der[:pqFirstPart]}, "stage the certificate"); err != nil {
		return err
	}

	_, err := s.pqCommand(ctx, pin, vendorPQInstall,
		fields{1: digest[:], 2: der[pqFirstPart:]}, "replace the PQ identity")

	return err
}

// loadPQLeaf checks the certificate before the operator stages it: a successful
// rotation retires the previous signer.
func (a *App) loadPQLeaf(path string) ([]byte, error) {
	data, err := readFile(path)
	if err != nil {
		return nil, err
	}

	if bytes.Contains(data, []byte("-----BEGIN")) {
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, die("invalid attestation certificate (no PEM certificate)")
		}

		if next, _ := pem.Decode(rest); next != nil {
			return nil, die("invalid attestation certificate (expected exactly one)")
		}

		data = block.Bytes
	}

	leaf, err := x509.ParseCertificate(data)
	if err != nil {
		return nil, die("invalid attestation certificate (%v)", err)
	}

	key, ok := leaf.PublicKey.(*mldsa.PublicKey)
	if !ok || key.Parameters() != mldsa.MLDSA44() {
		return nil, die("expected an ML-DSA-44 subject key")
	}

	if leaf.SignatureAlgorithm != x509.MLDSA44 {
		return nil, die("expected an ML-DSA-44 issuer signature")
	}

	if !leaf.BasicConstraintsValid || leaf.IsCA {
		return nil, die("the device certificate must have CA=false")
	}

	if now := a.Now(); now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, die("the attestation certificate is outside its validity period")
	}

	for _, want := range []struct {
		name string
		oid  asn1.ObjectIdentifier
	}{
		{"C", asn1.ObjectIdentifier{2, 5, 4, 6}},
		{"O", asn1.ObjectIdentifier{2, 5, 4, 10}},
		{"CN", asn1.ObjectIdentifier{2, 5, 4, 3}},
		{"OU", asn1.ObjectIdentifier{2, 5, 4, 11}},
	} {
		var values []string

		for _, attribute := range leaf.Subject.Names {
			if attribute.Type.Equal(want.oid) {
				value, _ := attribute.Value.(string)
				values = append(values, value)
			}
		}

		if len(values) != 1 || strings.TrimSpace(values[0]) == "" {
			return nil, die("expected exactly one nonempty subject %s in the attestation certificate", want.name)
		}

		if want.name == "OU" && values[0] != "Authenticator Attestation" {
			return nil, die("expected the Authenticator Attestation organizational unit")
		}
	}

	return leaf.Raw, nil
}

// withPQ opens the key and checks that its build has the PQ slot at all.
func (a *App) withPQ(ctx context.Context, run func(s *fidoSession, installed bool) error) error {
	s, err := a.connectFIDO(ctx, true)
	if err != nil {
		return err
	}
	defer s.Close()

	status, m, err := s.vendor(ctx, fields{1: vendorPQStatus})
	if err != nil {
		return err
	}

	if status != stOK {
		return die("PQ attestation unavailable (CTAP %#02x), check the pqc-attestation build", status)
	}

	installed, ok := m[1].(bool)
	if !ok {
		return die("malformed PQ attestation status")
	}

	return run(s, installed)
}

func (a *App) pqStatus(ctx context.Context) error {
	return a.withPQ(ctx, func(_ *fidoSession, installed bool) error {
		if installed {
			a.println("PQ certificate installed")
		} else {
			a.println("No PQ certificate installed")
		}

		return nil
	})
}

func (a *App) pqRequest(ctx context.Context, pinFlag, challengePath, out string) error {
	challenge, err := readFile(challengePath)
	if err != nil {
		return err
	}

	if len(challenge) != 32 {
		return die("the issuer challenge must be exactly 32 bytes")
	}

	if _, err := os.Lstat(out); !errors.Is(err, fs.ErrNotExist) {
		return die("request output already exists")
	}

	return a.withPQ(ctx, func(s *fidoSession, _ bool) error {
		pin, err := s.resolvePIN(ctx, pinFlag, true)
		if err != nil {
			return err
		}

		data, err := s.pqGenerate(ctx, pin, challenge)
		if err != nil {
			return err
		}

		if err := writeSecretFile(out, encodeCBOR(data)); err != nil {
			return die("pending key generated, could not write request (%v), repeat request", err)
		}

		a.println("Pending public key and proof saved.")

		return nil
	})
}

func (a *App) pqInstallCert(ctx context.Context, pinFlag, certPath string) error {
	leaf, err := a.loadPQLeaf(certPath)
	if err != nil {
		return err
	}

	return a.withPQ(ctx, func(s *fidoSession, _ bool) error {
		pin, err := s.resolvePIN(ctx, pinFlag, true)
		if err != nil {
			return err
		}

		if err := s.pqInstall(ctx, pin, leaf); err != nil {
			return err
		}

		a.println("PQ certificate installed. Enterprise attestation policy is unchanged.")

		return nil
	})
}

func (a *App) pqClear(ctx context.Context, pinFlag string) error {
	return a.withPQ(ctx, func(s *fidoSession, _ bool) error {
		pin, err := s.resolvePIN(ctx, pinFlag, true)
		if err != nil {
			return err
		}

		if _, err := s.pqCommand(ctx, pin, vendorPQClear, nil, "clear both PQ slots"); err != nil {
			return err
		}

		a.println("PQ identities removed. Check the remaining classical EA policy.")

		return nil
	})
}
