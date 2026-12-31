// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func lockedKey(t *testing.T) *fakeKey {
	t.Helper()

	key := newFakeKey(t)
	key.pin = testPIN

	return key
}

func writeTemp(t *testing.T, name string, data []byte) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

func TestPINPolicyReadAsksForNothing(t *testing.T) {
	key := lockedKey(t)
	key.info = fields{12: true, 13: 6, 27: true}
	h := newHarness(t, key)
	h.IsTTY = func() bool { return true } // the harness fails on any prompt
	h.run(t, 0, "fido", "pin-policy")
	h.wantOut(t, "Minimum PIN length: 6 code points\nPIN complexity policy: enabled\nPIN change required: yes\n")

	if key.policy != nil || len(key.permissions) != 0 {
		t.Error("a read changed the policy or took a token")
	}
}

func TestPINPolicyWrite(t *testing.T) {
	h := newHarness(t, newFakeKey(t))
	h.run(t, 1, "fido", "pin-policy", "--complexity")
	h.wantErr(t, "set a FIDO2 PIN before")

	for _, tc := range []struct {
		args []string
		want string
	}{
		// An omitted RP list must stay omitted: sent empty it would clear the list.
		{[]string{"--min-length", "6", "--complexity"}, "map[1:6 4:true]"},
		{[]string{"--rp-id", "a.example", "--rp-id", "b.example", "--force-change"}, "map[2:[a.example b.example] 3:true]"},
	} {
		key := lockedKey(t)
		key.info = fields{2: []string{"minPinLength"}, 16: 8, 27: false}
		h := newHarness(t, key)
		h.run(t, 0, append([]string{"fido", "pin-policy", "--pin", testPIN}, tc.args...)...)

		if got := fmt.Sprint(key.policy); got != tc.want {
			t.Errorf("%q sent %s, want %s", tc.args, got, tc.want)
		}

		if !slices.Equal(key.permissions, []int64{0x20}) {
			t.Errorf("permissions = %#x, want authenticator config only", key.permissions)
		}
	}
}

func TestSetPIN(t *testing.T) {
	key := newFakeKey(t)
	h := newHarness(t, key)

	h.run(t, 1, "fido", "set-pin", "--new-pin", "123")
	h.wantErr(t, "too short")
	h.run(t, 0, "fido", "set-pin", "--new-pin", "1234")
	h.wantOut(t, "FIDO2 PIN set.\nclientPin now: True")

	h.run(t, 1, "fido", "set-pin", "--new-pin", "5678", "--pin", "9999")
	h.wantErr(t, "wrong PIN — 5 attempt(s) left")
	h.run(t, 1, "fido", "set-pin", "--new-pin", "5678")
	h.wantErr(t, "device requires a PIN")

	if key.pin != "1234" {
		t.Fatalf("PIN = %q after two refusals", key.pin)
	}

	h.run(t, 0, "fido", "set-pin", "--new-pin", "5678", "--pin", "1234")
	h.wantOut(t, "FIDO2 PIN changed.")

	if key.pin != "5678" {
		t.Errorf("PIN = %q", key.pin)
	}
}

func TestSetPINPrompts(t *testing.T) {
	for name, tc := range map[string]struct {
		answers []string
		code    int
		pin     string
	}{
		"match":    {[]string{"1234", "1234"}, 0, "1234"},
		"mismatch": {[]string{"1234", "4321"}, 1, ""},
	} {
		t.Run(name, func(t *testing.T) {
			key := newFakeKey(t)
			h := newHarness(t, key)
			h.IsTTY = func() bool { return true }
			h.ReadPassword = func(context.Context, string) (string, error) {
				answer := tc.answers[0]
				tc.answers = tc.answers[1:]

				return answer, nil
			}
			h.run(t, tc.code, "fido", "set-pin")

			if key.pin != tc.pin {
				t.Errorf("PIN = %q, want %q", key.pin, tc.pin)
			}
		})
	}

	h := newHarness(t, newFakeKey(t))
	h.run(t, 1, "fido", "set-pin")
	h.wantErr(t, "pass --new-pin")
}

func TestPINErrorsReadAsPlainText(t *testing.T) {
	for _, tc := range []struct {
		status  byte
		retries any
		want    string
	}{
		{0x31, 7, "error: wrong PIN — 7 attempt(s) left before it blocks\n"},
		// Only a number is trusted: a counterfeit key may answer with an escape.
		{0x31, "\x1b]52;c;ZXZpbA==\x07", "error: wrong PIN\n"},
		{0x32, 5, "error: PIN blocked"},
		{0x34, 5, "unplug and replug"},
		{0x37, 5, "new PIN rejected"},
		{0x7f, 5, "PIN operation failed (CTAP status 0x7f)"},
	} {
		key := lockedKey(t)
		key.pinStatus, key.retries = tc.status, tc.retries
		h := newHarness(t, key)
		h.run(t, 1, "fido", "list-passkeys", "--pin", testPIN)
		h.wantErr(t, tc.want)

		if strings.Contains(h.err.String(), "\x1b") {
			t.Error("an escape reached the terminal")
		}
	}
}

func TestListPasskeys(t *testing.T) {
	h := newHarness(t, newFakeKey(t))
	h.run(t, 1, "fido", "list-passkeys")
	h.wantErr(t, "no FIDO2 PIN set")

	key := lockedKey(t)
	h = newHarness(t, key)
	h.run(t, 0, "fido", "list-passkeys", "--pin", testPIN)
	h.wantOut(t, "discoverable credentials: 0  (free slots: 25)")

	key.passkeys = []passkey{{"a.example", "alice\x1b[2J", "id-a"}, {"b.example\u202e", "bob", "id-b"}}

	h.run(t, 0, "fido", "list-passkeys", "--pin", testPIN)

	for _, want := range []string{"RP: a.example\n   user=alice", "RP: b.example", "user=bob", "credId=" + hex.EncodeToString([]byte("id-b"))} {
		h.wantOut(t, want)
	}

	if strings.ContainsAny(h.out.String(), "\x1b\u202e") {
		t.Errorf("raw device text in %q", h.out)
	}

	if slices.ContainsFunc(key.permissions, func(p int64) bool { return p != 4 }) {
		t.Errorf("permissions = %#x, want credential management only", key.permissions)
	}
}

func p256KeyFile(t *testing.T) (string, []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	scalar, err := key.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	return writeTemp(t, "key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), scalar
}

func TestAttestationImport(t *testing.T) {
	keyPath, scalar := p256KeyFile(t)

	key := lockedKey(t)
	h := newHarness(t, key)
	long := writeTemp(t, "long.der", bytes.Repeat([]byte{0x30}, attChainMax+1))
	h.run(t, 1, "fido", "attestation", "import", "--key", keyPath, "--chain", long, "--pin", testPIN)
	h.wantErr(t, "chain too large (2133 B, max 2132)")

	if len(h.binds) != 0 {
		t.Error("opened the key for a chain it cannot store")
	}

	chain := bytes.Repeat([]byte{0x30}, attChainMax)
	h.run(t, 0, "fido", "attestation", "import", "--key", keyPath, "--chain", writeTemp(t, "c.der", chain), "--pin", testPIN)

	if !bytes.Equal(key.attScalar, scalar) || !bytes.Equal(key.attChain, chain) {
		t.Error("the key stored something else")
	}

	h.run(t, 0, "fido", "attestation", "clear", "--pin", testPIN)

	if key.attScalar != nil {
		t.Error("clear left the key")
	}

	h.run(t, 1, "fido", "attestation", "clear")
	h.wantErr(t, "device requires a PIN")
}

func TestAttestationFilesAreCheckedFirst(t *testing.T) {
	keyPath, _ := p256KeyFile(t)
	chain := writeTemp(t, "c.der", []byte{0x30, 0})

	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	der, err := x509.MarshalPKCS8PrivateKey(p384)
	if err != nil {
		t.Fatal(err)
	}

	for want, files := range map[string][2]string{
		"must be P-256": {writeTemp(t, "p384.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), chain},
		"no unencrypted PEM private key": {
			writeTemp(t, "enc.pem", pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: der})), chain,
		},
		"cannot parse the attestation key": {writeTemp(t, "bad.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}})), chain},
		"cannot read":                      {filepath.Join(t.TempDir(), "absent"), chain},
		"cannot parse a certificate":       {keyPath, writeTemp(t, "c.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1}}))},
		"no certificate in":                {keyPath, keyPath},
	} {
		h := newHarness(t, newFakeKey(t))
		h.run(t, 1, "fido", "attestation", "import", "--key", files[0], "--chain", files[1])
		h.wantErr(t, want)

		if len(h.binds) != 0 {
			t.Errorf("%s: opened the key", want)
		}
	}
}

func TestAttestationStatus(t *testing.T) {
	for _, tc := range []struct {
		answer fields
		want   string
	}{
		{fields{1: true, 2: []byte{0x9f, 0x2c}}, "org attestation : installed\nchain hash      : 9f2c\n"},
		{fields{1: false}, "org attestation : not installed (self-signed device cert in use)\n"},
	} {
		key := newFakeKey(t)
		key.answers[vendorAttState] = tc.answer
		h := newHarness(t, key)
		h.run(t, 0, "fido", "attestation", "status")

		if h.out.String() != tc.want {
			t.Errorf("stdout = %q, want %q", h.out, tc.want)
		}
	}

	// Firmware before 0.4.11 could store a chain past today's cap and omits its hash.
	key := newFakeKey(t)
	key.answers[vendorAttState] = fields{1: true}
	h := newHarness(t, key)
	h.run(t, 0, "fido", "attestation", "status")
	h.wantOut(t, "org attestation : installed\nchain           : missing")
	h.wantOut(t, "2132-byte cap")
	h.wantOut(t, "`rsk fido attestation import`")

	if strings.Contains(h.out.String(), "chain hash") {
		t.Error("printed a hash for a missing chain")
	}

	// PQ records say nothing about the P-256 signer.
	key.answers[vendorAttState] = fields{1: false, 3: true}

	h.run(t, 0, "fido", "attestation", "status")
	h.wantOut(t, "PQ records present")
	h.wantOut(t, "P-256 only")

	if strings.Contains(h.out.String(), "self-signed") {
		t.Errorf("guessed the signer: %s", h.out)
	}
}

func TestOrgAttestationRecord(t *testing.T) {
	hash := bytes.Repeat([]byte{0xab}, 32)

	for _, tc := range []struct {
		answer reply
		want   string
	}{
		{reply{1: true, 2: hash}, `{"installed":true,"chain_unusable":false,"chain_sha256":"` + hex.EncodeToString(hash) + `"}`},
		{reply{1: true}, `{"installed":true,"chain_unusable":true}`},
		{reply{1: false}, `{"installed":false,"chain_unusable":false}`},
		{reply{1: false, 2: hash}, `{"installed":false,"chain_unusable":false}`},
	} {
		h := newHarness(t)
		if err := h.printJSON(parseOrgAttestation(tc.answer).fields(), ""); err != nil {
			t.Fatal(err)
		}

		if got := strings.TrimSpace(h.out.String()); got != tc.want {
			t.Errorf("%v = %s, want %s", tc.answer, got, tc.want)
		}
	}
}

func TestSetRPIDsNeverClearsByAccident(t *testing.T) {
	for _, args := range [][]string{{}, {"--clear", "a.example"}, strings.Fields(strings.Repeat("a.example ", 9))} {
		h := newHarness(t, lockedKey(t))
		h.run(t, 1, append([]string{"fido", "attestation", "set-rpids", "--pin", testPIN}, args...)...)

		if len(h.binds) != 0 {
			t.Errorf("%q reached the key", args)
		}
	}
}

func pqLeaf(t *testing.T, key *mldsa.PrivateKey, change func(c *x509.Certificate)) []byte {
	t.Helper()

	name := func(oid int, value string) pkix.AttributeTypeAndValue {
		return pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{2, 5, 4, oid}, Value: value}
	}
	now := newHarness(t).Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(24 * time.Hour),
		BasicConstraintsValid: true,
		Subject: pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{
			name(6, "DE"), name(10, "Test"), name(11, "Authenticator Attestation"), name(3, "Test key"),
		}},
	}
	change(template)

	der, err := x509.CreateCertificate(rand.Reader, template, template, key.PublicKey(), key)
	if err != nil {
		t.Fatal(err)
	}

	return der
}

func pqTestKey(t *testing.T, params mldsa.Parameters) *mldsa.PrivateKey {
	t.Helper()

	key, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}

	return key
}

func TestPQInstall(t *testing.T) {
	leaf := pqLeaf(t, pqTestKey(t, mldsa.MLDSA44()), func(*x509.Certificate) {})
	digest := sha256.Sum256(leaf)

	for name, data := range map[string][]byte{
		"leaf.der": leaf, "leaf.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}),
	} {
		key := lockedKey(t)
		h := newHarness(t, key)
		h.run(t, 0, "fido", "attestation", "pq", "install", "--cert", writeTemp(t, name, data), "--pin", testPIN)

		if len(key.pqStage) != 2 {
			t.Fatalf("%s: %d fragments, want 2", name, len(key.pqStage))
		}

		first, _ := key.pqStage[0].bytes(2)
		second, _ := key.pqStage[1].bytes(2)

		if len(first) != 2048 || !bytes.Equal(slices.Concat(first, second), leaf) {
			t.Errorf("%s: fragments of %d and %d bytes do not make the leaf", name, len(first), len(second))
		}

		for i, stage := range key.pqStage {
			if bound, _ := stage.bytes(1); !bytes.Equal(bound, digest[:]) {
				t.Errorf("%s: fragment %d is not bound to the leaf", name, i+1)
			}
		}
	}
}

func TestPQInstallSizeLimits(t *testing.T) {
	for size, fits := range map[int]bool{0: false, 2048: false, 2049: true, 4044: true, 4045: false} {
		key := newFakeKey(t)

		s, err := newHarness(t, key).connectFIDO(t.Context(), true)
		if err != nil {
			t.Fatal(err)
		}

		if err := s.pqInstall(t.Context(), "", make([]byte, size)); (err == nil) != fits {
			t.Errorf("%d bytes: %v", size, err)
		}

		if !fits && len(key.log) != 0 {
			t.Errorf("%d bytes: sent %#x before refusing", size, key.log)
		}
	}
}

func TestPQInstallChecksTheLeafFirst(t *testing.T) {
	key := pqTestKey(t, mldsa.MLDSA44())
	leaf := func(change func(c *x509.Certificate)) []byte { return pqLeaf(t, key, change) }
	drop := func(i int) func(c *x509.Certificate) {
		return func(c *x509.Certificate) { c.Subject.ExtraNames = slices.Delete(c.Subject.ExtraNames, i, i+1) }
	}
	good := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf(func(*x509.Certificate) {})})

	for name, tc := range map[string]struct {
		data []byte
		want string
	}{
		"no country": {leaf(drop(0)), "subject C "},
		"no org":     {leaf(drop(1)), "subject O "},
		"no unit":    {leaf(drop(2)), "subject OU "},
		"no name":    {leaf(drop(3)), "subject CN "},
		"two names": {leaf(func(c *x509.Certificate) {
			c.Subject.ExtraNames = append(c.Subject.ExtraNames, c.Subject.ExtraNames[3])
		}), "subject CN "},
		"blank name":  {leaf(func(c *x509.Certificate) { c.Subject.ExtraNames[3].Value = " " }), "subject CN "},
		"wrong unit":  {leaf(func(c *x509.Certificate) { c.Subject.ExtraNames[2].Value = "Test" }), "organizational unit"},
		"expired":     {leaf(func(c *x509.Certificate) { c.NotAfter = c.NotBefore.Add(time.Hour) }), "validity period"},
		"not yet":     {leaf(func(c *x509.Certificate) { c.NotBefore = c.NotAfter.Add(-time.Hour) }), "validity period"},
		"a CA":        {leaf(func(c *x509.Certificate) { c.IsCA = true }), "CA=false"},
		"no CA flag":  {leaf(func(c *x509.Certificate) { c.BasicConstraintsValid = false }), "CA=false"},
		"two leaves":  {slices.Concat(good, good), "exactly one"},
		"not a leaf":  {[]byte("bad"), "invalid attestation certificate"},
		"other level": {pqLeaf(t, pqTestKey(t, mldsa.MLDSA65()), func(*x509.Certificate) {}), "ML-DSA-44 subject key"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, newFakeKey(t))
			h.run(t, 1, "fido", "attestation", "pq", "install", "--cert", writeTemp(t, "leaf", tc.data))
			h.wantErr(t, tc.want)

			if len(h.binds) != 0 {
				t.Error("opened the key for a certificate it must refuse")
			}
		})
	}
}

func TestPQRequest(t *testing.T) {
	challenge := bytes.Repeat([]byte{5}, 32)
	key := lockedKey(t)
	key.pqKey = pqTestKey(t, mldsa.MLDSA44())
	h := newHarness(t, key)
	out := filepath.Join(t.TempDir(), "request.cbor")
	request := func(challenge []byte) []string {
		return []string{
			"fido", "attestation", "pq", "request", "--pin", testPIN,
			"--challenge", writeTemp(t, "challenge", challenge), "--out", out,
		}
	}

	h.run(t, 1, request(challenge[:31])...)
	h.wantErr(t, "exactly 32 bytes")

	if len(h.binds) != 0 {
		t.Error("opened the key for a short challenge")
	}

	h.run(t, 0, request(challenge)...)

	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}

	var saved map[int64][]byte
	if err := looseDec.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(saved[1], key.pqKey.PublicKey().Bytes()) || !bytes.Equal(saved[3], challenge) {
		t.Error("the request does not hold the key and the challenge")
	}

	h.run(t, 1, request(challenge)...)
	h.wantErr(t, "already exists")

	// A proof over another challenge proves nothing.
	key.answers[vendorPQGenerate] = fields{1: saved[1], 2: saved[2]}
	out = filepath.Join(t.TempDir(), "second.cbor")
	h.run(t, 1, request(bytes.Repeat([]byte{6}, 32))...)
	h.wantErr(t, "invalid ML-DSA proof")

	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Error("saved an unproven key")
	}
}

func TestPQClearAndStatus(t *testing.T) {
	key := lockedKey(t)
	h := newHarness(t, key)
	h.run(t, 0, "fido", "attestation", "pq", "status")
	h.wantOut(t, "No PQ certificate installed")
	h.run(t, 0, "fido", "attestation", "pq", "clear", "--pin", testPIN)

	if !slices.Contains(key.log, vendorPQClear) {
		t.Error("clear was not sent")
	}

	key.refuse[vendorPQStatus] = 2

	h.run(t, 1, "fido", "attestation", "pq", "status")
	h.wantErr(t, "PQ attestation unavailable (CTAP 0x02), check the pqc-attestation build")
}

// steps runs one function per line the operator enters.
type steps []func()

func (s *steps) Read(p []byte) (int, error) {
	(*s)[0]()
	*s = (*s)[1:]
	p[0] = '\n'

	return 1, nil
}

func serialCard(serial byte) *fakeCard {
	return &fakeCard{answer: func(apdu []byte) []byte {
		if apdu[1] == 0xa4 {
			return []byte{1, 2, 8, 6, serial, serial, serial, serial, serial, serial, serial, serial, 0x90, 0}
		}

		return sw(0x6a86)
	}}
}

func TestPair(t *testing.T) {
	plug := func(h *harness, key *fakeKey, card *fakeCard) func() {
		return func() {
			clear(h.cards)

			h.keys = []*fakeKey{key}
			if card != nil {
				h.cards["RS-Key 00"] = card
			}
		}
	}

	for name, tc := range map[string]struct {
		primary, backup *fakeCard
		code            int
		want            string
		json            string
	}{
		"two keys":  {serialCard(0xaa), serialCard(0xbb), 0, "two distinct devices ✓", `"distinct":true`},
		"same key":  {serialCard(0xaa), serialCard(0xaa), 1, "", ""},
		"no reader": {nil, nil, 0, "can't confirm these", `"distinct":false`},
		"one side":  {serialCard(0xaa), nil, 0, "can't confirm these", `"backup":{"serial":null}`},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			key := lockedKey(t)
			h.In = &steps{plug(h, key, tc.primary), plug(h, key, tc.backup)}
			h.run(t, tc.code, "pair", "--json")
			h.wantOut(t, tc.want)
			h.wantOut(t, tc.json)

			if tc.code != 0 {
				h.wantErr(t, "SAME physical key")
			}
		})
	}

	h := newHarness(t)
	h.In = &steps{plug(h, newFakeKey(t), serialCard(0xaa)), plug(h, newFakeKey(t), nil)}
	h.run(t, 0, "pair")
	h.wantOut(t, "  primary : serial aaaaaaaaaaaaaaaa\n  backup  : serial ?\n  status  : UNKNOWN\n")

	h = newHarness(t)
	h.In = &steps{func() {}}
	h.run(t, 1, "pair")
	h.wantErr(t, "no RS-Key detected for the PRIMARY step")

	h = newHarness(t, newFakeKey(t), newFakeKey(t))
	h.In = &steps{func() {}}
	h.run(t, 1, "pair")
	h.wantErr(t, "more than one key detected")
}
