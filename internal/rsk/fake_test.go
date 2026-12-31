// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/telesma-app/ctap/protocol"
	ctaptransport "github.com/telesma-app/ctap/transport"
	"github.com/telesma-app/ctap/transport/ctaphid"
)

// fakeKey is a software RS-Key. It implements the device half of every protocol
// with the standard library only, so the tests do not check the ctap library
// against itself.
type fakeKey struct {
	t *testing.T

	versions    []string
	release     uint16
	command     byte // the one vendor command this firmware knows
	vendorSeen  []byte
	pin         string
	classic     bool // no ML-KEM in the MSE reply
	busyMSE     int  // how many MSE requests find an abandoned channel
	sealed      bool
	seed        []byte
	lockKey     []byte
	unlocked    bool
	audit       bool
	signer      *ecdsa.PrivateKey
	epoch       []byte
	entries     []byte
	config      map[int64][]byte
	eaRPIDs     []any
	refuse      map[byte]byte // vendor subcommand -> status
	resetFails  int
	resetStatus byte // fails a reset for a reason other than the power-up window

	info        fields          // extra getInfo members; a nil value drops one
	answers     map[byte]fields // canned vendor replies by subcommand
	pinStatus   byte            // refuses getPinUvAuthToken
	retries     any
	policy      reply // the last setMinPINLength parameters
	permissions []int64
	passkeys    []passkey
	walk        []fields // credential management replies still to send
	attScalar   []byte
	attChain    []byte
	pqKey       *mldsa.PrivateKey
	pqStage     []reply

	agreement *ecdh.PrivateKey
	token     []byte
	channel   *mseChannel
	log       []byte // vendor subcommands seen
	closed    bool
}

type passkey struct{ rp, user, id string }

func newFakeKey(t *testing.T) *fakeKey {
	t.Helper()

	agreement, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	return &fakeKey{
		t: t, release: 0x0c1b, command: 0x52, versions: []string{"FIDO_2_0", "FIDO_2_1", "FIDO_2_3"}, seed: bytes.Repeat([]byte{7}, 32), audit: true, signer: signer, epoch: make([]byte, 32),
		config: map[int64][]byte{configTargetTheme: themeOther}, refuse: map[byte]byte{}, answers: map[byte]fields{}, retries: 5, agreement: agreement, token: bytes.Repeat([]byte{9}, 32),
	}
}

func (k *fakeKey) Close() error { k.closed = true; return nil }

func (k *fakeKey) Wink(context.Context) error { return nil }

func (k *fakeKey) InitResponse() ctaphid.InitResponse {
	return ctaphid.InitResponse{CapabilityFlags: byte(ctaphid.CAPABILITY_WINK)}
}

func (k *fakeKey) CBOR(_ context.Context, data []byte) (ctaptransport.CBORResponse, error) {
	if k.closed {
		return ctaptransport.CBORResponse{}, errors.New("closed")
	}

	var request map[int64]any
	if len(data) > 1 {
		if err := looseDec.Unmarshal(data[1:], &request); err != nil {
			k.t.Errorf("device received malformed CBOR: %v", err)
		}
	}

	status, body := k.dispatch(data[0], request)

	response := ctaptransport.CBORResponse{StatusCode: ctaptransport.StatusCode(status)}
	if body != nil {
		response.Data = encodeCBOR(body)
	}

	return ctaptransport.ValidateCBORResponse(protocol.Command(data[0]), response)
}

func (k *fakeKey) dispatch(command byte, m map[int64]any) (byte, any) {
	if command >= 0x40 {
		k.vendorSeen = append(k.vendorSeen, command)
	}

	switch command {
	case 0x04:
		if k.versions == nil {
			return 0x7f, nil
		}

		info := fields{
			1: k.versions, 3: make([]byte, 16),
			4: map[string]bool{
				"rk": true, "clientPin": k.pin != "", "setMinPINLength": true, "authnrCfg": true,
				"pinUvAuthToken": true, "credMgmt": true,
			},
			6: []int{2, 1}, 14: 0x050701, 21: []int{}, 31: []int{1, 2, 3, 0xff},
		}
		for key, value := range k.info {
			info[key] = value
		}

		return 0, info
	case 0x0a:
		return k.credentials(m)
	case 0x06:
		return k.clientPIN(m)
	case 0x07:
		if k.resetFails > 0 {
			k.resetFails--
			return stNotAllowed, nil
		}

		if k.resetStatus != 0 {
			return k.resetStatus, nil
		}

		k.pin, k.lockKey = "", nil
		k.epoch, k.entries = make([]byte, 32), nil
		k.addEntry(evtReset)

		return 0, nil
	case 0x0d:
		if m[1] == int64(3) {
			if status := k.authorized(m, slices.Concat([]byte{0x0d, 0x03}, params(m))); status != 0 {
				return status, nil
			}

			k.policy = toReply(m[2])

			return 0, nil
		}

		return k.vendorConfig(m)
	case k.command:
		return k.vendor(m)
	}

	return 0x01, nil
}

func (k *fakeKey) addEntry(event byte) {
	entry := make([]byte, auditEntryLen)
	binary.LittleEndian.PutUint32(entry, uint32(len(k.entries)/auditEntryLen))
	entry[8] = event
	k.entries = append(k.entries, entry...)
}

func coordinates(pub *ecdh.PublicKey) fields {
	raw := pub.Bytes()
	return fields{1: 2, 3: -25, -1: 1, -2: raw[1:33], -3: raw[33:]}
}

func (k *fakeKey) peer(v any) *ecdh.PublicKey {
	key := toReply(v)
	x, _ := key.bytes(-2)
	y, _ := key.bytes(-3)

	if len(key) != 5 || key[1] != int64(2) || key[3] != int64(-25) || key[-1] != int64(1) {
		k.t.Errorf("host COSE key = %v", key)
	}

	pub, err := ecdh.P256().NewPublicKey(slices.Concat([]byte{4}, x, y))
	if err != nil {
		k.t.Fatalf("host key: %v", err)
	}

	return pub
}

func derive(t *testing.T, ikm, salt []byte, info string) []byte {
	t.Helper()

	key, err := hkdf.Key(sha256.New, ikm, salt, info, 32)
	if err != nil {
		t.Fatal(err)
	}

	return key
}

func (k *fakeKey) clientPIN(m map[int64]any) (byte, any) {
	switch m[2] {
	case int64(1):
		return 0, fields{3: k.retries}
	case int64(2):
		return 0, fields{1: coordinates(k.agreement.PublicKey())}
	case int64(3), int64(4):
		return k.changePIN(m), nil
	case int64(9):
		k.permissions = append(k.permissions, m[9].(int64))

		if k.pinStatus != 0 {
			return k.pinStatus, nil
		}

		block, _ := k.pinKeys(m)
		if !k.knowsPIN(block, m) {
			return 0x31, nil
		}

		iv := make([]byte, 16)
		sealed := make([]byte, len(k.token))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(sealed, k.token)

		return 0, fields{2: append(iv, sealed...)}
	}

	return 0x3e, nil
}

// pinKeys derives the shared AES key and the HMAC of a message.
func (k *fakeKey) pinKeys(m map[int64]any) (cipher.Block, func(message []byte) []byte) {
	z, err := k.agreement.ECDH(k.peer(m[3]))
	if err != nil {
		k.t.Fatal(err)
	}

	block, err := aes.NewCipher(derive(k.t, z, make([]byte, 32), "CTAP2 AES key"))
	if err != nil {
		k.t.Fatal(err)
	}

	return block, func(message []byte) []byte {
		mac := hmac.New(sha256.New, derive(k.t, z, make([]byte, 32), "CTAP2 HMAC key"))
		mac.Write(message)

		return mac.Sum(nil)
	}
}

func decryptCBC(block cipher.Block, sent []byte) []byte {
	plain := make([]byte, len(sent)-16)
	cipher.NewCBCDecrypter(block, sent[:16]).CryptBlocks(plain, sent[16:])

	return plain
}

func (k *fakeKey) knowsPIN(block cipher.Block, m map[int64]any) bool {
	want := sha256.Sum256([]byte(k.pin))
	return bytes.Equal(decryptCBC(block, m[6].([]byte)), want[:16])
}

func (k *fakeKey) changePIN(m map[int64]any) byte {
	block, mac := k.pinKeys(m)
	message := m[5].([]byte)

	if m[2] == int64(4) {
		message = slices.Concat(message, m[6].([]byte))
	}

	switch {
	case (m[2] == int64(4)) != (k.pin != ""):
		return stNotAllowed
	case !hmac.Equal(m[4].([]byte), mac(message)):
		return 0x33
	case k.pin != "" && !k.knowsPIN(block, m):
		return 0x31
	}

	pin := decryptCBC(block, m[5].([]byte))
	if len(pin) != 64 {
		return 0x37
	}

	k.pin = string(bytes.TrimRight(pin, "\x00"))

	return 0
}

// credentials answers one passkey per RP.
func (k *fakeKey) credentials(m map[int64]any) (byte, any) {
	subcommand := m[1].(int64)

	if subcommand != 3 && subcommand != 5 {
		mac := hmac.New(sha256.New, k.token)
		mac.Write(slices.Concat([]byte{byte(subcommand)}, params(m)))

		if !hmac.Equal(m[4].([]byte), mac.Sum(nil)) {
			return 0x33, nil
		}
	}

	hash := func(rp string) []byte { sum := sha256.Sum256([]byte(rp)); return sum[:] }

	switch subcommand {
	case 1:
		return 0, fields{1: len(k.passkeys), 2: 25 - len(k.passkeys)}
	case 2:
		k.walk = nil
		for _, p := range k.passkeys {
			k.walk = append(k.walk, fields{3: map[string]any{"id": p.rp}, 4: hash(p.rp)})
		}

		k.walk[0][5] = len(k.walk)
	case 4:
		wanted, _ := toReply(m[2]).bytes(1)
		k.walk = nil

		for _, p := range k.passkeys {
			if bytes.Equal(hash(p.rp), wanted) {
				k.walk = append(k.walk, fields{
					6: map[string]any{"id": []byte("uid"), "name": p.user},
					7: map[string]any{"type": "public-key", "id": []byte(p.id)}, 9: 1,
				})
			}
		}
	}

	if len(k.walk) == 0 {
		return 0x2e, nil
	}

	next := k.walk[0]
	k.walk = k.walk[1:]

	return 0, next
}

func (k *fakeKey) authorized(m map[int64]any, message []byte) byte {
	if k.pin == "" {
		if m[4] != nil {
			k.t.Error("pinUvAuthParam sent to a key without a PIN")
		}

		return 0
	}

	if m[4] == nil {
		return stPINRequired
	}

	mac := hmac.New(sha256.New, k.token)
	mac.Write(slices.Concat(bytes.Repeat([]byte{0xff}, 32), message))

	if m[3] != int64(2) || !hmac.Equal(m[4].([]byte), mac.Sum(nil)) {
		return 0x33
	}

	return 0
}

// params re-encodes subCommandParams, which is canonical on both ends.
func params(m map[int64]any) []byte {
	if m[2] == nil {
		return nil
	}

	return encodeCBOR(m[2])
}

func (k *fakeKey) vendorConfig(m map[int64]any) (byte, any) {
	if status := k.authorized(m, slices.Concat([]byte{0x0d, 0xff}, params(m))); status != 0 {
		return status, nil
	}

	p := toReply(m[2])

	id, ok := p[1].(int64)
	if !ok || m[1] != int64(0xff) {
		k.t.Errorf("vendor config request = %v", m)
	}

	switch protocol.VendorCommandID(id) {
	case configAutEnable:
		blob, _ := p.bytes(2)

		key, err := k.channel.open(blob)
		if err != nil {
			return 0x3d, nil
		}

		k.lockKey, k.unlocked = key, false
	case configAutDisable:
		k.lockKey = nil
	case configEARPIDs:
		k.eaRPIDs = p[4].([]any)
	}

	return 0, nil
}

func (k *fakeKey) vendor(m map[int64]any) (byte, any) {
	subcommand := byte(m[1].(int64))
	k.log = append(k.log, subcommand)

	if status, ok := k.refuse[subcommand]; ok {
		return status, nil
	}

	if answer, ok := k.answers[subcommand]; ok {
		return 0, answer
	}

	switch subcommand {
	case vendorMSE:
		return k.mse(m)
	case vendorState:
		return 0, fields{1: k.sealed, 2: k.lockKey == nil, 3: k.lockKey != nil, 4: k.unlocked}
	case vendorAttState:
		return 0, fields{1: false}
	case vendorConfigRead:
		return 0, fields{1: k.config[toReply(m[2])[1].(int64)]}
	case vendorPQStatus:
		return 0, fields{1: false}
	case vendorUnlock:
		blob, _ := toReply(m[2]).bytes(1)

		if key, err := k.channel.open(blob); err != nil || !bytes.Equal(key, k.lockKey) {
			return 0x33, nil
		}

		k.unlocked = true

		return 0, nil
	case vendorLoad:
		if m[2] == nil {
			k.busyMSE = 0
			return stMissingParameter, nil
		}
	case vendorAuditConfig:
		if toReply(m[2])[1] == int64(auditQuery) {
			return 0, fields{1: k.audit}
		}
	}

	message := slices.Concat([]byte{k.command, subcommand}, params(m))
	if pub, ok := m[5].([]byte); ok {
		message = append(message, pub...)
	}

	if status := k.authorized(m, message); status != 0 {
		return status, nil
	}

	return k.gated(subcommand, m)
}

func (k *fakeKey) gated(subcommand byte, m map[int64]any) (byte, any) {
	p := toReply(m[2])

	switch subcommand {
	case vendorExport:
		if pub, _ := m[5].([]byte); !bytes.Equal(pub, k.channel.public) {
			return 0x02, nil
		}

		blob, err := k.channel.seal(k.seed)
		if err != nil {
			k.t.Fatal(err)
		}

		return 0, fields{1: blob}
	case vendorLoad:
		blob, _ := p.bytes(1)

		seed, err := k.channel.open(blob)
		if err != nil {
			return 0x3d, nil
		}

		k.seed = seed
	case vendorFinalize:
		k.sealed = true
	case vendorAttImport:
		blob, _ := p.bytes(1)

		scalar, err := k.channel.open(blob)
		if err != nil {
			return 0x3d, nil
		}

		k.attScalar = scalar
		k.attChain, _ = p.bytes(2)
	case vendorAttClear:
		k.attScalar, k.attChain = nil, nil
	case vendorPQGenerate:
		challenge, _ := p.bytes(1)
		public := k.pqKey.PublicKey().Bytes()
		digest := sha256.Sum256(public)

		proof, err := k.pqKey.Sign(rand.Reader, slices.Concat([]byte("RS-Key ML-DSA-44 enrollment v1\x00"), challenge, digest[:]), nil)
		if err != nil {
			k.t.Fatal(err)
		}

		return 0, fields{1: public, 2: proof}
	case vendorPQStage, vendorPQInstall:
		k.pqStage = append(k.pqStage, p)
	case vendorConfigWrite:
		block, _ := p.bytes(2)
		k.config[p[1].(int64)] = block
	case vendorAuditConfig:
		k.audit = p[1] == int64(auditEnable)
		return 0, fields{1: k.audit}
	case vendorAuditRead:
		return 0, fields{1: 0, 2: len(k.entries) / auditEntryLen, 3: k.epoch, 4: k.entries}
	case vendorAuditCheckpoint:
		return 0, k.checkpoint(p[1].([]byte))
	}

	return 0, nil
}

func (k *fakeKey) checkpoint(challenge []byte) fields {
	head := slices.Clone(k.epoch)
	for e := range slices.Chunk(k.entries, auditEntryLen) {
		sum := sha256.Sum256(append(head, e...))
		head = sum[:]
	}

	seq := uint32(len(k.entries) / auditEntryLen)
	digest := sha256.Sum256(slices.Concat([]byte("RSK-AUDIT-CKPT-v1"), head,
		binary.LittleEndian.AppendUint32(nil, seq), challenge))

	signature, err := ecdsa.SignASN1(rand.Reader, k.signer, digest[:])
	if err != nil {
		k.t.Fatal(err)
	}

	public, err := k.signer.PublicKey.Bytes()
	if err != nil {
		k.t.Fatal(err)
	}

	return fields{1: head, 2: seq, 3: signature, 4: public}
}

func (k *fakeKey) mse(m map[int64]any) (byte, any) {
	if k.busyMSE > 0 {
		return stNotAllowed, nil
	}

	p := toReply(m[2])

	private, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		k.t.Fatal(err)
	}

	z, err := private.ECDH(k.peer(p[1]))
	if err != nil {
		k.t.Fatal(err)
	}

	public := private.PublicKey().Bytes()
	answer := fields{1: fields{-2: public[1:33], -3: public[33:]}}

	if k.classic {
		k.channel = &mseChannel{key: derive(k.t, z, nil, string(public)), public: public}
		return 0, answer
	}

	encoded, _ := p.bytes(2)

	kem, err := mlkem.NewEncapsulationKey768(encoded)
	if err != nil {
		k.t.Fatal(err)
	}

	shared, ciphertext := kem.Encapsulate()
	answer[2] = ciphertext
	k.channel = &mseChannel{
		key:    derive(k.t, slices.Concat(z, shared), []byte("RSK-MSE-PQ-v1"), string(public)+string(ciphertext)),
		public: public,
	}

	return 0, answer
}

// fakeCard answers APDUs from a function and records what it saw.
type fakeCard struct {
	answer func(apdu []byte) []byte
	seen   [][]byte
	closed bool
}

func (c *fakeCard) Transmit(_ context.Context, apdu []byte) ([]byte, error) {
	c.seen = append(c.seen, bytes.Clone(apdu))
	return c.answer(apdu), nil
}

func (c *fakeCard) Close() error { c.closed = true; return nil }

var rescueInfo = []byte{1, 2, 8, 6, 0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 0x90, 0x00}

const fakeSerial = "deadbeef01020304"

type harness struct {
	*App
	out, err *bytes.Buffer
	keys     []*fakeKey
	cards    map[string]*fakeCard
	tool     func(args []string) execResult
	tools    [][]string
	binds    []string
}

// newHarness wires an App to stubs only: no test can reach a real device or tool.
func newHarness(t *testing.T, keys ...*fakeKey) *harness {
	t.Helper()

	h := &harness{out: &bytes.Buffer{}, err: &bytes.Buffer{}, keys: keys, cards: map[string]*fakeCard{}}
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	h.App = &App{
		In: strings.NewReader(""), Out: h.out, Err: h.err,
		IsTTY: func() bool { return false },
		ReadPassword: func(context.Context, string) (string, error) {
			t.Error("unexpected password prompt")
			return "", nil
		},
		ListHID: func(context.Context) ([]hidInfo, error) {
			var out []hidInfo
			for i, k := range h.keys {
				out = append(out, hidInfo{Path: string(rune('0' + i)), Product: new("RS-Key"), Release: k.release})
			}

			return out, nil
		},
		OpenHID: func(_ context.Context, path string) (fidoTransport, error) {
			h.binds = append(h.binds, "hid")
			k := h.keys[path[0]-'0']
			k.closed = false

			return k, nil
		},
		ListReaders: func() ([]string, error) {
			var out []string
			for name := range h.cards {
				out = append(out, name)
			}

			slices.Sort(out)

			return out, nil
		},
		OpenCard: func(reader string) (card, error) {
			h.binds = append(h.binds, "card")
			return h.cards[reader], nil
		},
		LookPath: func(name string) (string, error) { return name, nil },
		Exec: func(_ context.Context, name string, args ...string) execResult {
			h.tools = append(h.tools, append([]string{name}, args...))
			if h.tool == nil {
				return execResult{Code: 1}
			}

			return h.tool(append([]string{name}, args...))
		},
		Now:   func() time.Time { return now },
		Sleep: func(_ context.Context, d time.Duration) error { now = now.Add(d); return nil },
	}

	return h
}

func (h *harness) run(t *testing.T, want int, args ...string) {
	t.Helper()
	h.out.Reset()
	h.err.Reset()

	if got := h.Main(t.Context(), args); got != want {
		t.Fatalf("rsk %s: status %d, want %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), got, want, h.out, h.err)
	}
}

func (h *harness) wantErr(t *testing.T, text string) {
	t.Helper()

	if !strings.Contains(h.err.String(), text) {
		t.Errorf("stderr = %q, want it to contain %q", h.err, text)
	}
}

func (h *harness) wantOut(t *testing.T, text string) {
	t.Helper()

	if !strings.Contains(h.out.String(), text) {
		t.Errorf("stdout = %q, want it to contain %q", h.out, text)
	}
}

// themeOther is a valid palette that differs from the example only in its background.
var themeOther = append([]byte{themeVersion, 0x10, 0x10, 0x10}, themeExample[4:]...)
