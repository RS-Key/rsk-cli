// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"context"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"slices"

	"github.com/telesma-app/ctap/cose"
	"golang.org/x/crypto/chacha20poly1305"
)

// msePQSalt separates the hybrid channel key from the classical one.
const msePQSalt = "RSK-MSE-PQ-v1"

// mseChannel is the ephemeral ChaCha20-Poly1305 channel. public is the device's
// uncompressed P-256 point and doubles as the AAD.
type mseChannel struct {
	key    []byte
	public []byte
}

func (s *fidoSession) mseHandshake(ctx context.Context) (*mseChannel, error) {
	private, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	hostKey, err := cose.KeyFromP256PublicKey(private.PublicKey())
	if err != nil {
		return nil, err
	}

	kem, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}

	request := fields{1: vendorMSE, 2: fields{1: hostKey, 2: kem.EncapsulationKey().Bytes()}}

	status, m, err := s.vendor(ctx, request)
	if err != nil {
		return nil, err
	}

	if status == stNotAllowed {
		// A LOAD without a blob spends only the abandoned channel: the device
		// refuses it before PIN, presence and storage.
		cleared, _, err := s.vendor(ctx, fields{1: vendorLoad})
		if err != nil {
			return nil, err
		}

		if cleared != stMissingParameter {
			return nil, die("MSE channel cleanup failed: status %#x", cleared)
		}

		if status, m, err = s.vendor(ctx, request); err != nil {
			return nil, err
		}
	}

	if status == stNotAllowed {
		return nil, die("MSE channel busy — finish the pending operation or reconnect the key")
	}

	if status != stOK {
		return nil, die("MSE failed: status %#x", status)
	}

	// The reply may carry only the coordinates, so the strict cose.Key conversion
	// does not apply.
	device := toReply(m[1])
	x, okX := device.bytes(-2)
	y, okY := device.bytes(-3)

	if !okX || !okY || len(x) != 32 || len(y) != 32 {
		return nil, die("malformed MSE response")
	}

	public := slices.Concat([]byte{4}, x, y)

	peer, err := ecdh.P256().NewPublicKey(public)
	if err != nil {
		return nil, die("malformed MSE response: %v", err)
	}

	z, err := private.ECDH(peer)
	if err != nil {
		return nil, err
	}
	defer clear(z)

	var key []byte

	if m.has(2) {
		ciphertext, _ := m.bytes(2)

		shared, err := kem.Decapsulate(ciphertext)
		if err != nil {
			return nil, die("malformed MSE response: %v", err)
		}
		defer clear(shared)

		key, err = hkdf.Key(sha256.New, slices.Concat(z, shared), []byte(msePQSalt), string(public)+string(ciphertext), 32)
		if err != nil {
			return nil, err
		}

		s.app.notef("MSE channel: hybrid P-256 + ML-KEM-768")
	} else {
		if key, err = hkdf.Key(sha256.New, z, nil, string(public), 32); err != nil {
			return nil, err
		}

		s.app.notef("MSE channel: classical P-256")
	}

	return &mseChannel{key: key, public: public}, nil
}

func (c *mseChannel) seal(secret []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(c.key)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, aead.NonceSize())
	rand.Read(nonce)

	return aead.Seal(nonce, nonce, secret, c.public), nil
}

func (c *mseChannel) open(blob []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(c.key)
	if err != nil {
		return nil, err
	}

	if len(blob) < aead.NonceSize() {
		return nil, die("malformed encrypted response")
	}

	secret, err := aead.Open(nil, blob[:aead.NonceSize()], blob[aead.NonceSize():], c.public)
	if err != nil {
		return nil, die("encrypted response failed authentication")
	}

	return secret, nil
}
