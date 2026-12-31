// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// slip39Vector is a secret split by github.com/gavincarr/go-slip39 v0.1.3,
// the library this port used before.
type slip39Vector struct {
	ExpectedHex string   `json:"expected_hex"`
	Threshold   int      `json:"threshold"`
	Shares      []string `json:"shares"`
}

func slip39Vectors(t *testing.T) []slip39Vector {
	t.Helper()

	data, err := os.ReadFile("testdata/slip39_gavincarr.json")
	if err != nil {
		t.Fatal(err)
	}

	var vectors []slip39Vector
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}

	return vectors
}

func TestSLIP39RestoresSharesOfThePreviousLibrary(t *testing.T) {
	for _, vector := range slip39Vectors(t) {
		want, err := hex.DecodeString(vector.ExpectedHex)
		if err != nil {
			t.Fatal(err)
		}

		// Every window of threshold shares, wrapping around, restores the secret.
		for start := range vector.Shares {
			shares := make([]string, vector.Threshold)
			for i := range shares {
				shares[i] = vector.Shares[(start+i)%len(vector.Shares)]
			}

			got, err := fromSLIP39(shares)
			if err != nil {
				t.Fatalf("%d of %d from share %d: %v", vector.Threshold, len(vector.Shares), start, err)
			}

			if !bytes.Equal(got, want) {
				t.Errorf("%d of %d from share %d: got %x, want %x", vector.Threshold, len(vector.Shares), start, got, want)
			}
		}
	}
}

func TestSLIP39RoundTrip(t *testing.T) {
	secret := bytes.Repeat([]byte{0xa5, 0x3c}, seedLen/2)

	shares, err := toSLIP39(secret, 3, 5)
	if err != nil {
		t.Fatal(err)
	}

	if len(shares) != 5 {
		t.Fatalf("got %d shares, want 5", len(shares))
	}

	got, err := fromSLIP39(shares[1:4])
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(got, secret) {
		t.Errorf("got %x, want %x", got, secret)
	}

	if _, err := fromSLIP39(shares[:2]); err == nil {
		t.Error("two shares of a threshold of three were accepted")
	}
}

func TestSLIP39AcceptsCapitalsAndExtraSpaces(t *testing.T) {
	vector := slip39Vectors(t)[1]

	shares := make([]string, vector.Threshold)
	for i := range shares {
		shares[i] = "  " + strings.ReplaceAll(strings.ToUpper(vector.Shares[i]), " ", "  ") + " "
	}

	got, err := fromSLIP39(shares)
	if err != nil {
		t.Fatal(err)
	}

	if hex.EncodeToString(got) != vector.ExpectedHex {
		t.Errorf("got %x, want %s", got, vector.ExpectedHex)
	}
}
