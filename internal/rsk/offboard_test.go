// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// receiptFor returns a receipt the key really signed over its journal.
func receiptFor(t *testing.T, key *fakeKey) map[string]any {
	t.Helper()

	challenge := make([]byte, 16)
	signed := key.checkpoint(challenge)
	hexOf := func(v any) string { return hex.EncodeToString(v.([]byte)) }

	return map[string]any{
		"receipt_version": receiptVersion, "signed": true, "reset_attested": true, "notes": []any{},
		"attested": map[string]any{
			"signed_head": hexOf(signed[1]), "seq": signed[2], "signature": hexOf(signed[3]),
			"attestation_pubkey": hexOf(signed[4]), "challenge": hexOf(challenge),
			"epoch": hexOf(key.epoch), "entries": hexOf(key.entries),
		},
		"host_observations": map[string]any{
			"steps":          map[string]any{"otp": "ok", "fido_reset": "ok"},
			"journal_window": []any{},
		},
	}
}

func verifyReceipt(t *testing.T, receipt any, code int, args ...string) *harness {
	t.Helper()

	data, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}

	h := newHarness(t)
	h.run(t, code, append([]string{"offboard", "--verify", writeTemp(t, "receipt.json", data)}, args...)...)

	return h
}

func TestReceiptVerifies(t *testing.T) {
	key := newFakeKey(t)
	key.addEntry(evtReset)
	receipt := receiptFor(t, key)
	verifyReceipt(t, receipt, 0).wantOut(t, "signature and RESET event OK")

	public := receipt["attested"].(map[string]any)["attestation_pubkey"].(string)
	for _, pin := range []string{public, fingerprint(fromHex(t, public))} {
		verifyReceipt(t, receipt, 0, "--expect-key", pin).wantOut(t, "signed by the enrolled key")
	}

	verifyReceipt(t, receipt, 1, "--expect-key", strings.Repeat("0", 16)).wantErr(t, "MISMATCH")
}

func TestReceiptForgeriesAreRefused(t *testing.T) {
	reset := func(k *fakeKey) { k.addEntry(evtReset) }
	boot := func(k *fakeKey) { k.addEntry(0x01) }
	attested := func(r map[string]any) map[string]any { return r["attested"].(map[string]any) }
	host := func(r map[string]any) map[string]any { return r["host_observations"].(map[string]any) }

	for name, tc := range map[string]struct {
		journal func(k *fakeKey)
		edit    func(r map[string]any, k *fakeKey)
		want    string
	}{
		// A checkpoint of an intact key with a RESET written into its window.
		"reset added to the window": {boot, func(r map[string]any, k *fakeKey) {
			k.addEntry(evtReset)
			attested(r)["entries"] = hex.EncodeToString(k.entries)
		}, "TAMPER"},
		"reset only in the readable window": {boot, func(r map[string]any, _ *fakeKey) {
			host(r)["journal_window"] = []any{map[string]any{"seq": 1, "event": "RESET"}}
		}, "does not OPEN with the RESET event"},
		"reset is not the first entry": {func(k *fakeKey) { boot(k); reset(k) }, func(map[string]any, *fakeKey) {}, "does not OPEN with the RESET event"},
		"empty window":                 {func(*fakeKey) {}, func(map[string]any, *fakeKey) {}, "does not OPEN with the RESET event"},
		"the reset of an earlier run": {reset, func(r map[string]any, _ *fakeKey) {
			host(r)["steps"].(map[string]any)["fido_reset"] = "failed: 0x27"
		}, "did not succeed in this run"},
		"no claim": {reset, func(r map[string]any, _ *fakeKey) { r["reset_attested"] = false }, "does not claim reset_attested"},
		"signature over another head": {func(*fakeKey) {}, func(r map[string]any, k *fakeKey) {
			reset(k)
			attested(r)["entries"] = hex.EncodeToString(k.entries)
			attested(r)["signed_head"] = hex.EncodeToString((&journal{epoch: k.epoch, raw: k.entries}).head())
		}, "SIGNATURE INVALID"},
		"cut window": {reset, func(r map[string]any, _ *fakeKey) {
			attested(r)["entries"] = attested(r)["entries"].(string)[4:]
		}, "malformed receipt"},
		"no epoch":       {reset, func(r map[string]any, _ *fakeKey) { delete(attested(r), "epoch") }, "malformed receipt"},
		"no version":     {reset, func(r map[string]any, _ *fakeKey) { delete(r, "receipt_version") }, "not a v2 receipt"},
		"older version":  {reset, func(r map[string]any, _ *fakeKey) { r["receipt_version"] = 1 }, "not a v2 receipt"},
		"newer version":  {reset, func(r map[string]any, _ *fakeKey) { r["receipt_version"] = 3 }, "not a v2 receipt"},
		"version string": {reset, func(r map[string]any, _ *fakeKey) { r["receipt_version"] = "2" }, "not a v2 receipt"},
		"unsigned":       {reset, func(r map[string]any, _ *fakeKey) { r["signed"] = false }, "UNSIGNED"},
	} {
		t.Run(name, func(t *testing.T) {
			key := newFakeKey(t)
			tc.journal(key)
			receipt := receiptFor(t, key)
			tc.edit(receipt, key)

			h := verifyReceipt(t, receipt, 1)
			h.wantErr(t, tc.want)

			if strings.Contains(h.out.String(), "verdict") {
				t.Errorf("printed a verdict: %s", h.out)
			}
		})
	}
}

func offboardHarness(t *testing.T, key *fakeKey) (h *harness, c *fakeCard, path string) {
	t.Helper()

	h, c = newHarness(t, key), offboardCard()
	h.cards["RS-Key 00"] = c
	h.In = strings.NewReader("OFFBOARD " + fakeSerial + "\n")

	return h, c, filepath.Join(t.TempDir(), "receipt.json")
}

type savedReceipt struct {
	Signed   bool                    `json:"signed"`
	Attested bool                    `json:"reset_attested"`
	Notes    []struct{ Code string } `json:"notes"`
	Host     struct {
		Steps map[string]string `json:"steps"`
	} `json:"host_observations"`
}

func loadReceipt(t *testing.T, path string) savedReceipt {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var out savedReceipt
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}

	return out
}

func TestOffboardWithoutAReplug(t *testing.T) {
	key := newFakeKey(t)
	h, _, path := offboardHarness(t, key)
	h.run(t, 0, "offboard", "--report", path)
	h.wantOut(t, "device offboarded ✓")
	// Pinning the receipt's own fingerprint would prove nothing.
	h.wantOut(t, "--expect-key <ENROLLED-FP>")

	if strings.Contains(h.err.String(), "UNPLUG") {
		t.Error("asked to replug a key that took the reset")
	}

	if r := loadReceipt(t, path); !r.Signed || !r.Attested || r.Host.Steps["fido_reset"] != "ok" {
		t.Errorf("receipt = %+v", r)
	}
}

func TestOffboardReplugsIntoThePowerUpWindow(t *testing.T) {
	key := newFakeKey(t)
	key.resetFails = 1
	h, _, path := offboardHarness(t, key)
	list, unplugged := h.ListHID, false
	h.ListHID = func(ctx context.Context) ([]hidInfo, error) {
		if key.resetFails == 0 && !unplugged {
			unplugged = true
			return nil, nil
		}

		return list(ctx)
	}
	h.run(t, 0, "offboard", "--report", path)
	h.wantErr(t, "UNPLUG")

	if r := loadReceipt(t, path); !r.Attested || !unplugged {
		t.Errorf("receipt = %+v, unplugged %v", r, unplugged)
	}
}

func TestOffboardAbandonedReplugLeavesAReceipt(t *testing.T) {
	key := newFakeKey(t)
	key.resetFails = 1 // and the key is never unplugged
	h, _, path := offboardHarness(t, key)
	h.run(t, 1, "offboard", "--report", path)
	h.wantErr(t, "re-run rsk offboard")

	r := loadReceipt(t, path)
	if r.Signed || r.Attested || len(r.Notes) != 1 || r.Notes[0].Code != "no-session" {
		t.Errorf("receipt = %+v", r)
	}

	if s := r.Host.Steps; s["piv"] != "ok" || s["otp"] != "ok" || !strings.Contains(s["fido_reset"], "not replugged") {
		t.Errorf("steps = %v", s)
	}

	if slices.Contains(key.log, vendorAuditRead) || slices.Contains(key.log, vendorAuditCheckpoint) {
		t.Error("asked for a signature without a session")
	}
}

// The signed window still opens with the RESET of an earlier run.
func TestOffboardFailedResetCertifiesNothing(t *testing.T) {
	key := newFakeKey(t)
	key.addEntry(evtReset)
	key.resetStatus = stOperationDenied
	h, _, path := offboardHarness(t, key)
	h.run(t, 1, "offboard", "--report", path)

	r := loadReceipt(t, path)
	if !r.Signed || r.Attested || r.Notes[0].Code != "reset-not-this-run" {
		t.Errorf("receipt = %+v", r)
	}

	h.run(t, 1, "offboard", "--verify", path)
	h.wantErr(t, "did not succeed in this run")
}

func TestOffboardNoReceipt(t *testing.T) {
	key := newFakeKey(t)
	key.audit = false
	h, _, path := offboardHarness(t, key)
	h.run(t, 0, "offboard", "--no-receipt", "--report", path)

	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("wrote a receipt")
	}

	for _, subcommand := range []byte{vendorAuditConfig, vendorAuditRead, vendorAuditCheckpoint} {
		if slices.Contains(key.log, subcommand) {
			t.Errorf("sent the journal subcommand %#x", subcommand)
		}
	}
}

func TestOffboardPrintsAReceiptItCannotSave(t *testing.T) {
	h, _, path := offboardHarness(t, newFakeKey(t))
	h.run(t, 1, "offboard", "--report", filepath.Join(path, "missing"))
	h.wantErr(t, "it is printed above")
	h.wantOut(t, `"receipt_version": 2`)
}

func TestOffboardChecksTheAttestationFirst(t *testing.T) {
	for name, tc := range map[string]struct {
		answer fields
		want   string
	}{
		"PQ records":           {fields{1: false, 3: true}, "rsk fido attestation pq clear"},
		"PQ and P-256 records": {fields{1: true, 3: true}, "rsk fido attestation pq clear"},
		"empty answer":         {fields{}, "attestation state"},
		"PQ flag is a number":  {fields{1: false, 3: 0}, "attestation state"},
	} {
		for _, extra := range [][]string{nil, {"--no-receipt"}} {
			key := newFakeKey(t)
			key.answers[vendorAttState] = tc.answer
			h, c, path := offboardHarness(t, key)
			h.run(t, 1, append([]string{"offboard", "--report", path}, extra...)...)
			h.wantErr(t, tc.want)

			if len(c.seen) != 1 || h.prompted() {
				t.Errorf("%s: offered an incomplete wipe", name)
			}
		}
	}
}

func TestOffboardChecksTheReplacedKeyAgain(t *testing.T) {
	key := newFakeKey(t)
	h, _, _ := offboardHarness(t, key)
	open := h.OpenHID
	h.OpenHID = func(ctx context.Context, path string) (fidoTransport, error) {
		if len(key.log) > 0 {
			key.answers[vendorAttState] = fields{1: false, 3: true}
		}

		return open(ctx, path)
	}
	h.run(t, 1, "offboard", "--no-receipt")
	h.wantErr(t, "PQ records remain")

	if strings.Contains(h.out.String(), "device offboarded") {
		t.Error("reported success")
	}
}

func TestOffboardReportsEveryFailedApplet(t *testing.T) {
	for _, tc := range []struct {
		aid  []byte
		ins  byte
		want string
	}{
		{otpAID, 0x01, "slots [1, 2, 3, 4] protected by access codes"},
		{oathAID, 0x04, "oath: RESET: SW 6982"},
		{pivAID, pivReset, "piv: RESET: SW 6982"},
	} {
		h, c, path := offboardHarness(t, newFakeKey(t))
		answer, selected := c.answer, false
		c.answer = func(apdu []byte) []byte {
			if apdu[1] == 0xa4 {
				selected = bytes.Contains(apdu, tc.aid)
			} else if selected && apdu[1] == tc.ins {
				return sw(0x6982)
			}

			return answer(apdu)
		}

		h.run(t, 1, "offboard", "--report", path)
		h.wantErr(t, tc.want)

		if r := loadReceipt(t, path); !r.Attested {
			t.Error("one failed applet stopped the FIDO reset")
		}
	}
}

func TestAwaitReplug(t *testing.T) {
	for name, tc := range map[string]struct {
		polls []string // paths attached at each poll; the last one stays
		want  string
		warns bool
	}{
		"the key comes back":       {[]string{"0", "", "1"}, "1", false},
		"a second key stays":       {[]string{"0", "", "01"}, "", true},
		"the second key goes away": {[]string{"0", "", "01", "1"}, "1", true},
		"never unplugged":          {[]string{"0"}, "", false},
		"never returns":            {[]string{"0", ""}, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, newFakeKey(t), newFakeKey(t))
			h.ListHID = func(context.Context) ([]hidInfo, error) {
				var out []hidInfo
				for _, path := range tc.polls[0] {
					out = append(out, hidInfo{Path: string(path)})
				}

				tc.polls = tc.polls[min(1, len(tc.polls)-1):]

				return out, nil
			}

			var opened string

			open := h.OpenHID
			h.OpenHID = func(ctx context.Context, path string) (fidoTransport, error) {
				opened += path
				return open(ctx, path)
			}

			s := h.awaitReplug(t.Context())
			if opened != tc.want || (s != nil) != (tc.want != "") {
				t.Errorf("opened %q, want %q", opened, tc.want)
			}

			if strings.Contains(h.err.String(), "unplug all but the one") != tc.warns {
				t.Errorf("stderr = %q", h.err)
			}
		})
	}
}
