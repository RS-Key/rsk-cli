// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func benchReply(values ...uint32) []byte {
	var out []byte
	for _, v := range values {
		out = binary.LittleEndian.AppendUint32(out, v)
	}

	return out
}

func TestParseBench(t *testing.T) {
	want := benchSummary{N: 31, Cold: 152000, Min: 104800, Median: 106000, MAD: 300}

	for _, tc := range []struct {
		data []byte
		reps uint32
	}{
		{benchReply(31, 152000, 104800, 106000, 300), 1},
		{benchReply(31, 152000, 104800, 106000, 300, 100), 100},
		{benchReply(31, 152000, 104800, 106000, 300, 0), 1}, // never divide by zero
	} {
		if got, reps, err := parseBench(tc.data); got != want || reps != tc.reps || err != nil {
			t.Errorf("% x: got %+v, %d, %v", tc.data, got, reps, err)
		}
	}

	for _, size := range []int{0, 19, 21, 25} {
		if _, _, err := parseBench(make([]byte, size)); err == nil {
			t.Errorf("accepted %d bytes", size)
		}
	}
}

func TestBenchVerdict(t *testing.T) {
	for _, tc := range []struct {
		a, b  benchSummary
		delta float64
		want  string
	}{
		{benchSummary{Median: 138000, MAD: 500}, benchSummary{Median: 106000, MAD: 300}, -32000, "improvement"},
		{benchSummary{Median: 106000, MAD: 300}, benchSummary{Median: 138000, MAD: 400}, 32000, "regression"},
		{benchSummary{Median: 106000, MAD: 300}, benchSummary{Median: 106200, MAD: 300}, 200, "no change"},
		{benchSummary{Median: 100000}, benchSummary{Median: 100001}, 1, "no change"},
	} {
		if delta, _, got := benchVerdict(tc.a, tc.b); got != tc.want || delta != tc.delta {
			t.Errorf("%d → %d: %s, %v", tc.a.Median, tc.b.Median, got, delta)
		}
	}
}

func TestBench(t *testing.T) {
	var reply []byte

	c := &fakeCard{answer: func(apdu []byte) []byte {
		if apdu[1] == insBench {
			return reply
		}

		return ok()
	}}
	h := newHarness(t)
	h.cards["RS-Key 00"] = c
	dir := t.TempDir()
	first, second := filepath.Join(dir, "a.json"), filepath.Join(dir, "b.json")

	reply = ok(benchReply(31, 900, 460, 470, 4, 100)...)

	h.run(t, 0, "bench", "otp", "--warmup", "2", "--save", first, "--label", "old")
	h.wantOut(t, "median     4.70 us")
	h.wantOut(t, "cold/warm 1.91x")

	if apdu := c.seen[1]; apdu[2] != 3 || apdu[3] != 2 {
		t.Errorf("sent % x, want selector 3 and warmup 2", apdu)
	}

	reply = ok(benchReply(31, 900, 460, 940, 4, 100)...)

	h.run(t, 0, "bench", "otp", "--save", second)
	h.run(t, 0, "bench", "--compare", first, second)
	h.wantOut(t, "baseline [old]: median 4.70 us")
	h.wantOut(t, "Δ median +4.70 us")
	h.wantOut(t, "SIGNIFICANT regression")
	h.run(t, 0, "bench", "--compare", first, first)
	h.wantOut(t, "within noise — no change")

	reply = ok(benchReply(31, 152000, 104800, 0, 300)...)

	h.run(t, 0, "bench", "sign")
	h.wantOut(t, "152.0 ms")

	reply = sw(0x6d00)

	h.run(t, 1, "bench", "sign")
	h.wantErr(t, "bench command failed (SW 6D00)")

	if err := os.WriteFile(first, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	h.run(t, 1, "bench", "--compare", first, second)
	h.wantErr(t, "not a saved bench summary")
}
