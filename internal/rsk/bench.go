// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"os"

	"github.com/telesma-app/iso7816"
)

const (
	insBench        = 0x14
	benchSummaryLen = 20
	benchSigma      = 3
)

var benchPrimitives = map[string]struct {
	selector byte
	label    string
}{
	"ecdh":    {0, "variable-base P-256 ECDH (clientPIN key agreement)"},
	"sign":    {1, "P-256 comb sign (getAssertion hot path)"},
	"ratchet": {2, "HKDF-SHA512 key-derivation ratchet"},
	"otp":     {3, "OTP key-page read — 16 raw + 16 ECC rows"},
}

// benchSummary is the device's own timing, in microseconds.
type benchSummary struct {
	N      uint32 `json:"n"`
	Cold   uint32 `json:"cold"`
	Min    uint32 `json:"min"`
	Median uint32 `json:"median"`
	MAD    uint32 `json:"mad"`
}

type benchRecord struct {
	Primitive string        `json:"primitive"`
	Label     *string       `json:"label"`
	Summary   *benchSummary `json:"summary"`
	// Reps is how many operations the device batched into one sample.
	Reps uint32 `json:"reps"`
}

func parseBench(data []byte) (benchSummary, uint32, error) {
	if len(data) != benchSummaryLen && len(data) != benchSummaryLen+4 {
		return benchSummary{}, 0, die("expected %d summary bytes, got %d", benchSummaryLen, len(data))
	}

	u32 := func(i int) uint32 { return binary.LittleEndian.Uint32(data[4*i:]) }
	reps := uint32(1)

	if len(data) > benchSummaryLen {
		reps = max(1, u32(5))
	}

	return benchSummary{N: u32(0), Cold: u32(1), Min: u32(2), Median: u32(3), MAD: u32(4)}, reps, nil
}

func benchLatency(us float64, reps uint32, sign string) string {
	if reps > 1 {
		return fmt.Sprintf("%"+sign+".2f us", us/float64(reps))
	}

	return fmt.Sprintf("%"+sign+".1f ms", us/1000)
}

func latency(us uint32, reps uint32) string { return benchLatency(float64(us), reps, "") }

func (a *App) bench(ctx context.Context, primitive string, warmup int, save string, label *string) error {
	selected := benchPrimitives[primitive]

	c, err := a.connectCard(false)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()

	if _, err := selectApplet(ctx, c, vendorAID); err != nil {
		return err
	}

	r, err := transmit(ctx, c, iso7816.Command{INS: insBench, P1: selected.selector, P2: byte(warmup), Le: leMax})
	if err != nil {
		return err
	}

	if r.Status != swOK {
		return quit("bench command failed (SW %s). Is this a `--features bench` image?", swHex(r.Status))
	}

	s, reps, err := parseBench(r.Data)
	if err != nil {
		return err
	}

	a.printf("%s  (%s)   n=%d warm\n", primitive, selected.label, s.N)
	a.printf("  cold   %11s   (first op — cold XIP cache)\n", latency(s.Cold, reps))
	a.printf("  median %11s\n", latency(s.Median, reps))
	a.printf("  min    %11s\n", latency(s.Min, reps))
	a.printf("  MAD    %11s   (spread; large = cache-refill straddle)\n", latency(s.MAD, reps))

	if s.Median != 0 {
		a.printf("  cold/warm %.2fx\n", float64(s.Cold)/float64(s.Median))
	}

	if save == "" {
		return nil
	}

	text, err := asciiJSON(benchRecord{Primitive: primitive, Label: label, Summary: &s, Reps: reps}, "")
	if err != nil {
		return err
	}

	if err := os.WriteFile(save, []byte(text), 0o644); err != nil {
		return die("cannot save the summary: %v", err)
	}

	a.printf("saved → %s\n", save)

	return nil
}

func loadBench(path string) (benchRecord, error) {
	record := benchRecord{Reps: 1}

	data, err := readFile(path)
	if err != nil {
		return record, err
	}

	if err := json.Unmarshal(data, &record); err != nil || record.Summary == nil {
		return record, die("%s is not a saved bench summary", path)
	}

	return record, nil
}

// benchVerdict calls a shift real when it exceeds three pooled MADs; the +1 µs
// keeps two perfectly stable runs from flagging jitter.
func benchVerdict(baseline, candidate benchSummary) (delta, threshold float64, direction string) {
	delta = float64(candidate.Median) - float64(baseline.Median)
	threshold = benchSigma * (float64(baseline.MAD) + float64(candidate.MAD) + 1)

	switch {
	case math.Abs(delta) <= threshold:
		return delta, threshold, "no change"
	case delta < 0:
		return delta, threshold, "improvement"
	default:
		return delta, threshold, "regression"
	}
}

func (a *App) benchCompare(baselinePath, candidatePath string) error {
	baseline, err := loadBench(baselinePath)
	if err != nil {
		return err
	}

	candidate, err := loadBench(candidatePath)
	if err != nil {
		return err
	}

	reps := baseline.Reps

	for _, side := range []struct {
		tag    string
		record benchRecord
	}{{"baseline", baseline}, {"candidate", candidate}} {
		label := ""
		if l := side.record.Label; l != nil && *l != "" {
			label = " [" + sanitize(*l) + "]"
		}

		a.printf("%s%s: median %s   MAD %s\n", side.tag, label,
			latency(side.record.Summary.Median, reps), latency(side.record.Summary.MAD, reps))
	}

	delta, threshold, direction := benchVerdict(*baseline.Summary, *candidate.Summary)

	verb := "SIGNIFICANT"
	if direction == "no change" {
		verb = "within noise —"
	}

	a.printf("Δ median %s  (threshold ±%s)  →  %s %s\n",
		benchLatency(delta, reps, "+"), benchLatency(threshold, reps, ""), verb, direction)

	return nil
}
