// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"context"

	"github.com/telesma-app/iso7816"
)

const (
	insSetLED = 0x10
	insGetLED = 0x11

	ledSteady  = 0x08
	ledStride  = 4
	ledConfLen = 1 + ledStride*4
)

var (
	ledColors = map[string]byte{
		"off": 0, "red": 1, "green": 2, "blue": 3, "yellow": 4, "magenta": 5, "cyan": 6, "white": 7,
	}
	ledEffects  = map[string]byte{"legacy": 0, "vapor": 1, "bounce": 2, "flow": 3, "sparkle": 4}
	ledStatuses = []string{"idle", "processing", "touch", "boot"}
)

// ledBlock is [steady, (effect, color, brightness, speed) × 4].
type ledBlock [ledConfLen]byte

func (b *ledBlock) status(n int) []byte { return b[1+n*ledStride:][:ledStride] }

type ledOptions struct {
	status             int
	color, effect      string
	brightness, speed  *int
	steady, blink, get bool
	overFIDO           bool
}

func (o ledOptions) writes() bool {
	return !o.get && (o.brightness != nil || o.speed != nil || o.color != "" || o.effect != "" || o.steady || o.blink)
}

func (b *ledBlock) apply(o ledOptions) error {
	s := b.status(o.status)

	if o.effect != "" {
		s[0] = ledEffects[o.effect]
	}

	if o.color != "" {
		s[1] = ledColors[o.color]
	}

	if v := o.brightness; v != nil {
		if *v < 0 || *v > 255 {
			return quit("--brightness must be 0–255")
		}

		s[2] = byte(*v)
	}

	if v := o.speed; v != nil {
		if *v < 0 || *v > 255 {
			return quit("--speed must be 0–255")
		}

		s[3] = byte(*v)
	}

	if o.steady {
		b[0] = 1
	} else if o.blink {
		b[0] = 0
	}

	return nil
}

func (b *ledBlock) mode() string {
	if b[0] != 0 {
		return "steady"
	}

	return "blink"
}

func (a *App) showLED(b ledBlock) {
	a.printf("mode=%s\n", b.mode())

	for i, name := range ledStatuses {
		s := b.status(i)
		a.printf("  %-10s color=%-8s brightness=%-3d effect=%s\n",
			name, nameOf(ledColors, s[1]), s[2], nameOf(ledEffects, s[0]))
	}
}

func readLED(ctx context.Context, c card) (ledBlock, error) {
	var block ledBlock

	r, err := transmit(ctx, c, iso7816.Command{INS: insGetLED, Le: leMax})
	if err != nil {
		return block, err
	}

	if r.Status != swOK || len(r.Data) < ledConfLen {
		return block, quit("GET LED failed: %s (len %d)", swHex(r.Status), len(r.Data))
	}

	copy(block[:], r.Data)

	return block, nil
}

func (a *App) led(ctx context.Context, o ledOptions, pinFlag string) error {
	if o.overFIDO {
		return a.ledFIDO(ctx, o, pinFlag)
	}

	c, err := a.connectCard(o.writes())
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()

	if _, err := selectApplet(ctx, c, vendorAID); err != nil {
		return err
	}

	block, err := readLED(ctx, c)
	if err != nil {
		return err
	}

	if !o.writes() {
		a.showLED(block)
		return nil
	}

	if err := block.apply(o); err != nil {
		return err
	}

	s := block.status(o.status)
	command := iso7816.Command{INS: insSetLED, P1: s[2], P2: s[1]&0x7 | byte(o.status)<<4}

	if block[0] != 0 {
		command.P2 |= ledSteady
	}

	// rsk 0.4.0 and earlier sent these bytes without Lc, so the firmware read them as
	// Le and dropped the effect.
	if o.effect != "" || o.speed != nil {
		command.Data = []byte{s[0]}
		if o.speed != nil {
			command.Data = append(command.Data, s[3])
		}
	}

	r, err := transmit(ctx, c, command)
	if err != nil {
		return err
	}

	if r.Status == swCommandNotAllowed {
		return dieConfigLocked("LED", swHex(r.Status))
	}

	if r.Status != swOK {
		return quit("SET LED failed: %s", swHex(r.Status))
	}

	a.printf("set %s: color=%s brightness=%d effect=%s (mode=%s)\n", ledStatuses[o.status],
		nameOf(ledColors, s[1]), s[2], nameOf(ledEffects, s[0]), block.mode())

	return nil
}

func (a *App) ledFIDO(ctx context.Context, o ledOptions, pinFlag string) error {
	s, err := a.connectFIDO(ctx, o.writes())
	if err != nil {
		return err
	}
	defer s.Close()

	status, m, err := s.readConfig(ctx, configTargetLED)
	if err != nil {
		return err
	}

	if status != stOK {
		return die("CONFIG_READ LED failed: %#x — firmware too old for LED-over-FIDO (needs bcdDevice ≥ 0x07F0)", status)
	}

	data, ok := m.bytes(1)
	if !ok && m.has(1) {
		return die("device returned a malformed LED block (non-bytes CONFIG_READ value)")
	}

	if len(data) < ledConfLen {
		return die("device returned no LED block — update firmware, or set it once via CCID")
	}

	block := ledBlock(data[:ledConfLen])
	if !o.writes() {
		a.showLED(block)
		return nil
	}

	if err := block.apply(o); err != nil {
		return err
	}

	if status, err = s.writeConfig(ctx, pinFlag, configTargetLED, "LED", block[:]); err != nil {
		return err
	}

	if status != stOK {
		return die("CONFIG_WRITE LED failed: %#x", status)
	}

	a.println("LED config written over FIDO ✓ (applied live)")
	a.showLED(block)

	return nil
}
