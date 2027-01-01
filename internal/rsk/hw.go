// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"bytes"
	"context"
	"fmt"
	"strings"

	"github.com/telesma-app/iso7816"
)

// phy TLV tags; they match crates/rsk-phy.
const (
	tagLEDGPIO         = 0x04
	tagPresenceTimeout = 0x08
	tagUSBProduct      = 0x09
	tagLEDDriver       = 0x0c
	tagLEDOrder        = 0x0d
	tagLEDNum          = 0x0e
	tagUSBManufacturer = 0x0f
	tagFirmwareVersion = 0x10

	romuLEDDriver = 4
	// minTouchTimeout is the firmware floor; it silently raises anything lower.
	minTouchTimeout = 10
	// usbStrMax is what a 64-byte control buffer admits.
	usbStrMax   = 30
	tokenSuffix = " OTP+FIDO+CCID"

	strictTouchHint = "if the device prompts for a touch, approve it (only strict-config builds gate this FIDO write)…"
)

var (
	ledDrivers = map[string]byte{"gpio": 1, "pimoroni": 2, "ws2812": 3}
	ledOrders  = map[string]byte{"rgb": 0, "grb": 1}
)

// nameOf reverses a name table and falls back to the number.
func nameOf(names map[string]byte, value byte) string {
	for name, v := range names {
		if v == value {
			return name
		}
	}

	return fmt.Sprint(value)
}

type tlv struct {
	tag   byte
	value []byte
}

type phyRecord []tlv

// parsePHY stops at a TLV that runs past the end, as the firmware does.
func parsePHY(data []byte) phyRecord {
	var out phyRecord

	for len(data) >= 2 {
		tag, n := data[0], int(data[1])

		data = data[2:]
		if n > len(data) {
			break
		}

		out = append(out, tlv{tag, bytes.Clone(data[:n])})
		data = data[n:]
	}

	return out
}

func (p phyRecord) bytes() []byte {
	var out []byte
	for _, t := range p {
		out = append(append(out, t.tag, byte(len(t.value))), t.value...)
	}

	return out
}

func (p *phyRecord) set(tag byte, value ...byte) {
	for i := range *p {
		if (*p)[i].tag == tag {
			(*p)[i].value = value
			return
		}
	}

	*p = append(*p, tlv{tag, value})
}

// get returns the last value of tag, or nil when it is absent or empty.
func (p phyRecord) get(tag byte) []byte {
	var out []byte

	for _, t := range p {
		if t.tag == tag {
			out = t.value
		}
	}

	return out
}

func (p *phyRecord) setString(tag byte, s string) error {
	if len(s) < 1 || len(s) > usbStrMax {
		return quit("string for tag %#02x must be 1–%d UTF-8 bytes", tag, usbStrMax)
	}

	p.set(tag, append([]byte(s), 0)...)

	return nil
}

func (a *App) showPHY(p phyRecord) {
	const byBuild = "(build default)"

	number := func(tag byte, format func(byte) string) string {
		if v := p.get(tag); len(v) > 0 {
			return format(v[0])
		}

		return byBuild
	}
	decimal := func(v byte) string { return fmt.Sprint(v) }
	text := func(tag byte) string {
		v := strings.TrimRight(string(p.get(tag)), "\x00")
		if v == "" {
			return "(build/VID default)"
		}

		return sanitize(strings.ToValidUTF8(v, "\uFFFD"))
	}

	pin := number(tagLEDGPIO, decimal)
	driver := number(tagLEDDriver, func(v byte) string {
		if v == romuLEDDriver {
			pin = "(fixed by board)"
			return "rgb_gpio"
		}

		return nameOf(ledDrivers, v)
	})

	touch := "(build default 30s)"
	if v := p.get(tagPresenceTimeout); len(v) > 0 {
		touch = fmt.Sprintf("%ds", v[0])
	}

	a.println("phy config ('(build default)' = field absent, firmware build value used):")
	a.printf("  pin     %s\n", pin)
	a.printf("  driver  %s\n", driver)
	a.printf("  order   %s\n", number(tagLEDOrder, func(v byte) string { return nameOf(ledOrders, v) }))
	a.printf("  num     %s\n", number(tagLEDNum, decimal))
	a.printf("  touch   %s\n", touch)
	a.printf("  mfr     %s\n", text(tagUSBManufacturer))
	a.printf("  product %s\n", text(tagUSBProduct))
}

type hwOptions struct {
	ledPin, ledNum, touchTimeout    *int
	ledDriver, ledOrder             string
	manufacturer, product, firmware *string
	reported                        []byte
	get, noReboot, overFIDO         bool
}

func (o hwOptions) readOnly() bool {
	return o.get || o.ledPin == nil && o.ledNum == nil && o.touchTimeout == nil &&
		o.ledDriver == "" && o.ledOrder == "" && o.manufacturer == nil && o.product == nil
}

func (a *App) applyPHY(p *phyRecord, o hwOptions) error {
	if v := o.ledPin; v != nil {
		if *v < 0 || *v > 29 {
			return quit("--led-pin must be 0–29 (RP2350A GPIOs)")
		}

		p.set(tagLEDGPIO, byte(*v))
	}

	if o.ledDriver != "" {
		p.set(tagLEDDriver, ledDrivers[o.ledDriver])
	}

	if o.ledOrder != "" {
		p.set(tagLEDOrder, ledOrders[o.ledOrder])
	}

	if v := o.ledNum; v != nil {
		if *v < 1 || *v > 255 {
			return quit("--led-num must be 1–255")
		}

		p.set(tagLEDNum, byte(*v))
	}

	if v := o.touchTimeout; v != nil {
		if *v < minTouchTimeout || *v > 255 {
			return quit("--touch-timeout must be %d–255 (seconds)", minTouchTimeout)
		}

		p.set(tagPresenceTimeout, byte(*v))
	}

	if v := o.manufacturer; v != nil {
		if err := p.setString(tagUSBManufacturer, *v); err != nil {
			return err
		}
	}

	v := o.product
	if v == nil {
		return nil
	}

	room := usbStrMax - len(tokenSuffix)
	if strings.Contains(strings.ToLower(*v), "yubikey") && !strings.Contains(*v, "CCID") && len(*v) > room {
		a.printf("note: the device appends '%s' to a YubiKey-style name, so this will be truncated to %d bytes (%q)\n",
			tokenSuffix, room, strings.ToValidUTF8((*v)[:room], ""))
	}

	return p.setString(tagUSBProduct, *v)
}

func (a *App) hw(ctx context.Context, o hwOptions, pinFlag string) error {
	if o.firmware != nil {
		if o.get || !o.readOnly() {
			return die("use --firmware-version separately from --get or other hardware settings")
		}

		if err := o.parseFirmware(); err != nil {
			return err
		}
	}

	if o.overFIDO {
		return a.hwFIDO(ctx, o, pinFlag)
	}

	// The phy record is the USB identity, so even a read must not guess a device.
	c, err := a.connectCard(true)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()

	r, err := selectApplet(ctx, c, rescueAID)
	if err != nil {
		return err
	}

	if r.Status != swOK {
		return quit("SELECT rescue AID failed: %s (firmware too old?)", swHex(r.Status))
	}

	if o.firmware != nil {
		read := func(target int) ([]byte, error) {
			selector := byte(0x01)
			if target == configTargetVersion {
				selector = rescueReadVersion
			}

			r, err := rescueRead(ctx, c, selector, 0)
			if err != nil {
				return nil, err
			}

			if r.Status != swOK {
				return nil, die("READ %#02x failed: %s (firmware too old?)", selector, swHex(r.Status))
			}

			return r.Data, nil
		}

		if err := a.firmwareVersion(o, 0, read, func(blob []byte) error {
			return a.writePHY(ctx, c, blob)
		}); err != nil || *o.firmware == "info" {
			return err
		}

		return a.applyReboot(ctx, c, o.noReboot)
	}

	if r, err = rescueRead(ctx, c, 0x01, 0); err != nil {
		return err
	}

	if r.Status != swOK {
		return quit("READ phy failed: %s (firmware too old?)", swHex(r.Status))
	}

	phy := parsePHY(r.Data)
	if o.readOnly() {
		a.showPHY(phy)
		return nil
	}

	if err := a.applyPHY(&phy, o); err != nil {
		return err
	}

	if err := a.writePHY(ctx, c, phy.bytes()); err != nil {
		return err
	}

	a.println("phy LED config written ✓")
	a.showPHY(phy)

	return a.applyReboot(ctx, c, o.noReboot)
}

func (a *App) writePHY(ctx context.Context, c card, blob []byte) error {
	if len(blob) > 255 {
		return die("the phy record is too long (%d bytes)", len(blob))
	}

	a.notef("approve on the device (touch / on-screen Approve) to write the config…")

	r, err := transmit(ctx, c, iso7816.Command{CLA: 0x80, INS: insRescueWrite, P1: 0x01, Data: blob, Le: leMax})
	if err != nil {
		return err
	}

	switch r.Status {
	case swOK:
	case swCondNotSatisfied:
		return quit("phy write declined on the device (no confirmation). Approve on the " +
			"device when prompted, then retry.")
	case swCommandNotAllowed:
		return dieConfigLocked("phy", swHex(r.Status))
	default:
		return quit("WRITE phy failed: %s", swHex(r.Status))
	}

	return nil
}

func (a *App) applyReboot(ctx context.Context, c card, noReboot bool) error {
	if noReboot {
		a.println("not rebooting — the change applies on the next boot.")
		return nil
	}

	a.println("rebooting to apply…")

	_, _, err := rebootCard(ctx, c, false)

	return err
}

func (s *fidoSession) readConfig(ctx context.Context, target int) (byte, reply, error) {
	return s.vendor(ctx, fields{1: vendorConfigRead, 2: fields{1: target}})
}

// writeConfig runs the gated CONFIG_WRITE and maps its shared refusals.
func (s *fidoSession) writeConfig(ctx context.Context, pinFlag string, target int, record string, block []byte) (byte, error) {
	pin, err := s.resolvePIN(ctx, pinFlag, false)
	if err != nil {
		return 0, err
	}

	s.app.notef(strictTouchHint)

	status, _, err := s.gatedVendor(ctx, vendorConfigWrite, fields{1: target, 2: block}, pin)
	if err != nil {
		return 0, err
	}

	if err := dieGated(status); err != nil {
		return 0, err
	}

	if status == stNotAllowed {
		return 0, dieConfigLocked(record, fmt.Sprintf("%#02x", status))
	}

	return status, nil
}

func (a *App) hwFIDO(ctx context.Context, o hwOptions, pinFlag string) error {
	s, err := a.connectFIDO(ctx, true)
	if err != nil {
		return err
	}
	defer s.Close()

	if o.firmware != nil {
		read := func(target int) ([]byte, error) {
			status, m, err := s.readConfig(ctx, target)
			if err != nil {
				return nil, err
			}

			if status != stOK {
				return nil, die("CONFIG_READ %#02x failed: %#x (firmware too old?)", target, status)
			}

			b, ok := m.bytes(1)
			if !ok {
				return nil, die("malformed CONFIG_READ response for target %#02x", target)
			}

			return b, nil
		}

		return a.firmwareVersion(o, s.release, read, func(blob []byte) error {
			return s.writePHY(ctx, pinFlag, blob)
		})
	}

	status, m, err := s.readConfig(ctx, configTargetPHY)
	if err != nil {
		return err
	}

	if status != stOK {
		return die("CONFIG_READ failed: %#x — firmware too old for config-over-FIDO (needs bcdDevice ≥ 0x07EF)", status)
	}

	block, ok := m.bytes(1)
	if !ok && m.has(1) {
		return die("device returned a malformed PHY block (non-bytes CONFIG_READ value)")
	}

	phy := parsePHY(block)

	if o.readOnly() {
		if driver, _ := toReply(m[2]).uint32(tagLEDDriver); driver == romuLEDDriver {
			phy.set(tagLEDDriver, romuLEDDriver)
		}

		a.showPHY(phy)

		return nil
	}

	if err := a.applyPHY(&phy, o); err != nil {
		return err
	}

	if err := s.writePHY(ctx, pinFlag, phy.bytes()); err != nil {
		return err
	}

	a.println("phy config written over FIDO ✓")
	a.showPHY(phy)
	a.println("re-plug or reboot the device to apply (the FIDO path does not reboot).")

	return nil
}

func (s *fidoSession) writePHY(ctx context.Context, pinFlag string, blob []byte) error {
	status, err := s.writeConfig(ctx, pinFlag, configTargetPHY, "phy", blob)
	if err != nil {
		return err
	}

	if status != stOK {
		return die("CONFIG_WRITE failed: %#x", status)
	}

	return nil
}
