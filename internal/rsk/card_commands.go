// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"context"

	"github.com/telesma-app/iso7816"
)

const (
	storageFormat = 2
	insStorage    = 0x20

	insVerify    = 0x20
	insActivate  = 0x44
	insTerminate = 0xe6
	modePW1      = 0x81
	modePW3      = 0x83
	maxPINTries  = 255
)

func (a *App) reboot(ctx context.Context, target string) error {
	bootsel := target == "bootsel"

	c, err := a.connectCard(true)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()

	if bootsel {
		a.notef("approve on the device (touch / on-screen Approve) to reboot to BOOTSEL…")
	}

	status, gone, err := rebootCard(ctx, c, bootsel)
	if err != nil {
		return err
	}

	if !gone && status == swCondNotSatisfied {
		return quit("reboot-to-BOOTSEL declined on the device (no confirmation). Approve on " +
			"the device, or enter BOOTSEL manually (hold BOOTSEL and replug).")
	}

	if !gone && status != swOK {
		return quit("reboot-to-%s refused: %s", target, swHex(status))
	}

	a.printf("reboot-to-%s sent\n", target)

	return nil
}

// openpgpReset blocks both PINs, then drives the spec's TERMINATE + ACTIVATE.
// attended is false inside offboard, which has already asked.
func (a *App) openpgpReset(ctx context.Context, attended bool) error {
	c, err := a.connectCard(true)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()

	r, err := selectApplet(ctx, c, openpgpAID)
	if err != nil {
		return err
	}

	if r.Status != swOK {
		return quit("no OpenPGP application on the selected card (%s) — refusing to reset", swHex(r.Status))
	}

	if attended {
		if err := a.confirm(ctx, "OPENPGP RESET"); err != nil {
			return err
		}
	}

	verify := func(mode byte, pin string) (iso7816.StatusWord, error) {
		r, err := transmit(ctx, c, iso7816.Command{INS: insVerify, P2: mode, Data: []byte(pin)})
		return r.Status, err
	}

	for _, mode := range []byte{modePW3, modePW1} {
		for range maxPINTries {
			status, err := verify(mode, "00000000")
			if err != nil {
				return err
			}

			if status == swBlocked || status == swOK {
				break
			}
		}
	}

	if r, err = transmit(ctx, c, iso7816.Command{INS: insTerminate}); err != nil {
		return err
	}

	if r.Status != swOK {
		return quit("TERMINATE not accepted (%s) — PINs may not both be blocked", swHex(r.Status))
	}

	if _, err := transmit(ctx, c, iso7816.Command{INS: insActivate}); err != nil {
		return err
	}

	if _, err := selectApplet(ctx, c, openpgpAID); err != nil {
		return err
	}

	pw3, err := verify(modePW3, "12345678")
	if err != nil {
		return err
	}

	pw1, err := verify(modePW1, "123456")
	if err != nil {
		return err
	}

	if pw3 != swOK || pw1 != swOK {
		return quit("reset finished but default PINs do not verify — try rsk-wipe")
	}

	a.println("OpenPGP reset to factory defaults (PW1=123456, PW3=12345678).")

	return nil
}

var recoveryStages = []string{
	"unavailable",
	"storage root",
	"storage metadata",
	"legacy main pages",
	"legacy counter pages",
	"preparing legacy import",
	"resuming legacy import",
	"mounting authenticated storage",
}

func (a *App) storageRecoveryStage(ctx context.Context, c card) error {
	r, err := rescueRead(ctx, c, 0x08, 1)
	if err != nil {
		return err
	}

	if r.Status == swIncorrectP1P2 && len(r.Data) == 0 {
		return nil // Firmware before 0.5.3 supports only P2=00.
	}

	if r.Status != swOK {
		return quit("recovery stage failed: %s", swHex(r.Status))
	}

	if len(r.Data) != 3 || r.Data[0] != storageFormat || r.Data[1] != 0 || int(r.Data[2]) >= len(recoveryStages) {
		return quit("unsupported recovery stage response")
	}

	a.notef("recovery stage: %s", recoveryStages[r.Data[2]])

	return nil
}

func (a *App) storage(ctx context.Context, action string) error {
	c, err := a.connectCard(action != "status")
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()

	r, err := selectApplet(ctx, c, rescueAID)
	if err != nil {
		return err
	}

	if r.Status != swOK {
		return quit("rescue SELECT failed: %s", swHex(r.Status))
	}

	if r, err = rescueRead(ctx, c, 0x08, 0); err != nil {
		return err
	}

	if r.Status != swOK {
		return quit("storage state failed: %s", swHex(r.Status))
	}

	if len(r.Data) != 2 || r.Data[0] != storageFormat || r.Data[1] > 1 {
		return quit("unsupported storage state response")
	}

	ready := r.Data[1] == 1

	if action == "status" {
		state := "recovery required"
		if ready {
			state = "ready"
		}

		a.printf("storage v%d: %s\n", storageFormat, state)

		if ready {
			return nil
		}

		return a.storageRecoveryStage(ctx, c)
	}

	if ready {
		return quit("storage is already active")
	}

	command := iso7816.Command{CLA: 0x80, INS: insStorage, Data: []byte("INITV2")}
	hint := "approve on the device to initialize wholly blank storage…"

	if action == "import-legacy" {
		command.P1, command.Data = 1, []byte("IMPORTV2")
		hint = "approve on the device to trust and import its legacy records…"
	}

	a.notef("%s", hint)

	if r, err = transmit(ctx, c, command); err != nil {
		return err
	}

	if r.Status == swCondNotSatisfied {
		return quit("storage operation declined or incompatible with the current medium")
	}

	if r.Status != swOK {
		return quit("storage operation failed: %s; keep the flash image for recovery", swHex(r.Status))
	}

	a.println("storage operation complete; the device is restarting")

	return nil
}
