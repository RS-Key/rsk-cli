// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"

	"github.com/telesma-app/iso7816"
	"github.com/telesma-app/pcsc"
)

const (
	swOK                 = iso7816.StatusSuccess
	swSecurityStatus     = iso7816.StatusWord(0x6982)
	swBlocked            = iso7816.StatusWord(0x6983)
	swDataInvalid        = iso7816.StatusWord(0x6984)
	swCondNotSatisfied   = iso7816.StatusWord(0x6985)
	swCommandNotAllowed  = iso7816.StatusWord(0x6986)
	swIncorrectP1P2      = iso7816.StatusWord(0x6a86)
	swExecError          = iso7816.StatusWord(0x6400)
	leMax                = 256
	insRescueRead        = 0x1e
	insRescueWrite       = 0x1c
	insVendorReboot      = 0x1f
	rescueSelectResponse = 12
)

var (
	vendorAID  = []byte{0xf0, 0x00, 0x00, 0x00, 0x01}
	rescueAID  = []byte{0xa0, 0x58, 0x3f, 0xc1, 0x9b, 0x7e, 0x4f, 0x21}
	openpgpAID = []byte{0xd2, 0x76, 0x00, 0x01, 0x24, 0x01}
	otpAID     = []byte{0xa0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01}
	oathAID    = []byte{0xa0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01}
	pivAID     = []byte{0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00}

	// Linux pcscd reports the driver's friendly name, not the USB product string;
	// the appended USB serial identifies the interop build.
	readerTokens = []string{"RS-Key", "RSK", "(rs-key-0001)"}
)

type card interface {
	iso7816.Card
	Close() error
}

func listReaders() ([]string, error) {
	var names []string

	for info, err := range pcsc.Enumerate() {
		if err != nil {
			if errors.Is(err, pcsc.ErrNoReaders) {
				return nil, nil
			}

			return nil, err
		}

		names = append(names, info.Name)
	}

	return names, nil
}

func openCard(reader string) (card, error) { return pcsc.Open(reader) }

func isRSKReader(name string) bool {
	return slices.ContainsFunc(readerTokens, func(token string) bool { return strings.Contains(name, token) })
}

func quoteList(items []string) string {
	quoted := make([]string, len(items))
	for i, item := range items {
		quoted[i] = "'" + sanitize(item) + "'"
	}

	return "[" + strings.Join(quoted, ", ") + "]"
}

// findReader never falls back to a foreign reader. exclusive also refuses to
// pick between two RS-Keys; every command that writes passes it.
func (a *App) findReader(exclusive bool) (string, error) {
	readers, err := a.ListReaders()
	if err != nil {
		return "", quit("cannot list PC/SC readers: %v", err)
	}

	if len(readers) == 0 {
		return "", quit("no PC/SC readers — is the device flashed and the CCID driver bound?")
	}

	var hits []string

	for _, name := range readers {
		if isRSKReader(name) {
			hits = append(hits, name)
		}
	}

	if len(hits) == 0 {
		return "", quit("no RS-Key PC/SC reader found — check the device is plugged in, CCID is "+
			"enabled, and the reader name still matches. Readers seen: %s", quoteList(readers))
	}

	if exclusive && len(hits) > 1 {
		return "", quit("more than one RS-Key CCID reader attached; unplug the others so an "+
			"irreversible command cannot land on the wrong one: %s", quoteList(hits))
	}

	return hits[0], nil
}

func (a *App) connectCard(exclusive bool) (card, error) {
	reader, err := a.findReader(exclusive)
	if err != nil {
		return nil, err
	}

	c, err := a.OpenCard(reader)
	if err != nil {
		return nil, quit("cannot connect to %s: %v", sanitize(reader), err)
	}

	return c, nil
}

func transmit(ctx context.Context, c card, command iso7816.Command) (iso7816.Response, error) {
	return iso7816.Transmit(ctx, c, command)
}

func selectApplet(ctx context.Context, c card, aid []byte) (iso7816.Response, error) {
	return transmit(ctx, c, iso7816.Command{INS: 0xa4, P1: 0x04, Data: aid, Le: leMax})
}

func rescueRead(ctx context.Context, c card, p1, p2 byte) (iso7816.Response, error) {
	return transmit(ctx, c, iso7816.Command{CLA: 0x80, INS: insRescueRead, P1: p1, P2: p2, Le: leMax})
}

// rescueSerial returns the chip serial from a rescue SELECT response, or "".
func rescueSerial(r iso7816.Response) string {
	if r.Status != swOK || len(r.Data) < rescueSelectResponse {
		return ""
	}

	return hex.EncodeToString(r.Data[4:12])
}

func swHex(sw iso7816.StatusWord) string { return strings.ToUpper(sw.String()) }

// rebootCard sends the vendor reboot. gone reports that the device left the bus
// before answering, which means the reboot is already under way.
func rebootCard(ctx context.Context, c card, bootsel bool) (sw iso7816.StatusWord, gone bool, err error) {
	if _, err := selectApplet(ctx, c, vendorAID); err != nil {
		return 0, false, err
	}

	command := iso7816.Command{INS: insVendorReboot, Le: leMax}
	if bootsel {
		command.P1 = 1
	}

	response, err := transmit(ctx, c, command)
	if err != nil {
		if ctx.Err() != nil {
			return 0, false, ctx.Err()
		}

		return 0, true, nil
	}

	return response.Status, false, nil
}
