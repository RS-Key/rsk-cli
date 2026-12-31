// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"context"
	"errors"
	"time"

	"github.com/telesma-app/ctap/transport/ctaphid"
)

const (
	winkGap     = 1500 * time.Millisecond
	winkTimeout = 20 * time.Second
)

func (h hidInfo) label() string {
	product := "?"
	if h.Product != nil && *h.Product != "" {
		product = sanitize(*h.Product)
	}

	if h.Serial != nil && *h.Serial != "" {
		return product + " [" + sanitize(*h.Serial) + "]"
	}

	return product
}

// identify winks every attached key in turn: the one command that does not
// refuse to run with several keys attached.
func (a *App) identify(ctx context.Context, repeat int) error {
	if repeat < 1 {
		return die("--repeat must be at least 1")
	}

	found, err := a.ListHID(ctx)
	if err != nil {
		return die("cannot list HID devices: %v", err)
	}

	if len(found) == 0 {
		return die("no FIDO HID device found (usage page 0xF1D0)")
	}

	winked := 0

	for i, info := range found {
		problem := a.winkOne(ctx, info, repeat)
		if err := ctx.Err(); err != nil {
			return err
		}

		if problem != "" {
			a.printf("%d. %s — %s\n", i+1, info.label(), problem)
			continue
		}

		a.printf("%d. %s — winking now 👀\n", i+1, info.label())

		winked++

		if i+1 < len(found) {
			if err := a.Sleep(ctx, winkGap); err != nil {
				return err
			}
		}
	}

	if winked == 0 {
		return die("no attached device can wink (a build with no indicator cannot identify itself)")
	}

	return nil
}

// winkOne returns why the device could not be winked. Failures stay per device,
// so one busy key does not end the walk.
func (a *App) winkOne(ctx context.Context, info hidInfo, repeat int) string {
	transport, err := a.OpenHID(ctx, info.Path)
	if err != nil {
		return "unreachable (" + sanitize(err.Error()) + ")"
	}
	defer func() { _ = transport.Close() }()

	init := transport.InitResponse()
	if !init.ImplementsWink() {
		return "no indicator (does not advertise wink)"
	}

	for n := range repeat {
		winkCtx, cancel := context.WithTimeout(ctx, winkTimeout)
		err := transport.Wink(winkCtx)

		cancel()

		if _, refused := errors.AsType[*ctaphid.ErrorResponse](err); refused || errors.Is(err, ctaphid.ErrUnexpectedCommand) {
			return "refused CTAPHID_WINK"
		}

		if err != nil {
			return "unreachable (" + sanitize(err.Error()) + ")"
		}

		if n+1 < repeat {
			if err := a.Sleep(ctx, winkGap); err != nil {
				return "interrupted"
			}
		}
	}

	return ""
}
