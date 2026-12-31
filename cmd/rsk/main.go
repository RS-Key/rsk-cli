// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

// Command rsk manages RS-Key USB security keys.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/RS-Key/rsk-cli/internal/rsk"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := rsk.NewApp().Main(ctx, os.Args[1:])

	stop()
	os.Exit(code)
}
