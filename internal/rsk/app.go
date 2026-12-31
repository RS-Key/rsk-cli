// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

// Package rsk implements the RS-Key device CLI.
package rsk

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
	"unicode"

	"golang.org/x/term"
)

const (
	version = "0.5.0"

	clearConfigLock = "ykman config set-lock-code -l <code> --clear"
)

// App holds every effect a command can have, so tests can replace each of them.
type App struct {
	In  io.Reader
	Out io.Writer
	Err io.Writer

	IsTTY        func() bool
	ReadPassword func(ctx context.Context, prompt string) (string, error)

	ListHID     func(ctx context.Context) ([]hidInfo, error)
	OpenHID     func(ctx context.Context, path string) (fidoTransport, error)
	ListReaders func() ([]string, error)
	OpenCard    func(reader string) (card, error)

	LookPath func(name string) (string, error)
	Exec     func(ctx context.Context, name string, args ...string) execResult

	Now   func() time.Time
	Sleep func(ctx context.Context, d time.Duration) error

	lines *bufio.Reader
}

type execResult struct {
	Code   int
	Stdout string
	Stderr string
}

// NewApp returns an App wired to the real terminal, devices and tools.
func NewApp() *App {
	a := &App{
		In:          os.Stdin,
		Out:         os.Stdout,
		Err:         os.Stderr,
		IsTTY:       func() bool { return term.IsTerminal(int(os.Stdin.Fd())) },
		ListHID:     listHID,
		OpenHID:     openHID,
		ListReaders: listReaders,
		OpenCard:    openCard,
		LookPath:    exec.LookPath,
		Exec:        runTool,
		Now:         time.Now,
		Sleep:       sleep,
	}
	a.ReadPassword = a.readTerminalPassword

	return a
}

func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// runTool does not start a tool once ctx is done, and never kills a running one:
// picotool may be halfway through burning fuses.
func runTool(ctx context.Context, name string, args ...string) execResult {
	if err := ctx.Err(); err != nil {
		return execResult{Code: -1, Stderr: err.Error()}
	}

	var stdout, stderr bytes.Buffer

	cmd := exec.CommandContext(context.WithoutCancel(ctx), name, args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	result := execResult{}
	if err := cmd.Run(); err != nil {
		result.Code = -1
		if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
			result.Code = exitErr.ExitCode()
		} else {
			stderr.WriteString(err.Error())
		}
	}

	result.Stdout, result.Stderr = stdout.String(), stderr.String()

	return result
}

// exitError ends a command with a status and the exact line to print on stderr.
type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return e.msg }

// die reports a failure the way every rsk command does: "error: …", status 1.
func die(format string, args ...any) error {
	return &exitError{code: 1, msg: "error: " + fmt.Sprintf(format, args...)}
}

// quit is die without the prefix.
func quit(format string, args ...any) error {
	return &exitError{code: 1, msg: fmt.Sprintf(format, args...)}
}

func exitCode(code int) error { return &exitError{code: code} }

type usageError struct{ msg string }

func (e *usageError) Error() string { return e.msg }

func usagef(format string, args ...any) error {
	return &usageError{msg: fmt.Sprintf(format, args...)}
}

func dieConfigLocked(record, answer string) error {
	return die("%s write refused (%s): the configuration lock is set. Clear it "+
		"with its code (`%s`) and retry.", record, answer, clearConfigLock)
}

func (a *App) printf(format string, args ...any) { _, _ = fmt.Fprintf(a.Out, format, args...) }
func (a *App) println(args ...any)               { _, _ = fmt.Fprintln(a.Out, args...) }
func (a *App) notef(format string, args ...any)  { _, _ = fmt.Fprintf(a.Err, format+"\n", args...) }

// sanitize replaces control and bidi/format characters in device-controlled
// text, so a counterfeit device cannot inject terminal escapes.
func sanitize(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Cc, unicode.Cf) {
			return unicode.ReplacementChar
		}

		return r
	}, text)
}

func sanitizeJoin(items []string) string {
	clean := make([]string, len(items))
	for i, item := range items {
		clean[i] = sanitize(item)
	}

	return strings.Join(clean, ", ")
}

// readLine prints prompt and reads one line; it stays interruptible while the
// terminal blocks.
func (a *App) readLine(ctx context.Context, prompt string) (string, error) {
	a.printf("%s", prompt)

	if a.lines == nil {
		a.lines = bufio.NewReader(a.In)
	}

	type result struct {
		line string
		err  error
	}

	done := make(chan result, 1)

	go func() {
		line, err := a.lines.ReadString('\n')
		done <- result{line, err}
	}()

	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case r := <-done:
		if r.err != nil && (!errors.Is(r.err, io.EOF) || r.line == "") {
			return "", die("no input: %v", r.err)
		}

		return strings.TrimRight(r.line, "\r\n"), nil
	}
}

// readLines collects lines until the first blank one.
func (a *App) readLines(ctx context.Context) ([]string, error) {
	var lines []string

	for {
		line, err := a.readLine(ctx, "")
		if err != nil {
			return nil, err
		}

		line = strings.TrimSpace(line)
		if line == "" {
			return lines, nil
		}

		lines = append(lines, line)
	}
}

func (a *App) readTerminalPassword(ctx context.Context, prompt string) (string, error) {
	fd := int(os.Stdin.Fd())

	state, err := term.GetState(fd)
	if err != nil {
		return "", die("cannot read a PIN: %v", err)
	}

	_, _ = fmt.Fprint(a.Err, prompt)

	type result struct {
		secret []byte
		err    error
	}

	done := make(chan result, 1)

	go func() {
		secret, err := term.ReadPassword(fd)
		done <- result{secret, err}
	}()

	select {
	case <-ctx.Done():
		_ = term.Restore(fd, state)
		return "", ctx.Err()
	case r := <-done:
		_, _ = fmt.Fprintln(a.Err)

		if r.err != nil {
			return "", die("cannot read a PIN: %v", r.err)
		}

		return string(r.secret), nil
	}
}

// confirm asks for a typed confirmation of an irreversible action.
func (a *App) confirm(ctx context.Context, token string) error {
	a.printf("\nThis is irreversible. Type exactly  %s  to proceed.\n", token)

	line, err := a.readLine(ctx, "> ")
	if err != nil {
		return err
	}

	if strings.TrimSpace(line) != token {
		return die("confirmation mismatch")
	}

	return nil
}

// resolvePIN turns the --pin flag or a prompt into a PIN; "" means none.
// hasPIN nil means the device state could not be read.
func (a *App) resolvePIN(ctx context.Context, flag string, hasPIN *bool, prompt string, required bool) (string, error) {
	if flag != "" {
		return flag, nil
	}

	if hasPIN != nil && !*hasPIN {
		if required {
			return "", die("no FIDO2 PIN set — set one first: rsk fido set-pin")
		}

		return "", nil
	}

	if !a.IsTTY() {
		if required {
			return "", die("device requires a PIN — pass --pin (stdin is not a terminal)")
		}

		return "", nil
	}

	pin, err := a.ReadPassword(ctx, prompt)
	if err != nil {
		return "", err
	}

	if pin == "" && required {
		return "", die("a PIN is required")
	}

	return pin, nil
}

// picotool runs picotool and fails on a non-zero status. Its output echoes
// strings from the target, so it is sanitized.
func (a *App) picotool(ctx context.Context, args ...string) (execResult, error) {
	if err := ctx.Err(); err != nil {
		return execResult{}, err
	}

	r := a.Exec(ctx, "picotool", args...)
	if r.Code != 0 {
		return r, die("picotool %s\n%s%s", strings.Join(args, " "), sanitize(r.Stdout), sanitize(r.Stderr))
	}

	return r, nil
}

func pyBool(v bool) string {
	if v {
		return "True"
	}

	return "False"
}

func orNone(s *string) string {
	if s == nil {
		return "None"
	}

	return *s
}
