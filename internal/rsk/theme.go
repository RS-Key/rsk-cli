// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
)

const (
	themeVersion = 1
	themeMaxFile = 4096
)

var (
	themeRoles   = []string{"background", "surface", "key", "text", "accent"}
	themeExample = []byte{
		themeVersion, 0x15, 0x16, 0x24, 0x1b, 0x1d, 0x2d, 0x25, 0x27, 0x39, 0xd6, 0xda, 0xf1, 0x82, 0xb4, 0xf6,
	}
	themeSize  = 1 + 3*len(themeRoles)
	themeColor = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
)

func validateTheme(block []byte) error {
	if len(block) != themeSize || block[0] != themeVersion {
		return errors.New("unsupported palette format")
	}

	if slices.Max(block[1:10]) > 63 {
		return errors.New("use channels up to 63 for background, surface and key")
	}

	if slices.Min(block[10:13]) < 176 {
		return errors.New("use channels of at least 176 for text")
	}

	r, g, b := int(block[13]), int(block[14]), int(block[15])
	if r > max(g, b) || 3*r+6*g+b < 1660 {
		return errors.New("choose a brighter, non-red accent, for example #82b4f6")
	}

	return nil
}

// decodeTheme reads tokens rather than a map, which would hide duplicate names.
func decodeTheme(raw []byte) ([]byte, error) {
	expected := errors.New("expected exactly " + strings.Join(themeRoles, ", "))
	dec := json.NewDecoder(bytes.NewReader(raw))

	if token, err := dec.Token(); err != nil {
		return nil, err
	} else if token != json.Delim('{') {
		return nil, expected
	}

	colors := map[string]string{}

	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return nil, err
		}

		role := token.(string) // an object key is always a string
		if _, seen := colors[role]; seen {
			return nil, errors.New("duplicate color name")
		}

		if !slices.Contains(themeRoles, role) {
			return nil, expected
		}

		var value any
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}

		color, _ := value.(string)
		if !themeColor.MatchString(color) {
			return nil, fmt.Errorf("%s must be a #RRGGBB color", role)
		}

		colors[role] = color
	}

	if _, err := dec.Token(); err != nil {
		return nil, err
	}

	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected data after the palette")
	}

	if len(colors) != len(themeRoles) {
		return nil, expected
	}

	block := []byte{themeVersion}

	for _, role := range themeRoles {
		rgb, err := hex.DecodeString(colors[role][1:])
		if err != nil {
			return nil, err
		}

		block = append(block, rgb...)
	}

	return block, validateTheme(block)
}

func loadTheme(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, die("cannot load theme: %v", err)
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, themeMaxFile+1))
	if err == nil && len(raw) > themeMaxFile {
		err = errors.New("palette exceeds 4096 bytes")
	}

	var block []byte
	if err == nil {
		block, err = decodeTheme(raw)
	}

	if err != nil {
		return nil, die("cannot load theme: %v", err)
	}

	return block, nil
}

func (a *App) printTheme(block []byte) error {
	if block == nil {
		a.println("null")
		return nil
	}

	var out object
	for i, role := range themeRoles {
		out.set(role, "#"+hex.EncodeToString(block[1+3*i:][:3]))
	}

	return a.printJSON(out, "  ")
}

// readTheme returns nil when no Custom palette is stored.
func (s *fidoSession) readTheme(ctx context.Context) ([]byte, error) {
	status, m, err := s.readConfig(ctx, configTargetTheme)
	if err != nil {
		return nil, err
	}

	if status != stOK {
		return nil, die("CONFIG_READ theme failed (%#x). Check for display firmware with theme support.", status)
	}

	block, ok := m.bytes(1)
	if ok && len(block) == 0 {
		return nil, nil
	}

	if err := validateTheme(block); err != nil {
		return nil, die("invalid theme from device: %v", err)
	}

	return block, nil
}

func (a *App) themeShow(ctx context.Context) error {
	s, err := a.connectFIDO(ctx, true)
	if err != nil {
		return err
	}
	defer s.Close()

	block, err := s.readTheme(ctx)
	if err != nil {
		return err
	}

	return a.printTheme(block)
}

func (a *App) themeUpload(ctx context.Context, path string, check bool) error {
	wanted, err := loadTheme(path)
	if err != nil {
		return err
	}

	if check {
		a.println("Valid display theme.")
		return nil
	}

	s, err := a.connectFIDO(ctx, true)
	if err != nil {
		return err
	}
	defer s.Close()

	block, err := s.readTheme(ctx)
	if err != nil {
		return err
	}

	if bytes.Equal(block, wanted) {
		a.println("Custom palette already stored.")
		return nil
	}

	hasPIN := s.hasPIN(ctx)
	if hasPIN == nil {
		return die("cannot determine FIDO PIN status")
	}

	pin, err := a.resolvePIN(ctx, "", hasPIN, "FIDO2 PIN: ", false)
	if err != nil {
		return err
	}

	if *hasPIN && pin == "" {
		return die("enter the FIDO PIN in an interactive terminal")
	}

	request, err := s.gated(ctx, vendorConfigWrite, fields{1: configTargetTheme, 2: wanted}, pin, nil)
	if err != nil {
		return err
	}

	a.notef("Confirm Save custom theme? on the key.")

	status, _, err := s.vendor(ctx, request)
	if err != nil {
		return err
	}

	switch status {
	case stOK:
	case stNotAllowed:
		return dieConfigLocked("display theme", fmt.Sprintf("%#02x", status))
	case stOperationDenied:
		return die("theme change declined or timed out")
	case stPINRequired:
		return die("the key requires PIN verification")
	default:
		return die("CONFIG_WRITE theme failed (%#x)", status)
	}

	if block, err = s.readTheme(ctx); err != nil {
		return err
	}

	if !bytes.Equal(block, wanted) {
		return die("theme read-back did not match the requested colors")
	}

	a.println("Custom palette saved. Reconnect the key and select Custom in Settings → Display → Theme.")

	return nil
}
