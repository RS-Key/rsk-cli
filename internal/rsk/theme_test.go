// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"slices"
	"strings"
	"testing"
)

const goodTheme = `{"background":"#151624","surface":"#1b1d2d","key":"#252739","text":"#d6daf1","accent":"#82b4f6"}`

func TestThemeFilesAreCheckedFirst(t *testing.T) {
	h := newHarness(t, newFakeKey(t))
	h.run(t, 0, "theme", "upload", writeTemp(t, "t.json", []byte(goodTheme)), "--check")
	h.wantOut(t, "Valid")

	for _, bad := range []string{
		"{", "{}", strings.Repeat(" ", themeMaxFile+1), goodTheme + strings.Repeat(" ", themeMaxFile),
		strings.Replace(goodTheme, "#252739", "#400000", 1),   // key too bright
		strings.Replace(goodTheme, "#d6daf1", "#ffafff", 1),   // text too dark
		strings.Replace(goodTheme, `"#1b1d2d"`, "null", 1),    // no color
		strings.Replace(goodTheme, "#82b4f6", "#ffcccc", 1),   // reddish accent
		strings.Replace(goodTheme, "#82b4f6", "#111111", 1),   // dark accent
		strings.Replace(goodTheme, "#82b4f6", "#82b4f6ff", 1), // alpha
	} {
		h.run(t, 1, "theme", "upload", writeTemp(t, "t.json", []byte(bad)))
		h.wantErr(t, "cannot load theme")
	}

	if len(h.binds) != 0 {
		t.Error("opened the key for a bad file")
	}
}

func exampleTheme(t *testing.T, h *harness) string {
	t.Helper()
	h.run(t, 0, "theme", "example")

	return writeTemp(t, "theme.json", h.out.Bytes())
}

func TestThemeUpload(t *testing.T) {
	key := newFakeKey(t)
	key.config[configTargetTheme] = []byte{}
	h := newHarness(t, key)
	path := exampleTheme(t, h)
	example := h.out.String()

	h.run(t, 0, "theme", "show")

	if h.out.String() != "null\n" {
		t.Errorf("an empty palette is shown as %q", h.out)
	}

	key.log = nil

	h.run(t, 0, "theme", "upload", path)
	h.wantOut(t, "saved")

	if want := []byte{vendorConfigRead, vendorConfigWrite, vendorConfigRead}; !slices.Equal(key.log, want) {
		t.Errorf("sent %#x, want %#x", key.log, want)
	}

	h.run(t, 0, "theme", "show")

	if h.out.String() != example {
		t.Errorf("shown %q, want %q", h.out, example)
	}

	key.log = nil

	h.run(t, 0, "theme", "upload", path)
	h.wantOut(t, "already stored")

	if slices.Contains(key.log, vendorConfigWrite) {
		t.Error("wrote the same palette again")
	}
}

func TestThemeUploadFailures(t *testing.T) {
	stored := func(k *fakeKey) { k.config[configTargetTheme] = []byte{} }
	read, write := []byte{vendorConfigRead}, []byte{vendorConfigRead, vendorConfigWrite}
	answer := func(v any) func(k *fakeKey) {
		return func(k *fakeKey) { k.answers[vendorConfigRead] = fields{1: v} }
	}
	refuse := func(status byte) func(k *fakeKey) {
		return func(k *fakeKey) { stored(k); k.refuse[vendorConfigWrite] = status }
	}

	for name, tc := range map[string]struct {
		prepare func(k *fakeKey)
		log     []byte
		want    string
	}{
		"read refused":   {func(k *fakeKey) { k.refuse[vendorConfigRead] = 2 }, read, "CONFIG_READ theme failed"},
		"no palette":     {func(k *fakeKey) { k.answers[vendorConfigRead] = fields{} }, read, "invalid theme"},
		"not bytes":      {answer(1), read, "invalid theme"},
		"short palette":  {answer([]byte("short")), read, "invalid theme"},
		"wrong version":  {answer(make([]byte, 16)), read, "invalid theme"},
		"declined":       {refuse(stOperationDenied), write, "declined"},
		"locked":         {refuse(stNotAllowed), write, "display theme write refused (0x30)"},
		"needs a PIN":    {refuse(stPINRequired), write, "requires PIN"},
		"other refusal":  {refuse(0x7f), write, "0x7f"},
		"no PIN entered": {func(k *fakeKey) { stored(k); k.pin = testPIN }, read, "enter the FIDO PIN"},
		"not stored": {func(k *fakeKey) {
			stored(k)
			k.answers[vendorConfigWrite] = fields{}
		}, append(write, vendorConfigRead), "read-back did not match"},
	} {
		t.Run(name, func(t *testing.T) {
			key := newFakeKey(t)
			h := newHarness(t, key)
			path := exampleTheme(t, h)

			tc.prepare(key)
			h.run(t, 1, "theme", "upload", path)
			h.wantErr(t, tc.want)

			if !slices.Equal(key.log, tc.log) {
				t.Errorf("sent %#x, want %#x", key.log, tc.log)
			}

			if h.out.Len() != 0 {
				t.Errorf("stdout = %q", h.out)
			}
		})
	}
}
