// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"bytes"
	"encoding/json"
	"fmt"
	"unicode/utf16"
	"unicode/utf8"
)

// object is a JSON object that keeps insertion order. A nil value is emitted as
// null: scripts rely on the key being there.
type object []field

type field struct {
	key   string
	value any
}

func (o *object) set(key string, value any) { *o = append(*o, field{key, value}) }

func (o object) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer

	buf.WriteByte('{')

	for i, f := range o {
		if i > 0 {
			buf.WriteByte(',')
		}

		key, err := json.Marshal(f.key)
		if err != nil {
			return nil, err
		}

		value, err := json.Marshal(f.value)
		if err != nil {
			return nil, err
		}

		buf.Write(key)
		buf.WriteByte(':')
		buf.Write(value)
	}

	buf.WriteByte('}')

	return buf.Bytes(), nil
}

// asciiJSON encodes v with every non-ASCII rune escaped. encoding/json leaves C1
// controls such as U+009B raw, which a terminal may execute.
func asciiJSON(v any, indent string) (string, error) {
	var (
		raw []byte
		err error
	)

	if indent == "" {
		raw, err = json.Marshal(v)
	} else {
		raw, err = json.MarshalIndent(v, "", indent)
	}

	if err != nil {
		return "", err
	}

	var out bytes.Buffer

	for len(raw) > 0 {
		r, size := utf8.DecodeRune(raw)
		raw = raw[size:]

		switch {
		case r < 0x7f:
			out.WriteRune(r)
		case r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&out, `\u%04x\u%04x`, hi, lo)
		default:
			fmt.Fprintf(&out, `\u%04x`, r)
		}
	}

	return out.String(), nil
}

func (a *App) printJSON(v any, indent string) error {
	text, err := asciiJSON(v, indent)
	if err != nil {
		return err
	}

	a.println(text)

	return nil
}
