// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2027 RS-Key contributors

package rsk

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
)

const rescueReadVersion = 0x0a

func (o *hwOptions) parseFirmware() error {
	switch *o.firmware {
	case "info", "default":
		return nil
	}

	parts := strings.Split(*o.firmware, ".")
	if len(parts) != 3 {
		return die("--firmware-version expects info, default or X.Y.Z")
	}

	for _, part := range parts {
		n, err := strconv.ParseUint(part, 10, 8)
		if err != nil {
			return die("each firmware version component must be a decimal byte (0-255)")
		}

		o.reported = append(o.reported, byte(n))
	}

	return nil
}

func versionString(v []byte) string {
	if len(v) == 0 {
		return "default"
	}

	return fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2])
}

func storedFirmware(data []byte) ([]byte, error) {
	phy := parsePHY(data)
	if !bytes.Equal(phy.bytes(), data) {
		return nil, die("truncated PHY record")
	}

	var version []byte

	seen := false

	for _, field := range phy {
		if field.tag != tagFirmwareVersion {
			continue
		}

		if seen || len(field.value) != 0 && len(field.value) != 3 {
			return nil, die("invalid firmware version in PHY record")
		}

		seen = true
		version = field.value
	}

	return version, nil
}

func (a *App) firmwareVersion(o hwOptions, usbRelease uint16, read func(int) ([]byte, error), write func([]byte) error) error {
	// Older firmware can acknowledge a PHY update while ignoring a new tag.
	report, err := read(configTargetVersion)
	if err != nil {
		return err
	}

	if len(report) != 11 {
		return die("missing or malformed firmware diagnostic (requires RS-Key 0.5.3 or later)")
	}

	release := binary.BigEndian.Uint16(report[9:])
	if release == 0 || usbRelease != 0 && usbRelease != release {
		return die("invalid or inconsistent bcdDevice in firmware diagnostic")
	}

	info := *o.firmware == "info"
	if !info {
		patch := phyRecord{{tag: tagFirmwareVersion, value: o.reported}}
		if err := write(patch.bytes()); err != nil {
			return err
		}
	}

	data, err := read(configTargetPHY)
	if err != nil {
		return err
	}

	stored, err := storedFirmware(data)
	if err != nil {
		return err
	}

	if info {
		a.printf("build %s\ndefault %s\nactive %s\nstored %s\nbcdDevice 0x%04X\n", versionString(report[:3]), versionString(report[3:6]), versionString(report[6:9]), versionString(stored), release)
		return nil
	}

	if !bytes.Equal(stored, o.reported) {
		return die("firmware version read back differs from the requested value")
	}

	a.printf("stored %s (takes effect on reboot)\n", versionString(stored))

	return nil
}
