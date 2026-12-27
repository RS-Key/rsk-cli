# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Manage the optional display palette over the FIDO configuration channel."""

import json
import re
import sys
from pathlib import Path

from .backup import (
    CONFIG_READ,
    CONFIG_TARGET_THEME,
    CONFIG_WRITE,
    ERR_NOT_ALLOWED,
    ERR_OPERATION_DENIED,
    ERR_PIN_REQUIRED,
    _gated,
    _vendor,
)
from .common import connect_fido, device_has_pin, die, die_config_locked, resolve_pin

VERSION = 1
ROLES = ("background", "surface", "key", "text", "accent")
SIZE = 1 + 3 * len(ROLES)
EXAMPLE = dict(zip(ROLES, ("#151624", "#1b1d2d", "#252739", "#d6daf1", "#82b4f6")))
MAX_FILE = 4096


def register(sub):
    p = sub.add_parser("theme", help="manage the trusted display's Custom palette")
    actions = p.add_subparsers(dest="action", required=True)
    actions.add_parser("example", help="print a JSON palette to edit")
    actions.add_parser("show", help="print the stored Custom palette as JSON")
    put = actions.add_parser("upload", help="replace the Custom palette with a JSON file")
    put.add_argument("file", type=Path)
    put.add_argument("--check", action="store_true", help="validate offline without opening a key")
    p.set_defaults(func=run)


def _unique(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("duplicate color name")
    return data


def _validate(block):
    if not isinstance(block, bytes) or len(block) != SIZE or block[0] != VERSION:
        raise ValueError("unsupported palette format")
    if max(block[1:10]) > 63:
        raise ValueError("use channels up to 63 for background, surface and key")
    if min(block[10:13]) < 176:
        raise ValueError("use channels of at least 176 for text")
    r, g, b = block[13:]
    if r > max(g, b) or 3 * r + 6 * g + b < 1660:
        raise ValueError("choose a brighter, non-red accent, for example #82b4f6")
    return block


def _load(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise ValueError("palette exceeds 4096 bytes")
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    if not isinstance(data, dict) or set(data) != set(ROLES):
        raise ValueError("expected exactly " + ", ".join(ROLES))
    colors = bytearray([VERSION])
    for role in ROLES:
        value = data[role]
        if not isinstance(value, str) or not re.fullmatch(r"#[0-9a-fA-F]{6}", value):
            raise ValueError(f"{role} must be a #RRGGBB color")
        colors.extend(bytes.fromhex(value[1:]))
    return _validate(bytes(colors))


def _read(dev, cid):
    st, reply = _vendor(dev, cid, {1: CONFIG_READ, 2: {1: CONFIG_TARGET_THEME}})
    if st:
        die(f"CONFIG_READ theme failed ({st:#x}). Check for display firmware with theme support.")
    block = reply.get(1) if isinstance(reply, dict) else None
    if isinstance(block, bytes) and not block:
        return None
    try:
        return _validate(block)
    except ValueError as exc:
        die(f"invalid theme from device: {exc}")


def run(args):
    if args.action == "example":
        print(json.dumps(EXAMPLE, indent=2))
        return
    wanted = None
    if args.action == "upload":
        try:
            wanted = _load(args.file)
        except (OSError, ValueError, RecursionError) as exc:
            die(f"cannot load theme: {exc}")
        if args.check:
            print("Valid display theme.")
            return
    dev, cid = connect_fido(exclusive=True)
    block = _read(dev, cid)
    if wanted is None:
        colors = (
            None
            if block is None
            else {role: "#" + block[i : i + 3].hex() for role, i in zip(ROLES, range(1, SIZE, 3))}
        )
        print(json.dumps(colors, indent=2))
        return
    if block == wanted:
        print("Custom palette already stored.")
        return
    has_pin = device_has_pin(dev, cid)
    if has_pin is None:
        die("cannot determine FIDO PIN status")
    pin = resolve_pin(args, has_pin=has_pin)
    if has_pin and not pin:
        die("enter the FIDO PIN in an interactive terminal")
    fields = _gated(CONFIG_WRITE, {1: CONFIG_TARGET_THEME, 2: wanted}, dev, cid, pin)
    print("Confirm Save custom theme? on the key.", file=sys.stderr)
    st, _ = _vendor(dev, cid, fields)
    if st == ERR_NOT_ALLOWED:
        die_config_locked("display theme", f"{st:#04x}")
    if st == ERR_OPERATION_DENIED:
        die("theme change declined or timed out")
    if st == ERR_PIN_REQUIRED:
        die("the key requires PIN verification")
    if st:
        die(f"CONFIG_WRITE theme failed ({st:#x})")
    if _read(dev, cid) != wanted:
        die("theme read-back did not match the requested colors")
    print(
        "Custom palette saved. Reconnect the key and select Custom in Settings → Display → Theme."
    )
