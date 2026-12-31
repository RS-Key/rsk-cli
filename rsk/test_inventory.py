# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""`rsk inventory list` — the org-attestation record and how it renders.

Run from the project root:  python -m pytest rsk/test_inventory.py
ATT_STATE leaves the chain hash out for a chain the device cannot read back
whole, and `list` showed that key as a healthy "installed", with nothing in the
`--json` record but a missing field to tell it apart.
"""

import sys
import types

# Parser tests use stubs and must never discover real devices.
sys.modules.setdefault("hid", types.ModuleType("hid"))
sys.modules.setdefault("fido2", types.ModuleType("fido2"))

import pytest  # noqa: E402

from rsk import inventory  # noqa: E402

HASH = bytes(range(32))


def test_inventory_uses_the_same_secure_boot_policy(monkeypatch, capsys):
    def transmit(command):
        body = {
            (0xA4, 4, 0): bytes(12),
            (0x1E, 3, 1): bytes([1, 0, 0, 1, 1, 0]),
            (0x1E, 2, 0): bytes(20),
        }[tuple(command[1:4])]
        return body, 0x90, 0

    conn = types.SimpleNamespace(connect=lambda: None, transmit=transmit, disconnect=lambda: None)
    reader = types.SimpleNamespace(createConnection=lambda: conn)
    monkeypatch.setitem(
        sys.modules, "smartcard.System", types.SimpleNamespace(readers=lambda: [reader])
    )
    (rec,) = inventory._ccid_records()
    assert rec["secure_boot"]["policy"]["hardening_complete"] is False
    inventory._print_record({"transport": "CCID", **rec})
    assert "hardening: incomplete" in capsys.readouterr().out


class _Dev:
    def open_path(self, path):
        pass

    def close(self):
        pass


@pytest.mark.parametrize("usage_page", [0, inventory.ctaphid.FIDO_USAGE_PAGE])
def test_inventory_uses_each_hid_release_and_keeps_unavailable_keys(monkeypatch, usage_page):
    transport = inventory.ctaphid
    records = [
        {"path": path, "release_number": bcd, "usage_page": usage_page}
        for path, bcd in [(b"new", 0x0C1B), (b"unknown", None), (b"old", 0x0C16)]
    ]
    records.insert(1, {"path": b"otp", "release_number": 0x0C1B, "usage_page": 0})
    monkeypatch.setattr(transport, "_declares_fido", lambda path: path != b"otp")
    monkeypatch.setattr(transport.hid, "enumerate", lambda: records, raising=False)
    monkeypatch.setattr(transport.hid, "device", _Dev, raising=False)
    monkeypatch.setattr(transport, "ctaphid_init", lambda dev: b"abcd")
    sent = []

    def send(dev, cid, wire):
        sent.append((dev.path, wire[0]))
        return b"\x00" + transport.enc({1: ["FIDO_2_1"]} if wire == b"\x04" else {})

    monkeypatch.setattr(transport, "send_cbor", send)
    new, missing, old = inventory._hid_records()
    assert new["bcd_device"] == "0x0c1b" and old["bcd_device"] == "0x0c16"
    assert "bcdDevice" in missing["error"] and missing["versions"] == ["FIDO_2_1"]
    assert sent == [
        (b"new", 4),
        (b"new", 0x52),
        (b"new", 0x52),
        (b"unknown", 4),
        (b"old", 4),
        (b"old", 0x41),
        (b"old", 0x41),
    ]


def test_list_records_a_key_whose_chain_the_device_cannot_use(monkeypatch):
    hid = inventory.ctaphid.hid
    monkeypatch.setattr(
        hid,
        "enumerate",
        lambda: [{"usage_page": inventory.ctaphid.FIDO_USAGE_PAGE, "path": b"/key"}],
        raising=False,
    )
    monkeypatch.setattr(hid, "device", _Dev, raising=False)
    monkeypatch.setattr(inventory.ctaphid, "ctaphid_init", lambda dev: 1)
    monkeypatch.setattr(inventory.ctaphid, "send_cbor", lambda dev, cid, req: b"\x01")
    monkeypatch.setattr(
        inventory,
        "vendor_request",
        lambda dev, cid, fields: (
            (0, {1: True}) if fields == {1: inventory.ATT_STATE} else (1, None)
        ),
    )
    [rec] = inventory._hid_records()
    assert rec["org_attestation"] == {"installed": True, "chain_unusable": True}, rec


@pytest.mark.parametrize(
    "att, line",
    [
        (
            {"installed": True, "chain_unusable": False, "chain_sha256": HASH.hex()},
            f"  org attest : installed  chain sha256 {HASH.hex()[:16]}…",
        ),
        (
            {"installed": True, "chain_unusable": True},
            "  org attest : installed  chain UNUSABLE (see `rsk fido attestation status`)",
        ),
        ({"installed": False, "chain_unusable": False}, "  org attest : not installed"),
        (
            {"installed": False, "chain_unusable": False, "pq_records": True},
            "  org attest : P-256 not installed  PQ records present",
        ),
    ],
)
def test_list_renders_each_org_attestation_state(capsys, att, line):
    inventory._print_record({"transport": "hid", "org_attestation": att})
    assert capsys.readouterr().out.splitlines()[-1] == line
