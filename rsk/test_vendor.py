# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""The selected HID interface determines the vendor byte and its PIN binding."""

import sys
import types

import pytest
from cryptography.hazmat.primitives import hashes, hmac

sys.modules.setdefault("hid", types.ModuleType("hid"))

from rsk import backup, common


@pytest.mark.parametrize("dev", [object(), types.SimpleNamespace(release_number=-1)])
def test_unversioned_handle_cannot_send_a_vendor_command(dev):
    with pytest.raises(backup.VendorUnavailable, match="bcdDevice"):
        backup.vendor_command(dev)


@pytest.mark.parametrize("release", [None, 0, False, True, -1, 0x10000, "0x0c1b"])
def test_unknown_release_refuses_before_pin_or_write(monkeypatch, capsys, release):
    dev = backup.ctaphid.FidoDevice(None, {"path": b"test", "release_number": release})
    monkeypatch.setattr(backup.ctaphid, "send_cbor", lambda *args: pytest.fail("sent command"))
    monkeypatch.setattr(backup, "_acfg_token", lambda *args: pytest.fail("requested token"))
    with pytest.raises(SystemExit):
        backup._gated(backup.CONFIG_WRITE, {1: 2}, dev, None, "987654")
    with pytest.raises(SystemExit):
        backup._vendor(dev, None, {1: backup.FINALIZE})
    assert "bcdDevice" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("bcd", "cmd"), [(0x0C16, 0x41), (0x0C1A, 0x41), (0x0C1B, 0x52), (0x0C1C, 0x52)]
)
def test_vendor_binding_uses_the_open_device(monkeypatch, bcd, cmd):
    info = {"path": b"key", "release_number": bcd}
    ctap = backup.ctaphid
    handle = types.SimpleNamespace(open_path=lambda path: None, close=lambda: None)
    monkeypatch.setattr(ctap.hid, "device", lambda: handle, raising=False)
    monkeypatch.setattr(ctap, "find_all", lambda: [info])
    monkeypatch.setattr(ctap, "ctaphid_init", lambda dev: b"abcd")
    dev, cid = common.connect_fido(exclusive=True)
    info["release_number"] = 0x0C1B if cmd == 0x41 else 0x0C1A
    token = bytes(range(32))
    monkeypatch.setattr(backup, "_acfg_token", lambda *args: token)
    sent = []

    def answer(dev, cid, wire):
        sent.append(wire)
        return b"\x00"

    monkeypatch.setattr(ctap, "send_cbor", answer)
    params = {1: 2, 2: b"cfg"}
    fields = backup._gated(backup.CONFIG_WRITE, params, dev, cid, "987654")
    assert backup._vendor(dev, cid, fields) == (0, None)
    assert len(sent) == 1 and sent[0][0] == cmd
    verifier = hmac.HMAC(token, hashes.SHA256())
    verifier.update(b"\xff" * 32 + bytes([cmd, 0x0C]) + ctap.enc(params))
    verifier.verify(ctap.decode(sent[0][1:])[4])


@pytest.mark.parametrize(("bcd", "cmd"), [(0x0C1A, 0x41), (0x0C1B, 0x52)])
def test_vendor_refusal_never_retries(monkeypatch, capsys, bcd, cmd):
    sent = []

    def reject(dev, cid, wire):
        sent.append(wire)
        return b"\x01"

    monkeypatch.setattr(backup.ctaphid, "send_cbor", reject)
    with pytest.raises(SystemExit) as exc:
        backup._vendor(types.SimpleNamespace(release_number=bcd), None, {1: backup.FINALIZE})
    assert exc.value.code == 1
    assert sent == [bytes([cmd]) + b"\xa1\x01\x04"]
    out, err = capsys.readouterr()
    assert not out and "vendor" in err.lower()


@pytest.mark.parametrize(("bcd", "cmd"), [(0x0C1A, 0x41), (0x0C1B, 0x52)])
def test_export_token_authenticates_the_mse_public_key(monkeypatch, bcd, cmd):
    dev = types.SimpleNamespace(release_number=bcd)

    token = bytes(range(32))
    monkeypatch.setattr(backup, "_acfg_token", lambda *args: token)
    aad = b"\x04" + bytes(range(64))
    fields = backup._gated(backup.EXPORT, None, dev, None, "987654", mse_pub=aad)
    verifier = hmac.HMAC(token, hashes.SHA256())
    verifier.update(backup.PINUV_PREFIX + bytes([cmd, 0x02]) + aad)
    verifier.verify(fields[4])
    changed = backup._gated(backup.EXPORT, None, dev, None, "987654", mse_pub=aad[:-1] + b"x")
    assert fields[4] != changed[4]
