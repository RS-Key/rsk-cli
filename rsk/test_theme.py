# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

import json
import sys

import pytest

from rsk import theme
from rsk.__main__ import main

PALETTE = bytes.fromhex("01 151624 1b1d2d 252739 d6daf1 82b4f6")


def invoke(monkeypatch, *args):
    monkeypatch.setattr(sys, "argv", ["rsk", "theme", *map(str, args)])
    main()


@pytest.fixture
def palette(tmp_path):
    file = tmp_path / "theme.json"
    file.write_text(json.dumps(theme.EXAMPLE))
    return file


def test_example_check_and_malformed_files_never_open_a_key(monkeypatch, palette, capsys):
    monkeypatch.setattr(theme, "connect_fido", lambda **kw: pytest.fail("opened a key"))
    invoke(monkeypatch, "example")
    assert json.loads(capsys.readouterr().out) == theme.EXAMPLE
    assert theme._load(palette) == PALETTE
    invoke(monkeypatch, "upload", palette, "--check")
    assert "Valid" in capsys.readouterr().out
    for bad in [
        "[]",
        "{}",
        "{",
        " " * 4097,
        '{"text":0,"text":1}',
        json.dumps(dict(theme.EXAMPLE, extra=0)),
        json.dumps(dict(theme.EXAMPLE, key="#400000")),
        json.dumps(dict(theme.EXAMPLE, text="#ffafff")),
        json.dumps(dict(theme.EXAMPLE, surface=None)),
        json.dumps(dict(theme.EXAMPLE, accent="#ffcccc")),
        json.dumps(dict(theme.EXAMPLE, accent="#111111")),
    ]:
        palette.write_text(bad)
        with pytest.raises(SystemExit):
            invoke(monkeypatch, "upload", palette)


@pytest.fixture
def device(monkeypatch):
    def connect(*, exclusive):
        assert exclusive
        return object(), 1

    monkeypatch.setattr(theme, "connect_fido", connect)
    monkeypatch.setattr(theme, "device_has_pin", lambda *_: False)
    requests = []

    def stub(*replies):
        it = iter(replies)

        def vendor(dev, cid, command):
            requests.append(command)
            return next(it)

        monkeypatch.setattr(theme, "_vendor", vendor)
        return requests

    return stub


def test_write_and_read_back_exact_bytes(monkeypatch, palette, device, capsys):
    requests = device((0, {1: b""}), (0, None), (0, {1: PALETTE}))
    invoke(monkeypatch, "upload", palette)
    assert requests == [{1: 13, 2: {1: 3}}, {1: 12, 2: {1: 3, 2: PALETTE}}, {1: 13, 2: {1: 3}}]
    assert "saved" in capsys.readouterr().out
    device((0, {1: PALETTE}))
    invoke(monkeypatch, "show")
    assert json.loads(capsys.readouterr().out) == theme.EXAMPLE
    device((0, {1: b""}))
    invoke(monkeypatch, "show")
    assert capsys.readouterr().out.strip() == "null"
    device((0, {1: PALETTE}))
    invoke(monkeypatch, "upload", palette)
    assert "already" in capsys.readouterr().out
    assert sum(r[1] == 12 for r in requests) == 1


@pytest.mark.parametrize(
    "reply", [(2, None), (0, None), (0, {1: 1}), (0, {1: b"short"}), (0, {1: bytes(16)})]
)
def test_bad_preflight_cannot_write(reply, monkeypatch, palette, device):
    requests = device(reply)
    with pytest.raises(SystemExit):
        invoke(monkeypatch, "upload", palette)
    assert requests == [{1: 13, 2: {1: 3}}]


@pytest.mark.parametrize("status", [0, 0x27, 0x30, 0x36, 0x7F])
def test_failed_or_unverified_upload_never_reports_success(
    status, monkeypatch, palette, device, capsys
):
    requests = device((0, {1: b""}), (status, None), (0, {1: b""}))
    with pytest.raises(SystemExit):
        invoke(monkeypatch, "upload", palette)
    assert [r[1] for r in requests] == ([13, 12] if status else [13, 12, 13])
    assert not capsys.readouterr().out


@pytest.mark.parametrize("has_pin", [True, None])
def test_missing_pin_or_unreadable_status_stops_before_writing(
    has_pin, monkeypatch, palette, device
):
    requests = device((0, {1: b""}))
    monkeypatch.setattr(theme, "device_has_pin", lambda *_: has_pin)
    monkeypatch.setattr(theme, "resolve_pin", lambda *a, **kw: None)
    with pytest.raises(SystemExit):
        invoke(monkeypatch, "upload", palette)
    assert requests == [{1: 13, 2: {1: 3}}]
