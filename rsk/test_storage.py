# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Storage commands refuse ambiguous state and emit the attended rescue protocol."""

from types import SimpleNamespace

import pytest

from rsk import storage


class Connection:
    def __init__(self):
        self.disconnected = False

    def disconnect(self):
        self.disconnected = True


def wire(monkeypatch, state=b"\x02\x00", result=(b"", 0x90, 0)):
    conn = Connection()
    seen = []
    monkeypatch.setattr(storage.ccid, "connect", lambda **kwargs: (seen.append(kwargs), conn)[1])
    monkeypatch.setattr(storage.ccid, "select", lambda _, aid: (b"", 0x90, 0))

    def transmit(_, data):
        seen.append(bytes(data))
        return (state, 0x90, 0) if bytes(data) == storage.READ_STATE else result

    monkeypatch.setattr(storage.ccid, "transmit", transmit)
    return conn, seen


@pytest.mark.parametrize(
    "action,p1,magic",
    [
        ("initialize", 0, b"INITV2"),
        ("import-legacy", 1, b"IMPORTV2"),
    ],
)
def test_storage_action_emits_exact_command_and_disconnects(monkeypatch, action, p1, magic):
    conn, seen = wire(monkeypatch)
    storage.run(SimpleNamespace(action=action))
    assert seen == [
        {"exclusive": True},
        storage.READ_STATE,
        bytes([0x80, 0x20, p1, 0, len(magic)]) + magic,
    ]
    assert conn.disconnected


@pytest.mark.parametrize(
    "state", [b"", b"\x02", b"\x03\x00", b"\x02\x02", b"\x02\x01", b"\x02\x00\x00"]
)
def test_invalid_or_active_state_cannot_emit_an_action(monkeypatch, state):
    conn, seen = wire(monkeypatch, state)
    with pytest.raises(SystemExit):
        storage.run(SimpleNamespace(action="initialize"))
    assert seen == [{"exclusive": True}, storage.READ_STATE]
    assert conn.disconnected


def test_declined_operation_does_not_claim_completion(monkeypatch):
    conn, _ = wire(monkeypatch, result=(b"", 0x69, 0x85))
    with pytest.raises(SystemExit, match="declined"):
        storage.run(SimpleNamespace(action="import-legacy"))
    assert conn.disconnected


@pytest.mark.parametrize(
    "stage,label",
    [
        (0, "unavailable"),
        (1, "storage root"),
        (2, "storage metadata"),
        (3, "legacy main pages"),
        (4, "legacy counter pages"),
        (5, "preparing legacy import"),
        (6, "resuming legacy import"),
        (7, "mounting authenticated storage"),
    ],
)
def test_recovery_stage_is_read_only(monkeypatch, capsys, stage, label):
    conn, seen = wire(monkeypatch, result=(bytes([2, 0, stage]), 0x90, 0))
    storage.run(SimpleNamespace(action="status"))
    output = capsys.readouterr()
    assert output.out == "storage v2: recovery required\n"
    assert output.err == f"recovery stage: {label}\n"
    assert seen == [{"exclusive": False}, bytes.fromhex("801E080000"), bytes.fromhex("801E080100")]
    assert conn.disconnected


@pytest.mark.parametrize("ready", [True, False])
def test_ready_or_older_status_keeps_original_output(monkeypatch, capsys, ready):
    conn, seen = wire(monkeypatch, state=bytes([2, ready]), result=(b"", 0x6A, 0x86))
    storage.run(SimpleNamespace(action="status"))
    output = capsys.readouterr()
    assert output.out == f"storage v2: {'ready' if ready else 'recovery required'}\n"
    assert not output.err
    assert seen == [{"exclusive": False}, storage.READ_STATE] + (
        [] if ready else [bytes.fromhex("801E080100")]
    )
    assert conn.disconnected


@pytest.mark.parametrize(
    "reply",
    [
        (b"", 0x65, 0x81),
        (b"\x02\x00", 0x90, 0),
        (b"\x02\x01\x03", 0x90, 0),
        (b"\x03\x00\x03", 0x90, 0),
        (b"\x02\x00\xff", 0x90, 0),
        (b"\x02\x00\x03\x00", 0x90, 0),
    ],
)
def test_bad_details_never_trigger_setup(monkeypatch, capsys, reply):
    conn, seen = wire(monkeypatch, result=reply)
    with pytest.raises(SystemExit, match="recovery stage"):
        storage.run(SimpleNamespace(action="status"))
    assert capsys.readouterr().out == "storage v2: recovery required\n"
    assert seen == [{"exclusive": False}, storage.READ_STATE, bytes.fromhex("801E080100")]
    assert conn.disconnected
