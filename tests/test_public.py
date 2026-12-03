"""Public contract tests for the tls session ticket resumption."""

from __future__ import annotations

import pytest

from ticket import (
    advance_resume,
    check_policy,
    check_reuse,
    open_resume,
    open_ticket,
    parse_keyring,
    parse_ticket,
    resume_session,
    ticket_tag,
)

SECRET = "11" * 32
SECRET2 = "22" * 32
NAME = "aa" * 8
NAME2 = "bb" * 8
NONCE = "cd" * 16
NOW = 1300
BODY = {
    "version": 1,
    "epoch": 7,
    "key_name": NAME,
    "issued_at": 1000,
    "lifetime": 600,
    "nonce": NONCE,
    "alpn": "h3",
    "cipher": "TLS_AES_128_GCM_SHA256",
    "max_early_data": 4096,
    "server_name": "api.example.com",
}
TICKET = dict(BODY, tag=ticket_tag(BODY, SECRET))
KEYRING = {
    "keys": [
        {"epoch": 7, "name": NAME, "secret": SECRET, "accept_until": 2000},
        {"epoch": 8, "name": NAME2, "secret": SECRET2, "accept_until": 9999},
    ]
}
PARAMS = {"alpn": "h3", "cipher": "TLS_AES_128_GCM_SHA256", "server_name": "api.example.com", "early_data_max": 16384}


def test_tag_canonical_form() -> None:
    assert ticket_tag({"a": 1, "b": 2}, SECRET) == ticket_tag({"b": 2, "a": 1}, SECRET)
    assert ticket_tag(BODY, SECRET) == TICKET["tag"]
    assert ticket_tag(dict(BODY, epoch=8), SECRET) != TICKET["tag"]
    with pytest.raises(ValueError):
        ticket_tag(dict(BODY, tag="00"), SECRET)
    with pytest.raises(ValueError):
        ticket_tag(BODY, "11" * 31)


def test_ticket_and_keyring_shape() -> None:
    assert parse_ticket(TICKET)["tag"] == TICKET["tag"]
    assert parse_keyring(KEYRING)["keys"][0]["epoch"] == 7
    with pytest.raises(ValueError):
        parse_ticket(dict(TICKET, version=2))
    with pytest.raises(ValueError):
        parse_ticket(dict(TICKET, cipher="TLS_RSA_WITH_AES_128_CBC_SHA"))
    with pytest.raises(ValueError):
        parse_ticket(dict(TICKET, nonce="cd" * 15))
    with pytest.raises(ValueError):
        parse_keyring({"keys": [KEYRING["keys"][0], dict(KEYRING["keys"][1], epoch=7)]})
    with pytest.raises(ValueError):
        parse_keyring({"keys": []})


def test_open_ticket() -> None:
    opened = open_ticket(TICKET, KEYRING, NOW)
    assert opened["opened"] is True
    assert opened["ticket"]["nonce"] == NONCE
    tampered = dict(TICKET, server_name="cdn.example.com")
    assert open_ticket(tampered, KEYRING, NOW)["reason"] == "tag mismatch"
    retired = {"keys": [dict(KEYRING["keys"][0], accept_until=NOW - 1), KEYRING["keys"][1]]}
    assert open_ticket(TICKET, retired, NOW)["reason"] == "key retired"
    assert open_ticket(TICKET, KEYRING, 1700)["reason"] == "ticket expired"
    assert open_ticket(dict(TICKET, key_name=NAME2), KEYRING, NOW)["reason"] == "key name mismatch"
    assert open_ticket(dict(TICKET, epoch=9), KEYRING, NOW)["reason"] == "unknown epoch"


def test_policy_checks() -> None:
    assert check_policy(BODY, PARAMS, 2048)["ok"] is True
    assert check_policy(BODY, dict(PARAMS, alpn="h2"), 2048)["reason"] == "alpn mismatch"
    assert check_policy(BODY, dict(PARAMS, server_name="cdn.example.com"), 2048)["reason"] == "server name mismatch"
    assert check_policy(BODY, dict(PARAMS, cipher="TLS_AES_256_GCM_SHA384"), 2048)["reason"] == "cipher mismatch"
    assert check_policy(BODY, dict(PARAMS, early_data_max=1024), 2048)["reason"] == "early data over cap"
    assert check_policy(BODY, PARAMS, 4097)["reason"] == "early data over cap"
    assert check_policy(BODY, PARAMS, 4096)["ok"] is True
    with pytest.raises(ValueError):
        check_policy(BODY, dict(PARAMS, extra=1), 0)


def test_resume_pipeline() -> None:
    spec = {"ticket": TICKET, "keyring": KEYRING, "params": PARAMS, "offered": 2048, "now": NOW, "cache": {}}
    session = open_resume(spec)
    assert session["stage"] == "received"
    with pytest.raises(ValueError):
        advance_resume(session, "epoch")
    tickets = advance_resume(session, "ticket")
    assert tickets["stage"] == "ticket"
    assert session["keyring"] is None
    with pytest.raises(ValueError):
        advance_resume(tickets, "ticket")
    with pytest.raises(ValueError):
        advance_resume(tickets, "policy")
    epoch = advance_resume(tickets, "epoch")
    assert epoch["opened"]["opened"] is True
    policy = advance_resume(epoch, "policy")
    assert policy["policy"]["ok"] is True
    resumed = advance_resume(policy, "resumed")
    expected = {"resumed": True, "reason": "resumed", "cache": {NONCE: NOW}}
    assert resumed["result"] == expected
    assert resume_session(spec) == expected
    again = resume_session(dict(spec, cache=expected["cache"]))
    assert again["reason"] == "ticket reused"
    assert check_reuse({}, NONCE, NOW) == {"reused": False, "cache": {NONCE: NOW}}