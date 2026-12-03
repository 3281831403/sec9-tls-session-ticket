"""TLS session tickets: canonical tag form, key ring rotation, reuse cache and
the five stage resumption.

A resumption walks ``received -> ticket -> epoch -> policy -> resumed``.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json

STAGES = ("received", "ticket", "epoch", "policy", "resumed")
CIPHERS = ("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256")
TICKET_KEYS = {
    "version",
    "epoch",
    "key_name",
    "issued_at",
    "lifetime",
    "nonce",
    "alpn",
    "cipher",
    "max_early_data",
    "server_name",
    "tag",
}
KEY_KEYS = {"epoch", "name", "secret", "accept_until"}
PARAM_KEYS = {"alpn", "cipher", "server_name", "early_data_max"}
SPEC_KEYS = {"ticket", "keyring", "params", "offered", "now", "cache"}

_HEX = set("0123456789abcdef")
_ALPN = set("abcdefghijklmnopqrstuvwxyz0123456789-")
_LABEL = set("abcdefghijklmnopqrstuvwxyz0123456789-")


def _hex(text, size, what):
    """Validate a fixed size lowercase hex string."""
    if not isinstance(text, str) or len(text) != size * 2:
        raise ValueError("%s carries %d bytes of hex" % (what, size))
    if any(char not in _HEX for char in text):
        raise ValueError("%s is lowercase hex" % what)
    return text


def _hostname(text, what):
    """Validate one lowercase dns name."""
    if not isinstance(text, str) or not 1 <= len(text) <= 253:
        raise ValueError("%s holds one to two hundred and fifty three characters" % what)
    labels = text.split(".")
    if len(labels) < 2:
        raise ValueError("%s carries at least two labels" % what)
    for label in labels:
        if not 1 <= len(label) <= 63:
            raise ValueError("%s labels hold one to sixty three characters" % what)
        if label[0] == "-" or label[-1] == "-":
            raise ValueError("%s labels cannot start or end with a dash" % what)
        if any(char not in _LABEL for char in label):
            raise ValueError("%s allows lowercase letters, digits and dashes" % what)
    return text


def _alpn(text):
    """Validate one application protocol identifier."""
    if not isinstance(text, str) or not 1 <= len(text) <= 16:
        raise ValueError("alpn identifiers hold one to sixteen characters")
    if any(char not in _ALPN for char in text):
        raise ValueError("alpn identifiers allow lowercase letters, digits and dashes")
    return text


def _body(ticket):
    """Return the sealed part of a ticket."""
    return {key: value for key, value in ticket.items() if key != "tag"}


def ticket_tag(body, secret):
    """Seal one ticket body with the key of its epoch."""
    if not isinstance(body, dict) or "tag" in body:
        raise ValueError("the sealed body carries no tag")
    _hex(secret, 32, "a ticket key secret")
    # Canonical form: the ten sealed fields with keys in ascending name order,
    # compact separators only, so field writing order never moves the tag.
    text = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hmac.new(bytes.fromhex(secret), text.encode("utf-8"), hashlib.sha256).hexdigest()


def parse_keyring(doc):
    """Validate one ticket key ring."""
    if not isinstance(doc, dict) or set(doc) != {"keys"}:
        raise ValueError("a key ring holds a keys list")
    listed = doc["keys"]
    if not isinstance(listed, (list, tuple)) or not 1 <= len(listed) <= 8:
        raise ValueError("a key ring holds one to eight keys")
    out = []
    seen_epochs = set()
    seen_names = set()
    seen_secrets = set()
    for raw in listed:
        if not isinstance(raw, dict) or set(raw) != KEY_KEYS:
            raise ValueError("a key holds epoch, name, secret and accept_until")
        epoch = raw["epoch"]
        if not isinstance(epoch, int) or isinstance(epoch, bool) or not 1 <= epoch <= 65535:
            raise ValueError("key epochs run from one to sixty five thousand five hundred and thirty five")
        name = _hex(raw["name"], 8, "a key name")
        secret = _hex(raw["secret"], 32, "a key secret")
        until = raw["accept_until"]
        if not isinstance(until, int) or isinstance(until, bool) or until < 1:
            raise ValueError("accept_until is a positive clock reading")
        if epoch in seen_epochs:
            raise ValueError("key ring epochs are unique")
        if name in seen_names:
            raise ValueError("key ring key names are distinct")
        if secret in seen_secrets:
            raise ValueError("key ring secrets are distinct")
        seen_epochs.add(epoch)
        seen_names.add(name)
        seen_secrets.add(secret)
        out.append({"epoch": epoch, "name": name, "secret": secret, "accept_until": until})
    return {"keys": out}


def parse_ticket(doc):
    """Validate one sealed ticket."""
    if not isinstance(doc, dict) or set(doc) != TICKET_KEYS:
        raise ValueError("a ticket carries the eleven expected fields")
    version = doc["version"]
    epoch = doc["epoch"]
    if not isinstance(version, int) or isinstance(version, bool) or version != 1:
        raise ValueError("a ticket version only accepts one")
    if not isinstance(epoch, int) or isinstance(epoch, bool) or not 1 <= epoch <= 65535:
        raise ValueError("ticket epochs run from one to sixty five thousand five hundred and thirty five")
    for key in ("issued_at",):
        value = doc[key]
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise ValueError("%s is a positive clock reading" % key)
    lifetime = doc["lifetime"]
    if not isinstance(lifetime, int) or isinstance(lifetime, bool) or not 1 <= lifetime <= 604800:
        raise ValueError("ticket lifetimes run from one second to seven days")
    cap = doc["max_early_data"]
    if not isinstance(cap, int) or isinstance(cap, bool) or not 0 <= cap <= 65536:
        raise ValueError("max_early_data runs from zero to sixty five thousand five hundred and thirty six")
    cipher = doc["cipher"]
    if cipher not in CIPHERS:
        raise ValueError("unknown cipher suite")
    return {
        "version": 1,
        "epoch": epoch,
        "key_name": _hex(doc["key_name"], 8, "a key name"),
        "issued_at": doc["issued_at"],
        "lifetime": lifetime,
        "nonce": _hex(doc["nonce"], 16, "a ticket nonce"),
        "alpn": _alpn(doc["alpn"]),
        "cipher": cipher,
        "max_early_data": cap,
        "server_name": _hostname(doc["server_name"], "the ticket server name"),
        "tag": _hex(doc["tag"], 32, "a ticket tag"),
    }


def open_ticket(ticket, keyring, now):
    """Open one ticket against the key ring and report why it fails.

    The five refusals are evaluated in the statement order: the epoch must
    exist in the ring, the ticket key name must match that ring entry, the
    key must still be inside its acceptance window, the ticket must still be
    inside its lifetime and the sealed tag must verify under the ring secret.
    """
    checked = parse_ticket(ticket)
    ring = parse_keyring(keyring)
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("now is an integer clock reading")
    key = None
    for entry in ring["keys"]:
        if entry["epoch"] == checked["epoch"]:
            key = entry
            break
    if key is None:
        return {"opened": False, "reason": "unknown epoch", "ticket": None}
    if key["name"] != checked["key_name"]:
        return {"opened": False, "reason": "key name mismatch", "ticket": None}
    if now > key["accept_until"]:
        return {"opened": False, "reason": "key retired", "ticket": None}
    if now > checked["issued_at"] + checked["lifetime"]:
        return {"opened": False, "reason": "ticket expired", "ticket": None}
    expected = ticket_tag(_body(checked), key["secret"])
    if not hmac.compare_digest(expected, checked["tag"]):
        return {"opened": False, "reason": "tag mismatch", "ticket": None}
    return {"opened": True, "reason": "opened", "ticket": checked}


def check_reuse(cache, nonce, now):
    """Record a ticket nonce once and report whether it was already spent."""
    if not isinstance(cache, dict):
        raise ValueError("the reuse cache is a mapping")
    _hex(nonce, 16, "a ticket nonce")
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("now is an integer clock reading")
    if nonce in cache:
        return {"reused": True, "cache": dict(cache)}
    updated = dict(cache)
    updated[nonce] = now
    return {"reused": False, "cache": updated}


def check_policy(ticket, params, offered):
    """Apply the server policy to one opened ticket."""
    if not isinstance(params, dict) or set(params) != PARAM_KEYS:
        raise ValueError("params carry alpn, cipher, server_name and early_data_max")
    if not isinstance(offered, int) or isinstance(offered, bool) or offered < 0:
        raise ValueError("offered early data is a non negative count")
    if params["alpn"] != ticket["alpn"]:
        return {"ok": False, "reason": "alpn mismatch"}
    if params["server_name"] != ticket["server_name"]:
        return {"ok": False, "reason": "server name mismatch"}
    if params["cipher"] != ticket["cipher"]:
        return {"ok": False, "reason": "cipher mismatch"}
    # The effective early-data cap is the tighter of the server policy cap and
    # the cap sealed in the ticket; using either one alone would let a rotated
    # ticket amplify the allowance.
    cap = min(params["early_data_max"], ticket["max_early_data"])
    if offered > cap:
        return {"ok": False, "reason": "early data over cap"}
    return {"ok": True, "reason": "policy satisfied"}


def open_resume(spec):
    """Open a resumption in the received stage, copying the spec."""
    if not isinstance(spec, dict) or set(spec) != SPEC_KEYS:
        raise ValueError("a spec holds ticket, keyring, params, offered, now and cache")
    return {
        "stage": "received",
        "spec": copy.deepcopy(spec),
        "keyring": None,
        "ticket": None,
        "opened": None,
        "policy": None,
        "result": None,
    }


def advance_resume(session, stage):
    """Move a resumption exactly one stage forward and return the new state."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live resumption")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        # No skipping a stage and no walking the same stage (or backwards)
        # twice; every transition advances exactly one step.
        raise ValueError("resumption advances exactly one stage at a time")
    state = copy.deepcopy(session)
    if stage == "ticket":
        state["keyring"] = parse_keyring(state["spec"]["keyring"])
        state["ticket"] = parse_ticket(state["spec"]["ticket"])
    elif stage == "epoch":
        state["opened"] = open_ticket(state["spec"]["ticket"], state["spec"]["keyring"], state["spec"]["now"])
    elif stage == "policy":
        if state["opened"]["opened"]:
            state["policy"] = check_policy(state["opened"]["ticket"], state["spec"]["params"], state["spec"]["offered"])
    else:
        if not state["opened"]["opened"]:
            state["result"] = {"resumed": False, "reason": state["opened"]["reason"], "cache": dict(state["spec"]["cache"])}
        elif not state["policy"]["ok"]:
            state["result"] = {"resumed": False, "reason": state["policy"]["reason"], "cache": dict(state["spec"]["cache"])}
        else:
            reuse = check_reuse(state["spec"]["cache"], state["ticket"]["nonce"], state["spec"]["now"])
            if reuse["reused"]:
                state["result"] = {"resumed": False, "reason": "ticket reused", "cache": reuse["cache"]}
            else:
                state["result"] = {"resumed": True, "reason": "resumed", "cache": reuse["cache"]}
    state["stage"] = stage
    return state


def resume_session(spec):
    """Run the whole resumption pipeline and return its result."""
    session = open_resume(spec)
    for stage in STAGES[1:]:
        session = advance_resume(session, stage)
    return dict(session["result"])