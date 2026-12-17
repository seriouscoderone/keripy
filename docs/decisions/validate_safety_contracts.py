#!/usr/bin/env python3
"""Offline W-3 schema/digest examples, not runtime or cryptographic safety tests.

Identifier strings below are illustrative placeholders, not keys or valid proofs.
Public projection, safe hints/defaults, actual identity verification, prediction
correctness, and zero writes need the ADR implementation acceptance checks.
"""

import hashlib
import hmac
import json
from copy import deepcopy
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.exceptions import NoSuchResource


PATH = Path(__file__).resolve().parent / "contracts" / "preview-v1.schema.json"
SCHEMA = json.loads(PATH.read_text())
COUNTS = {"accepted": 0, "rejected": 0, "binding": 0, "encoding": 0}


def offline(uri):
    raise NoSuchResource(ref=uri)


Draft202012Validator.check_schema(SCHEMA)  # Uses bundled Draft 2020-12 metaschemas.
REGISTRY = Registry(retrieve=offline).with_resource(SCHEMA["$id"], Resource.from_contents(SCHEMA))
VALIDATOR = Draft202012Validator(SCHEMA, registry=REGISTRY)


def canonical(plan):
    return json.dumps(plan, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
                      allow_nan=False).encode("utf-8", errors="strict")


def token(plan):
    return "v1." + hashlib.sha256(b"kli-confirm-v1" + bytes([0]) + canonical(plan)).hexdigest()


def preview(plan):
    return {"plan": deepcopy(plan), "display": {"aliases": [{"aid": None, "alias": "future"}]},
            "confirm_token": token(plan)}


def changed(value, path, replacement):
    result = deepcopy(value)
    target = result
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = replacement
    return result


def expect(value, accepted=True, label="fixture"):
    valid = VALIDATOR.is_valid(value)
    if valid != accepted:
        errors = "; ".join(error.message for error in VALIDATOR.iter_errors(value))
        raise AssertionError(f"{label}: expected {accepted}, got {valid}: {errors}")
    COUNTS["accepted" if accepted else "rejected"] += 1


def binding(value, accepted=True, current=None):
    # Illustration of syntax-first constant-time comparison, not an execution API.
    valid = VALIDATOR.is_valid(value)
    if valid:
        valid = hmac.compare_digest(value["confirm_token"], token(value["plan"]))
    if valid and current is not None:
        current_value = dict(value, plan=current)
        valid = VALIDATOR.is_valid(current_value) and hmac.compare_digest(value["confirm_token"], token(current))
    if valid != accepted:
        raise AssertionError(f"token binding: expected {accepted}, got {valid}")
    COUNTS["binding"] += 1


PLAN = {
    "plan_version": "1", "operation": "incept", "keystore_ref": "1" * 64,
    "targets": [None],
    "anchors": [{"store": "keeper", "aid": None, "sn": None, "said": None,
                 "public_state_digest": None, "exists": False}],
    "parameters": {"icount": 1, "label": "雪"},
    "planned_effects": ["kel-irreversible"],
    "prediction": {"precision": "intent-only", "event_said": None,
                   "next_key_digests": None, "reason": "FRESH_RANDOM_KEYS"},
    "checks": {"performed": ["PUBLIC_INPUT_SHAPE"], "deferred": ["RUNTIME_DERIVATION"]}}
BASE = preview(PLAN)
expect(BASE)
binding(BASE)
present = changed(PLAN, ("targets",), ["EillustrativeAID"])
present["anchors"][0] = {"store": "kel", "aid": "EillustrativeAID", "sn": 0,
                          "said": "EillustrativeEvent", "public_state_digest": "2" * 64, "exists": True}
expect(preview(present))
exact = changed(PLAN, ("prediction",), {"precision": "exact-public-event", "event_said": "EillustrativeEvent",
                                     "next_key_digests": ["EillustrativeDigest"], "reason": None})
expect(preview(exact))
expect(preview(changed(exact, ("prediction", "next_key_digests"), [])))
for store in ("keeper", "kel", "tel", "contacts", "escrow"):
    expect(preview(changed(present, ("anchors", 0, "store"), store)))

# Required and closed objects; operation parameters deliberately need another schema.
for path in [(), ("plan",), ("display",), ("display", "aliases", 0),
             ("plan", "anchors", 0), ("plan", "prediction"), ("plan", "checks")]:
    target = BASE
    for key in path:
        target = target[key]
    for key in target:
        missing = deepcopy(target)
        del missing[key]
        expect(changed(BASE, path, missing) if path else missing, False, f"missing {path + (key,)}")
    extra = dict(target, unexpected=True)
    expect(changed(BASE, path, extra) if path else extra, False, f"unknown field at {path}")

for path, value in [
    (("plan", "plan_version"), "2"), (("plan", "operation"), "kli rotate"),
    (("plan", "operation"), ""), (("plan", "operation"), "rotate\n"),
    (("plan", "keystore_ref"), "A" * 64), (("plan", "keystore_ref"), "a" * 64 + "\n"),
    (("plan", "keystore_ref"), "0" * 63), (("plan", "targets"), [{"alias": "alice"}]),
    (("plan", "targets"), [42]), (("plan", "targets"), [""]), (("plan", "targets"), ["EillustrativeAID\n"]),
    (("plan", "anchors", 0, "store"), "private"), (("plan", "anchors", 0, "aid"), 1),
    (("plan", "anchors", 0, "sn"), -1), (("plan", "anchors", 0, "sn"), True),
    (("plan", "anchors", 0, "said"), {}), (("plan", "anchors", 0, "exists"), "false"),
    (("plan", "anchors", 0, "public_state_digest"), "not-a-digest"),
    (("plan", "parameters"), []), (("plan", "planned_effects"), ["unknown"]),
    (("plan", "prediction", "precision"), "approximate"),
    (("plan", "prediction", "event_said"), "EillustrativeEvent"),
    (("plan", "prediction", "next_key_digests"), []),
    (("plan", "prediction", "reason"), None), (("plan", "prediction", "reason"), ""),
    (("plan", "checks", "performed"), [1]), (("plan", "checks", "deferred"), None),
    (("display", "aliases", 0, "aid"), []), (("display", "aliases", 0, "alias"), None),
    (("confirm_token",), "v2." + "0" * 64), (("confirm_token",), "v1." + "A" * 64),
    (("confirm_token",), "v1." + "0" * 63), (("confirm_token",), BASE["confirm_token"] + "\n")]:
    expect(changed(BASE, path, value), False, str(path))
for field, value in [("event_said", None), ("next_key_digests", None), ("next_key_digests", [3]),
                     ("reason", "FRESH_RANDOM_KEYS")]:
    expect(changed(preview(exact), ("plan", "prediction", field), value), False, f"exact {field}")

# Valid syntax alone cannot attest digest equality, current state, or safe intent.
for path, value in [(("parameters", "icount"), 2), (("targets",), ["EillustrativeAID"]),
                    (("anchors", 0, "sn"), 1), (("anchors", 0, "exists"), True),
                    (("anchors", 0, "public_state_digest"), "3" * 64),
                    (("keystore_ref",), "4" * 64), (("operation",), "rotate")]:
    stale = changed(PLAN, path, value)
    expect(dict(BASE, plan=stale))
    binding(dict(BASE, plan=stale), False)
    binding(BASE, False, current=stale)
forged = changed(BASE, ("confirm_token",), "v1." + "0" * 64)
expect(forged)
binding(forged, False)
binding(changed(BASE, ("confirm_token",), "invalid"), False)
renamed = changed(BASE, ("display", "aliases", 0, "alias"), "renamed 雪")
expect(renamed)
binding(renamed)


def reordered(value):
    if isinstance(value, dict):
        return {key: reordered(value[key]) for key in reversed(list(value))}
    return [reordered(item) for item in value] if isinstance(value, list) else value


if canonical(PLAN) != canonical(reordered(PLAN)) or token(PLAN) != token(reordered(PLAN)):
    raise AssertionError("Object insertion order changed the canonical token")
if "雪".encode() not in canonical(PLAN) or canonical(PLAN).endswith(b"\n"):
    raise AssertionError("Canonical encoding must use strict UTF-8 without a trailing newline")
if token(PLAN) == "v1." + hashlib.sha256(canonical(PLAN)).hexdigest():
    raise AssertionError("Domain separation missing")
COUNTS["encoding"] += 3
for bad in [float("nan"), float("inf"), -float("inf"), "\ud800"]:
    try:
        canonical(changed(PLAN, ("parameters", "label"), bad))
    except (ValueError, UnicodeEncodeError):
        COUNTS["encoding"] += 1
    else:
        raise AssertionError("Non-finite number or invalid Unicode was encoded")
print(f"W-3 documentation safety: 1 metaschema; {COUNTS['accepted']} accepted, "
      f"{COUNTS['rejected']} rejected fixtures; {COUNTS['binding']} binding and "
      f"{COUNTS['encoding']} encoding checks; no runtime checks.")
