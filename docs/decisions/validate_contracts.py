#!/usr/bin/env python3
"""Validate W-2 documentation contracts offline; this is not a runtime CLI test.

Run with the pinned jsonschema==4.26.0 dependency installed. Descriptor fixtures
are illustrative only: they do not advertise any shipped or upgraded command.
"""

import hashlib
import json
from copy import deepcopy
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.exceptions import NoSuchResource


ROOT = Path(__file__).resolve().parent / "contracts"
MANIFEST = json.loads((ROOT / "manifest-v1.json").read_text())
SCHEMAS = {name: json.loads((ROOT / path).read_text())
           for name, path in MANIFEST["schemas"].items()}
COUNTS = {"accepted": 0, "rejected": 0}


def offline(uri):
    raise NoSuchResource(ref=uri)


REGISTRY = Registry(retrieve=offline).with_resources(
    (schema["$id"], Resource.from_contents(schema)) for schema in SCHEMAS.values())
VALIDATORS = {}
for name, schema in SCHEMAS.items():
    Draft202012Validator.check_schema(schema)  # Bundled Draft 2020-12 metaschemas.
    VALIDATORS[name] = Draft202012Validator(schema, registry=REGISTRY)


def changed(value, path, replacement):
    result = deepcopy(value)
    target = result
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = replacement
    return result


def expect(kind, value, accepted=True, label="fixture"):
    valid = VALIDATORS[kind].is_valid(value)
    if valid != accepted:
        errors = "; ".join(error.message for error in VALIDATORS[kind].iter_errors(value))
        raise AssertionError(f"{kind}: {label}: expected {accepted}, got {valid}: {errors}")
    COUNTS["accepted" if accepted else "rejected"] += 1


def closed_required(kind, value, paths):
    for path in paths:
        target = value
        for key in path:
            target = target[key]
        for key in target:
            missing = deepcopy(target)
            del missing[key]
            expect(kind, changed(value, path, missing) if path else missing, False,
                   f"missing {path + (key,)}")
        extra = dict(target, unexpected=True)
        expect(kind, changed(value, path, extra) if path else extra, False,
               f"extra field at {path}")


def envelope(category=None):
    value = {"schema_version": "1", "ok": category is None, "command": "kli illustrative",
             "data": {} if category is None else None, "warnings": [],
             "meta": {"keystore": None, "duration_ms": 0, "dry_run": False,
                      "truncated": False, "next_cursor": None, "record_type": "result",
                      "sequence": 0, "exit_code": 0}, "error": None}
    if category is not None:
        value["meta"]["exit_code"] = next(int(code) for code, meaning in
                                          MANIFEST["exit_codes"].items() if meaning == category)
        value["error"] = {
            "code": category.upper().replace("-", "_"), "category": category,
            "message": "Illustrative public error.", "retryable": False,
            "details": {"argument": None, "did_you_mean": [], "resource_type": None},
            "partial_state": {"local": "unchanged", "network": "not-started",
                              "cleanup": "complete", "stage": "validation",
                              "aid": None, "sn": None, "said": None},
            "suggested_action": "Inspect public state before deciding how to proceed.",
            "next_commands": [{"argv": ["kli", "schema"], "purpose": "Inspect capability metadata."}]}
    return value


success = envelope()
expect("envelope", success)
dry_run = changed(changed(success, ("meta", "dry_run"), True), ("meta", "exit_code"), 10)
expect("envelope", dry_run)
expect("envelope", changed(dry_run, ("meta", "exit_code"), 0), False, "dry-run exit mismatch")
expect("envelope", changed(dry_run, ("meta", "dry_run"), False), False, "exit 10 without preview")
categories = ["internal", "usage", "not-found", "auth", "conflict", "lock", "timeout",
              "input-required", "verification", "interrupted"]
for category in categories:
    failure = envelope(category)
    expect("envelope", failure)
    expect("envelope", changed(failure, ("meta", "exit_code"), 2 if category == "internal" else 1),
           False, f"exit/category mismatch: {category}")
    expect("envelope", changed(failure, ("error", "retryable"), True), category in {"lock", "timeout"},
           f"retry category: {category}")
failure = envelope("timeout")
expect("envelope", changed(failure, ("meta", "dry_run"), True))
for local in ("changed", "unknown"):
    expect("envelope", changed(failure, ("error", "partial_state", "local"), local))
retry = changed(failure, ("error", "retryable"), True)
for field, values in {"local": ["changed", "unknown"], "network": ["started", "complete", "unknown"],
                      "cleanup": ["failed", "unknown"]}.items():
    for value in values:
        expect("envelope", changed(retry, ("error", "partial_state", field), value), False,
               f"unsafe retry: {field}={value}")
for path, value in [(("ok",), True), (("error",), None), (("data",), {}),
                    (("error", "category"), "other"), (("meta", "record_type"), "item"),
                    (("error", "next_commands", 0, "argv"), ["sh", "-c", "false"])]:
    expect("envelope", changed(failure, path, value), False, str(path))
for path, value in [(("error",), failure["error"]), (("data",), None),
                    (("schema_version",), "2"), (("meta", "exit_code"), None),
                    (("meta", "duration_ms"), -1), (("meta", "sequence"), -1)]:
    expect("envelope", changed(success, path, value), False, str(path))
page = changed(changed(success, ("meta", "truncated"), True), ("meta", "next_cursor"), "opaque")
expect("envelope", page)
for value in (None, ""):
    expect("envelope", changed(page, ("meta", "next_cursor"), value), False, "missing cursor")
expect("envelope", changed(success, ("meta", "next_cursor"), "opaque"), False, "unexpected cursor")
warning = changed(success, ("warnings",), [{"code": "ILLUSTRATIVE", "message": "Public warning."}])
expect("envelope", warning)
closed_required("envelope", warning, [(), ("meta",), ("warnings", 0)])
closed_required("envelope", failure, [("error",), ("error", "details"),
                                     ("error", "partial_state"), ("error", "next_commands", 0)])


def stream(records, accepted=True):
    # Cross-record ordering is an ADR rule, not expressible by the per-record schema.
    valid = bool(records) and all(VALIDATORS["envelope"].is_valid(record) for record in records)
    valid = valid and all(record["meta"]["sequence"] == index and
                          record["meta"]["record_type"] == ("result" if index == len(records) - 1 else "item")
                          for index, record in enumerate(records))
    if valid != accepted:
        raise AssertionError(f"stream framing: expected {accepted}, got {valid}")
    COUNTS["accepted" if accepted else "rejected"] += 1


item = changed(changed(success, ("meta", "record_type"), "item"), ("meta", "exit_code"), None)
expect("envelope", item)
for field, value in [("exit_code", 0), ("dry_run", True), ("truncated", True)]:
    expect("envelope", changed(item, ("meta", field), value), False, f"item {field}")
terminal = changed(success, ("meta", "sequence"), 1)
stream([success])
stream([item, terminal])
stream([item, changed(failure, ("meta", "sequence"), 1)])
for records in [[], [item], [item, success], [success, terminal],
                [item, changed(terminal, ("meta", "sequence"), 2)]]:
    stream(records, False)

# Deliberately fictional descriptor, not an inventory or a migration claim.
legacy = {"contract_version": "1", "command": "kli illustrative", "path": ["illustrative"],
          "status": "legacy", "summary": "Illustrative descriptor fixture only.",
          "mutability": "read", "effects": ["read"], "input_schema": None,
          "parameters": [{"name": "name", "flags": ["--name"], "arity": "1",
                          "secret": False, "env": ["KLI_KEYSTORE_NAME"]}],
          "result_schema": None, "item_schema": None, "formats": ["human"], "features": [],
          "exit_codes": [], "protocol_versions": None}
expect("command", legacy)
closed_required("command", legacy, [(), ("parameters", 0)])
for field, value in [("input_schema", {}), ("result_schema", {}), ("item_schema", {}),
                      ("formats", ["human", "json"]), ("features", ["--describe"]),
                      ("exit_codes", [0]), ("protocol_versions", {"reads": [], "emits": []})]:
    expect("command", changed(legacy, (field,), value), False, f"legacy {field}")
upgraded = dict(deepcopy(legacy), status="upgraded", input_schema={"type": "object"},
                result_schema={"type": "object"}, formats=["human", "json"], exit_codes=[0, 2])
expect("command", upgraded)
for field, value in [("input_schema", None), ("result_schema", None), ("formats", ["human"]),
                      ("formats", ["json"]), ("exit_codes", []), ("item_schema", {})]:
    expect("command", changed(upgraded, (field,), value), False, f"upgraded {field}")
streaming = dict(deepcopy(upgraded), formats=["human", "json", "ndjson"], item_schema={"type": "object"})
expect("command", streaming)
expect("command", changed(streaming, ("item_schema",), None), False, "NDJSON requires item schema")
expect("command", changed(upgraded, ("status",), "unknown"), False, "unknown upgrade status")

capabilities = {"contract_version": "1", "platform": {"python_requires": "~=3.14.0", "hio": "0.7.21",
                "lmdb": "2.3.0", "output_schema_version": "1"}, "commands": [legacy],
                "exit_codes": MANIFEST["exit_codes"]}
capabilities["catalog_revision"] = hashlib.sha256(json.dumps(capabilities, sort_keys=True, ensure_ascii=False,
                                                separators=(",", ":"), allow_nan=False).encode()).hexdigest()
expect("capabilities", capabilities)  # Resolves command URN from REGISTRY, never the network.
closed_required("capabilities", capabilities, [(), ("platform",), ("exit_codes",)])
expect("capabilities", changed(capabilities, ("commands",), [changed(legacy, ("formats",), ["json"])]),
       False, "referenced descriptor constraints")
expect("capabilities", changed(capabilities, ("catalog_revision",), "not-a-digest"), False)
expect("capabilities", changed(capabilities, ("exit_codes", "9"), "unsupported"), False,
       "advertised exit meanings must match the frozen table")
if MANIFEST["exit_codes"] != dict(zip([str(n) for n in range(11)] + ["130"],
                                     ["success", *categories[:-1], "dry-run-success", "interrupted"])):
    raise AssertionError("Manifest exit table differs from the explicit corpus")
print(f"W-2 documentation contracts: {len(SCHEMAS)} metaschemas; "
      f"{COUNTS['accepted']} accepted and {COUNTS['rejected']} rejected fixtures; no runtime checks.")
