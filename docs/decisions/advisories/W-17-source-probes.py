"""Isolated counterexamples for the W-17 source audit, not CLI acceptance tests.

Run with Python 3.14. Uses exact Git objects, extracted definitions and stdlib
only. Never imports KERI/HIO/LMDB, opens a protocol store, or binds a socket.
"""
import argparse
import ast
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import time

REPO = Path("/Users/seriouscoderone/code/KERI/keripy-wt-core")
SHA = "0c2645fd4a56b03742893a2ff051ec95dd4f21f5"
BASE = "37d5834d68689f66777c9304900e83041cfcf9b7"
HASHES = {}


def source(path, revision=SHA):
    raw = subprocess.run(
        ["git", "-C", str(REPO), "show", f"{revision}:{path}"],
        check=True, capture_output=True,
    ).stdout
    if revision == SHA:
        HASHES[path] = hashlib.sha256(raw).hexdigest()
    return raw.decode()


def definitions(text, names, namespace):
    selected = []
    for node in ast.parse(text).body:
        name = getattr(node, "name", None)
        if isinstance(node, ast.Assign):
            found = [t.id for t in node.targets if isinstance(t, ast.Name)]
            name = found[0] if len(found) == 1 else None
        if name in names:
            selected.append(node)
    assert len(selected) == len(names), names
    exec(compile(ast.fix_missing_locations(ast.Module(body=selected, type_ignores=[])),
                 "W17 exact-source definitions", "exec"), namespace)
    return namespace


def witness_default_probe():
    catalog = source("src/keri/cli/common/catalog.py")
    seed = json.loads(source("src/keri/cli/common/legacy-catalog.json"))
    spec = next(c for c in seed["commands"] if c["path"] == ["witness", "start"])
    parser_ns = definitions(catalog, {"build_parser"}, {"argparse": argparse})
    args = parser_ns["build_parser"](spec).parse_args(["--base", "b", "--alias", "a"])
    runtime = source("src/keri/cli/common/runtime.py")
    profile_ns = definitions(runtime, {"DispatchProfile", "KEYSTORE_FREE", "HELD_DEMOS", "profile_for"},
                             {"dataclass": dataclass})
    profile = profile_ns["profile_for"](("witness", "start"), args)
    leaf = ast.parse(source("src/keri/cli/commands/witness/start.py"))
    defaults = []
    for node in ast.walk(leaf):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_argument":
            flags = [ast.literal_eval(a) for a in node.args if isinstance(a, ast.Constant)]
            if "--name" in flags:
                defaults.extend(ast.literal_eval(k.value) for k in node.keywords if k.arg == "default")
    assert defaults == ["witness"]
    assert args.name is None and profile.mode == "none" and profile.hold is None and not profile.claims
    return {"argv": ["witness", "start", "--base", "b", "--alias", "a"],
            "inert_name": args.name, "real_parser_static_name": defaults[0],
            "profile_mode": profile.mode, "hold": profile.hold, "claims": len(profile.claims),
            "contract_counterexample_reproduced": True}


def physical_identity_probe():
    locking = source("src/keri/cli/services/locking.py")
    ns = definitions(locking, {"_DOMAIN", "lock_identity"}, {"json": json, "hashlib": hashlib})
    identity = ns["lock_identity"]
    with tempfile.TemporaryDirectory(prefix="w17-identity-", dir="/tmp") as scratch:
        root = Path(scratch)
        (root / "real").mkdir()
        (root / "alias").symlink_to(root / "real", target_is_directory=True)
        a, b = str(root / "real" / "resource"), str(root / "alias" / "resource")
        same_physical = os.path.realpath(a) == os.path.realpath(b)
        symlink_equal = identity(kind="db", path=os.path.abspath(a)) == identity(kind="db", path=os.path.abspath(b))
        kind_equal = identity(kind="db", path=a) == identity(kind="reg", path=a)
    assert same_physical and not symlink_equal and not kind_equal
    return {"same_physical_path": same_physical, "symlink_alias_identity_equal": symlink_equal,
            "same_path_different_kind_identity_equal": kind_equal,
            "contract_counterexample_reproduced": True}


def overflow_probe():
    secrets = source("src/keri/cli/services/secrets.py")
    ns = definitions(secrets, {"MAX_SECRET_BYTES", "_CHUNK", "SecretSourceError", "_invalid", "_unsafe", "read_bounded"},
                     {"os": os, "select": select})
    with tempfile.TemporaryFile(dir="/tmp") as stream:
        stream.write(b"x" * 10000)  # throwaway synthetic bytes, never reported
        stream.seek(0)
        try:
            ns["read_bounded"](stream.fileno(), deadline=time.monotonic() + 2)
        except ns["SecretSourceError"] as error:
            code = error.code
        else:
            raise AssertionError("overflow was not detected")
        consumed = stream.tell()
    assert code == "SECRET_TOO_LARGE" and consumed == 4608 and consumed > 4097
    return {"error_code": code, "bytes_consumed": consumed, "approved_detection_maximum": 4097,
            "contract_counterexample_reproduced": True}


def frozen_types_probe():
    path = "src/keri/cli/services/types.py"
    old, new = ast.parse(source(path, BASE)), ast.parse(source(path))
    classes = ("RunPolicy", "Observation", "ServiceFailure", "ServiceOutcome")
    result = {}
    for name in classes:
        a = next(n for n in old.body if isinstance(n, ast.ClassDef) and n.name == name)
        b = next(n for n in new.body if isinstance(n, ast.ClassDef) and n.name == name)
        result[name] = ast.dump(a, include_attributes=False) == ast.dump(b, include_attributes=False)
    assert all(result.values())
    return result


if __name__ == "__main__":
    results = {"source_sha": SHA, "python": sys.version.split()[0],
               "witness_default": witness_default_probe(), "physical_identity": physical_identity_probe(),
               "overflow": overflow_probe(), "frozen_p1_types_unchanged": frozen_types_probe()}
    assert not any(n == "keri" or n.startswith(("keri.", "hio.", "lmdb")) for n in sys.modules)
    results["source_sha256"] = HASHES
    results["limits"] = "Extracted-definition stdlib probes only; not CLI, protocol, network, LMDB or acceptance tests."
    print(json.dumps(results, indent=2, sort_keys=True))
