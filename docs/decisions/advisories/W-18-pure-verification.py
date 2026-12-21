"""Validate only public credential primitives against the pinned Habery branch.

Ephemeral inputs; Boolean/count/source-hash output only. No Habery/Manager/store
construction, no socket operations, no raw library diagnostics or key values.
"""
import ast
import contextlib
import hashlib
import inspect
import io
import json
import logging.handlers
from pathlib import Path
import secrets
import string
import subprocess
import sys
import traceback

sys.dont_write_bytecode = True
REPO = Path("/Users/seriouscoderone/code/KERI/keripy-wt-core")
PIN = "c8c1870c60744d505eba82602c83cb4796085f31"
STATE = {"stage": "startup", "guards": {}}
ORIGINAL_SYSLOG = None


def pinned(path):
    return subprocess.run(["git", "-C", str(REPO), "show", f"{PIN}:{path}"],
                          check=True, capture_output=True).stdout


def run():
    global ORIGINAL_SYSLOG
    counts = {"filer_constructions": 0, "lmdb_opens": 0, "socket_operations": 0}
    STATE["guards"] = counts

    def audit(event, args):
        if event.startswith("socket."):
            counts["socket_operations"] += 1
            raise RuntimeError("socket operation forbidden in primitive probe")
    sys.addaudithook(audit)

    # HIO initializes a local SysLogHandler at import. A passive logging
    # subclass prevents that import-only socket; crypto APIs are unchanged.
    ORIGINAL_SYSLOG = logging.handlers.SysLogHandler
    STATE["syslog_stub_calls"] = 0
    STATE["syslog_messages_suppressed"] = 0

    class PassiveSyslog(ORIGINAL_SYSLOG):
        def createSocket(self):
            STATE["syslog_stub_calls"] += 1
            self.socket = None

        def emit(self, record):
            STATE["syslog_messages_suppressed"] += 1

    logging.handlers.SysLogHandler = PassiveSyslog

    # Guard known protocol-store acquisition before importing KERI. Importing
    # primitive packages may import store modules; this is not a cold-import test.
    STATE["stage"] = "guard installation"
    from hio.base import filing
    import lmdb
    old_filer, old_lmdb = filing.Filer.__init__, lmdb.open

    def no_filer(*args, **kwargs):
        counts["filer_constructions"] += 1
        raise RuntimeError("Filer construction forbidden in primitive probe")

    def no_lmdb(*args, **kwargs):
        counts["lmdb_opens"] += 1
        raise RuntimeError("LMDB open forbidden in primitive probe")

    filing.Filer.__init__, lmdb.open = no_filer, no_lmdb
    try:
        STATE["stage"] = "public primitive imports"
        from keri.core.signing import Encrypter, Salter, Signer
        from keri.core.coring import MtrDex, Verfer

        STATE["stage"] = "pinned source verification"
        signing = pinned("src/keri/core/signing.py")
        assert Path(inspect.getsourcefile(Salter)).read_bytes() == signing
        habbing = pinned("src/keri/app/habbing.py")
        assert (REPO / "src/keri/app/habbing.py").read_bytes() == habbing
        assert (REPO / "src/keri/app/keeping.py").read_bytes() == pinned("src/keri/app/keeping.py")

        STATE["stage"] = "pure source branch compilation"
        tree = ast.parse(habbing.decode())
        habery = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Habery")
        setup = next(n for n in habery.body if isinstance(n, ast.FunctionDef) and n.name == "setup")
        branch = next(n for n in setup.body if isinstance(n, ast.If)
                      and isinstance(n.test, ast.BoolOp)
                      and ast.dump(n.test, include_attributes=False)
                      == ast.dump(ast.parse("bran and not seed", mode="eval").body, include_attributes=False))
        function = ast.FunctionDef(
            name="pinned_branch", args=ast.arguments(posonlyargs=[],
                args=[ast.arg(arg=x) for x in ("bran", "seed", "aeid", "tier", "temp")],
                kwonlyargs=[], kw_defaults=[], defaults=[]),
            body=[branch, ast.Return(value=ast.Tuple(elts=[ast.Name(id="seed", ctx=ast.Load()),
                                                         ast.Name(id="aeid", ctx=ast.Load())], ctx=ast.Load()))],
            decorator_list=[], type_params=[],
        )
        namespace = {"Salter": Salter, "MtrDex": MtrDex}
        exec(compile(ast.fix_missing_locations(ast.Module(body=[function], type_ignores=[])),
                     "pinned pure Habery passcode branch", "exec"), namespace)
        derive = namespace["pinned_branch"]

        STATE["stage"] = "ephemeral credential verification"
        bran = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(21))
        seeds = []
        matching = mismatching = preserved = default_tier_matches = 0
        for temp in (False, True, "false"):
            seed, aeid = derive(bran, None, None, None, temp)
            seeds.append(seed)
            verifier = Verfer(qb64=aeid)
            alternate = Verfer(raw=verifier.raw, code=MtrDex.Ed25519).qb64
            assert alternate != aeid  # same key, different accepted verifier encodings
            for supplied in (aeid, alternate):
                assert Encrypter(verkey=supplied).verifySeed(seed)
                matching += 1
                found_seed, found_aeid = derive(bran, None, supplied, None, temp)
                assert found_seed == seed and found_aeid == supplied
                preserved += 1
            wrong_seed = Signer(transferable=False).qb64
            assert not Encrypter(verkey=aeid).verifySeed(wrong_seed)
            mismatching += 1
            explicit_seed, explicit_aeid = derive(bran, None, None, Salter.Tier, temp)
            assert explicit_seed == seed and explicit_aeid == aeid
            default_tier_matches += 1
            assert derive(None, seed, aeid, None, temp) == (seed, aeid)

        assert seeds[0] != seeds[1]
        assert seeds[1] == seeds[2]  # legacy value-taking --temp 'false' is truthy
        assert not any(counts.values())
        return {"ok": True, "pin": PIN, "python": sys.version.split()[0],
                "matching_verifier_encoding_cases": matching,
                "mismatch_cases_rejected_by_public_predicate": mismatching,
                "supplied_aeid_cases_preserved_by_pinned_branch": preserved,
                "default_tier_equivalence_cases": default_tier_matches,
                "temp_changes_credential": True,
                "legacy_temp_string_false_is_truthy": True,
                "literal_aeid_equality_is_stricter_than_manager": True,
                "acquisition_guards": counts,
                "import_logging_stub": {"socket_initializers_suppressed": STATE["syslog_stub_calls"],
                                        "messages_suppressed": STATE["syslog_messages_suppressed"]},
                "source_sha256": {"habbing.py": hashlib.sha256(habbing).hexdigest(),
                                  "signing.py": hashlib.sha256(signing).hexdigest()},
                "limits": "Primitive/source-branch validation only; not init/opening, CLI, store, lifecycle or runtime acceptance."}
    finally:
        filing.Filer.__init__, lmdb.open = old_filer, old_lmdb


if __name__ == "__main__":
    captured = io.StringIO()
    try:
        with contextlib.redirect_stdout(captured), contextlib.redirect_stderr(captured):
            result = run()
    except BaseException as error:
        # Do not print exception text, repr, traceback, locals or captured output.
        result = {"ok": False, "pin": PIN,
                  "error_type": f"{type(error).__module__}.{type(error).__qualname__}",
                  "state": STATE,
                  "frames": [{"file": f.filename, "line": f.lineno, "function": f.name}
                             for f in traceback.extract_tb(error.__traceback__)[-6:]]}
    finally:
        if ORIGINAL_SYSLOG is not None:
            logging.handlers.SysLogHandler = ORIGINAL_SYSLOG
    result["library_output_seen"] = bool(captured.getvalue())
    print(json.dumps(result, sort_keys=True, indent=2))
    sys.exit(0 if result["ok"] else 1)
