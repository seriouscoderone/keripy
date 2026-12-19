# -*- encoding: utf-8 -*-
"""
W-36 / BC-1A: human-only legacy delegation seam (P2-human-legacy-delegation,
W-34 @ 9cb572a7). Infrastructure evidence only.

An upgraded leaf's ``run_cli`` may return a ``LegacyDelegation`` control
record in human mode. The entrypoint validates it in ``dispatching.invoke``
and consumes it inside the same budget, flag-only observer and input gate,
then reasserts the H-12 table and Q5 around the one lease, calls the
leaf's fixed ``run_legacy`` hook and runs the returned doers in the
existing ``LegacyRun``. The leaf here is an inert in-memory module
registered only in ``sys.modules`` for the test (``keri.cli.commands.w36probe``);
no product command is promoted and no file is written into the package.
Stores live under per-test scratch heads.
"""
import builtins
import copy
import io
import json
import pickle
import sys
import time
import types
from dataclasses import replace
from types import MappingProxyType, SimpleNamespace

import pytest
from hio.base import doing

from keri.app import configing, habbing, keeping, notifying, storing
from keri.cli import kli
from keri.cli.common import dispatching, errors, existing
from keri.cli.common import runtime as cruntime
from keri.cli.common.outputting import OutputMode, Renderer
from keri.cli.common.runtime import DispatchProfile, parse_runtime_flags, start_budget
from keri.cli.services import locking as slocking
from keri.cli.services import runtime as sruntime
from keri.cli.services import storage
from keri.cli.services.secrets import SecretBundle
from keri.cli.services.types import AccessMode, ResourceClaim
from keri.db import basing
from keri.vdr import eventing as veventing

MOD = "keri.cli.commands.w36probe"
PATH = ("w36probe",)
PASSCODE = "DoB26Fj4x9LboAFWJra17O"          # throwaway test value (22 chars)
CODE_SENTINEL = "ZZ-w36-witness-code-sentinel"
CONFIG_SENTINEL = b"ZZ-w36-config-bytes-sentinel"
SENTINELS = (PASSCODE, CODE_SENTINEL, CONFIG_SENTINEL.decode())

USAGE, INTERNAL, NOT_FOUND, CONFLICT, TIMEOUT, INPUT, INTERRUPTED = 2, 1, 3, 5, 7, 8, 130


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def clean_env(monkeypatch):
    for k in ("KLI_OUTPUT", "DEBUG_KLI", "KLI_KEYSTORE_NAME", "KLI_KEYSTORE_BASE", "KLI_KEYSTORE_PASSCODE",
              "KLI_TIMEOUT", "NO_COLOR", "CLICOLOR_FORCE", "CLICOLOR"):
        monkeypatch.delenv(k, raising=False)


@pytest.fixture
def heads(tmp_path, monkeypatch, clean_env):
    primary, alt = tmp_path / "primary", tmp_path / "alt"
    for klas in (keeping.Keeper, basing.Baser, veventing.Reger, configing.Configer, notifying.Noter,
                 storing.Mailboxer):
        monkeypatch.setattr(klas, "HeadDirPath", str(primary))
        monkeypatch.setattr(klas, "AltHeadDirPath", str(alt))
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    return str(primary), str(alt)


def make_store(name, base="", bran=None):
    hby = habbing.Habery(name=name, base=base, temp=False, bran=bran, free=True)
    hby.close()


def make_residue(name, base=""):
    """An existing keystore directory whose aeid marker was never written."""
    ks = keeping.Keeper(name=name, base=base, temp=False, reopen=True)
    ks.close()


@pytest.fixture
def leaf(monkeypatch):
    """Inert in-memory upgraded leaf module (never on disk, never shipped)."""
    mod = types.ModuleType(MOD)
    mod.seen = {"hook": [], "adapter": []}
    monkeypatch.setitem(sys.modules, MOD, mod)
    real_lex = kli.lex

    def fake_lex(argv):
        tokens = list(argv)[1:] if argv and argv[0] == PATH[0] else list(argv)
        lx = real_lex(["status", *tokens])
        return SimpleNamespace(path=PATH, argv=[PATH[0], *lx.argv[1:]], leaf={"status": "upgraded"}, help=lx.help,
                               describe=lx.describe, unknown=None, selectors=lx.selectors)

    def fake_prepare(lexed, mode):
        return dispatching.Prepared(path=PATH, spec={"formats": ["human", "json", "ndjson"]},
                                    parsed=MappingProxyType(dict(mod.parsed)), module=MOD)

    mod.parsed = {}
    monkeypatch.setattr(kli, "lex", fake_lex)
    monkeypatch.setattr(dispatching, "prepare", fake_prepare)
    return mod


def claims_for(name, base="", kinds=(("ks", keeping.Keeper), ("db", basing.Baser))):
    out = []
    for kind, klas in kinds:
        path = storage.resolve_store_path(klas, name=name, base=base).path
        out.append(ResourceClaim(kind=kind, path=path, mode=AccessMode.WRITE, identity=slocking.lock_identity(path=path)))
    return tuple(sorted(out, key=lambda c: c.identity.encode("ascii")))


def profile_for(name="alpha", base="", path=PATH, **over):
    kw = dict(path=path, mode="write", claims=claims_for(name, base),
              lock_root=cruntime.installation_lock_root(keeping.Keeper), name=name, base=base,
              rotation_guard=path in cruntime.ROTATION_GUARDED)
    kw.update(over)
    return DispatchProfile(**kw)


def snapshot(present=True):
    return {"logical_path": "keri/cf/alpha.json", "physical_path": "/scratch/keri/cf/alpha.json", "branch": "F1",
            "presence": present, "interpretation": "json", "human": True,
            "bytes": CONFIG_SENTINEL if present else None}


def values_for(name="alpha", base="", alias="alice", **extra):
    return {"name": name, "base": base, "alias": alias, "configuration_snapshot": snapshot(), **extra}


def record(*, profile=None, values=None, passcode=None, codes=None, slots=("passcode", "codes"), **secret_extra):
    return dispatching.LegacyDelegation(values=values if values is not None else values_for(),
                                        secrets=SecretBundle(passcode=passcode, codes=codes, **secret_extra),
                                        resolved_slots=frozenset(slots),
                                        profile=profile if profile is not None else profile_for())


def adapter(leaf, make):
    """run_cli returning whatever ``make(parsed, flags, budget, renderer)`` builds."""
    def run_cli(parsed, *, flags, budget, renderer):
        leaf.seen["adapter"].append({"budget": budget, "flags": flags, "observer": sruntime.observer_active(),
                                     "input": builtins.input})
        out = make(parsed, flags, budget, renderer)
        leaf.seen["record"] = out
        return out
    leaf.run_cli = run_cli


class Emit(doing.Doer):
    """A legacy-style doer: prints its primary line and finishes."""

    def __init__(self, text, log, *, cycles=1, during=None, **kwa):
        super().__init__(**kwa)
        self.text, self.log, self.cycles, self.during = text, log, cycles, during

    def recur(self, tyme):
        if self.during is not None:
            self.during(self)
        self.cycles -= 1
        if self.cycles > 0:
            return False
        print(self.text)
        self.log.append(("emit", self.text))
        return True


class Owned:
    def __init__(self, name, log, *, fail=False, during_close=None):
        self.name, self.log, self.fail, self.during_close = name, log, fail, during_close

    def close(self):
        if self.during_close is not None:
            self.during_close(self)
        self.log.append(("close", self.name))
        if self.fail:
            raise OSError("owner close failed")


def hook(leaf, build=None, *, raises=None):
    """run_legacy recording its inputs; ``build(values, secrets, context)`` returns the doers."""
    def run_legacy(values, *, secrets, context):
        leaf.seen["hook"].append({"values": values, "secrets": secrets, "context": context,
                                  "budget": context.budget, "tl_budget": existing.get_invocation_budget(),
                                  "observer": sruntime.observer_active(), "input": builtins.input,
                                  "passcode": secrets.get("passcode")})
        if raises is not None:
            raise raises
        return build(values, secrets, context) if build is not None else []
    leaf.run_legacy = run_legacy


def _err(capsys):
    out, err = capsys.readouterr()
    return out, err


def _run(*argv):
    return kli.main([PATH[0], *argv])


# ---------------------------------------------------------------------------
# Section A: the control record ABI
# ---------------------------------------------------------------------------

def test_a_record_is_keyword_only_and_typed(heads):
    with pytest.raises(TypeError):
        dispatching.LegacyDelegation(values_for(), SecretBundle(), frozenset(), profile_for())
    rec = record(passcode=PASSCODE)
    assert isinstance(rec.secrets, SecretBundle) and isinstance(rec.profile, DispatchProfile)
    assert rec.resolved_slots == frozenset({"passcode", "codes"}) and isinstance(rec.resolved_slots, frozenset)
    assert dispatching.LEGACY_HOOK == "run_legacy"


def test_a_values_are_deeply_frozen_copies(heads):
    source = values_for(items=[1, {"k": [2, 3]}], blob=bytearray(b"ab"), tags={"x", "y"})
    rec = record(values=source)
    source["name"] = "mallory"
    source["items"][1]["k"].append(9)
    source["blob"][0:1] = b"Z"
    v = rec.values
    assert v["name"] == "alpha" and v["items"] == (1, MappingProxyType({"k": (2, 3)}))
    assert v["blob"] == b"ab" and isinstance(v["blob"], bytes) and v["tags"] == frozenset({"x", "y"})
    assert v["configuration_snapshot"]["bytes"] == CONFIG_SENTINEL
    with pytest.raises(TypeError):
        v["name"] = "x"
    with pytest.raises(TypeError):
        v["items"][1]["k"] = ()
    with pytest.raises(AttributeError):
        rec.values = {}


@pytest.mark.parametrize("bad", [lambda: None, object(), types, {1: "int key"}, 1 + 2j])
def test_a_values_admit_primitives_only(heads, bad):
    with pytest.raises(TypeError):
        record(values=values_for(extra=bad))


def test_a_record_is_redacted_identity_only_and_not_serializable(heads):
    rec = record(passcode=PASSCODE, codes=CODE_SENTINEL)
    text = repr(rec) + str(rec)
    assert all(s not in text for s in SENTINELS) and "alpha" not in text
    assert repr(rec) == repr(record())
    twin = record(passcode=PASSCODE, codes=CODE_SENTINEL)
    assert rec == rec and (rec == twin) is False and rec != twin      # identity equality only
    assert hash(rec) == hash(rec) and len({rec, twin}) == 2
    for dump in (pickle.dumps, copy.copy, copy.deepcopy, json.dumps):
        with pytest.raises(TypeError):
            dump(rec)
    assert not hasattr(rec, "__dict__")
    with pytest.raises(AttributeError):
        rec.extra = 1
    assert sorted(n for n in dir(rec) if not n.startswith("_")) == ["profile", "resolved_slots", "secrets", "values"]


# ---------------------------------------------------------------------------
# Section B: invoke recognises and validates the record (no continuation)
# ---------------------------------------------------------------------------

def _invoke(rec_or_fn, *, mode=OutputMode.HUMAN, argv=(), parsed=None, path=PATH, terminal_first=False):
    flags, err = parse_runtime_flags(list(argv), {}, raising=False)
    assert err is None
    budget = start_budget(flags)
    out, errs = io.StringIO(), io.StringIO()
    renderer = Renderer(mode, "kli " + " ".join(path), stdout=out, stderr=errs)
    prepared = dispatching.Prepared(path=path, spec={"formats": ["human", "json"]},
                                    parsed=MappingProxyType(dict(parsed or {})), module=MOD)

    def run_cli(parsed, *, flags, budget, renderer):
        if terminal_first:
            renderer.error(errors.usage_error("INVALID_ARGUMENT"))
        return rec_or_fn() if callable(rec_or_fn) else rec_or_fn

    code = dispatching.invoke(run_cli, prepared, flags=flags, budget=budget, renderer=renderer)
    return code, out.getvalue(), errs.getvalue()


def test_b_human_record_is_returned_unchanged(heads):
    rec = record(passcode=PASSCODE)
    code, out, err = _invoke(rec)
    assert code is rec and out == "" and err == ""
    assert rec.secrets.get("passcode") == PASSCODE        # custody passes to the continuation


@pytest.mark.parametrize("mode", [OutputMode.JSON, OutputMode.NDJSON])
def test_b_machine_record_is_unsupported_and_clears_custody(heads, mode):
    rec = record(passcode=PASSCODE, codes=CODE_SENTINEL)
    code, out, err = _invoke(rec, mode=mode)
    assert code == USAGE
    lines = out.splitlines()
    assert len(lines) == 1 and json.loads(lines[0])["error"]["code"] == "UNSUPPORTED_CAPABILITY"
    assert rec.secrets.slots() == ()
    assert all(s not in out + err for s in SENTINELS)


def test_b_record_after_a_terminal_record_is_a_late_internal_failure(heads):
    rec = record(passcode=PASSCODE)
    code, out, err = _invoke(rec, mode=OutputMode.JSON, terminal_first=True)
    assert code == INTERNAL and len(out.splitlines()) == 1        # no second terminal record
    assert rec.secrets.slots() == ()


@pytest.mark.parametrize("argv,parsed", [
    (["--once"], {}),
    ([], {"dry_run": True}),
    ([], {"yes": True}),
    ([], {"confirm_token": "tok"}),
    ([], {"confirm_token": ""}),
])
def test_b_forbidden_controls_refuse_before_any_hook(heads, argv, parsed):
    rec = record(passcode=PASSCODE)
    code, out, err = _invoke(rec, argv=argv, parsed=parsed)
    assert code == USAGE and "UNSUPPORTED_CAPABILITY" in err
    assert rec.secrets.slots() == ()


def test_b_unrelated_false_controls_do_not_refuse(heads):
    rec = record(passcode=PASSCODE)
    code, _, _ = _invoke(rec, parsed={"dry_run": False, "yes": False, "confirm_token": None})
    assert code is rec


def test_b_runtime_secret_flag_outside_the_receipt_is_refused_unread(heads, tmp_path):
    missing = tmp_path / "never-created"
    rec = record(passcode=PASSCODE, slots=("passcode",))
    code, out, err = _invoke(rec, argv=["--salt-file", str(missing)])
    assert code == USAGE and "UNSUPPORTED_CAPABILITY" in err and "--salt-file" in err
    assert not missing.exists() and str(missing) not in err
    ok = record(passcode=PASSCODE, slots=("passcode",))
    code, _, _ = _invoke(ok, argv=["--passcode-file", str(missing)])
    assert code is ok                                     # an applicable slot's source is the adapter's


def _malformed_cases():
    def keyless(key):
        v = values_for()
        del v[key]
        return lambda: record(values=v)
    yield "no-name", keyless("name")
    yield "no-base", keyless("base")
    yield "no-alias", keyless("alias")
    yield "name-type", lambda: record(values=values_for() | {"name": 7})
    yield "base-type", lambda: record(values=values_for() | {"base": None})
    yield "empty-name", lambda: record(values=values_for() | {"name": ""}, profile=replace(profile_for(), name=""))
    yield "path", lambda: record(profile=profile_for(path=("other",)))
    yield "name-binding", lambda: record(profile=profile_for(name="beta"))
    yield "base-binding", lambda: record(profile=profile_for(base="b2"))
    yield "empty-claims", lambda: record(profile=profile_for(claims=(), lock_root=None))
    yield "read-claim", lambda: record(profile=profile_for(claims=tuple(
        ResourceClaim(kind=c.kind, path=c.path, mode=AccessMode.READ, identity=c.identity) for c in claims_for("alpha"))))
    yield "identity", lambda: record(profile=profile_for(claims=tuple(
        ResourceClaim(kind=c.kind, path=c.path, mode=c.mode, identity="0" * 64) for c in claims_for("alpha"))))
    yield "uncanonical", lambda: record(profile=profile_for(claims=tuple(
        ResourceClaim(kind=c.kind, path=c.path + "/./", mode=c.mode, identity=slocking.lock_identity(path=c.path + "/./"))
        for c in claims_for("alpha"))))
    yield "order", lambda: record(profile=profile_for(claims=tuple(reversed(claims_for("alpha")))))
    yield "duplicate", lambda: record(profile=profile_for(claims=claims_for("alpha") + claims_for("alpha")[:1]))
    yield "lock-root", lambda: record(profile=profile_for(lock_root="/elsewhere/keri/locks"))
    yield "rotation-claimed", lambda: record(profile=profile_for(rotation_guard=True))
    yield "rotation-dropped", lambda: record(profile=profile_for(path=("rotate",), rotation_guard=False))
    yield "no-passcode-receipt", lambda: record(slots=("codes",))
    yield "bundle-outside-receipt", lambda: record(passcode=PASSCODE, slots=("codes",))
    yield "secrets-type", lambda: dispatching.LegacyDelegation(values=values_for(), secrets={"passcode": PASSCODE},
                                                               resolved_slots=frozenset({"passcode"}), profile=profile_for())
    yield "profile-type", lambda: dispatching.LegacyDelegation(values=values_for(), secrets=SecretBundle(),
                                                               resolved_slots=frozenset({"passcode"}), profile={"path": PATH})
    yield "slots-type", lambda: dispatching.LegacyDelegation(values=values_for(), secrets=SecretBundle(),
                                                             resolved_slots=["passcode", 3], profile=profile_for())


CONSTRUCTOR_REJECTS = {"secrets-type", "profile-type", "slots-type"}


@pytest.mark.parametrize("label,build", list(_malformed_cases()), ids=[c[0] for c in _malformed_cases()])
def test_b_malformed_records_are_fixed_internal_failures(heads, label, build):
    if label in CONSTRUCTOR_REJECTS:
        with pytest.raises(TypeError):        # the record type itself refuses a wrong field type
            build()
        code, out, err = _invoke(build)       # raised inside the adapter: the fixed internal boundary
    else:
        rec = build()                         # a well-typed record that invoke must refuse
        assert isinstance(rec, dispatching.LegacyDelegation)
        code, out, err = _invoke(rec)
        if isinstance(rec.secrets, SecretBundle):
            assert rec.secrets.slots() == ()
    assert code == INTERNAL, (label, err)
    assert "INTERNAL_ERROR" in err or "internal" in err.lower()
    assert all(s not in out + err for s in SENTINELS)


@pytest.mark.parametrize("over", [{"supported": False, "reason": "ownership-unknown"}, {"hold": "demo-command"},
                                  {"mode": "read"}, {"mode": "create"}, {"own_loop": True},
                                  {"notifier_based": True}])
def test_b_unsupported_profiles_are_capability_refusals(heads, over):
    rec = record(passcode=PASSCODE, profile=profile_for(**over))
    code, out, err = _invoke(rec)
    assert code == USAGE and "UNSUPPORTED_CAPABILITY" in err
    assert rec.secrets.slots() == ()


def test_b_a_misbound_profile_is_malformed_even_when_also_unsupported(heads):
    rec = record(passcode=PASSCODE, profile=profile_for(path=("other",), supported=False, reason="x"))
    code, _, err = _invoke(rec)
    assert code == INTERNAL and "UNSUPPORTED_CAPABILITY" not in err


@pytest.mark.parametrize("mode", ["read", "none"])
def test_b_a_claimless_non_write_profile_is_unsupported_not_malformed(heads, mode):
    rec = record(passcode=PASSCODE, profile=profile_for(mode=mode, claims=(), lock_root=None))
    code, _, err = _invoke(rec)
    assert code == USAGE and "UNSUPPORTED_CAPABILITY" in err
    assert rec.secrets.slots() == ()


def test_b_rotation_guard_must_match_the_public_set(heads):
    rec = record(profile=profile_for(path=("rotate",)), passcode=PASSCODE)
    code, _, _ = _invoke(rec, path=("rotate",))
    assert code is rec and rec.profile.rotation_guard is True


@pytest.mark.parametrize("value,expect", [(0, 0), (3, 3), (True, INTERNAL), (None, INTERNAL), ("0", INTERNAL)])
def test_b_integer_adapters_are_unchanged(heads, value, expect):
    code, _, _ = _invoke(value)
    assert code == expect


# ---------------------------------------------------------------------------
# Section C: the continuation through the entrypoint
# ---------------------------------------------------------------------------

def _ok_record(passcode=None, **kw):
    return lambda parsed, flags, budget, renderer: record(passcode=passcode, **kw)


def test_c_human_delegation_runs_the_hook_once_inside_the_same_window(heads, leaf, capsys, monkeypatch):
    make_store("alpha")
    log = []
    adapter(leaf, _ok_record())
    hook(leaf, lambda v, s, c: [Emit("legacy primary line", log)])
    outer = object()
    existing.set_invocation_budget(outer)
    try:
        assert _run() == 0
    finally:
        assert existing.get_invocation_budget() is outer          # nested invocation restores its caller's
        existing.set_invocation_budget(None)
    out, err = capsys.readouterr()
    assert out == "legacy primary line\n" and err == ""          # no typed envelope, no extra record
    (call,) = leaf.seen["hook"]
    (seen,) = leaf.seen["adapter"]
    rec = leaf.seen["record"]
    assert call["values"] is rec.values and call["secrets"] is rec.secrets
    assert call["budget"] is seen["budget"] and call["tl_budget"] is seen["budget"]      # one budget
    assert call["observer"] and seen["observer"]                                          # same observer
    assert call["input"] is seen["input"] and call["input"] is not builtins.input         # same gate, restored
    assert rec.secrets.slots() == ()                                                      # custody cleared
    assert log == [("emit", "legacy primary line")]


def test_c_lease_is_held_during_the_hook_and_cleanup_and_released_after(heads, leaf, capsys):
    make_store("alpha")
    held = []

    def busy(_):
        prof = leaf.seen["record"].profile
        lease = slocking.Lease(prof.lock_root, prof.claims)
        try:
            lease.acquire(deadline=time.monotonic(), once=True)
        except slocking.LeaseBusy:
            held.append(True)
        else:
            lease.release()
            held.append(False)

    log = []
    adapter(leaf, _ok_record())
    hook(leaf, lambda v, s, c: (c.own(Owned("a", log, during_close=busy)), busy(None), [Emit("x", log)])[2])
    assert _run() == 0
    assert held == [True, True]
    prof = leaf.seen["record"].profile
    again = slocking.Lease(prof.lock_root, prof.claims)
    again.acquire(deadline=time.monotonic(), once=True)
    again.release()


def test_c_owned_resources_close_lifo_after_the_doers_and_failures_are_cleanup_evidence(heads, leaf, capsys):
    make_store("alpha")
    log = []
    adapter(leaf, _ok_record())

    def build(v, s, c):
        c.own(Owned("first", log))
        c.own(Owned("second", log, fail=True))
        c.own(Owned("third", log))
        return [Emit("done", log)]
    hook(leaf, build)
    assert _run() == INTERNAL
    assert log == [("emit", "done"), ("close", "third"), ("close", "second"), ("close", "first")]
    _, err = capsys.readouterr()
    assert "CLEANUP_FAILED" in err


def test_c_hook_failure_still_closes_owners_and_releases(heads, leaf, capsys):
    make_store("alpha")
    log = []
    adapter(leaf, _ok_record())

    def build(v, s, c):
        c.own(Owned("one", log))
        raise errors.KliError("STALE_BINDING", errors.Category.CONFLICT, "the command's inputs changed; retry")
    hook(leaf, build)
    assert _run() == CONFLICT
    assert log == [("close", "one")]
    assert leaf.seen["record"].secrets.slots() == ()


@pytest.mark.parametrize("ret", ["tuple", "generator", "none"])
def test_c_non_list_hook_results_are_internal_and_never_scheduled(heads, leaf, capsys, ret):
    make_store("alpha")
    log = []
    adapter(leaf, _ok_record())

    def gen():
        log.append(("materialized", None))
        yield Emit("never", log)

    def build(v, s, c):
        c.own(Owned("o", log))
        return {"tuple": (Emit("never", log),), "generator": gen(), "none": None}[ret]
    hook(leaf, build)
    assert _run() == INTERNAL
    assert log == [("close", "o")]
    out, _ = capsys.readouterr()
    assert "never" not in out


def test_c_missing_or_noncallable_hook_is_catalog_invalid_before_admission(heads, leaf, capsys, monkeypatch):
    make_store("alpha")
    calls = []
    monkeypatch.setattr(kli, "acquire_lease", lambda *a, **k: calls.append(a))
    adapter(leaf, _ok_record(passcode=None))
    assert _run() == INTERNAL
    _, err = capsys.readouterr()
    assert "CATALOG_INVALID" in err and calls == []
    leaf.run_legacy = "not callable"
    assert _run() == INTERNAL and calls == []
    assert leaf.seen["record"].secrets.slots() == ()


@pytest.mark.parametrize("setup,passcode,expect", [
    ("missing", None, NOT_FOUND),
    ("missing", PASSCODE, NOT_FOUND),
    ("plain", PASSCODE, USAGE),
    ("plain", None, 0),
    ("encrypted", None, INPUT),
    ("encrypted", PASSCODE, 0),
    ("residue", PASSCODE, USAGE),
    ("residue", None, NOT_FOUND),
])
def test_c_h12_guard_table(heads, leaf, capsys, monkeypatch, setup, passcode, expect):
    if setup == "plain":
        make_store("alpha")
    elif setup == "encrypted":
        make_store("alpha", bran=PASSCODE)
    elif setup == "residue":
        make_residue("alpha")
    prompts = []
    monkeypatch.setattr("getpass.getpass", lambda *a, **k: prompts.append(a) or PASSCODE)
    adapter(leaf, _ok_record(passcode=passcode))
    hook(leaf, lambda v, s, c: [])
    assert _run() == expect
    _, err = capsys.readouterr()
    assert prompts == [] and all(s not in err for s in SENTINELS)
    assert (len(leaf.seen["hook"]) == 1) is (expect == 0)
    assert not (pathlib_exists(heads, "alpha") and setup == "missing")      # no store was created


def pathlib_exists(heads, name):
    return storage.store_exists(keeping.Keeper, name=name)


def test_c_h12_is_reasserted_after_the_lease_wait(heads, leaf, capsys, monkeypatch):
    make_store("alpha", bran=PASSCODE)
    real = kli.acquire_lease

    def rekeyed_while_waiting(profile, **kw):
        import shutil
        shutil.rmtree(storage.resolve_store_path(keeping.Keeper, name="alpha").path)
        shutil.rmtree(storage.resolve_store_path(basing.Baser, name="alpha").path)
        make_store("alpha")                       # now unencrypted: the passcode no longer applies
        return real(profile, **kw)
    monkeypatch.setattr(kli, "acquire_lease", rekeyed_while_waiting)
    adapter(leaf, _ok_record(passcode=PASSCODE))
    hook(leaf, lambda v, s, c: [])
    assert _run() == USAGE and leaf.seen["hook"] == []
    prof = leaf.seen["record"].profile
    lease = slocking.Lease(prof.lock_root, prof.claims)
    lease.acquire(deadline=time.monotonic(), once=True)      # released after the refusal
    lease.release()


def test_c_probe_path_outside_the_claims_stops_before_probing(heads, leaf, capsys, monkeypatch):
    make_store("alpha")
    reads = []
    monkeypatch.setattr(storage, "read_aeid", lambda *a, **k: reads.append(a))
    only_db = claims_for("alpha", kinds=(("db", basing.Baser),))
    adapter(leaf, lambda p, f, b, r: record(profile=profile_for(claims=only_db)))
    hook(leaf, lambda v, s, c: [])
    assert _run() == INTERNAL and reads == [] and leaf.seen["hook"] == []
    assert isinstance(leaf.seen["record"], dispatching.LegacyDelegation)     # refused by the continuation, not intake


def test_c_q5_runs_after_the_lease_only_for_rotation_guarded_paths(heads, leaf, capsys, monkeypatch):
    make_store("alpha")
    order = []
    real_lease = kli.acquire_lease
    monkeypatch.setattr(kli, "acquire_lease", lambda profile, **kw: (order.append("lease"), real_lease(profile, **kw))[1])
    monkeypatch.setattr(kli, "_rotation_precheck", lambda renderer, profile, alias: order.append(("q5", alias)))
    hook(leaf, lambda v, s, c: (order.append("hook"), [])[1])
    adapter(leaf, _ok_record())
    assert _run() == 0 and order == ["lease", "hook"]
    order.clear()
    rot = ("rotate",)
    monkeypatch.setattr(dispatching, "prepare", lambda lexed, mode: dispatching.Prepared(
        path=rot, spec={}, parsed=MappingProxyType({}), module=MOD))
    adapter(leaf, lambda p, f, b, r: record(profile=profile_for(path=rot)))
    assert _run() == 0 and order == ["lease", ("q5", "alice"), "hook"]


def test_c_cancelled_or_expired_handoff_runs_no_hook(heads, leaf, capsys, monkeypatch):
    make_store("alpha")
    calls = []
    monkeypatch.setattr(kli, "acquire_lease", lambda *a, **k: calls.append(a))
    hook(leaf, lambda v, s, c: [])

    def cancel(parsed, flags, budget, renderer):
        budget.cancel.mark()
        return record()
    adapter(leaf, cancel)
    assert _run() == INTERRUPTED and leaf.seen["hook"] == [] and calls == []

    def expire(parsed, flags, budget, renderer):
        real = time.monotonic
        monkeypatch.setattr(time, "monotonic", lambda: real() + 3600)     # admission cannot cross the budget
        return record()
    adapter(leaf, expire)
    assert _run() == TIMEOUT and leaf.seen["hook"] == [] and calls == []      # default (non-explicit) budget too


@pytest.mark.parametrize("explicit,expect", [(False, 0), (True, TIMEOUT)])
def test_c_default_legacy_execution_may_cross_the_budget_explicit_may_not(heads, leaf, capsys, monkeypatch,
                                                                         explicit, expect):
    make_store("alpha")
    log = []
    real = time.monotonic

    def jump(doer):
        monkeypatch.setattr(time, "monotonic", lambda: real() + 3600)
    adapter(leaf, _ok_record())
    hook(leaf, lambda v, s, c: [Emit("late", log, cycles=3, during=jump)])
    argv = ["--timeout", "60"] if explicit else []
    assert _run(*argv) == expect


def test_c_explicit_timeout_is_the_original_deadline_not_a_fresh_one(heads, leaf, capsys):
    make_store("alpha")
    adapter(leaf, _ok_record())
    hook(leaf, lambda v, s, c: [])
    assert _run("--timeout", "60") == 0
    seen = leaf.seen["adapter"][0]["budget"]
    assert leaf.seen["hook"][0]["budget"] is seen


@pytest.mark.parametrize("where", ["constructor", "recur"])
def test_c_sigint_flag_during_hook_or_recur_is_interrupted_with_cleanup(heads, leaf, capsys, where):
    make_store("alpha")
    log = []
    adapter(leaf, _ok_record())

    def build(v, s, c):
        c.own(Owned("o", log))
        if where == "constructor":
            c.budget.cancel.mark()
            return [Emit("never", log)]
        return [Emit("x", log, cycles=5, during=lambda d: c.budget.cancel.mark())]
    hook(leaf, build)
    assert _run() == INTERRUPTED
    assert ("close", "o") in log and ("emit", "never") not in log


def test_c_no_reparse_env_or_source_lookup_after_intake(heads, leaf, capsys, monkeypatch):
    make_store("alpha")

    def poison(*a, **k):
        raise AssertionError("continuation reached an intake helper")
    for name in ("_pre_args", "_legacy_parser", "_refuse_unwired_sources", "resolve_passcode", "profile_for",
                 "apply_static_defaults", "_admit", "_dispatch_legacy"):
        monkeypatch.setattr(kli, name, poison)
    monkeypatch.setenv("KLI_KEYSTORE_PASSCODE", PASSCODE)       # present but not this invocation's input
    monkeypatch.setenv("KLI_KEYSTORE_NAME", "mallory")
    adapter(leaf, _ok_record(passcode=None))
    hook(leaf, lambda v, s, c: [])
    assert _run() == 0
    assert leaf.seen["hook"][0]["passcode"] is None and leaf.seen["hook"][0]["values"]["name"] == "alpha"


def test_c_machine_record_never_resolves_the_hook_or_admits(heads, leaf, capsys, monkeypatch):
    make_store("alpha")
    calls = []
    monkeypatch.setattr(kli, "acquire_lease", lambda *a, **k: calls.append(a))

    def guarded(name):
        if name == "run_legacy":
            raise AssertionError("machine mode looked up the legacy hook")
        raise AttributeError(name)
    leaf.__getattr__ = guarded
    adapter(leaf, _ok_record(passcode=PASSCODE))
    assert _run("--output", "json") == USAGE
    out, err = capsys.readouterr()
    (line,) = out.splitlines()
    assert json.loads(line)["error"]["code"] == "UNSUPPORTED_CAPABILITY" and calls == []
    assert all(s not in out + err for s in SENTINELS)


def test_c_forbidden_control_through_the_entrypoint(heads, leaf, capsys):
    make_store("alpha")
    adapter(leaf, _ok_record(passcode=None))
    hook(leaf, lambda v, s, c: [])
    assert _run("--once") == USAGE and leaf.seen["hook"] == []
    leaf.parsed = {"dry_run": True}
    assert _run() == USAGE and leaf.seen["hook"] == []


def test_c_custody_sentinels_never_reach_any_stream(heads, leaf, capsys):
    make_store("alpha", bran=PASSCODE)
    adapter(leaf, lambda p, f, b, r: record(passcode=PASSCODE, codes=CODE_SENTINEL))

    def build(v, s, c):
        raise RuntimeError("boom " + s.get("passcode") + " " + v["configuration_snapshot"]["bytes"].decode())
    hook(leaf, build)
    assert _run() == INTERNAL
    out, err = capsys.readouterr()
    assert all(s not in out + err for s in SENTINELS)
    assert leaf.seen["record"].secrets.slots() == ()


def test_c_decided_result_reports_started_effects_as_unknown(heads, leaf, monkeypatch):
    make_store("alpha")
    adapter(leaf, _ok_record())
    hook(leaf, lambda v, s, c: (_ for _ in ()).throw(RuntimeError("constructor failed")))
    captured = []
    real = kli._render_decided

    def spy(renderer, decided):
        captured.append(decided)
        return real(renderer, decided)
    monkeypatch.setattr(kli, "_render_decided", spy)
    assert _run() == INTERNAL
    (err,) = captured
    assert isinstance(err, errors.KliError) and err.observation.local == "unknown"


def test_c_context_exposes_only_budget_and_own(heads, leaf, capsys):
    make_store("alpha")
    adapter(leaf, _ok_record())
    seen = {}

    def build(v, s, c):
        seen["public"] = sorted(n for n in dir(c) if not n.startswith("_"))
        with pytest.raises(TypeError):
            c.own(object(), closer="_private")
        with pytest.raises(TypeError):
            c.own(object(), closer=lambda: None)
        return []
    hook(leaf, build)
    assert _run() == 0
    assert seen["public"] == ["budget", "own"]


# ---------------------------------------------------------------------------
# Section D: fault injection and restoration (T2/T3/T4/T6)
# ---------------------------------------------------------------------------

def test_d_sigint_during_owned_cleanup_is_interrupted_and_every_owner_closes(heads, leaf, capsys):
    make_store("alpha")
    log = []
    adapter(leaf, _ok_record())

    def build(v, s, c):
        c.own(Owned("outer", log))
        c.own(Owned("inner", log, during_close=lambda o: c.budget.cancel.mark()))
        return [Emit("done", log)]
    hook(leaf, build)
    assert _run() == INTERRUPTED
    assert log == [("emit", "done"), ("close", "inner"), ("close", "outer")]


def test_d_primary_error_survives_a_later_owner_close_failure(heads, leaf, capsys):
    make_store("alpha")
    log = []
    adapter(leaf, _ok_record())

    def build(v, s, c):
        c.own(Owned("bad", log, fail=True))
        raise errors.KliError("STALE_BINDING", errors.Category.CONFLICT, "the command's inputs changed; retry")
    hook(leaf, build)
    assert _run() == CONFLICT
    _, err = capsys.readouterr()
    assert "STALE_BINDING" in err and "CLEANUP_FAILED" in err


@pytest.mark.parametrize("fault", ["close", "unreadable"])
def test_d_classification_probe_failures_stop_before_the_hook_and_lease(heads, leaf, capsys, monkeypatch, fault):
    make_store("alpha")
    calls = []
    monkeypatch.setattr(kli, "acquire_lease", lambda *a, **k: calls.append(a))

    def broken(name, base=""):
        if fault == "close":
            raise storage.CloseFailed([("ks", OSError("close"))])
        raise storage.StoreUnsupported("migration-needed")
    monkeypatch.setattr(storage, "read_aeid", broken)
    adapter(leaf, _ok_record())
    hook(leaf, lambda v, s, c: [])
    assert _run() == {"close": INTERNAL, "unreadable": CONFLICT}[fault]
    _, err = capsys.readouterr()
    assert ("CLEANUP_FAILED" if fault == "close" else "KEYSTORE_UNREADABLE") in err
    assert leaf.seen["hook"] == [] and calls == []


def test_d_lease_release_failure_is_part_of_the_decided_result(heads, leaf, capsys, monkeypatch):
    make_store("alpha")
    real = kli.acquire_lease
    order = []

    def leaky(profile, **kw):
        lease = real(profile, **kw)
        inner = lease.release

        def release():
            order.append("release")
            inner()
            return ("deadbeef",)
        lease.release = release
        return lease
    monkeypatch.setattr(kli, "acquire_lease", leaky)
    log = []
    adapter(leaf, _ok_record())
    hook(leaf, lambda v, s, c: (c.own(Owned("o", log, during_close=lambda o: order.append("owner"))), [])[1])
    assert _run() == INTERNAL
    _, err = capsys.readouterr()
    assert "CLEANUP_FAILED" in err and order == ["owner", "release"]


def test_d_doer_entry_failure_closes_owned_resources_and_releases(heads, leaf, capsys):
    make_store("alpha")
    log = []

    class BadEnter(doing.Doer):
        def enter(self, **kwa):
            raise RuntimeError("enter failed")
    adapter(leaf, _ok_record())
    hook(leaf, lambda v, s, c: (c.own(Owned("o", log)), [BadEnter()])[1])
    assert _run() == INTERNAL
    assert log == [("close", "o")]
    prof = leaf.seen["record"].profile
    lease = slocking.Lease(prof.lock_root, prof.claims)
    lease.acquire(deadline=time.monotonic(), once=True)
    lease.release()


def test_d_hook_prompt_under_non_interactive_is_refused_without_reading(heads, leaf, capsys, monkeypatch):
    make_store("alpha")
    adapter(leaf, _ok_record())

    def asks(d):
        input("passcode? ")
    hook(leaf, lambda v, s, c: [Emit("never", [], cycles=2, during=asks)])
    code = _run("--non-interactive")
    assert code == INPUT
    out, err = capsys.readouterr()
    assert "never" not in out and "passcode?" not in out


def test_d_input_binding_and_signal_handler_are_restored_after_delegation(heads, leaf, capsys):
    import signal
    make_store("alpha")
    before_input, before_handler = builtins.input, signal.getsignal(signal.SIGINT)
    adapter(leaf, _ok_record())
    hook(leaf, lambda v, s, c: [])
    assert _run() == 0
    assert builtins.input is before_input and signal.getsignal(signal.SIGINT) is before_handler
    assert leaf.seen["hook"][0]["input"] is not before_input


def test_d_secrets_are_cleared_on_every_return(heads, leaf, capsys):
    outcomes = []
    for setup, passcode in (("missing", PASSCODE), ("encrypted", PASSCODE)):
        if setup == "encrypted":
            make_store("alpha", bran=PASSCODE)
        adapter(leaf, _ok_record(passcode=passcode, codes=CODE_SENTINEL))
        hook(leaf, lambda v, s, c: [])
        outcomes.append((_run(), leaf.seen["record"].secrets.slots()))
    assert outcomes == [(NOT_FOUND, ()), (0, ())]
