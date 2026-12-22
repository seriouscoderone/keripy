# -*- encoding: utf-8 -*-
"""
W-7 / P3 criteria 6-9 and ADR-004: pure public plans, keystore_ref and
confirmation tokens, proved against real throwaway LMDB stores with
before/after snapshots. Nothing here mutates a Keeper, Baser or Reger.
"""
import hashlib
import io
import json
import os
import stat

import pytest

from keri.app import configing, habbing, keeping
from keri.core import Salter
from keri.db import basing
from keri.vdr import eventing as veventing
from keri.cli.common import catalog as cat
from keri.cli.common import dryrun, errors
from keri.cli.common.outputting import Renderer, OutputMode
from keri.cli.services import planning, storage
from keri.cli.services.types import AccessProfile, Operation

SALT = Salter(raw=b"0123456789abcdef").qb64
BRAN = "0123456789abcdefghijk"           # a 21-char test passcode; never printed by the code under test
STORES = (keeping.Keeper, basing.Baser, veventing.Reger)


@pytest.fixture
def roots(tmp_path, monkeypatch):
    for key in ("KLI_KEYSTORE_NAME", "KLI_KEYSTORE_BASE", "KLI_KEYSTORE_PASSCODE"):
        monkeypatch.delenv(key, raising=False)
    for klas in STORES:
        monkeypatch.setattr(klas, "HeadDirPath", str(tmp_path / "primary"))
        monkeypatch.setattr(klas, "AltHeadDirPath", str(tmp_path / "alt"))
    # W-71 (the W-68 pattern, INC-2026-12-21-HOME-DB-MAIN): Habery also writes
    # its Configer file (cf/<name>.json); keep it under tmp_path too, never the
    # real ~/.keri/cf or /usr/local/var/keri/cf.
    monkeypatch.setattr(configing.Configer, "HeadDirPath", str(tmp_path / "primary"))
    monkeypatch.setattr(configing.Configer, "AltHeadDirPath", str(tmp_path / "alt"))
    return tmp_path


def _under(path, root):
    """True when path is root or lies inside it, after resolving symlinks."""
    path, root = os.path.realpath(path), os.path.realpath(root)
    return path == root or path.startswith(root + os.sep)


def _tree(root):
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        for name in sorted(dirnames) + sorted(filenames):
            full = os.path.join(dirpath, name)
            st = os.lstat(full)
            out.append((os.path.relpath(full, root), stat.S_IFMT(st.st_mode)))
    return sorted(out)


def _data_mdb_digests(root):
    """sha256 of every data.mdb under root (lock.mdb is reported separately)."""
    out = {}
    for dirpath, _, filenames in os.walk(root):
        if "data.mdb" in filenames:
            with open(os.path.join(dirpath, "data.mdb"), "rb") as f:
                out[os.path.relpath(dirpath, root)] = hashlib.sha256(f.read()).hexdigest()
    return out


def _make(name, bran=None, aids=("a",)):
    hby = habbing.Habery(name=name, temp=False, salt=SALT, bran=bran)
    # W-71: every store of this Habery, its config file included, lies under the
    # roots fixture's tmp_path (the parent of the patched primary head)
    root = os.path.dirname(keeping.Keeper.HeadDirPath)
    for path in (hby.ks.path, hby.db.path, hby.cf.path):
        assert _under(path, root)
    pres = []
    for aid in aids:
        pres.append(hby.makeHab(name=aid).pre)
    aeid = hby.mgr.aeid
    nxt_pubs = [p for pre in pres for p in hby.ks.sits.get(keys=pre).nxt.pubs]
    hby.close(clear=False)
    return pres, aeid, nxt_pubs


def _request(name, targets=(), **params):
    return planning.PlanRequest(operation="keystore.inspect", name=name, base="", targets=tuple(targets),
                                parameters=params, planned_effects=("read",))


def _canon(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


# ---------------------------------------------------------------------------
# Section V: public test vectors (formulae recorded in evidence)
# ---------------------------------------------------------------------------

def test_v_keystore_ref_formula_and_vectors():
    paths = {"ks": "/x/keri/ks/n", "db": "/x/keri/db/n", "reg": None}
    for state, aeid in (("absent", None), ("unencrypted", None), ("encrypted", "BAeidPublicVerificationKeyQb64")):
        pre = {"state": state, "aeid": aeid, "paths": paths}
        expected = hashlib.sha256(b"kli-keystore-ref-v1" + b"\x00" + _canon(pre)).hexdigest()
        assert planning.keystore_ref(state=state, aeid=aeid, paths=paths) == expected
    # distinct states never collide, and the two aeid-less states differ
    refs = {planning.keystore_ref(state=s, aeid=None, paths=paths) for s in ("absent", "unencrypted")}
    assert len(refs) == 2


def test_v_keystore_ref_rejects_inconsistent_inputs():
    paths = {"ks": "/x", "db": "/y", "reg": None}
    with pytest.raises(ValueError):
        planning.keystore_ref(state="absent", aeid="B...", paths=paths)       # absent must carry null aeid
    with pytest.raises(ValueError):
        planning.keystore_ref(state="encrypted", aeid=None, paths=paths)     # encrypted needs an aeid
    with pytest.raises(ValueError):
        planning.keystore_ref(state="encrypted", aeid="", paths=paths)
    with pytest.raises(ValueError):
        planning.keystore_ref(state="unencrypted", aeid=None, paths={"ks": "/x"})   # all three roles required
    with pytest.raises(ValueError):
        planning.keystore_ref(state="weird", aeid=None, paths=paths)


def test_v_confirmation_token_formula_vector():
    plan = {"plan_version": "1", "operation": "keystore.inspect", "keystore_ref": "0" * 64, "targets": [],
            "anchors": [], "parameters": {"b": 1, "a": [1, 2]}, "planned_effects": ["read"],
            "prediction": {"precision": "intent-only", "event_said": None, "next_key_digests": None, "reason": "r"},
            "checks": {"performed": [], "deferred": []}}
    expected = "v1." + hashlib.sha256(b"kli-confirm-v1" + b"\x00" + _canon(plan)).hexdigest()
    assert planning.confirmation_token(plan) == expected
    reordered = json.loads(json.dumps(plan))
    reordered["parameters"] = {"a": [1, 2], "b": 1}
    assert planning.confirmation_token(reordered) == expected          # key order is irrelevant
    assert planning.token_matches(expected, expected) and not planning.token_matches(expected, "v1." + "f" * 64)
    assert not planning.token_matches(expected, expected[:-1])


# ---------------------------------------------------------------------------
# Section P: planning against real stores
# ---------------------------------------------------------------------------

def test_p_absent_store_plans_without_creating_anything(roots):
    before = _tree(roots)
    with storage.ReadSession() as session:
        plan = planning.plan(planning.keeper_operation(_request("ghost", targets=("EAAA",))), session=session)
    assert _tree(roots) == before and not os.path.exists(roots / "primary")
    d = plan.to_dict()
    sp = storage.resolve_store_path(keeping.Keeper, name="ghost", base="")
    assert d["keystore_ref"] == planning.keystore_ref(
        state="absent", aeid=None,
        paths={"ks": sp.path, "db": storage.resolve_store_path(basing.Baser, name="ghost", base="").path,
               "reg": storage.resolve_store_path(veventing.Reger, name="ghost", base="").path})
    assert d["anchors"] == [{"store": "keeper", "aid": "EAAA", "sn": None, "said": None,
                             "public_state_digest": None, "exists": False}]
    assert d["prediction"]["precision"] == "intent-only" and d["prediction"]["event_said"] is None
    assert "keystore-absent" in d["checks"]["performed"]


def test_p_unencrypted_keeper_anchor_is_readonly_and_reveals_no_secret(roots):
    pres, aeid, nxt_pubs = _make("alpha", aids=("a", "b"))
    assert aeid == ""
    before_tree, before_data = _tree(roots), _data_mdb_digests(roots)
    with storage.ReadSession() as session:
        ident = planning.keystore_identity("alpha", "", session=session)
        assert ident["keeper"].readonly is True and ident["state"] == "unencrypted"
    with storage.ReadSession() as session:
        plan = planning.plan(planning.keeper_operation(_request("alpha", targets=tuple(reversed(pres)))), session=session)
    assert _tree(roots) == before_tree, "no file created or removed"
    assert _data_mdb_digests(roots) == before_data, "data.mdb bytes unchanged (lock.mdb reader slots excluded)"
    d = plan.to_dict()
    text = json.dumps(d)
    assert d["targets"] == sorted(pres), "targets are sorted public AIDs, not alias order"
    assert [a["aid"] for a in d["anchors"]] == sorted(pres) and all(a["exists"] for a in d["anchors"])
    assert all(a["public_state_digest"] and len(a["public_state_digest"]) == 64 for a in d["anchors"])
    for pub in nxt_pubs:
        assert pub not in text, "stored unrevealed next public keys never enter a plan"
    assert SALT not in text and "salt" not in text.lower().replace("salty", "")
    ref_pre = planning.keystore_identity("alpha", "", session=None)   # pure recomputation helper is not required
    assert d["keystore_ref"] == planning.keystore_ref(state="unencrypted", aeid=None, paths=ref_pre["paths"])


def test_p_encrypted_keeper_binds_the_public_aeid_not_the_passcode(roots):
    pres, aeid, _ = _make("beta", bran=BRAN)
    assert aeid and aeid != ""
    with storage.ReadSession() as session:
        plan = planning.plan(planning.keeper_operation(_request("beta", targets=tuple(pres))), session=session)
    d = plan.to_dict()
    ident = planning.keystore_identity("beta", "", session=None)
    assert d["keystore_ref"] == planning.keystore_ref(state="encrypted", aeid=aeid, paths=ident["paths"])
    assert BRAN not in json.dumps(d) and aeid not in json.dumps(d), "aeid is bound inside the digest, not echoed"


def test_p_anchor_digest_changes_with_public_key_state_only(roots):
    pres, _, _ = _make("gamma")
    with storage.ReadSession() as session:
        first = planning.plan(planning.keeper_operation(_request("gamma", targets=tuple(pres))), session=session).to_dict()
    hby = habbing.Habery(name="gamma", temp=False, salt=SALT)
    hby.habByName("a").rotate()
    hby.close(clear=False)
    with storage.ReadSession() as session:
        second = planning.plan(planning.keeper_operation(_request("gamma", targets=tuple(pres))), session=session).to_dict()
    assert first["anchors"][0]["public_state_digest"] != second["anchors"][0]["public_state_digest"]
    assert planning.confirmation_token(first) != planning.confirmation_token(second), "stale state means stale token"
    assert first["keystore_ref"] == second["keystore_ref"], "identity does not change with rotation"


def test_p_existing_store_without_aeid_marker_is_preview_unsupported_not_absent(roots):
    ks = keeping.Keeper(name="delta", temp=False, reopen=True)      # raw store, no Manager, no gbls.aeid row
    ks.close(clear=False)
    assert storage.read_aeid("delta") is None
    with storage.ReadSession() as session, pytest.raises(planning.PreviewUnsupported) as ei:
        planning.plan(planning.keeper_operation(_request("delta")), session=session)
    assert ei.value.reason == "keystore-marker-missing"


def test_p_operation_without_planner_is_preview_unsupported(roots):
    op = Operation(request=_request("alpha"), access=AccessProfile(), factory=lambda scope: None, finish=lambda: True)
    with storage.ReadSession() as session, pytest.raises(planning.PreviewUnsupported) as ei:
        planning.plan(op, session=session)
    assert ei.value.reason == "no-planner"


def test_p_plan_never_calls_the_execution_factory(roots):
    _make("eps")
    calls = []
    op = planning.keeper_operation(_request("eps"), factory=lambda scope: calls.append(scope))
    with storage.ReadSession() as session:
        planning.plan(op, session=session)
    assert calls == []


def test_p_preview_validates_against_the_frozen_schema(roots):
    pres, _, _ = _make("zeta")
    with storage.ReadSession() as session:
        plan = planning.plan(planning.keeper_operation(_request("zeta", targets=tuple(pres), count=1)), session=session)
    preview = planning.preview(plan, aliases=((pres[0], "a"),))
    cat.validate_against("urn:keri:kli:preview:1", preview)
    assert preview["confirm_token"] == planning.confirmation_token(preview["plan"])
    assert preview["display"]["aliases"] == [{"aid": pres[0], "alias": "a"}]
    # display never alters the token
    assert planning.preview(plan, aliases=())["confirm_token"] == preview["confirm_token"]


# ---------------------------------------------------------------------------
# Section C: confirmation adapter (ADR-004 §4)
# ---------------------------------------------------------------------------

def _renderer(mode="json"):
    out, err = io.StringIO(), io.StringIO()
    return Renderer(OutputMode(mode), "kli example", stdout=out, stderr=err), out, err


@pytest.mark.parametrize("kwargs", [
    dict(dry_run=True, confirm_token="v1." + "0" * 64),
    dict(dry_run=True, yes=True),
    dict(yes=True, confirm_token="v1." + "0" * 64),
])
def test_c_confirmation_flags_are_mutually_exclusive(kwargs):
    with pytest.raises(errors.KliError) as ei:
        dryrun.ConfirmFlags(**kwargs).check()
    assert ei.value.code == "INVALID_ARGUMENT" and ei.value.exit_code == 2


def test_c_dry_run_renders_preview_and_exits_10(roots):
    pres, _, _ = _make("eta")
    renderer, out, _ = _renderer()
    with storage.ReadSession() as session:
        rc = dryrun.render_preview(renderer, planning.keeper_operation(_request("eta", targets=tuple(pres))),
                                   session=session, aliases=((pres[0], "a"),))
    assert rc == 10
    env = json.loads(out.getvalue())
    assert env["ok"] is True and env["meta"]["dry_run"] is True and env["meta"]["exit_code"] == 10
    cat.validate_against("urn:keri:kli:preview:1", env["data"])


def test_c_dry_run_human_prints_plan_and_token(roots):
    pres, _, _ = _make("theta")
    renderer, out, _ = _renderer("human")
    with storage.ReadSession() as session:
        rc = dryrun.render_preview(renderer, planning.keeper_operation(_request("theta", targets=tuple(pres))),
                                   session=session)
    assert rc == 10 and "confirm_token" in out.getvalue() and "v1." in out.getvalue()


def test_c_missing_preview_hook_is_usage_2(roots):
    renderer, out, _ = _renderer()
    op = Operation(request=_request("alpha"), access=AccessProfile(), factory=lambda s: None, finish=lambda: True)
    with storage.ReadSession() as session:
        rc = dryrun.render_preview(renderer, op, session=session)
    assert rc == 2 and json.loads(out.getvalue())["error"]["code"] == "PREVIEW_UNSUPPORTED"


def test_c_non_interactive_without_approval_fails_8_before_any_write(roots):
    plan = {"plan_version": "1"}
    with pytest.raises(errors.KliError) as ei:
        dryrun.require_approval(dryrun.ConfirmFlags(), plan, interactive=False)
    assert ei.value.exit_code == 8 and ei.value.code == "CONFIRMATION_REQUIRED"


def test_c_token_compare_accepts_fresh_and_rejects_stale():
    fresh = {"plan_version": "1", "x": 1}
    token = planning.confirmation_token(fresh)
    dryrun.require_approval(dryrun.ConfirmFlags(confirm_token=token), fresh, interactive=False)
    dryrun.require_approval(dryrun.ConfirmFlags(yes=True), fresh, interactive=False)
    with pytest.raises(errors.KliError) as ei:
        dryrun.require_approval(dryrun.ConfirmFlags(confirm_token=token), {"plan_version": "1", "x": 2}, interactive=False)
    assert ei.value.code == "STALE_CONFIRMATION" and ei.value.exit_code == 5
    assert token not in ei.value.message and token not in (ei.value.suggested_action or "")


def test_c_error_codes_have_public_templates():
    assert errors.public_message("PREVIEW_UNSUPPORTED") != errors.public_message("INTERNAL_ERROR")
    assert errors.public_message("STALE_CONFIRMATION") != errors.public_message("INTERNAL_ERROR")
    assert errors.usage_error("PREVIEW_UNSUPPORTED").exit_code == 2
