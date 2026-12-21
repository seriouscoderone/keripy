# -*- encoding: utf-8 -*-
"""
W-42 / P3-T2-ops: the typed escrow and notice operations
(keri.cli.services.operations), driven directly through the runtime.

Every store and lock root is under pytest's tmp_path: the shared ``scratch``
fixture patches the primary and alternate head of every reached store class
(Keeper, Baser, Reger, Configer, Noter) before first construction. Fixtures
are real LMDB stores with nonempty escrows and real signed notices.
"""
import inspect
import os
import re

import pytest

from keri.app import configing, habbing, notifying
from keri.cli.services import operations as ops
from keri.cli.services import runtime
from keri.cli.services.identifiers import KeystoreSelector
from keri.cli.services.planning import confirmation_token
from keri.cli.services.types import AccessMode, RunPolicy
from keri.core import Salter, signing
from keri.db import basing, subing
from keri.vdr import eventing as veventing
from tests.cli.services.test_identifiers_read import SALT, scratch   # noqa: F401  (fixture)

NAME = "w42"
MISSING_DIGEST = "E" + "M" * 43


def execute(operation):
    return runtime.execute(operation, policy=RunPolicy(timeout_s=30.0))


def run(builder, request, scratch):
    return execute(builder(request, credential=None, lock_root=scratch.lock_root))


def plain(value):
    """Frozen service data as plain JSON-like values."""
    if hasattr(value, "items"):
        return {k: plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [plain(v) for v in value]
    return value


def make(name=NAME, *, base="", notices=0, escrows=False, registry=False, missing=True):
    """A persistent keystore with one identifier; optionally real escrow rows
    (the escrowed digests are real accepted events, plus one missing body)
    and ``notices`` signed notices. Returns the identifier prefix."""
    hby = habbing.Habery(name=name, base=base, temp=False, salt=SALT, free=True)
    try:
        hab = hby.makeHab(name="a1")
        pre, said = hab.pre, hab.kever.serder.said
        if escrows:
            hby.db.ooes.add(keys=pre, on=1, val=said)
            hby.db.pwes.add(keys=pre, on=2, val=said)
            if missing:
                hby.db.pwes.add(keys=pre, on=5, val=MISSING_DIGEST)   # its event body is not stored
            hby.db.pses.add(keys=pre, on=3, val=said)
            hby.db.pdes.add(keys=pre, on=4, val=said)
            hby.db.ldes.add(keys=pre, on=0, val=said)
        if registry:
            from keri.core import Diger, Number
            reger = veventing.Reger(name=name, base=base, db=hby.db, temp=False)
            try:
                reger.tpwe.add(keys=(pre, Number(num=7).qb64),
                               val=(hab.kever.prefixer, Number(num=7), Diger(ser=b"w42")))
                from keri.core import Dater
                reger.mre.pin(keys=(MISSING_DIGEST,), val=Dater())        # credential body absent
            finally:
                reger.close()
        if notices:
            notifier = notifying.Notifier(hby=hby)
            try:
                for i in range(notices):
                    assert notifier.add(dict(r=f"/w42/{i}", n=i))
            finally:
                notifier.noter.close()
        return pre
    finally:
        hby.close()


def sel(name=NAME, base=""):
    return KeystoreSelector(name=name, base=base)


def noter(name=NAME, base=""):
    return notifying.Noter(name=name, base=base, temp=False, reopen=True)


def rids(name=NAME, base=""):
    n = noter(name, base)
    try:
        return [note.rid for note, _ in n.getNotes(start=0, end=-1)]
    finally:
        n.close()


def tamper(rid, *, foreign=False, name=NAME):
    """Change a stored notice body without re-signing it, or replace its
    signature with one by an unrelated signer."""
    n = noter(name)
    try:
        note, cig = n.get(rid)
        if foreign:
            signer = Salter(raw=b"fedcba9876543210").signer(transferable=False, temp=True)
            n.ncigs.pin(keys=(rid,), val=signer.sign(note.raw))
        else:
            pad = note.pad
            pad["a"] = dict(pad["a"], forged=True)
            n.notes.pin(keys=(note.datetime, rid), val=notifying.Notice(pad=pad))
        return n.get(rid)[0].raw
    finally:
        n.close()


# ---------------------------------------------------------------------------
# escrow list (criterion 3)
# ---------------------------------------------------------------------------

def test_escrow_list_reads_nonempty_ordinal_escrows_with_their_events(scratch):
    pre = make(escrows=True)
    out = run(ops.escrow_list_operation, ops.EscrowListRequest(keystore=sel()), scratch)
    assert out.failure is None
    escrows = plain(out.value["escrows"])
    for selector in ("out-of-order-events", "partially-signed-events", "partially-delegated-events",
                     "likely-duplicitous-events"):
        assert [e["ked"]["i"] for e in escrows[selector]] == [pre], selector
    # the loadable pwes row is listed; the missing body is counted and warned, not silently lost
    assert [e["ked"]["i"] for e in escrows["partially-witnessed-events"]] == [pre]
    assert plain(out.value["unreadable"]) == {"partially-witnessed-events": 1}
    assert [w["code"] for w in out.public_warnings] == ["ESCROW_ENTRY_UNREADABLE"]
    assert list(escrows) == list(ops.ESCROW_SELECTORS)


def test_escrow_list_ordinal_rows_are_keys_tuple_on_value(scratch):
    pre = make(escrows=True)
    db = basing.Baser(name=NAME, temp=False, reopen=True)
    try:
        rows = list(db.ooes.getAllItemIter(keys=b""))
    finally:
        db.close()
    assert rows and rows[0][0] == (pre,) and rows[0][1] == 1     # the shape the legacy loop mis-unpacked


def test_escrow_list_one_selector_and_unknown_selector(scratch):
    make(escrows=True)
    out = run(ops.escrow_list_operation, ops.EscrowListRequest(keystore=sel(), escrow="partially-signed-events"),
              scratch)
    assert list(out.value["escrows"]) == ["partially-signed-events"] and out.value["registry"] == "not-read"
    with pytest.raises(ValueError):
        ops.EscrowListRequest(keystore=sel(), escrow="no-such-escrow")


def test_escrow_list_is_readonly_and_never_creates_the_registry(scratch):
    make(escrows=True)
    before = scratch.snapshot(NAME)
    out = run(ops.escrow_list_operation, ops.EscrowListRequest(keystore=sel()), scratch)
    assert out.failure is None and out.value["registry"] == "absent"
    assert scratch.snapshot(NAME) == before
    for head in (scratch.primary, scratch.alt):
        assert not os.path.exists(os.path.join(head, "keri", "reg"))
        assert not os.path.exists(os.path.join(head, ".keri", "reg"))


def test_escrow_list_registry_rows_and_missing_credential_body(scratch):
    pre = make(registry=True)
    out = run(ops.escrow_list_operation, ops.EscrowListRequest(keystore=sel()), scratch)
    escrows = plain(out.value["escrows"])
    assert out.value["registry"] == "present"
    assert [(r["registry"], r["prefix"], r["sn"]) for r in escrows["tel-partial-witness-escrow"]] == [(pre, pre, 7)]
    assert escrows["missing-registry-escrow"] == []
    assert plain(out.value["unreadable"]) == {"missing-registry-escrow": 1}


def test_escrow_list_missing_keystore_is_not_found(scratch):
    out = run(ops.escrow_list_operation, ops.EscrowListRequest(keystore=sel("absent")), scratch)
    assert out.failure.code == "KEYSTORE_NOT_FOUND" and out.failure.kind == "missing_resource"
    assert not os.path.exists(os.path.join(scratch.primary, "keri", "db", "absent"))


def test_escrow_list_claims_are_shared_reads(scratch):
    op = ops.escrow_list_operation(ops.EscrowListRequest(keystore=sel()), lock_root=scratch.lock_root)
    assert {c.kind for c in op.access.claims} == {"ks", "db", "reg"}
    assert all(c.mode is AccessMode.READ for c in op.access.claims)


# ---------------------------------------------------------------------------
# escrow clear (criterion 4, P3-D2=A)
# ---------------------------------------------------------------------------

def test_clear_collection_set_is_exactly_baser_clear_escrows():
    source = inspect.getsource(basing.Baser.clearEscrows)
    listed = re.findall(r"self\.(\w+)", source[source.index("["):source.index("]")])
    assert set(listed) == set(ops.CLEAR_COLLECTIONS) and len(ops.CLEAR_COLLECTIONS) == len(set(listed))
    assert [n for n in dict.fromkeys(listed)] == list(ops.CLEAR_COLLECTIONS)      # same order, qnfs once


def test_clear_plan_is_readonly_and_binds_the_stored_rows(scratch):
    make(escrows=True)
    before = scratch.snapshot(NAME)
    out = run(ops.escrow_clear_operation, ops.EscrowClearRequest(keystore=sel()), scratch)
    assert out.failure is None and scratch.snapshot(NAME) == before
    plan = plain(out.value)
    params = plan["parameters"]
    assert params["scope"] == "baser-only" and params["collections"] == list(ops.CLEAR_COLLECTIONS)
    assert params["counts"]["pwes"] == 2 and params["counts"]["ooes"] == 1 and params["total"] == 6
    assert params["registry"] == "not-read" and params["risk"] == "ESCROW_CLEAR_TEL_PENDING_RISK"
    assert [w["code"] for w in out.public_warnings] == ["ESCROW_CLEAR_TEL_PENDING_RISK"]
    again = run(ops.escrow_clear_operation, ops.EscrowClearRequest(keystore=sel()), scratch)
    assert confirmation_token(plain(again.value)) == confirmation_token(plan)


def test_clear_with_token_clears_only_the_baser_escrows(scratch):
    pre = make(escrows=True, registry=True)
    plan = plain(run(ops.escrow_clear_operation, ops.EscrowClearRequest(keystore=sel()), scratch).value)
    out = run(ops.escrow_clear_operation,
              ops.EscrowClearRequest(keystore=sel(), approval="token", token=confirmation_token(plan)), scratch)
    assert out.failure is None and out.observation.local == "changed"
    assert out.value["total"] == 6 and [c["collection"] for c in out.value["cleared"]] == list(ops.CLEAR_COLLECTIONS)
    db = basing.Baser(name=NAME, temp=False, reopen=True)
    try:
        assert all(getattr(db, n).cntAll() == 0 for n in ops.CLEAR_COLLECTIONS)
        assert db.kevers[pre].sn == 0 and db.evts.cntAll() >= 1       # accepted history is untouched
        assert db.habs.get(keys="a1") is not None or db.names.get(keys=("", "a1")) is not None
    finally:
        db.close()
    reger = veventing.Reger(name=NAME, temp=False, reopen=True)
    try:
        assert reger.tpwe.cntAll() == 1 and reger.mre.cntAll() == 1   # no Reger/TEL change
    finally:
        reger.close()


def test_clear_stale_token_clears_nothing(scratch):
    pre = make(escrows=True)
    plan = plain(run(ops.escrow_clear_operation, ops.EscrowClearRequest(keystore=sel()), scratch).value)
    db = basing.Baser(name=NAME, temp=False, reopen=True)
    try:
        db.ooes.add(keys=pre, on=9, val=MISSING_DIGEST)
    finally:
        db.close()
    out = run(ops.escrow_clear_operation,
              ops.EscrowClearRequest(keystore=sel(), approval="token", token=confirmation_token(plan)), scratch)
    assert out.failure.code == "STALE_CONFIRMATION" and out.observation.local == "unchanged"
    db = basing.Baser(name=NAME, temp=False, reopen=True)
    try:
        assert db.ooes.cntAll() == 2 and db.pwes.cntAll() == 2
    finally:
        db.close()


def test_clear_failure_part_way_reports_what_was_cleared(scratch, monkeypatch):
    make(escrows=True)

    def broken(self):
        raise RuntimeError("injected trim failure")
    with monkeypatch.context() as m:          # never undo(): that would also drop the scratch heads
        m.setattr(subing.OnIoSetSuber, "trim", broken)              # uwes (a subclass), the 7th collection
        out = run(ops.escrow_clear_operation, ops.EscrowClearRequest(keystore=sel(), approval="yes"), scratch)
    assert out.failure.code == "ESCROW_CLEAR_INCOMPLETE" and out.observation.local == "changed"
    partial = [w for w in out.public_warnings if w["code"] == "ESCROW_CLEAR_PARTIAL"][0]["message"]
    assert "ooes" in partial and "failed at: uwes" in partial and "injected" not in partial
    db = basing.Baser(name=NAME, temp=False, reopen=True)
    try:
        assert db.ooes.cntAll() == 0 and db.pwes.cntAll() == 0      # cleared before the failure
        assert db.ldes.cntAll() == 1                                 # after it: not cleared, not rolled back
    finally:
        db.close()


def test_clear_refuses_a_store_a_writable_open_would_repair(scratch):
    from keri.recording import HabitatRecord
    make(escrows=True)
    db = basing.Baser(name=NAME, temp=False, reopen=True)
    try:
        db.habs.put(keys="orphan", val=HabitatRecord(hid="E" + "O" * 43))   # no key state: reload deletes it
    finally:
        db.close()
    before = scratch.snapshot(NAME)
    out = run(ops.escrow_clear_operation, ops.EscrowClearRequest(keystore=sel(), approval="yes"), scratch)
    assert out.failure.code == "KEYSTORE_UNREADABLE" and scratch.snapshot(NAME) == before


def test_clear_claims_keeper_and_baser_exclusively_and_not_the_registry(scratch):
    op = ops.escrow_clear_operation(ops.EscrowClearRequest(keystore=sel()), lock_root=scratch.lock_root)
    assert {c.kind for c in op.access.claims} == {"ks", "db"}
    assert all(c.mode is AccessMode.WRITE for c in op.access.claims)


# ---------------------------------------------------------------------------
# notices (criterion 5, P3-D4=A)
# ---------------------------------------------------------------------------

def test_notice_list_verifies_every_notice_beyond_the_first_page(scratch):
    make(notices=30)
    out = run(ops.notice_list_operation, ops.NoticeListRequest(keystore=sel()), scratch)
    assert out.failure is None and len(out.value["notices"]) == 30 and out.value["unverified"] == ()
    assert all("attrs" not in n for n in out.value["notices"])
    verbose = run(ops.notice_list_operation, ops.NoticeListRequest(keystore=sel(), verbose=True), scratch)
    assert plain(verbose.value["notices"][0]["attrs"])["r"].startswith("/w42/")


def test_notice_list_absent_store_is_empty_and_not_created(scratch):
    make()
    out = run(ops.notice_list_operation, ops.NoticeListRequest(keystore=sel()), scratch)
    assert out.failure is None and out.value["notices"] == () and out.value["store"] == "absent"
    for head, tail in ((scratch.primary, "keri"), (scratch.alt, ".keri")):
        assert not os.path.exists(os.path.join(head, tail, "not"))


@pytest.mark.parametrize("foreign", [False, True])
def test_notice_list_reports_unverified_notices_by_record_id_only(scratch, foreign):
    make(notices=3)
    bad = rids()[1]
    tamper(bad, foreign=foreign)
    out = run(ops.notice_list_operation, ops.NoticeListRequest(keystore=sel(), verbose=True), scratch)
    assert out.value["unverified"] == (bad,) and bad not in [n["rid"] for n in out.value["notices"]]
    assert len(out.value["notices"]) == 2 and [w["code"] for w in out.public_warnings] == ["NOTICE_UNVERIFIED"]


def test_remove_all_removes_the_complete_selection(scratch):
    make(notices=30)
    plan = plain(run(ops.notice_change_operation,
                     ops.NoticeChangeRequest(keystore=sel(), action="remove", all=True), scratch).value)
    assert plan["parameters"]["count"] == 30 and len(plan["parameters"]["rids"]) == 30
    out = run(ops.notice_change_operation,
              ops.NoticeChangeRequest(keystore=sel(), action="remove", all=True, approval="token",
                                      token=confirmation_token(plan)), scratch)
    assert out.failure is None and out.value["count"] == 30 and out.observation.local == "changed"
    assert rids() == []


@pytest.mark.parametrize("foreign", [False, True])
def test_invalid_notice_is_refused_before_any_removal_and_left_unchanged(scratch, foreign):
    make(notices=4)
    selected = rids()
    raw = tamper(selected[2], foreign=foreign)
    single = run(ops.notice_change_operation,
                 ops.NoticeChangeRequest(keystore=sel(), action="remove", rid=selected[2], approval="yes"), scratch)
    assert single.failure.code == "NOTICE_INVALID" and single.failure.kind == "verification"
    every = run(ops.notice_change_operation,
                ops.NoticeChangeRequest(keystore=sel(), action="remove", all=True, approval="yes"), scratch)
    assert every.failure.code == "NOTICE_INVALID" and every.observation.local == "unchanged"
    assert rids() == selected                                  # nothing removed, the invalid row kept as is
    n = noter()
    try:
        assert n.get(selected[2])[0].raw == raw
    finally:
        n.close()


def test_missing_and_incomplete_notices(scratch):
    make(notices=2)
    out = run(ops.notice_change_operation,
              ops.NoticeChangeRequest(keystore=sel(), action="remove", rid="0A" + "x" * 22, approval="yes"), scratch)
    assert out.failure.code == "NOTICE_NOT_FOUND" and out.failure.kind == "missing_resource"
    rid = rids()[0]
    n = noter()
    try:
        n.ncigs.rem(keys=(rid,))                                  # signature missing: incomplete record
    finally:
        n.close()
    out = run(ops.notice_change_operation,
              ops.NoticeChangeRequest(keystore=sel(), action="remove", rid=rid, approval="yes"), scratch)
    assert out.failure.code == "NOTICE_INVALID" and rid in rids()


def test_remove_token_is_stale_after_the_selection_changes(scratch):
    make(notices=3)
    plan = plain(run(ops.notice_change_operation,
                     ops.NoticeChangeRequest(keystore=sel(), action="remove", all=True), scratch).value)
    hby = habbing.Habery(name=NAME, temp=False, salt=SALT, free=True)
    try:
        notifier = notifying.Notifier(hby=hby)
        notifier.add(dict(r="/late"))
        notifier.noter.close()
    finally:
        hby.close()
    out = run(ops.notice_change_operation,
              ops.NoticeChangeRequest(keystore=sel(), action="remove", all=True, approval="token",
                                      token=confirmation_token(plan)), scratch)
    assert out.failure.code == "STALE_CONFIRMATION" and len(rids()) == 4


def test_remove_reports_partial_effects_and_does_not_retry(scratch, monkeypatch):
    make(notices=3)
    real = notifying.Noter.rem
    calls = []

    def flaky(self, rid):
        calls.append(rid)
        return real(self, rid) if len(calls) == 1 else False
    with monkeypatch.context() as m:          # never undo(): that would also drop the scratch heads
        m.setattr(notifying.Noter, "rem", flaky)
        out = run(ops.notice_change_operation,
                  ops.NoticeChangeRequest(keystore=sel(), action="remove", all=True, approval="yes"), scratch)
    assert out.failure.code == "NOTICE_CHANGE_INCOMPLETE" and out.observation.local == "changed"
    assert [w["code"] for w in out.public_warnings] == ["NOTICE_CHANGE_PARTIAL"] and len(calls) == 2
    assert len(rids()) == 2


def test_remove_claims_only_the_notice_store_exclusively(scratch):
    op = ops.notice_change_operation(ops.NoticeChangeRequest(keystore=sel(), action="remove", all=True),
                                     lock_root=scratch.lock_root)
    modes = {c.kind: c.mode for c in op.access.claims}
    assert modes == {"ks": AccessMode.READ, "db": AccessMode.READ, "not": AccessMode.WRITE}


def _config(name=NAME, base=""):
    from keri.cli.services import lifecycle
    return lifecycle.snapshot_config(lifecycle.select_config(name=name, base=base, head=None))


def test_mark_marks_unread_and_reports_already_read(scratch):
    make(notices=27)
    first = rids()[0]
    out = run(ops.notice_change_operation,
              ops.NoticeChangeRequest(keystore=sel(), action="mark", rid=first, approval="yes", config=_config()),
              scratch)
    assert out.failure is None and out.value["marked"] == (first,)
    out = run(ops.notice_change_operation,
              ops.NoticeChangeRequest(keystore=sel(), action="mark", all=True, approval="yes", config=_config()),
              scratch)
    assert out.value["already_read"] == (first,) and out.value["count"] == 26
    listed = run(ops.notice_list_operation, ops.NoticeListRequest(keystore=sel()), scratch)
    assert all(n["read"] for n in listed.value["notices"]) and len(listed.value["notices"]) == 27


def test_mark_refuses_a_missing_signator_without_creating_one(scratch):
    make(notices=1)
    db = basing.Baser(name=NAME, temp=False, reopen=True)
    try:
        db.hbys.rem(keys=habbing.SIGNER)
    finally:
        db.close()
    out = run(ops.notice_change_operation,
              ops.NoticeChangeRequest(keystore=sel(), action="mark", all=True, approval="yes", config=_config()),
              scratch)
    assert out.failure.code == "SIGNATOR_INVALID" and out.observation.local == "unchanged"
    db = basing.Baser(name=NAME, temp=False, reopen=True)
    try:
        assert db.hbys.get(keys=habbing.SIGNER) is None
    finally:
        db.close()


def test_mark_with_configuration_oobis_is_not_local(scratch):
    make(notices=1)
    cf = configing.Configer(name=NAME, base="", temp=False, reopen=True, clear=False)   # as Habery opens it
    try:
        cf.put({"dt": "2026-01-01T00:00:00.000000+00:00", "iurls": ["http://127.0.0.1:1/oobi"]})
    finally:
        cf.close()
    out = run(ops.notice_change_operation,
              ops.NoticeChangeRequest(keystore=sel(), action="mark", all=True, approval="yes", config=_config()),
              scratch)
    assert out.failure.code == "MODE_NOT_LOCAL" and out.failure.kind == "invalid_input"


def test_notice_plan_binds_public_state_only(scratch):
    make(notices=2)
    out = run(ops.notice_change_operation,
              ops.NoticeChangeRequest(keystore=sel(), action="remove", all=True), scratch)
    text = repr(plain(out.value))
    assert "/w42/" not in text and "\"n\"" not in text                # no notice body in the plan


def test_notice_plan_state_is_the_public_selection_only(scratch):
    """Criterion 6 / H10: the plan binds record id, datetime, read flag and
    stored signature; two bodies with the same public state bind equally."""
    make(notices=2)
    rid = rids()[0]
    n = noter()
    try:
        note, cig = n.get(rid)
    finally:
        n.close()
    other = notifying.Notice(pad=dict(note.pad, a=dict(note.pad["a"], forged=True)))
    assert other.raw != note.raw and other.rid == rid
    assert ops._note_state(note, cig) == ops._note_state(other, cig)
    assert set(ops._note_state(note, cig)) == {"rid", "datetime", "read", "signature"}


def test_body_changed_after_the_plan_fails_closed(scratch):
    make(notices=2)
    plan = plain(run(ops.notice_change_operation,
                     ops.NoticeChangeRequest(keystore=sel(), action="remove", all=True), scratch).value)
    before = rids()
    tamper(before[0])                       # same rid, datetime, read flag and signature; new body
    out = run(ops.notice_change_operation,
              ops.NoticeChangeRequest(keystore=sel(), action="remove", all=True, approval="token",
                                      token=confirmation_token(plan)), scratch)
    assert out.failure.code == "NOTICE_INVALID" and out.observation.local == "unchanged"
    assert rids() == before


def test_direct_services_write_nothing_to_the_process_streams(scratch, capfd):
    make(notices=2, escrows=True)
    capfd.readouterr()
    run(ops.escrow_list_operation, ops.EscrowListRequest(keystore=sel()), scratch)
    run(ops.notice_list_operation, ops.NoticeListRequest(keystore=sel(), verbose=True), scratch)
    run(ops.escrow_clear_operation, ops.EscrowClearRequest(keystore=sel()), scratch)
    run(ops.notice_change_operation, ops.NoticeChangeRequest(keystore=sel(), action="remove", all=True), scratch)
    assert capfd.readouterr() == ("", "")


def test_requests_validate_their_inputs():
    with pytest.raises(ValueError):
        ops.NoticeChangeRequest(keystore=sel(), action="remove")                     # no selection
    with pytest.raises(ValueError):
        ops.NoticeChangeRequest(keystore=sel(), action="remove", rid="x", all=True)  # both
    with pytest.raises(TypeError):
        ops.NoticeChangeRequest(keystore=sel(), action="mark", all=True)             # mark needs the config
    with pytest.raises(ValueError):
        ops.EscrowClearRequest(keystore=sel(), approval="token", token="")
    with pytest.raises(TypeError):
        ops.EscrowListRequest(keystore="w42")
