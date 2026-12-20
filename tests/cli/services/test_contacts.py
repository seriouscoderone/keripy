# -*- encoding: utf-8 -*-
"""
W-46 / P3-T2-ops Part B: the typed contact operations
(keri.cli.services.contacts), driven directly through the runtime.

Every store and lock root is under pytest's tmp_path through the shared
``scratch`` fixture. Fixtures are real LMDB keystores with signed contacts,
challenge exchanges and well-known authentications.
"""
import json
import os

import pytest

from keri.app import configing, habbing
from keri.app.organizing import Organizer
from keri.cli.services import contacts as svc
from keri.cli.services import runtime
from keri.cli.services.identifiers import KeystoreSelector
from keri.cli.services.planning import confirmation_token
from keri.cli.services.types import AccessMode, RunPolicy
from keri.core import Diger, exchange
from keri.db import basing
from keri.kering import Kinds, Version, Vrsn_2_0
from keri.recording import WellKnownAuthN
from tests.cli.services.test_identifiers_read import SALT, scratch   # noqa: F401  (fixture)

NAME = "w46"
JOE = "E" + "J" * 43
BOB = "E" + "B" * 43
SAL = "E" + "S" * 43
MISSING = Diger(ser=b"w46-missing-exn").qb64        # a real digest whose exn is never stored


def execute(operation):
    return runtime.execute(operation, policy=RunPolicy(timeout_s=30.0))


def run(builder, request, scratch):
    return execute(builder(request, credential=None, lock_root=scratch.lock_root))


def plain(value):
    if hasattr(value, "items"):
        return {k: plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [plain(v) for v in value]
    return value


def make(name=NAME, *, base="", contacts=None, challenge=False, wellknown=False, image=False, damaged_exn=None):
    """A persistent keystore with identifiers ``me`` and ``friend`` and the
    given signed contacts ({prefix: data}). ``friend`` is a contact only if
    listed. Returns (me, friend) prefixes."""
    hby = habbing.Habery(name=name, base=base, temp=False, salt=SALT, free=True)
    try:
        me = hby.makeHab(name="me")
        friend = hby.makeHab(name="friend")
        org = Organizer(hby=hby)
        for pre, data in (contacts or {}).items():
            org.update(pre.replace("FRIEND", friend.pre), data)
        if challenge:
            for words, vrsn in ((["able", "baker"], Version), (["charlie"], Vrsn_2_0)):     # v1 and v2 JSON
                exn = exchange(route="/challenge/response", attributes=dict(i=JOE, words=words),
                               sender=JOE, pvrsn=vrsn, gvrsn=vrsn, kind=Kinds.json)
                hby.db.exns.put(keys=(exn.said,), val=exn)
                hby.db.chas.add(keys=(JOE,), val=Diger(qb64=exn.said))
                hby.db.reps.add(keys=(JOE,), val=Diger(qb64=exn.said))
            hby.db.chas.add(keys=(BOB,), val=Diger(qb64=exn.said))       # accepted only: not listed
        if damaged_exn is not None:                                      # accepted and received, exn unreadable
            hby.db.chas.add(keys=(JOE,), val=Diger(qb64=MISSING))
            hby.db.reps.add(keys=(JOE,), val=Diger(qb64=MISSING))
            if damaged_exn == "corrupt":
                # a one-element key is the SAID itself; the stored bytes are truncated
                hby.db.setVal(db=hby.db.exns.sdb, key=MISSING.encode(), val=b'{"v":"KERI10JSON0000')
        if wellknown:
            hby.db.wkas.add(keys=(JOE,), val=WellKnownAuthN(url="http://127.0.0.1:1/.well-known/keri/oobi/x",
                                                             dt="2026-01-01T00:00:00.000000+00:00"))
        if image:
            import io
            org.setImg(JOE, "image/png", io.BytesIO(b"\x89PNG" * 10))
        return me.pre, friend.pre
    finally:
        hby.close()


def standard(**kwa):
    return make(contacts={JOE: dict(alias="joe", first="Joe"), BOB: dict(alias="bob", first="Bob"),
                          SAL: dict(alias="sally")}, **kwa)


def sel(name=NAME, base=""):
    return KeystoreSelector(name=name, base=base)


def stored(pre, name=NAME):
    """(raw json, signature qb64, index fields) of one contact, read directly."""
    db = basing.Baser(name=name, temp=False, reopen=True)
    try:
        raw = db.cons.get(keys=(pre,))
        cig = db.ccigs.get(keys=(pre,))
        fields = {f: v for (p, f), v in db.cfld.getTopItemIter() if p == pre}
        return raw, (cig.qb64 if cig else None), fields
    finally:
        db.close()


def tamper(pre, name=NAME, **change):
    db = basing.Baser(name=name, temp=False, reopen=True)
    try:
        data = json.loads(db.cons.get(keys=(pre,)))
        data.update(change)
        db.cons.pin(keys=(pre,), val=json.dumps(data).encode("utf-8"))     # not re-signed
    finally:
        db.close()


def _config(name=NAME, base=""):
    from keri.cli.services import lifecycle
    return lifecycle.snapshot_config(lifecycle.select_config(name=name, base=base, head=None))


# ---------------------------------------------------------------------------
# get / list / find
# ---------------------------------------------------------------------------

def test_get_by_aid_and_by_exact_alias_with_the_public_augmentation(scratch):
    standard(challenge=True, wellknown=True)
    out = run(svc.contact_get_operation, svc.ContactGetRequest(keystore=sel(), aid=JOE), scratch)
    assert out.failure is None
    contact = plain(out.value["contact"])
    assert contact["id"] == JOE and contact["first"] == "Joe" and contact["alias"] == "joe"
    assert sorted(c["words"] for c in contact["challenges"]) == [["able", "baker"], ["charlie"]]   # v1 and v2
    assert contact["wellKnowns"] == [{"url": "http://127.0.0.1:1/.well-known/keri/oobi/x",
                                      "dt": "2026-01-01T00:00:00.000000+00:00"}]
    assert out.public_warnings == ()
    by_alias = run(svc.contact_get_operation, svc.ContactGetRequest(keystore=sel(), alias="bob"), scratch)
    assert plain(by_alias.value["contact"])["id"] == BOB and plain(by_alias.value["contact"])["challenges"] == []


@pytest.mark.parametrize("damage", ["missing", "corrupt"])
def test_unreadable_challenge_exn_is_a_typed_failure_naming_only_the_said(scratch, damage):
    standard(challenge=True, damaged_exn=damage)
    for op, req in ((svc.contact_get_operation, svc.ContactGetRequest(keystore=sel(), aid=JOE)),
                    (svc.contact_list_operation, svc.ContactListRequest(keystore=sel()))):
        out = run(op, req, scratch)
        assert out.failure.code == "CHALLENGE_UNREADABLE" and out.failure.kind == "invalid_state"
        assert [w["code"] for w in out.public_warnings] == ["CHALLENGE_UNREADABLE"]
        text = repr(out)
        assert MISSING in text and "able" not in text and "KERI10JSON" not in text


def test_signed_projection_wins_over_a_divergent_index_and_an_injected_id(scratch):
    make(contacts={JOE: dict(alias="joe", id="E" + "Z" * 43)})       # a signed field named id
    db = basing.Baser(name=NAME, temp=False, reopen=True)
    try:
        db.cfld.pin(keys=(JOE, "alias"), val="mallory")                 # the index diverges; signature still valid
        db.cfld.pin(keys=(JOE, "id"), val="E" + "Y" * 43)
    finally:
        db.close()
    got = plain(run(svc.contact_get_operation, svc.ContactGetRequest(keystore=sel(), aid=JOE), scratch).value)
    assert got["contact"]["id"] == JOE and got["contact"]["alias"] == "joe"
    listed = plain(run(svc.contact_list_operation, svc.ContactListRequest(keystore=sel()), scratch).value)
    assert [(c["id"], c["alias"], c["verified"]) for c in listed["contacts"]] == [(JOE, "joe", True)]
    by_signed = run(svc.contact_get_operation, svc.ContactGetRequest(keystore=sel(), alias="joe"), scratch)
    assert plain(by_signed.value["contact"])["id"] == JOE                           # selection is on signed alias
    by_index = run(svc.contact_get_operation, svc.ContactGetRequest(keystore=sel(), alias="mallory"), scratch)
    assert by_index.failure.code == "CONTACT_NOT_FOUND"
    found = run(svc.contact_find_operation, svc.ContactFindRequest(keystore=sel(), value="mall"), scratch)
    assert found.value["contacts"] == ()                                               # regex rechecked on signed
    found = run(svc.contact_find_operation, svc.ContactFindRequest(keystore=sel(), value="jo"), scratch)
    assert [c["id"] for c in found.value["contacts"]] == [JOE]


@pytest.mark.parametrize("kwa,code,kind", [
    (dict(aid="E" + "N" * 43), "CONTACT_NOT_FOUND", "missing_resource"),
    (dict(alias="nobody"), "CONTACT_NOT_FOUND", "missing_resource"),
    (dict(alias="Joe"), "CONTACT_NOT_FOUND", "missing_resource"),     # exact and case-sensitive
    (dict(alias="sal"), "CONTACT_NOT_FOUND", "missing_resource"),     # no substring match for selection
])
def test_get_selection_misses(scratch, kwa, code, kind):
    standard()
    out = run(svc.contact_get_operation, svc.ContactGetRequest(keystore=sel(), **kwa), scratch)
    assert out.failure.code == code and out.failure.kind == kind


def test_get_ambiguous_alias_is_refused(scratch):
    make(contacts={JOE: dict(alias="twin"), BOB: dict(alias="twin")})
    out = run(svc.contact_get_operation, svc.ContactGetRequest(keystore=sel(), alias="twin"), scratch)
    assert out.failure.code == "CONTACT_ALIAS_AMBIGUOUS" and out.failure.kind == "invalid_input"


def test_get_tampered_contact_fails_verification(scratch):
    standard()
    tamper(JOE, first="Mallory")
    out = run(svc.contact_get_operation, svc.ContactGetRequest(keystore=sel(), aid=JOE), scratch)
    assert out.failure.code == "CONTACT_INVALID" and out.failure.kind == "verification"


def test_list_projects_signed_records_and_lists_invalid_ones_by_aid_only(scratch):
    standard(challenge=True)
    tamper(BOB, first="Mallory")                       # the signed record no longer verifies
    out = run(svc.contact_list_operation, svc.ContactListRequest(keystore=sel()), scratch)
    assert out.failure is None
    rows = {r["id"]: plain(r) for r in out.value["contacts"]}
    assert set(rows) == {JOE, BOB, SAL}
    assert rows[BOB] == {"id": BOB, "verified": False}                      # no index value presented
    assert rows[JOE]["verified"] is True and rows[JOE]["first"] == "Joe"
    assert sorted(c["words"] for c in rows[JOE]["challenges"]) == [["able", "baker"], ["charlie"]]
    assert rows[SAL]["wellKnowns"] == [] and rows[SAL]["challenges"] == []
    assert [w["code"] for w in out.public_warnings] == ["CONTACT_UNVERIFIED"]


def test_list_empty_and_readonly(scratch):
    make()
    before = scratch.snapshot(NAME)
    out = run(svc.contact_list_operation, svc.ContactListRequest(keystore=sel()), scratch)
    assert out.failure is None and out.value["contacts"] == () and out.public_warnings == ()
    assert scratch.snapshot(NAME) == before


def test_find_keeps_the_legacy_case_insensitive_regex(scratch):
    standard()
    out = run(svc.contact_find_operation, svc.ContactFindRequest(keystore=sel(), value="SAL"), scratch)
    assert [c["id"] for c in out.value["contacts"]] == [SAL]
    out = run(svc.contact_find_operation, svc.ContactFindRequest(keystore=sel(), value="^(j|b)"), scratch)
    assert sorted(c["id"] for c in out.value["contacts"]) == sorted([JOE, BOB])
    out = run(svc.contact_find_operation, svc.ContactFindRequest(keystore=sel(), field="first", value="bo"),
              scratch)
    assert [c["id"] for c in out.value["contacts"]] == [BOB] and "challenges" not in out.value["contacts"][0]
    out = run(svc.contact_find_operation, svc.ContactFindRequest(keystore=sel(), value="zzz"), scratch)
    assert out.failure is None and out.value["contacts"] == ()


def test_find_invalid_regex_and_unverified_matches(scratch):
    standard()
    out = run(svc.contact_find_operation, svc.ContactFindRequest(keystore=sel(), value="(unclosed"), scratch)
    assert out.failure.code == "PATTERN_INVALID" and out.failure.kind == "invalid_input"
    tamper(JOE, nick="j")                               # index unchanged; the signed bytes no longer verify
    out = run(svc.contact_find_operation, svc.ContactFindRequest(keystore=sel(), value="o"), scratch)
    assert [(c["id"], c["verified"]) for c in out.value["contacts"]] == [(BOB, True), (JOE, False)]   # index order
    assert plain(out.value["contacts"][1]) == {"id": JOE, "verified": False}
    assert [w["code"] for w in out.public_warnings] == ["CONTACT_UNVERIFIED"]


def test_find_passes_a_typed_refusal_through(scratch, monkeypatch):
    """Review note on 2f61735e: find's catch-all no longer turns a typed
    refusal into CONTACTS_UNREADABLE (get and list already re-raised)."""
    standard()

    def refusing(db, verfer, pre):
        raise svc._Refused("CONTACT_INVALID", argument="--value", resource_type="signature")
    monkeypatch.setattr(svc, "signed", refusing)
    out = run(svc.contact_find_operation, svc.ContactFindRequest(keystore=sel(), value="o"), scratch)
    assert out.failure.code == "CONTACT_INVALID"


def test_reads_never_initialize_a_missing_signator(scratch):
    standard()
    db = basing.Baser(name=NAME, temp=False, reopen=True)
    try:
        db.hbys.rem(keys=habbing.SIGNER)
    finally:
        db.close()
    before = scratch.snapshot(NAME)
    out = run(svc.contact_get_operation, svc.ContactGetRequest(keystore=sel(), aid=JOE), scratch)
    assert out.failure.code == "CONTACT_INVALID"           # no verifier: nothing is called verified
    listed = run(svc.contact_list_operation, svc.ContactListRequest(keystore=sel()), scratch)
    assert all(c["verified"] is False for c in listed.value["contacts"]) and len(listed.value["contacts"]) == 3
    assert scratch.snapshot(NAME) == before


def test_missing_keystore_is_not_found_and_not_created(scratch):
    out = run(svc.contact_list_operation, svc.ContactListRequest(keystore=sel("absent")), scratch)
    assert out.failure.code == "KEYSTORE_NOT_FOUND"
    assert not os.path.exists(os.path.join(scratch.primary, "keri", "db", "absent"))


def test_read_claims_are_shared(scratch):
    for op in (svc.contact_get_operation(svc.ContactGetRequest(keystore=sel(), aid=JOE), lock_root=scratch.lock_root),
               svc.contact_list_operation(svc.ContactListRequest(keystore=sel()), lock_root=scratch.lock_root)):
        assert {c.kind for c in op.access.claims} == {"ks", "db"}
        assert all(c.mode is AccessMode.READ for c in op.access.claims)


# ---------------------------------------------------------------------------
# delete
# ---------------------------------------------------------------------------

def test_delete_plan_binds_public_state_only_and_changes_nothing(scratch):
    standard()
    before = scratch.snapshot(NAME)
    out = run(svc.contact_change_operation, svc.ContactChangeRequest(keystore=sel(), action="delete", alias="joe"),
              scratch)
    plan = plain(out.value)
    assert out.failure is None and scratch.snapshot(NAME) == before
    assert plan["parameters"]["aid"] == JOE and plan["parameters"]["record"] == "verified"
    assert plan["parameters"]["images"] == "kept"
    assert "Joe" not in json.dumps(plan) and "joe" not in json.dumps(plan)    # no stored value, alias included


def test_plan_anchor_ignores_private_values_with_equal_public_state():
    state = svc._state(JOE, None, "verified")
    assert set(state) == {"aid", "signature", "record"}


def test_delete_with_token_removes_the_record_and_index_only(scratch):
    standard(image=True)
    plan = plain(run(svc.contact_change_operation,
                     svc.ContactChangeRequest(keystore=sel(), action="delete", aid=JOE), scratch).value)
    out = run(svc.contact_change_operation,
              svc.ContactChangeRequest(keystore=sel(), action="delete", aid=JOE, approval="token",
                                       token=confirmation_token(plan)), scratch)
    assert out.failure is None and out.observation.local == "changed"
    assert plain(out.value) == {"action": "delete", "aid": JOE, "alias": "joe", "images": "kept"}
    assert [w["code"] for w in out.public_warnings] == ["CONTACT_IMAGE_KEPT"]
    assert stored(JOE) == (None, None, {})
    assert stored(BOB)[0] is not None
    db = basing.Baser(name=NAME, temp=False, reopen=True)
    try:
        assert db.getVal(db=db.imgs.sdb, key=f"{JOE}.content-length".encode()) is not None    # image kept
    finally:
        db.close()


def test_delete_tampered_contact_is_refused_and_kept(scratch):
    standard()
    tamper(JOE, first="Mallory")
    raw = stored(JOE)
    out = run(svc.contact_change_operation,
              svc.ContactChangeRequest(keystore=sel(), action="delete", aid=JOE, approval="yes"), scratch)
    assert out.failure.code == "CONTACT_INVALID" and out.observation.local == "unchanged"
    assert stored(JOE) == raw


def test_delete_stale_token_after_the_contact_changes(scratch):
    standard()
    plan = plain(run(svc.contact_change_operation,
                     svc.ContactChangeRequest(keystore=sel(), action="delete", aid=JOE), scratch).value)
    hby = habbing.Habery(name=NAME, temp=False, salt=SALT, free=True)
    try:
        Organizer(hby=hby).update(JOE, dict(mobile="555"))          # re-signed: a new signature
    finally:
        hby.close()
    out = run(svc.contact_change_operation,
              svc.ContactChangeRequest(keystore=sel(), action="delete", aid=JOE, approval="token",
                                       token=confirmation_token(plan)), scratch)
    assert out.failure.code == "STALE_CONFIRMATION" and stored(JOE)[0] is not None


def test_delete_failure_part_way_is_reported_not_retried(scratch, monkeypatch):
    from keri.app import organizing
    standard()

    def broken(self, pre):
        self.cigsdb.rem(keys=(pre,))
        raise RuntimeError("injected")
    with monkeypatch.context() as m:          # never undo(): that would also drop the scratch heads
        m.setattr(organizing.BaseOrganizer, "rem", broken)
        out = run(svc.contact_change_operation,
                  svc.ContactChangeRequest(keystore=sel(), action="delete", aid=JOE, approval="yes"), scratch)
    assert out.failure.code == "CONTACT_CHANGE_INCOMPLETE" and out.observation.local == "unknown"
    raw, sig, fields = stored(JOE)
    assert sig is None and raw is not None and fields                # partly removed, left for inspection


def test_delete_claims_keeper_and_baser_exclusively(scratch):
    op = svc.contact_change_operation(svc.ContactChangeRequest(keystore=sel(), action="delete", aid=JOE),
                                      lock_root=scratch.lock_root)
    assert {c.kind for c in op.access.claims} == {"ks", "db"}
    assert all(c.mode is AccessMode.WRITE for c in op.access.claims)


# ---------------------------------------------------------------------------
# rename / replace
# ---------------------------------------------------------------------------

def test_rename_by_old_alias_keeps_the_other_fields(scratch):
    standard()
    out = run(svc.contact_change_operation,
              svc.ContactChangeRequest(keystore=sel(), action="rename", alias="sally", new_alias="sal",
                                       approval="yes", config=_config()), scratch)
    assert out.failure is None and plain(out.value) == {"action": "rename", "aid": SAL, "old_alias": "sally",
                                                       "alias": "sal"}
    got = run(svc.contact_get_operation, svc.ContactGetRequest(keystore=sel(), alias="sal"), scratch)
    assert plain(got.value["contact"])["id"] == SAL
    out = run(svc.contact_change_operation,
              svc.ContactChangeRequest(keystore=sel(), action="rename", aid=JOE, new_alias="joseph",
                                       approval="yes", config=_config()), scratch)
    got = plain(run(svc.contact_get_operation, svc.ContactGetRequest(keystore=sel(), aid=JOE), scratch).value)
    assert got["contact"]["alias"] == "joseph" and got["contact"]["first"] == "Joe"     # merge kept


def test_replace_drops_the_other_fields_and_creates_when_absent(scratch):
    me, friend = make(contacts={"FRIEND": dict(alias="pal", first="Fred")})
    out = run(svc.contact_change_operation,
              svc.ContactChangeRequest(keystore=sel(), action="replace", aid=friend, new_alias="buddy",
                                       approval="yes", config=_config()), scratch)
    assert out.failure is None and out.value["previous"] == "verified" and out.value["old_alias"] == "pal"
    got = plain(run(svc.contact_get_operation, svc.ContactGetRequest(keystore=sel(), aid=friend), scratch).value)
    assert {k: v for k, v in got["contact"].items() if k not in ("challenges", "wellKnowns")} == \
        {"alias": "buddy", "id": friend}                                                  # replace, not merge
    out = run(svc.contact_change_operation,
              svc.ContactChangeRequest(keystore=sel(), action="replace", aid=me, new_alias="self",
                                       approval="yes", config=_config()), scratch)
    assert out.failure is None and out.value["previous"] == "absent"


def test_replace_unknown_identifier_and_unverified_previous(scratch):
    me, friend = make(contacts={"FRIEND": dict(alias="pal")})
    out = run(svc.contact_change_operation,
              svc.ContactChangeRequest(keystore=sel(), action="replace", aid=JOE, new_alias="x",
                                       approval="yes", config=_config()), scratch)
    assert out.failure.code == "AID_NOT_FOUND" and out.failure.kind == "missing_resource"
    tamper(friend, alias="evil")
    out = run(svc.contact_change_operation,
              svc.ContactChangeRequest(keystore=sel(), action="replace", aid=friend, new_alias="pal",
                                       approval="yes", config=_config()), scratch)
    assert out.failure is None and out.value["previous"] == "unverified"
    assert [w["code"] for w in out.public_warnings] == ["CONTACT_REPLACED_UNVERIFIED"]
    got = run(svc.contact_get_operation, svc.ContactGetRequest(keystore=sel(), aid=friend), scratch)
    assert got.failure is None and got.value["contact"]["alias"] == "pal"


def test_rename_tampered_contact_is_refused(scratch):
    standard()
    tamper(SAL, first="x")
    raw = stored(SAL)
    out = run(svc.contact_change_operation,
              svc.ContactChangeRequest(keystore=sel(), action="rename", aid=SAL, new_alias="s",
                                       approval="yes", config=_config()), scratch)
    assert out.failure.code == "CONTACT_INVALID" and stored(SAL) == raw


def test_rename_needs_an_existing_signator_and_creates_none(scratch):
    standard()
    db = basing.Baser(name=NAME, temp=False, reopen=True)
    try:
        db.hbys.rem(keys=habbing.SIGNER)
    finally:
        db.close()
    out = run(svc.contact_change_operation,
              svc.ContactChangeRequest(keystore=sel(), action="rename", aid=SAL, new_alias="s",
                                       approval="yes", config=_config()), scratch)
    assert out.failure.code == "SIGNATOR_INVALID" and out.observation.local == "unchanged"


def test_rename_with_configuration_oobis_is_not_local(scratch):
    standard()
    cf = configing.Configer(name=NAME, base="", temp=False, reopen=True, clear=False)
    try:
        cf.put({"dt": "2026-01-01T00:00:00.000000+00:00", "iurls": ["http://127.0.0.1:1/oobi"]})
    finally:
        cf.close()
    out = run(svc.contact_change_operation,
              svc.ContactChangeRequest(keystore=sel(), action="rename", aid=SAL, new_alias="s",
                                       approval="yes", config=_config()), scratch)
    assert out.failure.code == "MODE_NOT_LOCAL"


def test_rename_partial_effects_are_reported(scratch, monkeypatch):
    from keri.app import organizing
    standard()

    def broken(self, pre, data):
        self.rem(pre)
        raise RuntimeError("injected")
    with monkeypatch.context() as m:
        m.setattr(organizing.BaseOrganizer, "replace", broken)
        out = run(svc.contact_change_operation,
                  svc.ContactChangeRequest(keystore=sel(), action="rename", aid=SAL, new_alias="s",
                                           approval="yes", config=_config()), scratch)
    assert out.failure.code == "CONTACT_CHANGE_INCOMPLETE" and stored(SAL) == (None, None, {})


def test_rename_plan_token_and_stale(scratch):
    standard()
    req = dict(keystore=sel(), action="rename", aid=SAL, new_alias="s", config=_config())
    plan = plain(run(svc.contact_change_operation, svc.ContactChangeRequest(**req), scratch).value)
    assert plan["parameters"]["new_alias"] == "s" and "sally" not in json.dumps(plan)     # no stored value
    other = plain(run(svc.contact_change_operation,
                      svc.ContactChangeRequest(**dict(req, new_alias="t")), scratch).value)
    assert confirmation_token(other) != confirmation_token(plan)          # the intent is bound
    out = run(svc.contact_change_operation,
              svc.ContactChangeRequest(**req, approval="token", token=confirmation_token(other)), scratch)
    assert out.failure.code == "STALE_CONFIRMATION" and stored(SAL)[2]["alias"] == "sally"
    out = run(svc.contact_change_operation,
              svc.ContactChangeRequest(**req, approval="token", token=confirmation_token(plan)), scratch)
    assert out.failure is None and stored(SAL)[2]["alias"] == "s"


def test_direct_services_write_nothing_to_the_process_streams(scratch, capfd):
    standard(challenge=True)
    capfd.readouterr()
    run(svc.contact_get_operation, svc.ContactGetRequest(keystore=sel(), aid=JOE), scratch)
    run(svc.contact_list_operation, svc.ContactListRequest(keystore=sel()), scratch)
    run(svc.contact_find_operation, svc.ContactFindRequest(keystore=sel(), value="o"), scratch)
    run(svc.contact_change_operation, svc.ContactChangeRequest(keystore=sel(), action="delete", aid=JOE,
                                                               approval="yes"), scratch)
    run(svc.contact_change_operation, svc.ContactChangeRequest(keystore=sel(), action="rename", aid=BOB,
                                                               new_alias="b", approval="yes", config=_config()),
        scratch)
    assert capfd.readouterr() == ("", "")


def test_requests_validate_their_inputs():
    with pytest.raises(ValueError):
        svc.ContactGetRequest(keystore=sel())
    with pytest.raises(ValueError):
        svc.ContactGetRequest(keystore=sel(), aid=JOE, alias="joe")
    with pytest.raises(ValueError):
        svc.ContactChangeRequest(keystore=sel(), action="replace", alias="joe", new_alias="x")
    with pytest.raises(TypeError):
        svc.ContactChangeRequest(keystore=sel(), action="rename", aid=JOE, new_alias="x")   # needs the config
    with pytest.raises(ValueError):
        svc.ContactChangeRequest(keystore=sel(), action="delete", aid=JOE, new_alias="x")
    with pytest.raises(ValueError):
        svc.ContactChangeRequest(keystore=sel(), action="delete", aid=JOE, approval="token", token="")
