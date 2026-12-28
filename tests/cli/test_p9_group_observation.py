# -*- encoding: utf-8 -*-
"""
tests.cli.test_p9_group_observation module

W-151 / P9-D (ADR-015 at 8a907763, "What one group snapshot means";
architect W-151/Q2; advisor W-151/Q1): the ``groups.inception`` v1
observation and its first-party gateway binding. Fitness gates G1
boundaries, G2 contracts, G4 (the writer prerequisite), G5 concurrency and
recovery and G7 security and data.

The writer is ``tests.cli.p9_fixture``: real member keystores and a real KERI
2.0 nondelegated unwitnessed two-of-three group inception driven through
the library. Positive states are only ever produced by that machinery.
Missing and contradictory rows are produced separately, by the fixture's
named ``tamper`` on its own scratch stores.

Every store lives under the per-test scratch heads (``scratch`` from the
W-23 read tests, which also rejects any store opened elsewhere). Child
processes get a scratch HOME and TMPDIR, verify which source tree they
imported and patch both heads of every store class before reading.
"""
import ast
import dataclasses
import hashlib
import json
import logging
import os
import subprocess
import sys
import time
import types
from pathlib import Path

import pytest

from keri.cli import gateway, group_capability
from keri.cli.services import group_observation as go
from keri.cli.services import identifiers as ids
from keri.cli.services import runtime
from keri.cli.services.types import Cancellation, ExecutionBudget, RunPolicy, ServiceOutcome
from keri.core import Diger, Number
from keri.core.coring import DigDex, MtrDex
from keri.kering import Kinds, Vrsn_1_0, Vrsn_2_0
from keri.recording import HabitatRecord
from tests.cli import p9_fixture as fx
from tests.cli.services.test_identifiers_read import PASSCODE, scratch, thaw  # noqa: F401

REPO = Path(__file__).resolve().parents[2]
SRC = REPO / "src"
GROUP = "groups.inception"
SECRET = "W151SentinelWrongPasscode"        # throwaway value that opens nothing


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _policy(**kw):
    return RunPolicy(**{"timeout_s": 30.0, "lock_timeout_s": 0.0, **kw})


def group_request(target, **kw):
    fields = {"keystore": ids.KeystoreSelector(name=target.name, base=target.base), "pre": target.pre,
              "sn": target.sn, "said": target.said}
    fields.update(kw)
    return go.GroupRequest(**fields)


_DEFAULT = object()


def sample(target, credential=None, *, request=_DEFAULT, policy=None, budget=None, version=1, capability=GROUP):
    """One gateway sample of the group capability (``request`` may be forged, None included)."""
    policy = policy if policy is not None else _policy()
    budget = budget if budget is not None else runtime.begin_budget(policy)
    request = group_request(target) if request is _DEFAULT else request
    return gateway.invoke(version=version, capability=capability, request=request, credential=credential,
                          policy=policy, budget=budget)


def direct(target, credential=None):
    """The same read without the gateway: the builder and the runner."""
    from keri.app.keeping import Keeper
    from keri.cli.common.runtime import installation_lock_root
    operation = go.group_operation(group_request(target), credential=credential,
                                   lock_root=installation_lock_root(Keeper))
    return runtime.execute(operation, policy=_policy())


def state(outcome):
    assert isinstance(outcome, ServiceOutcome)
    assert outcome.failure is None, outcome.failure
    value = thaw(outcome.value)
    assert set(value) == {"pre", "sn", "said", "state", "reason"}
    assert (value["state"], value["reason"]) in go.STATES
    obs = outcome.observation
    assert (obs.local, obs.network, obs.aid, obs.sn, obs.said) == \
        ("unchanged", "not-started", value["pre"], 0, value["said"])
    return value["state"], value["reason"]


def refused(outcome, code, kind):
    assert isinstance(outcome, ServiceOutcome) and outcome.value is None, outcome
    assert (outcome.failure.kind, outcome.failure.code) == (kind, code), outcome.failure
    assert outcome.observation.local == "unchanged" and outcome.observation.said is None
    return thaw(outcome.failure.public_details)


def invalid(outcome):
    assert refused(outcome, "STATE_INVALID", "invalid_state") == {"resource_type": "state"}


def unsupported(outcome, resource_type):
    assert refused(outcome, "GROUP_UNSUPPORTED", "invalid_input") == {"resource_type": resource_type}


def data_digests(target):
    """sha256 of every data.mdb of the observed keystore (lock.mdb is
    LMDB's reader table, which any reader may touch)."""
    from keri.app.keeping import Keeper
    from keri.cli.services.storage import resolve_store_path
    from keri.db.basing import Baser
    out = {}
    for klas in (Keeper, Baser):
        path = os.path.join(resolve_store_path(klas, name=target.name, base=target.base).path, "data.mdb")
        with open(path, "rb") as f:
            out[klas.__name__] = hashlib.sha256(f.read()).hexdigest()
        st = os.stat(path)
        out[klas.__name__ + ".mode"] = (st.st_mode, st.st_ino)
    return out


def other_digest(text="other"):
    return Diger(ser=text.encode(), code=DigDex.Blake3_256).qb64


@pytest.fixture
def counted(monkeypatch):
    """Every group_operation build and every entry into the factory of the
    Operation it hands out (the factory is what opens stores)."""
    seen = types.SimpleNamespace(builds=[], factories=0, real=go.group_operation)

    def builder(req, *, credential=None, lock_root=None):
        operation = seen.real(req, credential=credential, lock_root=lock_root)
        seen.builds.append(req)

        def factory(*args, **kwargs):
            seen.factories += 1
            return operation.factory(*args, **kwargs)
        return dataclasses.replace(operation, factory=factory)
    monkeypatch.setattr(go, "group_operation", builder)
    return seen


@pytest.fixture
def pending(scratch):
    group = fx.GroupFixture(scratch.root, "pend")
    group.propose()
    return group


# ---------------------------------------------------------------------------
# G4 · the writer prerequisite: the exact v2 exchange
# ---------------------------------------------------------------------------

def test_g4_writer_produces_each_state_through_the_library_only(scratch):
    group = fx.GroupFixture(scratch.root, "g4")
    target = group.propose()
    assert (target.sn, target.said) == (0, target.pre)
    ev = group.evidence()
    assert (ev["body"], ev["ilk"], ev["signers"], ev["kel"], ev["fon"]) == (target.said, "icp", [0], [], None)
    assert (ev["gpse"], ev["gpwe"], ev["cgms"]) == ([(0, target.said)], [], None)
    assert state(sample(target)) == go.PENDING

    signed = group.cosign(target)
    from keri.core import SerderKERI
    serder = SerderKERI(raw=signed)
    assert (serder.pvrsn, serder.kind, serder.ilk, serder.said) == (Vrsn_2_0, Kinds.json, "icp", target.said)
    assert "di" not in serder.ked and serder.ked["b"] == [] and serder.ked["bt"] == "0"
    assert group.evidence() == ev                       # cosigning wrote nothing in the observed keystore
    assert state(sample(target)) == go.PENDING

    group.accept(target, signed, stop=fx.WITNESS_ESCROW)
    ev = group.evidence()
    assert ev["signers"] == [0, 1]                      # distinct signer indexes
    assert ev["kel"] == [((target.pre,), 0, target.said)] and (ev["fon"], ev["fel"]) == (0, target.said)
    assert (ev["gpse"], ev["gpwe"], ev["cgms"]) == ([], [(0, target.said)], None)
    assert state(sample(target)) == go.ACCEPTED

    group.accept(target, signed)                        # the existing machinery to completion
    ev = group.evidence()
    assert ev["kel"] == [((target.pre,), 0, target.said)]   # still one accepted inception
    assert (ev["gpse"], ev["gpwe"], ev["cgms"]) == ([], [], target.said)
    assert state(sample(target)) == go.COMPLETE


def test_g4_acceptance_before_the_counselor_step_leaves_a_benign_residual_gpse(scratch):
    """Advisor W-151/Q1 B10: between Kevery acceptance and the escrow sweep a
    matching gpse remains; acceptance takes precedence (ADR-015)."""
    group = fx.GroupFixture(scratch.root, "resid")
    target = group.propose()
    group.accept(target, group.cosign(target), stop=fx.ACCEPTED_ONLY)
    ev = group.evidence()
    assert ev["kel"] and (ev["gpse"], ev["gpwe"], ev["cgms"]) == ([(0, target.said)], [], None)
    assert state(sample(target)) == go.ACCEPTED


@pytest.mark.parametrize("proposer, cosigner", [(1, 0), (2, 1), (0, 2)])
def test_g4_roles_reversed_reach_the_same_completion(scratch, proposer, cosigner):
    group = fx.GroupFixture(scratch.root, f"r{proposer}{cosigner}", proposer=proposer, cosigner=cosigner)
    target = group.propose()
    assert target.name == group.names[proposer]
    assert state(sample(target)) == go.PENDING
    group.accept(target, group.cosign(target))
    assert state(sample(target)) == go.COMPLETE
    assert group.evidence()["signers"] == sorted([proposer, cosigner])


def test_g4_accept_refuses_a_target_that_changed_and_stops_on_its_deadline(scratch, monkeypatch):
    group = fx.GroupFixture(scratch.root, "frozen")
    target = group.propose()
    signed = group.cosign(target)
    moved = dataclasses.replace(target, said=other_digest())
    with pytest.raises(fx.FixtureError, match="frozen target"):
        group.accept(moved, signed)
    from keri.core import Kevery
    monkeypatch.setattr(Kevery, "processEscrows", lambda self: None)
    with pytest.raises(fx.FixtureError, match="deadline"):
        group.accept(target, b"", timeout_s=0.2)        # nothing fed: never accepted, bounded by the deadline
    assert state(sample(target)) == go.PENDING            # the failed writer left the target as it was


def _spin(*args, **kwargs):
    while True:                                   # a step that never returns
        time.sleep(0.01)


@pytest.mark.parametrize("step", ["parse", "propose", "cosign", "cleanup"])
def test_g4_one_writer_deadline_interrupts_a_step_that_never_returns(scratch, step):
    """The deadline is armed before the lease: a Parser, Counselor, signer
    or writer close that never returns ends in FixtureError within the
    bound, the lease is released, the previous SIGALRM handler and a
    disarmed timer are restored, and the observed keystore is unchanged."""
    import signal
    from keri.app import habbing
    from keri.core import parsing
    group = fx.GroupFixture(scratch.root, "spin" + step)
    target = signed = None
    if step != "propose":
        target = group.propose()
    if step in ("parse", "cleanup"):
        signed = group.cosign(target)
    sentinel = signal.getsignal(signal.SIGALRM)
    stalled = []

    def stall_close(self, *args, **kwargs):     # remember the writer whose close never returns
        stalled.append(self)
        _spin()

    patched = {"parse": (parsing.Parser, "parse", _spin), "propose": (fx.Counselor, "start", _spin),
               "cosign": (habbing.Habery, "makeGroupHab", _spin),
               "cleanup": (habbing.Habery, "close", stall_close)}[step]
    began = time.monotonic()
    with pytest.MonkeyPatch.context() as local, pytest.raises(fx.FixtureError, match="deadline"):
        local.setattr(*patched)                   # scoped: the scratch store patches stay in force
        {"parse": lambda: group.accept(target, signed, timeout_s=0.5),
         "propose": lambda: group.propose(timeout_s=0.5),
         "cosign": lambda: group.cosign(target, timeout_s=0.5),
         "cleanup": lambda: group.accept(target, signed, stop=fx.ACCEPTED_ONLY, timeout_s=0.5)}[step]()
    assert time.monotonic() - began < 10
    assert signal.getsignal(signal.SIGALRM) is sentinel and signal.getitimer(signal.ITIMER_REAL)[0] == 0
    if target is not None:
        with group.hold(target, timeout_s=1):     # the writer's lease was released
            pass
    if step in ("parse", "cosign"):               # the interrupted step left the observed target as it was
        assert state(sample(target)) == go.PENDING
    if step == "cleanup":
        # the stalled close left that writer's environments open in this process:
        # close the captured writer with the real close, then prove the handles are
        # gone by reading the keystore through the gateway (accepted before the close)
        assert len(stalled) == 1
        stalled[0].close()
        assert state(sample(target)) == go.ACCEPTED


def test_g4_the_fixture_refuses_to_run_outside_its_scratch_root(scratch, tmp_path):
    elsewhere = tmp_path.parent / (tmp_path.name + "-not-the-root")
    with pytest.raises(fx.FixtureError, match="outside the scratch root"):
        fx.GroupFixture(str(elsewhere), "nope")


# ---------------------------------------------------------------------------
# The state rows: missing evidence
# ---------------------------------------------------------------------------

def test_unknown_when_the_pending_escrow_row_alone_disappears(pending):
    target = pending.target
    pending.tamper(lambda db: db.gpse.rem(keys=(target.pre,)))
    assert state(sample(target)) == go.UNKNOWN          # never pending, never complete


def test_unknown_without_a_body_and_without_markers(pending):
    target = pending.target
    pending.tamper(lambda db: db.evts.rem(keys=(target.pre, target.said)))
    assert state(sample(target)) == go.UNKNOWN          # a matching gpse alone is not enough (Q2 case A)
    pending.tamper(lambda db: db.gpse.rem(keys=(target.pre,)))
    assert state(sample(target)) == go.UNKNOWN


def test_a_later_sequence_escrow_row_is_ignored(pending):
    target = pending.target
    pending.tamper(lambda db: db.gpse.add(keys=(target.pre,), val=(Number(sn=1), Diger(qb64=other_digest()))))
    assert state(sample(target)) == go.PENDING


def test_missing_group_is_not_found_and_member_aid_is_unsupported(pending):
    target = pending.target
    absent = dataclasses.replace(target, pre=other_digest("absent"), said=other_digest("absent"))
    assert refused(sample(absent), "GROUP_NOT_FOUND", "missing_resource") == {"resource_type": "aid"}
    member = pending.mids[pending.proposer]
    single = dataclasses.replace(target, pre=member, said=member)
    unsupported(sample(single), "aid")


def test_an_external_record_is_an_unsupported_kind(pending):
    """An sid-only record for an AID whose KEL this keystore holds (a
    cosigner): the readonly open keeps it, and it is no local group."""
    target = pending.target
    pre = pending.mids[pending.cosigner]
    pending.tamper(lambda db: db.habs.put(keys=pre, val=HabitatRecord(hid=pre, name="ext", sid=pre)))
    unsupported(sample(dataclasses.replace(target, pre=pre, said=pre)), "aid")


def test_missing_keystore_is_the_identifier_not_found(scratch, pending):
    ghost = dataclasses.replace(pending.target, name="ghost")
    assert refused(sample(ghost), "KEYSTORE_NOT_FOUND", "missing_resource") == {"resource_type": "keystore"}
    assert not any("ghost" in d for d, _, _ in os.walk(scratch.root))


# ---------------------------------------------------------------------------
# Unsupported group modes (usage 2): real refusal vectors
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("label, kw", [("v1", {"version": Vrsn_1_0}), ("cbor", {"kind": Kinds.cbor}),
                                       ("deleg", {"delegated": True}), ("wit", {"witnessed": True})])
def test_unsupported_group_modes_are_usage_errors(scratch, label, kw):
    group = fx.GroupFixture(scratch.root, label, **kw)
    target = group.propose()
    ev = group.evidence()
    assert ev["body"] == target.said and ev["gpse"] == [(0, target.said)]   # a well-formed stored inception
    unsupported(sample(target), "state")


# ---------------------------------------------------------------------------
# Contradictions and damage (STATE_INVALID, exit 5)
# ---------------------------------------------------------------------------

def _complete(scratch, prefix):
    group = fx.GroupFixture(scratch.root, prefix)
    target = group.propose()
    group.accept(target, group.cosign(target))
    return group


def _zero():
    return Number(sn=0)


def _stored(db, t):
    """The stored inception bytes, read directly (negative fixtures only)."""
    return bytes(db.evts.get(keys=(t.pre, t.said)).raw)


def _store(db, t, raw):
    """Overwrite the stored inception bytes without any check (negative fixtures only)."""
    db.setVal(db.evts.sdb, db.evts._tokey((t.pre, t.said)), raw)


def _rethreshold(db, t):
    raw = _stored(db, t)
    changed = raw.replace(b'"kt":"2"', b'"kt":"1"')
    assert changed != raw and len(changed) == len(raw)     # same size, same said field, different body
    _store(db, t, changed)


def _group_record(db, t, **changes):
    db.habs.pin(keys=t.pre, val=dataclasses.replace(db.habs.get(keys=t.pre), **changes))


def _member_record(db, t, **changes):
    mid = db.habs.get(keys=t.pre).mid
    db.habs.pin(keys=mid, val=dataclasses.replace(db.habs.get(keys=mid), **changes))


CONTRADICTIONS_PENDING = {
    "cgms before acceptance": lambda db, t: db.cgms.put(keys=(t.pre, _zero().qb64), val=Diger(qb64=t.said)),
    "gpwe before acceptance": lambda db, t: db.gpwe.add(keys=(t.pre,), val=(_zero(), Diger(qb64=t.said))),
    "fons without the KEL": lambda db, t: db.fons.pin(keys=(t.pre, t.said), val=_zero()),
    "gpse naming another digest": lambda db, t: db.gpse.add(keys=(t.pre,), val=(_zero(), Diger(qb64=other_digest()))),
    "a different accepted digest": lambda db, t: db.kels.add(keys=t.pre, on=0, val=other_digest()),
    "member record missing": lambda db, t: db.habs.rem(keys=db.habs.get(keys=t.pre).mid),
    "member not in smids": lambda db, t: db.habs.pin(keys=t.pre, val=dataclasses.replace(
        db.habs.get(keys=t.pre), smids=[m for m in db.habs.get(keys=t.pre).smids
                                        if m != db.habs.get(keys=t.pre).mid])),
    "body of another identifier": lambda db, t: db.evts.pin(
        keys=(t.pre, t.said), val=db.evts.get(keys=(db.habs.get(keys=t.pre).mid,) * 2)),
    # architect review of c92edabf: the whole stored body, not its said field
    "a threshold changed under the original digest": _rethreshold,
    "trailing bytes after the body": lambda db, t: _store(db, t, _stored(db, t) + b"junk"),
    "an unparseable body": lambda db, t: _store(db, t, b"not an event"),
    # architect review of c92edabf: a distinct local member
    "the group as its own member": lambda db, t: _group_record(db, t, mid=t.pre, smids=[t.pre]),
    "the group among its own signing members": lambda db, t: _group_record(
        db, t, smids=list(db.habs.get(keys=t.pre).smids) + [t.pre]),
    "an external member record": lambda db, t: _member_record(db, t, sid=db.habs.get(keys=t.pre).mid),
    "a member record that is itself a group": lambda db, t: _member_record(db, t, mid=t.pre),
    # no accepted key state while pending, so these reach the observation itself (Q2 case B)
    "a KEL entry without the body": lambda db, t: (db.evts.rem(keys=(t.pre, t.said)),
                                                   db.kels.add(keys=t.pre, on=0, val=t.said)),
    "a first-seen ordinal without the body": lambda db, t: (db.evts.rem(keys=(t.pre, t.said)),
                                                            db.fons.pin(keys=(t.pre, t.said), val=_zero())),
    "cgms without the body": lambda db, t: (db.evts.rem(keys=(t.pre, t.said)),
                                            db.cgms.put(keys=(t.pre, _zero().qb64), val=Diger(qb64=t.said))),
    "gpwe without the body": lambda db, t: (db.evts.rem(keys=(t.pre, t.said)),
                                            db.gpwe.add(keys=(t.pre,), val=(_zero(), Diger(qb64=t.said)))),
}


@pytest.mark.parametrize("case", sorted(CONTRADICTIONS_PENDING))
def test_contradictions_on_a_pending_group_are_invalid_state(pending, case):
    target = pending.target
    pending.tamper(lambda db: CONTRADICTIONS_PENDING[case](db, target))
    invalid(sample(target))


CONTRADICTIONS_COMPLETE = {
    "cgms naming another digest": lambda db, t: db.cgms.pin(keys=(t.pre, _zero().qb64),
                                                             val=Diger(qb64=other_digest())),
    "broken reverse first-seen link": lambda db, t: db.fels.pin(keys=t.pre, on=0, val=other_digest()),
    "a second accepted digest at sn 0": lambda db, t: db.kels.add(keys=t.pre, on=0, val=other_digest()),
    "missing first-seen ordinal": lambda db, t: db.fons.rem(keys=(t.pre, t.said)),
    "gpwe naming another digest": lambda db, t: db.gpwe.add(keys=(t.pre,),
                                                             val=(_zero(), Diger(qb64=other_digest()))),
}


@pytest.mark.parametrize("case", sorted(CONTRADICTIONS_COMPLETE))
def test_contradictions_on_a_complete_group_are_invalid_state(scratch, case):
    group = _complete(scratch, "cc")
    target = group.target
    assert state(sample(target)) == go.COMPLETE
    group.tamper(lambda db: CONTRADICTIONS_COMPLETE[case](db, target))
    invalid(sample(target))


def _same_length(db, t, field, value):
    """Replace one top-level JSON field value of the stored body with another
    of the same length, keeping every other byte (negative fixtures only)."""
    raw = _stored(db, t)
    body = json.loads(raw)
    old = json.dumps(body[field]).encode()
    new = json.dumps(value).encode()
    assert len(old) == len(new) and old != new and raw.count(f'"{field}":'.encode() + old) == 1
    _store(db, t, raw.replace(f'"{field}":'.encode() + old, f'"{field}":'.encode() + new))


LEAKY = {   # architect review of d0e90ae4 found the "prefix replaced by a key" case logging
    "a threshold changed under the original digest": _rethreshold,
    "the prefix replaced by the first key": lambda db, t: _same_length(
        db, t, "i", json.loads(_stored(db, t))["k"][0]),
    "the said replaced by another digest": lambda db, t: _same_length(db, t, "d", other_digest()),
    "trailing bytes after the body": lambda db, t: _store(db, t, _stored(db, t) + b"junk"),
    "an unparseable body": lambda db, t: _store(db, t, b"not an event"),
}


@pytest.mark.parametrize("case", sorted(LEAKY))
def test_a_changed_body_is_refused_without_its_contents_in_logs_or_output(pending, capfd, case):
    """The integrity check never runs the library verifier, which logs a
    failing body: on the parse and on the rebuild alike, no log record at
    any level, no terminal output and no outcome field carries the stored
    event, and no "Invalid ... for Serder" record is emitted at all."""
    target = pending.target
    pending.tamper(lambda db: LEAKY[case](db, target))
    capfd.readouterr()
    records = []
    with pytest.MonkeyPatch.context() as local:
        local.setattr(logging.Logger, "isEnabledFor", lambda self, level: True)
        local.setattr(logging.Logger, "handle", lambda self, record: records.append(record))
        outcome = sample(target)
    invalid(outcome)
    out, err = capfd.readouterr()
    texts = [record.getMessage() for record in records] + [out, err, repr(outcome)]
    for marker in ('"kt"', '"k":', target.pre[:20], target.said, "for Serder"):
        assert not [text for text in texts if marker in text], marker


def test_accepted_state_without_its_body_is_refused_by_the_admitted_open(scratch):
    """The readonly open (identifiers seam, unchanged) rebuilds every accepted
    key state from its event; with the inception body gone it refuses the
    keystore before the observation runs. Still a conflict (exit 5), never a
    snapshot."""
    group = _complete(scratch, "nobody")
    target = group.target
    group.tamper(lambda db: db.evts.rem(keys=(target.pre, target.said)))
    assert refused(sample(target), "KEYSTORE_UNREADABLE", "invalid_state") == {"resource_type": "keystore"}


def test_an_undecodable_group_record_is_invalid_state(pending):
    target = pending.target

    def corrupt(db):
        db.setVal(db.habs.sdb, db.habs._tokey(target.pre), b"\xff not a record")
    pending.tamper(corrupt)
    outcome = sample(target)
    # the readonly open replays every habitat record, so damage may surface there
    invalid(outcome)


# ---------------------------------------------------------------------------
# G2 · contracts
# ---------------------------------------------------------------------------

def test_g2_the_descriptor_agrees_with_the_request_and_the_record():
    desc = group_capability.DESCRIPTOR
    assert (desc.id, desc.revision, desc.effect, desc.view, desc.events, desc.interactions) == \
        (GROUP, 1, "read", "record", (), ())
    inputs = {f.name: f for f in desc.inputs}
    assert list(inputs) == ["keystore.name", "keystore.base", "pre", "sn", "said"]
    request_fields = {f.name for f in dataclasses.fields(go.GroupRequest)} - {"operation"}
    assert {name.split(".")[0] for name in inputs} == request_fields
    selector = {f.name: f for f in dataclasses.fields(ids.KeystoreSelector)}
    assert selector["base"].default == inputs["keystore.base"].default == ""
    assert [n for n, f in inputs.items() if f.required] == ["keystore.name", "pre", "sn", "said"]
    assert (inputs["sn"].type, inputs["sn"].bounds) == ("integer", (0, 0))
    assert inputs["pre"].bounds is None and inputs["said"].bounds is None      # Q2 item 4: no length bounds
    outputs = {f.name: f for f in desc.outputs}
    assert list(outputs) == ["pre", "sn", "said", "state", "reason"] and all(f.required for f in desc.outputs)
    assert outputs["state"].enum == tuple(s for s, _ in go.STATES)
    assert outputs["reason"].enum == tuple(r for _, r in go.STATES)
    assert go.STATES == (("complete", "local_completion"), ("accepted", "local_kel"),
                         ("pending", "partial_signatures"), ("unknown", "insufficient_evidence"))


def test_g2_the_installed_binding_is_published_after_list_and_binds_one_type():
    manifest = gateway.discover(versions=(1,))
    assert [d.id for d in manifest.descriptors] == ["identifiers.list", GROUP]
    assert manifest.descriptors[1] is group_capability.DESCRIPTOR
    first, second = group_capability.bind(), group_capability.bind()
    assert first[0] is second[0] is go.GroupRequest and first[1] is go.group_operation
    assert go.GroupRequest.__dataclass_params__.frozen
    assert dataclasses.fields(go.GroupRequest)[[f.name for f in dataclasses.fields(go.GroupRequest)]
                                               .index("keystore")].type is ids.KeystoreSelector


def _digests():
    out = []
    for code in (DigDex.Blake3_256, DigDex.Blake3_512, DigDex.SHA3_256, DigDex.SHA2_512):
        out.append(Diger(ser=b"w151", code=code).qb64)
    return out


@pytest.mark.parametrize("pre", _digests())
def test_g2_every_digest_size_is_a_valid_target(pre):
    request = go.GroupRequest(keystore=ids.KeystoreSelector(name="t"), pre=pre, sn=0, said=pre)
    assert (request.operation, request.sn) == (GROUP, 0)


def _bad_requests():
    good = Diger(ser=b"w151", code=DigDex.Blake3_256).qb64
    key = "D" + good[1:]                                         # a basic (non-digest) prefix code
    yield "trailing material", dict(pre=good + "A", said=good + "A")
    yield "truncated", dict(pre=good[:-1], said=good[:-1])
    yield "basic prefix", dict(pre=key, said=key)
    yield "said differs", dict(said=Diger(ser=b"other", code=DigDex.Blake3_256).qb64)
    yield "bytes", dict(pre=good.encode(), said=good.encode())
    yield "empty", dict(pre="", said="")
    yield "sn one", dict(sn=1)
    yield "sn bool", dict(sn=False)
    yield "sn text", dict(sn="0")
    yield "sn float", dict(sn=0.0)
    yield "operation", dict(operation="identifiers.list")
    yield "keystore type", dict(keystore=("t", ""))
    yield "salt not digest", dict(pre=MtrDex.Salt_128 + "A" * 22, said=MtrDex.Salt_128 + "A" * 22)
    yield "nonzero pad bits", dict(pre=good[0] + "_" + good[2:], said=good[0] + "_" + good[2:])


@pytest.mark.parametrize("label, change", list(_bad_requests()), ids=[label for label, _ in _bad_requests()])
def test_g2_malformed_requests_fail_before_any_operation(label, change):
    good = Diger(ser=b"w151", code=DigDex.Blake3_256).qb64
    fields = dict(keystore=ids.KeystoreSelector(name="t"), pre=good, sn=0, said=good)
    fields.update(change)
    with pytest.raises((ValueError, TypeError)):
        go.GroupRequest(**fields)


def test_g2_forged_requests_are_refused_by_the_gateway_before_any_build(pending, counted):
    target = pending.target
    request = group_request(target)
    forged = object.__new__(go.GroupRequest)
    for name, value in (("operation", GROUP), ("keystore", request.keystore), ("pre", target.pre), ("sn", 1),
                        ("said", target.said)):
        object.__setattr__(forged, name, value)
    extra = group_request(target)
    object.__setattr__(extra, "verbose", True)
    wrong_op = group_request(target)
    object.__setattr__(wrong_op, "operation", "identifiers.list")
    for bad in (forged, extra, wrong_op, ids.ListRequest(keystore=request.keystore), None, {"pre": target.pre}):
        refused(sample(target, request=bad), "INVALID_REQUEST", "invalid_input")
    refused(sample(target, version=2), "INCOMPATIBLE_VERSION", "invalid_input")
    refused(sample(target, capability="groups.rotation"), "UNSUPPORTED_CAPABILITY", "invalid_input")
    refused(sample(target, capability="identifiers.list"), "INVALID_REQUEST", "invalid_input")
    refused(sample(target, credential="not-a-credential"), "INVALID_REQUEST", "invalid_input")
    assert counted.builds == [] and counted.factories == 0
    assert state(sample(target)) == go.PENDING
    assert len(counted.builds) == 1 and counted.factories == 1        # one operation per admitted sample


def test_g2_gateway_and_direct_reads_agree_in_every_state(scratch):
    group = fx.GroupFixture(scratch.root, "agree")
    target = group.propose()
    signed = group.cosign(target)
    for step in (None, fx.WITNESS_ESCROW, fx.COMPLETE):
        if step:
            group.accept(target, signed, stop=step)
        via, raw = sample(target), direct(target)
        assert thaw(via.value) == thaw(raw.value) and via.failure is raw.failure is None
        assert via.observation == raw.observation
    for bad in (dataclasses.replace(target, name="ghost"),):
        via, raw = sample(bad), direct(bad)
        assert via.failure == raw.failure and via.observation == raw.observation


def test_g2_the_binding_absent_disables_only_the_group(pending, monkeypatch):
    monkeypatch.setitem(sys.modules, gateway.GROUP_BINDING, None)
    assert [d.id for d in gateway.discover(versions=(1,)).descriptors] == ["identifiers.list"]
    refused(sample(pending.target), "UNSUPPORTED_CAPABILITY", "invalid_input")


# ---------------------------------------------------------------------------
# G1 · boundaries
# ---------------------------------------------------------------------------

def _imports(path):
    tree = ast.parse(Path(path).read_text())
    top, nested = [], []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                ["." * node.level + (node.module or "")]
            (top if node in tree.body else nested).extend(names)
    return top, nested


def _code(path):
    """Module source without docstrings: what the code does, not what it says."""
    tree = ast.parse(Path(path).read_text())
    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if isinstance(body, list) and body and isinstance(body[0], ast.Expr) \
                and isinstance(getattr(body[0], "value", None), ast.Constant) and isinstance(body[0].value.value, str):
            node.body = body[1:] or [ast.Pass()]
    return ast.unparse(tree)


def test_g1_static_import_boundaries():
    top, nested = _imports(SRC / "keri/cli/services/group_observation.py")
    assert sorted(top) == [".identifiers", ".types", "dataclasses", "types"]
    allowed = {"...core.coring", "...core.serdering", "...kering", "hio.base"}   # serdering: body integrity
    assert set(nested) <= allowed, set(nested) - allowed
    top, nested = _imports(SRC / "keri/cli/group_capability.py")
    assert top == [".gateway"] and nested == [".services"]
    text = _code(SRC / "keri/cli/services/group_observation.py")
    for banned in ("Habery", "Kevery", "Counselor", "Manager", "processEscrow", "Parser", ".rem(", ".put(",
                   ".pin(", ".add(", "write=True", "setVal", "delVal", "remVal", "verify=True",
                   "gateway", "common", "commands", "argparse", "print(", "input("):
        assert banned not in text, banned
    # every Serder the reader builds passes verify=False explicitly: the library
    # defaults verify=True on both the raw and the sad paths and logs the body on failure
    serders = [node for node in ast.walk(ast.parse(text)) if isinstance(node, ast.Call)
               and getattr(node.func, "id", getattr(node.func, "attr", "")).startswith("Serder")]
    assert serders and all(any(k.arg == "verify" and isinstance(k.value, ast.Constant) and k.value.value is False
                               for k in node.keywords) for node in serders), ast.unparse(serders[0])
    library = [p for p in (SRC / "keri").rglob("*.py") if p.relative_to(SRC / "keri").parts[0] != "cli"]
    reverse = [str(p) for p in library if any(m.startswith(("keri.cli", ".cli", "..cli"))
                                              for m in sum(_imports(p), []))]
    assert reverse == []                          # no library module imports the CLI


HEADLESS = r"""
import builtins, dataclasses, getpass, json, os, sys
import socket
events = []
SYSLOG = ("/var/run/syslog", "/dev/log")
def hook(event, args):
    if event == "socket.__new__":
        if args[1] != socket.AF_UNIX:
            events.append(event)
    elif event in ("socket.connect", "socket.bind"):
        if not (event == "socket.connect" and args[1] in SYSLOG):
            events.append(event)
    elif event.startswith(("socket.", "subprocess.", "os.exec", "os.posix_spawn", "os.fork", "pty.")) \
            or event in ("os.system", "os.startfile"):
        events.append(event)
sys.addaudithook(hook)
def refuse(*a, **k):
    raise AssertionError("interactive input attempted")
builtins.input = refuse
getpass.getpass = refuse
class Closed:
    def __getattr__(self, name):
        raise AssertionError("stdin touched")
sys.stdin = Closed()
root, src, result, pre = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
name = sys.argv[5]
heavy = ("lmdb", "hio.base", "hio.core", "keri.app", "keri.db", "keri.core", "keri.vdr",
         "keri.cli.services.identifiers", "keri.cli.services.group_observation", "keri.cli.services.runtime",
         "keri.cli.common")
ui = ("keri.cli.kli", "keri.cli.commands", "curses", "tty", "readline")
def loaded(prefixes):
    return sorted(m for m in sys.modules if any(m == p or m.startswith(p + ".") for p in prefixes))
already = set(loaded(ui + heavy))
import keri
if not os.path.realpath(keri.__file__).startswith(os.path.realpath(src) + os.sep):
    sys.stderr.write("P9: wrong source tree imported\n")
    sys.exit(97)
from keri.cli import gateway
manifest = gateway.discover(versions=(1,))
after_discovery = sorted(set(loaded(heavy + ui)) - already)
from keri.app import keeping, configing, notifying, storing
from keri.db import basing
from keri.vdr import eventing
for klas in (keeping.Keeper, basing.Baser, eventing.Reger, configing.Configer, notifying.Noter, storing.Mailboxer):
    klas.HeadDirPath = os.path.join(root, "primary")
    klas.AltHeadDirPath = os.path.join(root, "alt")
from keri.cli.services import group_observation as go, identifiers as ids, runtime
from keri.cli.services.types import RunPolicy
real, factories = go.group_operation, []
def counting(request, **kw):
    operation = real(request, **kw)
    def factory(*a, **k):
        factories.append(request.operation)
        return operation.factory(*a, **k)
    return dataclasses.replace(operation, factory=factory)
go.group_operation = counting
policy = RunPolicy(timeout_s=30.0, lock_timeout_s=0.0)
req = go.GroupRequest(keystore=ids.KeystoreSelector(name=name), pre=pre, sn=0, said=pre)
ok = gateway.invoke(version=1, capability="groups.inception", request=req, credential=None, policy=policy,
                    budget=runtime.begin_budget(policy))
admitted = len(factories)
denied = [gateway.invoke(version=v, capability=c, request=r, credential=None, policy=policy,
                         budget=runtime.begin_budget(policy)).failure.code
          for v, c, r in ((2, "groups.inception", req), (1, "identifiers.list", req),
                          (1, "groups.inception", ids.ListRequest(keystore=req.keystore)))]
with open(result, "w") as f:
    json.dump({"descriptors": [d.id for d in manifest.descriptors], "after_discovery": after_discovery,
               "ui": sorted(set(loaded(ui)) - already), "events": events, "value": dict(ok.value),
               "admitted": admitted, "after_denied": len(factories), "denied": denied}, f)
"""


def _env(root):
    home, tmp = os.path.join(root, "home"), os.path.join(root, "tmp")
    os.makedirs(home, exist_ok=True)
    os.makedirs(tmp, exist_ok=True)
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home, "TMPDIR": tmp, "LANG": "C.UTF-8",
            "NO_COLOR": "1", "PYTHONDONTWRITEBYTECODE": "1",
            "DYLD_FALLBACK_LIBRARY_PATH": os.environ.get("DYLD_FALLBACK_LIBRARY_PATH", "/opt/homebrew/lib")}


def test_g1_a_cold_headless_process_observes_the_pending_group_with_no_ui_stdin_or_network(pending, tmp_path):
    target = pending.target
    before = data_digests(target)
    result = tmp_path / "headless.json"
    proc = subprocess.run([sys.executable, "-B", "-c", HEADLESS, pending.root, str(SRC), str(result), target.pre,
                           target.name], cwd=str(tmp_path), env=_env(tmp_path), stdin=subprocess.DEVNULL,
                          capture_output=True, timeout=120, start_new_session=True)
    assert (proc.returncode, proc.stdout, proc.stderr) == (0, b"", b"")
    got = json.loads(result.read_text())
    assert got["descriptors"] == ["identifiers.list", GROUP]
    assert got["after_discovery"] == []          # discovery loads neither the service nor any store module
    assert got["ui"] == [] and got["events"] == []
    assert got["value"] == {"pre": target.pre, "sn": 0, "said": target.said, "state": "pending",
                            "reason": "partial_signatures"}
    assert got["admitted"] == 1 and got["after_denied"] == 1
    assert got["denied"] == ["INCOMPATIBLE_VERSION", "INVALID_REQUEST", "INVALID_REQUEST"]
    assert data_digests(target) == before
    assert state(sample(target)) == go.PENDING   # and again here after the cold process exited


# ---------------------------------------------------------------------------
# G5 · concurrency and recovery
# ---------------------------------------------------------------------------

def test_g5_a_writer_holding_the_claims_makes_the_sample_busy_then_a_fresh_sample_succeeds(pending, counted):
    target = pending.target
    with pending.hold():
        details = refused(sample(target), "KEYSTORE_BUSY", "busy")
        assert counted.factories == 0                 # nothing opened under the writer
    assert details.get("safe_to_repeat") in (None, True)
    assert state(sample(target)) == go.PENDING
    assert counted.factories == 1


def test_g5_duplicate_samples_are_fresh_and_read_only_while_pending(pending):
    target = pending.target
    before = data_digests(target)
    assert [state(sample(target)) for _ in range(3)] == [go.PENDING] * 3
    assert data_digests(target) == before            # zero reader writes to data.mdb, mode or inode


def test_g5_samples_follow_the_writer_and_never_claim_completion_early(scratch):
    group = fx.GroupFixture(scratch.root, "follow")
    target = group.propose()
    signed = group.cosign(target)
    seen = [state(sample(target))]
    group.accept(target, signed, stop=fx.WITNESS_ESCROW)
    seen.append(state(sample(target)))
    group.accept(target, signed)
    seen.append(state(sample(target)))
    assert seen == [go.PENDING, go.ACCEPTED, go.COMPLETE]


def test_g5_a_cancelled_or_expired_budget_runs_nothing(pending, counted):
    target = pending.target
    policy = _policy()
    cancel = Cancellation()
    cancel.mark()
    now = time.monotonic()
    refused(sample(target, budget=ExecutionBudget(started=now, deadline=now + 30, cancel=cancel)),
            "INTERRUPTED", "interrupted")
    refused(sample(target, policy=policy, budget=ExecutionBudget(started=now - 5, deadline=now - 1,
                                                                  cancel=Cancellation())),
            "OPERATION_TIMEOUT", "deadline")
    assert counted.factories == 0
    assert state(sample(target)) == go.PENDING


def test_g5_no_lease_is_retained_after_any_sample(pending):
    target = pending.target
    invalid_target = dataclasses.replace(target, name="ghost")
    sample(target), sample(invalid_target)
    with pending.hold(timeout_s=1.0):                # an exclusive writer gets the claims at once
        pass


# ---------------------------------------------------------------------------
# G7 · security and data
# ---------------------------------------------------------------------------

def test_g7_protected_keystores_need_the_right_credential_and_never_echo_it(scratch):
    group = fx.GroupFixture(scratch.root, "enc", bran=PASSCODE)
    target = group.propose()
    assert refused(sample(target), "INPUT_REQUIRED", "needs_input") == {"argument": "--passcode"}
    wrong = refused(sample(target, ids.Credential(SECRET)), "KEYSTORE_AUTH_FAILED", "authentication")
    assert wrong == {"resource_type": "keystore"}
    ok = sample(target, ids.Credential(PASSCODE))
    assert state(ok) == go.PENDING
    for outcome in (ok, sample(target, ids.Credential(SECRET))):
        text = repr(outcome) + json.dumps(thaw(outcome.value) if outcome.value else {}) + repr(outcome.failure)
        assert SECRET not in text and PASSCODE not in text


def test_g7_a_credential_for_an_unprotected_keystore_is_refused(pending):
    details = refused(sample(pending.target, ids.Credential(SECRET)), "PASSPHRASE_NOT_APPLICABLE", "invalid_input")
    assert details == {"argument": "--passcode"}


@pytest.mark.parametrize("name", ["../escape", "a/b", "bad\x1bname", "", ".."])
def test_g7_hostile_keystore_names_are_refused_before_any_store(scratch, name):
    with pytest.raises((ValueError, TypeError)):
        ids.KeystoreSelector(name=name)
    assert not os.path.exists(os.path.join(scratch.root, "primary", "keri", "ks"))


def test_g7_reads_leave_data_and_lock_identity_unchanged_across_states(scratch):
    from keri.app.keeping import Keeper
    from keri.cli.services.locking import lock_identity
    from keri.cli.services.storage import resolve_store_path
    group = fx.GroupFixture(scratch.root, "quiet")
    target = group.propose()
    path = resolve_store_path(Keeper, name=target.name).path
    identity = lock_identity(path=path)
    signed = group.cosign(target)
    for step in (None, fx.WITNESS_ESCROW, fx.COMPLETE):
        if step:
            group.accept(target, signed, stop=step)
        before, ev = data_digests(target), group.evidence()
        state(sample(target))
        assert data_digests(target) == before and group.evidence() == ev
        assert lock_identity(path=path) == identity
