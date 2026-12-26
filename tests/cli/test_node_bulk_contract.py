# -*- encoding: utf-8 -*-
"""
tests.cli.test_node_bulk_contract module

P8-CHO C and B join (W-134): the live contract of the hosted bulk registrar
P and observer O through the installed console script, on the joined heads of
W-132 (capture library and services) and W-133 (adapters, sidecars and the
two private bulk schemas).

A module world finalizes two genuine anchored multi-child updates of a real
issuer through ``keri.acdc.bulkcapture.finalizeCaptured`` into export
directories D1 (height 1) and D2 (height 2). Every command is the venv's
``kli`` in a child process with a private HOME and TMPDIR inside the test
sandbox (the custody contract's harness), so the installation lock root,
stores, fence and descriptors are real and disposable. D is handed to the
child with ``pass_fds``; no issuer memory crosses into any child.

- C1: P imports D in a fresh process; every published record is byte equal to
  the issuer's returned stream; the borrowed D is never written; the issuer's
  stores are unchanged by every command.
- C2: through ``kli``, a tampered medium (absent height, altered manifest,
  child order, truncated or appended CESR, missing historical threshold,
  wrong anchor, switched root, digest from the same medium) refuses before
  the passcode and before any registry exists, each within a watchdog bound.
- B1: fresh P and O init and enrollment export, provision, read-only
  publication and an empty mirror until sync, higher-pin revise with peer
  removal and epoch rotation; swapped enrollment, forged endpoint, foreign
  role, rogue table, wrong flags, stale epoch, pin rollback, FD alias,
  lock contention, a crash between environments, and the bulk markers
  refused by another role's detached start.
"""
import contextlib
import fcntl
import hashlib
import json
import os
import pathlib
import shutil
import stat
import time
from types import SimpleNamespace

import lmdb
import pytest

from keri.acdc import bulkpolicy as bp
from keri.acdc import bulkreading as br
from keri.acdc import mirroring as mr
from keri.acdc.bulkreading import PublishedBatch
from tests.acdc import test_bulkcapture as tbc
from tests.cli.services import test_node_custody as tc
from tests.cli.services.test_node_admission import sandbox  # noqa: F401  (fixture)
from tests.cli.services.test_node_custody import bulk, remotes  # noqa: F401  (fixtures)
from tests.cli.test_node_custody_contract import (INIT, PASS, PROVISION, address, clean, failed, head, init_ok,
                                                  kli, passcode, private, provision_doc, provision_ok,
                                                  result_errors, run_argv)
from tests.cli.services.test_node_custody import free_port

REGISTRAR_REVISE, OBSERVER_REVISE = ("node", "registrar", "revise"), ("node", "observer", "revise")
E1, E2, E3 = tc.E1, tc.E2, tc.E3
WATCHDOG = 120.0                       # seconds: every refusal must return well inside this bound


# ---------------------------------------------------------------------------
# harness
# ---------------------------------------------------------------------------

def bulk_kli(box, path, R, doc, *, role=None, capture=None, capture_fd=None, raw=None, pc=PASS, extra=()):
    """One custody leaf with M on its own descriptor and, when given, D on
    another (or an explicit descriptor number for the alias cases)."""
    mpath = private(box, raw if raw is not None else tc.canonical(doc))
    fds = [os.open(mpath, os.O_RDONLY)]
    try:
        argv = [*path, *address(R), *(["--role", role] if role else []), "--expected-aid", doc["aid"],
                "--manifest-fd", str(fds[0])]
        if capture is not None:
            fds.append(os.open(capture, os.O_RDONLY | os.O_DIRECTORY))
            argv += ["--capture-fd", str(fds[1])]
        elif capture_fd is not None:
            argv += ["--capture-fd", str(capture_fd)]
        argv += ["--yes", *(passcode(box, pc) if pc is not None else []), "--output", "json", *extra]
        start = time.monotonic()
        res = kli(box, *argv, fds=tuple(fds) + ((capture_fd,) if capture_fd is not None and capture_fd not in fds
                                                  else ()))
        res.took = time.monotonic() - start
        return res
    finally:
        for fd in fds:
            os.close(fd)


def ok(res, path, operation, role, aid, state):
    assert res.rc == 0 and res.err == "", (res.out, res.err[-800:])
    data = res.env["data"]
    assert data == {"schema_version": "1", "operation": operation, "role": role, "aid": aid, "state": state}
    assert result_errors(path, data) == []
    clean(res, PASS)


def refused(res, kind="invalid_state"):
    assert res.took < WATCHDOG
    err = failed(res, kind)
    clean(res, PASS)
    return err["code"]


def listing(path):
    return sorted(os.listdir(path))


def awaiting(R):
    with open(os.path.join(R, "run", ".custody-v1"), "rb") as f:
        rec = json.loads(f.read())
    return rec["phase"] == "awaiting" and listing(os.path.join(R, "keri")) == ["cf", "db", "ks"]


def fingerprint(path):
    """Every file's relative path, mode and SHA-256 below path."""
    out = {}
    for top, dirs, files in os.walk(path):
        dirs.sort()
        for name in sorted(files):
            p = os.path.join(top, name)
            with open(p, "rb") as f:
                out[os.path.relpath(p, path)] = (stat.S_IMODE(os.lstat(p).st_mode), hashlib.sha256(f.read()).hexdigest())
    return out


def capture_copy(box, src, label):
    """A private 0700 copy of an export directory, outside every head."""
    dst = os.path.join(box.root, "media", label)
    os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
    os.mkdir(dst, 0o700)
    for name in listing(src):
        shutil.copyfile(os.path.join(src, name), os.path.join(dst, name))
        os.chmod(os.path.join(dst, name), 0o600)
    return dst


def records(R):
    """The publication's records, read-only, after openPublication verified them."""
    with tc.service_db(R) as db:
        store = br._PublicationStore(name="svc", headDirPath=R).openExisting()
        try:
            state = bp.readService(db, role="publication")
            pin = br.decodeCheckpoint(json.dumps(state.policy["checkpoint"], separators=(",", ":")).encode())
            pub = br.openPublication(baser=store, db=db, checkpoint=pin)
            return pin, dict(pub._records)
        finally:
            store.close()


def mirror_empty(O, pin):
    with tc.service_db(O) as db:
        store = mr._MirrorStore(name="svc", headDirPath=O).openExisting()
        try:
            view = mr.openView(baser=store, db=db, checkpoint=pin, observation=None)
            return view.complete is None and view.fault == "unknown"
        finally:
            store.close()


@pytest.fixture
def box(sandbox):
    return SimpleNamespace(root=sandbox.root)


# ---------------------------------------------------------------------------
# B1 + C1: the live lifecycle
# ---------------------------------------------------------------------------

def test_b1_c1_live_registrar_and_observer_init_provision_and_revise_through_kli(box, remotes, bulk):
    issuer_before = fingerprint(os.path.dirname(bulk.d1))
    d1_before, d2_before = fingerprint(bulk.d1), fingerprint(bulk.d2)

    # fresh init: one identity each, the same three public frames with the selected role, no registry yet
    P, O1 = head(box, "P"), head(box, "O1")
    phttp, ohttp = free_port(), free_port()
    paid, pdoc = init_ok(box, P, "registrar", phttp, None)
    oaid, odoc = init_ok(box, O1, "observer", ohttp, None)
    for doc, role, aid in ((pdoc, "registrar", paid), (odoc, "observer", oaid)):
        e = json.loads(doc)
        assert (e["role"], e["aid"], len(e["evidence"])) == (role, aid, 3) and PASS.encode() not in doc
    assert awaiting(P) and awaiting(O1)

    o1 = tc.entry(odoc, ohttp)
    o2 = tc.remote_entry(remotes, "o2", free_port())
    pentry = tc.entry(pdoc, phttp)
    reader = tc.reader_entry(remotes)

    # P provision imports D1 in a process that never saw the issuer
    res = bulk_kli(box, PROVISION, P, tc.bulk_doc("provision", "registrar", paid, bulk, peers=[o1, o2]),
                   role="registrar", capture=bulk.d1)
    ok(res, PROVISION, "provision", "registrar", paid, "provisioned")
    assert listing(os.path.join(P, "run")) == ["node.lock"]
    assert listing(os.path.join(P, "keri")) == ["acdc", "cf", "db", "ks"]
    pin, recs = records(P)
    assert pin == bulk.pin1 and recs == {1: br.encodeRecord(bulk.published[0])}
    assert br.decodeRecord(recs[1]).stream == bulk.published[0].stream            # byte for byte
    # read-only: verifying the publication twice leaves the registry bytes unchanged
    reg = os.path.join(P, "keri", "acdc", "reg")
    before = fingerprint(reg)
    records(P)
    assert fingerprint(reg) == before

    # O provision: P as its one peer, one reader; an exact empty mirror until sync
    res = bulk_kli(box, PROVISION, O1, tc.bulk_doc("provision", "observer", oaid, bulk, peers=[pentry],
                                                   readers=[reader]), role="observer")
    ok(res, PROVISION, "provision", "observer", oaid, "provisioned")
    assert mirror_empty(O1, bulk.pin1)

    # P revise: a higher pin from D2, O2 removed, the epoch rotated
    res = bulk_kli(box, REGISTRAR_REVISE, P, tc.bulk_doc("registrar-revise", "registrar", paid, bulk, stage=2,
                                                         peers=[o1], prior=E1, epoch=E2), capture=bulk.d2)
    ok(res, REGISTRAR_REVISE, "registrar-revise", "registrar", paid, "revised")
    pin, recs = records(P)
    assert pin == bulk.pin2 and recs == {n: br.encodeRecord(b) for n, b in enumerate(bulk.published, 1)}
    with tc.service_db(P) as db:
        policy = bp.readService(db, role="publication").policy
        assert policy["peers"] == [o1["aid"]] and policy["epoch"] == E2

    # O revise: the trusted pin advances, the mirror stays empty
    res = bulk_kli(box, OBSERVER_REVISE, O1, tc.bulk_doc("observer-revise", "observer", oaid, bulk, stage=2,
                                                         peers=[pentry], readers=[reader], prior=E1, epoch=E2))
    ok(res, OBSERVER_REVISE, "observer-revise", "observer", oaid, "revised")
    assert mirror_empty(O1, bulk.pin2)

    # stale epoch and pin rollback: refused before the passcode and any fence
    for prior, stage, d in ((E1, 2, bulk.d2), (E2, 1, bulk.d1)):
        doc = tc.bulk_doc("registrar-revise", "registrar", paid, bulk, stage=stage, peers=[o1], prior=prior, epoch=E3)
        assert refused(bulk_kli(box, REGISTRAR_REVISE, P, doc, capture=d)) == "INVALID_STATE"
        assert listing(os.path.join(P, "run")) == ["node.lock"]

    # foreign role: each revise leaf on the other role's root, and mailbox revise on a bulk root
    doc = tc.bulk_doc("registrar-revise", "registrar", oaid, bulk, stage=2, peers=[pentry], prior=E2, epoch=E3)
    assert refused(bulk_kli(box, REGISTRAR_REVISE, O1, doc, capture=bulk.d2)) == "INVALID_STATE"
    doc = tc.bulk_doc("observer-revise", "observer", paid, bulk, stage=2, peers=[o1], readers=[reader],
                      prior=E2, epoch=E3)
    assert refused(bulk_kli(box, OBSERVER_REVISE, P, doc)) == "INVALID_STATE"
    deny = dict(schema_version="1", operation="mailbox-deny", role="mailbox", aid=paid, expected_epoch=E2,
                revoked=[reader["aid"]])
    res = bulk_kli(box, ("node", "mailbox", "deny"), P, deny)
    assert refused(res, "missing_resource") == res.env["error"]["code"]        # no mailbox policy on a P root
    assert listing(os.path.join(P, "run")) == ["node.lock"]

    # a rogue registry table, then a Baser table with wrong flags: both refuse revise read-only
    doc = tc.bulk_doc("registrar-revise", "registrar", paid, bulk, stage=2, peers=[o1], prior=E2, epoch=E3)
    env = lmdb.open(os.path.join(reg, "svc"), max_dbs=200)
    with env.begin(write=True) as txn:
        env.open_db(b"rogue.", txn=txn)
    assert refused(bulk_kli(box, REGISTRAR_REVISE, P, doc, capture=bulk.d2)) == "INVALID_STATE"
    with env.begin(write=True) as txn:
        txn.drop(env.open_db(b"rogue.", txn=txn), delete=True)
    env.close()
    env = lmdb.open(os.path.join(P, "keri", "db", "svc"), max_dbs=200)
    with env.begin(write=True) as txn:
        seen = env.open_db(b"bulkseen.", txn=txn)
        rows = list(txn.cursor(db=seen))
        txn.drop(seen, delete=True)
        again = env.open_db(b"bulkseen.", txn=txn, dupsort=True)
        for k, v in rows:
            txn.put(k, v, db=again)
    env.close()
    assert refused(bulk_kli(box, REGISTRAR_REVISE, P, doc, capture=bulk.d2)) == "INVALID_STATE"
    assert listing(os.path.join(P, "run")) == ["node.lock"]

    # C1: D is borrowed read-only and the issuer's own stores never change
    assert fingerprint(bulk.d1) == d1_before and fingerprint(bulk.d2) == d2_before
    assert fingerprint(os.path.dirname(bulk.d1)) == issuer_before


# ---------------------------------------------------------------------------
# B1: refusals on a pending registrar, each before the passcode and any fence
# ---------------------------------------------------------------------------

@pytest.fixture
def pending(box):
    R = head(box, "P")
    http = free_port()
    aid, doc = init_ok(box, R, "registrar", http, None)
    return SimpleNamespace(box=box, R=R, aid=aid, http=http, enrollment=doc)


def test_b1_swapped_enrollment_forged_endpoint_and_self_grants_refuse(pending, remotes, bulk):
    p = pending
    other = tc.remote_entry(remotes, "x", free_port())
    good = tc.remote_entry(remotes, "o", free_port())
    cases = {
        "swapped-enrollment": dict(good, evidence=other["evidence"]),
        "forged-endpoint": dict(good, http=good["http"] + 1 if good["http"] < 65535 else good["http"] - 1),
        "own-port": tc.remote_entry(remotes, "p", p.http),
        "self": dict(good, aid=p.aid),
        "issuer": dict(good, aid=bulk.issuer),
        "end-said": dict(good, end=other["end"]),
    }
    for name, peer in cases.items():
        res = bulk_kli(p.box, PROVISION, p.R, tc.bulk_doc("provision", "registrar", p.aid, bulk, peers=[peer]),
                       role="registrar", capture=bulk.d1)
        assert refused(res) == "INVALID_STATE", name
        assert awaiting(p.R), name


def tampered(bulk, name):
    b1, b2 = bulk.published
    return {
        "child-order": PublishedBatch(rip=b2.rip, event=b2.event, children=b2.children[::-1], stream=b2.stream),
        "truncated": PublishedBatch(rip=b2.rip, event=b2.event, children=b2.children, stream=b2.stream[:-7]),
        "appended": PublishedBatch(rip=b2.rip, event=b2.event, children=b2.children, stream=b2.stream + b2.stream),
        "threshold": PublishedBatch(rip=b2.rip, event=b2.event, children=b2.children,
                                    stream=tbc.dropSignature(b2.stream)),
        "wrong-anchor": PublishedBatch(rip=b2.rip, event=b1.event, children=b2.children, stream=b2.stream),
        "switched-root": PublishedBatch(rip=b2.rip, event=b2.event, children=b1.children, stream=b1.stream),
    }[name]


def forge(box, bulk, name):
    """A self-consistent copy of D2 with record 2 replaced, and the digest an
    attacker holding the medium would compute for it."""
    d = capture_copy(box, bulk.d2, name)
    good = [br.encodeRecord(b) for b in bulk.published]
    return d, tbc.rewrite(pathlib.Path(d), 2, tampered(bulk, name), good)


def test_c2_a_tampered_medium_refuses_before_the_passcode_and_any_registry(pending, remotes, bulk):
    """Against the separately held digest, every tampered medium refuses before
    the passcode; so does every structural or framing defect (W-116) even when
    M carries the medium's own digest. Each refusal returns inside the
    watchdog bound and leaves the root awaiting with no registry."""
    p = pending
    peer = tc.remote_entry(remotes, "o", free_port())
    offered = []
    for name in ("child-order", "truncated", "appended", "threshold", "wrong-anchor", "switched-root"):
        d, forged = forge(p.box, bulk, name)
        offered.append((name + "/held", d, bulk.m2))          # the medium against the held digest
        if name in ("truncated", "appended", "wrong-anchor"):
            offered.append((name + "/own", d, forged))        # structural: refused whatever digest M carries
    d = capture_copy(p.box, bulk.d2, "manifest")
    path = os.path.join(d, "manifest-0000000000000002.json")
    with open(path, "rb") as f:
        altered = f.read().replace(b'"v":1', b'"v":2')
    with open(path, "wb") as f:
        f.write(altered)
    offered.append(("altered-manifest/held", d, bulk.m2))
    offered.append(("altered-manifest/own", d, tbc.sha(altered)))
    d = capture_copy(p.box, bulk.d2, "absent")
    os.unlink(os.path.join(d, "b:0000000000000001"))
    offered.append(("absent-height", d, bulk.m2))
    d = capture_copy(p.box, bulk.d2, "beside")
    with open(os.path.join(d, "manifest.sha256"), "w") as f:
        f.write(bulk.m2)
    os.chmod(os.path.join(d, "manifest.sha256"), 0o600)
    offered.append(("digest-from-medium", d, bulk.m2))
    offered.append(("pin-vs-height", bulk.d1, bulk.m1))     # D1 under the pin of height 2

    for name, d, digest in offered:
        doc = tc.bulk_doc("provision", "registrar", p.aid, bulk, stage=2, peers=[peer])
        doc["capture"] = digest
        res = bulk_kli(p.box, PROVISION, p.R, doc, role="registrar", capture=d)
        assert refused(res) == "INVALID_STATE", name
        assert awaiting(p.R), name

    # the intact medium is still accepted afterwards: the refusals left nothing behind
    res = bulk_kli(p.box, PROVISION, p.R, tc.bulk_doc("provision", "registrar", p.aid, bulk, stage=2, peers=[peer]),
                   role="registrar", capture=bulk.d2)
    ok(res, PROVISION, "provision", "registrar", p.aid, "provisioned")
    assert records(p.R)[0] == bulk.pin2


def baser_tables(R):
    """The named tables of R's service Baser, read-only."""
    env = lmdb.open(os.path.join(R, "keri", "db", "svc"), readonly=True, lock=False, max_dbs=0)
    try:
        with env.begin() as txn:
            return {k for k, _ in txn.cursor()}
    finally:
        env.close()


@pytest.mark.parametrize("name", ["child-order", "threshold", "switched-root"])
def test_c2_an_authenticated_but_unsound_medium_refuses_after_the_credential_under_the_fence(
        pending, remotes, bulk, name):
    """M authenticates the digest of a well framed, self-consistent medium
    whose signatures, children or root do not replay. The structural survey
    before the passcode cannot see this (those refusals stay awaiting, above).
    After the credential verifies, the issuer KEL and peer evidence are
    imported under the applying fence, then the full replay refuses before
    any publication: exit 5, the fence retained, no registry, TEL or bulk
    policy, no retry (W-134/Q1, architect #5948 ruling a)."""
    p = pending
    peer = tc.remote_entry(remotes, "o", free_port())
    d, forged = forge(p.box, bulk, name)
    doc = tc.bulk_doc("provision", "registrar", p.aid, bulk, stage=2, peers=[peer])
    doc["capture"] = forged
    before = baser_tables(p.R)
    res = bulk_kli(p.box, PROVISION, p.R, doc, role="registrar", capture=d)
    assert refused(res) == "INVALID_STATE"
    with open(os.path.join(p.R, "run", ".custody-v1"), "rb") as f:
        assert json.loads(f.read())["phase"] == "applying"                   # retained: no automatic recovery
    assert listing(os.path.join(p.R, "keri")) == ["cf", "db", "ks"]         # no registry and no TEL rows
    after = baser_tables(p.R)
    assert not {b"bulkpolicy.", b"bulkbind.", b"bulkseen."} & after         # no bulk policy published
    # possible local changes, reported: the issuer KEL and the peer's evidence are now accepted rows
    assert before <= after
    with tc.service_db(p.R) as db:
        assert db.states.get(keys=bulk.issuer) is not None
        assert db.states.get(keys=peer["aid"]) is not None


def unsafe(res, argument="--capture-fd"):
    """Exit 4 before the passcode is read, naming the descriptor when one is to blame."""
    err = failed(res, "authentication")
    assert err["code"] == "INVALID_PERMISSIONS" and err["details"]["argument"] == argument, err
    clean(res, PASS)


def test_b1_the_capture_descriptor_is_checked_before_any_secret(pending, remotes, bulk):
    p = pending
    doc = tc.bulk_doc("provision", "registrar", p.aid, bulk, peers=[tc.remote_entry(remotes, "o", free_port())])
    # missing on a registrar, or present on an observer: usage, before any input
    for res in (bulk_kli(p.box, PROVISION, p.R, doc, role="registrar"),
                bulk_kli(p.box, PROVISION, p.R, dict(doc, role="observer"), role="observer", capture=bulk.d1)):
        err = failed(res, "invalid_input")
        assert err["code"] == "INVALID_ARGUMENT" and err["details"]["argument"] == "--capture-fd"
    # D aliasing R or its run directory, a group-readable D, and D on the manifest's own descriptor
    for target in (p.R, os.path.join(p.R, "run")):
        unsafe(bulk_kli(p.box, PROVISION, p.R, doc, role="registrar", capture=target))
    loose = capture_copy(p.box, bulk.d1, "loose")
    os.chmod(loose, 0o750)
    unsafe(bulk_kli(p.box, PROVISION, p.R, doc, role="registrar", capture=loose))
    mfd = os.open(private(p.box, tc.canonical(doc)), os.O_RDONLY)
    try:
        argv = [*PROVISION, *address(p.R), "--role", "registrar", "--expected-aid", p.aid, "--manifest-fd", str(mfd),
                "--capture-fd", str(mfd), "--yes", *passcode(p.box), "--output", "json"]
        unsafe(kli(p.box, *argv, fds=(mfd,)), argument=None)
    finally:
        os.close(mfd)
    assert awaiting(p.R)


def test_b1_lock_contention_is_busy_within_the_bounded_wait(pending, remotes, bulk):
    p = pending
    doc = tc.bulk_doc("provision", "registrar", p.aid, bulk, peers=[tc.remote_entry(remotes, "o", free_port())])
    fd = os.open(os.path.join(p.R, "run", "node.lock"), os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        res = bulk_kli(p.box, PROVISION, p.R, doc, role="registrar", capture=bulk.d1)
    finally:
        os.close(fd)
    assert refused(res, "busy") == "KEYSTORE_BUSY" and res.took < 15.0
    assert awaiting(p.R)


CRASH = """
from keri.acdc import bulkpolicy as _bp


def _crash(*args, **kwargs):
    raise _bp.BulkPolicyError("service-invalid")     # after the registry import, before the Baser commit


_bp.writeService = _crash
"""


def test_b1_a_crash_between_environments_keeps_the_applying_fence(pending, remotes, bulk):
    p = pending
    inject = os.path.join(p.box.root, "inject")
    os.mkdir(inject, 0o700)
    with open(os.path.join(inject, "sitecustomize.py"), "w") as f:
        f.write(CRASH)
    doc = tc.bulk_doc("provision", "registrar", p.aid, bulk, peers=[tc.remote_entry(remotes, "o", free_port())])
    mpath = private(p.box, tc.canonical(doc))
    fds = [os.open(mpath, os.O_RDONLY), os.open(bulk.d1, os.O_RDONLY | os.O_DIRECTORY)]
    try:
        argv = [*PROVISION, *address(p.R), "--role", "registrar", "--expected-aid", p.aid, "--manifest-fd",
                str(fds[0]), "--capture-fd", str(fds[1]), "--yes", *passcode(p.box), "--output", "json"]
        res = kli(p.box, *argv, fds=tuple(fds), extra_path=inject)
    finally:
        for fd in fds:
            os.close(fd)
    assert res.rc != 0 and res.env["ok"] is False
    clean(res, PASS)
    with open(os.path.join(p.R, "run", ".custody-v1"), "rb") as f:
        assert json.loads(f.read())["phase"] == "applying"
    # a fresh process: provision and revise both meet the fence; no automatic recovery
    for path, operation, prior, role in ((PROVISION, "provision", None, "registrar"),
                                         (REGISTRAR_REVISE, "registrar-revise", E1, None)):
        d = dict(doc, operation=operation, prior=prior, epoch=E2 if prior else E1)
        assert refused(bulk_kli(p.box, path, p.R, d, role=role, capture=bulk.d1)) == "INVALID_STATE"
    with open(os.path.join(p.R, "run", ".custody-v1"), "rb") as f:
        assert json.loads(f.read())["phase"] == "applying"


@pytest.mark.parametrize("marker", [b"bulkpolicy.", b"bulkbind.", b"bulkseen."])
def test_b1_bulk_markers_block_another_roles_run_and_detached_start(box, remotes, marker):
    R = head(box)
    http = free_port()
    aid, _doc = init_ok(box, R, "watcher", http, None)
    provision_ok(box, R, "watcher", aid, provision_doc(remotes, "watcher", aid))
    env = lmdb.open(os.path.join(R, "keri", "db", "svc"), max_dbs=200)
    with env.begin(write=True) as txn:
        env.open_db(marker, txn=txn)
    env.close()
    res = kli(box, "node", "run", *run_argv(R, "watcher", aid, http, None, "--duration", "1"), *passcode(box),
              "--output", "json")
    assert failed(res, "invalid_state")["code"] == "INVALID_STATE"
    res = kli(box, "node", "start", *run_argv(R, "watcher", aid, http, None), *passcode(box), "--output", "json")
    assert failed(res, "invalid_state")["code"] == "INVALID_STATE"
    assert "node.pid" not in listing(os.path.join(R, "run"))


def test_b1_init_refuses_a_bulk_role_with_tcp(box):
    R = head(box)
    path = private(box)
    fd = os.open(path, os.O_WRONLY)
    try:
        res = kli(box, *INIT, *address(R), "--role", "registrar", "--http", str(free_port()), "--tcp",
                  str(free_port()), "--enrollment-fd", str(fd), "--yes", *passcode(box), "--output", "json",
                  fds=(fd,))
    finally:
        os.close(fd)
    assert failed(res, "invalid_input")
    assert listing(R) == []
