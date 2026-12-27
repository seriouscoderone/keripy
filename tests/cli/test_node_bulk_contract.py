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
    # read-only: verifying the publication again returns the same records and leaves the registry
    # unchanged. W-101 P7-R1:159 lets a read-only reader touch lock.mdb (LMDB locking stays on: the
    # open records its reader slot), so only svc/lock.mdb's digest is exempt; the file set, every
    # mode, data.mdb's digest and lock.mdb's own identity (device, inode, mode) must not change.
    reg = os.path.join(P, "keri", "acdc", "reg")
    lock = os.path.join(reg, "svc", "lock.mdb")

    def identity(path):
        st = os.lstat(path)
        return st.st_dev, st.st_ino, stat.S_IMODE(st.st_mode)

    before, held = fingerprint(reg), identity(lock)
    assert "svc/data.mdb" in before and "svc/lock.mdb" in before
    assert records(P) == (pin, recs)
    after = fingerprint(reg)
    assert sorted(after) == sorted(before)                                          # the same files
    assert {k: m for k, (m, _d) in after.items()} == {k: m for k, (m, _d) in before.items()}
    assert {k: v for k, v in after.items() if k != "svc/lock.mdb"} == {
        k: v for k, v in before.items() if k != "svc/lock.mdb"}                   # data.mdb byte for byte
    assert identity(lock) == held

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


# ---------------------------------------------------------------------------
# P8-H and N4 join (W-137): the live registrar runtime through kli
# ---------------------------------------------------------------------------
#
# W-135 (the registrar servant, replay and driver) joined with W-136 (the run
# and start adapters and the frozen v4 schemas). P is initialized and
# provisioned through kli from a three-update export, then served by kli
# node run (explicit flags, NDJSON) and by kli node start / status / stop (a
# v4 profile). An enrolled observer O signs real /bulk/page requests over
# loopback and verifies P's signed replies against P's key.

import select  # noqa: E402
import signal  # noqa: E402
import socket  # noqa: E402

from keri.acdc import bulkcapture as bc  # noqa: E402
from keri.app import bulkwiring as bw  # noqa: E402
from keri.core import Diger, Noncer  # noqa: E402
from keri.cli.services import node_enrollment as ne  # noqa: E402
from tests.cli.test_node_run_contract import VALID  # noqa: E402

RUN, START = ("node", "run"), ("node", "start")


def stage3(w):
    """U3: one issuance in C, anchored but not finalized (a third update, so
    a page sequence has a middle)."""
    acdc = tbc.acdcmap(israid=w.hab.pre, regid=w.C.regk, attribute=dict(d="", role="c"), iseaid=w.hab.pre)
    _, event = w.reg.issue(w.C, acdc)
    u3 = w.reg.stageBulk(w.master, [event])
    w.hab.interact(data=[u3.seal])
    return u3


@pytest.fixture(scope="module")
def bulk3(tmp_path_factory):
    """A genuine issuer's three anchored updates finalized into D3 (height 3)."""
    base = tmp_path_factory.mktemp("w137-bulk")
    with pytest.MonkeyPatch.context() as mp:
        tbc.redirect(mp, base)
        d3, fd3 = tbc.exportDir(base, "d3")
        try:
            with tbc.issuerWorld(base / "issuer") as w:
                updates = [tbc.build(w)]
                bc.finalizeCaptured(registrar=w.reg, batch=updates[0], directory=fd3)
                updates.append(tbc.stage2(w))
                bc.finalizeCaptured(registrar=w.reg, batch=updates[1], directory=fd3)
                updates.append(stage3(w))
                _, _, m3 = bc.finalizeCaptured(registrar=w.reg, batch=updates[2], directory=fd3)
                kel = [ne.b64(m) for m in w.hby.db.clonePreIter(pre=w.hab.pre)]
                issuer, published = w.hab.pre, w.reg.publishedBatches(w.master)
        finally:
            os.close(fd3)
    last = ne.verify_frame(kel[-1])[1].serder

    def pin(n):
        u = updates[n]
        return br.Checkpoint(issuer=issuer, masterRipSaid=published[n].rip.said, tuid=u.tuid,
                             lastMasterSn=u.event.sn, lastUpdateSaid=u.event.said, mainRoot=u.mainRoot,
                             kelSn=last.sn, kelSaid=last.said, capturedUtc="2026-12-20T00:00:00.000000+00:00")
    assert len(published) == 3
    return SimpleNamespace(issuer=issuer, d3=d3, m3=m3, kel=kel, pin3=pin(2), pin1=pin(0), published=published)


def served(box, remotes, bulk3, label="P"):
    """P initialized and provisioned at pin 3 through kli, with one enrolled
    nontransferable observer O whose signing habitat stays in this process."""
    P = head(box, label)
    http = free_port()
    aid, _doc = init_ok(box, P, "registrar", http, None)
    o = tc.remote_entry(remotes, "lo-" + label, free_port())
    doc = dict(schema_version="1", operation="provision", role="registrar", aid=aid, prior=None, epoch=E1,
               checkpoint=json.loads(br.encodeCheckpoint(bulk3.pin3)), capture=bulk3.m3, peers=[o], readers=[],
               kel=bulk3.kel, observation=None)
    ok(bulk_kli(box, PROVISION, P, doc, role="registrar", capture=bulk3.d3), PROVISION, "provision", "registrar",
       aid, "provisioned")
    return SimpleNamespace(R=P, aid=aid, http=http, o=remotes.habByName("lo-" + label), pin=bulk3.pin3)


def page_request(p, cursor, *, signer=None, dt=None, dst=None, checkpoint=None):
    signer = signer or p.o
    signed = bw.pageRequest(sender=signer.pre, sign=lambda raw: signer.sign(raw, indexed=False)[0],
                            dst=dst or p.aid, epoch=E1, checkpoint=checkpoint or p.pin, cursor=cursor,
                            dt=time.time_ns() // 1000 if dt is None else dt, nonce=Noncer().qb64)
    return signed, bw.encodeRequest(signed, port=p.http, path=bw.PAGE_PATH, dst=dst or p.aid)


def exchange(port, raw):
    """One request on a fresh loopback connection; every byte until close."""
    with socket.create_connection(("127.0.0.1", port), timeout=20) as sock:
        sock.sendall(raw)
        out = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                return out
            out += chunk


def status_of(raw):
    return raw[:12].decode("ascii", "replace")


def fetch(p, cursor, **kw):
    signed, raw = page_request(p, cursor, **kw)
    got = bw.decodeResponse(exchange(p.http, raw), limit=bw.PAGE_REPLY_MAX)
    return signed, raw, bw.verifyPageReply(got.body, got.attachment, sender=p.aid, dst=p.o.pre)


class Foreground:
    """kli node run --output ndjson in a child: the ready item, then the rest."""

    def __init__(self, box, p, duration, *, extra=()):
        self.proc = kli(box, *RUN, *run_argv(p.R, "registrar", p.aid, p.http, None, "--duration", str(duration)),
                        *passcode(box), "--output", "ndjson", *extra, popen=True)

    def ready(self, timeout=90.0):
        ready, _, _ = select.select([self.proc.stdout], [], [], timeout)
        assert ready, "no ready item"
        return json.loads(self.proc.stdout.readline())

    def finish(self, timeout=90.0):
        out, err = self.proc.communicate(timeout=timeout)
        return self.proc.returncode, [json.loads(line) for line in out.decode().splitlines() if line], err.decode()

    def kill(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGKILL)
            self.proc.wait(30)


def check_ready4(data, p):
    VALID["ready-v4"].validate(data)
    assert data == {"schema_version": "4", "kind": "keri.node.ready", "role": "registrar", "pid": data["pid"],
                    "generation": data["generation"], "aid": p.aid, "ports": {"http": p.http, "tcp": None},
                    "oobis": []}
    return data


def check_stopped4(data, ready):
    VALID["stopped-v4"].validate(data)
    assert data == {"schema_version": "4", "kind": "keri.node.stopped", "role": "registrar",
                    "generation": ready["generation"], "aid": ready["aid"], "reason": "duration-expired"}


def listenable(port):
    """No listener holds port: a fresh socket binds and listens on it (server-closed
    connections may linger in TIME_WAIT, which SO_REUSEADDR admits, as in the daemon contract)."""
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))
        s.listen(1)
    return True


def released(p):
    """R3 and R9 after the node: the port is free again and only the stable lock remains."""
    assert listenable(p.http)
    assert listing(os.path.join(p.R, "run")) == ["node.lock"]


def test_n_h1_h2_live_registrar_run_serves_signed_pages_and_refuses_through_kli(box, remotes, bulk3):
    p = served(box, remotes, bulk3)
    outsider = remotes.habByName("x") or remotes.makeHab(name="x", transferable=False)
    child = Foreground(box, p, 12)
    try:
        first = child.ready()
        assert first["ok"] is True and first["command"] == "kli node run"
        assert (first["meta"]["record_type"], first["meta"]["sequence"]) == ("item", 0)
        ready = check_ready4(first["data"], p)
        assert ready["pid"] == child.proc.pid and child.proc.poll() is None

        # H1: independent signed transcripts, first, middle, final and terminal
        cursor, pages, signed = br.startCursor(p.pin), [], []
        for _ in range(4):
            request, raw, got = fetch(p, cursor)
            assert (got.request, got.epoch, got.checkpoint, got.priorCursor) == (request.said, E1, p.pin, cursor)
            pages.append(got)
            signed.append(raw)
            cursor = got.nextCursor
        assert [g.done for g in pages] == [False, False, True, True]
        assert [g.batch for g in pages[:3]] == [br.encodeRecord(b) for b in bulk3.published]
        assert pages[3].batch is None and pages[3].nextCursor == pages[3].priorCursor

        # H2: an identical request is a replay, inside the run
        replayed = exchange(p.http, signed[0])
        assert status_of(replayed) == "HTTP/1.1 403" and replayed.endswith(b"\r\n\r\n")
        now = time.time_ns() // 1000
        refusals = {
            "stale": page_request(p, br.startCursor(p.pin), dt=now - 31_000_000)[1],
            "future": page_request(p, br.startCursor(p.pin), dt=now + 31_000_000)[1],
            "unenrolled": page_request(p, br.startCursor(p.pin), signer=outsider)[1],
            "destination": page_request(p, br.startCursor(p.pin), dst=outsider.pre)[1],
            "pin": page_request(p, br.startCursor(bulk3.pin1), checkpoint=bulk3.pin1)[1],
            "cursor": page_request(p, br.Cursor(p.pin.masterRipSaid, p.pin.tuid, 1,
                                                 Diger(ser=b"w137-forged-cursor").qb64))[1],
            "oversize": b"POST /bulk/page HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 16385\r\n\r\n"
                        + b"{" * 16385,
            "malformed": b"POST /bulk/page HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}",
        }
        got = {label: status_of(exchange(p.http, raw)) for label, raw in refusals.items()}
        assert got == {"stale": "HTTP/1.1 403", "future": "HTTP/1.1 403", "unenrolled": "HTTP/1.1 403",
                       "destination": "HTTP/1.1 403", "pin": "HTTP/1.1 409", "cursor": "HTTP/1.1 409",
                       "oversize": "HTTP/1.1 413", "malformed": "HTTP/1.1 400"}, got
        # ambiguous framing closes with no response at all
        assert exchange(p.http, b"POST /bulk/page HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n") == b""
        assert exchange(p.http, b"POST /bulk/page HTTP/1.1\r\nContent-Length: 01\r\n\r\n{") == b""
        assert child.proc.poll() is None                                # nothing above ended the node

        code, rest, err = child.finish()
    finally:
        child.kill()
    assert code == 0 and err == "" and len(rest) == 1, (code, err[-600:])
    final = rest[0]
    assert (final["meta"]["record_type"], final["meta"]["sequence"], final["meta"]["exit_code"]) == ("result", 1, 0)
    check_stopped4(final["data"], ready)
    released(p)
    clean(SimpleNamespace(out=json.dumps(first) + json.dumps(final), err=err), PASS)

    # H2 across a restart: the durable row still replays; a fresh request still serves
    child = Foreground(box, p, 3)
    try:
        again = check_ready4(child.ready()["data"], p)
        assert again["generation"] != ready["generation"]
        assert status_of(exchange(p.http, signed[0])) == "HTTP/1.1 403"
        _, _, fresh = fetch(p, br.startCursor(p.pin))
        assert fresh.batch == br.encodeRecord(bulk3.published[0])
        code, rest, err = child.finish()
    finally:
        child.kill()
    assert code == 0 and rest[-1]["data"]["kind"] == "keri.node.stopped", (code, err[-600:])
    released(p)


def test_n_detached_registrar_start_status_stop_through_a_v4_profile(box, remotes, bulk3):
    p = served(box, remotes, bulk3, label="Q")
    profile = private(box, json.dumps({"schema_version": "4", "kind": "keri.node.profile", "role": "registrar",
                                       "head_dir": p.R, "name": "svc", "base": "", "alias": "node",
                                       "http_port": p.http, "tcp_port": None}).encode())
    res = kli(box, *START, "--role", "registrar", "--node", profile, "--expected-aid", p.aid, "--yes",
              *passcode(box), "--output", "json")
    assert res.rc == 0 and res.err == "", (res.out, res.err[-800:])
    ready = check_ready4(res.env["data"], p)
    stopped = False
    try:
        assert ready["pid"] != os.getpid()
        st = kli(box, "node", "status", "--head-dir", p.R, "--output", "json")
        assert st.env["data"] == {"schema_version": "1", "kind": "keri.node.status", "state": "ready",
                                  "pid": ready["pid"], "generation": ready["generation"]}
        _, _, got = fetch(p, br.startCursor(p.pin))                    # the detached node serves
        assert got.batch == br.encodeRecord(bulk3.published[0]) and not got.done
        res = kli(box, "node", "stop", "--head-dir", p.R, "--yes", "--generation", ready["generation"],
                  "--output", "json")
        assert res.rc == 0 and res.env["data"] == {"schema_version": "1", "kind": "keri.node.stop",
                                                   "generation": ready["generation"], "state": "stopped"}
        stopped = True
    finally:
        if not stopped:
            kli(box, "node", "stop", "--head-dir", p.R, "--yes", "--generation", ready["generation"],
                "--output", "json")
    deadline, gone = time.monotonic() + 30, False
    while not gone and time.monotonic() < deadline:
        try:
            os.kill(ready["pid"], 0)
        except ProcessLookupError:
            gone = True
        else:
            time.sleep(0.1)
    assert gone, "the detached registrar is still alive after stop"
    st = kli(box, "node", "status", "--head-dir", p.R, "--output", "json")
    assert st.env["data"]["state"] == "absent"
    assert listenable(p.http)


def test_n_registrar_run_refuses_tcp_a_wrong_aid_and_another_role_on_p(box, remotes, bulk3):
    p = served(box, remotes, bulk3, label="W")
    res = kli(box, *RUN, *run_argv(p.R, "registrar", p.aid, p.http, free_port(), "--duration", "1"),
              *passcode(box), "--output", "json")
    assert failed(res, "invalid_input")["code"] == "INVALID_ARGUMENT"
    res = kli(box, *RUN, *run_argv(p.R, "registrar", p.o.pre, p.http, None, "--duration", "1"),
              *passcode(box), "--output", "json")
    assert failed(res, "invalid_state")["code"] == "INVALID_STATE"
    res = kli(box, *RUN, *run_argv(p.R, "watcher", p.aid, p.http, None, "--duration", "1"),
              *passcode(box), "--output", "json")
    assert failed(res, "invalid_state")["code"] == "INVALID_STATE"
    assert listing(os.path.join(p.R, "run")) == ["node.lock"]


# ---------------------------------------------------------------------------
# P8-O and N5 join (W-140): the live observer runtime through kli
# ---------------------------------------------------------------------------
#
# W-138 (the observer worker, lookup plane and driver) joined with W-139 (the
# run and start adapters and the frozen v5 schemas). P and O are initialized
# and provisioned through kli, each enrolled as the other's one peer, at a
# fresh pin of the three-update export. P serves through kli node run; O runs
# through kli node run (explicit flags, NDJSON) or kli node start / status /
# stop (a v5 profile). Its sync worker mirrors P over loopback, and an enrolled
# reader asks signed /bulk/lookup questions with the per-start challenge it
# reads from R/run/bulk-reader.json.

import threading  # noqa: E402
from dataclasses import replace  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402

READER = "bulk-reader.json"
UNKNOWN_REGISTRY = "E" + "A" * 43


def utc(delta=0.0):
    return (datetime.now(timezone.utc) + timedelta(seconds=delta)).isoformat(timespec="microseconds")


def observing(box, remotes, bulk3, label, *, provision_p=True, captured=-5.0, observed=-1.0):
    """P and O through kli at bulk3's third update, the pin captured and the
    issuer KEL observed the given seconds ago; one enrolled reader on O."""
    pin = replace(bulk3.pin3, capturedUtc=utc(captured))
    P, O = head(box, "P" + label), head(box, "O" + label)
    phttp, ohttp = free_port(), free_port()
    paid, pdoc = init_ok(box, P, "registrar", phttp, None)
    oaid, odoc = init_ok(box, O, "observer", ohttp, None)
    pentry, oentry = tc.entry(pdoc, phttp), tc.entry(odoc, ohttp)
    reader = tc.reader_entry(remotes, "rd-" + label)
    if provision_p:
        doc = dict(schema_version="1", operation="provision", role="registrar", aid=paid, prior=None, epoch=E1,
                   checkpoint=json.loads(br.encodeCheckpoint(pin)), capture=bulk3.m3, peers=[oentry], readers=[],
                   kel=bulk3.kel, observation=None)
        ok(bulk_kli(box, PROVISION, P, doc, role="registrar", capture=bulk3.d3), PROVISION, "provision",
           "registrar", paid, "provisioned")
    doc = dict(schema_version="1", operation="provision", role="observer", aid=oaid, prior=None, epoch=E1,
               checkpoint=json.loads(br.encodeCheckpoint(pin)), capture=None, peers=[pentry], readers=[reader],
               kel=bulk3.kel, observation=[bulk3.issuer, pin.kelSn, pin.kelSaid, utc(observed)])
    ok(bulk_kli(box, PROVISION, O, doc, role="observer"), PROVISION, "provision", "observer", oaid, "provisioned")
    child = bulk3.published[0].children[0]
    return SimpleNamespace(P=P, paid=paid, phttp=phttp, O=O, oaid=oaid, ohttp=ohttp, pin=pin,
                           reader=remotes.habByName("rd-" + label),
                           registry=child.sad.get("rd") or child.said, sn=child.sn, said=child.said)


class Running:
    """kli node run --role <role> --output ndjson in a child."""

    def __init__(self, box, R, role, aid, http, duration):
        self.proc = kli(box, *RUN, *run_argv(R, role, aid, http, None, "--duration", str(duration)),
                        *passcode(box), "--output", "ndjson", popen=True)

    ready = Foreground.ready
    finish = Foreground.finish
    kill = Foreground.kill


def check_ready5(data, x):
    VALID["ready-v5"].validate(data)
    assert data == {"schema_version": "5", "kind": "keri.node.ready", "role": "observer", "pid": data["pid"],
                    "generation": data["generation"], "aid": x.oaid, "ports": {"http": x.ohttp, "tcp": None},
                    "oobis": []}
    for other in ("ready", "ready-v2", "ready-v3", "ready-v4"):
        assert not VALID[other].is_valid(data)                       # one role, one version
    return data


def check_stopped5(data, ready):
    VALID["stopped-v5"].validate(data)
    assert data == {"schema_version": "5", "kind": "keri.node.stopped", "role": "observer",
                    "generation": ready["generation"], "aid": ready["aid"], "reason": "duration-expired"}


def challenge_file(x, ready):
    """The per-start challenge: 0600, canonical, this start's generation."""
    path = os.path.join(x.O, "run", READER)
    st = os.lstat(path)
    with open(path, "rb") as f:
        raw = f.read()
    doc = json.loads(raw)
    assert stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600
    assert raw == (json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n").encode()
    assert set(doc) == {"aid", "epoch", "generation"} and doc["aid"] == x.oaid
    assert doc["generation"] == ready["generation"] and len(doc["epoch"]) == 64 and int(doc["epoch"], 16) >= 0
    assert doc["epoch"] == doc["epoch"].lower()
    return doc["epoch"]


def lookup_request(x, challenge, registry, sn, *, signer=None, dt=None, dst=None):
    signer = signer or x.reader
    signed = bw.lookupRequest(sender=signer.pre, sign=lambda raw: signer.sign(raw, indexed=False)[0],
                              dst=dst or x.oaid, epoch=challenge, nonce=Noncer().qb64, registry=registry, sn=sn,
                              dt=time.time_ns() // 1000 if dt is None else dt)
    return signed, bw.encodeRequest(signed, port=x.ohttp, path=bw.LOOKUP_PATH, dst=dst or x.oaid)


def ask(x, challenge, registry, sn):
    """One signed lookup; the verified result, bound to this request and start."""
    signed, raw = lookup_request(x, challenge, registry, sn)
    got = bw.decodeResponse(exchange(x.ohttp, raw), limit=bw.LOOKUP_REPLY_MAX)
    reply = bw.verifyLookupReply(got.body, got.attachment, sender=x.oaid, dst=x.reader.pre)
    assert reply.request == signed.said and reply.epoch == challenge
    assert list(reply.result) == list(bw.RESULT_FIELDS)
    return reply.result


def synced(x, challenge, registry, sn, timeout=30.0):
    """The answer once the startup round has published the mirrored pin."""
    deadline = time.monotonic() + timeout
    while True:
        result = ask(x, challenge, registry, sn)
        if result["checkpoint"] is not None or time.monotonic() >= deadline:
            return result
        time.sleep(0.2)


def mirrored(x):
    """O's committed mirror after the run, read only."""
    with tc.service_db(x.O) as db:
        store = mr._MirrorStore(name="svc", headDirPath=x.O).openExisting(readonly=True)
        try:
            return mr.openView(baser=store, db=db, checkpoint=x.pin, observation=None).complete
        finally:
            store.close()


def test_n_o1_o2_live_observer_run_mirrors_p_and_answers_signed_lookups_through_kli(box, remotes, bulk3):
    x = observing(box, remotes, bulk3, "A")
    outsider = remotes.habByName("x") or remotes.makeHab(name="x", transferable=False)
    p = Running(box, x.P, "registrar", x.paid, x.phttp, 60)
    try:
        check_ready4(p.ready()["data"], SimpleNamespace(aid=x.paid, http=x.phttp))
        o = Running(box, x.O, "observer", x.oaid, x.ohttp, 20)
        try:
            first = o.ready()
            assert first["ok"] is True and first["command"] == "kli node run"
            assert (first["meta"]["record_type"], first["meta"]["sequence"]) == ("item", 0)
            ready = check_ready5(first["data"], x)
            assert ready["pid"] == o.proc.pid and o.proc.poll() is None
            challenge = challenge_file(x, ready)

            # O1 + N: the startup round mirrored P's pin over loopback; O2: answers from the view only
            result = synced(x, challenge, x.registry, x.sn)
            assert result["status"] == "observed" and result["eventSaid"] == x.said, result
            assert result["checkpoint"] == json.loads(br.encodeCheckpoint(x.pin))
            assert result["verifiedThrough"] == [x.pin.lastMasterSn, x.pin.lastUpdateSaid]
            assert result["lagBatches"] == 0 and 0 <= result["ageSeconds"] <= 300
            absent = ask(x, challenge, UNKNOWN_REGISTRY, 0)
            assert absent["status"] == "absentAtCheckpoint" and absent["eventSaid"] is None

            # O2: forged, duplicate, prior-start, foreign and malformed requests are fixed refusals
            signed, raw = lookup_request(x, challenge, x.registry, x.sn)
            assert status_of(exchange(x.ohttp, raw)) == "HTTP/1.1 200"
            now = time.time_ns() // 1000
            refusals = {
                "duplicate": raw,
                "prior start": lookup_request(x, "0" * 64, x.registry, x.sn)[1],
                "unenrolled": lookup_request(x, challenge, x.registry, x.sn, signer=outsider)[1],
                "destination": lookup_request(x, challenge, x.registry, x.sn, dst=outsider.pre)[1],
                "stale": lookup_request(x, challenge, x.registry, x.sn, dt=now - 31_000_000)[1],
                "future": lookup_request(x, challenge, x.registry, x.sn, dt=now + 31_000_000)[1],
                "page path": raw.replace(b"POST /bulk/lookup ", b"POST /bulk/page ", 1),
                "oversize": b"POST /bulk/lookup HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 16385\r\n\r\n"
                            + b"{" * 16385,
                "malformed": b"POST /bulk/lookup HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}",
            }
            got = {label: status_of(exchange(x.ohttp, req)) for label, req in refusals.items()}
            assert got == {"duplicate": "HTTP/1.1 403", "prior start": "HTTP/1.1 403", "unenrolled": "HTTP/1.1 403",
                           "destination": "HTTP/1.1 403", "stale": "HTTP/1.1 403", "future": "HTTP/1.1 403",
                           "page path": "HTTP/1.1 400", "oversize": "HTTP/1.1 413",
                           "malformed": "HTTP/1.1 400"}, got
            assert o.proc.poll() is None and p.proc.poll() is None    # nothing above ended either node

            code, rest, err = o.finish()
        finally:
            o.kill()
        assert code == 0 and err == "" and len(rest) == 1, (code, err[-600:])
        final = rest[0]
        assert (final["meta"]["record_type"], final["meta"]["sequence"], final["meta"]["exit_code"]) == \
            ("result", 1, 0)
        check_stopped5(final["data"], ready)
        released(SimpleNamespace(R=x.O, http=x.ohttp))                 # challenge retired, listener closed
        assert mirrored(x) == x.pin                                     # the committed mirror outlives the run
        clean(SimpleNamespace(out=json.dumps(first) + json.dumps(final), err=err), PASS)

        # a restart issues a new challenge; the previous one is refused
        o = Running(box, x.O, "observer", x.oaid, x.ohttp, 4)
        try:
            again = check_ready5(o.ready()["data"], x)
            fresh = challenge_file(x, again)
            assert again["generation"] != ready["generation"] and fresh != challenge
            assert status_of(exchange(x.ohttp, lookup_request(x, challenge, x.registry, x.sn)[1])) == "HTTP/1.1 403"
            assert synced(x, fresh, x.registry, x.sn)["status"] == "observed"     # resumed from the committed tip
            code, rest, err = o.finish()
        finally:
            o.kill()
        assert code == 0 and rest[-1]["data"]["kind"] == "keri.node.stopped", (code, err[-600:])
        released(SimpleNamespace(R=x.O, http=x.ohttp))
        code, _rest, err = p.finish()
    finally:
        p.kill()
    assert code == 0, err[-600:]


class Hung:
    """A loopback listener on P's enrolled port that accepts and never answers."""

    def __init__(self, port):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(8)
        self.sock.settimeout(0.1)
        self.accepted, self.at, self.stop = [], [], threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                continue
            self.at.append(time.monotonic())
            self.accepted.append(conn)

    def close(self):
        self.stop.set()
        self.thread.join(30)
        for conn in self.accepted:
            conn.close()
        self.sock.close()


def test_o1_o2_live_reader_flood_during_a_hung_fetch_and_a_quiescent_drain(box, remotes, bulk3):
    """P's port answers nothing: the startup round's one fetch hangs (at
    most one page bound). A reader flood during the hang is answered from
    the previous view (unknown: the mirror is still empty), and opens no
    connection to P. The run then stops cleanly: the worker joined and
    the node released. The drain's interruption of a hung fetch is unit
    tested (tests/app/test_bulkobserving.py)."""
    x = observing(box, remotes, bulk3, "B", provision_p=False)
    hung = Hung(x.phttp)
    try:
        o = Running(box, x.O, "observer", x.oaid, x.ohttp, 8)
        try:
            ready = check_ready5(o.ready()["data"], x)
            challenge = challenge_file(x, ready)
            deadline = time.monotonic() + 3
            while not hung.accepted and time.monotonic() < deadline:
                time.sleep(0.02)
            assert len(hung.accepted) == 1                             # the startup round's one fetch
            answers = [ask(x, challenge, UNKNOWN_REGISTRY if i % 2 else x.registry, i) for i in range(12)]
            inside = time.monotonic() - hung.at[0]
            assert {a["status"] for a in answers} == {"unknown"}
            assert inside < br.LIMITS["page_seconds"], inside           # every answer came during the hang
            assert len(hung.accepted) == 1                             # zero read-driven traffic toward P
            code, rest, err = o.finish()
        finally:
            o.kill()
    finally:
        hung.close()
    assert code == 0 and err == "" and len(rest) == 1, (code, err[-600:])
    check_stopped5(rest[0]["data"], ready)
    assert len(hung.accepted) == 1                                     # no retry, no catch-up round
    released(SimpleNamespace(R=x.O, http=x.ohttp))


def test_n_detached_observer_start_status_stop_through_a_v5_profile(box, remotes, bulk3):
    """A KEL observation 200 s old: the mirrored pin answers stale."""
    x = observing(box, remotes, bulk3, "C", captured=-250.0, observed=-200.0)
    p = Running(box, x.P, "registrar", x.paid, x.phttp, 60)
    try:
        check_ready4(p.ready()["data"], SimpleNamespace(aid=x.paid, http=x.phttp))
        profile = private(box, json.dumps({"schema_version": "5", "kind": "keri.node.profile", "role": "observer",
                                           "head_dir": x.O, "name": "svc", "base": "", "alias": "node",
                                           "http_port": x.ohttp, "tcp_port": None}).encode())
        res = kli(box, *START, "--role", "observer", "--node", profile, "--expected-aid", x.oaid, "--yes",
                  *passcode(box), "--output", "json")
        assert res.rc == 0 and res.err == "", (res.out, res.err[-800:])
        ready = check_ready5(res.env["data"], x)
        stopped = False
        try:
            assert ready["pid"] != os.getpid()
            st = kli(box, "node", "status", "--head-dir", x.O, "--output", "json")
            assert st.env["data"] == {"schema_version": "1", "kind": "keri.node.status", "state": "ready",
                                      "pid": ready["pid"], "generation": ready["generation"]}
            challenge = challenge_file(x, ready)
            result = synced(x, challenge, x.registry, x.sn)
            assert result["status"] == "stale" and result["eventSaid"] is None, result
            assert result["checkpoint"] == json.loads(br.encodeCheckpoint(x.pin))
            res = kli(box, "node", "stop", "--head-dir", x.O, "--yes", "--generation", ready["generation"],
                      "--output", "json")
            assert res.rc == 0 and res.env["data"] == {"schema_version": "1", "kind": "keri.node.stop",
                                                       "generation": ready["generation"], "state": "stopped"}
            stopped = True
        finally:
            if not stopped:
                kli(box, "node", "stop", "--head-dir", x.O, "--yes", "--generation", ready["generation"],
                    "--output", "json")
        deadline, gone = time.monotonic() + 30, False
        while not gone and time.monotonic() < deadline:
            try:
                os.kill(ready["pid"], 0)
            except ProcessLookupError:
                gone = True
            else:
                time.sleep(0.1)
        assert gone, "the detached observer is still alive after stop"
        st = kli(box, "node", "status", "--head-dir", x.O, "--output", "json")
        assert st.env["data"]["state"] == "absent"
        assert listenable(x.ohttp)
        assert listing(os.path.join(x.O, "run")) == ["node.lock", "node.log"]     # the challenge file retired
        assert mirrored(x) == x.pin
        code, _rest, err = p.finish()
    finally:
        p.kill()
    assert code == 0, err[-600:]


def test_n_observer_run_refuses_tcp_a_wrong_aid_another_role_and_a_stale_challenge_file(box, remotes, bulk3):
    x = observing(box, remotes, bulk3, "D", provision_p=False)
    res = kli(box, *RUN, *run_argv(x.O, "observer", x.oaid, x.ohttp, free_port(), "--duration", "1"),
              *passcode(box), "--output", "json")
    assert failed(res, "invalid_input")["code"] == "INVALID_ARGUMENT"
    res = kli(box, *RUN, *run_argv(x.O, "observer", x.paid, x.ohttp, None, "--duration", "1"),
              *passcode(box), "--output", "json")
    assert failed(res, "invalid_state")["code"] == "INVALID_STATE"
    for role in ("registrar", "watcher"):
        res = kli(box, *RUN, *run_argv(x.O, role, x.oaid, x.ohttp, None, "--duration", "1"),
                  *passcode(box), "--output", "json")
        assert failed(res, "invalid_state")["code"] == "INVALID_STATE"
    stale = os.path.join(x.O, "run", READER)
    with open(stale, "wb") as f:
        f.write(b'{"aid":"x","epoch":"0","generation":"0"}\n')
    os.chmod(stale, 0o600)
    before = fingerprint(os.path.join(x.O, "run"))
    res = kli(box, *RUN, *run_argv(x.O, "observer", x.oaid, x.ohttp, None, "--duration", "1"),
              *passcode(box), "--output", "json")
    assert failed(res, "invalid_state")["code"] == "INVALID_STATE"
    assert fingerprint(os.path.join(x.O, "run")) == before            # preserved, never removed or rewritten
    clean(res, PASS)
    os.unlink(stale)
    assert listing(os.path.join(x.O, "run")) == ["node.lock"] and listenable(x.ohttp)
