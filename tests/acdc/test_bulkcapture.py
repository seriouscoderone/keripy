# -*- encoding: utf-8 -*-
"""tests.acdc.test_bulkcapture module

W-132 (P8-CHO section C, gates C1 and C2): preserving the original signed
bulk publication of an issuer I in a private export directory.

Every test builds a persistent issuer world below its own tmp_path: a V2
Habery with a two-of-two issuer, a Regery and a Registrar, a master
registry and child registries A, B and C. U1 publishes the inceptions of
A, B and C (three ordered children). U2 publishes two issuances in A and B
(two ordered children). Both are genuinely anchored in the issuer KEL
before finalization. Kill tests run the same world in a child process and
end it with os._exit at an injected point.
"""

import contextlib
import hashlib
import json
import os
import stat
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from keri import Vrsn_2_0
from keri.acdc import Regery, Registrar, acdcmap, regeventing
from keri.acdc import bulkcapture as bc
from keri.acdc import bulkreading as br
from keri.acdc.registraring import PublishedBatch
from keri.app import openHby
from keri.app.configing import Configer
from keri.core import Noncer
from keri.db.dbing import LMDBer

ROOT = Path(__file__).resolve().parents[2]
TUID = b"w132-capture-tu1"


# ---------------------------------------------------------------- isolation

def redirect(mp, base):
    """Point primary, alternate and temp heads of every store class below base."""
    for klas in (LMDBer, Configer):
        mp.setattr(klas, "HeadDirPath", str(base / "default-head"))
        mp.setattr(klas, "AltHeadDirPath", str(base / "default-alt"))
        mp.setattr(klas, "TempHeadDir", str(base / "default-temp"))
    for sub in ("default-head", "default-alt", "default-temp"):
        (base / sub).mkdir(parents=True, exist_ok=True)


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    redirect(monkeypatch, tmp_path)
    return tmp_path


# ---------------------------------------------------------------- the issuer world

def anchor(hab, registry, serder):
    seal = dict(i=registry.regk, s=serder.sad["n"], d=serder.said)
    hab.interact(data=[seal], framed=True, gvrsn=Vrsn_2_0)
    assert registry.anchorMsg(serder.said) is True


@contextlib.contextmanager
def issuerWorld(head):
    """Open (or reopen) the persistent issuer world under head."""
    with openHby(name="issuer", base="", temp=False, headDirPath=str(head), version=Vrsn_2_0) as hby:
        rgy = Regery(hby=hby, name="issuer", base="", temp=False)        # under the redirected head
        try:
            yield SimpleNamespace(hby=hby, rgy=rgy, reg=Registrar(rgy))
        finally:
            rgy.close()


def build(w):
    """Make the issuer, the master and three child registries; return U1 staged
    and anchored, with the children in a fixed order."""
    w.hab = w.hby.makeHab(name="issuer", icount=2, isith="2", ncount=2, nsith="2")
    w.master = w.reg.makeRegistry("master", w.hab.pre)
    anchor(w.hab, w.master, w.rgy.store.event(w.master.regk))
    w.A = w.reg.makeRegistry("A", w.hab.pre)
    w.B = w.reg.makeRegistry("B", w.hab.pre)
    w.C = w.reg.makeRegistry("C", w.hab.pre)
    children = [w.rgy.store.event(r.regk) for r in (w.A, w.B, w.C)]
    u1 = w.reg.stageBulk(w.master, children, tuid=Noncer(raw=TUID))
    w.hab.interact(data=[u1.seal])
    return u1


def stage2(w):
    """U2: two issuances, in A then B, anchored but not finalized."""
    events = []
    for registry, role in ((w.A, "a"), (w.B, "b")):
        acdc = acdcmap(israid=w.hab.pre, regid=registry.regk, attribute=dict(d="", role=role),
                       iseaid=w.hab.pre)
        _, event = w.reg.issue(registry, acdc)
        events.append(event)
    u2 = w.reg.stageBulk(w.master, events)
    w.hab.interact(data=[u2.seal])
    return u2


def exportDir(base, name="export"):
    path = Path(base) / name
    path.mkdir(mode=0o700)
    os.chmod(path, 0o700)
    return path, os.open(path, os.O_RDONLY | os.O_DIRECTORY)


def listing(path):
    return sorted(os.listdir(path))


def rows(baser):
    """Every named table of an LMDBer as {name: [(key, value), ...]}."""
    out = {}
    with baser.env.begin() as txn:
        names = [bytes(k) for k, _ in txn.cursor()]
    for name in names:
        with baser.env.begin() as txn:
            try:
                handle = baser.env.open_db(name, txn=txn, create=False)
            except Exception:
                continue
            out[name] = [(bytes(k), bytes(v)) for k, v in txn.cursor(db=handle)]
    return out


def reason(call):
    with pytest.raises(bc.CaptureError) as info:
        call()
    return info.value.reason


def sha(data):
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def two(tmp_path):
    """Both updates captured into one export directory; the world stays open."""
    head = tmp_path / "issuer"
    path, fd = exportDir(tmp_path)
    try:
        with issuerWorld(head) as w:
            u1 = build(w)
            r1 = bc.finalizeCaptured(registrar=w.reg, batch=u1, directory=fd)
            u2 = stage2(w)
            r2 = bc.finalizeCaptured(registrar=w.reg, batch=u2, directory=fd)
            yield SimpleNamespace(w=w, head=head, path=path, fd=fd, u1=u1, u2=u2, r1=r1, r2=r2)
    finally:
        os.close(fd)


# ---------------------------------------------------------------- C1 positive

def test_c1_two_anchored_multi_child_updates_are_captured_byte_for_byte(two):
    w = two.w
    published = w.reg.publishedBatches(w.master)
    assert [len(b.children) for b in published] == [3, 2]
    assert listing(two.path) == ["b:0000000000000001", "b:0000000000000002",
                                 "manifest-0000000000000001.json", "manifest-0000000000000002.json"]
    for name in listing(two.path):
        st = os.stat(two.path / name, follow_symlinks=False)
        assert stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1
    for n, (result, batch) in enumerate(zip((two.r1, two.r2), published), 1):
        response, stream, digest = result
        assert type(stream) is bytes and stream == batch.stream
        assert stream.startswith(response.raw)
        assert response.route == "/acdc/bulk/create" and response.pre == w.hab.pre
        assert response.ked["a"] == dict(rd=w.master.regk, d=batch.event.said, sn=batch.event.sad["n"],
                                         tuid=Noncer(raw=TUID).qb64)
        record = (two.path / ("b:%016x" % n)).read_bytes()
        assert record == br.encodeRecord(batch)
        manifest = (two.path / ("manifest-%016x.json" % n)).read_bytes()
        assert sha(manifest) == digest
    m1 = json.loads((two.path / "manifest-0000000000000001.json").read_bytes())
    m2 = json.loads((two.path / "manifest-0000000000000002.json").read_bytes())
    assert m2 == {"issuer": w.hab.pre, "master": w.master.regk, "v": 1,
                  "records": [["b:%016x" % n, len(br.encodeRecord(b)), sha(br.encodeRecord(b))]
                              for n, b in enumerate(published, 1)]}
    assert m1["records"] == m2["records"][:1]
    raw = (two.path / "manifest-0000000000000002.json").read_bytes()
    assert raw == json.dumps(m2, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    assert not raw.endswith(b"\n")


def test_c1_the_capture_verifies_offline_and_on_restart_without_issuer_memory(two):
    digest = two.r2[2]
    capture = bc.readCapture(directory=two.fd, manifest=digest, db=two.w.hby.db)
    assert capture.height == 2 and capture.manifest == digest
    assert capture.issuer == two.w.hab.pre and capture.master == two.w.master.regk
    assert [br.encodeRecord(b) for b in capture.batches] == [
        br.encodeRecord(b) for b in two.w.reg.publishedBatches(two.w.master)]
    # Idempotent: a second offline verification reads the same bytes and calls nothing
    again = bc.readCapture(directory=two.fd, manifest=digest, db=two.w.hby.db)
    assert again.records == capture.records


def test_c1_a_restarted_issuer_compares_the_export_to_its_own_history(tmp_path):
    head = tmp_path / "issuer"
    path, fd = exportDir(tmp_path)
    try:
        with issuerWorld(head) as w:
            u1 = build(w)
            bc.finalizeCaptured(registrar=w.reg, batch=u1, directory=fd)
            u2 = stage2(w)
            _, _, digest = bc.finalizeCaptured(registrar=w.reg, batch=u2, directory=fd)
            master = w.master.regk
        with issuerWorld(head) as w:           # a fresh Regery: no in-memory batches
            assert w.rgy._bulkStates == {}
            capture = bc.checkCapture(registrar=w.reg, master=master, directory=fd)
            assert capture.height == 2 and capture.manifest == digest
    finally:
        os.close(fd)


def test_c1_default_issuer_persistence_is_unchanged(tmp_path, monkeypatch):
    head = tmp_path / "issuer"
    path, fd = exportDir(tmp_path)
    seen = {}
    real = Registrar.finalizeBulk

    def snapshot(self, batch):
        out = real(self, batch)
        seen["after"] = (rows(self.rgy.store.baser), rows(self.rgy.hby.db))
        return out

    try:
        with issuerWorld(head) as w:
            u1 = build(w)
            monkeypatch.setattr(Registrar, "finalizeBulk", snapshot)
            bc.finalizeCaptured(registrar=w.reg, batch=u1, directory=fd)
            assert (rows(w.rgy.store.baser), rows(w.hby.db)) == seen["after"]
            outside = sorted(p.name for p in tmp_path.iterdir())
            assert outside == ["default-alt", "default-head", "default-temp", "export", "issuer"]
    finally:
        os.close(fd)


def test_c1_finalize_is_called_exactly_once_and_never_retried(tmp_path, monkeypatch):
    head = tmp_path / "issuer"
    path, fd = exportDir(tmp_path)
    calls = []
    real = Registrar.finalizeBulk

    def counting(self, batch):
        calls.append(batch.event.said)
        return real(self, batch)

    monkeypatch.setattr(Registrar, "finalizeBulk", counting)
    try:
        with issuerWorld(head) as w:
            u1 = build(w)
            bc.finalizeCaptured(registrar=w.reg, batch=u1, directory=fd)
            assert reason(lambda: bc.finalizeCaptured(registrar=w.reg, batch=u1, directory=fd)) in (
                "capture-exists", "capture-invalid")
            assert calls == [u1.event.said]
    finally:
        os.close(fd)


def test_c1_preflight_refuses_before_any_finalization(tmp_path, monkeypatch):
    head = tmp_path / "issuer"
    path, fd = exportDir(tmp_path)
    calls = []
    monkeypatch.setattr(Registrar, "finalizeBulk", lambda self, batch: calls.append(1) or 1 / 0)
    try:
        with issuerWorld(head) as w:
            u1 = build(w)
            # a non-batch, an unsafe directory, a stray file, and a gap all refuse first
            assert reason(lambda: bc.finalizeCaptured(registrar=w.reg, batch=object(),
                                                      directory=fd)) == "capture-invalid"
            os.chmod(path, 0o755)
            assert reason(lambda: bc.finalizeCaptured(registrar=w.reg, batch=u1,
                                                      directory=fd)) == "directory-unsafe"
            os.chmod(path, 0o700)
            (path / "stray").write_bytes(b"x")
            assert reason(lambda: bc.finalizeCaptured(registrar=w.reg, batch=u1,
                                                      directory=fd)) == "capture-invalid"
            (path / "stray").unlink()
            (path / "pending").write_bytes(b"[]")
            os.chmod(path / "pending", 0o600)
            assert reason(lambda: bc.finalizeCaptured(registrar=w.reg, batch=u1,
                                                      directory=fd)) == "capture-quarantined"
            (path / "pending").unlink()
            assert reason(lambda: bc.finalizeCaptured(registrar=w.reg, batch=u1, directory=fd,
                                                      budget=br.Budget(cancelled=lambda: True))) == "cancelled"
            assert calls == [] and listing(path) == []
    finally:
        os.close(fd)


def test_c1_a_later_update_needs_the_verified_prior_export(tmp_path, monkeypatch):
    head = tmp_path / "issuer"
    path, fd = exportDir(tmp_path)
    other, ofd = exportDir(tmp_path, "other")
    real = Registrar.finalizeBulk
    calls = []

    def counting(self, batch):
        calls.append(batch.event.said)
        return real(self, batch)

    try:
        with issuerWorld(head) as w:
            u1 = build(w)
            bc.finalizeCaptured(registrar=w.reg, batch=u1, directory=fd)
            u2 = stage2(w)
            monkeypatch.setattr(Registrar, "finalizeBulk", counting)
            # an empty directory lacks height 1: a gap, refused before finalization
            assert reason(lambda: bc.finalizeCaptured(registrar=w.reg, batch=u2,
                                                      directory=ofd)) == "capture-gap"
            # a changed prior record is a mismatch
            record = path / "b:0000000000000001"
            good = record.read_bytes()
            os.chmod(record, 0o600)
            with open(record, "r+b") as f:
                f.seek(len(good) - 1)
                f.write(bytes([good[-1] ^ 1]))
            assert reason(lambda: bc.finalizeCaptured(registrar=w.reg, batch=u2,
                                                      directory=fd)) in ("capture-invalid", "capture-mismatch")
            assert calls == []
    finally:
        os.close(fd)
        os.close(ofd)


# ---------------------------------------------------------------- C1 kills

CHILD = textwrap.dedent(r'''
    import os, sys
    from pathlib import Path
    sys.path.insert(0, {root!r})
    import pytest
    from tests.acdc import test_bulkcapture as t
    from keri.acdc import bulkcapture as bc
    from keri.acdc.registraring import Registrar
    base, point = Path(sys.argv[1]), sys.argv[2]
    mp = pytest.MonkeyPatch()
    t.redirect(mp, base)
    path = base / "export"
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    with t.issuerWorld(base / "issuer") as w:
        u1 = t.build(w)
        bc.finalizeCaptured(registrar=w.reg, batch=u1, directory=fd)
        u2 = t.stage2(w)
        print(w.master.regk, flush=True)
        counts = dict()
        def at(name):
            counts[name] = counts.get(name, 0) + 1
            if name == point.split("#")[0] and counts[name] == int((point.split("#") + ["1"])[1]):
                os._exit(9)
        real_finalize, real_fsync, real_unlink = Registrar.finalizeBulk, bc._fsync, bc._unlink
        def finalize(self, batch):
            at("before-finalize")
            out = real_finalize(self, batch)
            at("after-finalize")
            return out
        def fsync(fd_):
            real_fsync(fd_)
            at("fsync")
        def unlink(dirfd, name):
            real_unlink(dirfd, name)
            at("unlinked")
        Registrar.finalizeBulk, bc._fsync, bc._unlink = finalize, fsync, unlink
        bc.finalizeCaptured(registrar=w.reg, batch=u2, directory=fd)
    os._exit(0)
''')

# fsync order inside finalizeCaptured for U2: 1 pending file, 2 directory,
# 3 record file, 4 directory, 5 manifest file, 6 directory, 7 directory after unlink
POINTS = [("before-finalize", "capture-quarantined", 1), ("after-finalize", "capture-quarantined", 1),
          ("fsync#1", "capture-quarantined", 1), ("fsync#3", "capture-quarantined", 1),
          ("fsync#4", "capture-quarantined", 1),
          # record 2 and manifest 2 are complete and verify, but the intent is unresolved
          ("fsync#5", "capture-quarantined", 2), ("fsync#6", "capture-quarantined", 2),
          ("unlinked", None, 2), ("fsync#7", None, 2)]


@pytest.mark.parametrize("point,expected,prefix", POINTS, ids=[p[0] for p in POINTS])
def test_c1_a_kill_at_each_step_is_detected_and_never_reissued(tmp_path, point, expected, prefix):
    path, fd = exportDir(tmp_path)
    os.close(fd)
    child = subprocess.run([sys.executable, "-c", CHILD.format(root=str(ROOT)), str(tmp_path), point],
                           capture_output=True, text=True, timeout=120, cwd=str(tmp_path))
    assert child.returncode == 9, child.stderr[-2000:]
    master = child.stdout.split()[0]
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with issuerWorld(tmp_path / "issuer") as w:
            accepted = [w.rgy.store.seqEvent(master, sn) for sn in range(0, 4)]
            assert accepted[3] is None                              # never a third master update
            if expected is None:
                capture = bc.checkCapture(registrar=w.reg, master=master, directory=fd)
                assert capture.height == prefix == 2
            else:
                with pytest.raises(bc.CaptureError) as info:
                    bc.checkCapture(registrar=w.reg, master=master, directory=fd)
                assert info.value.reason == expected and info.value.prefix == prefix
            # the verified prefix is exactly the retained records it names
            assert "b:0000000000000001" in listing(path)
    finally:
        os.close(fd)


def test_c1_an_issuer_ahead_of_its_export_is_a_capture_gap(tmp_path):
    head = tmp_path / "issuer"
    path, fd = exportDir(tmp_path)
    try:
        with issuerWorld(head) as w:
            u1 = build(w)
            bc.finalizeCaptured(registrar=w.reg, batch=u1, directory=fd)
            u2 = stage2(w)
            w.reg.finalizeBulk(u2)                 # published without capture
            with pytest.raises(bc.CaptureError) as info:
                bc.checkCapture(registrar=w.reg, master=w.master.regk, directory=fd)
            assert info.value.reason == "capture-gap" and info.value.prefix == 1
    finally:
        os.close(fd)


# ---------------------------------------------------------------- C2 refusals

def rewrite(path, n, batch, records):
    """Replace record n with batch and rebuild every later manifest consistently,
    as an attacker with the medium could; return the new final digest."""
    raw = br.encodeRecord(batch)
    target = path / ("b:%016x" % n)
    os.chmod(target, 0o600)
    target.write_bytes(raw)
    records[n - 1] = raw
    for m in range(1, len(records) + 1):
        doc = {"issuer": batch.rip.sad["i"], "master": batch.rip.said, "v": 1,
               "records": [["b:%016x" % k, len(r), sha(r)] for k, r in enumerate(records[:m], 1)]}
        data = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        (path / ("manifest-%016x.json" % m)).write_bytes(data)
    return sha(data)


@pytest.fixture
def medium(two):
    published = two.w.reg.publishedBatches(two.w.master)
    two.records = [br.encodeRecord(b) for b in published]
    two.published = published
    return two


def refusedOffline(m, digest, monkeypatch=None):
    return reason(lambda: bc.readCapture(directory=m.fd, manifest=digest, db=m.w.hby.db))


def test_c2_absent_height_and_altered_manifest_refuse(medium):
    m = medium
    good = m.r2[2]
    manifest = m.path / "manifest-0000000000000002.json"
    data = manifest.read_bytes()
    manifest.write_bytes(data.replace(b'"v":1', b'"v":2'))
    # an altered manifest no longer describes its records, whichever digest is offered
    assert refusedOffline(m, good) == "capture-invalid"
    assert refusedOffline(m, sha(manifest.read_bytes())) == "capture-invalid"
    manifest.write_bytes(data)
    (m.path / "b:0000000000000001").unlink()
    assert refusedOffline(m, good) == "capture-invalid"


def test_c2_a_digest_from_the_same_medium_confers_nothing(medium):
    m = medium
    batch = m.published[1]
    swapped = PublishedBatch(rip=batch.rip, event=batch.event, children=batch.children[::-1],
                             stream=batch.stream)
    forged = rewrite(m.path, 2, swapped, list(m.records))
    # the medium is self-consistent, but only the separately held digest counts
    assert refusedOffline(m, m.r2[2]) == "capture-mismatch"
    # and a digest written beside the records is an extra file
    (m.path / "manifest.sha256").write_text(forged)
    os.chmod(m.path / "manifest.sha256", 0o600)
    assert refusedOffline(m, forged) == "capture-invalid"


@pytest.mark.parametrize("change", ["child-order", "truncated", "appended", "threshold",
                                    "wrong-anchor", "switched-root"])
def test_c2_tampered_records_refuse_even_with_a_consistent_manifest(medium, change, monkeypatch):
    m = medium
    b1, b2 = m.published
    if change == "child-order":
        bad = PublishedBatch(rip=b2.rip, event=b2.event, children=b2.children[::-1], stream=b2.stream)
    elif change == "truncated":
        bad = PublishedBatch(rip=b2.rip, event=b2.event, children=b2.children, stream=b2.stream[:-7])
    elif change == "appended":
        bad = PublishedBatch(rip=b2.rip, event=b2.event, children=b2.children, stream=b2.stream + b2.stream)
    elif change == "threshold":
        bad = PublishedBatch(rip=b2.rip, event=b2.event, children=b2.children,
                             stream=dropSignature(b2.stream))
    elif change == "wrong-anchor":
        bad = PublishedBatch(rip=b2.rip, event=b1.event, children=b2.children, stream=b2.stream)
    else:
        bad = PublishedBatch(rip=b2.rip, event=b2.event, children=b1.children, stream=b1.stream)
    forged = rewrite(m.path, 2, bad, list(m.records))
    ingested = []
    real = regeventing.ingestSitBatch

    def spy(batch, **kwa):
        ingested.append(batch.stream)
        return real(batch, **kwa)

    monkeypatch.setattr(regeventing, "ingestSitBatch", spy)
    expected = "capture-mismatch" if change == "wrong-anchor" else "batch-invalid"
    assert refusedOffline(m, forged) == expected
    if change in ("truncated", "appended"):
        assert bad.stream not in ingested          # refused before any unframed ingestion
    if change == "threshold":
        bc.verifyStream(bad.stream)                # well framed: the issuer's 2-of-2 threshold refuses
        assert bad.stream in ingested


def dropSignature(stream):
    """The reply rebuilt with only the first of the issuer's two indexed
    signatures. Rebuilding with both reproduces the original bytes."""
    from keri.core import Parser
    from keri.core.eventing import messagize
    from keri.core.structing import BlindState, BoundState, SealSource
    buf = bytearray(stream)
    parsator = Parser(version=Vrsn_2_0).groupParsator(ims=buf, version=Vrsn_2_0, framed=False,
                                                       processive=False)
    try:
        next(parsator)
    except StopIteration as ex:
        dom = ex.value[0]
    finally:
        parsator.close()
    (prefixer, number, diger, sigers), = dom.tsgs
    assert len(sigers) == 2

    def again(chosen):
        bonds = ([SealSource(*b) for b in dom.sscs] + [BlindState(*b) for b in dom.bsqs]
                 + [BoundState(*b) for b in dom.bsss])
        return bytes(messagize(dom.serder, tsgs=[(prefixer, number, diger, chosen)],
                               bonds=bonds, tabs=dom.tabs, gvrsn=Vrsn_2_0))

    assert again(list(sigers)) == bytes(stream)
    return again([sigers[0]])


def test_c2_the_w116_corpus_refuses_under_a_watchdog(medium):
    """Every truncation of the U2 reply, and the intact reply, terminate fast:
    only the intact one verifies."""
    m = medium
    b2 = m.published[1]
    results, done = [], threading.Event()

    def work():
        for cut in range(0, len(b2.stream) + 1):
            batch = PublishedBatch(rip=b2.rip, event=b2.event, children=b2.children,
                                   stream=b2.stream[:cut])
            try:
                bc.verifyStream(batch.stream)
                results.append((cut, "ok"))
            except bc.CaptureError as ex:
                results.append((cut, ex.reason))
        done.set()

    thread = threading.Thread(target=work, daemon=True)
    started = time.monotonic()
    thread.start()
    assert done.wait(timeout=120), "a truncated stream did not terminate"
    thread.join()
    assert time.monotonic() - started < 120
    assert results[-1] == (len(b2.stream), "ok")
    assert all(r == "batch-invalid" for _, r in results[:-1])


def test_c2_the_structural_survey_needs_no_kel_and_refuses_the_same_media(medium):
    m = medium
    capture = bc.surveyCapture(directory=m.fd, manifest=m.r2[2])
    assert capture.height == 2 and capture.records == tuple(m.records)
    assert reason(lambda: bc.surveyCapture(directory=m.fd, manifest=m.r1[2])) == "capture-mismatch"
    b2 = m.published[1]
    bad = PublishedBatch(rip=b2.rip, event=b2.event, children=b2.children, stream=b2.stream[:-3])
    forged = rewrite(m.path, 2, bad, list(m.records))
    assert reason(lambda: bc.surveyCapture(directory=m.fd, manifest=forged)) == "batch-invalid"
