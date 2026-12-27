"""W-109 (P7 L1 Wave 1L): tests for tools/legacy_inventory.py on real immutable snapshots.

Gate L and Bounds of P7-R1-O2-L1-registry-observer-legacy.md (lines 520-546).
A separate fixture harness (this module) builds real legacy Reger and
Mailboxer stores in a scratch source tree, captures them in a read-only
UDRO disk image with hdiutil, and attaches the image read-only and nobrowse
at a scratch mount point. The library under test only ever sees that mount.
Before and after each exercise the harness compares content hashes and full
metadata of every file, directory and link in both the image and the
source tree. One run happens in a separate child process under a Python
audit hook, with Reger, Mailboxer, LMDBer, Baser, Habery and Keeper poisoned.

If the platform cannot attach a read-only image, the module fails (it never
falls back to a writable fixture), and the item is escalated.

W-124 (ADR-014 L1=A, keripy-wt-arch b6f1866b lines 374-395) adds real Baser,
Keeper and RegBaser environments to the same image for the metadata-only
owner kinds, and proves with lmdb.open and its alias lmdb.Environment
poisoned that invalid manifests and metadata-only paths make zero LMDB
calls, in process and in a separate audited process.
"""

import ast
import contextlib
import gc
import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
import textwrap
import threading
from dataclasses import replace
from pathlib import Path

import lmdb
import pytest

from keri.acdc.regbasing import RegBaser
from keri.app.keeping import Keeper
from keri.app.storing import Mailboxer
from keri.core import Diger, MtrDex
from keri.db.basing import Baser
from keri.vdr.eventing import Reger

ROOT = Path(__file__).resolve().parents[2]
LIBRARY = ROOT / "tools" / "legacy_inventory.py"
_spec = importlib.util.spec_from_file_location("legacy_inventory", LIBRARY)
li = importlib.util.module_from_spec(_spec)
sys.modules["legacy_inventory"] = li
_spec.loader.exec_module(li)

EVIDENCE = li.Evidence(shutdown=True, image=True, backup=True)
TOPIC = b"T1topic"
PAYLOADS = [b"a" * 60, b"b" * 80, b"c" * 100]      # the largest value in the good mailbox is 100 bytes


def dig(data):
    return Diger(ser=data, code=MtrDex.Blake3_256).qb64


# ---------------------------------------------------------------- balance

def fdCount():
    return len(os.listdir("/dev/fd"))


@contextlib.contextmanager
def balance():
    """Every descriptor and thread opened inside must be released, collector off."""
    enabled = gc.isenabled()
    gc.collect()
    gc.disable()
    fds, threads = fdCount(), threading.active_count()
    try:
        yield
        assert threading.active_count() == threads, "thread left running"
        assert fdCount() == fds, "descriptor left open"
    finally:
        if enabled:
            gc.enable()


@pytest.fixture(autouse=True)
def balanced(image):
    with balance():
        yield


# ---------------------------------------------------------------- fixture stores

def reger(head, name, build):
    r = Reger(name=name, headDirPath=str(head), reopen=True)
    try:
        assert os.path.relpath(r.path, head) == f"keri/reg/{name}"
        build(r)
    finally:
        r.close()


def mailbox(head, base, alias, build):
    m = Mailboxer(name=alias, base=base, headDirPath=str(head), reopen=True)
    try:
        assert os.path.relpath(m.path, head) == os.path.join("keri/mbx", base, alias)
        build(m)
    finally:
        m.close()


PRE = dig(b"registry")
EVENTS = [dig(b"evt%d" % i) for i in range(3)]


def goodReger(r):
    for sn, d in enumerate(EVENTS):
        r.tvts.put(keys=(PRE, d), val=b'{"t":"iss","s":"%x"}' % sn)
        r.tels.put(keys=PRE, on=sn, val=d)
        r.ancs.put(keys=(PRE, d), val=(li_number(sn), Diger(qb64=dig(b"anchor%d" % sn))))


def li_number(sn):
    from keri.core import Number
    return Number(num=sn)


def gapReger(r):
    r.tvts.put(keys=(PRE, EVENTS[0]), val=b'{"s":"0"}')
    r.tvts.put(keys=(PRE, EVENTS[2]), val=b'{"s":"2"}')
    r.tels.put(keys=PRE, on=0, val=EVENTS[0])
    r.tels.put(keys=PRE, on=2, val=EVENTS[2])                 # hole at sn 1
    r.tels.put(keys=PRE, on=3, val=dig(b"missing"))           # dangling: no such event
    r.ancs.put(keys=(PRE, dig(b"lost")), val=(li_number(9), Diger(qb64=dig(b"anchor"))))   # dangling
    r.oots.put(keys=PRE, on=4, vals=[b"escrowed-1"])          # pending escrow
    r.twes.put(keys=PRE, on=5, vals=[b"escrowed-2"])          # pending escrow


def goodMailbox(m):
    for payload in PAYLOADS:
        m.storeMsg(topic=TOPIC, msg=payload)


def lossyMailbox(m):
    m.storeMsg(topic=TOPIC, msg=b"first")                     # ordinal 0
    body = b"third"
    m.msgs.put(keys=dig(body), val=body)
    m.tpcs.put(keys=TOPIC, on=2, val=dig(body))               # hole at ordinal 1
    m.tpcs.put(keys=TOPIC, on=3, val=dig(b"never stored"))    # lost body: dangling digest
    m.msgs.put(keys=dig(b"orphan"), val=b"orphan")            # orphan body
    m.msgs.put(keys=dig(b"claimed"), val=b"different bytes")  # payload digest mismatch
    m.tpcs.put(keys=TOPIC, on=4, val=dig(b"claimed"))
    m.tpcs.put(keys=b"late", on=3, val=dig(body))             # nonzero start, duplicate index kept


def rawEnv(path, tables, puts=()):
    """A raw LMDB environment for shapes the library classes cannot make."""
    os.makedirs(path)
    env = lmdb.open(str(path), max_dbs=8, map_size=1 << 20)
    try:
        dbs = {name: env.open_db(name.encode(), dupsort=dup) for name, dup in tables}
        with env.begin(write=True) as txn:
            for name, key, value in puts:
                txn.put(key, value, db=dbs[name])
    finally:
        env.close()


def buildSource(src):
    heads = src / "heads"
    good, holes, shared, odd = (heads / n for n in ("good", "holes", "shared", "odd"))
    reger(good, "wit", goodReger)
    mailbox(good, "b1", "a1", goodMailbox)
    mailbox(good, "b2", "a2", goodMailbox)                    # a second good store
    mailbox(good, "", "nobase", goodMailbox)                  # an empty base omits its segment
    alt = good / ".keri" / "reg" / "alt"                      # an explicitly mapped alternate root
    reger(good / "tmpalt", "alt", goodReger)
    os.makedirs(alt.parent)
    os.rename(good / "tmpalt" / "keri" / "reg" / "alt", alt)
    for d in ("keri/reg", "keri"):
        os.rmdir(good / "tmpalt" / d)
    os.rmdir(good / "tmpalt")
    reger(holes, "gap", gapReger)
    mailbox(holes, "b1", "lossy", lossyMailbox)
    reger(shared, "same", goodReger)
    mailbox(shared, "b1", "a1", goodMailbox)
    mbx = odd / "keri" / "mbx" / "b1"
    rawEnv(mbx / "notpcs", [("msgs.", False)])
    rawEnv(mbx / "dupflags", [("msgs.", False), ("tpcs.", True)])
    rawEnv(mbx / "badkey", [("msgs.", False), ("tpcs.", False)], [("tpcs.", b"no-ordinal", dig(b"x").encode())])
    rawEnv(mbx / "badord", [("msgs.", False), ("tpcs.", False)], [("tpcs.", b"T1.notahexordinal", dig(b"x").encode())])
    rawEnv(mbx / "linkdata", [("msgs.", False), ("tpcs.", False)])
    os.remove(mbx / "linkdata" / "data.mdb")
    os.symlink("../nolock/data.mdb", mbx / "linkdata" / "data.mdb")
    rawEnv(mbx / "dirdata", [("msgs.", False), ("tpcs.", False)])
    os.remove(mbx / "dirdata" / "data.mdb")
    os.makedirs(mbx / "dirdata" / "data.mdb")
    rawEnv(mbx / "nolock", [("msgs.", False), ("tpcs.", False)])
    os.remove(mbx / "nolock" / "lock.mdb")
    rawEnv(mbx / "nodata", [("msgs.", False), ("tpcs.", False)])
    os.remove(mbx / "nodata" / "data.mdb")
    rawEnv(mbx / "junk", [("msgs.", False), ("tpcs.", False)])
    (mbx / "junk" / "notes.txt").write_text("unexpected\n")
    rawEnv(mbx / "hard", [("msgs.", False), ("tpcs.", False)])
    os.makedirs(mbx / "hard2")
    os.link(mbx / "hard" / "data.mdb", mbx / "hard2" / "data.mdb")
    os.symlink("../../../../good/keri/mbx/b1/a1", mbx / "link")
    (mbx / "file").write_text("not a directory\n")
    reger(odd, "extra", goodReger)
    extra = odd / "keri" / "reg" / "extra"
    env = lmdb.open(str(extra), max_dbs=64)
    try:
        env.open_db(b"zzz.")                                  # an unknown named table
    finally:
        env.close()
    buildMetadata(heads / "hby")
    os.makedirs(heads / "mnt")                                # mount point for the nested image
    inner = src.parent / "inner"
    mailbox(inner, "b1", "a1", goodMailbox)
    return inner


METADATA_CLASSES = {"db": Baser, "ks": Keeper, "acdc": RegBaser}


def metadataStore(head, store, base, name):
    """A real, empty Baser, Keeper or RegBaser environment, closed at once."""
    cls = METADATA_CLASSES[store]
    db = cls(name=name, base=base, headDirPath=str(head), reopen=True)
    try:
        assert os.path.relpath(db.path, head) == os.path.join(*li.TAILS[store], *([base] if base else []), name)
    finally:
        db.close()


def buildMetadata(hby):
    """Metadata-only stores: three per Habery, with and without a base, and bad shapes."""
    for store in ("db", "ks", "acdc"):
        metadataStore(hby, store, "b1", "hby")
        metadataStore(hby, store, "", "solo")
    ks = hby / "keri" / "ks" / "b1"
    os.symlink("hby", ks / "link")                            # an alias of the Keeper by link
    metadataStore(hby, "db", "b1", "hard")
    os.makedirs(hby / "keri" / "db" / "b1" / "hard2")
    os.link(hby / "keri" / "db" / "b1" / "hard" / "data.mdb", hby / "keri" / "db" / "b1" / "hard2" / "data.mdb")
    metadataStore(hby, "acdc", "b1", "nodata")
    os.remove(hby / "keri" / "acdc" / "reg" / "b1" / "nodata" / "data.mdb")
    metadataStore(hby, "ks", "b1", "junk")
    (ks / "junk" / "notes.txt").write_text("unexpected\n")


def treeState(root):
    """Hash and full metadata of everything below root, links never followed."""
    out = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in [""] + dirnames + filenames:
            path = os.path.join(dirpath, name) if name else dirpath
            st = os.lstat(path)
            rec = (stat.S_IFMT(st.st_mode), st.st_mode, st.st_uid, st.st_size, st.st_nlink, st.st_ino,
                   st.st_mtime_ns, st.st_ctime_ns)
            if stat.S_ISREG(st.st_mode):
                with open(path, "rb") as f:
                    rec += (hashlib.sha256(f.read()).hexdigest(),)
            elif stat.S_ISLNK(st.st_mode):
                rec += (os.readlink(path),)
            elif stat.S_ISDIR(st.st_mode):
                rec += (tuple(sorted(os.listdir(path))),)
            out[os.path.relpath(path, root)] = rec
        dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
    return out


def hdiutil(*args):
    out = subprocess.run(["hdiutil", *args], capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, (args, out.stderr)
    return out


class Image:
    def __init__(self, base):
        self.src = base / "src"
        self.mount = base / "mnt"
        self.inner = buildSource(self.src)
        self.origins = {}
        for dirpath, dirnames, filenames in os.walk(self.src):
            if "data.mdb" in filenames or "lock.mdb" in filenames:
                st = os.stat(dirpath)
                self.origins[os.path.relpath(dirpath, self.src)] = (st.st_dev, st.st_ino)
        os.makedirs(self.mount)
        self.dmg, self.innerDmg = base / "l1.dmg", base / "inner.dmg"
        hdiutil("create", "-quiet", "-srcfolder", str(self.src), "-format", "UDRO", "-volname", "w109l1",
                str(self.dmg))
        hdiutil("create", "-quiet", "-srcfolder", str(self.inner), "-format", "UDRO", "-volname", "w109in",
                str(self.innerDmg))
        self.attached = []
        self.attach(self.dmg, self.mount)
        self.attach(self.innerDmg, self.mount / "heads" / "mnt")

    def attach(self, dmg, point):
        hdiutil("attach", "-readonly", "-nobrowse", "-noautoopen", "-mountpoint", str(point), str(dmg))
        self.attached.append(point)

    def detach(self):
        for point in reversed(self.attached):
            out = subprocess.run(["hdiutil", "detach", "-quiet", str(point)], capture_output=True, timeout=120)
            if out.returncode:
                subprocess.run(["hdiutil", "detach", "-quiet", "-force", str(point)], capture_output=True,
                               timeout=120)
        self.attached.clear()

    def origin(self, head, path):
        return self.origins.get(f"heads/{head}/{path}", (0, abs(hash((head, path))) % (1 << 40)))


@pytest.fixture(scope="module")
def image(tmp_path_factory):
    if sys.platform != "darwin":
        pytest.fail("W-109 fixtures need macOS hdiutil read-only images; escalate, never fall back")
    img = Image(tmp_path_factory.mktemp("w109"))
    try:
        yield img
    finally:
        img.detach()


def owner(img, slot, head, path, kind, habName="hab", base="", alias="alias", haberyName="hby",
          role="witness", origin=None):
    return li.Owner(opaqueSlot=slot, role=role, headSlot=f"heads/{head}", base=base, haberyName=haberyName,
                    habName=habName, alias=alias, kind=kind, actualRelativePath=path,
                    originIdentity=origin if origin is not None else img.origin(head, path))


def goodReg(img, slot="s1", **kw):
    return owner(img, slot, "good", "keri/reg/wit", "default-reger", habName="wit", **kw)


def goodMbx(img, slot="s2", alias="a1", base="b1", **kw):
    return owner(img, slot, "good", f"keri/mbx/{base}/{alias}", "default-mailboxer", base=base, alias=alias, **kw)


def run(img, members, /, root=None, **limits):
    fd = os.open(str(root or img.mount), os.O_RDONLY | os.O_DIRECTORY)
    try:
        return li.inventory(snapshot_fd=fd, owners=members, budget=li.Budget(evidence=EVIDENCE, **limits))
    finally:
        os.close(fd)


@pytest.fixture
def unchanged(image):
    """Prove the image and the source tree are bit- and metadata-identical afterwards."""
    before = treeState(image.mount), treeState(image.src)
    yield
    assert treeState(image.mount) == before[0]
    assert treeState(image.src) == before[1]


def assertRedacted(img, results, owners):
    """Structural: every string in a summary is a declared slot or frozen vocabulary.

    Counts are ints or None, so no path, name, key, AID, topic, payload or
    fingerprint can be carried. The substring scan backs this up for the
    long, distinctive secrets.
    """
    slots = {o.opaqueSlot for o in owners}
    tableNames = set(li.MANIFEST["reger"]) | set(li.MANIFEST["mailboxer"])
    for r in results:
        assert type(r) is li.Summary
        assert r.slot in slots and r.status in li.STATUSES
        assert type(r.reasons) is tuple and set(r.reasons) <= li.REASONS
        assert type(r.tables) is tuple
        for name, count in r.tables:
            assert name in tableNames and (count is None or type(count) is int)
        for value in (r.unsupported, r.gaps, r.dangling, r.orphans, r.mismatches, r.pending, r.group):
            assert value is None or type(value) is int
    text = repr(results)
    forbidden = [str(img.mount), str(img.src), PRE, TOPIC.decode(), *EVENTS, *(p.decode() for p in PAYLOADS)]
    for o in owners:
        forbidden += [o.headSlot, o.actualRelativePath]
        forbidden += [str(v) for v in o.originIdentity if v > 9999]
    for item in forbidden:
        assert item not in text, item


# ---------------------------------------------------------------- the fixture itself

def test_the_snapshot_is_a_real_readonly_image_with_links_preserved(image):
    assert os.statvfs(image.mount).f_flag & os.ST_RDONLY
    with pytest.raises(OSError) as ex:
        os.open(str(image.mount / "probe"), os.O_WRONLY | os.O_CREAT, 0o600)
    assert ex.value.errno == 30                                # EROFS
    mbx = image.mount / "heads" / "odd" / "keri" / "mbx" / "b1"
    assert os.path.islink(mbx / "link")
    assert os.stat(mbx / "hard" / "data.mdb").st_nlink == 2
    assert os.stat(image.mount / "heads" / "mnt").st_dev != os.stat(image.mount).st_dev


# ---------------------------------------------------------------- complete results

def test_good_stores_complete_with_exact_counts_and_redaction(image, unchanged):
    owners = [goodReg(image), goodMbx(image),
              owner(image, "s3", "good", ".keri/reg/alt", "explicit-reger", habName="alt")]
    results = run(image, owners)
    reg, mbx, alt = results
    assert [r.slot for r in results] == ["s1", "s2", "s3"]
    assert reg.status == "complete" and reg.reasons == () and reg.group == 1
    tables = dict(reg.tables)
    assert set(tables) == set(li.MANIFEST["reger"])
    assert tables["tvts."] == 3 and tables["tels."] == 3 and tables["ancs."] == 3 and tables["oots"] == 0
    assert (reg.gaps, reg.dangling, reg.orphans, reg.mismatches, reg.pending, reg.unsupported) == (0, 0, 0, 0, 0, 0)
    assert mbx.status == "complete" and mbx.reasons == () and mbx.group == 2
    assert dict(mbx.tables) == {"msgs.": 3, "tpcs.": 3}
    assert (mbx.gaps, mbx.dangling, mbx.orphans, mbx.mismatches, mbx.pending) == (0, 0, 0, 0, 0)
    assert alt.status == "complete" and dict(alt.tables)["tels."] == 3 and alt.group == 3
    nobase = owner(image, "nb", "good", "keri/mbx/nobase", "default-mailboxer", base="", alias="nobase")
    (r,) = run(image, [nobase])
    assert (r.status, r.reasons, dict(r.tables)) == ("complete", (), {"msgs.": 3, "tpcs.": 3})
    (r,) = run(image, [replace(nobase, base="b9")])          # the same store claimed under a base
    assert (r.status, r.reasons) == ("ambiguous", ("path-mismatch",))
    assertRedacted(image, results, owners)
    with pytest.raises(Exception):
        results[0].status = "x"                               # immutable summaries


def test_holes_dangling_orphans_mismatches_and_pending_are_counted(image, unchanged):
    owners = [owner(image, "g", "holes", "keri/reg/gap", "default-reger", habName="gap"),
              owner(image, "l", "holes", "keri/mbx/b1/lossy", "default-mailboxer", base="b1", alias="lossy")]
    gap, lossy = run(image, owners)
    assert gap.status == "complete"                           # complete means the checks ran
    assert (gap.gaps, gap.dangling, gap.pending) == (1, 2, 2)
    assert lossy.status == "complete" and lossy.reasons == ("topic-nonzero-start",)
    # TOPIC ordinals 0,2,3,4: one hole; "late" ordinal 3 only: three missing below it
    assert lossy.gaps == 1 + 3
    assert (lossy.dangling, lossy.orphans, lossy.mismatches) == (1, 1, 1)
    assert dict(lossy.tables)["tpcs."] == 5                   # the duplicate index is kept distinct
    assertRedacted(image, (gap, lossy), owners)


# ---------------------------------------------------------------- ambiguity

def test_colliding_owners_are_ambiguous_and_their_store_is_never_opened(image, unchanged, monkeypatch):
    opened = []
    real = li.lmdb.open
    monkeypatch.setattr(li.lmdb, "open", lambda path, **kw: opened.append(path) or real(path, **kw))
    owners = [
        # same hab.name across two bases: the default Reger ignores base
        owner(image, "b1", "shared", "keri/reg/same", "default-reger", habName="same", base="b1"),
        owner(image, "b2", "shared", "keri/reg/same", "default-reger", habName="same", base="b2"),
        # same base and alias across two Haberies
        owner(image, "m1", "shared", "keri/mbx/b1/a1", "default-mailboxer", base="b1", alias="a1",
              haberyName="one"),
        owner(image, "m2", "shared", "keri/mbx/b1/a1", "default-mailboxer", base="b1", alias="a1",
              haberyName="two"),
        # an issuer that uses the witness's physical registry
        goodReg(image, "w"), goodReg(image, "i", role="issuer"),
        # different strings, the same original device and inode
        goodMbx(image, "o1", alias="a2", base="b2", origin=(7, 77)),
        owner(image, "o2", "holes", "keri/mbx/b1/lossy", "default-mailboxer", base="b1", alias="lossy",
              origin=(7, 77)),
        # a default store declared at a path that is not its default
        owner(image, "pm", "good", "keri/mbx/b1/a1", "default-reger", habName="a1"),
    ]
    results = {r.slot: r for r in run(image, owners)}
    for a, b in (("b1", "b2"), ("m1", "m2"), ("w", "i"), ("o1", "o2")):
        assert results[a].status == results[b].status == "ambiguous"
        assert results[a].reasons == results[b].reasons == ("shared-store",)
        assert results[a].group == results[b].group
    assert len({results[s].group for s in ("b1", "m1", "w", "o1")}) == 4
    assert results["pm"].status == "ambiguous" and "path-mismatch" in results["pm"].reasons
    for r in results.values():
        assert r.tables == () and r.gaps is None and r.dangling is None     # nothing assigned
    assert opened == []                                       # no ambiguous store opened
    assertRedacted(image, tuple(results.values()), owners)


# ---------------------------------------------------------------- refusals

def test_unsafe_inputs_are_refused_before_any_lmdb_access(image, unchanged, monkeypatch):
    monkeypatch.setattr(li.lmdb, "open", lambda *a, **k: pytest.fail("lmdb opened"))
    odd = "keri/mbx/b1"
    cases = {
        "link": (owner(image, "x", "odd", f"{odd}/link", "explicit-mailboxer"), "link-traversal"),
        "hard": (owner(image, "x", "odd", f"{odd}/hard", "explicit-mailboxer"), "multiple-links"),
        "hard2": (owner(image, "x", "odd", f"{odd}/hard2", "explicit-mailboxer"), "multiple-links"),
        "junk": (owner(image, "x", "odd", f"{odd}/junk", "explicit-mailboxer"), "unexpected-entry"),
        "linkdata": (owner(image, "x", "odd", f"{odd}/linkdata", "explicit-mailboxer"), "link-traversal"),
        "dirdata": (owner(image, "x", "odd", f"{odd}/dirdata", "explicit-mailboxer"), "special-file"),
        "file": (owner(image, "x", "odd", f"{odd}/file", "explicit-mailboxer"), "special-file"),
        "mount": (owner(image, "x", "mnt", "keri/mbx/b1/a1", "default-mailboxer", base="b1", alias="a1"),
                  "mount-transition"),
        "mountmissing": (owner(image, "x", "mnt", "keri/reg/none", "default-reger", habName="none"),
                         "mount-transition"),          # refused at the crossing, never walked as missing
        "dotdot": (owner(image, "x", "good", "keri/../keri/reg/wit", "explicit-reger"), "unsafe-path"),
        "dot": (owner(image, "x", "good", "./keri/reg/wit", "explicit-reger"), "unsafe-path"),
        "empty": (owner(image, "x", "good", "keri//reg/wit", "explicit-reger"), "unsafe-path"),
        "absolute": (owner(image, "x", "good", str(image.mount / "heads/good/keri/reg/wit"), "explicit-reger"),
                     "unsafe-path"),
        "badkind": (replace(goodReg(image, "x"), kind="witness-reger"), "owner-invalid"),
        "badrole": (replace(goodReg(image, "x"), role=""), "owner-invalid"),
        "badslot": (replace(goodReg(image, "x"), opaqueSlot="has space"), "owner-invalid"),
        "badorigin": (replace(goodReg(image, "x"), originIdentity=(1,)), "owner-invalid"),
    }
    for name, (o, reason) in cases.items():
        (result,) = run(image, [o])
        assert (result.status, result.reasons) == ("refused", (reason,)), name
        assert result.tables == () and result.gaps is None
    monkeypatch.undo()                                        # the first, valid owner is inventoried
    dup = run(image, [goodReg(image, "same"), goodMbx(image, "same")])
    assert dup[0].status == "complete"
    assert dup[1].status == "refused" and dup[1].reasons == ("duplicate-slot",)


def test_whole_inventory_refusals_happen_before_any_access(image, unchanged, monkeypatch, tmp_path):
    monkeypatch.setattr(li.lmdb, "open", lambda *a, **k: pytest.fail("lmdb opened"))
    owners = [goodReg(image), goodMbx(image)]
    for evidence in (li.Evidence(), li.Evidence(shutdown=True, image=True),
                     li.Evidence(shutdown=True, backup=True), li.Evidence(image=True, backup=True),
                     li.Evidence(shutdown=1, image=True, backup=True)):
        fd = os.open(str(image.mount), os.O_RDONLY | os.O_DIRECTORY)
        try:
            results = li.inventory(snapshot_fd=fd, owners=owners, budget=li.Budget(evidence=evidence))
        finally:
            os.close(fd)
        assert [(r.status, r.reasons) for r in results] == [("refused", ("evidence-absent",))] * 2
    for limits in (dict(owners=33), dict(entries=100_001), dict(seconds=120.5), dict(memory_bytes=0),
                   dict(key_bytes=512), dict(file_bytes=(1 << 30) + 1), dict(tables=True)):
        assert {r.reasons for r in run(image, owners, **limits)} == {("budget-invalid",)}, limits
    fd = os.open(str(image.mount / "heads" / "good" / "keri" / "reg" / "wit" / "data.mdb"), os.O_RDONLY)
    try:
        results = li.inventory(snapshot_fd=fd, owners=owners, budget=li.Budget(evidence=EVIDENCE))
    finally:
        os.close(fd)
    assert {r.reasons for r in results} == {("snapshot-not-directory",)}
    assert {r.reasons for r in run(image, [])} == set()
    assert run(image, []) == ()
    assert {r.reasons for r in run(image, "not a list")} == set()


def test_a_writable_snapshot_is_refused_and_left_untouched(image, monkeypatch, tmp_path):
    """No writable fallback: a plain directory is refused before any LMDB access."""
    monkeypatch.setattr(li.lmdb, "open", lambda *a, **k: pytest.fail("lmdb opened"))
    before = treeState(image.src)
    results = run(image, [goodReg(image), goodMbx(image)], root=image.src)
    assert [(r.status, r.reasons) for r in results] == [("refused", ("snapshot-not-readonly",))] * 2
    assert treeState(image.src) == before                     # no lock created, nothing touched


# ---------------------------------------------------------------- incomplete results

def test_missing_corrupt_and_unsupported_stores_are_incomplete(image, unchanged):
    odd = "keri/mbx/b1"
    cases = {
        "missing": (owner(image, "x", "good", "keri/reg/nowhere", "default-reger", habName="nowhere"),
                    "incomplete", ("store-missing",)),
        "nodata": (owner(image, "x", "odd", f"{odd}/nodata", "explicit-mailboxer"), "incomplete", ("data-missing",)),
        "notpcs": (owner(image, "x", "odd", f"{odd}/notpcs", "explicit-mailboxer"), "incomplete", ("table-absent",)),
        "dupflags": (owner(image, "x", "odd", f"{odd}/dupflags", "explicit-mailboxer"), "incomplete",
                     ("flags-mismatch",)),
        "badkey": (owner(image, "x", "odd", f"{odd}/badkey", "explicit-mailboxer"), "incomplete",
                   ("malformed-key",)),
        "badord": (owner(image, "x", "odd", f"{odd}/badord", "explicit-mailboxer"), "incomplete",
                   ("malformed-key",)),
        "extra": (owner(image, "x", "odd", "keri/reg/extra", "default-reger", habName="extra"), "incomplete",
                  ("unsupported-table",)),
        "nolock": (owner(image, "x", "odd", f"{odd}/nolock", "explicit-mailboxer"), "complete", ("lock-missing",)),
    }
    for name, (o, status, reasons) in cases.items():
        (result,) = run(image, [o])
        assert (result.status, result.reasons) == (status, reasons), name
    (notpcs,) = run(image, [cases["notpcs"][0]])
    assert dict(notpcs.tables) == {"msgs.": 0, "tpcs.": None}          # absent is not empty
    (extra,) = run(image, [cases["extra"][0]])
    assert extra.unsupported == 1


# ---------------------------------------------------------------- the separate-process Gate L run

_CHILD = textwrap.dedent("""
    import importlib.util, json, os, sys
    events = []
    armed = [False]
    WRITE = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
    MUTATE = {"os.mkdir", "os.rmdir", "os.remove", "os.rename", "os.replace", "os.chmod", "os.chown",
              "os.utime", "os.truncate", "os.link", "os.symlink", "os.chflags", "shutil.rmtree",
              "shutil.copyfile", "shutil.move"}
    def hook(event, args):
        if not armed[0]:
            return
        if event == "open":
            mode, flags = args[1], args[2]
            if (isinstance(mode, str) and set(mode) & set("wax+")) or (isinstance(flags, int) and flags & WRITE):
                events.append([event, str(mode), flags])
        elif event in MUTATE:
            events.append([event])
    sys.addaudithook(hook)
    from keri.vdr import eventing as v
    from keri.app import storing, habbing, keeping
    from keri.db import dbing, basing
    def poisoned(*a, **k):
        raise RuntimeError("poisoned store class")
    for cls in (v.Reger, storing.Mailboxer, dbing.LMDBer, basing.Baser, habbing.Habery, keeping.Keeper):
        cls.__init__ = poisoned
    lmdbCalls = []
    if os.environ.get("W124_POISON_LMDB") == "1":
        import lmdb
        def poisonedOpen(*a, **k):
            lmdbCalls.append(1)
            raise RuntimeError("poisoned lmdb open")
        lmdb.open = lmdb.Environment = poisonedOpen
    spec = importlib.util.spec_from_file_location("legacy_inventory", sys.argv[1])
    li = importlib.util.module_from_spec(spec)
    sys.modules["legacy_inventory"] = li
    spec.loader.exec_module(li)
    owners = [li.Owner(**{**o, "originIdentity": tuple(o["originIdentity"])}) for o in json.loads(sys.stdin.read())]
    fd = os.open(sys.argv[2], os.O_RDONLY | os.O_DIRECTORY)
    armed[0] = True
    results = li.inventory(snapshot_fd=fd, owners=owners,
                           budget=li.Budget(evidence=li.Evidence(shutdown=True, image=True, backup=True)))
    armed[0] = False
    os.close(fd)
    print(json.dumps(dict(events=events, results=[r.__dict__ for r in results], tree=li.__file__,
                          keri=v.__file__, lmdbCalls=len(lmdbCalls))))
""")


def test_gate_l_in_a_separate_process_changes_nothing_and_makes_no_write_call(image):
    odd = "keri/mbx/b1"
    owners = [goodReg(image), goodMbx(image),
              owner(image, "g", "holes", "keri/reg/gap", "default-reger", habName="gap"),
              owner(image, "l", "holes", "keri/mbx/b1/lossy", "default-mailboxer", base="b1", alias="lossy"),
              owner(image, "b1", "shared", "keri/reg/same", "default-reger", habName="same", base="b1"),
              owner(image, "b2", "shared", "keri/reg/same", "default-reger", habName="same", base="b2"),
              owner(image, "k", "odd", f"{odd}/link", "explicit-mailboxer"),
              owner(image, "h", "odd", f"{odd}/hard", "explicit-mailboxer"),
              owner(image, "t", "odd", f"{odd}/notpcs", "explicit-mailboxer"),
              owner(image, "n", "odd", f"{odd}/nolock", "explicit-mailboxer"),
              owner(image, "m", "mnt", "keri/mbx/b1/a1", "default-mailboxer", base="b1", alias="a1")]
    expected = [r.__dict__ for r in run(image, owners)]
    before = treeState(image.mount), treeState(image.src)
    import keri
    env = dict(os.environ, PYTHONPATH=os.path.dirname(os.path.dirname(keri.__file__)))
    payload = json.dumps([o.__dict__ for o in owners])
    out = subprocess.run([sys.executable, "-P", "-s", "-c", _CHILD, str(LIBRARY), str(image.mount)], env=env,
                         input=payload, capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    child = json.loads(out.stdout)
    assert treeState(image.mount) == before[0] and treeState(image.src) == before[1]
    assert child["events"] == []                              # no write-mode open, mkdir, sync or delete
    assert child["tree"] == str(LIBRARY) and child["keri"].startswith(env["PYTHONPATH"])
    normalize = lambda rs: [{k: (list(map(list, v)) if k == "tables" else list(v) if k == "reasons" else v)
                             for k, v in r.items()} for r in rs]
    assert normalize(child["results"]) == normalize(expected)
    statuses = [r["status"] for r in child["results"]]
    assert statuses == ["complete", "complete", "complete", "complete", "ambiguous", "ambiguous", "refused",
                        "refused", "incomplete", "complete", "refused"]


# ---------------------------------------------------------------- bounds

def test_owner_cap_at_limit_and_limit_plus_one(image, unchanged):
    many = [goodMbx(image, f"s{i}") for i in range(32)]
    assert all(r.reasons == ("shared-store",) for r in run(image, many))
    assert {r.reasons for r in run(image, many + [goodMbx(image, "s32")])} == {("owners-over-limit",)}
    assert {r.reasons for r in run(image, many[:5], owners=4)} == {("owners-over-limit",)}


def test_entry_key_value_table_and_size_caps_at_limit_and_beyond(image, unchanged):
    mbx = [goodMbx(image)]
    size = os.stat(image.mount / "heads/good/keri/mbx/b1/a1/data.mdb").st_size
    # main database: __version__, msgs., tpcs.; then 3 msgs and 3 tpcs entries
    for limit, ok in ((dict(entries=9), True), (dict(entries=8), False),
                      (dict(key_bytes=44), True), (dict(key_bytes=43), False),
                      (dict(value_bytes=100), True), (dict(value_bytes=99), False),
                      (dict(tables=2), True), (dict(tables=1), False),
                      (dict(file_bytes=size), True), (dict(file_bytes=size - 1), False),
                      (dict(environments=1), True)):
        (r,) = run(image, mbx, **limit)
        assert (r.status, r.reasons) == (("complete", ()) if ok else ("incomplete", ("over-budget",))), limit
    pair = [goodMbx(image, "p"), goodMbx(image, "q", alias="a2", base="b2")]
    size2 = os.stat(image.mount / "heads/good/keri/mbx/b2/a2/data.mdb").st_size
    assert [r.status for r in run(image, pair, total_bytes=size + size2)] == ["complete", "complete"]
    over = run(image, pair, total_bytes=size + size2 - 1)
    assert [(r.status, r.reasons) for r in over] == [("incomplete", ("over-budget",))] * 2    # no partial success
    assert [(r.status, r.reasons) for r in run(image, pair, environments=1)] == [("incomplete", ("over-budget",))] * 2


def test_memory_cap_has_an_exact_boundary(image, unchanged):
    mbx = [goodMbx(image)]
    lo, hi = 1, 1 << 20
    assert run(image, mbx, memory_bytes=hi)[0].status == "complete"
    assert run(image, mbx, memory_bytes=lo)[0].reasons == ("over-budget",)
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if run(image, mbx, memory_bytes=mid)[0].status == "complete":
            hi = mid
        else:
            lo = mid
    assert run(image, mbx, memory_bytes=hi)[0].status == "complete"
    assert run(image, mbx, memory_bytes=hi - 1)[0].reasons == ("over-budget",)
    # the declared accounting: digest keys retained, each body counted only while digested,
    # then topic plus an 8-byte ordinal per index entry
    bodies = sorted(PAYLOADS, key=lambda p: dig(p))
    peak = max(44 * (i + 1) + len(p) for i, p in enumerate(bodies))
    assert hi == max(peak, 44 * 3 + 3 * (len(TOPIC) + 8))


def test_time_cap_and_cancellation_end_the_run_with_no_complete_slot(image, unchanged):
    owners = [goodReg(image), goodMbx(image)]

    def clock(after):
        calls = iter([0.0])
        return lambda: next(calls, after)

    assert [r.status for r in run(image, owners, clock=clock(10.0), seconds=10.0)] == ["complete"] * 2
    timed = run(image, owners, clock=clock(10.0), seconds=9.0)
    assert [(r.status, r.reasons) for r in timed] == [("incomplete", ("over-budget",))] * 2
    for after in (0, 1, 5, 40):
        calls = [0]

        def cancelled():
            calls[0] += 1
            return calls[0] > after

        results = run(image, owners, cancelled=cancelled)
        assert all(r.status == "incomplete" and "cancelled" in r.reasons for r in results), after
        assert all(r.status != "complete" for r in results)


def test_a_raising_cancel_check_and_a_held_traceback_release_every_descriptor(image, unchanged):
    """With the cyclic collector off (balanced fixture), cleanup cannot rely on it."""
    calls = [0]

    def boom():
        calls[0] += 1
        if calls[0] > 6:                                       # inside the open environment
            raise RuntimeError("operator abort")
        return False

    with pytest.raises(RuntimeError) as held:
        run(image, [goodReg(image)], cancelled=boom)
    assert held.traceback                                      # frames still referenced here


# ---------------------------------------------------------------- scope

def test_the_library_never_names_a_store_class_or_the_cli():
    tree = ast.parse(LIBRARY.read_text(encoding="utf-8"))
    imports = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            imports.add(node.module or "")
    assert imports <= {"errno", "os", "re", "stat", "sys", "time", "dataclasses", "lmdb", "fcntl", "keri.core"}
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    names |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    assert not names & {"Reger", "Mailboxer", "LMDBer", "Baser", "Habery", "Keeper", "Komer", "Suber",
                        "cloneTopicIter", "sync", "put", "delete", "drop", "mkdir", "makedirs", "unlink",
                        "remove", "rename", "chmod", "utime", "copy", "Environment", "RegBaser"}
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "open"
             and getattr(n.func.value, "id", "") == "lmdb"]
    assert len(calls) == 1
    kw = {k.arg: k.value.value for k in calls[0].keywords}
    assert kw == dict(subdir=True, readonly=True, create=False, lock=False, max_dbs=128, max_spare_txns=0,
                      readahead=False)


def test_the_manifest_matches_fresh_library_stores(image):
    """The pinned table names and dupsort flags are those of this tree's classes."""
    for kind, path in (("reger", "heads/good/keri/reg/wit"), ("mailboxer", "heads/good/keri/mbx/b1/a1")):
        env = lmdb.open(str(image.mount / path), subdir=True, readonly=True, create=False, lock=False,
                        max_dbs=128, max_spare_txns=0, readahead=False)
        try:
            with env.begin(buffers=True) as txn:
                names = [bytes(k).decode() for k, _ in txn.cursor() if bytes(k) not in li.METADATA_KEYS]
            found = {}
            for name in names:
                with env.begin() as txn:
                    db = env.open_db(name.encode(), txn=txn, create=False, dupsort=li.MANIFEST[kind][name])
                    found[name] = bool(db.flags(txn)["dupsort"])
        finally:
            env.close()
        assert found == li.MANIFEST[kind]


def test_balance_fails_on_a_retained_descriptor(image):
    with pytest.raises(AssertionError, match="descriptor left open"):
        with balance():
            held = os.open(str(image.mount), os.O_RDONLY)
    os.close(held)


def test_a_failing_close_is_a_controlled_incomplete_result_with_no_leak(image, unchanged, monkeypatch):
    real = li.lmdb.open

    class Env:
        def __init__(self, env):
            self.env = env

        def __getattr__(self, name):
            return getattr(self.env, name)

        def close(self):
            self.env.close()                                   # the handle is really released
            raise lmdb.Error("close failed")

    monkeypatch.setattr(li.lmdb, "open", lambda path, **kw: Env(real(path, **kw)))
    reg, mbx = run(image, [goodReg(image), goodMbx(image)])
    assert (reg.status, reg.reasons) == ("incomplete", ("lmdb-error",)) and reg.tables == ()
    assert (mbx.status, mbx.reasons) == ("incomplete", ("lmdb-error",))


def test_metadata_that_changes_during_the_read_is_incomplete(image, unchanged, monkeypatch):
    real = li._ident
    calls = [0]

    def drifting(st):
        calls[0] += 1
        out = real(st)
        return out[:5] + (out[5] + 1,) + out[6:] if calls[0] > 3 else out    # mtime moves after locate

    monkeypatch.setattr(li, "_ident", drifting)
    (reg,) = run(image, [goodReg(image)])
    assert (reg.status, reg.reasons) == ("incomplete", ("changed-during-read",)) and reg.tables == ()


def test_an_unreadable_entry_is_incomplete_and_its_name_never_escapes(image, unchanged, monkeypatch):
    def denied(*a, **k):
        raise PermissionError(13, "Permission denied", "secret-entry-name")

    for stage in ("_locate", "_restat"):
        with monkeypatch.context() as m:
            m.setattr(li, stage, denied)
            results = run(image, [goodReg(image), goodMbx(image)])
        assert [(r.status, r.reasons) for r in results] == [("incomplete", ("io-error",))] * 2, stage
        assert "secret-entry-name" not in repr(results)


# ---------------------------------------------------------------- W-124: metadata-only db, ks and acdc owners

class Poisoned:
    """lmdb.open and its alias lmdb.Environment replaced; every attempt is counted.

    With passthrough, Reger and Mailboxer stores still open (and are
    recorded by path); otherwise every attempt raises.
    """

    def __init__(self, monkeypatch, passthrough=False):
        self.paths = []
        real = lmdb.open

        def attempt(path, *a, **kw):
            self.paths.append(str(path))
            if not passthrough:
                raise AssertionError("lmdb opened")
            return real(path, *a, **kw)

        # lmdb.open is lmdb.Environment in py-lmdb (the suite's conftest may wrap open): poison both names
        monkeypatch.setattr(lmdb, "open", attempt)
        monkeypatch.setattr(lmdb, "Environment", attempt)
        assert li.lmdb is lmdb


def meta(img, slot, store, base="b1", name="hby", path=None, **kw):
    rel = path if path is not None else "/".join(li.TAILS[store] + ((base,) if base else ()) + (name,))
    return owner(img, slot, "hby", rel, f"metadata-{store}", base=base, haberyName=name, **kw)


def test_the_metadata_tails_are_this_trees_store_classes():
    assert {k: v for k, v in li.KINDS.items() if v in li.TAILS} == {
        "metadata-db": "db", "metadata-ks": "ks", "metadata-acdc": "acdc"}
    for store, cls in METADATA_CLASSES.items():
        assert "/".join(li.TAILS[store]) == cls.TailDirPath
    assert set(li.MANIFEST) == {"reger", "mailboxer"}         # nothing metadata-only has a manifest
    assert not set(li.TAILS) & set(li.MANIFEST)


def test_metadata_owners_are_located_and_checked_but_never_opened(image, unchanged, monkeypatch):
    poison = Poisoned(monkeypatch)
    owners = [meta(image, "d", "db"), meta(image, "k", "ks"), meta(image, "a", "acdc"),
              meta(image, "d0", "db", base="", name="solo"), meta(image, "k0", "ks", base="", name="solo"),
              meta(image, "a0", "acdc", base="", name="solo")]
    results = run(image, owners)
    assert poison.paths == []                                 # zero calls under either name
    assert [r.slot for r in results] == ["d", "k", "a", "d0", "k0", "a0"]
    for r in results:
        assert (r.status, r.reasons, r.tables) == ("complete", ("metadata-only",), ())
        assert (r.unsupported, r.gaps, r.dangling, r.orphans, r.mismatches, r.pending) == (None,) * 6
    assert [r.group for r in results] == [1, 2, 3, 4, 5, 6]
    assertRedacted(image, results, owners)


def test_a_mixed_run_opens_only_the_legacy_stores(image, unchanged, monkeypatch):
    poison = Poisoned(monkeypatch, passthrough=True)
    owners = [meta(image, "d", "db"), goodReg(image), meta(image, "k", "ks"), goodMbx(image),
              meta(image, "a", "acdc")]
    results = run(image, owners)
    assert [r.status for r in results] == ["complete"] * 5
    assert [r.reasons for r in results] == [("metadata-only",), (), ("metadata-only",), (), ("metadata-only",)]
    assert len(poison.paths) == 2                             # one open per legacy store, none for db, ks, acdc
    assert all("/heads/good/" in p and "/keri/reg/" in p or "/keri/mbx/" in p for p in poison.paths)
    assert not any(seg in p for p in poison.paths for seg in ("/keri/db/", "/keri/ks/", "/keri/acdc/"))


def test_unsafe_or_missing_metadata_stores_are_refused_or_incomplete_with_zero_opens(image, unchanged,
                                                                                    monkeypatch):
    poison = Poisoned(monkeypatch)
    cases = {
        "link": (meta(image, "x", "ks", name="link"), "refused", ("link-traversal",)),
        "hard": (meta(image, "x", "db", name="hard"), "refused", ("multiple-links",)),
        "hard2": (meta(image, "x", "db", name="hard2"), "refused", ("multiple-links",)),
        "junk": (meta(image, "x", "ks", name="junk"), "refused", ("unexpected-entry",)),
        "nodata": (meta(image, "x", "acdc", name="nodata"), "incomplete", ("data-missing",)),
        "missing": (meta(image, "x", "db", name="nowhere"), "incomplete", ("store-missing",)),
        "unsafe": (meta(image, "x", "db", path="keri/db/../db/b1/hby"), "refused", ("unsafe-path",)),
        "mismatch": (meta(image, "x", "db", base="b9", path="keri/db/b1/hby"), "ambiguous", ("path-mismatch",)),
        "otherkind": (meta(image, "x", "ks", path="keri/db/b1/hby"), "ambiguous", ("path-mismatch",)),
        "badname": (replace(meta(image, "x", "db"), haberyName="-x"), "refused", ("owner-invalid",)),
    }
    for name, (o, status, reasons) in cases.items():
        (r,) = run(image, [o])
        assert (r.status, r.reasons) == (status, reasons), name
        assert r.tables == () and r.gaps is None
    assert poison.paths == []


def test_metadata_sharing_is_reported_per_owner_and_never_opened(image, unchanged, monkeypatch):
    poison = Poisoned(monkeypatch)
    owners = [
        # one Keeper declared for two roles: two owners, one store
        meta(image, "k1", "ks"), meta(image, "k2", "ks", role="issuer"),
        # a legacy owner claiming the Baser's original identity under another path
        meta(image, "d", "db", origin=(9, 99)),
        owner(image, "r", "good", "keri/reg/wit", "default-reger", habName="wit", origin=(9, 99)),
        # a lone store stays complete
        meta(image, "a", "acdc"),
    ]
    results = {r.slot: r for r in run(image, owners)}
    assert len(results) == 5                                  # owners are reported, never merged
    for a, b in (("k1", "k2"), ("d", "r")):
        assert results[a].status == results[b].status == "ambiguous"
        assert results[a].reasons == results[b].reasons == ("shared-store",)
        assert results[a].group == results[b].group
    assert results["k1"].group != results["d"].group
    assert (results["a"].status, results["a"].reasons) == ("complete", ("metadata-only",))
    assert poison.paths == []                                 # not even the legacy Reger in the group


def test_a_legacy_owner_naming_a_metadata_tree_is_refused_before_any_walk(image, unchanged, monkeypatch):
    poison = Poisoned(monkeypatch)
    walked = []
    monkeypatch.setattr(li, "_locate", lambda *a: walked.append(a) or pytest.fail("walked"))
    cases = [
        owner(image, "x", "hby", "keri/db/b1/hby", "explicit-reger"),
        owner(image, "x", "hby", "keri/ks/b1/hby", "explicit-mailboxer"),
        owner(image, "x", "hby", "keri/acdc/reg/b1/hby", "explicit-reger"),
        owner(image, "x", "hby", ".keri/ks/hby", "explicit-reger"),
        owner(image, "x", "hby", "keri/clean/db/hby", "explicit-mailboxer"),
        owner(image, "x", "hby/keri", "db/b1/hby", "explicit-reger"),            # the tree named across head and path
        owner(image, "x", "hby", "keri/ks/b1/hby", "default-reger", habName="hby"),
        owner(image, "x", "hby", "keri/db/b1/hby", "default-mailboxer", base="b1", alias="hby"),
    ]
    for o in cases:
        (r,) = run(image, [o])
        assert (r.status, r.reasons, r.group) == ("refused", ("metadata-store",), None), o
    assert poison.paths == [] and walked == []
    assert not li._namesMetadataTree(("keri", "reg", "db"))   # a Reger named db is not a metadata tree
    assert not li._namesMetadataTree(("db", "keri"))
    assert li._namesMetadataTree(("x", ".keri", "acdc"))


def test_cancellation_keeps_the_grouping_of_located_metadata_owners(image, unchanged, monkeypatch):
    """#5034: a located owner keeps its group; an owner never located has none."""
    poison = Poisoned(monkeypatch)
    owners = [meta(image, "d", "db"), meta(image, "k", "ks")]
    expected = {
        0: [(("cancelled",), None), (("cancelled",), None)],             # stops at the first walk
        1: [(("cancelled",), 1), (("cancelled",), None)],                # stops at the second walk
        2: [(("cancelled",), 1), (("cancelled",), 2)],                   # stops at the first recheck
        3: [(("cancelled", "metadata-only"), 1), (("cancelled",), 2)],   # first completed, then downgraded
    }
    for after, want in expected.items():
        calls = [0]

        def cancelled():
            calls[0] += 1
            return calls[0] > after

        results = run(image, owners, cancelled=cancelled)
        assert [(r.status, r.reasons, r.group) for r in results] == [("incomplete",) + w for w in want], after
    results = run(image, owners, cancelled=lambda: False)
    assert [(r.status, r.group) for r in results] == [("complete", 1), ("complete", 2)]
    assert poison.paths == []


def test_metadata_only_owners_use_no_store_budget(image, unchanged, monkeypatch):
    Poisoned(monkeypatch)
    owners = [meta(image, "d", "db"), meta(image, "k", "ks"), meta(image, "a", "acdc")]
    results = run(image, owners, environments=1, file_bytes=1, total_bytes=1, entries=1, tables=1,
                  memory_bytes=1)
    assert [(r.status, r.reasons) for r in results] == [("complete", ("metadata-only",))] * 3


def test_a_metadata_store_that_changes_during_the_check_is_incomplete(image, unchanged, monkeypatch):
    Poisoned(monkeypatch)
    real = li._ident
    calls = [0]

    def drifting(st):
        calls[0] += 1
        out = real(st)
        return out[:6] + (out[6] + 1,) if calls[0] > 3 else out           # ctime moves after the walk

    monkeypatch.setattr(li, "_ident", drifting)
    (r,) = run(image, [meta(image, "k", "ks")])
    assert (r.status, r.reasons, r.group) == ("incomplete", ("changed-during-read",), 1)


def test_the_inspection_invariant_refuses_a_metadata_kind(image, monkeypatch):
    Poisoned(monkeypatch)
    with pytest.raises(RuntimeError, match="metadata-only store reached inspection"):
        li._inspect(meta(image, "k", "ks"), None, None)


# ---------------------------------------------------------------- W-124: the checked collection wrapper

def checked(img, members, /, root=None, **limits):
    fd = os.open(str(root or img.mount), os.O_RDONLY | os.O_DIRECTORY)
    try:
        return li.checked_inventory_v1(snapshot_fd=fd, owners=members,
                                       budget=li.Budget(evidence=EVIDENCE, **limits))
    finally:
        os.close(fd)


class Untouchable(list):
    """A list subclass that fails if any element is read."""

    def __iter__(self):
        pytest.fail("iterated")

    def __getitem__(self, i):
        pytest.fail("indexed")


def test_the_checked_result_is_closed_and_versioned():
    import dataclasses
    assert [f.name for f in dataclasses.fields(li.CheckedInventory)] == ["reason", "summaries"]
    assert li.CheckedInventory.__dataclass_params__.frozen
    assert "checked_inventory_v1" in li.__all__ and "CheckedInventory" in li.__all__
    assert li.WHOLE_RUN[0] == "owners-invalid" and set(li.WHOLE_RUN) <= li.REASONS
    assert li.WHOLE_RUN == ("owners-invalid", "budget-invalid", "owners-over-limit", "unsupported-platform",
                            "evidence-absent", "snapshot-not-directory", "snapshot-not-readonly")


def test_a_malformed_or_empty_collection_is_owners_invalid_with_zero_summaries(image, unchanged, monkeypatch):
    poison = Poisoned(monkeypatch)
    good = goodReg(image)
    for members in ([], (), None, "s1", b"s1", {"s1": good}, {good}, iter([good]), (o for o in [good]),
                    Untouchable([good]), 7, good):
        result = checked(image, members)
        assert result == li.CheckedInventory(reason="owners-invalid", summaries=()), type(members)
    assert run(image, []) == () and run(image, "s1") == ()    # the tuple API is unchanged
    assert poison.paths == []


def test_whole_run_refusals_stay_distinct_with_zero_summaries(image, unchanged, monkeypatch, tmp_path):
    poison = Poisoned(monkeypatch)
    owners = [goodReg(image), goodMbx(image)]
    assert checked(image, owners * 17) == li.CheckedInventory("owners-over-limit", ())          # 34 > 32
    assert checked(image, Untouchable(owners * 17)) == li.CheckedInventory("owners-invalid", ())   # a subclass
    assert checked(image, owners, owners=1) == li.CheckedInventory("owners-over-limit", ())
    assert checked(image, owners, entries=0) == li.CheckedInventory("budget-invalid", ())
    fd = os.open(str(image.mount), os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert li.checked_inventory_v1(snapshot_fd=fd, owners=owners, budget=li.Budget()) == \
            li.CheckedInventory("evidence-absent", ())
        assert li.checked_inventory_v1(snapshot_fd=fd, owners=owners, budget="budget") == \
            li.CheckedInventory("budget-invalid", ())
    finally:
        os.close(fd)
    assert checked(image, owners, root=image.src) == li.CheckedInventory("snapshot-not-readonly", ())
    fd = os.open(str(image.mount / "heads/good/keri/reg/wit/data.mdb"), os.O_RDONLY)
    try:
        assert li.checked_inventory_v1(snapshot_fd=fd, owners=owners, budget=li.Budget(evidence=EVIDENCE)) == \
            li.CheckedInventory("snapshot-not-directory", ())
    finally:
        os.close(fd)
    assert poison.paths == []


def test_per_owner_refusals_stay_inside_an_accepted_collection(image, unchanged, monkeypatch):
    poison = Poisoned(monkeypatch)
    owners = [meta(image, "same", "db"), "not an owner", meta(image, "same", "ks"),
              replace(meta(image, "k", "ks"), role="nobody"), meta(image, "a", "acdc")]
    result = checked(image, owners)
    assert result.reason is None
    assert [(r.slot, r.status, r.reasons) for r in result.summaries] == [
        ("same", "complete", ("metadata-only",)),
        ("", "refused", ("owner-invalid",)),
        ("same", "refused", ("duplicate-slot",)),
        ("k", "refused", ("owner-invalid",)),
        ("a", "complete", ("metadata-only",)),
    ]
    assert result.summaries == run(image, owners)              # the same run as the tuple API
    assert poison.paths == []


def test_an_accepted_collection_matches_the_tuple_api_for_legacy_stores(image, unchanged):
    owners = [goodReg(image), goodMbx(image), meta(image, "d", "db")]
    result = checked(image, owners)
    assert result.reason is None and result.summaries == run(image, owners)
    assert [r.status for r in result.summaries] == ["complete"] * 3
    assert checked(image, list(owners)) == checked(image, tuple(owners))


# ---------------------------------------------------------------- W-124: zero opens in a separate audited process

def test_metadata_only_and_refused_owners_make_zero_lmdb_calls_in_a_separate_process(image):
    odd = "keri/mbx/b1"
    owners = [meta(image, "d", "db"), meta(image, "k", "ks"), meta(image, "a", "acdc"),
              meta(image, "k1", "ks", name="solo", base=""), meta(image, "k2", "ks", name="solo", base="",
                                                                    role="issuer"),
              meta(image, "l", "ks", name="link"), meta(image, "m", "db", base="b9", name="solo", path="keri/db/solo"),
              owner(image, "t", "hby", "keri/ks/b1/hby", "explicit-reger"),
              owner(image, "h", "odd", f"{odd}/hard", "explicit-mailboxer"),
              owner(image, "s1", "shared", "keri/reg/same", "default-reger", habName="same", base="b1"),
              owner(image, "s2", "shared", "keri/reg/same", "default-reger", habName="same", base="b2")]
    expected = [r.__dict__ for r in run(image, owners)]
    before = treeState(image.mount), treeState(image.src)
    import keri
    env = dict(os.environ, PYTHONPATH=os.path.dirname(os.path.dirname(keri.__file__)), W124_POISON_LMDB="1")
    payload = json.dumps([o.__dict__ for o in owners])
    out = subprocess.run([sys.executable, "-P", "-s", "-c", _CHILD, str(LIBRARY), str(image.mount)], env=env,
                         input=payload, capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    child = json.loads(out.stdout)
    assert child["lmdbCalls"] == 0
    assert child["events"] == []
    assert treeState(image.mount) == before[0] and treeState(image.src) == before[1]
    assert child["tree"] == str(LIBRARY) and child["keri"].startswith(env["PYTHONPATH"])
    normalize = lambda rs: [{k: (list(map(list, v)) if k == "tables" else list(v) if k == "reasons" else v)
                             for k, v in r.items()} for r in rs]
    assert normalize(child["results"]) == normalize(expected)
    assert [(r["status"], r["reasons"]) for r in child["results"]] == [
        ("complete", ["metadata-only"]), ("complete", ["metadata-only"]), ("complete", ["metadata-only"]),
        ("ambiguous", ["shared-store"]), ("ambiguous", ["shared-store"]),
        ("refused", ["link-traversal"]), ("ambiguous", ["path-mismatch"]),
        ("refused", ["metadata-store"]), ("refused", ["multiple-links"]),
        ("ambiguous", ["shared-store"]), ("ambiguous", ["shared-store"])]
