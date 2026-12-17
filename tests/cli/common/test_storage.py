# -*- encoding: utf-8 -*-
"""
tests.cli.common.test_storage module

W-6 (P2): path resolution without creation, readonly store sessions, aeid
read and the Q5 rotation integrity check (ADR-005 §2, ADR-003 §1a, W-3/Q2,
W-6/Q1). Every persistent store is forced under scratch for both roots.
"""
import hashlib
import os
import stat

import lmdb
import pytest
from hio.base import filing

from keri.app import configing, habbing, keeping, notifying, storing
from keri.cli.services import storage
from keri.core import Salter
from keri.db import basing
from keri.vdr import eventing as veventing

STORE_CLASSES = (keeping.Keeper, basing.Baser, veventing.Reger, configing.Configer,
                 notifying.Noter, storing.Mailboxer)
SALT = Salter(raw=b"0123456789abcdef").qb64


class Roots:
    def __init__(self, scratch, primary, alt):
        self.scratch, self.primary, self.alt = str(scratch), str(primary), str(alt)
        self.opened = []

    def assert_all_under_scratch(self):
        for path in self.opened:
            assert os.path.realpath(path).startswith(os.path.realpath(self.scratch) + os.sep), path


@pytest.fixture
def roots(tmp_path, monkeypatch):
    for key in ("KLI_KEYSTORE_NAME", "KLI_KEYSTORE_BASE", "KLI_KEYSTORE_PASSCODE"):
        monkeypatch.delenv(key, raising=False)
    r = Roots(tmp_path, tmp_path / "primary", tmp_path / "alt")
    for klas in STORE_CLASSES:
        monkeypatch.setattr(klas, "HeadDirPath", r.primary)
        monkeypatch.setattr(klas, "AltHeadDirPath", r.alt)
    original = filing.Filer.reopen

    def recording_reopen(self, *args, **kwargs):
        result = original(self, *args, **kwargs)
        r.opened.append(self.path)
        return result
    monkeypatch.setattr(filing.Filer, "reopen", recording_reopen)
    yield r
    r.assert_all_under_scratch()


def tree(root):
    """Sorted (relative path, kind, mode) snapshot of a directory tree."""
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        for name in sorted(dirnames) + sorted(filenames):
            full = os.path.join(dirpath, name)
            st = os.lstat(full)
            out.append((os.path.relpath(full, root), stat.S_IFMT(st.st_mode), stat.S_IMODE(st.st_mode)))
    return sorted(out)


def digest(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def make_habery(name, base="", bran=None, aid="a", **kwa):
    hby = habbing.Habery(name=name, base=base, temp=False, salt=SALT, bran=bran)
    hab = hby.makeHab(name=aid, **kwa)
    return hby, hab


# ---------------------------------------------------------------------------
# path resolution
# ---------------------------------------------------------------------------

def test_resolve_store_path_prefers_existing_primary_then_alt_and_creates_nothing(roots):
    before = tree(roots.scratch)
    sp = storage.resolve_store_path(keeping.Keeper, name="k", base="b")
    assert sp.exists is False and sp.path.startswith(roots.primary)
    assert sp.path == os.path.join(roots.primary, "keri", "ks", "b", "k")
    assert tree(roots.scratch) == before
    os.makedirs(os.path.join(roots.alt, ".keri", "ks", "b", "k"))
    sp = storage.resolve_store_path(keeping.Keeper, name="k", base="b")
    assert sp.exists is True and sp.alt is True
    assert sp.path == os.path.join(roots.alt, ".keri", "ks", "b", "k")
    os.makedirs(os.path.join(roots.primary, "keri", "ks", "b", "k"))
    sp = storage.resolve_store_path(keeping.Keeper, name="k", base="b")
    assert sp.exists is True and sp.alt is False


def test_resolve_store_path_falls_to_alt_when_primary_head_unusable(roots, tmp_path):
    blocker = tmp_path / "primary"
    blocker.write_text("")   # primary head is a regular file: cannot be created
    sp = storage.resolve_store_path(basing.Baser, name="k")
    assert sp.alt is True and sp.exists is False
    assert sp.path == os.path.join(roots.alt, ".keri", "db", "k")
    assert not os.path.exists(os.path.join(roots.alt, ".keri"))


def test_store_exists_checks_both_roots(roots):
    assert storage.store_exists(veventing.Reger, name="al") is False
    os.makedirs(os.path.join(roots.alt, ".keri", "reg", "al"))
    assert storage.store_exists(veventing.Reger, name="al") is True


# ---------------------------------------------------------------------------
# readonly sessions
# ---------------------------------------------------------------------------

def test_open_readonly_missing_store_raises_and_creates_nothing(roots):
    before = tree(roots.scratch)
    with storage.ReadSession() as session:
        with pytest.raises(storage.StoreMissing):
            session.open(keeping.Keeper, name="nope")
    assert tree(roots.scratch) == before


def test_open_readonly_keeper_changes_no_bytes_and_no_mode(roots):
    hby, hab = make_habery("ro1")
    hby.close()
    ks_path = os.path.join(roots.primary, "keri", "ks", "ro1")
    before_tree = tree(roots.scratch)
    before = digest(os.path.join(ks_path, "data.mdb"))
    with storage.ReadSession() as session:
        ks = session.open(keeping.Keeper, name="ro1")
        assert ks.readonly is True and ks.path == ks_path
        assert ks.gbls.get("aeid") == ""
        with pytest.raises(lmdb.ReadonlyError):
            ks.gbls.pin("probe", "x")
    assert ks.env is None
    assert digest(os.path.join(ks_path, "data.mdb")) == before
    assert tree(roots.scratch) == before_tree


def test_open_readonly_never_retries_writable_on_failure(roots, monkeypatch):
    hby, hab = make_habery("ro2")
    hby.close()
    calls = []
    original = keeping.Keeper.reopen

    def spy(self, **kwa):
        calls.append(kwa)
        raise lmdb.ReadonlyError("injected")
    monkeypatch.setattr(keeping.Keeper, "reopen", spy)
    with storage.ReadSession() as session:
        with pytest.raises(storage.StoreUnsupported):
            session.open(keeping.Keeper, name="ro2")
    assert calls == [{"readonly": True, "reuse": True}]
    monkeypatch.setattr(keeping.Keeper, "reopen", original)


def test_read_session_closes_in_reverse_order_even_when_one_close_fails(roots):
    hby, hab = make_habery("ro3")
    hby.close()
    order = []
    with pytest.raises(storage.CloseFailed):
        with storage.ReadSession() as session:
            ks = session.open(keeping.Keeper, name="ro3")
            db = session.open(basing.Baser, name="ro3")
            real_ks_close, real_db_close = ks.close, db.close

            def ks_close(clear=False):
                order.append("ks")
                return real_ks_close(clear=clear)

            def db_close(clear=False):
                order.append("db")
                real_db_close(clear=clear)
                raise OSError("injected")
            ks.close, db.close = ks_close, db_close
    assert order == ["db", "ks"]
    assert ks.env is None and db.env is None


def test_read_aeid_distinguishes_missing_unencrypted_encrypted(roots):
    assert storage.read_aeid("absent") is None
    hby, hab = make_habery("plain")
    hby.close()
    assert storage.read_aeid("plain") == ""
    hby, hab = make_habery("enc", bran="0123456789abcdefghijk")
    aeid = hby.mgr.aeid
    hby.close()
    assert storage.read_aeid("enc") == aeid and aeid


def test_readonly_baser_with_orphan_record_is_unsupported_and_unchanged(roots):
    hby, hab = make_habery("orph")
    hby.db.habs.pin(keys=("E" + "o" * 43,), val=basing.HabitatRecord(hid="E" + "o" * 43, name="gone"))
    hby.close()
    db_path = os.path.join(roots.primary, "keri", "db", "orph")
    before = digest(os.path.join(db_path, "data.mdb"))
    with storage.ReadSession() as session:
        with pytest.raises(storage.StoreUnsupported):
            session.open(basing.Baser, name="orph")
    assert digest(os.path.join(db_path, "data.mdb")) == before


# ---------------------------------------------------------------------------
# Q5 rotation integrity
# ---------------------------------------------------------------------------

def test_rotation_integrity_fresh_and_after_rotation(roots):
    hby, hab = make_habery("rot1")
    pre = hab.pre
    hab.rotate()
    hab.interact(data=[dict(d="x")])
    hby.close()
    with storage.ReadSession() as session:
        ks = session.open(keeping.Keeper, name="rot1")
        db = session.open(basing.Baser, name="rot1")
        result = storage.rotation_integrity(ks, db, pre)
    assert result == storage.Integrity(digests_match=True, residue=False, checked=True)


def test_rotation_integrity_nontransferable_and_group_cases(roots):
    hby, hab = make_habery("rot2", aid="nt", transferable=False)
    pre = hab.pre
    hby.close()
    with storage.ReadSession() as session:
        ks = session.open(keeping.Keeper, name="rot2")
        db = session.open(basing.Baser, name="rot2")
        assert storage.rotation_integrity(ks, db, pre) == storage.Integrity(True, False, True)
        unknown = storage.rotation_integrity(ks, db, "E" + "x" * 43)
        assert unknown.checked is False and unknown.digests_match is False   # never a pass


def test_rotation_integrity_swapped_keys_is_a_mismatch(roots):
    """Ordered check (advisor W-15/Q1): swapping two stored next keys must fail."""
    hby, hab = make_habery("rot4", icount=2, isith="2", ncount=2, nsith="2")
    pre = hab.pre
    sit = hby.ks.sits.get(keys=pre)
    sit.nxt.pubs = [sit.nxt.pubs[1], sit.nxt.pubs[0]]
    hby.ks.sits.pin(keys=pre, val=sit)
    hby.close()
    with storage.ReadSession() as session:
        ks = session.open(keeping.Keeper, name="rot4")
        db = session.open(basing.Baser, name="rot4")
        assert storage.rotation_integrity(ks, db, pre) == storage.Integrity(False, False, True)


def test_rotation_integrity_detects_mismatch_and_residue(roots):
    hby, hab = make_habery("rot3")
    pre = hab.pre
    sit = hby.ks.sits.get(keys=pre)
    good_pubs = list(sit.nxt.pubs)
    sit.nxt.pubs = [good_pubs[0][:-1] + ("A" if good_pubs[0][-1] != "A" else "B")]
    hby.ks.sits.pin(keys=pre, val=sit)
    hby.close()
    with storage.ReadSession() as session:
        ks = session.open(keeping.Keeper, name="rot3")
        db = session.open(basing.Baser, name="rot3")
        assert storage.rotation_integrity(ks, db, pre) == storage.Integrity(False, False, True)
    hby = habbing.Habery(name="rot3", base="", temp=False, salt=SALT)
    sit.nxt.pubs = good_pubs
    hby.ks.sits.pin(keys=pre, val=sit)
    hby.ks.pubs.pin(keys=keeping.riKey(pre, sit.nxt.ridx + 1), val=keeping.PubSet(pubs=["D" + "z" * 43]))
    hby.close()
    with storage.ReadSession() as session:
        ks = session.open(keeping.Keeper, name="rot3")
        db = session.open(basing.Baser, name="rot3")
        assert storage.rotation_integrity(ks, db, pre) == storage.Integrity(True, True, True)


def test_readonly_reopen_failure_with_failing_close_keeps_primary_and_notes_cleanup(roots, monkeypatch):
    from keri.app.keeping import Keeper
    make_habery("m1")
    import lmdb
    monkeypatch.setattr(Keeper, "reopen", lambda self, *a, **k: (_ for _ in ()).throw(lmdb.Error("open")))
    monkeypatch.setattr(Keeper, "close", lambda self, clear=False: (_ for _ in ()).throw(RuntimeError("close")))
    with pytest.raises(storage.StoreUnsupported) as info:
        with storage.ReadSession() as session:
            session.open(Keeper, name="m1")
    assert info.value.reason == "lmdb-open-failed"
    assert any("cleanup" in n for n in getattr(info.value, "__notes__", []))
