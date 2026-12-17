# -*- encoding: utf-8 -*-
"""
keri.cli.services.storage module

Store path resolution without creation, fail-closed readonly sessions, the
keystore aeid read used by the H-12 guard, and the Q5 rotation integrity
check (ADR-005 §2, ADR-003 §1a, advisor W-3/Q2 and W-6/Q1).

Readonly opens follow the advisor's path: construct with reopen=False,
preset the verified existing path, then reopen(readonly=True, reuse=True)
so hio neither remakes nor chmods the directory. This claims "creates no
directory" only for a path that stays in place (Q2a caveat); race-safe
no-create needs the LC-RO hook, which is not available.
"""
import os
from dataclasses import dataclass

import lmdb

from ...core.coring import Diger
from ...kering import ConfigurationError, DatabaseError
from ...app.keeping import riKey


class StoreMissing(Exception):
    """The selected store does not exist in either root."""


class StoreUnsupported(Exception):
    """The store exists but cannot be read without writing (missing table,
    orphan record, migration needed, newer keripy) or is otherwise unfit
    for a readonly session. The public reason is in .reason."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class CloseFailed(Exception):
    """One or more readonly handles failed to close; every handle was still
    attempted. .errors holds the (store, exception) pairs."""

    def __init__(self, errors):
        super().__init__("close failed")
        self.errors = tuple(errors)


@dataclass(frozen=True)
class StorePath:
    klas: type
    name: str
    base: str
    path: str
    exists: bool
    alt: bool


def _candidate(klas, head, tail, base, name):
    return os.path.abspath(os.path.expanduser(os.path.join(head, tail, base, name)))


def _head_usable(head, tail):
    """Mirror hio's remake decision without creating anything: the primary
    head is used when the tail directory exists and is accessible, or when
    the first missing ancestor can be created (its parent is writable)."""
    probe = os.path.join(head, tail)
    while probe and not os.path.exists(probe):
        parent = os.path.dirname(probe)
        if parent == probe:
            return False
        probe = parent
    return os.access(probe, os.F_OK | os.R_OK | os.W_OK | os.X_OK) and os.path.isdir(probe)


def resolve_store_path(klas, *, name, base=""):
    """Resolve the directory hio would open for klas/base/name without
    creating it: an existing primary path first, then an existing alternate
    path, otherwise the primary if its head is usable, else the alternate."""
    if not isinstance(name, str) or not name or os.path.isabs(name):
        raise ValueError("name must be a nonempty relative path component")
    if not isinstance(base, str) or os.path.isabs(base):
        raise ValueError("base must be a relative path component or empty")
    primary = _candidate(klas, klas.HeadDirPath, klas.TailDirPath, base, name)
    alternate = _candidate(klas, klas.AltHeadDirPath, klas.AltTailDirPath, base, name)
    if os.path.exists(primary):
        return StorePath(klas, name, base, primary, True, False)
    if os.path.exists(alternate):
        return StorePath(klas, name, base, alternate, True, True)
    if _head_usable(klas.HeadDirPath, klas.TailDirPath):
        return StorePath(klas, name, base, primary, False, False)
    return StorePath(klas, name, base, alternate, False, True)


def store_exists(klas, *, name, base=""):
    return resolve_store_path(klas, name=name, base=base).exists


class ReadSession:
    """Owns readonly LMDB handles for one bounded read. Handles close in
    reverse order on exit; a close failure is collected, every remaining
    handle is still closed, and CloseFailed is raised afterwards."""

    def __init__(self):
        self._stores = []

    def open(self, klas, *, name, base="", **kwa):
        sp = resolve_store_path(klas, name=name, base=base)
        if not sp.exists or not os.path.exists(os.path.join(sp.path, "data.mdb")):
            raise StoreMissing(klas.__name__)
        store = klas(name=name, base=base, temp=False, reopen=False, **kwa)
        store.path = sp.path
        self._stores.append(store)        # owned before anything can open (ADR-005 §4)
        reason = None
        try:
            store.reopen(readonly=True, reuse=True)
        except lmdb.ReadonlyError:
            reason = "readonly-write-attempt"
        except DatabaseError:
            reason = "migration-required"
        except ConfigurationError:
            reason = "newer-store-version"
        except lmdb.Error:
            reason = "lmdb-open-failed"
        if reason is None and (not getattr(store, "readonly", False) or store.path != sp.path):
            reason = "readonly-not-honoured"
        if reason is not None:
            self._stores.pop()
            failure = _quiet_close(store)
            exc = StoreUnsupported(reason)
            if failure is not None:
                exc.add_note("cleanup failed: the store did not close")
            raise exc from None
        return store

    def close(self):
        errors = []
        while self._stores:
            store = self._stores.pop()
            try:
                store.close(clear=False)
            except Exception as ex:  # noqa: BLE001 - every handle must still be attempted
                errors.append((store, ex))
        if errors:
            raise CloseFailed(errors)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def _quiet_close(store):
    """Close after a failed open; the failure (if any) is returned, never
    raised, so the caller keeps its primary error and records cleanup."""
    try:
        store.close(clear=False)
    except Exception as ex:  # noqa: BLE001 - the primary failure is what the caller reports
        return ex
    return None


def read_aeid(name, base=""):
    """Readonly aeid read for the H-12 guard. None when the keystore does
    not exist (or has never been initialised), "" when unencrypted, else the
    aeid string. Raises StoreUnsupported when the store cannot be read."""
    from ...app.keeping import Keeper
    try:
        with ReadSession() as session:
            ks = session.open(Keeper, name=name, base=base)
            return ks.gbls.get("aeid")
    except StoreMissing:
        return None


@dataclass(frozen=True)
class Integrity:
    digests_match: bool
    residue: bool
    checked: bool


def rotation_integrity(ks, db, pre):
    """Q5 check (advisor W-3/Q1, corrected in W-15/Q1): compare the stored
    next public keys with the accepted KEL next-key digests from the key
    state record position by position (equal length, pub[i] digests to
    n[i] under n[i]'s code), and report a leftover replay row at the next
    rotation index. Group AIDs are not applicable and unknown AIDs cannot be
    checked: both report checked=False and never a pass."""
    state = db.states.get(keys=pre)
    if state is None:
        return Integrity(False, False, False)
    hab = db.habs.get(keys=(pre,))
    if hab is not None and getattr(hab, "mid", None):
        return Integrity(False, False, False)
    sit = ks.sits.get(keys=pre)
    committed = list(state.n)
    if sit is None:
        return Integrity(digests_match=not committed, residue=False, checked=True)
    pubs = list(sit.nxt.pubs)
    match = len(pubs) == len(committed)
    if match:
        for pub, dig in zip(pubs, committed):
            if Diger(ser=pub.encode("utf-8"), code=Diger(qb64=dig).code).qb64 != dig:
                match = False
                break
    residue = ks.pubs.get(keys=riKey(pre, sit.nxt.ridx + 1)) is not None
    return Integrity(match, residue, True)
