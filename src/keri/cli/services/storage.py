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

from ...core.coring import Diger, Prefixer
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


def _component(value, label, *, required):
    """A store name/base is exactly one path component: no separators, no
    '.'/'..', never absolute (W-17 G11: traversal is rejected, not resolved)."""
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string")
    if not value:
        if required:
            raise ValueError(f"{label} must be a nonempty path component")
        return
    seps = {os.sep} | ({os.altsep} if os.altsep else set())
    if os.path.isabs(value) or any(sep in value for sep in seps) or value in (".", ".."):
        raise ValueError(f"{label} must be a single relative path component")


def canonical_path(path):
    """Physical canonical form of a path (W-17 G10, architect #1161):
    existing ancestors are resolved through symlinks, the missing tail keeps
    its validated components, so one physical resource has one path and one
    identity before and after it is created."""
    return os.path.realpath(os.path.abspath(os.path.expanduser(path)))


def _candidate(klas, head, tail, base, name):
    return canonical_path(os.path.join(head, tail, base, name))


def creatable(path):
    """Would os.makedirs(path) succeed? See _creatable."""
    return _creatable(path)


def _creatable(path):
    """Would os.makedirs(path) succeed? The nearest existing ancestor must
    be a directory writable and searchable by us, and every ancestor below
    it is created by makedirs itself (hio Filer.remake, advisor #1156)."""
    probe = path
    while probe and not os.path.exists(probe):
        parent = os.path.dirname(probe)
        if parent == probe:
            return False
        probe = parent
    return os.path.isdir(probe) and os.access(probe, os.W_OK | os.X_OK)


def resolve_store_path(klas, *, name, base=""):
    """Resolve the directory hio's Filer.remake would open for klas/base/name
    without creating anything, so a readonly reader and the writable opener
    agree (W-17 G12): an existing primary is kept only when it is readable
    and writable; a missing primary is used when makedirs would succeed;
    otherwise the alternate, whatever its state (hio uses an existing
    alternate without any access check)."""
    _component(name, "name", required=True)
    _component(base, "base", required=False)
    primary = _candidate(klas, klas.HeadDirPath, klas.TailDirPath, base, name)
    alternate = _candidate(klas, klas.AltHeadDirPath, klas.AltTailDirPath, base, name)
    if os.path.exists(primary):
        if os.access(primary, os.F_OK | os.R_OK | os.W_OK):
            return StorePath(klas, name, base, primary, True, False)
    elif _creatable(primary):
        return StorePath(klas, name, base, primary, False, False)
    return StorePath(klas, name, base, alternate, os.path.exists(alternate), True)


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
                mark_cleanup_failed(exc)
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

    def __exit__(self, exc_type, exc, tb):
        if exc is None:
            self.close()
            return False
        try:
            self.close()
        except CloseFailed:
            mark_cleanup_failed(exc)     # W-17 G06: the body's failure is kept; the close failure rides along
        return False


def mark_cleanup_failed(exc):
    """Attach cleanup evidence to an exception that is about to propagate
    (W-17 G06): the primary failure is kept, and the normalizer at the
    boundary reports cleanup=failed with the redacted warning. Notes are
    for humans; this attribute is the result channel."""
    try:
        exc.kli_cleanup_failed = True
    except AttributeError:
        pass
    return exc


def cleanup_failed(exc):
    """True when an adapter marked this exception with a cleanup failure."""
    return bool(getattr(exc, "kli_cleanup_failed", False))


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
    checked: both report checked=False and never a pass. An identifier that
    cannot rotate at all (non-transferable prefix, or an accepted state with
    no next-key digests: the read-only equivalent of Kever.transferable,
    advisor W-17 Q5 #1125/#1139) is likewise not applicable, never a pass,
    and raises nothing here: the library refuses the rotation itself. A
    rotatable single controller with no stored key state is checked and
    does not match (INVALID_STATE at the caller)."""
    state = db.states.get(keys=pre)
    if state is None:
        return Integrity(False, False, False)
    hab = db.habs.get(keys=(pre,))
    if hab is not None and getattr(hab, "mid", None):
        return Integrity(False, False, False)
    committed = list(state.n)
    if not committed or not Prefixer(qb64=pre).transferable:
        return Integrity(False, False, False)          # cannot rotate: not applicable
    sit = ks.sits.get(keys=pre)
    if sit is None:
        return Integrity(digests_match=False, residue=False, checked=True)
    pubs = list(sit.nxt.pubs)
    match = len(pubs) == len(committed)
    if match:
        for pub, dig in zip(pubs, committed):
            if Diger(ser=pub.encode("utf-8"), code=Diger(qb64=dig).code).qb64 != dig:
                match = False
                break
    residue = ks.pubs.get(keys=riKey(pre, sit.nxt.ridx + 1)) is not None
    return Integrity(match, residue, True)
