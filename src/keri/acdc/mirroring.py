# -*- encoding: utf-8 -*-
"""
keri.acdc.mirroring module

Isolated observer mirror for original V2 ACDC bulk publications (W-101 O2,
wave 2O).

An authorized observer O keeps a verified local copy of one issuer's master
publication. One owner imports pages, on its own schedule or explicitly,
through ``ingestPage`` (or ``syncRound`` with an injected reader). Lookups
read an immutable ``MirrorView`` built by ``openView`` and can trigger no
outbound work: a view holds no store, client, signer, resolver, scheduler,
queue or callback.

The mirror's dedicated RegBaser is provisioned offline with the fixed named
tables and an empty opt-in ``bulkmirror.`` table. That table holds the same
immutable ``b:`` records as a publication (keri.acdc.bulkreading codec),
the cursor at ``tip`` and the last fully verified checkpoint at ``complete``.
It is the mirror's sole durable batch representation: nothing here calls
RegistryStore.acceptBatch or writes any other journal. Each page is
verified on disposable state rebuilt from the committed rows, then
committed in one write transaction that compares ``tip``, inserts without
overwrite, advances ``tip`` and writes ``complete`` only when the replay
ends exactly at the trusted pin.

The mirror's Baser must already hold the issuer's KEL, accepted through an
independent verified source. Missing history refuses without any network
work. Nothing here listens, fetches, signs or touches key material.
"""

import json
import math
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from types import MappingProxyType

import lmdb

from ..db.basing import Baser
from ..db.dbing import LMDBer
from ..kering import ValidationError
from . import bulkreading as br
from . import regeventing
from .regbasing import RegBaser

__all__ = ["MirrorError", "KelObservation", "Ingested", "MirrorView", "LookupResult", "REASONS",
           "STATUSES", "CAPTURE_AGE", "KEL_AGE", "MAX_LAG", "ingestPage", "openView", "lookup",
           "syncRound", "validatePrefix"]


# ---------------------------------------------------------------- frozen vocabulary

REASONS = br.REASONS | frozenset({
    "page-invalid",          # not a Page for this pin and cursor, or its claims are wrong
    "gap",                   # the page does not follow the committed tip
    "conflict",              # different bytes at a committed ordinal, or stored rows disagree
    "tip-invalid",           # the stored tip or complete marker is malformed
    "storage-full",          # the environment's map is full; the transaction was aborted
    "kel-duplicity",         # the issuer KEL has unresolved duplicity
    "view-invalid",          # not a MirrorView, or an invalid lookup argument
})

STATUSES = ("observed", "absentAtCheckpoint", "stale", "unknown", "conflict")
CAPTURE_AGE = 300            # seconds, maximum trusted capture age
KEL_AGE = 120                # seconds, maximum independent KEL observation age
MAX_LAG = 0                  # known batch lag tolerated before results are stale

TIP_KEY = b"tip"
COMPLETE_KEY = b"complete"
CURSOR_FIELDS = ("masterRipSaid", "tuid", "afterMasterSn", "afterSaid")
LEGACY_ILKS = frozenset({"vcp", "vrt", "iss", "rev", "bis", "brv"})


class MirrorError(ValidationError):
    """Refusal with one fixed reason code; the message is the code alone."""

    def __init__(self, reason):
        assert reason in REASONS
        super().__init__(reason)
        self.reason = reason


def _mirrored(call, *args, **kwa):
    """Run a bulkreading helper, translating its refusal into MirrorError."""
    try:
        return call(*args, **kwa)
    except br.BulkReadError as ex:
        raise MirrorError(ex.reason) from None


class _Meter(br._Meter):
    """The publication meter, refusing with MirrorError."""

    def check(self):
        _mirrored(br._Meter.check, self)

    def retain(self, size):
        _mirrored(br._Meter.retain, self, size)


# ---------------------------------------------------------------- the exact writable store

class _MirrorStore(RegBaser):
    """Private writable view over one provisioned mirror RegBaser.

    ``openExisting`` opens the exact existing environment
    ``headDirPath/keri/acdc/reg[/base]/name`` through
    ``LMDBer.reopen(exact="existing", readonly=False)``, then opens the fixed
    handles explicitly with ``create=False``. It requires ``bulkmirror.`` and
    refuses ``bulkpub.``; any other named table refuses. It never runs
    ``RegBaser.reopen`` and constructs no Suber, Regery or RegistryStore.
    One ingestion at a time per store.
    """

    def __init__(self, *, name, base="", headDirPath):
        super().__init__(name=name, base=base, headDirPath=headDirPath, reopen=False)
        self.handles = MappingProxyType({})
        self._lock = threading.Lock()
        self._busy = False

    def reopen(self, **kwa):
        """Refused: RegBaser.reopen would construct Subers that create handles."""
        raise MirrorError("store-invalid")

    def openExisting(self, readonly=False):
        """Open the exact existing environment, writable by default. readonly
        True (W-138, P8-CHO §O) serves admission's readonly probe: the same
        exact tables, and ingestPage and syncRound refuse the store."""
        if self.handles or self.opened or type(readonly) is not bool:
            raise MirrorError("store-invalid")
        try:
            LMDBer.reopen(self, readonly=readonly, exact="existing", headDirPath=self.headDirPath)
        except Exception:
            self._abort()
            raise MirrorError("store-invalid") from None
        try:
            with self.env.begin(write=False, buffers=True) as txn:
                names = set()
                with txn.cursor() as cursor:
                    for index, (key, _) in enumerate(cursor):
                        if index >= self.MaxNamedDBs:
                            raise MirrorError("store-handles")
                        key = bytes(key)
                        if key in br.METADATA_KEYS:
                            continue
                        try:
                            names.add(key.decode("ascii"))
                        except UnicodeDecodeError:
                            raise MirrorError("store-handles") from None
            if br.PUBLICATION_TABLE in names or br.MIRROR_TABLE not in names:
                raise MirrorError("store-role")
            if names != set(br.STORE_TABLES) | {br.MIRROR_TABLE}:
                raise MirrorError("store-handles")
            handles = {}
            for name in br.STORE_TABLES + (br.MIRROR_TABLE,):
                handles[name] = self.env.open_db(name.encode("ascii"), create=False)
            with self.env.begin(write=False) as txn:
                for handle in handles.values():
                    if any(handle.flags(txn).values()):
                        raise MirrorError("store-handles")
            self.handles = MappingProxyType(handles)
        except lmdb.Error:
            self._abort()
            raise MirrorError("store-handles") from None
        except BaseException:
            self._abort()
            raise
        return self

    def _abort(self):
        env = self.env
        try:
            self.close()
        except Exception:
            pass
        finally:
            if env is not None:
                try:
                    env.close()
                except Exception:
                    pass
            self.handles = MappingProxyType({})
            self.env = None
            self.opened = False

    def close(self, clear=False):
        """Close the environment. An exact store never clears its directory,
        whatever ``clear`` says; a close that raises still releases the
        environment before the error surfaces."""
        self.handles = MappingProxyType({})
        env = self.env
        try:
            return super().close(clear=False)
        except Exception:
            if env is not None:
                try:
                    env.close()
                except Exception:
                    pass
            self.env = None
            self.opened = False
            raise


# ---------------------------------------------------------------- tuple metadata

def _compact(values):
    return json.dumps(values, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _encodeCursor(cursor):
    return _compact([getattr(cursor, name) for name in CURSOR_FIELDS])


def _decodeCursor(raw):
    try:
        values = json.loads(bytes(raw).decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise MirrorError("tip-invalid") from None
    if type(values) is not list or len(values) != len(CURSOR_FIELDS):
        raise MirrorError("tip-invalid")
    cursor = br.Cursor(*values)
    if _encodeCursor(cursor) != bytes(raw):
        raise MirrorError("tip-invalid")
    return cursor


def _cursor(cursor, checkpoint):
    """A well-formed cursor on this pin's master and tree, or cursor-invalid."""
    if (type(cursor) is not br.Cursor or cursor.masterRipSaid != checkpoint.masterRipSaid
            or cursor.tuid != checkpoint.tuid or not br._isNat(cursor.afterMasterSn)
            or not br._qb64(cursor.afterSaid)):
        raise MirrorError("cursor-invalid")
    return cursor


def _epoch(utc):
    return datetime.fromisoformat(utc).timestamp()


# ---------------------------------------------------------------- issuer KEL

def _duplicity(db, issuer):
    """True when the Baser holds duplicitous (dels.) or likely duplicitous
    (ldes.) events for issuer: unresolved conflicts in its KEL."""
    for table in (db.dels, db.ldes):
        for _ in table.getTopItemIter(keys=(issuer, "")):
            return True
    return False


def _checkKel(db, checkpoint, budget):
    """The accepted issuer KEL through kelSn: complete, bounded, at kelSaid,
    free of unresolved duplicity. Missing history refuses; nothing is fetched."""
    _mirrored(br._checkKel, db, checkpoint, budget)
    if _duplicity(db, checkpoint.issuer):
        raise MirrorError("kel-duplicity")


# ---------------------------------------------------------------- rebuild

@dataclass
class _Rebuilt:
    """Disposable replay of the committed rows: never shared, never exposed."""
    state: object = None                # regeventing.SitBatchState or None
    rows: dict = None                   # sn -> record bytes
    saids: dict = None                  # sn -> master update SAID
    roots: dict = None                  # sn -> cumulative root after sn
    index: dict = None                  # (registry, sn) -> (child event SAID, master sn)
    leaves: int = 0
    db: object = None                   # the borrowed Baser the replay reads


def _readMirror(store, budget, meter):
    """Every bulkmirror. row, bounded: (tip, complete, rows)."""
    tip = complete = None
    rows, total = {}, 0
    reader = _Meter(budget, budget.read_seconds)
    with store.env.begin(write=False, buffers=True) as txn:
        with txn.cursor(db=store.handles[br.MIRROR_TABLE]) as cursor:
            for key, value in cursor:
                meter.check()
                reader.check()
                total += len(key) + len(value)
                if total > budget.table_bytes or len(value) > budget.page_bytes:
                    raise MirrorError("over-budget")
                key = bytes(key)
                if key == TIP_KEY:
                    tip = bytes(value)
                elif key == COMPLETE_KEY:
                    complete = bytes(value)
                elif br._RECORD_KEY.fullmatch(key):
                    sn = int(key[2:], 16)
                    if sn < 1:
                        raise MirrorError("record-invalid")
                    if len(rows) >= budget.updates:
                        raise MirrorError("over-budget")
                    meter.retain(len(value))
                    rows[sn] = bytes(value)
                else:
                    raise MirrorError("conflict")
    return tip, complete, rows


def _replay(batch, rebuilt, issuer, master, budget):
    """Verify one batch on the disposable state and extend the indices."""
    sn = len(rebuilt.saids)
    if (batch.rip.said != master or batch.rip.sad.get("i") != issuer
            or batch.event.sn != sn or batch.event.sad.get("rd") != master):
        raise MirrorError("record-mismatch")
    _mirrored(br._signatures, batch.stream, budget)
    try:
        rebuilt.state = regeventing.ingestSitBatch(batch, db=rebuilt.db, previous=rebuilt.state)
    except Exception:
        raise MirrorError("batch-invalid") from None
    rebuilt.leaves += len(batch.children)
    if rebuilt.leaves > budget.leaves or len(rebuilt.state.registries) > budget.registries:
        raise MirrorError("over-budget")
    for child in batch.children:
        rebuilt.index[(child.sad.get("rd") or child.said, child.sn)] = (child.said, sn)
    rebuilt.saids[sn] = batch.event.said
    rebuilt.roots[sn] = rebuilt.state.mainRoot


def _anchors(batch, db, checkpoint):
    """Both master anchors lie on the accepted KEL at or before kelSn."""
    try:
        couples = (regeventing.vetAnchor(batch.rip, db=db, issuer=checkpoint.issuer),
                   regeventing.vetAnchor(batch.event, db=db, issuer=checkpoint.issuer))
    except Exception:
        raise MirrorError("batch-invalid") from None
    if any(couple[0] > checkpoint.kelSn for couple in couples):
        raise MirrorError("anchor-beyond-kel")


def _rebuild(store, db, checkpoint, budget, meter):
    """Replay committed rows from one on fresh state and check tip/complete.

    Returns (rebuilt, tip, complete) where tip is a Cursor or None and
    complete a Checkpoint or None. Rows must be exactly 1..tip.afterMasterSn,
    the tip must name the last row, and complete must be a prefix of the
    rows whose frontier the replay reproduces.
    """
    rawTip, rawComplete, rows = _readMirror(store, budget, meter)
    tip = _decodeCursor(rawTip) if rawTip is not None else None
    complete = _mirrored(br.decodeCheckpoint, rawComplete) if rawComplete is not None else None
    height = tip.afterMasterSn if tip is not None else 0
    if tip is not None:
        _cursor(tip, checkpoint)
    if sorted(rows) != list(range(1, height + 1)):
        raise MirrorError("conflict")
    if complete is not None and (complete.issuer != checkpoint.issuer
                                 or complete.masterRipSaid != checkpoint.masterRipSaid
                                 or complete.tuid != checkpoint.tuid
                                 or complete.lastMasterSn > height):
        raise MirrorError("conflict")
    rebuilt = _Rebuilt(rows=rows, saids={0: checkpoint.masterRipSaid}, roots={}, index={}, db=db)
    for sn in range(1, height + 1):
        meter.check()
        batch = _mirrored(br.decodeRecord, rows[sn], budget)
        _replay(batch, rebuilt, checkpoint.issuer, checkpoint.masterRipSaid, budget)
    if tip is not None and tip.afterSaid != rebuilt.saids[height]:
        raise MirrorError("conflict")
    if complete is not None and (
            rebuilt.saids[complete.lastMasterSn] != complete.lastUpdateSaid
            or rebuilt.roots[complete.lastMasterSn] != complete.mainRoot):
        raise MirrorError("conflict")
    return rebuilt, tip, complete


# ---------------------------------------------------------------- ingestion

@dataclass(frozen=True)
class Ingested:
    """Outcome of one ingestPage: the committed tip, whether this call changed
    anything, and whether the trusted pin is now complete."""
    cursor: object
    changed: bool
    complete: bool


def _stage(txn, store, expected, key, raw, tip, complete):
    """All puts of one page inside the caller's write transaction."""
    table = store.handles[br.MIRROR_TABLE]
    current = txn.get(TIP_KEY, db=table)
    if (None if current is None else bytes(current)) != expected:
        raise MirrorError("conflict")                   # the tip moved under us
    if key is not None and not txn.put(key, raw, db=table, overwrite=False):
        if bytes(txn.get(key, db=table)) != raw:
            raise MirrorError("conflict")
    if tip is not None:
        txn.put(TIP_KEY, tip, db=table)
    if complete is not None:
        txn.put(COMPLETE_KEY, complete, db=table)


def _commit(store, expected, key, raw, tip, complete):
    """Commit one page atomically; a full map aborts the whole transaction."""
    try:
        with store.env.begin(write=True) as txn:
            _stage(txn, store, expected, key, raw, tip, complete)
    except lmdb.MapFullError:
        raise MirrorError("storage-full") from None
    except lmdb.Error:
        # An uncertain commit: the caller must reopen and verify before trusting the store
        raise MirrorError("store-invalid") from None


def ingestPage(*, baser, db, checkpoint, cursor, page, budget):
    """Verify one publication page and commit it to the mirror.

    Parameters:
        baser (_MirrorStore): opened with ``openExisting``. Borrowed.
        db (Baser): the mirror's Baser holding the issuer KEL accepted
            through an independent verified source. Borrowed, only read.
        checkpoint (Checkpoint): the operator's trusted pin. The page must
            carry the same pin; the pin is never taken from the page.
        cursor (Cursor): the cursor the page was requested for.
        page (Page): the publication page, as bulkreading.page returns it.
        budget (Budget | None): limits and clocks; None means LIMITS.

    The page is accepted only at the committed tip (exact redelivery of a
    committed page is a no-op). Its batch is re-encoded from the original
    bytes, re-parsed, replayed after the committed rows on disposable state
    and checked against the issuer KEL through kelSn. One write transaction
    then compares the tip, inserts the record without overwrite, advances
    the tip and records ``complete`` only when the replay ends exactly at the
    pin. A refusal changes nothing durable.

    Returns:
        Ingested

    Raises:
        MirrorError: with one fixed reason code.
    """
    budget = _mirrored(br._budget, budget)
    meter = _Meter(budget, budget.page_seconds)
    if type(baser) is not _MirrorStore or not baser.opened or not baser.handles or baser.readonly:
        raise MirrorError("store-invalid")
    if not isinstance(db, Baser) or not db.opened:
        raise MirrorError("store-invalid")
    checkpoint = _mirrored(br._checkpoint, checkpoint)
    if _epoch(checkpoint.capturedUtc) > budget.clock():
        raise MirrorError("checkpoint-invalid")
    if checkpoint.lastMasterSn > budget.updates:
        raise MirrorError("over-budget")
    cursor = _cursor(cursor, checkpoint)
    if (type(page) is not br.Page or page.checkpoint != checkpoint or page.priorCursor != cursor
            or type(page.done) is not bool):
        raise MirrorError("page-invalid")
    with baser._lock:
        if baser._busy:
            raise MirrorError("busy")
        baser._busy = True
    try:
        meter.check()
        _checkKel(db, checkpoint, budget)
        rebuilt, tip, complete = _rebuild(baser, db, checkpoint, budget, meter)
        height = tip.afterMasterSn if tip is not None else 0      # never below complete
        if checkpoint.lastMasterSn < height:
            raise MirrorError("checkpoint-rollback")
        if (complete is not None and complete != checkpoint
                and checkpoint.lastMasterSn == complete.lastMasterSn):
            raise MirrorError("checkpoint-substituted")
        current = tip if tip is not None else br.startCursor(checkpoint)
        expected = _encodeCursor(tip) if tip is not None else None

        if page.batch is None:
            # The terminal page: only at the exact pinned frontier
            if (cursor != current or height != checkpoint.lastMasterSn or page.done is not True
                    or page.nextCursor != cursor):
                raise MirrorError("page-invalid")
            if (rebuilt.saids[height] != checkpoint.lastUpdateSaid
                    or rebuilt.roots[height] != checkpoint.mainRoot
                    or rebuilt.state.tuid != checkpoint.tuid):
                raise MirrorError("checkpoint-mismatch")
            if complete == checkpoint:
                return Ingested(cursor=current, changed=False, complete=True)
            meter.check()
            _checkKel(db, checkpoint, budget)
            _commit(baser, expected, None, None, None, br.encodeCheckpoint(checkpoint))
            return Ingested(cursor=current, changed=True, complete=True)

        if type(page.batch) is not br.PublishedBatch:
            raise MirrorError("page-invalid")
        sn = cursor.afterMasterSn + 1
        raw = _mirrored(br.encodeRecord, page.batch)
        if cursor.afterMasterSn < height:
            # Redelivery of a committed page: idempotent only for the same bytes
            if cursor.afterSaid != rebuilt.saids[cursor.afterMasterSn]:
                raise MirrorError("gap")
            if rebuilt.rows[sn] != raw:
                raise MirrorError("conflict")
            if (page.nextCursor != br.Cursor(checkpoint.masterRipSaid, checkpoint.tuid, sn, rebuilt.saids[sn])
                    or page.done is not (sn == checkpoint.lastMasterSn)):
                raise MirrorError("page-invalid")
            return Ingested(cursor=current, changed=False, complete=complete == checkpoint)
        if cursor != current:
            raise MirrorError("gap")
        if sn > checkpoint.lastMasterSn:
            raise MirrorError("record-extra")
        batch = _mirrored(br.decodeRecord, raw, budget)   # fresh, detached, V2 rip/bup only
        meter.check()
        _replay(batch, rebuilt, checkpoint.issuer, checkpoint.masterRipSaid, budget)
        _anchors(batch, db, checkpoint)
        nextCursor = br.Cursor(checkpoint.masterRipSaid, checkpoint.tuid, sn, batch.event.said)
        final = sn == checkpoint.lastMasterSn
        if final and (batch.event.said != checkpoint.lastUpdateSaid
                      or rebuilt.roots[sn] != checkpoint.mainRoot
                      or rebuilt.state.tuid != checkpoint.tuid):
            raise MirrorError("checkpoint-mismatch")
        if page.nextCursor != nextCursor or page.done is not final:
            raise MirrorError("page-invalid")
        # Recheck the retained KEL identity and anchor evidence right before publication
        meter.check()
        _checkKel(db, checkpoint, budget)
        _anchors(batch, db, checkpoint)
        _commit(baser, expected, br.recordKey(sn), raw, _encodeCursor(nextCursor),
                br.encodeCheckpoint(checkpoint) if final else None)
        return Ingested(cursor=nextCursor, changed=True, complete=final)
    finally:
        with baser._lock:
            baser._busy = False


def syncRound(*, baser, db, checkpoint, fetch, budget):
    """One bounded import round from an injected publication reader.

    ``fetch(cursor)`` returns the Page for that cursor. The round starts at
    the committed tip, never at anything a lookup produced, requests at most
    the pages the pin still needs plus the terminal page, and stops at the
    first refusal or once the pin is complete. The reader is never called
    before the issuer KEL is checked and every committed row is replayed
    and tip and complete are proven: a store that fails that proof refuses
    with zero reader calls.

    Returns:
        Ingested: the last outcome.
    """
    checkpoint = _mirrored(br._checkpoint, checkpoint)
    if not callable(fetch):
        raise MirrorError("page-invalid")
    budget = _mirrored(br._budget, budget)
    meter = _Meter(budget, budget.rebuild_seconds)
    if type(baser) is not _MirrorStore or not baser.opened or not baser.handles or baser.readonly:
        raise MirrorError("store-invalid")
    if not isinstance(db, Baser) or not db.opened:
        raise MirrorError("store-invalid")
    _checkKel(db, checkpoint, budget)
    _, tip, complete = _rebuild(baser, db, checkpoint, budget, meter)
    cursor = tip if tip is not None else br.startCursor(checkpoint)
    result = Ingested(cursor=cursor, changed=False, complete=complete == checkpoint)
    for _ in range(checkpoint.lastMasterSn - cursor.afterMasterSn + 1):
        if result.complete:
            break
        meter.check()
        result = ingestPage(baser=baser, db=db, checkpoint=checkpoint, cursor=result.cursor,
                            page=fetch(result.cursor), budget=budget)
    return result


def validatePrefix(*, baser, db, checkpoint, budget=None):
    """The pre-fetch proof of syncRound, alone (W-138, P8-CHO §O.1): the
    issuer KEL is checked through the pin and every committed row is replayed
    from one, proving tip and complete. Nothing is fetched or written; a
    readonly store is accepted.

    Returns:
        tuple: (tip, complete), each None for an empty mirror.

    Raises:
        MirrorError: the same reasons syncRound raises before its first fetch.
    """
    checkpoint = _mirrored(br._checkpoint, checkpoint)
    budget = _mirrored(br._budget, budget)
    meter = _Meter(budget, budget.rebuild_seconds)
    if type(baser) is not _MirrorStore or not baser.opened or not baser.handles:
        raise MirrorError("store-invalid")
    if not isinstance(db, Baser) or not db.opened:
        raise MirrorError("store-invalid")
    _checkKel(db, checkpoint, budget)
    _, tip, complete = _rebuild(baser, db, checkpoint, budget, meter)
    return tip, complete


# ---------------------------------------------------------------- the read view

@dataclass(frozen=True)
class KelObservation:
    """A previously captured independent observation of the issuer KEL:
    issuer, sequence number, event SAID and UTC observation time."""
    issuer: str
    sn: int
    said: str
    observedUtc: str


@dataclass(frozen=True)
class MirrorView:
    """Immutable read view of the last complete checkpoint.

    It holds only detached values: no store, Baser, client, signer, resolver,
    scheduler, queue or callback. ``fault`` is None, "unknown" or "conflict".
    ``kel`` is None (no usable evidence), "current", "newer" (a verified KEL
    tip past the pin), "unverified" or "conflict".
    """
    trusted: object                 # the latest trusted pin
    complete: object                # Checkpoint or None
    verifiedThrough: object         # (sn, said) or None
    index: object                   # MappingProxyType {(registry, sn): said}
    fault: object
    kel: object
    kelThrough: object              # (sn, said) or None
    observedAt: object              # UTC epoch seconds of the observation, or None


def _kelEvidence(db, checkpoint, observation):
    """Judge the observation against the locally accepted KEL."""
    if observation is None:
        return None, None, None
    o = observation
    if (type(o) is not KelObservation or o.issuer != checkpoint.issuer or not br._isNat(o.sn)
            or not br._qb64(o.said) or not br._utc(o.observedUtc)):
        raise MirrorError("view-invalid")
    when = _epoch(o.observedUtc)
    kever = br._kever(db, checkpoint.issuer)
    if kever is None or o.sn < checkpoint.kelSn:
        return "unverified", None, when                 # does not cover the pinned anchor position
    if o.sn > kever.sn:
        return "unverified", None, when                 # reported tip not yet verifiable here
    dig = db.kels.getLast(keys=checkpoint.issuer, on=o.sn)
    event = None if dig is None else db.evts.get(keys=(checkpoint.issuer, dig))
    if event is None:
        return "unverified", None, when
    if event.said != o.said:
        return "conflict", None, when
    status = "newer" if (o.sn > checkpoint.kelSn or kever.sn > checkpoint.kelSn) else "current"
    return status, (o.sn, o.said), when


def openView(*, baser, db, checkpoint, observation, budget=None):
    """Rebuild the last complete checkpoint into an immutable MirrorView.

    Replays every committed row from one on fresh state (so contradictions
    in an incomplete extension are found too) but exposes only children
    committed at or below ``complete``. Stored data that is
    missing or contradicts itself does not raise: the view carries the
    fault, so every lookup answers unknown or conflict.

    Parameters:
        baser (_MirrorStore): opened mirror store. Borrowed, only read here.
        db (Baser): the mirror's Baser with the issuer KEL. Borrowed.
        checkpoint (Checkpoint): the latest trusted pin, used for lag.
        observation (KelObservation | None): independent KEL currency
            evidence; None means none is available.
        budget (Budget | None): limits and clocks.
    """
    budget = _mirrored(br._budget, budget)
    meter = _Meter(budget, budget.rebuild_seconds)
    if type(baser) is not _MirrorStore or not baser.opened or not baser.handles:
        raise MirrorError("store-invalid")
    if not isinstance(db, Baser) or not db.opened:
        raise MirrorError("store-invalid")
    checkpoint = _mirrored(br._checkpoint, checkpoint)
    kel, kelThrough, observedAt = _kelEvidence(db, checkpoint, observation)
    empty = MappingProxyType({})
    try:
        _checkKel(db, checkpoint, budget)
        rebuilt, _, complete = _rebuild(baser, db, checkpoint, budget, meter)
    except MirrorError as ex:
        fault = "unknown" if ex.reason in ("kel-missing", "cancelled", "over-budget", "busy") else "conflict"
        return MirrorView(trusted=checkpoint, complete=None, verifiedThrough=None, index=empty,
                          fault=fault, kel=kel, kelThrough=kelThrough, observedAt=observedAt)
    if complete is None:
        return MirrorView(trusted=checkpoint, complete=None, verifiedThrough=None, index=empty,
                          fault="unknown", kel=kel, kelThrough=kelThrough, observedAt=observedAt)
    if complete.lastMasterSn > checkpoint.lastMasterSn or (
            complete.lastMasterSn == checkpoint.lastMasterSn and complete != checkpoint):
        fault = "conflict"                               # the trusted pin disagrees with what was verified
    else:
        fault = None
    head = complete.lastMasterSn                         # never expose an incomplete extension
    index = {key: said for key, (said, master) in rebuilt.index.items() if master <= head}
    return MirrorView(trusted=checkpoint, complete=complete,
                      verifiedThrough=(head, rebuilt.saids[head]),
                      index=MappingProxyType(index), fault=fault, kel=kel,
                      kelThrough=kelThrough, observedAt=observedAt)


# ---------------------------------------------------------------- lookup

@dataclass(frozen=True)
class LookupResult:
    """(status, checkpoint, verifiedThrough, kelThrough, ageSeconds,
    lagBatches, eventSaid). Unknown values are None; eventSaid only for
    observed."""
    status: str
    checkpoint: object
    verifiedThrough: object
    kelThrough: object
    ageSeconds: object
    lagBatches: object
    eventSaid: object


def _now(now):
    """UTC epoch seconds from an aware datetime, or None when unreliable."""
    if type(now) is not datetime or now.utcoffset() is None:
        return None
    value = now.astimezone(timezone.utc).timestamp()
    return value if math.isfinite(value) else None


def lookup(*, view, registry, sn, now):
    """Answer from the immutable view only: no I/O, no outbound work.

    Conflict takes priority, then unknown (no complete checkpoint, faulted
    rebuild, missing or unverifiable KEL evidence, unreliable clock), then
    stale (known lag, capture older than CAPTURE_AGE, KEL observation older
    than KEL_AGE, a verified KEL tip past the pin). Only then observed (with
    the child event SAID) or absentAtCheckpoint, which describes only the
    complete checkpoint.
    """
    if type(view) is not MirrorView:
        raise MirrorError("view-invalid")
    if not br._qb64(registry) or not br._isNat(sn):
        raise MirrorError("view-invalid")
    complete = view.complete
    through = view.verifiedThrough
    lag = None if complete is None else view.trusted.lastMasterSn - complete.lastMasterSn
    clock = _now(now)
    age = None
    if clock is not None and complete is not None:
        elapsed = clock - _epoch(complete.capturedUtc)
        age = math.floor(elapsed) if elapsed >= 0 else None

    def result(status, said=None):
        return LookupResult(status=status, checkpoint=complete, verifiedThrough=through,
                            kelThrough=view.kelThrough, ageSeconds=age, lagBatches=lag,
                            eventSaid=said)

    if view.fault == "conflict" or view.kel == "conflict":
        return result("conflict")
    if (view.fault is not None or complete is None or view.kel in (None, "unverified")
            or clock is None or age is None or clock < view.observedAt):
        return result("unknown")
    if (lag > MAX_LAG or age > CAPTURE_AGE or math.floor(clock - view.observedAt) > KEL_AGE
            or view.kel == "newer"):
        return result("stale")
    said = view.index.get((registry, sn))
    if said is not None:
        return result("observed", said)
    return result("absentAtCheckpoint")
