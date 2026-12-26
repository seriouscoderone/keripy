# -*- encoding: utf-8 -*-
"""
keri.acdc.bulkreading module

Offline reader for original V2 ACDC bulk publications (W-101 R1b, wave 1R).

A publication service P serves complete finalized master batches that an
issuer I produced earlier. P never holds I's keys or opens I's stores. An
operator provisions P's dedicated RegBaser offline with:

- the accepted registry rows for the published prefix (``evts.``,
  ``ancs.``, ``tels.``, ``heds.``, ``maes.``, ``ooes.``, ``sits.``,
  ``regs.``);
- the opt-in ``bulkpub.`` table, holding one immutable record per master
  update under ``b:`` plus 16 lowercase hex digits of the master sequence
  number, starting at one, and the pinned checkpoint under ``head``.

P's Baser holds the independently verified issuer and observer KELs and a
``bulkpolicy.`` grant written at provisioning.

This module opens that RegBaser read-only through the exact-target path,
opening each named handle explicitly with ``create=False`` and constructing
no Regery, RegistryStore or Suber. ``openPublication`` replays every retained
record against the local issuer KEL, the local accepted history and the
operator's pinned checkpoint before anything is served. ``page`` returns one
complete batch per call under a private one-use grant from the isolated
``FixtureAuthority``.

Nothing here listens, signs, fetches, writes or touches key material. No
transport, URL, route, role token or CLI is assigned. Hosting stays gated.
"""

import json
import os
import re
import stat
import struct
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from types import MappingProxyType

import lmdb

from ..core import Diger, Noncer, Number, Parser, Prefixer, SerderACDC
from ..db.basing import Baser
from ..db.dbing import LMDBer
from ..kering import Ilks, ValidationError, Vrsn_2_0
from . import regeventing
from .regbasing import RegBaser
from .registraring import PublishedBatch

__all__ = ["BulkReadError", "Budget", "Checkpoint", "Cursor", "FixtureAuthority", "Page",
           "Publication", "LIMITS", "REASONS", "decodeCheckpoint",
           "decodeRecord", "encodeCheckpoint", "encodeRecord", "openPublication", "page",
           "recordKey", "startCursor"]


# ---------------------------------------------------------------- frozen vocabulary

REASONS = frozenset({
    "store-invalid",          # not an opened _PublicationStore or Baser, or wrong type
    "store-handles",          # a fixed handle is missing, unexpected or has other flags
    "store-role",             # bulkpub. absent, or bulkmirror. present
    "policy-absent",          # no bulkpolicy. grant in the service Baser
    "policy-invalid",         # the grant is not the closed v=1 JSON object
    "policy-mismatch",        # the grant does not bind this root, identity or pin
    "config-invalid",         # the service configuration is not exactly {}
    "checkpoint-invalid",     # malformed checkpoint
    "checkpoint-rollback",    # the pin is older than the retained head
    "checkpoint-substituted", # same height as the retained head, different content
    "checkpoint-ahead",       # the pin extends past the retained head
    "checkpoint-mismatch",    # replay does not end at the pinned frontier
    "kel-missing",            # the issuer KEL or a peer KEL is not in the Baser
    "kel-mismatch",           # the pinned KEL position is not the accepted event
    "anchor-beyond-kel",      # a master anchor lies after the pinned KEL position
    "record-missing",         # a retained record or the head is absent
    "record-extra",           # an unexpected key or a record past the pin
    "record-invalid",         # a record fails the codec
    "record-mismatch",        # a record differs from the local accepted history
    "batch-invalid",          # a record fails ingestSitBatch verification
    "unsupported",            # not a V2 ACDC rip or bup (legacy vcp and the like)
    "cursor-invalid",         # malformed cursor, or not on the retained prefix
    "unauthorized",           # no valid one-use grant for this exact request
    "busy",                   # read limit reached, or this peer already reading
    "over-budget",            # a size, count, memory or time limit was exceeded
    "cancelled",              # the budget's cancel check returned true
    "closed",                 # the publication was closed
})

# Packet bounds (P7-R1-O2-L1 "Publication and mirror budgets"). A Budget may lower
# any of them, never raise.
LIMITS = MappingProxyType(dict(
    updates=128, registries=512, leaves=2048, peers=8,                 # per root
    children=16, event_bytes=16 * 1024, stream_bytes=64 * 1024,        # per page
    page_bytes=384 * 1024,
    kel_events=512, kel_event_bytes=16 * 1024, signatures=8,           # evidence
    witnesses=8, nesting=32,
    table_bytes=64 << 20, memory_bytes=128 << 20,                      # storage and RAM
    reads=4,                                                           # work
    page_seconds=5.0, rebuild_seconds=120.0, read_seconds=1.0,         # time
    policy_bytes=16 * 1024,
))

STORE_TABLES = ("evts.", "ancs.", "tels.", "heds.", "maes.", "ooes.", "sits.", "regs.")
PUBLICATION_TABLE = "bulkpub."
MIRROR_TABLE = "bulkmirror."
POLICY_TABLE = b"bulkpolicy."
POLICY_KEY = b"binding"
HEAD_KEY = b"head"
RECORD_PREFIX = b"b:"
RECORD_VERSION = 1
METADATA_KEYS = frozenset({b"__version__"})
POLICY_FIELDS = ("v", "role", "root", "root_dev", "root_ino", "name", "base", "alias", "aid",
                 "epoch", "issuer", "master", "peers", "checkpoint")
CHECKPOINT_FIELDS = ("issuer", "masterRipSaid", "tuid", "lastMasterSn", "lastUpdateSaid",
                     "mainRoot", "kelSn", "kelSaid", "capturedUtc")

_RECORD_KEY = re.compile(rb"b:[0-9a-f]{16}")
_EPOCH = re.compile(r"[0-9a-f]{32}")
_U32 = struct.Struct(">I")


class BulkReadError(ValidationError):
    """Refusal with one fixed reason code. The message is the code alone, so it
    never carries an identifier, path, key or payload."""

    def __init__(self, reason):
        assert reason in REASONS
        super().__init__(reason)
        self.reason = reason


# ---------------------------------------------------------------- budget

@dataclass(frozen=True)
class Budget:
    """Limits (each at most LIMITS), clocks and an optional cancel check.

    ``clock`` gives UTC epoch seconds for grant expiry; ``monotonic`` drives the
    page and rebuild deadlines. ``cancelled`` is checked before each record,
    each expensive step and each output unit.
    """
    clock: object = time.time
    monotonic: object = time.monotonic
    cancelled: object = None
    updates: int = LIMITS["updates"]
    registries: int = LIMITS["registries"]
    leaves: int = LIMITS["leaves"]
    peers: int = LIMITS["peers"]
    children: int = LIMITS["children"]
    event_bytes: int = LIMITS["event_bytes"]
    stream_bytes: int = LIMITS["stream_bytes"]
    page_bytes: int = LIMITS["page_bytes"]
    kel_events: int = LIMITS["kel_events"]
    kel_event_bytes: int = LIMITS["kel_event_bytes"]
    signatures: int = LIMITS["signatures"]
    witnesses: int = LIMITS["witnesses"]
    nesting: int = LIMITS["nesting"]
    table_bytes: int = LIMITS["table_bytes"]
    memory_bytes: int = LIMITS["memory_bytes"]
    reads: int = LIMITS["reads"]
    page_seconds: float = LIMITS["page_seconds"]
    rebuild_seconds: float = LIMITS["rebuild_seconds"]
    read_seconds: float = LIMITS["read_seconds"]
    policy_bytes: int = LIMITS["policy_bytes"]


def _budget(budget):
    budget = Budget() if budget is None else budget
    if type(budget) is not Budget:
        raise BulkReadError("over-budget")
    if not callable(budget.clock) or not callable(budget.monotonic):
        raise BulkReadError("over-budget")
    if budget.cancelled is not None and not callable(budget.cancelled):
        raise BulkReadError("over-budget")
    for name, cap in LIMITS.items():
        value = getattr(budget, name)
        kinds = (int, float) if name.endswith("_seconds") else (int,)
        if type(value) not in kinds or not 0 < value <= cap:
            raise BulkReadError("over-budget")
    return budget


class _Meter:
    """Deadline, cancellation and retained-memory accounting for one call."""

    def __init__(self, budget, seconds):
        self.budget = budget
        self.deadline = budget.monotonic() + seconds
        self.memory = 0

    def check(self):
        if self.budget.cancelled is not None and self.budget.cancelled():
            raise BulkReadError("cancelled")
        if self.budget.monotonic() > self.deadline:
            raise BulkReadError("over-budget")

    def retain(self, size):
        self.memory += size
        if self.memory > self.budget.memory_bytes:
            raise BulkReadError("over-budget")


# ---------------------------------------------------------------- checkpoint and cursor

def _isNat(value):
    return type(value) is int and value >= 0


def _qb64(value, klas=Diger):
    """True when value is a str that round-trips as klas qb64."""
    if type(value) is not str or not 0 < len(value) <= 256:
        return False
    try:
        return klas(qb64=value).qb64 == value
    except Exception:
        return False


def _utc(value):
    """True for an ISO 8601 UTC timestamp, as keripy's helping.nowIso8601 writes it."""
    if type(value) is not str or len(value) > 40:
        return False
    try:
        when = datetime.fromisoformat(value)
    except ValueError:
        return False
    return when.utcoffset() == timedelta(0) and when.isoformat(timespec="microseconds") == value


@dataclass(frozen=True)
class Checkpoint:
    """Operator-pinned publication frontier, exactly the packet's nine fields.

    ``kelSn`` and ``kelSaid`` name an independently verified issuer KEL event
    covering every master anchor. Pin it through a trusted offline channel;
    never take it from a page.
    """
    issuer: str
    masterRipSaid: str
    tuid: str
    lastMasterSn: int
    lastUpdateSaid: str
    mainRoot: str
    kelSn: int
    kelSaid: str
    capturedUtc: str


def _checkpoint(checkpoint):
    if type(checkpoint) is not Checkpoint:
        raise BulkReadError("checkpoint-invalid")
    c = checkpoint
    if not (_qb64(c.issuer, Prefixer) and _qb64(c.masterRipSaid) and _qb64(c.tuid, Noncer)
            and _qb64(c.lastUpdateSaid) and _qb64(c.mainRoot) and _qb64(c.kelSaid)):
        raise BulkReadError("checkpoint-invalid")
    if not (_isNat(c.lastMasterSn) and c.lastMasterSn >= 1 and _isNat(c.kelSn) and _utc(c.capturedUtc)):
        raise BulkReadError("checkpoint-invalid")
    return c


def encodeCheckpoint(checkpoint):
    """Compact UTF-8 JSON array of the checkpoint fields in their stated order."""
    c = _checkpoint(checkpoint)
    return json.dumps([getattr(c, name) for name in CHECKPOINT_FIELDS], separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def decodeCheckpoint(raw):
    """Parse encodeCheckpoint output; anything else is checkpoint-invalid."""
    try:
        values = json.loads(bytes(raw).decode("utf-8"))
    except (UnicodeDecodeError, ValueError, TypeError):
        raise BulkReadError("checkpoint-invalid") from None
    if type(values) is not list or len(values) != len(CHECKPOINT_FIELDS):
        raise BulkReadError("checkpoint-invalid")
    checkpoint = Checkpoint(*values)
    if encodeCheckpoint(checkpoint) != bytes(raw):
        raise BulkReadError("checkpoint-invalid")
    return checkpoint


@dataclass(frozen=True)
class Cursor:
    """Position after the last delivered master update. No client-selected child."""
    masterRipSaid: str
    tuid: str
    afterMasterSn: int
    afterSaid: str


def startCursor(checkpoint):
    """The first cursor: (masterRipSaid, tuid, 0, masterRipSaid)."""
    c = _checkpoint(checkpoint)
    return Cursor(c.masterRipSaid, c.tuid, 0, c.masterRipSaid)


@dataclass(frozen=True)
class Page:
    """One page: (checkpoint, priorCursor, batch, nextCursor, done).

    ``batch`` is a PublishedBatch of freshly parsed, detached copies, or None
    only at the exact terminal cursor.
    """
    checkpoint: Checkpoint
    priorCursor: Cursor
    batch: object
    nextCursor: Cursor
    done: bool


# ---------------------------------------------------------------- record codec

def recordKey(sn):
    """The bulkpub. key for master sequence number sn (from one)."""
    if not _isNat(sn) or sn < 1 or sn >= 1 << 64:
        raise BulkReadError("record-invalid")
    return RECORD_PREFIX + b"%016x" % sn


def encodeRecord(batch):
    """Version byte 1, BE u32 child count, then a BE u32 length and the exact
    bytes of rip.raw, event.raw, each child.raw and stream, in that order."""
    if type(batch) is not PublishedBatch or not isinstance(batch.children, tuple):
        raise BulkReadError("record-invalid")
    parts = [batch.rip.raw, batch.event.raw, *(child.raw for child in batch.children), batch.stream]
    out = bytearray([RECORD_VERSION])
    out += _U32.pack(len(batch.children))
    for part in parts:
        part = bytes(part)
        out += _U32.pack(len(part))
        out += part
    return bytes(out)


def _depth(value, limit, level=1):
    if level > limit:
        return False
    if isinstance(value, dict):
        return all(_depth(v, limit, level + 1) for v in value.values())
    if isinstance(value, list):
        return all(_depth(v, limit, level + 1) for v in value)
    return True


def _serder(raw, ilks, budget):
    """Parse one exact V2 ACDC registry body or refuse."""
    if len(raw) > budget.event_bytes:
        raise BulkReadError("over-budget")
    try:
        serder = SerderACDC(raw=bytes(raw))
    except Exception:
        # A self-describing body (versioned, typed JSON) that is not a V2 ACDC
        # registry event, such as a legacy vcp, is unsupported; bytes that are
        # not a body at all are invalid.
        try:
            sad = json.loads(bytes(raw).decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            raise BulkReadError("record-invalid") from None
        if type(sad) is dict and type(sad.get("v")) is str and type(sad.get("t")) is str:
            raise BulkReadError("unsupported") from None
        raise BulkReadError("record-invalid") from None
    if serder.raw != bytes(raw):
        raise BulkReadError("record-invalid")
    if serder.pvrsn != Vrsn_2_0 or serder.ilk not in ilks:
        raise BulkReadError("unsupported")
    if not _depth(serder.sad, budget.nesting):
        raise BulkReadError("over-budget")
    return serder


def decodeRecord(raw, budget=None):
    """Decode one bulkpub. record into a PublishedBatch of fresh serders.

    Lengths are checked before any field is decoded. Unknown versions, sizes
    above the budget, extra fields and trailing bytes are refused.
    """
    budget = _budget(budget)
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise BulkReadError("record-invalid")
    view = memoryview(raw)
    if len(view) > budget.page_bytes:
        raise BulkReadError("over-budget")
    if len(view) < 5 or view[0] != RECORD_VERSION:
        raise BulkReadError("record-invalid")
    count = _U32.unpack_from(view, 1)[0]
    if count < 1:
        raise BulkReadError("record-invalid")
    if count > budget.children:
        raise BulkReadError("over-budget")
    offset, parts = 5, []
    for index in range(count + 3):                 # rip, event, each child, stream
        if offset + 4 > len(view):
            raise BulkReadError("record-invalid")
        size = _U32.unpack_from(view, offset)[0]
        offset += 4
        cap = budget.stream_bytes if index == count + 2 else budget.event_bytes
        if size > cap:
            raise BulkReadError("over-budget")
        if offset + size > len(view):
            raise BulkReadError("record-invalid")
        parts.append(view[offset:offset + size])
        offset += size
    if offset != len(view):
        raise BulkReadError("record-invalid")
    rip = _serder(parts[0], (Ilks.rip,), budget)
    event = _serder(parts[1], (Ilks.bup,), budget)
    children = tuple(_serder(part, (Ilks.rip, Ilks.bup), budget) for part in parts[2:-1])
    return PublishedBatch(rip=rip, event=event, children=children, stream=bytes(parts[-1]))


# ---------------------------------------------------------------- the exact read-only store

class _PublicationStore(RegBaser):
    """Private narrow read view over one provisioned publication RegBaser.

    Construct it, then call ``openExisting``. It opens the exact existing
    environment ``headDirPath/keri/acdc/reg[/base]/name`` read-only through
    ``LMDBer.reopen(exact="existing", readonly=True)`` and then opens the fixed
    named handles explicitly with ``create=False``. It never runs
    ``RegBaser.reopen``, so no Suber is constructed and no handle is created.
    It has no alias loading, signing or write method. LMDB locking stays on,
    so a reader may touch lock.mdb.
    """

    def __init__(self, *, name, base="", headDirPath):
        super().__init__(name=name, base=base, headDirPath=headDirPath, reopen=False)
        self.handles = MappingProxyType({})

    def reopen(self, **kwa):
        """Refused: RegBaser.reopen would construct Subers that create handles."""
        raise BulkReadError("store-invalid")

    def openExisting(self):
        """Open the exact existing environment and verify every named handle.

        Required, with no flags set: evts. ancs. tels. heds. maes. ooes. sits.
        regs. and bulkpub. A bulkmirror. table, or any other named table,
        refuses. Every partial initialization is closed before raising.
        """
        if self.handles or self.opened:
            raise BulkReadError("store-invalid")
        try:
            LMDBer.reopen(self, readonly=True, exact="existing", headDirPath=self.headDirPath)
        except Exception:
            self._abort()
            raise BulkReadError("store-invalid") from None
        try:
            handles = {}
            with self.env.begin(write=False, buffers=True) as txn:
                names = set()
                with txn.cursor() as cursor:
                    for index, (key, value) in enumerate(cursor):
                        if index >= self.MaxNamedDBs:
                            raise BulkReadError("store-handles")
                        key = bytes(key)
                        if key in METADATA_KEYS:
                            continue
                        try:
                            names.add(key.decode("ascii"))
                        except UnicodeDecodeError:
                            raise BulkReadError("store-handles") from None
                if MIRROR_TABLE in names or PUBLICATION_TABLE not in names:
                    raise BulkReadError("store-role")
                if names != set(STORE_TABLES) | {PUBLICATION_TABLE}:
                    raise BulkReadError("store-handles")
            # Without txn, py-lmdb opens each handle in its own read transaction
            # on a read-only environment, and the handle outlives it. A handle
            # opened in a caller's read transaction would die with it.
            for name in STORE_TABLES + (PUBLICATION_TABLE,):
                handles[name] = self.env.open_db(name.encode("ascii"), create=False)
            with self.env.begin(write=False) as txn:
                for handle in handles.values():
                    if any(handle.flags(txn).values()):
                        raise BulkReadError("store-handles")
            self.handles = MappingProxyType(handles)
        except lmdb.Error:
            self._abort()
            raise BulkReadError("store-handles") from None
        except BaseException:
            self._abort()
            raise
        return self

    def _abort(self):
        """Close after a failed open. A failing close still drops the last
        reference to the environment, so it is released, never reused."""
        env = self.env
        try:
            self.close()
        except Exception:
            pass
        finally:
            if env is not None:
                try:
                    env.close()                # idempotent; releases descriptors
                except Exception:
                    pass
            self.handles = MappingProxyType({})
            self.env = None
            self.opened = False

    def close(self, clear=False):
        """Close the environment. An exact store never clears its directory."""
        self.handles = MappingProxyType({})
        return super().close(clear=clear)


# ---------------------------------------------------------------- policy

def _onKey(top, sn):
    return b"%s.%032x" % (top, sn)


def _rootOf(db, store):
    """The retained root R both stores sit under, or policy-mismatch."""
    root = store.headDirPath
    if type(root) is not str or not os.path.isabs(root) or os.path.normpath(root) != root:
        raise BulkReadError("policy-mismatch")
    expected = os.path.join(root, Baser.TailDirPath, *([db.base] if db.base else []), db.name)
    if db.path != expected or store.path != os.path.join(
            root, RegBaser.TailDirPath, *([store.base] if store.base else []), store.name):
        raise BulkReadError("policy-mismatch")
    return root


def _strictJson(raw, budget):
    def pairs(items):
        keys = [key for key, _ in items]
        if len(set(keys)) != len(keys):
            raise ValueError("duplicate key")
        return dict(items)
    try:
        value = json.loads(bytes(raw).decode("utf-8"), object_pairs_hook=pairs)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise BulkReadError("policy-invalid") from None
    if not _depth(value, budget.nesting):
        raise BulkReadError("policy-invalid")
    return value


def _readPolicy(db, store, checkpoint, budget):
    """Read and bind the bulkpolicy. grant for role publication."""
    try:
        with db.env.begin(write=False, buffers=True) as txn:
            try:
                handle = db.env.open_db(POLICY_TABLE, txn=txn, create=False)
            except lmdb.NotFoundError:
                raise BulkReadError("policy-absent") from None
            if any(handle.flags(txn).values()):
                raise BulkReadError("policy-invalid")
            items = []
            with txn.cursor(db=handle) as cursor:
                for key, value in cursor:
                    if len(items) >= 1 or len(value) > budget.policy_bytes:
                        raise BulkReadError("policy-invalid")
                    items.append((bytes(key), bytes(value)))
    except lmdb.Error:
        raise BulkReadError("store-invalid") from None
    if not items:
        raise BulkReadError("policy-absent")
    if items[0][0] != POLICY_KEY:
        raise BulkReadError("policy-invalid")
    policy = _strictJson(items[0][1], budget)
    if type(policy) is not dict or set(policy) != set(POLICY_FIELDS):
        raise BulkReadError("policy-invalid")
    p = policy
    if not (type(p["v"]) is int and p["v"] == 1 and p["role"] == "publication"
            and type(p["root"]) is str and _isNat(p["root_dev"]) and _isNat(p["root_ino"])
            and type(p["name"]) is str and type(p["base"]) is str and type(p["alias"]) is str
            and _qb64(p["aid"], Prefixer) and type(p["epoch"]) is str and _EPOCH.fullmatch(p["epoch"])
            and _qb64(p["issuer"], Prefixer) and _qb64(p["master"]) and type(p["peers"]) is list
            and type(p["checkpoint"]) is list):
        raise BulkReadError("policy-invalid")
    peers = p["peers"]
    if (not 1 <= len(peers) <= budget.peers or not all(_qb64(peer, Prefixer) for peer in peers)
            or peers != sorted(set(peers))):
        raise BulkReadError("policy-invalid")

    root = _rootOf(db, store)
    try:
        st = os.stat(root, follow_symlinks=False)
    except OSError:
        raise BulkReadError("policy-mismatch") from None
    if (not stat.S_ISDIR(st.st_mode) or p["root"] != root or p["root_dev"] != st.st_dev
            or p["root_ino"] != st.st_ino or p["name"] != store.name or p["name"] != db.name
            or p["base"] != store.base or p["base"] != db.base):
        raise BulkReadError("policy-mismatch")
    if p["issuer"] != checkpoint.issuer or p["master"] != checkpoint.masterRipSaid:
        raise BulkReadError("policy-mismatch")
    if p["aid"] in peers or checkpoint.issuer in peers or p["aid"] == checkpoint.issuer:
        raise BulkReadError("policy-mismatch")

    # Exactly one accepted local identity, named by the grant
    records = []
    for keys, record in db.habs.getTopItemIter():
        records.append(record)
        if len(records) > 1:
            raise BulkReadError("policy-mismatch")
    if not records or records[0].hid != p["aid"] or records[0].name != p["alias"]:
        raise BulkReadError("policy-mismatch")
    for pre in (p["aid"], checkpoint.issuer, *peers):
        if _kever(db, pre) is None:
            raise BulkReadError("kel-missing")

    # The held service configuration is exactly {}
    cf = os.path.join(root, "keri", "cf", *([store.base] if store.base else []), store.name + ".json")
    try:
        cst = os.stat(cf, follow_symlinks=False)
        if not stat.S_ISREG(cst.st_mode) or cst.st_size > 64:
            raise BulkReadError("config-invalid")
        with open(cf, "rb") as f:
            if json.loads(f.read().decode("utf-8")) != {}:
                raise BulkReadError("config-invalid")
    except (OSError, UnicodeDecodeError, ValueError):
        raise BulkReadError("config-invalid") from None
    pinned = json.dumps(p["checkpoint"], separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return MappingProxyType(dict(aid=p["aid"], epoch=p["epoch"], peers=tuple(peers), pinned=pinned))


# ---------------------------------------------------------------- verification

def _kever(db, pre):
    """The accepted Kever for pre from the Baser's read-through cache, or None."""
    try:
        return db.kevers[pre]
    except KeyError:
        return None


def _checkKel(db, checkpoint, budget):
    issuer = checkpoint.issuer
    kever = _kever(db, issuer)
    if kever is None:
        raise BulkReadError("kel-missing")
    if kever.sn + 1 > budget.kel_events or len(kever.wits) > budget.witnesses:
        raise BulkReadError("over-budget")
    if checkpoint.kelSn > kever.sn:
        raise BulkReadError("kel-mismatch")
    for sn in range(kever.sn + 1):
        dig = db.kels.getLast(keys=issuer, on=sn)
        if dig is None:
            raise BulkReadError("kel-missing")
        event = db.evts.get(keys=(issuer, dig))
        if event is None:
            raise BulkReadError("kel-missing")
        if len(event.raw) > budget.kel_event_bytes:
            raise BulkReadError("over-budget")
        if sn == checkpoint.kelSn and event.said != checkpoint.kelSaid:
            raise BulkReadError("kel-mismatch")


def _get(txn, handle, key):
    value = txn.get(key, db=handle)
    return None if value is None else bytes(value)


def _checkLocal(store, txn, batch, anchors):
    """The record's bodies, positions and master anchors are the local accepted rows."""
    h = store.handles
    rip, event = batch.rip, batch.event
    master = rip.said.encode("utf-8")
    for serder in (rip, event, *batch.children):
        if _get(txn, h["evts."], serder.said.encode("utf-8")) != serder.raw:
            raise BulkReadError("record-mismatch")
    if _get(txn, h["tels."], _onKey(master, 0)) != master:
        raise BulkReadError("record-mismatch")
    if _get(txn, h["tels."], _onKey(master, event.sn)) != event.said.encode("utf-8"):
        raise BulkReadError("record-mismatch")
    for child in batch.children:
        regid = (child.sad.get("rd") or child.said).encode("utf-8")
        if _get(txn, h["tels."], _onKey(regid, child.sn)) != child.said.encode("utf-8"):
            raise BulkReadError("record-mismatch")
    for serder, (sn, said) in zip((rip, event), anchors):
        raw = _get(txn, h["ancs."], serder.said.encode("utf-8"))
        if raw is None:
            raise BulkReadError("record-mismatch")
        try:
            buf = bytearray(raw)
            number = Number(qb64b=buf, strip=True)
            diger = Diger(qb64b=buf, strip=True)
        except Exception:
            raise BulkReadError("record-mismatch") from None
        if buf or number.sn != sn or diger.qb64 != said:
            raise BulkReadError("record-mismatch")


def _signatures(stream, budget):
    """Prove the reply is exactly one complete message, then count indexed
    signatures per group before verification.

    ``Parser.parse(framed=False)`` drives its parsator until it stops, and on
    fixed bytes a short stream makes the parsator wait for bytes that never
    arrive, so it never returns (W-115/Q2). Here a direct ``groupParsator``
    over a private copy takes exactly one step. Every yield inside it waits
    for more input, so a complete stream stops at once. Only an immediate
    stop with exactly one parsed message and no remaining bytes passes. A
    yield (short or oversized framing, a trailing partial message), any
    error, zero or several messages, or leftover bytes refuse as
    batch-invalid. The generator is always closed. Because this runs before
    every ``ingestSitBatch`` call in this module and in mirroring, those
    unbounded reparses only ever see a stream already proven complete.
    """
    buf = bytearray(stream)
    parsator = Parser(version=Vrsn_2_0).groupParsator(ims=buf, version=Vrsn_2_0, framed=False,
                                                       processive=False)
    try:
        next(parsator)
    except StopIteration as ex:
        parsed = ex.value
    except Exception:
        raise BulkReadError("batch-invalid") from None
    else:
        raise BulkReadError("batch-invalid")           # it waited for more bytes: incomplete
    finally:
        parsator.close()
    if type(parsed) is not list or len(parsed) != 1 or buf:
        raise BulkReadError("batch-invalid")
    for group in parsed[0].tsgs:
        if len(group[3]) > budget.signatures:
            raise BulkReadError("over-budget")


def _readRecords(store, budget, meter):
    """Every bulkpub. row: the head and b: records, bounded in size and by the
    local read deadline (read_seconds) as well as the caller's."""
    head, rows, total = None, {}, 0
    reader = _Meter(budget, budget.read_seconds)
    with store.env.begin(write=False, buffers=True) as txn:
        with txn.cursor(db=store.handles[PUBLICATION_TABLE]) as cursor:
            for key, value in cursor:
                meter.check()
                reader.check()
                total += len(key) + len(value)
                if total > budget.table_bytes:
                    raise BulkReadError("over-budget")
                if len(value) > budget.page_bytes:
                    raise BulkReadError("over-budget")
                key = bytes(key)
                if key == HEAD_KEY:
                    head = bytes(value)
                elif _RECORD_KEY.fullmatch(key):
                    sn = int(key[2:], 16)
                    if sn < 1 or len(rows) >= budget.updates:
                        raise BulkReadError("record-extra" if sn >= 1 else "record-invalid")
                    meter.retain(len(value))
                    rows[sn] = bytes(value)
                else:
                    raise BulkReadError("record-extra")
    return head, rows


@dataclass(eq=False)
class Publication:
    """A verified, read-only publication ready to serve. Holds detached record
    bytes only, no store, Baser, habitat or key reference."""
    checkpoint: Checkpoint
    _policy: object
    _records: object
    _saids: object
    _roots: object
    _authority: object = None
    _reading: object = None
    _lock: object = None
    closed: bool = False

    def close(self):
        """Drop the retained records. Pages are refused afterwards."""
        self._records = MappingProxyType({})
        self.closed = True


def openPublication(*, baser, db, checkpoint, budget=None):
    """Verify a provisioned publication against its pin, then return it.

    Parameters:
        baser (_PublicationStore): opened with ``openExisting``. Borrowed: never
            closed here.
        db (Baser): the service's Baser with the verified issuer and peer KELs
            and the bulkpolicy. grant. Borrowed and only read.
        checkpoint (Checkpoint): the operator's pin, from a trusted channel.
        budget (Budget | None): limits and clocks; the rebuild deadline is
            ``rebuild_seconds``.

    Before ready, every retained record is replayed in order through
    ``regeventing.ingestSitBatch`` on disposable state and compared with the
    local accepted rows, the issuer KEL position and the pin. Any missing
    frame, extra row or mismatch refuses. Mutable issuer heads are never used
    in place of the pin.

    Returns:
        Publication

    Raises:
        BulkReadError: with one fixed reason code.
    """
    budget = _budget(budget)
    meter = _Meter(budget, budget.rebuild_seconds)
    if type(baser) is not _PublicationStore or not baser.opened or not baser.handles:
        raise BulkReadError("store-invalid")
    if not isinstance(db, Baser) or not db.opened:
        raise BulkReadError("store-invalid")
    checkpoint = _checkpoint(checkpoint)
    if datetime.fromisoformat(checkpoint.capturedUtc).timestamp() > budget.clock():
        raise BulkReadError("checkpoint-invalid")   # a capture from the future fails closed
    meter.check()
    policy = _readPolicy(db, baser, checkpoint, budget)
    if checkpoint.lastMasterSn > budget.updates:
        raise BulkReadError("over-budget")

    meter.check()
    head, rows = _readRecords(baser, budget, meter)
    if head is None:
        raise BulkReadError("record-missing")
    retained = decodeCheckpoint(head)
    if retained != checkpoint:
        if checkpoint.lastMasterSn < retained.lastMasterSn:
            raise BulkReadError("checkpoint-rollback")
        if checkpoint.lastMasterSn == retained.lastMasterSn:
            raise BulkReadError("checkpoint-substituted")
        raise BulkReadError("checkpoint-ahead")
    if policy["pinned"] != head:              # the grant was written for this pin
        raise BulkReadError("policy-mismatch")
    for sn in range(1, checkpoint.lastMasterSn + 1):
        if sn not in rows:
            raise BulkReadError("record-missing")
    if len(rows) != checkpoint.lastMasterSn:
        raise BulkReadError("record-extra")

    meter.check()
    _checkKel(db, checkpoint, budget)

    working, saids, roots, leaves = None, {0: checkpoint.masterRipSaid}, {}, 0
    with baser.env.begin(write=False, buffers=True) as txn:
        for sn in range(1, checkpoint.lastMasterSn + 1):
            meter.check()
            batch = decodeRecord(rows[sn], budget)
            if (batch.rip.said != checkpoint.masterRipSaid or batch.rip.sad.get("i") != checkpoint.issuer
                    or batch.event.sn != sn or batch.event.sad.get("rd") != checkpoint.masterRipSaid):
                raise BulkReadError("record-mismatch")
            _signatures(batch.stream, budget)
            try:
                working = regeventing.ingestSitBatch(batch, db=db, previous=working)
                anchors = (regeventing.vetAnchor(batch.rip, db=db, issuer=checkpoint.issuer),
                           regeventing.vetAnchor(batch.event, db=db, issuer=checkpoint.issuer))
            except BulkReadError:
                raise
            except Exception:
                raise BulkReadError("batch-invalid") from None
            if any(couple[0] > checkpoint.kelSn for couple in anchors):
                raise BulkReadError("anchor-beyond-kel")
            _checkLocal(baser, txn, batch, anchors)
            leaves += len(batch.children)
            if leaves > budget.leaves or len(working.registries) > budget.registries:
                raise BulkReadError("over-budget")
            saids[sn] = batch.event.said
            roots[sn] = working.mainRoot
    if (working.tuid != checkpoint.tuid or working.mainRoot != checkpoint.mainRoot
            or working.head.said != checkpoint.lastUpdateSaid
            or working.head.sn != checkpoint.lastMasterSn):
        raise BulkReadError("checkpoint-mismatch")
    meter.check()
    return Publication(checkpoint=checkpoint, _policy=policy, _records=MappingProxyType(rows),
                       _saids=MappingProxyType(saids), _roots=MappingProxyType(roots),
                       _reading=set(), _lock=threading.Lock())


# ---------------------------------------------------------------- grants

@dataclass(frozen=True, eq=False)
class _Grant:
    """Private one-use context. Only FixtureAuthority makes one."""
    observer: str
    service: str
    epoch: str
    master: str
    cursor: Cursor
    request: str
    expires: float
    approved: bool


class FixtureAuthority:
    """Isolated, transport-free grant authority for offline tests only.

    One authority per publication. It issues grants bound to an enrolled
    observer, this service, the grant epoch, the master, an exact cursor, a
    request SAID and an expiry, and can revoke an observer at any time.
    There is no network path and no other way to make a grant.
    """

    def __init__(self, publication):
        if type(publication) is not Publication or publication._authority is not None:
            raise BulkReadError("unauthorized")
        self._publication = publication
        self._issued = {}           # id(grant) -> grant
        self._consumed = set()
        self._revoked = set()
        publication._authority = self

    def grant(self, *, observer, request, cursor, expires, approved=True):
        """Issue a grant. A non-enrolled observer still gets one, which page refuses."""
        pub = self._publication
        g = _Grant(observer=observer, service=pub._policy["aid"], epoch=pub._policy["epoch"],
                   master=pub.checkpoint.masterRipSaid, cursor=cursor, request=request,
                   expires=expires, approved=approved is True)
        self._issued[id(g)] = g
        return g

    def revoke(self, observer):
        """Withdraw every current and future grant for this observer."""
        self._revoked.add(observer)

    def _admit(self, grant, cursor, now):
        """Return the grant's observer if it may be used now for this cursor."""
        pub = self._publication
        if type(grant) is not _Grant or self._issued.get(id(grant)) is not grant:
            raise BulkReadError("unauthorized")
        if (id(grant) in self._consumed or grant.observer in self._revoked or not grant.approved
                or grant.observer not in pub._policy["peers"] or grant.service != pub._policy["aid"]
                or grant.epoch != pub._policy["epoch"] or grant.master != pub.checkpoint.masterRipSaid
                or grant.cursor != cursor or not _qb64(grant.request)
                or type(grant.expires) not in (int, float) or not now < grant.expires):
            raise BulkReadError("unauthorized")
        return grant.observer

    def _still(self, grant, now):
        """Recheck before each output unit: not revoked, not expired."""
        if grant.observer in self._revoked or not now < grant.expires:
            raise BulkReadError("unauthorized")


# ---------------------------------------------------------------- serving

def page(*, publication, grant, cursor, budget):
    """Return one complete batch after cursor, under a one-use grant.

    Authorization comes first, before any lookup, and is rechecked before
    output. The grant is consumed on admission whatever happens next. From
    cursor (M, tuid, n, said) the page holds the batch for master sn n+1,
    whose prior is said. At the exact terminal cursor the page has no batch,
    an unchanged cursor and done=True. Missing data, jumps or a cursor off
    the retained prefix never mean completion. ``budget`` is required, as
    in the packet signature; None means the packet limits (LIMITS).

    Raises:
        BulkReadError: with one fixed reason code.
    """
    budget = _budget(budget)
    meter = _Meter(budget, budget.page_seconds)
    if type(publication) is not Publication:
        raise BulkReadError("store-invalid")
    if publication.closed:
        raise BulkReadError("closed")
    authority = publication._authority
    if authority is None:
        raise BulkReadError("unauthorized")
    with publication._lock:                    # admission and consumption are one step
        observer = authority._admit(grant, cursor, budget.clock())
        authority._consumed.add(id(grant))
        if len(publication._reading) >= budget.reads or observer in publication._reading:
            raise BulkReadError("busy")
        publication._reading.add(observer)
    try:
        meter.check()
        c = publication.checkpoint
        if (type(cursor) is not Cursor or cursor.masterRipSaid != c.masterRipSaid
                or cursor.tuid != c.tuid or not _isNat(cursor.afterMasterSn)
                or cursor.afterMasterSn > c.lastMasterSn
                or cursor.afterSaid != publication._saids[cursor.afterMasterSn]):
            raise BulkReadError("cursor-invalid")
        n = cursor.afterMasterSn
        if n == c.lastMasterSn:
            meter.check()
            authority._still(grant, budget.clock())
            return Page(checkpoint=c, priorCursor=cursor, batch=None, nextCursor=cursor, done=True)
        raw = publication._records.get(n + 1)
        if raw is None:
            raise BulkReadError("record-missing")
        meter.check()
        batch = decodeRecord(raw, budget)
        if batch.event.sad.get("p") != cursor.afterSaid or batch.event.sn != n + 1:
            raise BulkReadError("record-mismatch")
        nextCursor = Cursor(c.masterRipSaid, c.tuid, n + 1, batch.event.said)
        done = (n + 1 == c.lastMasterSn and batch.event.said == c.lastUpdateSaid
                and publication._roots[n + 1] == c.mainRoot)
        meter.check()
        authority._still(grant, budget.clock())    # last step before any byte leaves
        return Page(checkpoint=c, priorCursor=cursor, batch=batch, nextCursor=nextCursor, done=done)
    finally:
        with publication._lock:
            publication._reading.discard(observer)


# ---------------------------------------------------------------- the live authority (P8-CHO §H)

SKEW_MICROS = 30_000_000              # ±30 s inclusive, integer UTC microseconds
LIVE_PER_PEER = 1                     # active grants per peer
LIVE_TOTAL = 4                        # active grants per publication


@dataclass(frozen=True, eq=False)
class _LiveGrant:
    """Private one-use context minted only after a durable admission."""
    observer: str
    service: str
    epoch: str
    master: str
    cursor: Cursor
    request: str
    expires: int                      # exclusive UTC microseconds: dt + 30 s + 1 µs
    deadline: float                   # monotonic page deadline
    generation: int


class _LiveAuthority:
    """The private live grant authority of one verified Publication
    (P8-CHO §H "Grant lifetime"). FixtureAuthority stays test-only and the
    two are mutually exclusive.

    Only ``commit`` installs a grant, after the injected ``admit`` (the
    servant's durable replay admission, keri.app.bulkserving) returned the
    expiry dt+30 s of its committed row; this module itself never writes. ``page`` validates it under the publication lock and marks it
    consumed before any work, including a busy refusal. At most one grant
    per peer and four in total are active from that admission until
    ``release``, which the transport calls under lock after completion or
    abort. ``_still`` rechecks identity, generation, epoch, stop, revocation
    and both clocks before each output unit. Grants are checked by object
    identity, so copies and released grants refuse; durable replay never
    relies on object identity.
    """

    def __init__(self, publication, *, admit, clock, monotonic):
        if (type(publication) is not Publication or publication._authority is not None
                or not callable(admit) or not callable(clock) or not callable(monotonic)):
            raise BulkReadError("unauthorized")
        self._publication, self._admitDurably = publication, admit
        self._clock, self._monotonic = clock, monotonic
        self._high = 0                # highest UTC microseconds observed: no backward clock
        self._issued = {}             # id(grant) -> grant, until release
        self._consumed = set()
        self._active = {}             # observer -> grant, from page admission until release
        self._revoked = set()
        self._generation = 0
        self._stopped = False
        publication._authority = self

    def commit(self, *, observer, request, epoch, cursor, dt, deadline):
        """Durably admit an authenticated request, then mint its grant."""
        pub = self._publication
        with pub._lock:
            if self._stopped or pub.closed:
                raise BulkReadError("closed")
            if (observer not in pub._policy["peers"] or observer in self._revoked
                    or epoch != pub._policy["epoch"] or type(cursor) is not Cursor
                    or type(deadline) not in (int, float)):
                raise BulkReadError("unauthorized")
            expiry = self._admitDurably(epoch=epoch, observer=observer, request=request, dt=dt)
            if type(expiry) is not int or expiry != dt + SKEW_MICROS:
                raise BulkReadError("store-invalid")
            grant = _LiveGrant(observer=observer, service=pub._policy["aid"], epoch=epoch,
                               master=pub.checkpoint.masterRipSaid, cursor=cursor, request=request,
                               expires=expiry + 1, deadline=float(deadline), generation=self._generation)
            self._issued[id(grant)] = grant
            return grant

    def _current(self, grant):
        """grant is this authority's live, unrevoked, unexpired grant now."""
        pub = self._publication
        if type(grant) is not _LiveGrant or self._issued.get(id(grant)) is not grant:
            raise BulkReadError("unauthorized")
        try:
            now, mono = self._clock(), self._monotonic()
        except Exception:
            raise BulkReadError("unauthorized") from None
        if type(now) is not int or now < self._high:
            raise BulkReadError("unauthorized")
        self._high = now
        if (self._stopped or pub.closed or grant.generation != self._generation
                or grant.observer in self._revoked or grant.observer not in pub._policy["peers"]
                or grant.service != pub._policy["aid"] or grant.epoch != pub._policy["epoch"]
                or grant.master != pub.checkpoint.masterRipSaid
                or not now < grant.expires or not mono <= grant.deadline):
            raise BulkReadError("unauthorized")

    def _admit(self, grant, cursor, now):
        """page's admission, under the publication lock. now is ignored: the
        authority's own integer clock decides."""
        if type(grant) is not _LiveGrant or self._issued.get(id(grant)) is not grant:
            raise BulkReadError("unauthorized")
        if id(grant) in self._consumed:
            raise BulkReadError("unauthorized")
        self._consumed.add(id(grant))             # consumed before any further check or work
        self._current(grant)
        if grant.cursor != cursor:
            raise BulkReadError("unauthorized")
        if grant.observer in self._active or len(self._active) >= LIVE_TOTAL:
            raise BulkReadError("busy")
        self._active[grant.observer] = grant
        return grant.observer

    def _still(self, grant, now):
        """Recheck before each output unit."""
        self._current(grant)
        if self._active.get(grant.observer) is not grant:
            raise BulkReadError("unauthorized")

    def release(self, grant):
        """Drop every reference to grant, after transport completion or abort."""
        with self._publication._lock:
            if self._issued.get(id(grant)) is grant:
                del self._issued[id(grant)]
                self._consumed.discard(id(grant))
                if self._active.get(grant.observer) is grant:
                    del self._active[grant.observer]

    def revoke(self, observer):
        """Withdraw every current and future grant for observer."""
        with self._publication._lock:
            self._revoked.add(observer)

    def stop(self):
        """Retire every grant: nothing further is minted or written."""
        with self._publication._lock:
            self._stopped = True
            self._generation += 1
