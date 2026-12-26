# -*- encoding: utf-8 -*-
"""
keri.acdc.bulkpolicy module

Offline state of a hosted bulk registrar P or observer O (P8-CHO section B).

A provisioned service root R holds, beside its keystore and config:

- the Baser tables ``bulkpolicy.`` (key ``binding``: the closed policy that
  bulkreading and the observer validator here read), ``bulkbind.`` (key
  ``binding``: endpoints, peers, readers, observation and capture digest) and
  ``bulkseen.`` (key ``floor``: unsigned 8-byte big-endian UTC microseconds;
  on P also replay rows ``r:<epoch>:<O>:<request>``), all with default flags,
  written together in one Baser commit by ``writeService``;
- the exact RegBaser environment ``keri/acdc/reg[/base]/name`` with the eight
  registry tables and exactly one of ``bulkpub.`` (P, from ``importCapture``)
  or ``bulkmirror.`` (O, empty, from ``createMirror``).

Nothing here listens, fetches, signs or resolves. P's rows come only from
an export directory verified by ``bulkcapture.readCapture`` against an
operator-authenticated manifest digest and replayed against the verified
issuer KEL already in the service Baser. No transaction spans stores.
"""

import json
import os
import re
import stat
import struct
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType

import lmdb

from ..core import Diger, Number, Prefixer
from ..db.basing import Baser
from ..db.dbing import LMDBer
from ..kering import ValidationError
from . import bulkcapture as bc
from . import bulkreading as br
from . import mirroring as mr
from . import regeventing
from .regbasing import RegBaser

__all__ = ["BIND_TABLE", "BulkPolicyError", "POLICY_TABLE", "REASONS", "ROLES", "SEEN_TABLE", "Service",
           "ServiceState", "TABLES", "bindingBytes", "createMirror", "decodeFloor", "encodeFloor",
           "importCapture", "policyBytes", "readObserverPolicy", "readService", "seenKey", "verifyPublication",
           "writeService"]

REASONS = frozenset({
    "service-invalid",         # malformed, partial, foreign or inconsistent service state or input
    "service-absent",          # no bulk service state at all
    "service-present",         # fresh provision over existing service state
    "store-invalid",           # the registry environment is not exactly the expected one
    "store-present",           # fresh creation over an existing registry environment
    "checkpoint-invalid", "checkpoint-mismatch", "checkpoint-rollback", "checkpoint-substituted",
    "kel-missing", "kel-mismatch", "anchor-beyond-kel",
    "record-mismatch", "batch-invalid",
    "capture-invalid", "capture-mismatch", "capture-quarantined", "directory-unsafe",
    "over-budget", "cancelled",
})

POLICY_TABLE = br.POLICY_TABLE                   # b"bulkpolicy."
BIND_TABLE = b"bulkbind."
SEEN_TABLE = b"bulkseen."
TABLES = (POLICY_TABLE, BIND_TABLE, SEEN_TABLE)
BINDING_KEY = br.POLICY_KEY                      # b"binding"
FLOOR_KEY = b"floor"
ROLES = ("publication", "observer")
BIND_FIELDS = ("v", "aid", "epoch", "http", "peers", "readers", "observation", "capture")
PEER_FIELDS = ("aid", "http", "end", "loc")
SEEN_ROWS = 4096

_EPOCH = re.compile(r"[0-9a-f]{32}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_SEEN = re.compile(rb"r:([0-9a-f]{32}):([A-Za-z0-9_-]{1,256}):([A-Za-z0-9_-]{1,256})")
_FLOOR = struct.Struct(">Q")


class BulkPolicyError(ValidationError):
    """Refusal with one fixed reason code; the message never carries a path,
    identifier, key or payload."""

    def __init__(self, reason):
        assert reason in REASONS
        super().__init__(reason)
        self.reason = reason


def _fail(reason):
    raise BulkPolicyError(reason)


def _translate(ex):
    """A bulkreading, mirroring or capture refusal under the same code when
    it has one here, else service-invalid."""
    reason = getattr(ex, "reason", None)
    return BulkPolicyError(reason if reason in REASONS else "service-invalid")


@dataclass(frozen=True)
class Service:
    """The retained identity of one service root R: path and (dev, ino) of R,
    store name and base, habitat alias and the service AID."""
    root: str
    root_dev: int
    root_ino: int
    name: str
    base: str
    alias: str
    aid: str


@dataclass(frozen=True)
class ServiceState:
    """The three bulk Baser tables, read and checked: detached copies."""
    role: str
    policy: dict
    binding: dict
    floor: int
    rows: tuple


# ---------------------------------------------------------------- closed values

def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def _aid(value):
    return br._qb64(value, Prefixer)


def _said(value):
    return br._qb64(value)


def _port(value):
    return type(value) is int and 1 <= value <= 65535


def _sortedAids(values, low, high):
    return (type(values) is list and low <= len(values) <= high and all(_aid(v) for v in values)
            and values == sorted(set(values)))


def _micros(utc):
    when = datetime.fromisoformat(utc)
    delta = when - datetime(1970, 1, 1, tzinfo=when.tzinfo)
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


def encodeFloor(micros):
    """Unsigned 8-byte big-endian UTC microseconds."""
    if type(micros) is not int or not 0 <= micros < 1 << 64:
        _fail("service-invalid")
    return _FLOOR.pack(micros)


def decodeFloor(raw):
    if type(raw) not in (bytes, bytearray, memoryview) or len(raw) != _FLOOR.size:
        _fail("service-invalid")
    return _FLOOR.unpack(bytes(raw))[0]


def seenKey(epoch, observer, request):
    """P's replay row key r:<epoch>:<O>:<request>, ASCII."""
    if type(epoch) is not str or not _EPOCH.fullmatch(epoch) or not _aid(observer) or not _said(request):
        _fail("service-invalid")
    return b"r:%s:%s:%s" % (epoch.encode("ascii"), observer.encode("ascii"), request.encode("ascii"))


def _checkPolicy(p, role=None):
    """Structural check of one decoded policy object; returns it."""
    if type(p) is not dict or set(p) != set(br.POLICY_FIELDS):
        _fail("service-invalid")
    if not (type(p["v"]) is int and p["v"] == 1 and p["role"] in ROLES and (role is None or p["role"] == role)
            and type(p["root"]) is str and os.path.isabs(p["root"]) and os.path.normpath(p["root"]) == p["root"]
            and br._isNat(p["root_dev"]) and br._isNat(p["root_ino"])
            and type(p["name"]) is str and p["name"] and type(p["base"]) is str
            and type(p["alias"]) is str and p["alias"] and _aid(p["aid"])
            and type(p["epoch"]) is str and _EPOCH.fullmatch(p["epoch"])
            and _aid(p["issuer"]) and _said(p["master"]) and type(p["checkpoint"]) is list):
        _fail("service-invalid")
    peers = p["peers"]
    if not _sortedAids(peers, 1, br.LIMITS["peers"] if p["role"] == "publication" else 1):
        _fail("service-invalid")
    if p["aid"] in peers or p["issuer"] in peers or p["aid"] == p["issuer"]:
        _fail("service-invalid")
    try:
        checkpoint = br.decodeCheckpoint(_canonicalList(p["checkpoint"]))
    except br.BulkReadError:
        _fail("service-invalid")
    if checkpoint.issuer != p["issuer"] or checkpoint.masterRipSaid != p["master"]:
        _fail("service-invalid")
    return p


def _canonicalList(values):
    return json.dumps(values, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def policyBytes(service, *, role, epoch, issuer, master, peers, checkpoint):
    """The closed bulkpolicy. binding value for service in role."""
    if type(service) is not Service or type(checkpoint) is not br.Checkpoint:
        _fail("service-invalid")
    try:
        pinned = json.loads(br.encodeCheckpoint(checkpoint))
    except br.BulkReadError:
        _fail("service-invalid")
    p = dict(v=1, role=role, root=service.root, root_dev=service.root_dev, root_ino=service.root_ino,
             name=service.name, base=service.base, alias=service.alias, aid=service.aid, epoch=epoch,
             issuer=issuer, master=master, peers=list(peers) if type(peers) is list else peers,
             checkpoint=pinned)
    _checkPolicy(p, role if role in ROLES else "")
    raw = _canonical(p)
    if len(raw) > br.LIMITS["policy_bytes"]:
        _fail("service-invalid")
    return raw


def _checkBinding(b):
    if type(b) is not dict or set(b) != set(BIND_FIELDS):
        _fail("service-invalid")
    if not (type(b["v"]) is int and b["v"] == 1 and _aid(b["aid"]) and type(b["epoch"]) is str
            and _EPOCH.fullmatch(b["epoch"]) and _port(b["http"]) and type(b["peers"]) is list
            and type(b["readers"]) is list):
        _fail("service-invalid")
    aids = []
    for peer in b["peers"]:
        if (type(peer) is not dict or set(peer) != set(PEER_FIELDS) or not _aid(peer["aid"])
                or not _port(peer["http"]) or not _said(peer["end"]) or not _said(peer["loc"])):
            _fail("service-invalid")
        aids.append(peer["aid"])
    if aids != sorted(set(aids)) or len(aids) > br.LIMITS["peers"]:
        _fail("service-invalid")
    ports = [b["http"]] + [peer["http"] for peer in b["peers"]]
    if len(set(ports)) != len(ports):
        _fail("service-invalid")                       # every service is on 127.0.0.1
    if not _sortedAids(b["readers"], 0, br.LIMITS["peers"]):
        _fail("service-invalid")
    if b["aid"] in aids or b["aid"] in b["readers"] or set(aids) & set(b["readers"]):
        _fail("service-invalid")
    o = b["observation"]
    if o is not None and not (type(o) is list and len(o) == 4 and _aid(o[0]) and br._isNat(o[1])
                              and _said(o[2]) and br._utc(o[3])):
        _fail("service-invalid")
    c = b["capture"]
    if c is not None and not (type(c) is str and _DIGEST.fullmatch(c)):
        _fail("service-invalid")
    return b


def bindingBytes(*, aid, epoch, http, peers, readers, observation, capture):
    """The closed bulkbind. binding value. peers are {aid,http,end,loc}
    without evidence, readers are AIDs, observation is [issuer,sn,said,utc]
    or None, capture the authenticated manifest SHA-256 or None."""
    b = dict(v=1, aid=aid, epoch=epoch, http=http, peers=peers, readers=readers, observation=observation,
             capture=capture)
    _checkBinding(b)
    raw = _canonical(b)
    if len(raw) > br.LIMITS["policy_bytes"]:
        _fail("service-invalid")
    return raw


def _decode(raw, budget):
    try:
        return br._strictJson(raw, budget)
    except br.BulkReadError:
        _fail("service-invalid")


def _roleShape(role, policy, binding):
    """The role's own shape and the agreement of policy and binding."""
    if role == "publication":
        ok = binding["readers"] == [] and binding["observation"] is None and binding["capture"] is not None
    else:
        ok = (len(binding["readers"]) >= 1 and binding["observation"] is not None and binding["capture"] is None
              and binding["observation"][0] == policy["issuer"])
    if (not ok or binding["aid"] != policy["aid"] or binding["epoch"] != policy["epoch"]
            or [p["aid"] for p in binding["peers"]] != policy["peers"]
            or policy["issuer"] in binding["readers"]):
        _fail("service-invalid")


# ---------------------------------------------------------------- the three Baser tables

def _tables(db, txn, create):
    """{name: handle or None} for the three tables, default flags required."""
    handles = {}
    for name in TABLES:
        try:
            handle = db.env.open_db(name, txn=txn, create=create)
        except lmdb.NotFoundError:
            handle = None
        if handle is not None and any(handle.flags(txn).values()):
            _fail("service-invalid")
        handles[name] = handle
    return handles


def _readRows(txn, handles, budget):
    """(policy raw, binding raw, floor raw, seen rows) with exact key sets."""
    out = {}
    for name in (POLICY_TABLE, BIND_TABLE):
        items = [(bytes(k), bytes(v)) for k, v in txn.cursor(db=handles[name])]
        if len(items) != 1 or items[0][0] != BINDING_KEY or len(items[0][1]) > budget.policy_bytes:
            _fail("service-invalid")
        out[name] = items[0][1]
    floor, rows = None, []
    for key, value in txn.cursor(db=handles[SEEN_TABLE]):
        key = bytes(key)
        if key == FLOOR_KEY:
            floor = decodeFloor(value)
        elif _SEEN.fullmatch(key) and len(rows) < SEEN_ROWS:
            rows.append((key, decodeFloor(value)))
        else:
            _fail("service-invalid")
    if floor is None:
        _fail("service-invalid")
    return out[POLICY_TABLE], out[BIND_TABLE], floor, tuple(rows)


def readService(db, *, role, budget=None):
    """The bulk service state of db for role, every table checked.

    Raises service-absent when none of the three tables exists and
    service-invalid for partial, foreign-role, extra or malformed state.
    """
    budget = br._budget(budget)
    if role not in ROLES or not isinstance(db, Baser) or not db.opened:
        _fail("service-invalid")
    try:
        with db.env.begin(write=False) as txn:
            handles = _tables(db, txn, create=False)
            present = [h is not None for h in handles.values()]
            if not any(present):
                _fail("service-absent")
            if not all(present):
                _fail("service-invalid")
            praw, braw, floor, rows = _readRows(txn, handles, budget)
    except lmdb.Error:
        _fail("service-invalid")
    policy = _checkPolicy(_decode(praw, budget), role)
    binding = _checkBinding(_decode(braw, budget))
    _roleShape(role, policy, binding)
    if role == "observer" and rows:
        _fail("service-invalid")                       # O keeps only its floor
    for key, _expiry in rows:
        if not _aid(_SEEN.fullmatch(key).group(2).decode()) or not _said(_SEEN.fullmatch(key).group(3).decode()):
            _fail("service-invalid")
    return ServiceState(role=role, policy=policy, binding=binding, floor=floor, rows=rows)


def _accepted(db, pre, sn, said, budget):
    """The issuer event at sn of the locally accepted KEL has said."""
    kever = br._kever(db, pre)
    if kever is None or sn > kever.sn:
        return False
    dig = db.kels.getLast(keys=pre, on=sn)
    event = None if dig is None else db.evts.get(keys=(pre, dig))
    return event is not None and event.said == said


def _against(db, role, policy, binding, now, budget):
    """Compare policy and binding with the retained objects of db: the root
    and its stores, the single service habitat, accepted KELs and the pin."""
    expected = os.path.join(policy["root"], Baser.TailDirPath, *([policy["base"]] if policy["base"] else []),
                            policy["name"])
    if db.path != expected or db.name != policy["name"] or db.base != policy["base"]:
        _fail("service-invalid")
    try:
        st = os.stat(policy["root"], follow_symlinks=False)
    except OSError:
        _fail("service-invalid")
    if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != (policy["root_dev"], policy["root_ino"]):
        _fail("service-invalid")
    records = []
    for _keys, record in db.habs.getTopItemIter():
        records.append(record)
        if len(records) > 1:
            _fail("service-invalid")
    if not records or records[0].hid != policy["aid"] or records[0].name != policy["alias"]:
        _fail("service-invalid")
    try:
        if Prefixer(qb64=policy["aid"]).transferable:
            _fail("service-invalid")                   # a single-key nontransferable service
    except BulkPolicyError:
        raise
    except Exception:
        _fail("service-invalid")
    for pre in (policy["aid"], policy["issuer"], *policy["peers"], *binding["readers"]):
        if br._kever(db, pre) is None:
            _fail("kel-missing")
    checkpoint = br.decodeCheckpoint(_canonicalList(policy["checkpoint"]))
    try:
        br._checkKel(db, checkpoint, budget)
    except br.BulkReadError as ex:
        raise _translate(ex) from None
    if role == "observer":
        issuer, sn, said, utc = binding["observation"]
        if (issuer != policy["issuer"] or sn < checkpoint.kelSn or _micros(utc) > now
                or _micros(utc) < _micros(checkpoint.capturedUtc) or not _accepted(db, issuer, sn, said, budget)):
            _fail("service-invalid")
    if _micros(checkpoint.capturedUtc) > now:
        _fail("checkpoint-invalid")


def writeService(db, *, role, policy, binding, now, revise=False, budget=None):
    """Write bulkpolicy., bulkbind. and bulkseen. in one Baser commit.

    Fresh (revise False): none of the three tables may exist; they are
    created with default flags and the floor is now. Revise: all three must
    exist for the same role, aid, root, issuer, master and tree; policy and
    binding are replaced whole, the floor is kept or advanced to now and
    P's unexpired replay rows are kept. The written state is then read back
    and compared.

    Parameters:
        db (Baser): the service's writable Baser with the verified KELs.
        role (str): publication or observer.
        policy, binding (bytes): from policyBytes and bindingBytes.
        now (int): reliable current UTC in integer microseconds.
    """
    budget = br._budget(budget)
    if role not in ROLES or type(revise) is not bool or not isinstance(db, Baser) or not db.opened or db.readonly:
        _fail("service-invalid")
    if type(policy) is not bytes or type(binding) is not bytes:
        _fail("service-invalid")
    p = _checkPolicy(_decode(policy, budget), role)
    b = _checkBinding(_decode(binding, budget))
    if _canonical(p) != policy or _canonical(b) != binding:
        _fail("service-invalid")
    _roleShape(role, p, b)
    floor = encodeFloor(now)
    _against(db, role, p, b, now, budget)
    old = None
    if revise:
        old = readService(db, role=role, budget=budget)
        o = old.policy
        if any(o[k] != p[k] for k in ("root", "root_dev", "root_ino", "name", "base", "alias", "aid", "issuer",
                                      "master")):
            _fail("service-invalid")
        before = br.decodeCheckpoint(_canonicalList(o["checkpoint"]))
        after = br.decodeCheckpoint(_canonicalList(p["checkpoint"]))
        if after.tuid != before.tuid:
            _fail("service-invalid")
        if after.lastMasterSn < before.lastMasterSn or after.kelSn < before.kelSn:
            _fail("checkpoint-rollback")
        if after.lastMasterSn == before.lastMasterSn and after != before:
            _fail("checkpoint-substituted")
        floor = encodeFloor(max(old.floor, now))
    try:
        with db.env.begin(write=True) as txn:
            handles = _tables(db, txn, create=False)
            present = [h is not None for h in handles.values()]
            if revise:
                if not all(present):
                    _fail("service-invalid")
                _readRows(txn, handles, budget)
            elif any(present):
                _fail("service-present")
            else:
                handles = _tables(db, txn, create=True)
            txn.put(BINDING_KEY, policy, db=handles[POLICY_TABLE])
            txn.put(BINDING_KEY, binding, db=handles[BIND_TABLE])
            txn.put(FLOOR_KEY, floor, db=handles[SEEN_TABLE])
    except lmdb.Error:
        _fail("service-invalid")
    db.env.sync(True)
    state = readService(db, role=role, budget=budget)
    if (_canonical(state.policy) != policy or _canonical(state.binding) != binding
            or encodeFloor(state.floor) != floor or (old is not None and state.rows != old.rows)):
        _fail("service-invalid")
    return state


# ---------------------------------------------------------------- the observer's policy

def readObserverPolicy(db, store, checkpoint, budget=None):
    """The bulkpolicy. grant for role observer, as strict as bulkreading's
    publication reader and separate from it: the same closed fields, exactly
    one peer P, the retained root and stores, the single service habitat,
    accepted KELs and a config of exactly {}."""
    budget = br._budget(budget)
    if type(store) is not mr._MirrorStore or not store.opened or not isinstance(db, Baser) or not db.opened:
        _fail("service-invalid")
    try:
        checkpoint = br._checkpoint(checkpoint)
        root = br._rootOf(db, store)
    except br.BulkReadError:
        _fail("service-invalid")
    state = readService(db, role="observer", budget=budget)
    p = state.policy
    try:
        st = os.stat(root, follow_symlinks=False)
    except OSError:
        _fail("service-invalid")
    if (not stat.S_ISDIR(st.st_mode) or p["root"] != root or (p["root_dev"], p["root_ino"]) != (st.st_dev, st.st_ino)
            or p["name"] != store.name or p["name"] != db.name or p["base"] != store.base or p["base"] != db.base):
        _fail("service-invalid")
    if p["issuer"] != checkpoint.issuer or p["master"] != checkpoint.masterRipSaid:
        _fail("service-invalid")
    _against(db, "observer", p, state.binding, 1 << 63, budget)
    cf = os.path.join(root, "keri", "cf", *([store.base] if store.base else []), store.name + ".json")
    try:
        cst = os.stat(cf, follow_symlinks=False)
        if not stat.S_ISREG(cst.st_mode) or cst.st_size > 64:
            _fail("service-invalid")
        with open(cf, "rb") as f:
            if json.loads(f.read().decode("utf-8")) != {}:
                _fail("service-invalid")
    except (OSError, UnicodeDecodeError, ValueError):
        _fail("service-invalid")
    return MappingProxyType(dict(aid=p["aid"], epoch=p["epoch"], peers=tuple(p["peers"]),
                                 pinned=_canonicalList(p["checkpoint"])))


# ---------------------------------------------------------------- exact registry environments

class _Writer(RegBaser):
    """Exact writable registry environment for offline provisioning only:
    fixed named handles, no Suber, no Regery, no RegistryStore."""

    def __init__(self, *, name, base="", headDirPath):
        super().__init__(name=name, base=base, headDirPath=headDirPath, reopen=False)
        self.handles = MappingProxyType({})

    def reopen(self, **kwa):
        _fail("store-invalid")

    def openFresh(self, role):
        try:
            LMDBer.reopen(self, readonly=False, exact="fresh", headDirPath=self.headDirPath)
        except Exception:
            self._abort()
            _fail("store-present")
        try:
            with self.env.begin(write=True) as txn:
                handles = {name: self.env.open_db(name.encode("ascii"), txn=txn, create=True)
                           for name in br.STORE_TABLES + (role,)}
            self.handles = MappingProxyType({name: self.env.open_db(name.encode("ascii"), create=False)
                                             for name in handles})
        except BaseException:
            self._abort()
            raise
        return self

    def openExisting(self, role):
        try:
            LMDBer.reopen(self, readonly=False, exact="existing", headDirPath=self.headDirPath)
        except Exception:
            self._abort()
            _fail("store-invalid")
        try:
            with self.env.begin(write=False) as txn:
                names = set()
                for index, (key, _) in enumerate(txn.cursor()):
                    key = bytes(key)
                    if index >= self.MaxNamedDBs:
                        _fail("store-invalid")
                    if key in br.METADATA_KEYS:
                        continue
                    try:
                        names.add(key.decode("ascii"))
                    except UnicodeDecodeError:
                        _fail("store-invalid")
            if names != set(br.STORE_TABLES) | {role}:
                _fail("store-invalid")
            handles = {name: self.env.open_db(name.encode("ascii"), create=False)
                       for name in br.STORE_TABLES + (role,)}
            with self.env.begin(write=False) as txn:
                if any(any(h.flags(txn).values()) for h in handles.values()):
                    _fail("store-invalid")
            self.handles = MappingProxyType(handles)
        except lmdb.Error:
            self._abort()
            _fail("store-invalid")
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
        self.handles = MappingProxyType({})
        return super().close(clear=False)


def _regPath(headDirPath, name, base):
    return os.path.join(headDirPath, RegBaser.TailDirPath, *([base] if base else []), name)


def _names(headDirPath, name, base):
    if (type(headDirPath) is not str or not os.path.isabs(headDirPath)
            or os.path.normpath(headDirPath) != headDirPath or type(name) is not str or not name
            or type(base) is not str):
        _fail("service-invalid")


def createMirror(*, headDirPath, name, base=""):
    """O's exact fresh mirror environment: the eight registry tables and an
    empty bulkmirror., no rows, tip or complete; then reopened through
    mirroring's exact reader and an empty rebuild proved."""
    _names(headDirPath, name, base)
    store = _Writer(name=name, base=base, headDirPath=headDirPath).openFresh(br.MIRROR_TABLE)
    try:
        store.env.sync(True)
    finally:
        store.close()
    check = mr._MirrorStore(name=name, base=base, headDirPath=headDirPath)
    try:
        check.openExisting()
        tip, complete, rows = mr._readMirror(check, br._budget(None), mr._Meter(br._budget(None), 1.0))
        with check.env.begin() as txn:
            if any(txn.cursor(db=check.handles[t]).first() for t in br.STORE_TABLES):
                _fail("store-invalid")
    except mr.MirrorError as ex:
        raise _translate(ex) from None
    finally:
        check.close()
    if tip is not None or complete is not None or rows:
        _fail("store-invalid")


def _put(txn, handle, key, value):
    """Insert, or require byte equality with an existing row."""
    current = txn.get(key, db=handle)
    if current is None:
        txn.put(key, value, db=handle, overwrite=False)
    elif bytes(current) != value:
        _fail("record-mismatch")


def _keys(txn, handle):
    return {bytes(k) for k, _ in txn.cursor(db=handle)}


def importCapture(*, headDirPath, name, base="", db, directory, manifest, checkpoint, budget=None):
    """Build or advance P's publication environment from a verified capture.

    The issuer KEL in db must already cover the pin. The export directory
    (a held descriptor) is verified offline by bulkcapture.readCapture
    against the authenticated manifest digest, every height replayed from
    inception on fresh state with the W-116 framing proof first. The
    capture height must be the pin's. All of it happens before any store
    is created or opened for writing.

    Then, in one bounded RegBaser transaction: immutable b: rows, evts.,
    tels. (master, update and child positions) and ancs. (master inception
    and updates, from the verified anchors), each existing row required byte
    equal; exact expected key sets; _checkLocal per height; head last.
    A fresh environment is created exclusively; an existing one must be
    exact, at a lower pin of the same root, issuer, master and tree, and
    hold a byte-equal prefix.

    Returns:
        int: the imported height.
    """
    budget = br._budget(budget)
    meter = br._Meter(budget, budget.rebuild_seconds)
    _names(headDirPath, name, base)
    if not isinstance(db, Baser) or not db.opened:
        _fail("service-invalid")
    try:
        checkpoint = br._checkpoint(checkpoint)
        if checkpoint.lastMasterSn > budget.updates:
            _fail("over-budget")
        br._checkKel(db, checkpoint, budget)
        capture = bc.readCapture(directory=directory, manifest=manifest, db=db, issuer=checkpoint.issuer,
                                 master=checkpoint.masterRipSaid, budget=budget)
    except (br.BulkReadError, bc.CaptureError) as ex:
        raise _translate(ex) from None
    if capture.height != checkpoint.lastMasterSn:
        _fail("checkpoint-mismatch")

    # The capture's own replay against the pin: anchors, tree and frontier
    working, anchors = None, []
    for batch in capture.batches:
        try:
            meter.check()
            working = regeventing.ingestSitBatch(batch, db=db, previous=working)
            couples = (regeventing.vetAnchor(batch.rip, db=db, issuer=checkpoint.issuer),
                       regeventing.vetAnchor(batch.event, db=db, issuer=checkpoint.issuer))
        except br.BulkReadError as ex:
            raise _translate(ex) from None
        except Exception:
            _fail("batch-invalid")
        if any(sn > checkpoint.kelSn for sn, _ in couples):
            _fail("anchor-beyond-kel")
        anchors.append(couples)
    if (working.tuid != checkpoint.tuid or working.mainRoot != checkpoint.mainRoot
            or working.head.said != checkpoint.lastUpdateSaid or working.head.sn != checkpoint.lastMasterSn):
        _fail("checkpoint-mismatch")

    target = _regPath(headDirPath, name, base)
    store = _Writer(name=name, base=base, headDirPath=headDirPath)
    if os.path.lexists(target):
        store.openExisting(br.PUBLICATION_TABLE)
    else:
        store.openFresh(br.PUBLICATION_TABLE)
    try:
        if store.path != target:
            _fail("store-invalid")
        h = store.handles
        pub = h[br.PUBLICATION_TABLE]
        with store.env.begin(write=True) as txn:
            raw = txn.get(br.HEAD_KEY, db=pub)
            if raw is not None:
                try:
                    retained = br.decodeCheckpoint(bytes(raw))
                except br.BulkReadError:
                    _fail("store-invalid")
                if (retained.issuer != checkpoint.issuer or retained.masterRipSaid != checkpoint.masterRipSaid
                        or retained.tuid != checkpoint.tuid):
                    _fail("checkpoint-mismatch")
                if checkpoint.lastMasterSn < retained.lastMasterSn or checkpoint.kelSn < retained.kelSn:
                    _fail("checkpoint-rollback")
                if checkpoint.lastMasterSn == retained.lastMasterSn and checkpoint != retained:
                    _fail("checkpoint-substituted")
            elif any(txn.cursor(db=handle).first() for handle in h.values()):
                _fail("store-invalid")                 # rows without a head: a partial import

            master = checkpoint.masterRipSaid.encode("utf-8")
            expected = {name: set() for name in br.STORE_TABLES}
            expected[br.PUBLICATION_TABLE] = {br.HEAD_KEY}
            for n, (batch, record, (ripAnchor, eventAnchor)) in enumerate(
                    zip(capture.batches, capture.records, anchors), 1):
                meter.check()
                _put(txn, pub, br.recordKey(n), record)
                expected[br.PUBLICATION_TABLE].add(br.recordKey(n))
                for serder in (batch.rip, batch.event, *batch.children):
                    key = serder.said.encode("utf-8")
                    _put(txn, h["evts."], key, bytes(serder.raw))
                    expected["evts."].add(key)
                positions = [(master, 0, batch.rip.said), (master, batch.event.sn, batch.event.said)]
                positions += [((c.sad.get("rd") or c.said).encode("utf-8"), c.sn, c.said) for c in batch.children]
                for regid, sn, said in positions:
                    key = br._onKey(regid, sn)
                    _put(txn, h["tels."], key, said.encode("utf-8"))
                    expected["tels."].add(key)
                for serder, (sn, said) in ((batch.rip, ripAnchor), (batch.event, eventAnchor)):
                    key = serder.said.encode("utf-8")
                    _put(txn, h["ancs."], key, Number(num=sn).qb64b + Diger(qb64=said).qb64b)
                    expected["ancs."].add(key)
            for table, keys in expected.items():
                actual = _keys(txn, h[table])
                if table == br.PUBLICATION_TABLE:
                    actual.add(br.HEAD_KEY)
                if actual != keys:
                    _fail("store-invalid")
            for batch, couples in zip(capture.batches, anchors):
                try:
                    br._checkLocal(store, txn, batch, couples)
                except br.BulkReadError as ex:
                    raise _translate(ex) from None
            txn.put(br.HEAD_KEY, br.encodeCheckpoint(checkpoint), db=pub)
        store.env.sync(True)
    finally:
        store.close()
    return capture.height


def verifyPublication(*, headDirPath, name, base="", db, checkpoint, budget=None):
    """Reopen P's publication read-only through bulkreading and verify it
    against its pin and grant, then close it. Returns the Publication's
    checkpoint."""
    _names(headDirPath, name, base)
    store = br._PublicationStore(name=name, base=base, headDirPath=headDirPath)
    try:
        store.openExisting()
        publication = br.openPublication(baser=store, db=db, checkpoint=checkpoint, budget=budget)
        publication.close()
        return publication.checkpoint
    except br.BulkReadError as ex:
        raise _translate(ex) from None
    finally:
        store.close()
