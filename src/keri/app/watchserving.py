# -*- encoding: utf-8 -*-
"""
keri.app.watchserving module

W1 standalone watcher, Sections S, E and Q of
docs/decisions/work-packets/P7-W1-watcher.md: the private policy reservation,
offline provisioning, the direct signed enrollment and removal plane and the
direct signed key state reply to C's signed ksn query.

The policy lives in the opt-in non-dupsort Baser named database ``w1.``. Only
provisionWatcher creates it, with the binding and the clock floor in the same
transaction. Absence means "not a watcher" and is learned only from an
``open_db(create=False)`` NotFoundError. Any presence, even corrupt, excludes
witness and mailbox use; a watcher also requires the absence of the mailbox
reservation ``m1policy.``. Its rows:

    binding                 the closed binding object (≤ 16 KiB)
    clock                   {dt}: the persistent nondecreasing UTC floor
    watch:C:W:O             {dt,enabled,frame,said}: the accepted signed update
    query:C:W:O             {dt,said}: the latest accepted signed ksn query
    event:O:sn:said, conflict:O, pending:O
                            witness evidence (keri.app.watchevidence)

Values are strict canonical UTF-8 JSON; frames are unpadded base64url of the
exact received bytes. The service signs nothing but W's own controller
discovery material and its /ksn/W state replies: no receipts, TEL, mailbox,
OOBI resolution or general dispatch. It imports no CLI module.
"""
import base64
import datetime
import json
import os
import re
import stat
import time
from dataclasses import dataclass

import falcon
import lmdb
from hio.base import doing

from ..kering import Roles, Kinds, Version
from ..core import Prefixer, Parser, Verfer, Cigar, MtrDex, eventing
from ..db.dbing import LMDBer
from ..help import helping

PolicyDb = b"w1."
BindingKey = b"binding"
ClockKey = b"clock"
BindingMax = 16384
RowMax = 65536
MaxSubjects = 8
MaxWitnesses = 4
Quota = 16 * 1024 * 1024          # logical w1. keys plus values
Reserve = 256 * 1024              # kept for cuts and conflict latches
MaxRows = 1100
MaxNamedDBs = LMDBer.MaxNamedDBs

_M1PolicyDb = b"m1policy."        # the mailbox reservation (keri.app.mailboxing.PolicyDb)
_Qb64 = re.compile(r"\A[A-Za-z0-9_-]{44}\Z")
_Epoch = re.compile(r"\A[0-9a-f]{32}\Z")
_Name = re.compile(r"\A[A-Za-z0-9_.-]{1,255}\Z")
_Oobi = re.compile(r"\Ahttp://127\.0\.0\.1:([0-9]{1,5})/oobi/([A-Za-z0-9_-]{44})/witness/([A-Za-z0-9_-]{44})\Z")
_B64 = re.compile(r"\A[A-Za-z0-9_-]*\Z")
_BindingKeys = ("v", "role", "root", "root_dev", "root_ino", "name", "base", "alias", "aid", "http_port",
                "controller", "grant_said", "epoch", "subjects")
_Epoch0 = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
_Micro = datetime.timedelta(microseconds=1)


class WatcherPolicyError(Exception):
    """The watcher binding, its evidence, its rows or its clock is absent,
    unsafe, inconsistent or refused. Fail closed. Messages carry no peer data."""


@dataclass(frozen=True)
class Witness:
    aid: str
    port: int


@dataclass(frozen=True)
class Subject:
    oid: str
    inception_said: str
    oobi: str
    witnesses: tuple
    extra: tuple = ()                 # P8-W v2 only: enrolled pins beyond the inception witnesses

    @property
    def pins(self):
        """Every pinned witness of O: the inception witnesses, then extra."""
        return tuple(self.witnesses) + tuple(self.extra)


@dataclass(frozen=True)
class Binding:
    v: int
    role: str
    root: str
    root_dev: int
    root_ino: int
    name: str
    base: str
    alias: str
    aid: str
    http_port: int
    controller: str
    grant_said: str
    epoch: str
    subjects: tuple

    def subject(self, oid):
        for s in self.subjects:
            if s.oid == oid:
                return s
        return None


# --- strict canonical JSON ---------------------------------------------------------------

def _noFloat(text):
    raise ValueError("float")


def _noConstant(text):
    raise ValueError("constant")


def _pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key")
        out[k] = v
    return out


def _strictJson(raw, limit):
    """Decodes one JSON object: UTF-8, no BOM, no floats, NaN or Infinity, no
    duplicate members, no leading or trailing data."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > limit or raw[:3] == b"\xef\xbb\xbf":
        raise WatcherPolicyError("malformed document")
    try:
        text = bytes(raw).decode("utf-8")
        doc, end = json.JSONDecoder(object_pairs_hook=_pairs, parse_float=_noFloat,
                                    parse_constant=_noConstant).raw_decode(text)
    except (ValueError, RecursionError):
        raise WatcherPolicyError("malformed document") from None
    if end != len(text) or not isinstance(doc, dict):
        raise WatcherPolicyError("malformed document")
    return doc


def _canonical(doc):
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _depth(doc, limit):
    stack = [(doc, 1)]
    while stack:
        node, d = stack.pop()
        if d > limit:
            return False
        if isinstance(node, dict):
            stack.extend((v, d + 1) for v in node.values())
        elif isinstance(node, list):
            stack.extend((v, d + 1) for v in node)
    return True


def _keys(doc, keys):
    if not isinstance(doc, dict) or set(doc) != set(keys):
        raise WatcherPolicyError("unexpected fields")


def _int(val, lo=0, hi=None):
    if type(val) is not int or val < lo or (hi is not None and val > hi):
        raise WatcherPolicyError("invalid integer")
    return val


def _str(val, pattern=None):
    if type(val) is not str or (pattern is not None and not pattern.match(val)):
        raise WatcherPolicyError("invalid string")
    return val


def _micros(dts):
    """Parsed UTC instant of an ISO-8601 string in microseconds."""
    when = helping.fromIso8601(dts)
    if when.tzinfo is None:
        raise ValueError("naive time")
    return (when - _Epoch0) // _Micro


def _iso(us):
    return (_Epoch0 + datetime.timedelta(microseconds=us)).isoformat(timespec="microseconds")


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64(text):
    if type(text) is not str or not _B64.match(text) or len(text) % 4 == 1:
        raise WatcherPolicyError("invalid frame encoding")
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if _b64(raw) != text:
        raise WatcherPolicyError("invalid frame encoding")
    return raw


# --- the binding ---------------------------------------------------------------------------

def decodeBinding(raw, *, rotation=False):
    """Returns an immutable Binding from the strict UTF-8 JSON policy value, or
    raises WatcherPolicyError. The object is closed: exactly the binding keys,
    1–8 subjects unique and ordered by oid, each with 1–4 witnesses in their
    verified inception order, distinct nontransferable witness identifiers
    apart from W, C and every subject, and distinct pinned loopback ports
    (one port per witness everywhere, none equal to the HTTP port). Each oobi
    is the exact label of a listed witness and is never fetched.

    Only v=1 decodes unless rotation opts in to P8-W v=2, whose subjects each
    add a required extra list of {aid,port} pins sorted by aid: 1–4 distinct
    pins per subject counting the inception witnesses, under the same
    separation rules. Every other field is v1's."""
    doc = _strictJson(raw, BindingMax)
    _keys(doc, _BindingKeys)
    if (type(doc["v"]) is not int or doc["v"] not in ((1, 2) if rotation else (1,))
            or doc["role"] != "watcher"):
        raise WatcherPolicyError("unsupported binding version or role")
    v = doc["v"]
    root = _str(doc["root"])
    if not root:
        raise WatcherPolicyError("invalid root")
    name, alias, base = _str(doc["name"], _Name), _str(doc["alias"], _Name), _str(doc["base"])
    if base and not _Name.match(base):
        raise WatcherPolicyError("invalid base")
    aid, controller = _str(doc["aid"], _Qb64), _str(doc["controller"], _Qb64)
    if aid == controller:
        raise WatcherPolicyError("controller is the watcher")
    httpPort = _int(doc["http_port"], 1, 65535)
    subjects = doc["subjects"]
    if type(subjects) is not list or not 1 <= len(subjects) <= MaxSubjects:
        raise WatcherPolicyError("invalid subjects")
    out, ports = [], {}
    for s in subjects:
        _keys(s, ("oid", "inception_said", "oobi", "witnesses") + (("extra",) if v == 2 else ()))
        oid = _str(s["oid"], _Qb64)
        wits = s["witnesses"]
        if type(wits) is not list or not 1 <= len(wits) <= MaxWitnesses:
            raise WatcherPolicyError("invalid witnesses")
        ws = []
        for x in wits:
            _keys(x, ("aid", "port"))
            ws.append(Witness(aid=_str(x["aid"], _Qb64), port=_int(x["port"], 1, 65535)))
        extra = []
        if v == 2:
            if type(s["extra"]) is not list:
                raise WatcherPolicyError("invalid extra pins")
            for x in s["extra"]:
                _keys(x, ("aid", "port"))
                extra.append(Witness(aid=_str(x["aid"], _Qb64), port=_int(x["port"], 1, 65535)))
            if [x.aid for x in extra] != sorted({x.aid for x in extra}):
                raise WatcherPolicyError("extra pins not sorted and unique")
            if len(ws) + len(extra) > MaxWitnesses:
                raise WatcherPolicyError("too many pins")
        pins = ws + extra
        if len({x.aid for x in pins}) != len(pins) or len({x.port for x in pins}) != len(pins):
            raise WatcherPolicyError("witnesses not distinct")
        for x in pins:
            if x.aid in (aid, controller) or x.port == httpPort or ports.setdefault(x.aid, x.port) != x.port:
                raise WatcherPolicyError("witness not separate")
        m = _Oobi.match(_str(s["oobi"]))
        if (m is None or m.group(2) != oid
                or Witness(aid=m.group(3), port=int(m.group(1))) not in ws):
            raise WatcherPolicyError("oobi is not a listed witness label")
        out.append(Subject(oid=oid, inception_said=_str(s["inception_said"], _Qb64), oobi=s["oobi"],
                           witnesses=tuple(ws), extra=tuple(extra)))
    oids = [s.oid for s in out]
    if oids != sorted(set(oids)):
        raise WatcherPolicyError("subjects not sorted and unique")
    if ({aid, controller} & set(oids)) or (set(ports) & set(oids)):
        raise WatcherPolicyError("subject not separate")
    if len(set(ports.values())) != len(ports):
        raise WatcherPolicyError("witness ports not distinct")
    return Binding(v=v, role="watcher", root=root, root_dev=_int(doc["root_dev"]), root_ino=_int(doc["root_ino"]),
                   name=name, base=base, alias=alias, aid=aid, http_port=httpPort, controller=controller,
                   grant_said=_str(doc["grant_said"], _Qb64), epoch=_str(doc["epoch"], _Epoch),
                   subjects=tuple(out))


def _encodeBinding(b):
    doc = dict(v=b.v, role=b.role, root=b.root, root_dev=b.root_dev, root_ino=b.root_ino, name=b.name, base=b.base,
               alias=b.alias, aid=b.aid, http_port=b.http_port, controller=b.controller, grant_said=b.grant_said,
               epoch=b.epoch, subjects=[dict(oid=s.oid, inception_said=s.inception_said, oobi=s.oobi,
                                             witnesses=[dict(aid=x.aid, port=x.port) for x in s.witnesses],
                                             **({"extra": [dict(aid=x.aid, port=x.port) for x in s.extra]}
                                                if b.v == 2 else {}))
                                        for s in b.subjects])
    raw = _canonical(doc)
    if len(raw) > BindingMax:
        raise WatcherPolicyError("binding too large")
    return raw


# --- the Baser reservation -----------------------------------------------------------------

def _present(env, txn, name):
    try:
        env.open_db(name, txn=txn, create=False)
    except lmdb.NotFoundError:
        return False
    return True


def readWatcherPolicy(db, *, rotation=False):
    """Returns the Binding in db's w1. reservation, or None when the named
    database is absent. Opens with create=False in a read transaction only.
    Presence with a missing, empty or corrupt binding, presence alongside the
    mailbox reservation, or any LMDB error other than absence raises
    WatcherPolicyError."""
    try:
        with db.env.begin() as txn:
            try:
                wdb = db.env.open_db(PolicyDb, txn=txn, create=False)
            except lmdb.NotFoundError:
                return None
            raw = txn.get(BindingKey, db=wdb)
            raw = None if raw is None else bytes(raw)
            mixed = _present(db.env, txn, _M1PolicyDb)
    except lmdb.Error:
        raise WatcherPolicyError("policy reservation unreadable") from None
    if mixed:
        raise WatcherPolicyError("store also carries a mailbox reservation")
    if not raw:
        raise WatcherPolicyError("policy reservation empty")
    return decodeBinding(raw, rotation=rotation)


def assertNotWatcher(db):
    """Raises WatcherPolicyError unless db carries no w1. reservation. Any
    presence, even corrupt or empty, excludes witness and mailbox use."""
    try:
        with db.env.begin() as txn:
            present = _present(db.env, txn, PolicyDb)
    except lmdb.Error:
        raise WatcherPolicyError("policy reservation unreadable") from None
    if present:
        raise WatcherPolicyError("store is reserved for a watcher")


# --- evidence ------------------------------------------------------------------------------

def _rootDescriptor(b):
    if not os.path.isabs(b.root) or os.path.normpath(b.root) != b.root or os.path.realpath(b.root) != b.root:
        raise WatcherPolicyError("root is not an exact absolute path")
    try:
        st = os.stat(b.root, follow_symlinks=False)
    except OSError:
        raise WatcherPolicyError("root unavailable") from None
    if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != (b.root_dev, b.root_ino):
        raise WatcherPolicyError("root identity changed")


def _storePath(b, kind, leaf):
    return os.path.join(*([b.root, "keri", kind] + ([b.base] if b.base else []) + [leaf]))


def _soleKey(db, aid):
    """aid is nontransferable with one accepted key, no next keys, witnesses
    or delegation."""
    try:
        if Prefixer(qb64=aid).transferable:
            raise WatcherPolicyError("identifier is transferable")
    except WatcherPolicyError:
        raise
    except Exception:
        raise WatcherPolicyError("invalid identifier") from None
    kever = db.kevers.get(aid)
    if (kever is None or [v.qb64 for v in kever.verfers] != [aid] or kever.ndigers
            or kever.delpre or kever.wits):
        raise WatcherPolicyError("identifier has no accepted single-key state")


def _checkLocal(db, b):
    """The open Baser is exactly the binding's and W is its sole accepted local
    identifier with its signed controller end and exact loopback location."""
    _rootDescriptor(b)
    if db.path != _storePath(b, "db", b.name):
        raise WatcherPolicyError("store is not the binding's")
    habs = list(db.habs.getTopItemIter())
    if len(habs) != 1:
        raise WatcherPolicyError("exactly one local identifier is required")
    (keys, rec), = habs
    if (keys != (b.aid,) or rec.hid != b.aid or rec.name != b.alias
            or any(x is not None for x in (rec.mid, rec.smids, rec.rmids, rec.sid))):
        raise WatcherPolicyError("local identifier does not match the binding")
    _soleKey(db, b.aid)
    end = db.ends.get(keys=(b.aid, Roles.controller, b.aid))
    if end is None or end.allowed is not True or end.enabled is False:
        raise WatcherPolicyError("controller end missing")
    loc = db.locs.get(keys=(b.aid, "http"))
    if loc is None or loc.url != f"http://127.0.0.1:{b.http_port}/" or db.locs.get(keys=(b.aid, "tcp")) is not None:
        raise WatcherPolicyError("location is not exact loopback HTTP only")


def checkGrant(db, b):
    """C's signed (C, watcher, W) grant as accepted Baser evidence: the end
    allowed and not disabled, eans pinned to grant_said, the stored
    /end/role/add reply naming exactly (C, watcher, W) and verified under C's
    sole key."""
    c, w = b.controller, b.aid
    _soleKey(db, c)
    end = db.ends.get(keys=(c, Roles.watcher, w))
    if end is None or end.allowed is not True or end.enabled is False:
        raise WatcherPolicyError("grant not allowed")
    ean = db.eans.get(keys=(c, Roles.watcher, w))
    if ean is None or ean.qb64 != b.grant_said:
        raise WatcherPolicyError("grant evidence not pinned")
    serder = db.rpys.get(keys=(b.grant_said,))
    if (serder is None or serder.said != b.grant_said or serder.ked.get("r") != "/end/role/add"
            or serder.ked.get("a") != dict(cid=c, role=Roles.watcher, eid=w)):
        raise WatcherPolicyError("grant reply does not match")
    sigs = [(v, s) for v, s in db.scgs.get(keys=(b.grant_said,)) if v.qb64 == c]
    if len(sigs) != 1 or not sigs[0][0].verify(sigs[0][1].raw, serder.raw):
        raise WatcherPolicyError("grant not signed by the controller")


def _checkSubject(db, b, s):
    """O is a preverified V2 transferable identifier with an ordinary
    nondelegated inception, one signing key, threshold one, no
    establishment-only trait and the fixed witness list of the binding, whose
    accepted inception carries valid signatures of at least its threshold of
    witnesses. Each witness has its exact accepted loopback location."""
    try:
        if not Prefixer(qb64=s.oid).transferable:
            raise WatcherPolicyError("subject is nontransferable")
    except WatcherPolicyError:
        raise
    except Exception:
        raise WatcherPolicyError("invalid subject") from None
    if db.kevers.get(s.oid) is None:
        raise WatcherPolicyError("subject not accepted")
    icp = db.evts.get(keys=(s.oid, s.inception_said))
    if (icp is None or icp.said != s.inception_said or icp.ilk != "icp" or icp.sn != 0 or icp.pre != s.oid
            or icp.pvrsn.major != 2 or icp.kind != Kinds.json):
        raise WatcherPolicyError("subject inception not accepted")
    ked = icp.ked
    wits = [x.aid for x in s.witnesses]
    if (len(ked.get("k", ())) != 1 or ked.get("kt") != "1" or ked.get("b") != wits or ked.get("c")
            or int(ked.get("bt", "0"), 16) < 1):
        raise WatcherPolicyError("subject outside the first observation scope")
    toad = int(ked["bt"], 16)
    seen = set()
    for wiger in db.wigs.get(keys=(s.oid, s.inception_said)):
        if not 0 <= wiger.index < len(wits) or not Verfer(qb64=wits[wiger.index]).verify(wiger.raw, icp.raw):
            raise WatcherPolicyError("subject witness evidence invalid")
        seen.add(wiger.index)
    if len(seen) < toad:
        raise WatcherPolicyError("subject witness evidence incomplete")
    for x in s.witnesses:
        _soleKey(db, x.aid)
        loc = db.locs.get(keys=(x.aid, "http"))
        if loc is None or loc.url != f"http://127.0.0.1:{x.port}/":
            raise WatcherPolicyError("witness location is not the pinned loopback")
    for x in s.extra:                       # v2: each extra pin as for the inception witnesses
        try:
            _soleKey(db, x.aid)
        except WatcherPolicyError:
            raise WatcherPolicyError("extra pin has no accepted location") from None
        loc = db.locs.get(keys=(x.aid, "http"))
        if loc is None or loc.url != f"http://127.0.0.1:{x.port}/" or db.locs.get(keys=(x.aid, "tcp")) is not None:
            raise WatcherPolicyError("extra pin location is not the pinned loopback")


def _checkStores(db, b):
    _checkLocal(db, b)
    checkGrant(db, b)
    for s in b.subjects:
        _checkSubject(db, b, s)


def _clockRaw(us):
    return _canonical(dict(dt=_iso(us)))


def _nowMicros():
    return time.time_ns() // 1000


def provisionWatcher(*, db, binding):
    """Offline provisioning under the caller's exclusive custody.

    Verifies the binding against the open Baser (root, store path, sole local
    W, controller end and location, C's signed grant, every subject's
    witnessed inception and every witness location), then in one write
    transaction refuses an existing w1. or m1policy. reservation or a full
    named database table, creates w1. and writes the binding and clock floor.

    Parameters:
        db (Baser): the open writable Baser of the dedicated root
        binding (dict): every binding field, subjects included

    Returns:
        binding (Binding): the provisioned binding"""
    if not isinstance(binding, dict):
        raise WatcherPolicyError("binding must be a dict")
    try:
        b = decodeBinding(json.dumps(binding, sort_keys=True).encode("utf-8"))
    except (TypeError, ValueError):
        raise WatcherPolicyError("binding is not JSON") from None
    if readWatcherPolicy(db) is not None:
        raise WatcherPolicyError("store already carries a watcher reservation")
    _checkStores(db, b)
    raw = _encodeBinding(b)
    env = db.env
    try:
        with env.begin(write=True) as txn:
            if _present(env, txn, PolicyDb) or _present(env, txn, _M1PolicyDb):
                raise WatcherPolicyError("store already carries a service reservation")
            if sum(1 for _ in txn.cursor()) >= MaxNamedDBs:
                raise WatcherPolicyError("no named database capacity")
            wdb = env.open_db(PolicyDb, txn=txn, create=True)
            txn.put(BindingKey, raw, db=wdb, overwrite=False)
            txn.put(ClockKey, _clockRaw(_nowMicros()), db=wdb, overwrite=False)
    except lmdb.Error:
        raise WatcherPolicyError("reservation not created") from None
    return b


def checkWatcherProvisioned(*, db, rotation=False):
    """Returns the Binding of a completely provisioned watcher Baser: the w1.
    reservation without m1policy., and every piece of binding evidence. A v2
    binding is refused unless rotation opts in."""
    b = readWatcherPolicy(db, rotation=rotation)
    if b is None:
        raise WatcherPolicyError("not provisioned")
    _checkStores(db, b)
    return b


def checkWatcherStores(*, hby, binding):
    """The Habery's three stores are exactly the binding's ks, db and cf, and
    the configuration is the immutable empty object."""
    if (hby.ks.path != _storePath(binding, "ks", binding.name)
            or hby.db.path != _storePath(binding, "db", binding.name)
            or hby.cf.path != _storePath(binding, "cf", binding.name + ".json")):
        raise WatcherPolicyError("stores are not the binding's")
    try:
        conf = hby.cf.get()
    except Exception:
        raise WatcherPolicyError("configuration unreadable") from None
    if conf != {}:
        raise WatcherPolicyError("configuration is not empty")


# --- the request plane ---------------------------------------------------------------------

CesrType = "application/cesr"
NoStore = ("Cache-Control", "no-store")
_Credentials = ("authorization", "proxy-authorization", "cookie")
_Length = re.compile(r"\A[0-9]{1,5}\Z")
_OobiPath = re.compile(r"\A/oobi/([^/]+)/controller\Z")
_Route = re.compile(r"\A/watcher/([^/]+)/(add|cut)\Z")
_RpyKeys = ("v", "t", "d", "i", "dt", "r", "a")
_QryKeys = ("v", "t", "d", "i", "dt", "r", "rr", "q")


@dataclass(frozen=True)
class Reply:
    """One framework-free response: status, (name, value) headers, bytes body.
    A deferred 200 carries instead a stream of exactly length body bytes."""
    status: int
    headers: tuple
    body: bytes
    stream: object = None
    length: int = 0


def _error(status):
    return Reply(status=status, headers=(NoStore,), body=b"")


class _Refusal(Exception):
    """A request is refused with one status. Carries no peer data."""

    def __init__(self, status):
        super().__init__(status)
        self.status = status


class _Fault(Exception):
    """Integrity or clock uncertainty: the service latches and stops."""


class WatchService:
    """The S/E/Q request plane over one completely provisioned watcher root.

    Single threaded under the existing Doist; no LMDB transaction crosses a
    yield. handle() answers one complete request with a Reply. A signed
    update is committed in one Baser transaction before 204. An accepted
    state request commits its query floor first, then answers 200 with a
    deferred body that ReplyDoer signs (serviceReplies). Integrity, clock
    or policy uncertainty latches a fault: later requests get 503 and check()
    raises, which ends the graph through EvidenceDoer and ReplyDoer.

    Parameters:
        hby (Habery), hab (Hab): the admitted open Habery and bound W
        diagnostic (callable): sink for fixed codes
        clock (callable): UTC microseconds
        monotonic (callable): monotonic seconds
        rotation (bool): opt in to a P8-W v2 binding and its subject rotation;
            off, a v2 binding is refused and every subject keeps W1 behavior"""

    BodyMax = 32768
    JsonDepth = 12
    Skew = 30_000_000           # microseconds either side of UTC
    RequestsPerTick = 2
    RepliesMax = 8              # pending state replies, one per tuple
    ReplyTime = 5.0             # seconds from acceptance to a signed reply

    def __init__(self, *, hby, hab, diagnostic, clock=None, monotonic=None, rotation=False):
        if not callable(diagnostic):
            raise TypeError("diagnostic must be callable")
        if type(rotation) is not bool:
            raise TypeError("rotation must be a bool")
        self.rotation = rotation
        self.hby, self.hab, self.db = hby, hab, hby.db
        self.diagnostic = diagnostic
        self.clock = clock if clock is not None else _nowMicros
        self.monotonic = monotonic if monotonic is not None else time.monotonic
        self.binding = checkWatcherProvisioned(db=self.db, rotation=rotation)
        if getattr(hab, "pre", None) != self.binding.aid or hby.habs.get(hab.pre) is not hab:
            raise WatcherPolicyError("hab is not the bound watcher identifier")
        self.raw = _encodeBinding(self.binding)
        self.fault = None
        self.tickRequests = 0
        self.watches = {}
        self.queries = {}
        self.replies = []
        self.tickSigned = False
        self.evidenceRows = []
        self.usage, self.count, self.floor = self._scan()
        try:
            now = self._now()
        except _Fault:
            raise WatcherPolicyError("clock unavailable") from None
        if now < self.floor:
            raise WatcherPolicyError("clock is below the persistent floor")
        from .watchevidence import EvidenceEngine     # imports this module
        self.evidence = EvidenceEngine(service=self)

    # --- startup ---------------------------------------------------------------------

    def _scan(self):
        """Bounded scan and validation of every w1. row before service."""
        items, usage = [], 0
        try:
            with self.db.env.begin() as txn:
                wdb = self.db.env.open_db(PolicyDb, txn=txn, create=False)
                for k, v in txn.cursor(db=wdb):
                    items.append((bytes(k), bytes(v)))
                    usage += len(k) + len(v)
                    if len(items) > MaxRows or usage > Quota:
                        raise WatcherPolicyError("reservation exceeds its limits")
        except lmdb.Error:
            raise WatcherPolicyError("reservation unreadable") from None
        floor = None
        for key, raw in items:
            if key == BindingKey:
                if raw != self.raw:
                    raise WatcherPolicyError("binding changed")
            elif key == ClockKey:
                floor = self._decodeClock(raw)
            elif key.startswith((b"event:", b"conflict:", b"pending:")) or (
                    self.binding.v == 2 and key.startswith(b"hold:")):
                self.evidenceRows.append((key, raw))      # validated by the evidence engine
            elif key.startswith(b"query:"):
                self.queries[self._watchOid(key, b"query")] = self._decodeQuery(raw)
            else:
                oid = self._watchOid(key)
                doc = self._decodeRow(raw)
                try:
                    kind, rowOid, us, serder = self._verifyFrame(_unb64(doc["frame"]))
                except _Refusal:
                    raise WatcherPolicyError("stored update does not verify") from None
                if (rowOid != oid or serder.said != doc["said"] or serder.ked["dt"] != doc["dt"]
                        or (kind == "add") != doc["enabled"]):
                    raise WatcherPolicyError("stored update inconsistent")
                self.watches[oid] = (doc["said"], doc["enabled"], us)
        if floor is None:
            raise WatcherPolicyError("clock floor missing")
        return usage, len(items), floor

    def _decodeClock(self, raw):
        doc = _strictJson(raw, RowMax)
        _keys(doc, ("dt",))
        try:
            us = _micros(_str(doc["dt"]))
        except WatcherPolicyError:
            raise
        except Exception:
            raise WatcherPolicyError("invalid clock") from None
        if _clockRaw(us) != raw:
            raise WatcherPolicyError("clock not canonical")
        return us

    def _watchOid(self, key, prefix=b"watch"):
        try:
            parts = key.decode("ascii").split(":")
        except UnicodeError:
            raise WatcherPolicyError("unrecognized row") from None
        if (len(parts) != 4 or parts[0] != prefix.decode("ascii") or parts[1] != self.binding.controller
                or parts[2] != self.binding.aid or self.binding.subject(parts[3]) is None):
            raise WatcherPolicyError("unrecognized row")
        return parts[3]

    def _key(self, oid, prefix="watch"):
        return f"{prefix}:{self.binding.controller}:{self.binding.aid}:{oid}".encode("ascii")

    @staticmethod
    def _decodeQuery(raw):
        """A stored query floor {dt,said}; returns its dt in microseconds."""
        doc = _strictJson(raw, RowMax)
        _keys(doc, ("dt", "said"))
        if type(doc["dt"]) is not str or not _Qb64.match(_str(doc["said"])) or _canonical(doc) != raw:
            raise WatcherPolicyError("invalid query row")
        try:
            return _micros(doc["dt"])
        except Exception:
            raise WatcherPolicyError("invalid query row") from None

    @staticmethod
    def _decodeRow(raw):
        doc = _strictJson(raw, RowMax)
        _keys(doc, ("dt", "enabled", "frame", "said"))
        if (type(doc["enabled"]) is not bool or type(doc["dt"]) is not str or type(doc["frame"]) is not str
                or not _Qb64.match(_str(doc["said"])) or _canonical(doc) != raw):
            raise WatcherPolicyError("invalid row")
        return doc

    # --- policy ----------------------------------------------------------------------

    def _now(self):
        try:
            now = self.clock()
        except Exception:
            raise _Fault("clock unavailable") from None
        if type(now) is not int or now <= 0:
            raise _Fault("clock unavailable")
        return now

    def _faulted(self):
        if self.fault is None:
            self.fault = "policy"
            try:
                self.diagnostic("watcher.policy.fault")
            except Exception:
                pass

    def _bindingRaw(self, txn):
        wdb = self.db.env.open_db(PolicyDb, txn=txn, create=False)
        raw = txn.get(BindingKey, db=wdb)
        return wdb, None if raw is None else bytes(raw)

    def _authorize(self):
        """C's grant still verifies and the binding is unchanged, or refuse."""
        try:
            with self.db.env.begin() as txn:
                _, raw = self._bindingRaw(txn)
        except lmdb.Error:
            raise _Fault("binding unreadable") from None
        if raw != self.raw:
            raise _Fault("binding changed")
        try:
            checkGrant(self.db, self.binding)
        except WatcherPolicyError:
            raise _Refusal(403) from None

    def active(self, oid):
        """The SAID of the accepted add enabling oid, or None. The binding for
        later evidence and reply work."""
        rec = self.watches.get(oid)
        return rec[0] if rec is not None and rec[1] else None

    def beginTick(self):
        """Called by the transport once per server tick: renews the request budget."""
        self.tickRequests = 0

    def check(self):
        """Maintenance recheck: the binding row is unchanged and the clock is
        not below the floor. Raises WatcherPolicyError once faulted."""
        if self.fault is None:
            try:
                self._authorize()
                if self._now() < self.floor:
                    raise _Fault("clock rollback")
            except _Refusal:
                pass                          # a withdrawn grant refuses requests, not the graph
            except _Fault:
                self._faulted()
        if self.fault is not None:
            raise WatcherPolicyError("watcher service faulted")

    def serviceReplies(self):
        """One step of the state reply plane, called by ReplyDoer: drops
        finished and expired replies, then signs at most one pending reply
        whose subject is still current. Raises once faulted."""
        if self.fault is not None:
            for pending in self.replies:
                pending.fail()
            self.replies = []
            raise WatcherPolicyError("watcher service faulted")
        now = self.monotonic()
        keep = []
        for pending in self.replies:
            if now > pending.deadline:
                pending.fail()
            if pending.state in ("waiting", "signed"):
                keep.append(pending)
        self.replies = keep
        self.tickSigned = False
        for pending in self.replies:
            if pending.state == "waiting":
                self._sign(pending)
                break

    def _current(self, pending):
        """True while pending's subject is as when it was accepted: the same
        accepted add, an unchanged binding and grant, no conflict and a fresh
        observation of the same event."""
        if self.fault is not None or self.monotonic() > pending.deadline:
            return False
        try:
            self._authorize()
        except (_Refusal, _Fault):
            return False
        oid = pending.oid
        if self.active(oid) != pending.generation or self.evidence.conflict(oid) is not None:
            return False
        obs, was = self.evidence.observation(oid), pending.observation
        return obs is not None and (obs.generation, obs.sn, obs.said) == (was.generation, was.sn, was.said)

    def _sign(self, pending):
        """Signs pending with W's key, at most once per reply step."""
        if self.tickSigned:
            return
        if not self._current(pending):
            pending.fail()
            return
        self.tickSigned = True
        msg = bytes(self.hab.endorse(pending.serder, gvrsn=Version))
        if len(msg) != pending.length:
            pending.fail()
            return
        pending.sign(msg)

    # --- dispatch --------------------------------------------------------------------

    def handle(self, *, method, path, query, headers, body):
        """Answers one complete request.

        Parameters:
            method (str): HTTP method
            path (str): request path without query
            query (str): the query string, which must be empty
            headers (list): (name, value) pairs as received
            body (bytes): exactly Content-Length bytes"""
        if query:
            return _error(400)
        if path == "/":
            if method == "PUT":
                return self._guarded(self._put, headers, body)
            if method == "POST":
                return self._guarded(self._state, headers, body)
            return _error(405)
        match = _OobiPath.match(path)
        if match is None or match.group(1) != self.binding.aid:
            return _error(404)
        if method != "GET":
            return _error(405)
        return self._guarded(self._oobi)

    def _guarded(self, fn, *pa):
        if self.fault is not None:
            return _error(503)
        self.tickRequests += 1
        if self.tickRequests > self.RequestsPerTick:
            return _error(429)
        try:
            return fn(*pa)
        except _Refusal as ex:
            return _error(ex.status)
        except lmdb.MapFullError:
            return _error(507)
        except (_Fault, WatcherPolicyError, lmdb.Error):
            self._faulted()
            return _error(503)

    def _oobi(self):
        aid = self.binding.aid
        msgs = self.hab.replyToOobi(aid=aid, role=Roles.controller, eids=[])
        if not msgs:
            return _error(404)
        return Reply(status=200, headers=(("Content-Type", CesrType), ("KERI-AID", aid), NoStore),
                     body=bytes(msgs))

    def _state(self, headers, body):
        """POST /: C's signed ksn query about an enrolled O. Answers 200 with
        a deferred W-signed /ksn/W reply of W's accepted state of O."""
        if type(body) not in (bytes, bytearray) or any(type(k) is not str for k, _ in headers):
            raise _Refusal(400)
        names = {k.lower() for k, _ in headers}
        if "transfer-encoding" in names or names & set(_Credentials):
            raise _Refusal(400)
        ctype = self._one(headers, "content-type")
        length = self._one(headers, "content-length")
        dest = self._one(headers, "cesr-destination")
        attachment = self._one(headers, "cesr-attachment")
        if ctype.split(";")[0].strip().lower() != CesrType:
            raise _Refusal(415)
        if len(body) > self.BodyMax:
            raise _Refusal(413)
        if not _Length.match(length) or int(length) != len(body):
            raise _Refusal(400)
        if dest != self.binding.aid:
            raise _Refusal(403)
        try:
            attachment = attachment.encode("ascii")
        except UnicodeError:
            raise _Refusal(400) from None
        oid, us, serder = self._verifyQuery(bytes(body), attachment)
        self._authorize()
        generation = self.active(oid)
        if generation is None:
            raise _Refusal(403)
        live = [p for p in self.replies if p.state in ("waiting", "signed")]
        if len(live) >= self.RepliesMax or any(p.oid == oid for p in live):
            raise _Refusal(429)
        if us <= max(self.queries.get(oid, 0), self.watches[oid][2]):
            raise _Refusal(409)
        now = self._now()
        if now < self.floor:
            raise _Fault("clock rollback")
        if abs(now - us) > self.Skew:
            raise _Refusal(403)
        self._commitQuery(oid, generation, us, serder, now)
        if self.evidence.conflict(oid) is not None:
            raise _Refusal(409)
        obs = self.evidence.observation(oid)
        kever = self.db.kevers.get(oid)
        if (obs is None or kever is None or kever.sn != obs.sn or kever.serder.said != obs.said):
            raise _Refusal(503)
        rpy = eventing.reply(pre=self.binding.aid, route=f"/ksn/{self.binding.aid}",
                             data=kever.state()._asdict(), stamp=_iso(max(now, us)),
                             pvrsn=Version, kind=Kinds.json)
        pending = _PendingReply(service=self, oid=oid, generation=generation, observation=obs,
                                serder=rpy, length=self._replyLength(rpy),
                                deadline=self.monotonic() + self.ReplyTime)
        self.replies.append(pending)
        return Reply(status=200, headers=(("Content-Type", CesrType),), body=b"",
                     stream=pending, length=pending.length)

    def _replyLength(self, serder):
        """The exact length of serder once endorsed by W, without signing."""
        verfer = self.hab.kever.verfers[0]
        blank = Cigar(raw=bytes(64), code=MtrDex.Ed25519_Sig, verfer=verfer)
        return len(eventing.messagize(serder, cigars=[blank], framed=False, nested=False,
                                      gvrsn=Version, genusify=False))

    def _verifyQuery(self, body, attachment):
        """Verifies one complete ksn query, reconstructed as body plus
        attachment: V2 JSON with the exact raw body, canonical strict
        content, exactly one Cigar by C over the original raw, route ksn,
        empty rr and q exactly {i:O,src:W} naming an enrolled subject.
        Returns (oid, dt microseconds, serder)."""
        frame = body + attachment
        ims = bytearray(frame)
        try:
            dom = Parser(version=Version).parseOneBare(ims=ims, framed=True, processive=False)
        except Exception:
            raise _Refusal(400) from None
        if dom is None or ims:
            raise _Refusal(400)
        serder = dom.serder
        if (serder.ilk != "qry" or serder.kind != Kinds.json or serder.pvrsn.major != Version.major
                or bytes(serder.raw) != body):
            raise _Refusal(400)
        try:
            doc = _strictJson(serder.raw, self.BodyMax)
        except WatcherPolicyError:
            raise _Refusal(400) from None
        if (tuple(doc) != _QryKeys or not _depth(doc, self.JsonDepth)
                or json.dumps(doc, separators=(",", ":"), ensure_ascii=False).encode("utf-8") != body):
            raise _Refusal(400)
        for name, val in vars(dom).items():
            if isinstance(val, list) and val and name != "cigars":
                raise _Refusal(400)
        if len(dom.cigars) != 1:
            raise _Refusal(400)
        c = self.binding.controller
        cigar = dom.cigars[0]
        if doc["i"] != c or cigar.verfer is None or cigar.verfer.qb64 != c:
            raise _Refusal(403)
        if not cigar.verfer.verify(cigar.raw, serder.raw):
            raise _Refusal(403)
        if doc["r"] != "ksn":
            raise _Refusal(403)
        q = doc["q"]
        if doc["rr"] != "" or not isinstance(q, dict) or tuple(q) != ("i", "src"):
            raise _Refusal(400)
        if any(type(v) is not str for v in q.values()):
            raise _Refusal(400)
        if q["src"] != self.binding.aid or self.binding.subject(q["i"]) is None:
            raise _Refusal(403)
        try:
            us = _micros(doc["dt"]) if type(doc["dt"]) is str else None
        except Exception:
            us = None
        if us is None:
            raise _Refusal(400)
        return q["i"], us, serder

    def _commitQuery(self, oid, generation, us, serder, now):
        """Rechecks the binding, the enabling add and the query floor, then
        writes query:C:W:O and the clock floor in one Baser transaction."""
        key = self._key(oid, "query")
        value = _canonical(dict(dt=serder.ked["dt"], said=serder.said))
        clock = _clockRaw(max(now, self.floor))
        try:
            with self.db.env.begin(write=True) as txn:
                wdb, raw = self._bindingRaw(txn)
                if raw != self.raw:
                    raise _Fault("binding changed")
                cur = txn.get(self._key(oid), db=wdb)
                doc = None if cur is None else self._decodeRow(bytes(cur))
                if doc is None or not doc["enabled"] or doc["said"] != generation:
                    raise _Refusal(403)
                old = txn.get(key, db=wdb)
                old = None if old is None else bytes(old)
                if old is not None and us <= self._decodeQuery(old):
                    raise _Refusal(409)
                delta = (len(key) + len(value) - (0 if old is None else len(key) + len(old))
                         + len(clock) - len(_clockRaw(self.floor)))
                count = self.count + (1 if old is None else 0)
                if self.usage + delta > Quota - Reserve or count > MaxRows:
                    raise _Refusal(507)
                txn.put(key, value, db=wdb)
                txn.put(ClockKey, clock, db=wdb)
        except lmdb.MapFullError:
            raise _Refusal(507) from None
        except WatcherPolicyError:
            raise _Fault("stored row invalid") from None
        self.usage += delta
        self.count = count
        self.floor = max(now, self.floor)
        self.queries[oid] = us

    # --- PUT / -----------------------------------------------------------------------

    @staticmethod
    def _one(headers, name):
        vals = [v for k, v in headers if k.lower() == name]
        if len(vals) != 1 or type(vals[0]) is not str:
            raise _Refusal(400)
        return vals[0]

    def _put(self, headers, body):
        if type(body) not in (bytes, bytearray) or any(type(k) is not str for k, _ in headers):
            raise _Refusal(400)
        names = {k.lower() for k, _ in headers}
        if "transfer-encoding" in names or "cesr-attachment" in names or names & set(_Credentials):
            raise _Refusal(400)
        ctype = self._one(headers, "content-type")
        length = self._one(headers, "content-length")
        dest = self._one(headers, "cesr-destination")
        if ctype.split(";")[0].strip().lower() != CesrType:
            raise _Refusal(415)
        if len(body) > self.BodyMax:
            raise _Refusal(413)
        if not _Length.match(length) or int(length) != len(body):
            raise _Refusal(400)
        if dest != self.binding.aid:
            raise _Refusal(403)
        body = bytes(body)
        frames = self._frames(body)
        if frames[0][0].serder.ilk == "icp":
            self._history(frames[0][0])
        dom, start, end = frames[-1]
        if dom.serder.ilk != "rpy":
            raise _Refusal(400 if dom.serder.ilk == "icp" else 403)   # history without an update
        frame = body[start:end]
        kind, oid, us, serder = self._verifyFrame(frame)
        return self._update(kind, oid, us, serder, frame)

    def _frames(self, body):
        """At most two complete framed messages, consuming the body exactly."""
        if not body:
            raise _Refusal(400)
        ims = bytearray(body)
        out = []
        parser = Parser(version=Version)
        while ims:
            if len(out) == 2:
                raise _Refusal(400)
            start = len(body) - len(ims)
            try:
                dom = parser.parseOneBare(ims=ims, framed=True, processive=False)
            except Exception:
                raise _Refusal(400) from None
            if dom is None:
                raise _Refusal(400)
            out.append((dom, start, len(body) - len(ims)))
        if len(out) == 2 and out[0][0].serder.ilk != "icp":
            raise _Refusal(400 if out[0][0].serder.ilk == "rpy" else 403)
        return out

    def _history(self, dom):
        """The optional exact preprovisioned C inception: inert history only,
        with its original indexed signatures verified and nothing processed."""
        serder = dom.serder
        c = self.binding.controller
        if serder.ilk != "icp" or serder.pre != c:
            raise _Refusal(403)
        for name, val in vars(dom).items():
            if isinstance(val, list) and val and name not in ("sigers", "frcs"):
                raise _Refusal(400)
        if not dom.sigers or len(dom.frcs) > 1:
            raise _Refusal(400)
        stored = self.db.evts.get(keys=(c, serder.said))
        kever = self.db.kevers.get(c)
        if stored is None or kever is None or bytes(stored.raw) != bytes(serder.raw):
            raise _Refusal(403)
        for siger in dom.sigers:
            if not (0 <= siger.index < len(kever.verfers)
                    and kever.verfers[siger.index].verify(siger.raw, serder.raw)):
                raise _Refusal(403)

    def _verifyFrame(self, frame):
        """Verifies one complete reply frame: V2 JSON, exact size and SAID,
        canonical strict body, exactly one Cigar by C over the original raw,
        route /watcher/W/add or /watcher/W/cut with exactly the allowed
        attributes naming C, an enrolled subject and, for add, its pinned
        label. Returns (kind, oid, dt microseconds, serder)."""
        ims = bytearray(frame)
        try:
            dom = Parser(version=Version).parseOneBare(ims=ims, framed=True, processive=False)
        except Exception:
            raise _Refusal(400) from None
        if dom is None or ims:
            raise _Refusal(400)
        serder = dom.serder
        if serder.ilk != "rpy":
            raise _Refusal(403)
        if (serder.kind != Kinds.json or serder.pvrsn.major != Version.major
                or frame[:serder.size] != bytes(serder.raw)):
            raise _Refusal(400)
        try:
            doc = _strictJson(serder.raw, self.BodyMax)
        except WatcherPolicyError:
            raise _Refusal(400) from None
        if (tuple(doc) != _RpyKeys or not _depth(doc, self.JsonDepth)
                or json.dumps(doc, separators=(",", ":"), ensure_ascii=False).encode("utf-8") != bytes(serder.raw)):
            raise _Refusal(400)
        for name, val in vars(dom).items():
            if isinstance(val, list) and val and name != "cigars":
                raise _Refusal(400)
        if len(dom.cigars) != 1:
            raise _Refusal(400)
        c = self.binding.controller
        cigar = dom.cigars[0]
        if doc["i"] != c or cigar.verfer is None or cigar.verfer.qb64 != c:
            raise _Refusal(403)
        if not cigar.verfer.verify(cigar.raw, serder.raw):
            raise _Refusal(403)
        route = _Route.match(doc["r"]) if type(doc["r"]) is str else None
        if route is None or route.group(1) != self.binding.aid:
            raise _Refusal(403)
        kind, a = route.group(2), doc["a"]
        if not isinstance(a, dict) or set(a) != ({"cid", "oid", "oobi"} if kind == "add" else {"cid", "oid"}):
            raise _Refusal(400)
        if any(type(v) is not str for v in a.values()):
            raise _Refusal(400)
        subject = self.binding.subject(a["oid"])
        if a["cid"] != c or subject is None or (kind == "add" and a["oobi"] != subject.oobi):
            raise _Refusal(403)
        try:
            us = _micros(doc["dt"]) if type(doc["dt"]) is str else None
        except Exception:
            us = None
        if us is None:
            raise _Refusal(400)
        return kind, a["oid"], us, serder

    def _load(self, oid):
        try:
            with self.db.env.begin() as txn:
                wdb = self.db.env.open_db(PolicyDb, txn=txn, create=False)
                raw = txn.get(self._key(oid), db=wdb)
                return None if raw is None else bytes(raw)
        except lmdb.Error:
            raise _Fault("row unreadable") from None

    def _update(self, kind, oid, us, serder, frame):
        """Orders and commits one authorized update."""
        self._authorize()
        old = self._load(oid)
        if old is None:
            if kind == "cut":
                raise _Refusal(409)
            prior = None
        else:
            try:
                doc = self._decodeRow(old)
                pkind, poid, prior, pser = self._verifyFrame(_unb64(doc["frame"]))
            except (WatcherPolicyError, _Refusal):
                raise _Fault("stored update does not verify") from None
            if poid != oid or pser.said != doc["said"]:
                raise _Fault("stored update inconsistent")
        if prior is not None and us <= prior:
            raise _Refusal(409)
        now = self._now()
        if now < self.floor:
            raise _Fault("clock rollback")
        if abs(now - us) > self.Skew:
            raise _Refusal(403)
        key = self._key(oid)
        value = _canonical(dict(dt=serder.ked["dt"], enabled=kind == "add", frame=_b64(frame), said=serder.said))
        if len(value) > RowMax:
            raise _Refusal(413)
        clock = _clockRaw(max(now, self.floor))
        delta = (len(key) + len(value) - (0 if old is None else len(key) + len(old))
                 + len(clock) - len(_clockRaw(self.floor)))
        count = self.count + (1 if old is None else 0)
        limit = Quota if kind == "cut" else Quota - Reserve
        if self.usage + delta > limit or count > MaxRows:
            raise _Refusal(507)
        self._commit(key, value, old, clock)
        self.usage += delta
        self.count = count
        self.floor = max(now, self.floor)
        self.watches[oid] = (serder.said, kind == "add", us)
        return Reply(status=204, headers=(NoStore,), body=b"")

    def commitEvidence(self, *, oid, generation, puts=(), deletes=(), reserve=False):
        """Writes witness evidence rows and the clock floor in one Baser
        transaction, after the binding and, with generation, oid's accepted
        enabling add are rechecked inside it. Returns False, writing nothing,
        when that add is no longer generation. The quota leaves the reserve to
        cuts and, with reserve, conflict latches.

        Raises:
            _Refusal(507): quota, row limit or map full; nothing written
            _Fault: clock rollback, a changed binding or store failure"""
        if self.fault is not None:
            raise _Fault("faulted")
        now = self._now()
        if now < self.floor:
            raise _Fault("clock rollback")
        clock = _clockRaw(now)
        try:
            with self.db.env.begin(write=True) as txn:
                wdb, raw = self._bindingRaw(txn)
                if raw != self.raw:
                    raise _Fault("binding changed")
                if generation is not None:
                    cur = txn.get(self._key(oid), db=wdb)
                    doc = None if cur is None else self._decodeRow(bytes(cur))
                    if doc is None or not doc["enabled"] or doc["said"] != generation:
                        return False
                delta, count = len(clock) - len(_clockRaw(self.floor)), self.count
                for key, value in puts:
                    old = txn.get(key, db=wdb)
                    delta += len(key) + len(value) - (0 if old is None else len(key) + len(old))
                    count += old is None
                for key in deletes:
                    old = txn.get(key, db=wdb)
                    if old is not None:
                        delta -= len(key) + len(old)
                        count -= 1
                if self.usage + delta > (Quota if reserve else Quota - Reserve) or count > MaxRows:
                    raise _Refusal(507)
                for key, value in puts:
                    txn.put(key, value, db=wdb)
                for key in deletes:
                    txn.delete(key, db=wdb)
                txn.put(ClockKey, clock, db=wdb)
        except lmdb.MapFullError:
            raise _Refusal(507) from None
        except (lmdb.Error, WatcherPolicyError):
            raise _Fault("evidence commit failed") from None
        self.usage += delta
        self.count = count
        self.floor = now
        return True

    def _commit(self, key, value, old, clock):
        """Rechecks the grant and binding, then writes the row and the clock
        floor in one Baser transaction if the row is still the one ordered."""
        self._authorize()
        with self.db.env.begin(write=True) as txn:
            wdb, raw = self._bindingRaw(txn)
            if raw != self.raw:
                raise _Fault("binding changed")
            cur = txn.get(key, db=wdb)
            if (None if cur is None else bytes(cur)) != old:
                raise _Fault("row changed")
            txn.put(key, value, db=wdb)
            txn.put(ClockKey, clock, db=wdb)


class WatchSink:
    """Falcon sink adapting every request to WatchService.handle. Headers
    arrive single valued: the bounded servant refused duplicates first."""

    def __init__(self, service):
        self.service = service

    def __call__(self, req, rep, **kwa):
        headers = list(req.headers.items())
        body = req.bounded_stream.read() if req.method in ("PUT", "POST") else b""
        reply = self.service.handle(method=req.method, path=req.path, query=req.query_string,
                                    headers=headers, body=body)
        rep.status = falcon.code_to_http_status(reply.status)
        for name, value in reply.headers:
            if name.lower() == "content-type":
                rep.content_type = value
            else:
                rep.set_header(name, value)
        if reply.stream is not None:
            rep.content_length = reply.length
            rep.stream = reply.stream
        elif reply.status not in (204, 304):
            rep.data = bytes(reply.body)


class _PendingReply:
    """One accepted state request's deferred reply body: an iterable that
    yields empty bytes until ReplyDoer signs it, then exactly its promised
    length once, after a final currency recheck. On failure it overrides
    the unsent 200 head with an empty 503 through the hio responder's
    _status and _headers hooks."""

    def __init__(self, *, service, oid, generation, observation, serder, length, deadline):
        self.service = service
        self.oid = oid
        self.generation = generation
        self.observation = observation
        self.serder = serder
        self.length = length
        self.deadline = deadline
        self.state = "waiting"          # waiting, signed, sent or failed
        self.frame = None
        self._status = None
        self._headers = {}

    def sign(self, frame):
        if self.state == "waiting":
            self.frame = frame
            self.state = "signed"

    def fail(self):
        if self.state in ("waiting", "signed"):
            self.frame = None
            self.state = "failed"
            self._status = "503 Service Unavailable"
            self._headers = {"content-length": "0"}

    def __iter__(self):
        return self

    def __next__(self):
        if self.state == "signed":
            if not self.service._current(self):
                self.fail()
            else:
                frame, self.frame, self.state = self.frame, None, "sent"
                return frame
        if self.state in ("sent", "failed"):
            raise StopIteration
        return b""


def watchApp(service, errorHandler):
    """A fresh Falcon app, CORS off, every path through WatchSink."""
    app = falcon.App(cors_enable=False)
    app.add_error_handler(Exception, errorHandler)
    app.add_sink(WatchSink(service), prefix="/")
    return app


class EvidenceDoer(doing.Doer):
    """Evidence step for the watch graph, every Doist tick (tock 0.0): the
    maintenance recheck at most every CheckTime seconds, then one tick of the
    service's EvidenceEngine, which owns and drives every witness client.
    Raising ends the graph; exit closes every client."""

    CheckTime = 0.25

    def __init__(self, service, tock=0.0, **kwa):
        super().__init__(tock=tock, **kwa)
        self.service = service
        self.checked = None

    def recur(self, tyme):
        now = self.service.monotonic()
        if self.checked is None or now - self.checked >= self.CheckTime or self.service.fault is not None:
            self.service.check()
            self.checked = now
        self.service.evidence.recur()
        return False

    def exit(self):
        self.service.evidence.close()


class ReplyDoer(doing.Doer):
    """Reply step for the watch graph, every tock (0.25 s): services pending
    signed state replies; raising ends the graph."""

    def __init__(self, service, tock=0.25, **kwa):
        super().__init__(tock=tock, **kwa)
        self.service = service

    def recur(self, tyme):
        self.service.serviceReplies()
        return False
