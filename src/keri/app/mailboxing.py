# -*- encoding: utf-8 -*-
"""
keri.app.mailboxing module

M1 standalone mailbox library (docs/decisions/work-packets/P7-M1-mailbox.md).

This module owns the offline provisioning boundary (provisionMailbox,
readMailboxPolicy), the strict binding decoder and the live deny-only control
R/mailbox-deny.json. It imports no CLI module.

The binding lives in the opt-in Baser named database ``m1policy.`` under the
single key ``binding``. Absence is valid only for a witness; presence, even
corrupt or empty, forbids witness use. Only lmdb.NotFoundError from an
``open_db(create=False)`` read is treated as absence.
"""
import datetime
import json
import os
import re
import secrets
import stat
import time
from dataclasses import dataclass

import falcon
import lmdb
from hio.base import doing

from ..kering import Roles, Kinds, Version
from ..core import Prefixer, Parser, SerderKERI
from ..help import helping
from ..peer.exchanging import serializeParsedSubstream
from .forwarding import ForwardHandler
from .storing import (Mailboxer, DeliveryDuplicate, DeliveryReplayFull, DeliveryFull, DeliveryClockError,
                      DeliveryIntegrityError)

PolicyDb = b"m1policy."
PolicyKey = b"binding"
PolicyMax = 65536
DenyName = "mailbox-deny.json"
DenyMax = 4096
Topics = ("/challenge", "/credential", "/delegate", "/multisig", "/receipt", "/replay")
MaxGrants = 32
MaxSenders = 16

_Qb64 = re.compile(r"\A[A-Za-z0-9_-]{44}\Z")
_Epoch = re.compile(r"\A[0-9a-f]{32}\Z")
_Name = re.compile(r"\A[A-Za-z0-9_.-]{1,255}\Z")
_Loopback = re.compile(r"\Ahttp://127\.0\.0\.1:([0-9]{1,5})/\Z")
_Immutable = ("v", "role", "root", "name", "base", "alias", "aid", "root_dev", "root_ino")


class MailboxPolicyError(Exception):
    """The mailbox binding, its evidence or its deny control is absent, unsafe,
    inconsistent or refused. Fail closed. Messages carry no peer data."""


class MailboxPartialError(MailboxPolicyError):
    """Provisioning was interrupted. Quarantined for offline inspection; it is
    never completed automatically."""


@dataclass(frozen=True)
class Grant:
    recipient: str
    end_said: str
    senders: tuple
    topics: tuple


@dataclass(frozen=True)
class Binding:
    v: int
    role: str
    root: str
    name: str
    base: str
    alias: str
    aid: str
    root_dev: int
    root_ino: int
    epoch: str
    grants: tuple

    @property
    def recipients(self):
        return frozenset(g.recipient for g in self.grants)

    def grant(self, recipient):
        for g in self.grants:
            if g.recipient == recipient:
                return g
        return None


# --- strict decoding ----------------------------------------------------------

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
    """Decodes one closed JSON object: UTF-8, no BOM, no floats, no NaN or
    Infinity, no duplicate keys, no leading or trailing data."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > limit or raw[:3] == b"\xef\xbb\xbf":
        raise MailboxPolicyError("malformed document")
    try:
        text = bytes(raw).decode("utf-8")
        doc, end = json.JSONDecoder(object_pairs_hook=_pairs, parse_float=_noFloat,
                                    parse_constant=_noConstant).raw_decode(text)
    except (ValueError, RecursionError):
        raise MailboxPolicyError("malformed document") from None
    if end != len(text) or not isinstance(doc, dict):
        raise MailboxPolicyError("malformed document")
    return doc


def _keys(doc, keys):
    if not isinstance(doc, dict) or set(doc) != set(keys):
        raise MailboxPolicyError("unexpected fields")


def _int(val):
    if type(val) is not int or val < 0:
        raise MailboxPolicyError("invalid integer")
    return val


def _str(val, pattern=None):
    if type(val) is not str or (pattern is not None and not pattern.match(val)):
        raise MailboxPolicyError("invalid string")
    return val


def _sortedUnique(val, check, lo, hi):
    if type(val) is not list or not lo <= len(val) <= hi:
        raise MailboxPolicyError("invalid list")
    for item in val:
        check(item)
    if val != sorted(set(val)):
        raise MailboxPolicyError("list not sorted and unique")
    return tuple(val)


def _topic(val):
    if type(val) is not str or val not in Topics:
        raise MailboxPolicyError("invalid topic")


def _aid(val):
    _str(val, _Qb64)


def decodeBinding(raw):
    """Returns an immutable Binding from the strict UTF-8 JSON policy value,
    or raises MailboxPolicyError."""
    doc = _strictJson(raw, PolicyMax)
    _keys(doc, _Immutable + ("epoch", "grants"))
    if type(doc["v"]) is not int or doc["v"] != 1 or doc["role"] != "mailbox":
        raise MailboxPolicyError("unsupported binding version or role")
    root = _str(doc["root"])
    name, base, alias = _str(doc["name"], _Name), _str(doc["base"]), _str(doc["alias"], _Name)
    if base and not _Name.match(base):
        raise MailboxPolicyError("invalid base")
    grants = doc["grants"]
    if type(grants) is not list or not 1 <= len(grants) <= MaxGrants:
        raise MailboxPolicyError("invalid grants")
    out = []
    for g in grants:
        _keys(g, ("recipient", "end_said", "senders", "topics"))
        out.append(Grant(recipient=_str(g["recipient"], _Qb64), end_said=_str(g["end_said"], _Qb64),
                         senders=_sortedUnique(g["senders"], _aid, 1, MaxSenders),
                         topics=_sortedUnique(g["topics"], _topic, 1, len(Topics))))
    recipients = [g.recipient for g in out]
    if recipients != sorted(set(recipients)):
        raise MailboxPolicyError("grants not sorted and unique by recipient")
    return Binding(v=1, role="mailbox", root=root, name=name, base=base, alias=alias,
                   aid=_str(doc["aid"], _Qb64), root_dev=_int(doc["root_dev"]), root_ino=_int(doc["root_ino"]),
                   epoch=_str(doc["epoch"], _Epoch), grants=tuple(out))


def _encodeBinding(b):
    doc = dict(v=b.v, role=b.role, root=b.root, name=b.name, base=b.base, alias=b.alias, aid=b.aid,
               root_dev=b.root_dev, root_ino=b.root_ino, epoch=b.epoch,
               grants=[dict(recipient=g.recipient, end_said=g.end_said, senders=list(g.senders),
                            topics=list(g.topics)) for g in b.grants])
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(raw) > PolicyMax:
        raise MailboxPolicyError("binding too large")
    return raw


# --- the Baser reservation -------------------------------------------------------

def readMailboxPolicy(db):
    """Returns the Binding in db's m1policy. reservation, or None when the
    named database is absent. Opens it with create=False in a read transaction
    only. Presence with a missing, empty or corrupt value raises
    MailboxPolicyError; so does any LMDB error other than absence."""
    try:
        with db.env.begin() as txn:
            try:
                pdb = db.env.open_db(PolicyDb, txn=txn, create=False)
            except lmdb.NotFoundError:
                return None
            raw = txn.get(PolicyKey, db=pdb)
            raw = None if raw is None else bytes(raw)
    except lmdb.Error:
        raise MailboxPolicyError("policy reservation unreadable") from None
    if not raw:
        raise MailboxPolicyError("policy reservation empty")
    return decodeBinding(raw)


def assertWitnessEligible(db):
    """Raises MailboxPolicyError unless db carries no mailbox reservation.
    A present reservation, even corrupt, forbids witness use."""
    if readMailboxPolicy(db) is not None:
        raise MailboxPolicyError("store is reserved for a mailbox")


def _replayPresent(mbx):
    with mbx.env.begin() as txn:
        try:
            mbx.env.open_db(Mailboxer.ReplayDb, txn=txn, create=False)
        except lmdb.NotFoundError:
            return False
        return True


def _mailboxEmpty(mbx):
    with mbx.env.begin() as txn:
        return not (txn.cursor(db=mbx.tpcs.sdb).first() or txn.cursor(db=mbx.msgs.sdb).first())


# --- evidence ------------------------------------------------------------------------

def _rootDescriptor(b):
    if not os.path.isabs(b.root) or os.path.normpath(b.root) != b.root or os.path.realpath(b.root) != b.root:
        raise MailboxPolicyError("root is not an exact absolute path")
    try:
        st = os.stat(b.root, follow_symlinks=False)
    except OSError:
        raise MailboxPolicyError("root unavailable") from None
    if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != (b.root_dev, b.root_ino):
        raise MailboxPolicyError("root identity changed")


def _checkStores(db, mbx, b):
    """The open stores are exactly the binding's, under its root, and M is the
    sole accepted local identifier: nontransferable, one key, no next keys,
    not a group, delegation or Signify identifier."""
    _rootDescriptor(b)
    parts = [b.root, "keri", "db"] + ([b.base] if b.base else []) + [b.name]
    mparts = [b.root, "keri", "mbx"] + ([b.base] if b.base else []) + [b.alias]
    if db.path != os.path.join(*parts) or mbx.path != os.path.join(*mparts):
        raise MailboxPolicyError("stores are not the binding's")
    habs = list(db.habs.getTopItemIter())
    if len(habs) != 1:
        raise MailboxPolicyError("exactly one local identifier is required")
    (keys, rec), = habs
    if (keys != (b.aid,) or rec.hid != b.aid or rec.name != b.alias
            or any(x is not None for x in (rec.mid, rec.smids, rec.rmids, rec.sid))):
        raise MailboxPolicyError("local identifier does not match the binding")
    _soleKey(db, b.aid)
    ends = db.ends.get(keys=(b.aid, Roles.controller, b.aid))
    if ends is None or ends.allowed is not True or ends.enabled is False:
        raise MailboxPolicyError("controller grant missing")
    loc = db.locs.get(keys=(b.aid, "http"))
    m = None if loc is None else _Loopback.match(loc.url)
    if m is None or not 1 <= int(m.group(1)) <= 65535 or db.locs.get(keys=(b.aid, "tcp")) is not None:
        raise MailboxPolicyError("location is not exact loopback HTTP only")


def _soleKey(db, aid):
    try:
        if Prefixer(qb64=aid).transferable:
            raise MailboxPolicyError("identifier is transferable")
    except MailboxPolicyError:
        raise
    except Exception:
        raise MailboxPolicyError("invalid identifier") from None
    kever = db.kevers.get(aid)
    if (kever is None or [v.qb64 for v in kever.verfers] != [aid] or kever.ndigers
            or kever.delpre or kever.wits):
        raise MailboxPolicyError("identifier has no accepted single-key state")


def checkGrant(db, aid, grant):
    """Verifies one recipient grant against accepted Baser evidence: the end
    record allowed and enabled, eans pinned to end_said, the stored
    /end/role/add reply naming exactly (recipient, mailbox, M), signed by the
    recipient's sole key, and accepted state for every sender."""
    rec = grant.recipient
    if rec == aid:
        raise MailboxPolicyError("self-asserted grant")
    _soleKey(db, rec)
    end = db.ends.get(keys=(rec, Roles.mailbox, aid))
    if end is None or end.allowed is not True or end.enabled is False:
        raise MailboxPolicyError("grant not allowed")
    ean = db.eans.get(keys=(rec, Roles.mailbox, aid))
    if ean is None or ean.qb64 != grant.end_said:
        raise MailboxPolicyError("grant evidence not pinned")
    serder = db.rpys.get(keys=(grant.end_said,))
    if (serder is None or serder.said != grant.end_said or serder.ked.get("r") != "/end/role/add"
            or serder.ked.get("a") != dict(cid=rec, role=Roles.mailbox, eid=aid)):
        raise MailboxPolicyError("grant reply does not match")
    sigs = [(v, c) for v, c in db.scgs.get(keys=(grant.end_said,)) if v.qb64 == rec]
    if len(sigs) != 1 or not sigs[0][0].verify(sigs[0][1].raw, serder.raw):
        raise MailboxPolicyError("grant not signed by its recipient")
    for sender in grant.senders:
        if sender == aid:
            raise MailboxPolicyError("sender is the mailbox")
        _soleKey(db, sender)


# --- provisioning ----------------------------------------------------------------

def _nowMicros():
    return time.time_ns() // 1000


def provisionMailbox(*, db, mbx, binding, grants, expected_epoch=None, clear=()):
    """Offline provisioning under the caller's exclusive custody.

    First provisioning (expected_epoch None) requires absent markers, an
    empty mailbox and no deny control. It writes the Baser reservation first,
    initializes m1seen. in mbx next and publishes the matching deny control
    last. A revision requires the exact current epoch, a fresh epoch and
    unchanged root and identity fields; it replaces the binding atomically,
    keeps every delivery and replay record, and republishes the deny control
    carrying retained recipients' denials except those in clear.

    Parameters:
        db (Baser), mbx (Mailboxer): open writable stores of the dedicated root
        binding (dict): every binding field except grants
        grants (list[dict]): recipient grants
        expected_epoch (str | None): current epoch for a revision
        clear (Iterable[str]): denials to drop in a revision

    Returns:
        binding (Binding): the provisioned binding"""
    if not isinstance(binding, dict) or "grants" in binding:
        raise MailboxPolicyError("binding must be a dict without grants")
    b = decodeBinding(json.dumps(dict(binding, grants=grants), sort_keys=True).encode("utf-8"))
    _checkStores(db, mbx, b)
    for g in b.grants:
        checkGrant(db, b.aid, g)
    raw = _encodeBinding(b)
    denyPath = os.path.join(b.root, DenyName)

    if expected_epoch is None:
        if readMailboxPolicy(db) is not None or _replayPresent(mbx) or not _mailboxEmpty(mbx):
            raise MailboxPolicyError("store already carries mailbox or service history")
        if os.path.lexists(denyPath):
            raise MailboxPolicyError("deny control already present")
        with db.env.begin(write=True) as txn:
            try:
                db.env.open_db(PolicyDb, txn=txn, create=False)
            except lmdb.NotFoundError:
                pass
            else:
                raise MailboxPolicyError("policy reservation already present")
            pdb = db.env.open_db(PolicyDb, txn=txn, create=True)
            txn.put(PolicyKey, raw, db=pdb, overwrite=False)
        mbx.initDelivery(now=_nowMicros())
        _publish(b, revoked=(), replace=False)
        return b

    old = checkMailboxProvisioned(db=db, mbx=mbx)
    if any(getattr(old, f) != getattr(b, f) for f in _Immutable):
        raise MailboxPolicyError("root and identity fields are immutable")
    if b.epoch == old.epoch:
        raise MailboxPolicyError("revision needs a fresh epoch")
    clear = frozenset(clear)
    carried = sorted((readMailboxDeny(binding=old) & b.recipients) - clear)
    with db.env.begin(write=True) as txn:
        pdb = db.env.open_db(PolicyDb, txn=txn, create=False)
        cur = txn.get(PolicyKey, db=pdb)
        if cur is None or decodeBinding(bytes(cur)).epoch != expected_epoch:
            raise MailboxPolicyError("expected epoch does not match")
        txn.put(PolicyKey, raw, db=pdb)
    _publish(b, revoked=carried, replace=True)
    return b


def checkMailboxProvisioned(*, db, mbx):
    """Returns the Binding when the root is completely provisioned: the
    reservation, the stores, m1seen. and a matching deny control. A
    reservation without the later steps raises MailboxPartialError."""
    b = readMailboxPolicy(db)
    if b is None:
        raise MailboxPolicyError("not provisioned")
    _checkStores(db, mbx, b)
    if not _replayPresent(mbx) or not os.path.lexists(os.path.join(b.root, DenyName)):
        raise MailboxPartialError("provisioning incomplete")
    readMailboxDeny(binding=b)
    return b


# --- the live deny control -----------------------------------------------------------

def _openRoot(root):
    try:
        return os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise MailboxPolicyError("root unavailable") from None


def _ident(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_nlink, st.st_size, st.st_mtime_ns,
            st.st_ctime_ns)


def _readDenyRaw(dfd):
    try:
        fd = os.open(DenyName, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
    except OSError:
        raise MailboxPolicyError("deny control unavailable") from None
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1
                or before.st_size > DenyMax):
            raise MailboxPolicyError("deny control unsafe")
        data = bytearray()
        while len(data) <= DenyMax:
            chunk = os.read(fd, DenyMax + 1 - len(data))
            if not chunk:
                break
            data.extend(chunk)
        after = os.fstat(fd)
        path = os.stat(DenyName, dir_fd=dfd, follow_symlinks=False)
        if (_ident(before) != _ident(after) or (path.st_dev, path.st_ino) != (before.st_dev, before.st_ino)
                or len(data) != before.st_size):
            raise MailboxPolicyError("deny control changed while read")
        return bytes(data)
    except OSError:
        raise MailboxPolicyError("deny control unreadable") from None
    finally:
        os.close(fd)


def _decodeDeny(raw):
    doc = _strictJson(raw, DenyMax)
    _keys(doc, ("v", "epoch", "revoked"))
    if type(doc["v"]) is not int or doc["v"] != 1:
        raise MailboxPolicyError("unsupported deny control")
    return _str(doc["epoch"], _Epoch), frozenset(_sortedUnique(doc["revoked"], _aid, 0, MaxGrants))


def readMailboxDeny(*, binding, latched=frozenset()):
    """Reads R/mailbox-deny.json relative to the retained root and returns the
    revoked recipient set. Fails closed when the control is missing, unsafe,
    changed during the read, malformed, for another epoch, names a recipient
    outside the binding, or drops a latched denial (rollback)."""
    dfd = _openRoot(binding.root)
    try:
        st = os.fstat(dfd)
        if (st.st_dev, st.st_ino) != (binding.root_dev, binding.root_ino):
            raise MailboxPolicyError("root identity changed")
        epoch, revoked = _decodeDeny(_readDenyRaw(dfd))
    finally:
        os.close(dfd)
    if epoch != binding.epoch or not revoked <= binding.recipients:
        raise MailboxPolicyError("deny control does not match the binding")
    if not frozenset(latched) <= revoked:
        raise MailboxPolicyError("deny control rolled back")
    return revoked


def _writeDeny(dfd, epoch, revoked):
    raw = json.dumps(dict(v=1, epoch=epoch, revoked=sorted(revoked)), sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    tmp = f".{DenyName}.{secrets.token_hex(8)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
    try:
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(raw)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, DenyName, src_dir_fd=dfd, dst_dir_fd=dfd)
    except BaseException:
        try:
            os.unlink(tmp, dir_fd=dfd)
        except OSError:
            pass
        raise
    os.fsync(dfd)


def _publish(b, revoked, replace):
    dfd = _openRoot(b.root)
    try:
        if not replace and os.path.lexists(os.path.join(b.root, DenyName)):
            raise MailboxPolicyError("deny control already present")
        _writeDeny(dfd, b.epoch, revoked)
    finally:
        os.close(dfd)


def publishMailboxDeny(*, root, epoch, revoked):
    """Operator publication of a denial superset for the current epoch: a
    same-directory private temporary, fsync, atomic replace and directory
    fsync. Narrowing, a different epoch or a missing control is refused."""
    _str(epoch, _Epoch)
    revoked = sorted(set(revoked))
    for r in revoked:
        _aid(r)
    dfd = _openRoot(root)
    try:
        cur, have = _decodeDeny(_readDenyRaw(dfd))
        if cur != epoch or not have <= frozenset(revoked):
            raise MailboxPolicyError("only a superset for the current epoch may be published")
        _writeDeny(dfd, epoch, revoked)
    finally:
        os.close(dfd)


# --- the request plane ----------------------------------------------------------------

CesrType = "application/cesr"
EventStreamType = "text/event-stream"
NoStore = ("Cache-Control", "no-store")


@dataclass(frozen=True)
class Reply:
    """One framework-free response.

    Attributes:
        status (int): HTTP status
        headers (tuple): (name, value) pairs
        body (bytes | iterator): payload, or a stream iterator for 200 SSE"""
    status: int
    headers: tuple
    body: object


def _error(status):
    return Reply(status=status, headers=(NoStore,), body=b"")


class _Refusal(Exception):
    """A request is refused with one status. Carries no peer data."""

    def __init__(self, status):
        super().__init__(status)
        self.status = status


_Groups = {  # parsed attachment groups allowed per accepted message shape
    "qry": frozenset({"cigars"}),
    "exn": frozenset({"cigars", "nests"}),
    "icp": frozenset({"sigers", "frcs"}),
}
_Epoch0 = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
_Length = re.compile(r"\A[0-9]{1,5}\Z")
_OobiPath = re.compile(r"\A/oobi/([^/]+)/controller\Z")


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


class MailboxService:
    """The M1 request plane over one completely provisioned root.

    Single threaded under the existing Doist; no LMDB transaction crosses a
    yield. handle() answers one complete request with a Reply; a 200 read
    reply carries a private stream iterator bound to one sender, epoch and
    immutable topic set. check() is the maintenance recheck: it rereads the
    deny control, prunes replay markers and raises once the service faults.
    Policy or integrity uncertainty latches a fault: every later request
    gets 503 and check() raises, which ends the graph.

    Parameters:
        hby (Habery), hab (Hab), mbx (Mailboxer): the admitted open stores
        diagnostic (callable): sink for fixed codes
        clock (callable): UTC microseconds
        monotonic (callable): monotonic seconds"""

    BodyMax = 16384
    AttachMax = 24576
    ChildMax = 8192
    JsonDepth = 16
    Skew = 30_000_000          # microseconds either side of UTC
    StreamLife = 25.0          # seconds
    Retry = 5000               # milliseconds
    StreamsTotal = 16
    StreamsPerRecipient = 2
    EventsPerTick = 4
    TopicsMax = len(Topics)

    def __init__(self, *, hby, hab, mbx, diagnostic, clock=None, monotonic=None):
        if not callable(diagnostic):
            raise TypeError("diagnostic must be callable")
        self.hby, self.hab, self.mbx = hby, hab, mbx
        self.db = hby.db
        self.diagnostic = diagnostic
        self.clock = clock if clock is not None else (lambda: time.time_ns() // 1000)
        self.monotonic = monotonic if monotonic is not None else time.monotonic
        self.binding = checkMailboxProvisioned(db=self.db, mbx=mbx)
        if hab.pre != self.binding.aid:
            raise MailboxPolicyError("hab is not the bound mailbox identifier")
        self.counts = mbx.loadDelivery(now=self._now())
        self.latched = readMailboxDeny(binding=self.binding)
        self.forwards = ForwardHandler(hby=hby, mbx=None)
        self.streams = set()
        self.opened = 0            # stream sequence for fair rotation
        self.rotation = 0
        self.tickEvents = 0
        self.fault = None

    # --- policy -------------------------------------------------------------------

    def _now(self):
        try:
            now = self.clock()
        except Exception:
            raise DeliveryClockError("clock unavailable") from None
        if type(now) is not int or now <= 0:
            raise DeliveryClockError("clock unavailable")
        return now

    def _faulted(self):
        if self.fault is None:
            self.fault = "policy"
            try:
                self.diagnostic("mailbox.policy.fault")
            except Exception:
                pass
            for stream in list(self.streams):
                stream.close()

    def _revoked(self):
        """Rereads the deny control. Any failure faults the service."""
        try:
            self.latched = readMailboxDeny(binding=self.binding, latched=self.latched)
        except MailboxPolicyError:
            self._faulted()
            raise
        return self.latched

    def _grant(self, recipient):
        """Returns the live grant for recipient or refuses 403: present in the
        binding, not revoked, and its accepted evidence still current."""
        grant = self.binding.grant(recipient) if type(recipient) is str else None
        if grant is None or recipient in self._revoked():
            raise _Refusal(403)
        try:
            checkGrant(self.db, self.binding.aid, grant)
        except MailboxPolicyError:
            raise _Refusal(403) from None
        return grant

    def live(self, recipient):
        """True while recipient may still receive output. False after a fault."""
        if self.fault is not None:
            return False
        try:
            self._grant(recipient)
        except (_Refusal, MailboxPolicyError):
            return False
        return True

    def beginTick(self):
        """Called by the transport once per server tick: renews the global
        event budget and advances the fair stream rotation."""
        self.tickEvents = 0
        self.rotation += 1

    def mayEmit(self, stream):
        """True while the tick budget lasts and stream is inside this tick's
        rotation window of EventsPerTick streams."""
        if self.tickEvents >= self.EventsPerTick:
            return False
        n = len(self.streams)
        if n <= self.EventsPerTick:
            return True
        ordered = sorted(self.streams, key=lambda s: s.seq)
        offset = (self.rotation * self.EventsPerTick) % n
        return (ordered.index(stream) - offset) % n < self.EventsPerTick

    def check(self):
        """Maintenance recheck, at least every 250 ms of scheduled service:
        rereads the deny control, prunes expired replay markers and reaps
        streams past their lifetime whose connection stopped iterating."""
        if self.fault is not None:
            raise MailboxPolicyError("mailbox service faulted")
        self._revoked()
        self.mbx.pruneReplay(now=self._now(), counts=self.counts)
        now = self.monotonic()
        for stream in list(self.streams):
            if now - stream.start > self.StreamLife:
                stream.close()

    # --- dispatch -------------------------------------------------------------------

    def handle(self, *, method, path, headers, body):
        """Answers one complete request.

        Parameters:
            method (str): HTTP method
            path (str): request path without query
            headers (list): (name, value) pairs as received, duplicates kept
            body (bytes): exactly Content-Length bytes"""
        if path == "/":
            if method != "POST":
                return _error(405)
            return self._guarded(self._post, headers, body)
        match = _OobiPath.match(path)
        if match is None:
            return _error(404)
        if method != "GET":
            return _error(405)
        if match.group(1) != self.binding.aid:
            return _error(404)
        return self._guarded(self._oobi)

    def _guarded(self, fn, *pa):
        if self.fault is not None:
            return _error(503)
        try:
            return fn(*pa)
        except _Refusal as ex:
            return _error(ex.status)
        except DeliveryDuplicate:
            return _error(409)
        except (DeliveryReplayFull, DeliveryClockError):
            return _error(503)
        except DeliveryFull:
            return _error(507)
        except (MailboxPolicyError, DeliveryIntegrityError):
            self._faulted()
            return _error(503)

    def _oobi(self):
        aid = self.binding.aid
        msgs = self.hab.replyToOobi(aid=aid, role=Roles.controller, eids=[])
        if not msgs:
            return _error(404)
        return Reply(status=200, headers=(("Content-Type", CesrType), ("KERI-AID", aid), NoStore),
                     body=bytes(msgs))

    # --- POST / ---------------------------------------------------------------------

    @staticmethod
    def _one(headers, name):
        vals = [v for k, v in headers if type(k) is str and k.lower() == name]
        if len(vals) != 1 or type(vals[0]) is not str:
            raise _Refusal(400)
        return vals[0]

    def _post(self, headers, body):
        if type(body) not in (bytes, bytearray) or any(type(k) is not str or k.lower() == "transfer-encoding"
                                                        for k, _ in headers):
            raise _Refusal(400)
        ctype = self._one(headers, "content-type")
        length = self._one(headers, "content-length")
        attach = self._one(headers, "cesr-attachment")
        dest = self._one(headers, "cesr-destination")
        if ctype.split(";")[0].strip().lower() != CesrType:
            raise _Refusal(415)
        if len(body) > self.BodyMax or len(attach) > self.AttachMax:
            raise _Refusal(413)
        if not _Length.match(length) or int(length) != len(body):
            raise _Refusal(400)
        if dest != self.binding.aid:
            raise _Refusal(403)
        serder, dom = self._frame(bytes(body), attach)
        if serder.ilk == "qry":
            return self._read(serder, dom)
        if serder.ilk == "exn":
            return self._forward(serder, dom)
        if serder.ilk == "icp":
            return self._introduce(serder, dom)
        raise _Refusal(403)

    def _frame(self, body, attach):
        """One complete JSON V2 outer message plus its attachment, parsed
        without dispatch. 400 for anything else."""
        try:
            atc = attach.encode("ascii")
            doc = _strictJson(body, self.BodyMax)
        except (UnicodeError, MailboxPolicyError):
            raise _Refusal(400) from None
        if not _depth(doc, self.JsonDepth):
            raise _Refusal(400)
        try:
            serder = SerderKERI(raw=body)
            if serder.size != len(body) or serder.kind != Kinds.json or serder.pvrsn.major != Version.major:
                raise _Refusal(400)
            ims = bytearray(body + atc)
            dom = Parser(version=Version).parseOneBare(ims=ims, framed=True, processive=False)
        except _Refusal:
            raise
        except Exception:
            raise _Refusal(400) from None
        if ims or dom.serder.raw != serder.raw:
            raise _Refusal(400)
        allowed = _Groups.get(serder.ilk)
        if allowed is None:
            raise _Refusal(403)
        for name, val in vars(dom).items():
            if isinstance(val, list) and val and name not in allowed:
                raise _Refusal(400)
        return serder, dom

    def _authenticate(self, serder, dom):
        """Returns (sender, dt microseconds): exactly one Cigar by the sender's
        own sole key over the exact outer raw, accepted current state and a
        signed dt within the freshness window."""
        if len(dom.cigars) != 1:
            raise _Refusal(400)
        cigar = dom.cigars[0]
        sender = serder.ked.get("i")
        if type(sender) is not str or cigar.verfer is None or cigar.verfer.qb64 != sender:
            raise _Refusal(403)
        try:
            _soleKey(self.db, sender)
        except MailboxPolicyError:
            raise _Refusal(403) from None
        if not cigar.verfer.verify(cigar.raw, serder.raw):
            raise _Refusal(403)
        try:
            us = (helping.fromIso8601(serder.ked["dt"]) - _Epoch0) // datetime.timedelta(microseconds=1)
        except Exception:
            raise _Refusal(400) from None
        if abs(self._now() - us) > self.Skew:
            raise _Refusal(403)
        return sender, us

    def _forward(self, serder, dom):
        if serder.ked.get("r") != "/fwd":
            raise _Refusal(403)
        sender, us = self._authenticate(serder, dom)
        q = serder.ked.get("q")
        if not isinstance(q, dict) or type(q.get("pre")) is not str or type(q.get("topic")) is not str:
            raise _Refusal(400)
        recipient, topic = q["pre"], q["topic"]
        grant = self._grant(recipient)
        if sender not in grant.senders or "/" in topic or "/" + topic not in grant.topics:
            raise _Refusal(403)
        if len(dom.nests) != 1:
            raise _Refusal(400)
        child = dom.nests[0]
        if len(child.serder.raw) > self.ChildMax:
            raise _Refusal(413)
        try:
            verified = self.forwards.verify(serder, nests=[child])
        except Exception:
            verified = False
        if not verified:
            raise _Refusal(400)
        payload = bytes(serializeParsedSubstream(child))
        if len(payload) > self.ChildMax:
            raise _Refusal(413)
        try:
            payload.decode("utf-8")
        except UnicodeError:
            raise _Refusal(400) from None
        if b"\r" in payload or b"\n" in payload or b"\x00" in payload:
            raise _Refusal(400)
        self._grant(recipient)                    # recheck at the durable boundary
        self.mbx.appendDelivery(topic=f"{recipient}/{topic}", msg=payload, sender=sender, said=serder.said,
                                expiry=us + self.Skew, now=self._now(), counts=self.counts)
        return Reply(status=204, headers=(NoStore,), body=b"")

    def _read(self, serder, dom):
        if serder.ked.get("r") != "mbx":
            raise _Refusal(403)
        sender, us = self._authenticate(serder, dom)
        q = serder.ked.get("q")
        if not isinstance(q, dict):
            raise _Refusal(400)
        if (q.get("i") != sender or q.get("pre", sender) != sender
                or q.get("src") != self.binding.aid):
            raise _Refusal(403)
        grant = self._grant(sender)
        topics = q.get("topics")
        if not isinstance(topics, dict) or not 1 <= len(topics) <= self.TopicsMax:
            raise _Refusal(400)
        if any(t not in grant.topics for t in topics):
            raise _Refusal(403)
        offsets = {}
        for t, on in topics.items():
            if type(on) is not int or on < 0:
                raise _Refusal(400)
            if on > self.counts.ordinals.get(sender + t, 0):
                raise _Refusal(409)
            offsets[t] = on
        if (len(self.streams) >= self.StreamsTotal
                or sum(s.recipient == sender for s in self.streams) >= self.StreamsPerRecipient):
            raise _Refusal(429)
        self.mbx.consumeReplay(sender=sender, ilk="qry", said=serder.said, expiry=us + self.Skew,
                               now=self._now(), counts=self.counts)
        stream = _Stream(self, sender, offsets)
        self.streams.add(stream)
        return Reply(status=200, headers=(("Content-Type", EventStreamType), NoStore), body=stream)

    def _introduce(self, serder, dom):
        """An exact, verified duplicate of a granted sender's accepted
        inception gets an inert 204: no state, marker or authorization."""
        pre = serder.pre
        if not any(pre in g.senders and self.live(g.recipient) for g in self.binding.grants):
            raise _Refusal(403)
        stored = self.db.evts.get(keys=(pre, serder.said))
        kever = self.db.kevers.get(pre)
        if stored is None or bytes(stored.raw) != bytes(serder.raw) or kever is None or not dom.sigers:
            raise _Refusal(403)
        for siger in dom.sigers:
            if not (0 <= siger.index < len(kever.verfers)
                    and kever.verfers[siger.index].verify(siger.raw, serder.raw)):
                raise _Refusal(403)
        return Reply(status=204, headers=(NoStore,), body=b"")


class _Stream:
    """Private SSE iterator for one authorized read: one event per tick,
    rotating topics, authorization rechecked before every unit of output."""

    def __init__(self, service, recipient, offsets):
        self.service = service
        self.recipient = recipient
        self.offsets = dict(offsets)
        self.order = list(offsets)
        self.turn = 0
        self.start = service.monotonic()
        self.opened = False
        self.ended = False
        service.opened += 1
        self.seq = service.opened

    def __iter__(self):
        return self

    def __next__(self):
        if self.ended:
            raise StopIteration
        svc = self.service
        if svc.monotonic() - self.start > svc.StreamLife or not svc.live(self.recipient):
            self.close()
            raise StopIteration
        if not self.opened:
            self.opened = True
            return f"retry: {svc.Retry}\n\n".encode("ascii")
        if not svc.mayEmit(self):
            return b""
        n = len(self.order)
        for i in range(n):
            topic = self.order[(self.turn + i) % n]
            on = self.offsets[topic]
            try:
                msg = svc.mbx.readDelivery(topic=self.recipient + topic, on=on)
            except DeliveryIntegrityError:      # R9: integrity uncertainty ends the graph
                svc._faulted()
                self.close()
                raise StopIteration from None
            except Exception:                   # R4: latch, one fixed code, never HIO's logger
                self.close()
                try:
                    svc.diagnostic("mailbox.stream.failed")
                except Exception:
                    pass
                raise StopIteration from None
            if msg is None:
                continue
            self.turn = (self.turn + i + 1) % n
            self.offsets[topic] = on + 1
            svc.tickEvents += 1
            return (f"id: {on}\nevent: {topic}\nretry: {svc.Retry}\ndata: ".encode("ascii") + msg + b"\n\n")
        return b""

    def close(self):
        if not self.ended:
            self.ended = True
            self.service.streams.discard(self)


class MailboxSink:
    """Falcon sink adapting every request to MailboxService.handle. Headers
    arrive single valued: the M1 servant refused duplicates before parsing."""

    def __init__(self, service):
        self.service = service

    def __call__(self, req, rep, **kwa):
        headers = list(req.headers.items())
        body = req.bounded_stream.read() if req.method == "POST" else b""
        reply = self.service.handle(method=req.method, path=req.path, headers=headers, body=body)
        rep.status = falcon.code_to_http_status(reply.status)
        for name, value in reply.headers:
            if name.lower() == "content-type":
                rep.content_type = value
            else:
                rep.set_header(name, value)
        if isinstance(reply.body, (bytes, bytearray)):
            if reply.status != 204:
                rep.data = bytes(reply.body)
        else:
            rep.stream = reply.body


def mailboxApp(service, errorHandler):
    """A fresh Falcon app, CORS off, every path through MailboxSink."""
    app = falcon.App(cors_enable=False)
    app.add_error_handler(Exception, errorHandler)
    app.add_sink(MailboxSink(service), prefix="/")
    return app


class MailboxMaintenanceDoer(doing.Doer):
    """Runs MailboxService.check every tock (0.25 s). Raising ends the graph."""

    def __init__(self, service, tock=0.25, **kwa):
        super().__init__(tock=tock, **kwa)
        self.service = service

    def recur(self, tyme):
        self.service.check()
        return False
