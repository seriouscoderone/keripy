# -*- encoding: utf-8 -*-
"""
keri.cli.services.node_admission module

ADR-011 Step (b2) Part 2 (P6-ADR011-step-b2.md): confirm that an already
provisioned node graph is exactly the one its NodePlan names, then probe each
store readonly, one at a time, under the coordinator's claims.

preflight(plan, *, register, refuse) inspects metadata only and returns a
per-call inspection object. Its recheck() compares a fresh walk with the
preflight snapshot; open_one(kind), called once per kind in plan.targets order,
opens that one member: the four LMDB stores (W-49 Set S) through
reopen(exact="existing", readonly=True) on new persistent instances, and the CF
file as a checked read-only descriptor that is never read. Every CF descriptor
and constructed store is handed to register() before any further fallible
work; the coordinator alone closes them, in reverse order.

This module takes no lock, publishes no PID, keeps no deadline of its own,
reads no environment and holds no state between calls. It never creates,
repairs, stamps, migrates or retries writable. Failures are reported through
refuse(kind, code) with fixed codes, called outside any exception handler;
unexpected errors propagate unchanged for the coordinator's internal handling.

The continuous node (ADR-011 Wave C, P6-ADR011-step-c-and-daemon.md at
22ba121a, "Continuous admission and setup") uses four further inspection
methods, only after every member of the role was admitted: check_profile validates
the provisioned profile while every store is still readonly; config_view
reads the held CF descriptor once into an empty-configuration view;
close_probes closes the four readonly probes; open_writable opens fresh
writable exact-existing stores under H1, comparing leaf and data identities
immediately before and after each open. None of them is used by the finite
probe, whose behavior is unchanged.
"""
import json
import errno
import os
import stat

import lmdb

import json
import time

from ... import kering
from ...acdc import bulkpolicy as bp
from ...acdc import bulkreading as br
from ...acdc import mirroring as mr
from ...app import mailboxing, watchserving
from ...app.configing import Configer
from ...app.keeping import Keeper
from ...app.storing import Mailboxer
from ...db.basing import Baser
from ...vdr.eventing import Reger
from .locking import lock_identity
from .node_planning import NodeAddress, NodePlan, plan as _plan, role_kinds
from .storage import canonical_path
from .types import AccessMode

KINDS = ("ks", "db", "cf", "reg", "mbx")

# kind: (store class, leaf field of the address, named handle proven by the probe,
#        True when reopen returns True rather than the environment)
_STORES = {
    "ks": (Keeper, "name", "gbls", True),
    "db": (Baser, "name", "habs", False),
    "reg": (Reger, "alias", "tvts", False),
    "mbx": (Mailboxer, "alias", "tpcs", False),
}

_INVALID_INPUT = ("invalid_input", "INVALID_ARGUMENT")
_MISSING = ("missing_resource", "KEYSTORE_NOT_FOUND")
_UNSAFE = ("authentication", "INVALID_PERMISSIONS")
_STATE = ("invalid_state", "INVALID_STATE")

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_CF_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
_GO_WRITE = stat.S_IWGRP | stat.S_IWOTH
_PRIVATE_DIR = 0o700
_DATA, _LOCK = "data.mdb", "lock.mdb"


class _Refusal(Exception):
    """Internal carrier of a fixed (kind, code); never leaves this module."""


class _StoreCloseUnverified(Exception):
    """A registered store closer could not prove a complete close."""


class _CallbackContract(Exception):
    """A coordinator callback broke the private seam contract."""


# ---------------------------------------------------------------- lexical checks


def _check_plan(plan):
    """Validate the plan against the library before any I/O. The role's
    closed kinds select the targets (W-97 P7-M1 S.1); a plan must equal the
    one recomputed for its own role. Returns (head, base, leaves, targets,
    rels, kinds) where rels maps kind to the target's components below the
    head. Raises ValueError (TypeError for a non-str role) with a fixed message."""
    a = plan.address
    head, base = a.head_dir, a.base
    kinds = role_kinds(plan.role)
    targets = plan.targets
    if (type(targets) is not tuple or len(targets) != len(kinds)
            or any(type(t) is not tuple or len(t) != 2 for t in targets)
            or tuple(kind for kind, _ in targets) != kinds):
        raise ValueError("plan targets are not the role's planned kinds in order")
    paths = dict(targets)
    leaves = {"name": a.name, "alias": a.alias}
    for kind, (klas, leaf, _, _) in _STORES.items():
        if kind not in kinds:
            continue
        if paths[kind] != klas.exactPath(head, base, leaves[leaf]):    # ValueError for ~ or unsafe parts
            raise ValueError("plan target differs from the library exact path")
    cf = os.path.join(head, Configer.TailDirPath, base, a.name + ".json")
    if paths["cf"] != cf:
        raise ValueError("plan CF target differs from the literal CF path")
    if "acdc" in kinds and paths["acdc"] != br._PublicationStore.exactPath(head, base, a.name):
        raise ValueError("plan publication target differs from the library exact path")
    rels = {}
    for kind, path in targets:
        if type(path) is not str or not path.startswith(head + "/"):
            raise ValueError("plan target is not below the head")
        parts = path[len(head) + 1:].split("/")
        if any(p in ("", ".", "..") for p in parts):
            raise ValueError("plan target has an unsafe component")
        rels[kind] = tuple(parts)
    claims = plan.claims
    if type(claims) is not tuple or len(claims) != len(kinds):
        raise ValueError("plan claims are not one per target")
    for claim in claims:
        if (claim.mode is not AccessMode.WRITE or paths.get(claim.kind) != claim.path
                or claim.identity != lock_identity(path=claim.path)):
            raise ValueError("plan claim differs from its target")
    keys = [c.identity.encode("ascii") for c in claims]
    if keys != sorted(keys) or len(set(keys)) != len(keys) or {c.kind for c in claims} != set(kinds):
        raise ValueError("plan claims are not distinct identities in ASCII order")
    if plan.run_dir != head + "/run" or plan.node_lock != head + "/run/node.lock":
        raise ValueError("plan run directory or node lock differs")
    if plan != _plan(a, role=plan.role):                      # also the role's address compatibility
        raise ValueError("plan differs from the plan for its role")
    return head, base, leaves, targets, rels, kinds


# ---------------------------------------------------------------- the walk


def _identity(st, *, content=False, links=False):
    """What a recheck compares. Directory mtime and nlink are excluded: lock.mdb
    and run metadata change them. Content fields only where content must not change."""
    out = (st.st_dev, st.st_ino, st.st_mode, st.st_uid)
    if links:
        out += (st.st_nlink,)
    if content:
        out += (st.st_size, st.st_mtime_ns)
    return out


def _safe_file(st):
    return (stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.geteuid()
            and not st.st_mode & _GO_WRITE)


def _os_refusal(err):
    if err.errno == errno.ENOENT:
        return _MISSING
    if err.errno == errno.ENAMETOOLONG:
        return _INVALID_INPUT
    if err.errno in (errno.ELOOP, errno.ENOTDIR, errno.EACCES, errno.EPERM, errno.EISDIR):
        return _UNSAFE
    return None


def _stat(name, parent):
    """lstat of one exact directory entry: the spelling must be listed exactly,
    so a case or normalization alias is absent even on a folding filesystem."""
    try:
        if name not in os.listdir(parent):
            raise _Refusal(*_MISSING)
        return os.stat(name, dir_fd=parent, follow_symlinks=False)
    except OSError as err:
        refusal = _os_refusal(err)
        if refusal is None:
            raise
        raise _Refusal(*refusal) from None


class _Survey:
    """One walk from / with retained no-follow directory descriptors. Records
    the identity of every component; all descriptors close in finally."""

    def __init__(self, head, rels, kinds):
        self.head = head
        self.rels = rels
        self.kinds = kinds          # the policy-selected kinds only: nothing else is ever stat'ed

    def run(self, cf_hook=None):
        snap = {}
        fds = []
        try:
            euid = os.geteuid()
            try:
                root = os.open("/", _DIR_FLAGS)
            except OSError as err:
                refusal = _os_refusal(err)
                if refusal is None:
                    raise
                raise _Refusal(*refusal) from None
            fds.append(root)
            st = os.fstat(root)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, euid) or st.st_mode & _GO_WRITE:
                raise _Refusal(*_UNSAFE)
            snap["/"] = _identity(st)
            parent, path = root, ""
            comps = self.head.strip("/").split("/")
            for i, comp in enumerate(comps):
                path += "/" + comp
                policy = "private" if i == len(comps) - 1 else "ancestor"
                parent = self._enter(parent, comp, policy, fds, snap, path)
            head_fd = parent
            self._enter(head_fd, "run", "private", fds, snap, self.head + "/run")
            opened = {(): head_fd}
            for kind in self.kinds:
                rel = self.rels[kind]
                parent = head_fd
                for j in range(len(rel) - 1):
                    key = rel[:j + 1]
                    if key not in opened:
                        opened[key] = self._enter(parent, rel[j], "below", fds, snap,
                                                  self.head + "/" + "/".join(key))
                    parent = opened[key]
                path = self.head + "/" + "/".join(rel)
                if kind == "cf":
                    st = _stat(rel[-1], parent)
                    if not _safe_file(st):
                        raise _Refusal(*_UNSAFE)
                    snap[path] = _identity(st, content=True, links=True)
                    if cf_hook is not None:
                        cf_hook(parent, rel[-1], snap[path])
                else:
                    leaf = self._enter(parent, rel[-1], "below", fds, snap, path)
                    self._files(leaf, path, snap)
            return snap
        finally:
            for fd in reversed(fds):
                try:
                    os.close(fd)
                except OSError:
                    pass

    @staticmethod
    def _enter(parent, name, policy, fds, snap, path):
        euid = os.geteuid()

        def safe(st):
            if not stat.S_ISDIR(st.st_mode):
                return False
            if policy == "ancestor":
                return st.st_uid in (0, euid) and not st.st_mode & _GO_WRITE
            if st.st_uid != euid or st.st_mode & _GO_WRITE:
                return False
            return policy != "private" or stat.S_IMODE(st.st_mode) == _PRIVATE_DIR

        lst = _stat(name, parent)
        if not safe(lst):
            raise _Refusal(*_UNSAFE)
        try:
            fd = os.open(name, _DIR_FLAGS, dir_fd=parent)
        except OSError as err:
            refusal = _os_refusal(err)
            if refusal is None:
                raise
            raise _Refusal(*refusal) from None
        fds.append(fd)
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino) or not safe(st):
            raise _Refusal(*_UNSAFE)
        snap[path] = _identity(st)
        return fd

    @staticmethod
    def _files(leaf, path, snap):
        st = _stat(_DATA, leaf)
        if not _safe_file(st) or st.st_size <= 0:
            raise _Refusal(*_UNSAFE)
        snap[path + "/" + _DATA] = _identity(st, content=True, links=True)
        try:
            present = _LOCK in os.listdir(leaf)
            lst = os.stat(_LOCK, dir_fd=leaf, follow_symlinks=False)
        except FileNotFoundError:
            present, lst = False, None
        except OSError as err:
            refusal = _os_refusal(err)
            if refusal is None:
                raise
            raise _Refusal(*refusal) from None
        if lst is not None and (not present or not _safe_file(lst)):
            raise _Refusal(*_UNSAFE)             # a folding alias the native open could use is never absent
        snap[path + "/" + _LOCK] = None if lst is None else _identity(lst, links=True)


def _without_content(snap):
    """A snapshot without data.mdb size and mtime: authorized writes may change
    them. Device, inode, mode, owner and link count stay compared."""
    return {path: (ident[:5] if path.endswith("/" + _DATA) and ident is not None else ident)
            for path, ident in snap.items()}


def _duplicate_free(pairs):
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate key")
    return dict(pairs)


def _no_constant(name):
    raise ValueError("nonfinite number")


def _empty_object(raw):
    """True only for strict UTF-8 JSON text that is exactly one empty object,
    without a byte order mark, duplicates or anything after it but whitespace."""
    if raw.startswith(b"\xef\xbb\xbf"):
        return False
    try:
        text = raw.decode("utf-8", errors="strict")
        value = json.loads(text, object_pairs_hook=_duplicate_free, parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return False
    return type(value) is dict and not value


class _ConfigView:
    """Snapshot stand-in for an empty Configer: opened, not temp, get() a fresh
    empty mapping. close(clear=False) is idempotent and invalidates the view.
    It holds no descriptor and reads nothing."""

    __slots__ = ("_open", "uses")

    def __init__(self):
        self._open = True
        self.uses = []

    @property
    def opened(self):
        self.uses.append("opened")
        return self._open

    @property
    def temp(self):
        self.uses.append("temp")
        return False

    def get(self):
        self.uses.append("get")
        if not self._open:
            raise RuntimeError("configuration view is closed")
        return {}

    def close(self, clear=False):
        self.uses.append("close")
        if clear is not False:
            raise ValueError("configuration view never clears")
        self._open = False
        return True


class _PlacedConfigView(_ConfigView):
    """The watcher's snapshot view (W-118 P7-W1 N.4): the same empty,
    read-once contract, plus the read-only path of the admitted CF target,
    which the watcher library compares with its binding's own CF file. It
    still holds no descriptor and reads nothing."""

    __slots__ = ("_path",)

    def __init__(self, path):
        super().__init__()
        self._path = path

    @property
    def path(self):
        return self._path


def _distinct(snap):
    """Every distinct path in the walk is a distinct physical object."""
    seen = {}
    for path, ident in snap.items():
        if ident is None:
            continue
        key = ident[:2]
        if key in seen and seen[key] != path:
            return False
        seen[key] = path
    return True                                  # the role's targets are distinct paths, hence distinct objects


# W-127 · P8-P §B: named databases whose presence, even empty, excludes every
# service role here: the hosted bulk publication policy and a controller's
# watcher-client reservation. A witness Mailboxer carrying mailbox replay
# state belongs to a mailbox installation.
_FOREIGN = (b"bulkpolicy.", b"w1client.", b"bulkbind.", b"bulkseen.")  # W-132: every bulk Baser marker
_REPLAY = (b"m1seen.",)
_CLIENT = (b"w1client.",)          # W-135: a registrar Baser carries its own bulk tables, never a client's
_BULK_ROLES = ("registrar", "observer")     # W-138: so does an observer Baser


def _reserved(store, names):
    """True when any named database exists in store's readonly environment,
    or when presence cannot be decided (fail closed). Read transaction,
    create=False, never another role's store."""
    try:
        with store.env.begin() as txn:
            for name in names:
                try:
                    store.env.open_db(name, txn=txn, create=False)
                except lmdb.NotFoundError:
                    continue
                return True
    except lmdb.Error:
        return True
    return False


# ---------------------------------------------------------------- closers


def _store_closer(store):
    def close():
        result = store.close()
        if result is not True or store.env is not None or store.opened:
            raise _StoreCloseUnverified("store close was not verified")
    return close


def _fd_closer(fd):
    state = {"open": True}

    def close():
        if state["open"]:
            os.close(fd)                   # raises on an uncertain close
            state["open"] = False
    return close


# ---------------------------------------------------------------- the inspection


class _Inspection:
    """Per-invocation inspection. Owns no cleanup stack and cannot be reused:
    each kind opens once, in plan order, and the first refusal ends it."""

    __slots__ = ("_head", "_base", "_leaves", "_port", "_role", "_targets", "_kinds", "_survey", "_snap",
                 "_register", "_refuse", "_next", "_baser", "_finished",
                 "_admitted", "_probes", "_cf", "_cf_read", "_closed", "_writable", "_stores")

    _CF_MAX = 65536                                      # the empty configuration view reads at most this
    _GLOBALS = ("aeid", "pidx", "algo", "salt", "tier")  # Manager globals that must already be stored
    _SIGNER = "__signatory__"                            # the hidden Signator's key in db.hbys

    def __init__(self, head, base, leaves, targets, kinds, survey, snap, register, refuse, port=None,
                 role=None):
        self._head, self._base, self._leaves, self._targets = head, base, leaves, targets
        self._port = port            # the address's HTTP port, compared with a watcher binding
        self._role = role            # the plan's role: a watcher's view carries its CF target
        self._kinds = kinds          # the plan role's kinds, in target order
        self._survey, self._snap = survey, snap
        self._register, self._refuse = register, refuse
        self._next = 0
        self._baser = None
        self._finished = False
        self._admitted = False       # every member of the role admitted, no refusal
        self._probes = {}            # kind: (readonly store, its registered closer)
        self._cf = None              # (descriptor, entry identity) of the checked CF file
        self._cf_read = False
        self._closed = False         # the readonly probes are closed
        self._writable = False       # writable stores are open: content of data.mdb may change
        self._stores = None

    def __repr__(self):
        return f"NodeInspection(<redacted>, opened={self._next})"

    def _stop(self, refusal, cleanup_failed=False):
        self._finished = True
        self._baser = None
        self._refuse(*refusal, cleanup_failed=cleanup_failed)
        raise _CallbackContract("refuse returned")

    def _drifted(self, *, pin=None):
        """True when a fresh walk differs from the snapshot. pin names the kind
        whose own native open just returned: its absent lock.mdb may now be a
        safe file, which becomes part of the snapshot."""
        try:
            now = self._survey.run()
        except _Refusal:
            return True
        if pin is not None:
            key = dict(self._targets)[pin] + "/" + _LOCK
            if self._snap[key] is None and now[key] is not None:
                self._snap = {**self._snap, key: now[key]}
        if self._writable:
            return _without_content(now) != _without_content(self._snap)
        return now != self._snap

    def recheck(self):
        if self._drifted():
            self._stop(_STATE)

    def open_one(self, kind):
        if self._finished:
            raise _CallbackContract("inspection is finished")
        if self._next >= len(self._kinds) or kind != self._kinds[self._next]:
            self._finished = True
            raise _CallbackContract("open_one out of plan order")
        self._next += 1
        try:
            if kind == "cf":
                self._open_cf()
            elif kind == "acdc":
                self._open_publication()
            else:
                self._open_store(kind)
        except BaseException:
            self._finished = True                # a refusal or an unexpected error ends the inspection
            self._baser = None
            raise
        if self._next == len(self._kinds):
            self._finished = True
            self._admitted = True
            self._baser = None

    # -- continuous node (Wave C) ---------------------------------------------

    def _continuous(self, closed=False):
        if not self._admitted or self._closed is not closed or self._writable:
            raise _CallbackContract("continuous step out of order")

    def check_profile(self, expected_aid, alias):
        """While every store is still readonly: the C2 witness profile. Refuses
        invalid_state for anything incomplete or ambiguous. Returns None."""
        self._continuous()
        ks, db = self._probes["ks"][0], self._probes["db"][0]
        if not self._profile(ks, db, expected_aid, alias):
            self._stop(_STATE)

    def probe_stores(self):
        """W-127: the admitted read-only probes, {kind: store}, while every
        store is still readonly. The stores stay owned by this inspection."""
        self._continuous()
        return {kind: probe[0] for kind, probe in self._probes.items()}

    def check_binding(self, role, expected_aid):
        """While every store is still readonly and under both locks (W-97
        P7-M1 S.3-4, W-118 P7-W1 N.3): a witness or mailbox Baser must carry
        no w1. reservation, even an empty or corrupt one; a witness store must
        carry no m1policy. reservation; a mailbox root must be completely
        provisioned (checkMailboxProvisioned, which also reads the deny
        control for the binding) for exactly this head, name, base, alias and
        expected AID, and every grant must verify against accepted evidence; a
        watcher Baser must carry an intact w1. reservation and no m1policy.
        (checkWatcherProvisioned, which reads only the Baser and the root's
        own metadata, never a Mailboxer or Reger) whose every binding
        evidence verifies, for exactly this head, name, base, alias, HTTP port
        and expected AID. Refuses invalid_state otherwise. Returns None."""
        self._continuous()
        db = self._probes["db"][0]
        foreign = _CLIENT if role in _BULK_ROLES else _FOREIGN       # P's and O's Basers carry their bulk tables
        if _reserved(db, foreign) or (role == "witness" and "mbx" in self._probes
                                      and _reserved(self._probes["mbx"][0], _REPLAY)):
            self._stop(_STATE)       # W-127 · P8-P §B: foreign service or client use, unmatched replay
        ok = False
        try:
            if role in _BULK_ROLES:
                watchserving.assertNotWatcher(db)
                mailboxing.assertWitnessEligible(db)              # no mailbox reservation either
                ok = (self._registrar if role == "registrar" else self._observer)(db, expected_aid)
            if role in ("witness", "mailbox"):
                watchserving.assertNotWatcher(db)
            if role == "witness":
                mailboxing.assertWitnessEligible(db)
                ok = True
            elif role == "watcher":
                b = watchserving.checkWatcherProvisioned(db=db)
                ok = (b.role == "watcher" and b.aid == expected_aid and b.root == self._head
                      and b.name == self._leaves["name"] and b.base == self._base
                      and b.alias == self._leaves["alias"] and b.http_port == self._port)
            elif role == "mailbox" and "mbx" in self._probes:
                b = mailboxing.checkMailboxProvisioned(db=db, mbx=self._probes["mbx"][0])
                if (b.aid == expected_aid and b.root == self._head and b.name == self._leaves["name"]
                        and b.base == self._base and b.alias == self._leaves["alias"]):
                    for grant in b.grants:
                        mailboxing.checkGrant(db, b.aid, grant)
                    ok = True
        except (mailboxing.MailboxPolicyError, watchserving.WatcherPolicyError, bp.BulkPolicyError,
                br.BulkReadError, mr.MirrorError):
            ok = False
        if not ok:
            self._stop(_STATE)

    def _registrar(self, db, expected_aid):
        """W-135 · P8-CHO §N4: P's complete publication service for exactly
        this head, name, base, alias, HTTP port and expected AID; its policy
        and binding checked against the retained root, habitat, accepted KELs
        and pin (bulkpolicy); the replay floor not ahead of the clock; and
        the readonly publication verified against its pin and grant."""
        state = bp.readService(db, role="publication")
        policy, binding = state.policy, state.binding
        if not (policy["aid"] == expected_aid and binding["aid"] == expected_aid
                and policy["root"] == self._head and policy["name"] == self._leaves["name"]
                and policy["base"] == self._base and policy["alias"] == self._leaves["alias"]
                and binding["http"] == self._port and binding["epoch"] == policy["epoch"]):
            return False
        now = time.time_ns() // 1000
        if state.floor > now:
            return False                         # a clock behind the persisted floor never serves
        bp._against(db, "publication", policy, binding, now, br.Budget())
        pin = br.decodeCheckpoint(json.dumps(policy["checkpoint"], separators=(",", ":"),
                                             ensure_ascii=False).encode("utf-8"))
        publication = br.openPublication(baser=self._probes["acdc"][0], db=db, checkpoint=pin)
        publication.close()
        return publication.checkpoint == pin

    def _observer(self, db, expected_aid):
        """W-138 · P8-CHO §O and §N5: O's complete observer service for exactly
        this head, name, base, alias, HTTP port and expected AID; its policy
        and binding checked against the retained root, habitat, accepted KELs
        and pin (bulkpolicy, readObserverPolicy over the readonly mirror
        probe); the floor not ahead of the clock; and the committed mirror
        prefix proven (mirroring.validatePrefix) before any network, so a
        corrupt prefix refuses here with zero fetches."""
        state = bp.readService(db, role="observer")
        policy, binding = state.policy, state.binding
        if not (policy["aid"] == expected_aid and binding["aid"] == expected_aid
                and policy["root"] == self._head and policy["name"] == self._leaves["name"]
                and policy["base"] == self._base and policy["alias"] == self._leaves["alias"]
                and binding["http"] == self._port and binding["epoch"] == policy["epoch"]):
            return False
        now = time.time_ns() // 1000
        if state.floor > now:
            return False                         # a clock behind the persisted floor never serves
        bp._against(db, "observer", policy, binding, now, br.Budget())
        pin = br.decodeCheckpoint(json.dumps(policy["checkpoint"], separators=(",", ":"),
                                             ensure_ascii=False).encode("utf-8"))
        store = self._probes["acdc"][0]
        bp.readObserverPolicy(db, store, pin)
        mr.validatePrefix(baser=store, db=db, checkpoint=pin, budget=br.Budget())
        return True

    @staticmethod
    def _material(ks, pre):
        """Parameters, key sequence and every current private key are stored."""
        if ks.prms.get(keys=pre) is None:
            return False
        sit = ks.sits.get(keys=pre)
        if sit is None or not sit.new.pubs:
            return False
        return all(ks.getVal(ks.pris.sdb, pub.encode("utf-8")) is not None for pub in sit.new.pubs)

    def _profile(self, ks, db, expected_aid, alias):
        from ...core.coring import Prefixer
        for key in self._GLOBALS:                # keeping.py:758-785: no default may be written
            if ks.gbls.get(key) in (None, ""):
                return False
        spre = db.hbys.get(self._SIGNER)         # the Signator incepts when absent: it must exist
        if not spre or db.states.get(keys=spre) is None or not self._material(ks, spre):
            return False
        pre = db.names.get(keys=("", alias))
        if pre != expected_aid:
            return False
        records = list(db.habs.getTopItemIter())
        if [(keys, rec.hid) for keys, rec in records] != [((pre,), pre)]:
            return False                         # exactly one local habitat: the witness
        rec = records[0][1]
        if rec.mid is not None or rec.sid is not None or rec.name != alias:
            return False
        state = db.states.get(keys=pre)
        if state is None or state.i != pre or state.n or state.k != [pre]:
            return False
        if Prefixer(qb64=pre).transferable:
            return False
        return self._material(ks, pre)

    def config_view(self):
        """Read the held CF descriptor once (65536 bytes and one more), recheck
        its identity, size and mtime, and require an empty JSON object.
        Returns the snapshot view (for a watcher plan, one that also carries
        the admitted CF target's path); refuses invalid_state otherwise."""
        self._continuous()
        if self._cf_read or self._cf is None:
            raise _CallbackContract("configuration already read")
        self._cf_read = True
        fd, ident = self._cf
        chunks, total = [], 0
        while total <= self._CF_MAX:
            chunk = os.pread(fd, self._CF_MAX + 1 - total, total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
        st = os.fstat(fd)
        if total > self._CF_MAX or _identity(st, content=True, links=True) != ident or st.st_size != total:
            self._stop(_STATE)
        if self._drifted():
            self._stop(_STATE)
        if not _empty_object(raw):
            self._stop(_STATE)
        if self._role == "watcher":
            return _PlacedConfigView(dict(self._targets)["cf"])
        return _ConfigView()

    def close_probes(self):
        """Close the four readonly probes, each verified, before any writable
        open. The descriptor-held CF stays. Returns None."""
        self._continuous()
        if not self._cf_read:
            raise _CallbackContract("configuration not read")
        if "acdc" in self._probes:
            self._probes["acdc"][1]()
        for kind in reversed(self._store_kinds()):
            self._probes[kind][1]()
        self._closed = True

    def open_writable(self):
        """Fresh persistent instances, each registered before its
        reopen(exact="existing", readonly=False), the actual Baser injected
        into Reger. Leaf and data.mdb identities are compared immediately
        before and after each open (H1). Returns {kind: store}."""
        self._continuous(closed=True)
        self._writable = True
        stores = {}
        for kind in self._store_kinds():
            klas, leaf, _handle, _returns_true = _STORES[kind]
            path = dict(self._targets)[kind]
            kwa = dict(name=self._leaves[leaf], base=self._base, headDirPath=self._head, temp=False, reopen=False)
            if kind == "reg":
                kwa["db"] = stores["db"]
            store = klas(**kwa)
            self._register(_store_closer(store))
            before = self._h1(path)
            failure = None
            try:
                store.reopen(exact="existing", readonly=False)
            except (kering.ExactTargetMissingError, kering.ExactTargetUnsafeError,
                    kering.ExactTargetChangedError, kering.ExactTargetVersionError,
                    lmdb.ReadonlyError, lmdb.NotFoundError):
                failure = _STATE
            if failure is None and (self._h1(path) != before or before is None
                                    or not (store.opened and store.env is not None)):
                failure = _STATE
            if failure is None and self._drifted(pin=kind):
                failure = _STATE
            if failure is not None:
                self._stop(failure)
            stores[kind] = store
        if "acdc" in self._kinds:
            stores["acdc"] = (self._mirror_opener() if self._role == "observer"
                              else self._publication_store(probe=False))
        self._stores = stores
        return dict(stores)

    def _store_kinds(self):
        """The selected LMDB stores, in store-table order."""
        return tuple(kind for kind in _STORES if kind in self._kinds)

    @staticmethod
    def _h1(path):
        """(dev, ino) of the leaf directory and its data.mdb, never followed."""
        try:
            leaf = os.stat(path, follow_symlinks=False)
            data = os.stat(os.path.join(path, _DATA), follow_symlinks=False)
        except OSError:
            return None
        if not stat.S_ISDIR(leaf.st_mode) or not stat.S_ISREG(data.st_mode):
            return None
        return (leaf.st_dev, leaf.st_ino, data.st_dev, data.st_ino)

    def _publication_store(self, *, probe):
        """The registrar's publication registry store, opened exactly and readonly
        in every phase (P8-CHO §B1), or (W-138) the observer's mirror, opened
        exactly and readonly as admission's probe only, registered before the
        open and compared immediately before and after it (H1). Returns the
        store."""
        path = dict(self._targets)["acdc"]
        observer = self._role == "observer"
        klas = mr._MirrorStore if observer else br._PublicationStore
        store = klas(name=self._leaves["name"], base=self._base, headDirPath=self._head)
        closer = _store_closer(store)
        self._register(closer)
        before = self._h1(path)
        failure = None
        try:
            if observer:
                store.openExisting(readonly=True)
            else:
                store.openExisting()
        except (br.BulkReadError, mr.MirrorError):
            failure = _STATE
        if failure is None and (before is None or self._h1(path) != before or not store.opened
                                or store.readonly is not True or store.exact != "existing"
                                or store.path != path or store.env is None or store.env.path() != path):
            failure = _STATE
        if failure is None and self._drifted(pin="acdc"):
            failure = _STATE
        if failure is not None:
            self._stop(failure)
        if probe:
            self._probes["acdc"] = (store, closer)
        return store

    def _open_publication(self):
        self._publication_store(probe=True)

    def _mirror_opener(self):
        """W-138 · P8-CHO §O and W-138/Q1: the observer's mirror is opened
        writable only by its sync worker, on the worker's own thread, which
        owns and closes it; main never holds a writable mirror. Returns the
        one-shot opener: the leaf and data.mdb identities (H1) taken now must
        match immediately before and after the exact writable open, and the
        store must be exactly this existing environment, or the open raises
        MirrorError(store-invalid) with the store closed."""
        path = dict(self._targets)["acdc"]
        name, base, head = self._leaves["name"], self._base, self._head
        expected = self._h1(path)
        h1 = self._h1
        used = []

        def open_():
            if used or expected is None:
                raise mr.MirrorError("store-invalid")
            used.append(True)
            if h1(path) != expected:
                raise mr.MirrorError("store-invalid")
            store = mr._MirrorStore(name=name, base=base, headDirPath=head)
            store.openExisting()
            if (h1(path) != expected or not store.opened or store.readonly or store.path != path
                    or store.env is None or store.env.path() != path):
                store.close()
                raise mr.MirrorError("store-invalid")
            return store
        return open_

    def _open_cf(self):
        path = dict(self._targets)["cf"]
        refusal = None
        got = {}

        def hook(parent, name, ident):
            if ident != self._snap.get(path):
                raise _Refusal(*_STATE)
            try:
                fd = os.open(name, _CF_FLAGS, dir_fd=parent)
            except OSError:
                raise _Refusal(*_STATE) from None   # the checked entry changed before the open
            try:
                self._register(_fd_closer(fd))
            except BaseException:
                os.close(fd)
                raise
            got["fd"] = fd
            self._cf = (fd, ident)

        try:
            now = self._survey.run(cf_hook=hook)
        except _Refusal:
            refusal = _STATE
        if refusal is None:
            st = os.fstat(got["fd"])
            if now != self._snap or not _safe_file(st) or _identity(st, content=True, links=True) != now[path]:
                refusal = _STATE
        if refusal is not None:
            self._stop(refusal)

    def _open_store(self, kind):
        klas, leaf, handle, returns_true = _STORES[kind]
        kwa = dict(name=self._leaves[leaf], base=self._base, headDirPath=self._head, temp=False, reopen=False)
        if kind == "reg":
            kwa["db"] = self._baser              # KEL context only; it does not select the path
        store = klas(**kwa)
        closer = _store_closer(store)
        self._register(closer)
        self._probes[kind] = (store, closer)
        failure = None
        cleanup_failed = False
        ret = None
        try:
            ret = store.reopen(exact="existing", readonly=True)
        except kering.ExactTargetMissingError as ex:
            failure, cleanup_failed = "missing", ex.cleanupFailed
        except kering.ExactTargetUnsafeError as ex:
            failure, cleanup_failed = "unsafe", ex.cleanupFailed
        except (kering.ExactTargetChangedError, kering.ExactTargetVersionError) as ex:
            failure, cleanup_failed = "state", ex.cleanupFailed
        except (lmdb.ReadonlyError, lmdb.NotFoundError):
            if not (store.opened and store.env is not None):
                raise                            # not the named-setup stage
            failure = "state"
        except kering.DatabaseError:
            if not (kind == "db" and store.opened and store.env is not None):
                raise                            # not Baser.reload's migration gate
            failure = "state"
        drifted = self._drifted(pin=kind)        # pin lock.mdb on return, also after a failure
        if failure is not None:
            if drifted or failure == "state":
                self._stop(_STATE, cleanup_failed)
            self._stop(_MISSING if failure == "missing" else _UNSAFE, cleanup_failed)
        path = dict(self._targets)[kind]
        proven = (drifted is False
                  and (ret is True if returns_true else (ret is store.env and ret is not None))
                  and store.opened is True and store.readonly is True and store.exact == "existing"
                  and store.path == path and store.env is not None and store.env.path() == path
                  and getattr(store, handle, None) is not None
                  and type(store.version) is str and store.version != "")
        if not proven:
            self._stop(_STATE)
        if kind == "db":
            self._baser = store
        elif kind == "reg":
            self._baser = None                   # the borrowed Baser is not retained past Reger


# ---------------------------------------------------------------- entry


def preflight(plan, *, register, refuse):
    """Inspect the planned graph's metadata and return its inspection object.

    plan is the coordinator's frozen NodePlan. register(close) records a
    zero-argument closer and returns None; refuse(kind, code, *,
    cleanup_failed=False) never returns. Nothing is opened for data here."""
    if type(plan) is not NodePlan or type(plan.address) is not NodeAddress:
        raise TypeError("preflight requires a NodePlan")
    if not callable(register) or not callable(refuse):
        raise TypeError("register and refuse must be callable")
    head, base, leaves, targets, rels, kinds = _check_plan(plan)
    return _inspect(head, base, leaves, targets, rels, kinds, register, refuse,
                    port=plan.address.http_port, role=plan.role)


def custody_preflight(*, head, name, base, alias, role, targets, register, refuse, port=None):
    """W-127 · P8-P §B.4: the same survey and inspection as preflight for an
    offline custody request, whose targets come from the custody-only
    builder (portless; client included, never a node role). The targets
    must equal the recomputed custody targets and every store target the
    library exact path. Returns the inspection; refuses like preflight."""
    from .node_planning import custody_targets
    if not callable(register) or not callable(refuse):
        raise TypeError("register and refuse must be callable")
    expected, _claims = custody_targets(head_dir=head, name=name, base=base, alias=alias, role=role)
    if targets != expected:
        raise ValueError("custody targets differ from the recomputed targets")
    # W-132 · P8-CHO §B: the hosted bulk registry (acdc, the recomputed
    # planning path) is never surveyed or opened here; keri.acdc.bulkpolicy
    # opens it exactly under the same locks.
    kinds = tuple(kind for kind, _ in targets if kind != "acdc")
    paths = dict(targets)
    leaves = {"name": name, "alias": alias}
    for kind, (klas, leaf, _, _) in _STORES.items():
        if kind in kinds and paths[kind] != klas.exactPath(head, base, leaves[leaf]):
            raise ValueError("custody target differs from the library exact path")
    if paths["cf"] != os.path.join(head, Configer.TailDirPath, base, name + ".json"):
        raise ValueError("custody CF target differs from the literal CF path")
    rels = {}
    for kind, path in targets:
        parts = path[len(head) + 1:].split("/")
        if not path.startswith(head + "/") or any(p in ("", ".", "..") for p in parts):
            raise ValueError("custody target is not below the head")
        if kind in kinds:
            rels[kind] = tuple(parts)
    return _inspect(head, base, leaves, tuple(t for t in targets if t[0] in kinds), rels, kinds, register,
                    refuse, port=port, role=role)


def _inspect(head, base, leaves, targets, rels, kinds, register, refuse, *, port, role):
    survey = _Survey(head, rels, kinds)
    refusal = None
    try:
        snap = survey.run()
    except _Refusal as r:
        refusal = r.args
    if refusal is None:
        if not _distinct(snap) or any(canonical_path(path) != path for _, path in targets):
            refusal = _UNSAFE
    if refusal is not None:
        refuse(*refusal)
        raise _CallbackContract("refuse returned")
    return _Inspection(head, base, leaves, targets, kinds, survey, snap, register, refuse,
                       port=port, role=role)
