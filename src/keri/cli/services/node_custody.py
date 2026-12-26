# -*- encoding: utf-8 -*-
"""
keri.cli.services.node_custody module

W-127 · P8-P Wave 1 (work-packets/P8-P-offline-custody.md at 6b7dd218, ADR-014
P=A): offline node custody. Five offline operations (init, provision,
client-provision, mailbox-revise, mailbox-deny) take R/run/node.lock and one
installation lease over the complete claim tuple, publish a durable pending
fence before the first store mutation, verify every store again on an
independent read-only reopen, and only then finish the fence.

The fence is R/run/.custody-v1 with .custody-v1.tmp as its only staging name.
Both start with a dot, so neither fits the ready-name grammar. Any presence
of either name, whatever its content or kind, blocks every service startup
(probe, foreground run and detached child) until a verified completion
removes it. Nothing here ever removes, repairs or retries a fence it did not
verify as its own applying record.

Private internal module. It never renders, exits, logs, installs a signal
handler, starts a thread or touches the network. Errors carry one fixed
(kind, code) pair and never a path, value or exception text.
"""
import errno
import json
import os
import re
import stat

from .node_planning import _check_component, _check_head

MARKER = ".custody-v1"
MARKER_TMP = ".custody-v1.tmp"
_MARKER_MAX = 32768
_FILE_MODE = 0o600
_KEYS = frozenset(("v", "phase", "operation", "role", "nonce", "root", "root_dev", "root_ino",
                   "name", "base", "alias", "aid", "http", "tcp"))
_NONCE = re.compile(r"[0-9a-f]{32}")
_AID = re.compile(r"[A-Za-z0-9_-]{44}")
_SERVICE_ROLES = ("witness", "mailbox", "watcher")
# W-132 · P8-CHO §B: the hosted bulk registrar (P) and observer (O) join the
# fence role set with their own revise operations; no role changes.
_BULK_ROLES = ("registrar", "observer")
# (phase, operation) -> roles. creating and awaiting belong to init only;
# applying to every other operation.
_SHAPES = {
    ("creating", "init"): _SERVICE_ROLES + _BULK_ROLES,
    ("awaiting", "init"): _SERVICE_ROLES + _BULK_ROLES,
    ("applying", "provision"): _SERVICE_ROLES + _BULK_ROLES,
    ("applying", "client-provision"): ("client",),
    ("applying", "mailbox-revise"): ("mailbox",),
    ("applying", "mailbox-deny"): ("mailbox",),
    ("applying", "registrar-revise"): ("registrar",),
    ("applying", "observer-revise"): ("observer",),
}
_PORTED = frozenset(("init", "provision"))

_STATE = ("invalid_state", "INVALID_STATE")
_INTERNAL = ("internal", "INTERNAL_ERROR")

# Private seams. Tests replace these on this module only, never on os.
_write = os.write
_fsync = os.fsync
_rename = os.rename
_unlink = os.unlink


class FenceError(Exception):
    """A fence refusal: .pair is one fixed (kind, code) pair, the message is
    the code alone. Never carries a path, value or exception text."""

    def __init__(self, pair=_STATE):
        super().__init__(pair[1])
        self.pair = pair


def _key(st):
    return st.st_dev, st.st_ino


def _private_file(st):
    return (stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1
            and stat.S_IMODE(st.st_mode) == _FILE_MODE)


def _nonneg(value):
    return type(value) is int and value >= 0


def _port(value):
    return type(value) is int and 1 <= value <= 65535


def fenced(run_fd):
    """True when either fence name is present in the directory open at
    run_fd, whatever its kind or content, or when presence cannot be
    decided. Only a clean ENOENT for both names admits."""
    for name in (MARKER, MARKER_TMP):
        try:
            os.stat(name, dir_fd=run_fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        except OSError:
            return True
        return True
    return False


def check_record(rec):
    """Raise FenceError unless rec is one complete, consistent pending
    record of the closed v1 shape (§B). Returns None."""
    if type(rec) is not dict or set(rec) != _KEYS:
        raise FenceError()
    phase, operation, role = rec["phase"], rec["operation"], rec["role"]
    if type(phase) is not str or type(operation) is not str or type(role) is not str:
        raise FenceError()
    if type(rec["v"]) is not int or rec["v"] != 1 or role not in _SHAPES.get((phase, operation), ()):
        raise FenceError()
    if type(rec["nonce"]) is not str or not _NONCE.fullmatch(rec["nonce"]):
        raise FenceError()
    if not (_nonneg(rec["root_dev"]) and _nonneg(rec["root_ino"])):
        raise FenceError()
    try:
        _check_head(rec["root"])
        _check_component("name", rec["name"])
        _check_component("base", rec["base"], empty_ok=True)
        _check_component("alias", rec["alias"])
    except (TypeError, ValueError):
        raise FenceError() from None
    aid = rec["aid"]
    if phase == "creating":
        if aid is not None:
            raise FenceError()
    elif type(aid) is not str or not _AID.fullmatch(aid):
        raise FenceError()
    http, tcp = rec["http"], rec["tcp"]
    if operation in _PORTED:
        if not _port(http) or not (tcp is None or _port(tcp)) or tcp == http:
            raise FenceError()
        if tcp is not None and role != "witness":
            raise FenceError()
    elif http is not None or tcp is not None:
        raise FenceError()


def encode_record(rec):
    """The canonical bytes of a checked record: sorted keys, compact
    separators, ensure_ascii=False, one final LF."""
    check_record(rec)
    data = (json.dumps(rec, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    if len(data) > _MARKER_MAX:
        raise FenceError()
    return data


def _pairs(items):
    record = {}
    for key, value in items:
        if key in record:
            raise ValueError("duplicate key")
        record[key] = value
    return record


def _no_constant(_name):
    raise ValueError("nonfinite")


def decode_record(data):
    """The record for exactly canonical bytes, else FenceError."""
    if len(data) > _MARKER_MAX or not data.endswith(b"\n"):
        raise FenceError()
    try:
        rec = json.loads(data.decode("utf-8", errors="strict"), object_pairs_hook=_pairs,
                         parse_constant=_no_constant, parse_float=_reject_float)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise FenceError() from None
    if encode_record(rec) != data:
        raise FenceError()
    return rec


def _reject_float(_text):
    raise ValueError("float")


def read_marker(run_fd):
    """(key, record, raw bytes) of the present .custody-v1, read through the
    retained run descriptor: no-follow, regular, single link, 0600, owned by
    the effective user, identity checked before and after one bounded read.
    FenceError for an absent, unsafe, changed or noncanonical marker."""
    try:
        entry = os.stat(MARKER, dir_fd=run_fd, follow_symlinks=False)
    except OSError:
        raise FenceError() from None
    if not _private_file(entry):
        raise FenceError()
    try:
        fd = os.open(MARKER, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=run_fd)
    except OSError:
        raise FenceError() from None
    try:
        st = os.fstat(fd)
        if _key(st) != _key(entry) or not _private_file(st):
            raise FenceError()
        data = b""
        while len(data) <= _MARKER_MAX:
            chunk = os.read(fd, _MARKER_MAX + 1 - len(data))
            if not chunk:
                break
            data += chunk
        after = os.fstat(fd)
        again = os.stat(MARKER, dir_fd=run_fd, follow_symlinks=False)
        if (_key(after) != _key(st) or _key(again) != _key(st) or after.st_size != len(data)
                or after.st_mtime_ns != st.st_mtime_ns):
            raise FenceError()
    except OSError:
        raise FenceError() from None
    finally:
        os.close(fd)
    return _key(entry), decode_record(data), data


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        written = _write(fd, view)
        if not isinstance(written, int) or written <= 0:
            raise OSError(errno.EIO, "write made no progress")
        view = view[written:]


def _create(run_fd, name, data):
    """Exclusive private create, full write, fsync. Returns the key."""
    try:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, _FILE_MODE,
                     dir_fd=run_fd)
    except OSError:
        raise FenceError() from None
    try:
        _write_all(fd, data)
        _fsync(fd)
        st = os.fstat(fd)
        entry = os.stat(name, dir_fd=run_fd, follow_symlinks=False)
        if not _private_file(st) or st.st_size != len(data) or _key(entry) != _key(st):
            raise FenceError()
        return _key(st)
    except OSError:
        raise FenceError() from None
    finally:
        os.close(fd)


def publish_pending(run_fd, rec):
    """Exclusive creation of the first fence (phase creating, init) or of
    an applying record on a fence-free root: O_CREAT|O_EXCL, full write,
    fsync the file then the run directory. A competing creator loses.
    Returns the marker key."""
    data = encode_record(rec)
    if not (rec["phase"] == "creating" or rec["phase"] == "applying" and rec["operation"] != "provision"):
        raise FenceError()
    if fenced(run_fd):
        raise FenceError()
    key = _create(run_fd, MARKER, data)
    try:
        _fsync(run_fd)
    except OSError:
        raise FenceError() from None
    return key


_IMMUTABLE = ("v", "nonce", "root", "root_dev", "root_ino", "name", "base", "alias", "role", "http", "tcp")


def _permitted(prior, nxt):
    """The two staged transitions of the §B table."""
    if any(prior[k] != nxt[k] for k in _IMMUTABLE):
        return False
    if prior["phase"] == "creating" and prior["operation"] == "init":
        return nxt["phase"] == "awaiting" and nxt["operation"] == "init"
    if prior["phase"] == "awaiting" and prior["operation"] == "init":
        return (nxt["phase"] == "applying" and nxt["operation"] == "provision"
                and nxt["aid"] == prior["aid"])
    return False


def replace_pending(run_fd, prior_key, prior_rec, rec):
    """Stage rec in the exclusive temporary, sync it, compare the prior
    marker's inode and exact contents, atomically replace it and sync the
    run directory. Returns the new key. The temporary stays (and keeps
    fencing) whenever the replacement cannot be completed."""
    data = encode_record(rec)
    prior_data = encode_record(prior_rec)
    if not _permitted(prior_rec, rec):
        raise FenceError()
    _same(run_fd, prior_key, prior_data)       # before staging: a changed prior stages nothing
    key = _create(run_fd, MARKER_TMP, data)
    _same(run_fd, prior_key, prior_data)       # after staging: a race leaves the fencing temporary
    try:
        _rename(MARKER_TMP, MARKER, src_dir_fd=run_fd, dst_dir_fd=run_fd)
        _fsync(run_fd)
    except OSError:
        raise FenceError() from None
    return key


def _same(run_fd, key, data):
    current_key, _current, raw = read_marker(run_fd)
    if current_key != key or raw != data:
        raise FenceError()


def finish_pending(run_fd, key, rec):
    """After durable verification: unlink only the verified applying record
    this invocation published, then sync the run directory."""
    data = encode_record(rec)
    if rec["phase"] != "applying":
        raise FenceError()
    try:
        os.stat(MARKER_TMP, dir_fd=run_fd, follow_symlinks=False)
        raise FenceError()                     # a staging name present: never finish
    except FileNotFoundError:
        pass
    except OSError:
        raise FenceError() from None
    _same(run_fd, key, data)
    try:
        _unlink(MARKER, dir_fd=run_fd)
        _fsync(run_fd)
    except OSError:
        raise FenceError() from None


# ===========================================================================
# The request, the plan and the offline custody session
# ===========================================================================

import secrets
from dataclasses import dataclass

from . import node_coordination as _nc
class _Enrollment:
    """node_enrollment, imported on first attribute use. The fence predicate
    and its importers (node_coordination, node_daemon) then load no keri.core,
    keri.db or lmdb at import time; only a custody call (execute and the
    session, after validation) needs the parser and the store helpers."""

    __slots__ = ()

    def __getattr__(self, name):
        from . import node_enrollment
        return getattr(node_enrollment, name)


_ne = _Enrollment()
from .node_planning import custody_targets as _custody_targets
from .types import ExecutionBudget, Observation, ServiceOutcome

_OPERATIONS = {
    "init": _SERVICE_ROLES + _BULK_ROLES,
    "provision": _SERVICE_ROLES + _BULK_ROLES,
    "client-provision": ("client",),
    "mailbox-revise": ("mailbox",),
    "mailbox-deny": ("mailbox",),
    "registrar-revise": ("registrar",),
    "observer-revise": ("observer",),
}
_FINAL = {"init": "pending", "provision": "provisioned", "client-provision": "provisioned",
          "mailbox-revise": "revised", "mailbox-deny": "denied", "registrar-revise": "revised",
          "observer-revise": "revised"}
# The two branches that take the borrowed export directory D (P import).
_CAPTURED = frozenset({("provision", "registrar"), ("registrar-revise", "registrar")})
_FD_MAX = 2 ** 31 - 1
_UP_MAX = 256                        # ".." steps at most when proving D is not below R
_LOCK_WAIT = 5.0                     # seconds of lock wait at most, clipped to the budget
_PASSCODE = re.compile(r"[A-Za-z0-9_-]{21}")

_INVALID_INPUT = ("invalid_input", "INVALID_ARGUMENT")
_NO_CONSENT = ("needs_input", "CONFIRMATION_REQUIRED")
_NO_PASSCODE = ("needs_input", "INPUT_REQUIRED")
_MISSING = ("missing_resource", "KEYSTORE_NOT_FOUND")
_UNSAFE_PATH = ("authentication", "INVALID_PERMISSIONS")
_AUTH = ("authentication", "KEYSTORE_AUTH_FAILED")
_DEADLINE = ("deadline", "OPERATION_TIMEOUT")
_INTERRUPTED = ("interrupted", "INTERRUPTED")
_CLEANUP = ("internal", "CLEANUP_FAILED")
_PAIRS = _nc._RUN_PAIRS | frozenset({_NO_PASSCODE})
_SERVICE_TABLES = (b"w1.", b"m1policy.", b"w1client.", b"bulkpolicy.", b"bulkbind.", b"bulkseen.")
_DENY = "mailbox-deny.json"


@dataclass(frozen=True, kw_only=True, slots=True, repr=False)
class CustodyRequest:
    """One offline custody request (P8-P §A, §F). Immutable data only: no
    store, descriptor or callable. manifest is the canonical manifest bytes
    for the four manifest operations and None for init. authorized is True
    only for --yes or a direct caller's explicit consent."""
    operation: str
    role: str
    head_dir: str
    name: str
    base: str
    alias: str
    expected_aid: str | None
    http: int | None
    tcp: int | None
    manifest: bytes | None
    authorized: bool

    def __repr__(self):
        return "CustodyRequest(<redacted>)"


@dataclass(frozen=True, slots=True)
class _Head:
    head_dir: str


@dataclass(frozen=True, kw_only=True, slots=True, repr=False)
class CustodyPlan:
    """The exact custody targets of one request: R, R/run, R/run/node.lock
    and one WRITE claim per target in identity order. address carries only
    the head (the coordination session reads address.head_dir)."""
    address: _Head
    role: str
    targets: tuple
    claims: tuple
    run_dir: str
    node_lock: str

    def __repr__(self):
        return f"CustodyPlan(<redacted>, targets={len(self.targets)})"


def _aid_ok(value):
    return type(value) is str and _AID.fullmatch(value) is not None


def _check_request(r):
    """TypeError or ValueError (fixed messages) unless r is one complete,
    consistent request of the closed operation table."""
    for field in ("operation", "role", "head_dir", "name", "base", "alias"):
        if type(getattr(r, field)) is not str:
            raise TypeError("request field type")
    if type(r.authorized) is not bool:
        raise TypeError("authorized must be a bool")
    if r.role not in _OPERATIONS.get(r.operation, ()):
        raise ValueError("operation and role do not match")
    _custody_targets(head_dir=r.head_dir, name=r.name, base=r.base, alias=r.alias, role=r.role)
    if r.operation == "init":
        if r.expected_aid is not None or r.manifest is not None:
            raise ValueError("init takes no AID or manifest")
        if not _port(r.http) or not (r.tcp is None or _port(r.tcp)) or r.tcp == r.http:
            raise ValueError("init ports")
        if r.tcp is not None and r.role != "witness":
            raise ValueError("only a witness has TCP")
    else:
        if not _aid_ok(r.expected_aid) or type(r.manifest) is not bytes:
            raise ValueError("expected AID and manifest required")
        if r.http is not None or r.tcp is not None:
            raise ValueError("no port selection here")


def custody_plan(request):
    """The CustodyPlan of a checked request. Pure: no I/O."""
    _check_request(request)
    targets, claims = _custody_targets(head_dir=request.head_dir, name=request.name, base=request.base,
                                       alias=request.alias, role=request.role)
    run_dir = request.head_dir + "/run"
    return CustodyPlan(address=_Head(request.head_dir), role=request.role, targets=targets, claims=claims,
                       run_dir=run_dir, node_lock=run_dir + "/node.lock")


def _refused(pair):
    return _nc._refused(pair)


def execute(request, *, passcode, budget, select_root, export, capture=None):
    """Run one offline custody operation. Returns one ServiceOutcome whose
    value is exactly {schema_version, operation, role, aid, state} on
    success. Nothing is invoked and no I/O happens before validation,
    consent and secret selection; no passcode is read before both locks.

    capture (W-132 · P8-CHO §B) is the borrowed export directory D of C: a
    plain int descriptor (3..2**31-1, never a bool), required on registrar
    provision and registrar-revise and refused on every other branch. The
    service rechecks it, opens below it only relative and no-follow and
    never closes it."""
    if (type(request) is not CustodyRequest or type(budget) is not ExecutionBudget or not callable(select_root)
            or not (passcode is None or callable(passcode))):
        return _refused(_INVALID_INPUT)
    try:
        cplan = custody_plan(request)
    except (TypeError, ValueError):
        return _refused(_INVALID_INPUT)
    if (request.operation, request.role) in _CAPTURED:
        if type(capture) is not int or not 3 <= capture <= _FD_MAX:
            return _refused(_INVALID_INPUT)
    elif capture is not None:
        return _refused(_INVALID_INPUT)
    if (request.operation == "init") != callable(export) or not (export is None or callable(export)):
        return _refused(_INVALID_INPUT)
    if request.authorized is not True:
        return _refused(_NO_CONSENT)
    if passcode is None:
        return _refused(_NO_PASSCODE)
    if budget.cancel.requested:
        return _refused(_INTERRUPTED)
    if _nc._now() >= budget.deadline:
        return _refused(_DEADLINE)
    doc = None
    if request.operation != "init":
        try:
            doc = _ne.parse_manifest(request.manifest)
        except _ne.ManifestError:
            return _refused(_INVALID_INPUT)
        if (doc["operation"], doc["role"], doc["aid"]) != (request.operation, request.role, request.expected_aid):
            return _refused(_INVALID_INPUT)
    return _Custody(request, cplan, doc, budget, select_root, passcode, export, capture).execute(None)


class _Once:
    """A registered closer that runs its close exactly once; later calls
    (the session's final unwind) are no-ops returning None."""

    def __init__(self, close):
        self.close, self.done = close, False

    def __call__(self):
        if self.done:
            return None
        self.done = True
        return self.close()


class _Custody(_nc._Run):
    """One offline custody invocation after validation and consent."""

    def __init__(self, request, cplan, doc, budget, select_root, passcode, export, capture=None):
        super().__init__(cplan, budget, select_root, _LOCK_WAIT, pairs=_PAIRS, role=request.role)
        self.request, self.doc = request, doc
        self.passcode, self.export = passcode, export
        self.capture, self.capture_key = capture, None    # borrowed: never closed here
        self.bulk = None                 # (checkpoint, written state) of a bulk branch
        self.head_fds, self.head_keys = [], []
        self.expect = None               # (key, raw) of the fence this session currently expects
        self.effects = False             # a lasting store or fence change happened
        self.result = None
        self.aid = None

    # -- plan, head and bootstrap ------------------------------------------

    def pin_plan(self):
        try:
            fresh = custody_plan(self.request)
        except (TypeError, ValueError):
            raise _nc._Stop(_nc._INTERNAL) from None
        if fresh != self.plan:
            raise _nc._Stop(_nc._INTERNAL)

    def pin_head(self):
        parts = [p for p in self.plan.address.head_dir.split("/") if p]
        self.head_fds, self.head_keys = _nc._walk(self.plan.address.head_dir, owned_from=len(parts) - 1,
                                                  unsafe=_nc._UNSAFE_PATH, missing=_nc._MISSING)

    @property
    def head_fd(self):
        return self.head_fds[-1]

    def bootstrap(self):
        """Init: an empty owned R gains only R/run (0700, exclusive). Client:
        a verified existing controller root may gain a missing R/run."""
        names = os.listdir(self.head_fd)
        op = self.request.operation
        if op == "init" and names:
            raise _nc._Stop(_nc._CHANGED)
        if op in ("init", "client-provision") and "run" not in names:
            try:
                os.mkdir("run", 0o700, dir_fd=self.head_fd)
            except FileExistsError:
                raise _nc._Stop(_nc._CHANGED) from None       # a competing creator wins
            except OSError:
                raise _nc._Stop(_nc._UNSAFE_PATH) from None
            self.created = True
            _fsync(self.head_fd)

    # -- the whole operation, in order ---------------------------------------

    def body(self, _preflight=None, _guard=None):
        self.pin_plan()
        self.check()
        self.root = self.choose_root()
        self.check()
        self.pin_head()
        self.bootstrap()
        self.pin_node()
        self.check_overlap()
        self.check_root_parent()
        self.check()
        self.lock()
        _fsync(self.run_fd)                    # a node.lock this run created is durable
        self.pin_root()
        if self.request.operation == "provision":
            self.adopt()                       # the awaiting fence, read only under rank zero
        self.checkpoint()
        self.check()
        getattr(self, "op_" + self.request.operation.replace("-", "_"))()

    # -- checkpoints -----------------------------------------------------------

    def checkpoint(self):
        try:
            self.verify_retained()             # its fresh walk of R/run covers R and every ancestor
            if (self.node_keys[:-1] != self.head_keys
                    or _nc._key(os.fstat(self.head_fd)) != self.head_keys[-1]):
                raise _nc._Stop(_nc._CHANGED)
        except OSError:
            raise _nc._Stop(_nc._CHANGED) from None
        if self.select_root() != self.root:
            raise _nc._Stop(_nc._CHANGED)
        self.check_fence()
        if self.inspection is not None and self.inspection.recheck() is not None:
            raise _nc._Stop(_nc._INTERNAL)

    def check_fence(self):
        """No fence unless this session expects one; an expected fence must
        be exactly the bytes and inode this session last published or read,
        with no staging name beside it."""
        if self.expect is None:
            if fenced(self.run_fd):
                raise _nc._Stop(_nc._CHANGED)
            return
        try:
            os.stat(MARKER_TMP, dir_fd=self.run_fd, follow_symlinks=False)
            raise _nc._Stop(_nc._CHANGED)
        except FileNotFoundError:
            pass
        except OSError:
            raise _nc._Stop(_nc._CHANGED) from None
        try:
            key, _rec, raw = read_marker(self.run_fd)
        except FenceError:
            raise _nc._Stop(_nc._CHANGED) from None
        if (key, raw) != self.expect:
            raise _nc._Stop(_nc._CHANGED)

    # -- small helpers ---------------------------------------------------------------

    def root_key(self):
        return self.head_keys[-1]

    def record(self, phase, aid, http=None, tcp=None, nonce=None):
        r = self.request
        dev, ino = self.root_key()
        return dict(v=1, phase=phase, operation=r.operation, role=r.role, nonce=nonce or secrets.token_hex(16),
                    root=r.head_dir, root_dev=dev, root_ino=ino, name=r.name, base=r.base, alias=r.alias,
                    aid=aid, http=http, tcp=tcp)

    def publish(self, rec):
        """Exclusive first fence (creating, or applying on a fence-free root)."""
        self.check()
        self.checkpoint()
        self.uncertain = True
        try:
            key = publish_pending(self.run_fd, rec)
        except FenceError:
            raise _nc._Stop(_nc._CHANGED) from None
        self.effects = True
        self.expect = (key, encode_record(rec))
        self.uncertain = False

    def replace(self, prior, rec):
        self.check()
        self.checkpoint()
        self.uncertain = True
        try:
            key = replace_pending(self.run_fd, self.expect[0], prior, rec)
        except FenceError:
            raise _nc._Stop(_nc._CHANGED) from None
        self.effects = True
        self.expect = (key, encode_record(rec))
        self.uncertain = False

    def finish(self, rec):
        self.checkpoint()
        self.uncertain = True
        try:
            finish_pending(self.run_fd, self.expect[0], rec)
        except FenceError:
            raise _nc._Stop(_nc._CHANGED) from None
        self.expect = None
        self.uncertain = False

    def consume(self):
        """The passcode, read exactly once, under both locks."""
        source, self.passcode = self.passcode, None
        if source is None:
            raise _nc._Stop(_nc._INTERNAL)
        try:
            value = source()
        except Exception:  # noqa: BLE001 - no source text escapes
            raise _nc._Stop(_NO_PASSCODE) from None
        if type(value) is not str or len(value) < 21:
            raise _nc._Stop(_AUTH)
        if self.request.operation == "init" and not _PASSCODE.fullmatch(value):
            raise _nc._Stop(_AUTH)
        return value

    def verifies(self, ks, secret):
        from .lifecycle import init_credential_verifies
        aeid = ks.gbls.get("aeid")
        if not aeid or not init_credential_verifies(aeid, {"passcode": secret}, temp=False):
            raise _nc._Stop(_AUTH)

    def register_once(self, close):
        once = _Once(close)
        self.register(once)
        return once

    def close_now(self, closers):
        """Close in reverse, each exactly once. An unproven close keeps every
        custody until process teardown."""
        for close in reversed(closers):
            try:
                result = close()
            except BaseException:
                self.hold = True
                raise _nc._Stop(_CLEANUP) from None
            if result is not None:
                self.hold = True
                raise _nc._Stop(_CLEANUP)

    def sync_dirs(self):
        """fsync R and every directory on every target path below it."""
        seen = set()
        for _kind, path in self.plan.targets:
            if _kind == "acdc" and self.request.operation == "init":
                continue                       # the bulk registry is created at provision
            rel = path[len(self.plan.address.head_dir) + 1:].split("/")
            for depth in range(len(rel) - 1 if _kind == "cf" else len(rel)):
                sub = "/".join(rel[:depth + 1])
                if sub in seen:
                    continue
                seen.add(sub)
                fd = os.open(sub, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self.head_fd)
                try:
                    _fsync(fd)
                finally:
                    os.close(fd)
        _fsync(self.head_fd)

    def reopen_readonly(self, kinds):
        """Fresh exact-existing read-only instances (registered first),
        returned with their once-closers for the independent verification."""
        from ...app.keeping import Keeper
        from ...db.basing import Baser
        from ...vdr.eventing import Reger
        from ...app.storing import Mailboxer
        r = self.request
        klasses = {"ks": (Keeper, r.name), "db": (Baser, r.name), "reg": (Reger, r.alias), "mbx": (Mailboxer, r.alias)}
        stores, closers = {}, []
        for kind in kinds:
            klas, leaf = klasses[kind]
            kwa = dict(name=leaf, base=r.base, headDirPath=r.head_dir, temp=False, reopen=False)
            if kind == "reg":
                kwa["db"] = stores["db"]
            store = klas(**kwa)
            closers.append(self.register_once(_ne.store_closer(store)))
            try:
                store.reopen(exact="existing", readonly=True)
            except Exception:  # noqa: BLE001 - verification fails closed
                raise _nc._Stop(_nc._CHANGED) from None
            stores[kind] = store
        return stores, closers

    def inspect(self, port=None):
        """The read-only survey and probes of an existing installation,
        under both locks, through the admission inspection."""
        from . import node_admission
        r = self.request
        try:
            self.inspection = node_admission.custody_preflight(
                head=r.head_dir, name=r.name, base=r.base, alias=r.alias, role=r.role, targets=self.plan.targets,
                register=self.register, refuse=self.refuse, port=port)
        except (TypeError, ValueError):
            raise _nc._Stop(_nc._INTERNAL) from None
        self.checkpoint()
        for kind, _path in self.plan.targets:
            if kind == "acdc":
                continue                       # the bulk registry: keri.acdc.bulkpolicy, exactly
            self.check()
            self.uncertain = True             # a native open may create or change lock.mdb
            self.inspection.open_one(kind)
            self.checkpoint()
        self.uncertain = False
        return self.inspection.probe_stores()

    def done(self, aid):
        r = self.request
        self.aid = aid
        self.result = {"schema_version": "1", "operation": r.operation, "role": r.role, "aid": aid,
                       "state": _FINAL[r.operation]}

    # -- classification and outcome ------------------------------------------------

    def classify(self, exc):
        pair = getattr(exc, "pair", None)
        if pair in self.pairs:
            return _nc._Stop(pair)
        return super().classify(exc)

    def close_descriptors(self):
        fds, self.head_fds = self.head_fds, []
        _nc._close_all(fds)
        super().close_descriptors()

    def outcome(self, stop, value=None, continuous=False):
        if self.cleanup_failed:
            cleanup = "failed"
        elif self.cleanup_unknown or self.retained:
            cleanup = "unknown"
        else:
            cleanup = "complete"
        if self.created or self.effects:
            local = "changed"
        elif self.uncertain:
            local = "unknown"
        else:
            local = "unchanged"
        if stop is None and self.result is not None and cleanup == "complete":
            return ServiceOutcome(value=dict(self.result), failure=None,
                                  observation=Observation(local=local, network="not-started", cleanup=cleanup,
                                                          stage="bootstrap", aid=self.aid, sn=None, said=None))
        if stop is None:
            stop = _nc._Stop(_CLEANUP if cleanup != "complete" else _nc._INTERNAL)
        return _nc._refused((stop.kind, stop.code), local, cleanup, "not-started")

    # -- init -----------------------------------------------------------------------

    def op_init(self):
        r = self.request
        if sorted(os.listdir(self.head_fd)) != ["run"] or sorted(os.listdir(self.run_fd)) != ["node.lock"]:
            raise _nc._Stop(_nc._CHANGED)       # partial setup or a competing writer: manual review
        secret = self.consume()
        try:
            self.publish(self.record("creating", None, r.http, r.tcp))
            creating = self.record_expected()
            aid, document = self.create(secret)
            self.check()
            self.checkpoint()
            self.uncertain = True
            try:
                self.export(document)
            except Exception:  # noqa: BLE001 - a failed export leaves the creating fence
                raise _nc._Stop(_nc._INTERNAL) from None
            self.uncertain = False
            awaiting = dict(creating, phase="awaiting", aid=aid)
            self.replace(creating, awaiting)
        finally:
            secret = None
        self.done(aid)

    def record_expected(self):
        return decode_record(self.expect[1])

    def create(self, secret):
        """Exclusive fresh stores and CF, the identity, durable sync and
        verified closure, then the independent read-only verification.
        Returns (aid, enrollment document bytes)."""
        from ...app import habbing
        from ...app.keeping import Keeper
        from ...app.storing import Mailboxer
        from ...db.basing import Baser
        from ...kering import AuthError, ConfigurationError
        from ...vdr.eventing import Reger
        from .node_admission import _ConfigView
        r = self.request
        kinds = [k for k, _ in self.plan.targets]
        self.uncertain = True
        closers = []
        stores = {}
        for kind, klas, leaf in (("ks", Keeper, r.name), ("db", Baser, r.name), ("reg", Reger, r.alias),
                                 ("mbx", Mailboxer, r.alias)):
            if kind not in kinds:
                continue
            self.check()
            kwa = dict(name=leaf, base=r.base, headDirPath=r.head_dir)
            if kind == "reg":
                kwa["db"] = stores["db"]
            store = klas(temp=False, reopen=False, **kwa)
            closers.append(self.register_once(_ne.store_closer(store)))
            self.effects = True
            try:
                store.reopen(exact="fresh", readonly=False)
            except Exception:  # noqa: BLE001 - an existing or unsafe leaf refuses
                raise _nc._Stop(_nc._CHANGED) from None
            if store.path != dict(self.plan.targets)[kind]:
                raise _nc._Stop(_nc._CHANGED)
            stores[kind] = store
        self.create_cf()
        self.checkpoint()
        view = _ConfigView()
        try:
            hby = habbing.Habery(name=r.name, base=r.base, headDirPath=r.head_dir, temp=False, clear=False,
                                 free=False, ks=stores["ks"], db=stores["db"], cf=view, bran=secret)
        except (AuthError, ValueError):
            raise _nc._Stop(_AUTH) from None
        except ConfigurationError:
            raise _nc._Stop(_nc._CHANGED) from None
        if not hby.inited:
            raise _nc._Stop(_nc._CHANGED)
        try:
            aid, frames = _ne.create_identity(hby=hby, alias=r.alias, http=r.http, tcp=r.tcp)
        except (_ne.IdentityError, _ne.EvidenceError):
            raise _nc._Stop(_nc._CHANGED) from None
        spre = stores["db"].hbys.get(_ne.SIGNER)
        self.verify_identity(stores, secret, aid, spre)
        self.checkpoint()
        for store in stores.values():
            store.env.sync(True)
        self.close_now(closers)
        if view.close() is not True:
            raise _nc._Stop(_CLEANUP)
        self.sync_dirs()
        self.checkpoint()
        again, closers = self.reopen_readonly(kinds_without_cf(kinds))
        self.verify_identity(again, secret, aid, spre)
        self.close_now(closers)
        self.checkpoint()
        return aid, _ne.enrollment_document(role=r.role, aid=aid, frames=frames)

    def verify_identity(self, stores, secret, aid, spre):
        r = self.request
        ks, db = stores["ks"], stores["db"]
        self.verifies(ks, secret)
        if (not spre or not _ne.service_profile(ks, db, aid=aid, alias=r.alias)
                or not _ne.endpoints_exact(db, aid=aid, http=r.http, tcp=r.tcp)
                or not _ne.history_only(db, {aid, spre}) or not _ne.escrows_empty(db)
                or _tables_present(db, _SERVICE_TABLES)):
            raise _nc._Stop(_nc._CHANGED)
        if "mbx" in stores and (_tables_present(stores["mbx"], (b"m1seen.",)) or not _mailbox_empty(stores["mbx"])):
            raise _nc._Stop(_nc._CHANGED)

    def create_cf(self):
        """keri/cf/<base>/<name>.json: directories 0700 created no-follow below
        R, the file exclusively 0600 holding exactly {} without LF, read back
        through its own descriptor."""
        r = self.request
        path = dict(self.plan.targets)["cf"]
        rel = path[len(r.head_dir) + 1:].split("/")
        fds = []
        try:
            parent = self.head_fd
            for comp in rel[:-1]:
                try:
                    os.mkdir(comp, 0o700, dir_fd=parent)
                except FileExistsError:
                    pass
                fd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
                fds.append(fd)
                st = os.fstat(fd)
                if not _nc._owned(st):
                    raise _nc._Stop(_nc._UNSAFE_PATH)
                parent = fd
            try:
                fd = os.open(rel[-1], os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, _FILE_MODE,
                             dir_fd=parent)
            except OSError:
                raise _nc._Stop(_nc._CHANGED) from None
            try:
                _write_all(fd, _ne._CF_BYTES)
                _fsync(fd)
                st = os.fstat(fd)
                if not _private_file(st) or os.pread(fd, 16, 0) != _ne._CF_BYTES:
                    raise _nc._Stop(_nc._CHANGED)
            finally:
                os.close(fd)
            for fd in reversed(fds):
                _fsync(fd)
        finally:
            _nc._close_all(fds)

    # -- provision ------------------------------------------------------------------

    def adopt(self):
        try:
            key, rec, raw = read_marker(self.run_fd)
        except FenceError:
            raise _nc._Stop(_nc._CHANGED) from None
        self.expect = (key, raw)

    def op_provision(self):
        r = self.request
        rec = decode_record(self.expect[1])
        if (rec["phase"], rec["operation"], rec["role"]) != ("awaiting", "init", r.role) or any(
                rec[k] != v for k, v in (("root", r.head_dir), ("name", r.name), ("base", r.base),
                                         ("alias", r.alias), ("aid", r.expected_aid))) \
                or (rec["root_dev"], rec["root_ino"]) != self.root_key():
            raise _nc._Stop(_nc._CHANGED)
        self.checkpoint()
        probes = self.inspect(port=rec["http"])
        ks, db = probes["ks"], probes["db"]
        spre = db.hbys.get(_ne.SIGNER)
        if (not spre or not _ne.service_profile(ks, db, aid=r.expected_aid, alias=r.alias)
                or not _ne.endpoints_exact(db, aid=r.expected_aid, http=rec["http"], tcp=rec["tcp"])
                or not _ne.history_only(db, {r.expected_aid, spre}) or not _ne.escrows_empty(db)
                or _tables_present(db, _SERVICE_TABLES)
                or ("mbx" in probes and (_tables_present(probes["mbx"], (b"m1seen.",))
                                         or not _mailbox_empty(probes["mbx"])))
                or _deny_present(self.head_fd)):
            raise _nc._Stop(_nc._CHANGED)
        checkpoint = None
        if r.role == "mailbox":
            _ne.mailbox_precheck(db=db, doc=self.doc, aid=r.expected_aid)
        elif r.role == "watcher":
            _ne.watcher_precheck(db=db, doc=self.doc, aid=r.expected_aid)
        elif r.role in _BULK_ROLES:
            if self.acdc_present():
                raise _nc._Stop(_nc._CHANGED)  # the registry is created here, exclusively
            self.check_capture()
            checkpoint = _ne.bulk_precheck(db=db, doc=self.doc, aid=r.expected_aid, role=r.role, http=rec["http"],
                                           now=_utc_micros(), capture=self.capture)
        secret = self.consume()
        try:
            self.verifies(ks, secret)
        finally:
            secret = None
        self.inspection.config_view()
        self.inspection.close_probes()
        applying = dict(rec, phase="applying", operation="provision")
        self.replace(rec, applying)
        if r.role in _BULK_ROLES:
            self.apply_bulk(http=rec["http"], checkpoint=checkpoint, revise=False)
        elif r.role != "witness":
            ctx = self.context(http=rec["http"])
            self.uncertain = True
            stores = self.inspection.open_writable()
            self.effects = True
            epoch = secrets.token_hex(16)
            if r.role == "mailbox":
                _ne.provision_mailbox(db=stores["db"], mbx=stores["mbx"], doc=self.doc, ctx=ctx, epoch=epoch)
            else:
                _ne.provision_watcher(db=stores["db"], doc=self.doc, ctx=ctx, epoch=epoch)
            self.settle(stores)
        self.verify_provisioned(rec["http"], rec["tcp"], spre)
        self.finish(applying)
        self.done(r.expected_aid)

    def context(self, http=None):
        r = self.request
        dev, ino = self.root_key()
        return dict(role=r.role, root=r.head_dir, root_dev=dev, root_ino=ino, name=r.name, base=r.base,
                    alias=r.alias, aid=r.expected_aid, http=http)

    def settle(self, stores):
        """Durable sync of every writable store, then verified closure in
        reverse (the admission closers, each exactly once)."""
        for store in stores.values():
            store.env.sync(True)
        self.close_now([c for c in self.closers if not isinstance(c, _Once)])
        self.closers = [c for c in self.closers if isinstance(c, _Once)]
        self.sync_dirs()
        self.checkpoint()

    def verify_provisioned(self, http, tcp, spre):
        """Under both locks: fresh read-only instances, identity, endpoints
        and the branch postcondition, then closed again."""
        from ...app import mailboxing, watchserving
        r = self.request
        kinds = kinds_without_cf([k for k, _ in self.plan.targets])
        stores, closers = self.reopen_readonly(kinds)
        ks, db = stores["ks"], stores["db"]
        if (not _ne.service_profile(ks, db, aid=r.expected_aid, alias=r.alias)
                or not _ne.endpoints_exact(db, aid=r.expected_aid, http=http, tcp=tcp)):
            raise _nc._Stop(_nc._CHANGED)
        ctx = self.context(http=http)
        try:
            if r.role == "witness":
                if (_tables_present(db, _SERVICE_TABLES) or _tables_present(stores["mbx"], (b"m1seen.",))
                        or not _ne.history_only(db, {r.expected_aid, spre})):
                    raise _nc._Stop(_nc._CHANGED)
            elif r.role == "mailbox":
                b = mailboxing.checkMailboxProvisioned(db=db, mbx=stores["mbx"])
                if (b.aid, b.root, b.root_dev, b.root_ino, b.name, b.base, b.alias) != (
                        ctx["aid"], ctx["root"], ctx["root_dev"], ctx["root_ino"], ctx["name"], ctx["base"],
                        ctx["alias"]) or [g.recipient for g in b.grants] != [g["recipient"] for g in self.doc["grants"]]:
                    raise _nc._Stop(_nc._CHANGED)
                for grant in b.grants:
                    mailboxing.checkGrant(db, b.aid, grant)
            elif r.role == "watcher":
                b = watchserving.checkWatcherProvisioned(db=db)
                if (b.aid, b.root, b.name, b.base, b.alias, b.http_port, b.controller, b.grant_said) != (
                        ctx["aid"], ctx["root"], ctx["name"], ctx["base"], ctx["alias"], http,
                        self.doc["controller"], self.doc["grant_said"]):
                    raise _nc._Stop(_nc._CHANGED)
            elif r.role in _BULK_ROLES:
                checkpoint, state = self.bulk
                _ne.verify_bulk(db=db, role=r.role, ctx=ctx, checkpoint=checkpoint, state=state)
        except (mailboxing.MailboxPolicyError, watchserving.WatcherPolicyError):
            raise _nc._Stop(_nc._CHANGED) from None
        self.close_now(closers)
        self.checkpoint()

    # -- client ---------------------------------------------------------------------

    def op_client_provision(self):
        from ...core.coring import Prefixer
        r = self.request
        probes = self.inspect()
        ks, db = probes["ks"], probes["db"]
        c = r.expected_aid
        try:
            nontransferable = not Prefixer(qb64=c).transferable
        except Exception:  # noqa: BLE001 - not an identifier
            nontransferable = False
        if (db.names.get(keys=("", r.alias)) != c or c not in db.prefixes or not nontransferable
                or _tables_present(db, _SERVICE_TABLES)):
            raise _nc._Stop(_nc._CHANGED)
        for binding in self.doc["bindings"]:
            if binding["controller"] != c:
                raise _nc._Stop(_nc._CHANGED)
            _ne.watched_proof(db, binding["watched"])       # G-W123, read-only, before any fence
        secret = self.consume()
        try:
            self.verifies(ks, secret)
        finally:
            secret = None
        self.inspection.config_view()
        self.inspection.close_probes()
        applying = self.record("applying", c)
        self.publish(applying)
        self.uncertain = True
        stores = self.inspection.open_writable()
        self.effects = True
        rows = _ne.provision_client(db=stores["db"], doc=self.doc, aid=c)
        self.settle(stores)
        self.verify_client(rows)
        self.finish(applying)
        self.done(c)

    def verify_client(self, rows):
        from ...app import watchclient
        stores, closers = self.reopen_readonly(("ks", "db"))
        try:
            if watchclient.readClient(stores["db"]) != rows:
                raise _nc._Stop(_nc._CHANGED)
        except watchclient.WatcherClientError:
            raise _nc._Stop(_nc._CHANGED) from None
        if _tables_present(stores["db"], (b"w1.", b"m1policy.", b"bulkpolicy.")):
            raise _nc._Stop(_nc._CHANGED)
        self.close_now(closers)
        self.checkpoint()

    # -- mailbox maintenance ----------------------------------------------------------

    def maintained(self, precheck):
        """A complete, verified M1 for exactly this root and AID and every
        read-only refusal of the operation (precheck(probes, old)), all
        before the passcode and before any fence."""
        from ...app import mailboxing
        r = self.request
        probes = self.inspect()
        if not _ne.service_profile(probes["ks"], probes["db"], aid=r.expected_aid, alias=r.alias):
            raise _nc._Stop(_nc._CHANGED)
        self.inspection.check_binding("mailbox", r.expected_aid)
        try:
            old = mailboxing.checkMailboxProvisioned(db=probes["db"], mbx=probes["mbx"])
        except mailboxing.MailboxPolicyError:
            raise _nc._Stop(_nc._CHANGED) from None
        dev, ino = self.root_key()
        if (old.root_dev, old.root_ino) != (dev, ino) or old.epoch != self.doc["expected_epoch"]:
            raise _nc._Stop(_nc._CHANGED)
        precheck(probes, old)
        secret = self.consume()
        try:
            self.verifies(probes["ks"], secret)
        finally:
            secret = None
        return probes, old

    def op_mailbox_revise(self):
        r = self.request
        probes, old = self.maintained(lambda probes, old: _ne.mailbox_precheck(
            db=probes["db"], doc=self.doc, aid=r.expected_aid, old=old))
        before = _mailbox_digest(probes["mbx"])
        self.inspection.config_view()
        self.inspection.close_probes()
        applying = self.record("applying", r.expected_aid)
        self.publish(applying)
        self.uncertain = True
        stores = self.inspection.open_writable()
        self.effects = True
        epoch = secrets.token_hex(16)
        while epoch == old.epoch:
            epoch = secrets.token_hex(16)
        new = _ne.revise_mailbox(db=stores["db"], mbx=stores["mbx"], doc=self.doc, ctx=self.context(),
                                 epoch=epoch, old=old)
        if _mailbox_digest(stores["mbx"]) != before:
            raise _nc._Stop(_nc._CHANGED)
        self.settle(stores)
        self.verify_mailbox(new.epoch, before)
        self.finish(applying)
        self.done(r.expected_aid)

    def verify_mailbox(self, epoch, digest):
        from ...app import mailboxing
        stores, closers = self.reopen_readonly(("ks", "db", "mbx"))
        try:
            b = mailboxing.checkMailboxProvisioned(db=stores["db"], mbx=stores["mbx"])
            for grant in b.grants:
                mailboxing.checkGrant(stores["db"], b.aid, grant)
        except mailboxing.MailboxPolicyError:
            raise _nc._Stop(_nc._CHANGED) from None
        if b.epoch != epoch or b.aid != self.request.expected_aid or _mailbox_digest(stores["mbx"]) != digest:
            raise _nc._Stop(_nc._CHANGED)
        self.close_now(closers)
        self.checkpoint()
        return b

    def op_mailbox_deny(self):
        r = self.request
        probes, old = self.maintained(lambda probes, old: _ne.deny_precheck(doc=self.doc, old=old))
        digest = _mailbox_digest(probes["mbx"])
        self.inspection.config_view()
        self.inspection.close_probes()
        applying = self.record("applying", r.expected_aid)
        self.publish(applying)
        self.uncertain = True
        self.effects = True
        _ne.deny_mailbox(root=r.head_dir, doc=self.doc, old=old)
        self.uncertain = False
        self.verify_mailbox(old.epoch, digest)
        self.finish(applying)
        self.done(r.expected_aid)


    # -- hosted bulk registrar and observer (W-132 · P8-CHO §B) ---------------------

    def acdc_present(self):
        """True when anything exists at the exact bulk registry path, walked
        no-follow from R; an unsafe component refuses."""
        rel = dict(self.plan.targets)["acdc"][len(self.request.head_dir) + 1:].split("/")
        fds = []
        try:
            parent = self.head_fd
            for comp in rel[:-1]:
                try:
                    fd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
                except FileNotFoundError:
                    return False
                except OSError:
                    raise _nc._Stop(_nc._UNSAFE_PATH) from None
                fds.append(fd)
                if not _nc._owned(os.fstat(fd)):
                    raise _nc._Stop(_nc._UNSAFE_PATH)
                parent = fd
            try:
                os.stat(rel[-1], dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                return False
            except OSError:
                raise _nc._Stop(_nc._UNSAFE_PATH) from None
            return True
        finally:
            _nc._close_all(fds)

    def check_capture(self):
        """Recheck the borrowed D: an owned private 0700 directory, the same
        object each time, neither R, an ancestor of R nor below R. Opens
        only ".." relative and no-follow, closes only its own descriptors."""
        if self.capture is None:
            return
        try:
            st = os.fstat(self.capture)
        except OSError:
            raise _nc._Stop(_nc._CHANGED) from None
        if (not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700):
            raise _nc._Stop(_UNSAFE_PATH)
        key = _key(st)
        if self.capture_key is None:
            self.capture_key = key
        elif key != self.capture_key:
            raise _nc._Stop(_nc._CHANGED)
        if key in self.head_keys or key == _key(os.fstat(self.run_fd)):
            raise _nc._Stop(_UNSAFE_PATH)
        fds, cur = [], self.capture
        try:
            for _ in range(_UP_MAX):
                fd = os.open("..", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=cur)
                fds.append(fd)
                up = _key(os.fstat(fd))
                if up == self.root_key():
                    raise _nc._Stop(_UNSAFE_PATH)      # D lies below R
                if up == _key(os.fstat(cur)):
                    return                             # reached /
                cur = fd
            raise _nc._Stop(_UNSAFE_PATH)
        except OSError:
            raise _nc._Stop(_nc._CHANGED) from None
        finally:
            _nc._close_all(fds)

    def apply_bulk(self, *, http, checkpoint, revise):
        """Under the applying fence: writable Keeper and Baser, then the
        branch (evidence, registry, one Baser commit) and verified closure."""
        r = self.request
        ctx = self.context(http=http)
        self.uncertain = True
        stores = self.inspection.open_writable()
        self.effects = True
        self.check_capture()
        state = _ne.provision_bulk(db=stores["db"], doc=self.doc, ctx=ctx, role=r.role, checkpoint=checkpoint,
                                   now=_utc_micros(), capture=self.capture, revise=revise)
        self.check_capture()
        self.bulk = (checkpoint, state)
        self.settle(stores)

    def op_registrar_revise(self):
        self.revise_bulk()

    def op_observer_revise(self):
        self.revise_bulk()

    def revise_bulk(self):
        """Admitted matching role and complete bulk state for exactly this
        root and AID, the old epoch and every read-only refusal, all before
        the passcode and any fence; then an exclusive applying fence with
        null ports."""
        from ...acdc import bulkpolicy as bp
        r = self.request
        probes = self.inspect()
        db = probes["db"]
        if not _ne.service_profile(probes["ks"], db, aid=r.expected_aid, alias=r.alias) or not self.acdc_present():
            raise _nc._Stop(_nc._CHANGED)
        try:
            old = bp.readService(db, role=_ne.BULK_ROLES[r.role])
        except bp.BulkPolicyError:
            raise _nc._Stop(_nc._CHANGED) from None
        dev, ino = self.root_key()
        p = old.policy
        if ((p["root"], p["root_dev"], p["root_ino"], p["name"], p["base"], p["alias"], p["aid"])
                != (r.head_dir, dev, ino, r.name, r.base, r.alias, r.expected_aid)
                or _tables_present(db, (b"w1.", b"m1policy.", b"w1client."))
                or not _ne.endpoints_exact(db, aid=r.expected_aid, http=old.binding["http"], tcp=None)):
            raise _nc._Stop(_nc._CHANGED)
        http = old.binding["http"]
        if r.role == "registrar":
            # the existing exact publication, read-only, verified at the old pin
            # before any writer: exact tables, flags, rows, grant and replay
            from ...acdc import bulkreading as br
            try:
                before = br.decodeCheckpoint(json.dumps(p["checkpoint"], separators=(",", ":"),
                                                        ensure_ascii=False).encode("utf-8"))
                bp.verifyPublication(headDirPath=r.head_dir, name=r.name, base=r.base, db=db, checkpoint=before)
            except (br.BulkReadError, bp.BulkPolicyError):
                raise _nc._Stop(_nc._CHANGED) from None
        self.check_capture()
        checkpoint = _ne.bulk_precheck(db=db, doc=self.doc, aid=r.expected_aid, role=r.role, http=http,
                                       now=_utc_micros(), capture=self.capture, old=old)
        secret = self.consume()
        try:
            self.verifies(probes["ks"], secret)
        finally:
            secret = None
        self.inspection.config_view()
        self.inspection.close_probes()
        applying = self.record("applying", r.expected_aid)
        self.publish(applying)
        self.apply_bulk(http=http, checkpoint=checkpoint, revise=True)
        self.verify_provisioned(http, None, None)
        self.finish(applying)
        self.done(r.expected_aid)


def _utc_micros():
    """Current UTC in integer microseconds, no float rounding."""
    import time
    return time.time_ns() // 1000


# ---------------------------------------------------------------------------
# store helpers
# ---------------------------------------------------------------------------

def kinds_without_cf(kinds):
    return tuple(k for k in ("ks", "db", "reg", "mbx") if k in kinds)


def _tables_present(store, names):
    """Any named database present in store, or presence undecidable."""
    import lmdb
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


def _mailbox_empty(mbx):
    with mbx.env.begin() as txn:
        return not (txn.cursor(db=mbx.tpcs.sdb).first() or txn.cursor(db=mbx.msgs.sdb).first())


def _mailbox_digest(mbx):
    """SHA-256 over every named database and every row of the Mailboxer:
    delivery and replay bytes must be preserved byte for byte."""
    import hashlib
    h = hashlib.sha256()
    with mbx.env.begin() as txn:
        names = [bytes(k) for k, _ in txn.cursor()]
        for name in sorted(names):
            h.update(b"\x00db\x00" + name)
            try:
                sub = mbx.env.open_db(name, txn=txn, create=False)
            except Exception:  # noqa: BLE001 - the main db names a non-db key
                continue
            for k, v in txn.cursor(db=sub):
                h.update(len(k).to_bytes(4, "big") + bytes(k) + len(v).to_bytes(8, "big") + bytes(v))
    return h.digest()


def _deny_present(head_fd):
    try:
        os.stat(_DENY, dir_fd=head_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return True
