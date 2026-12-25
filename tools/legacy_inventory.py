"""Strictly offline inventory of legacy witness Reger and Mailboxer stores.

P7-R1-O2-L1 section L1 (keripy-wt-arch 18328b19, lines 382-490). This is a
standalone library with no CLI registration. It inspects an operator-supplied,
already verified, immutable point-in-time snapshot on a read-only mount. It
never creates or mounts snapshots, takes application locks, starts nodes,
copies data, changes metadata or writes a report. It never instantiates
Reger, Mailboxer, LMDBer, Baser, Habery, Keeper or node admission: legacy
environments are opened with raw ``lmdb.open(..., readonly=True,
create=False, lock=False, ...)`` and only on a read-only mount, one at a time.

The result is an immutable in-memory summary per opaque slot. It never
carries paths, owner names, keys, AIDs, topic names, payloads or stable
fingerprints. ``complete`` means only that the declared checks ran;
``refused`` marks unsafe input, ``ambiguous`` unresolved ownership and
``incomplete`` missing, corrupt, interrupted or over-budget data. There is
no migration readiness verdict.

ADR-014 L1=A (keripy-wt-arch b6f1866b, lines 374-395) adds three metadata-only
owner kinds for the Baser (keri/db), Keeper (keri/ks) and ACDC RegBaser
(keri/acdc/reg) environments of a Habery, at <tail>/[<base>/]<haberyName>.
Their stores are located, identity-checked and grouped exactly like the
legacy stores, but never opened: no LMDB call of any kind reaches them, and
an explicit Reger or Mailboxer path naming one of their trees is refused.
checked_inventory_v1 wraps inventory in a closed {reason, summaries} result
that reports a malformed or empty owner collection as owners-invalid; the
inventory tuple API is unchanged.
"""

import errno
import os
import re
import stat
import sys
import time
from dataclasses import dataclass, field

import lmdb

__all__ = ["Owner", "Evidence", "Budget", "Summary", "CheckedInventory", "inventory",
           "checked_inventory_v1", "LIMITS", "MANIFEST", "REASONS", "STATUSES", "TAILS", "WHOLE_RUN"]

# ---------------------------------------------------------------- frozen vocabulary

STATUSES = ("complete", "incomplete", "ambiguous", "refused")

# Fixed reason codes. A summary carries a sorted tuple of these and nothing else.
REASONS = frozenset({
    # refused: unsafe input or custody, before any LMDB access
    "unsupported-platform", "evidence-absent", "snapshot-not-directory", "snapshot-not-readonly",
    "budget-invalid", "owners-invalid", "owners-over-limit", "owner-invalid", "duplicate-slot",
    "unsafe-path", "link-traversal", "special-file", "mount-transition", "foreign-writable",
    "unexpected-entry", "multiple-links", "metadata-store",
    # ambiguous: ownership that cannot be resolved to one claimant
    "shared-store", "path-mismatch",
    # incomplete: missing, corrupt, interrupted or over budget
    "store-missing", "data-missing", "table-absent", "flags-mismatch", "unsupported-table",
    "malformed-key", "lmdb-error", "io-error", "changed-during-read", "cancelled", "over-budget",
    # informational: reported, never repaired
    "lock-missing", "topic-nonzero-start", "metadata-only",
})

# Whole-run refusals in the order they are checked. checked_inventory_v1
# reports one of these with zero summaries; inventory gives every owner it.
WHOLE_RUN = ("owners-invalid", "budget-invalid", "owners-over-limit", "unsupported-platform",
             "evidence-absent", "snapshot-not-directory", "snapshot-not-readonly")

# Packet bounds (lines 481-486). A Budget may lower any of them, never raise.
LIMITS = dict(owners=32, environments=64, tables=128, file_bytes=1 << 30, total_bytes=4 << 30,
              entries=100_000, key_bytes=511, value_bytes=1 << 20, memory_bytes=64 << 20,
              seconds=120.0)

# Named databases and their dupsort flag, pinned from a fresh Reger and
# Mailboxer at the approved tree (aa42f13e). Unknown names are counted as
# unsupported and never opened. The main database also holds the LMDBer
# version stamp under METADATA_KEYS, which is not a table.
MANIFEST = {
    "reger": {
        "ancs.": False, "baks.": True, "cancs.": False, "ccrd.": False, "cmse.": False,
        "creds.": False, "ctel.": False, "issus.": True, "mce.": False, "mre.": False,
        "mse.": False, "oots": True, "regs.": False, "saved.": False, "scgs.": False,
        "schms.": True, "stts.": False, "subjs.": True, "taes": True, "tede.": False,
        "tels.": False, "tets.": False, "tibs.": True, "tmse.": False, "tpwe.": False,
        "tsgs.": False, "tvts.": False, "twes": True, "txn.-cgs.": False, "txn.-dts.": False,
        "txn.-nas.": False, "txn.-nes": False, "txn.-sgs.": False, "txn.-sns.": False,
    },
    "mailboxer": {"msgs.": False, "tpcs.": False},
}
METADATA_KEYS = frozenset({b"__version__"})

# Tables whose contents are inspected (packet step 5 and 6). Every other
# manifest table is counted from txn.stat metadata only, never read.
REGER_INSPECTED = ("tvts.", "tels.", "ancs.", "baks.", "tibs.", "stts.", "regs.", "oots", "twes",
                   "taes", "tpwe.", "tmse.", "tede.")
REGER_PENDING = ("oots", "twes", "taes", "tpwe.", "tmse.", "tede.")
MAILBOX_INSPECTED = ("tpcs.", "msgs.")

KINDS = {"default-reger": "reger", "default-mailboxer": "mailboxer",
         "explicit-reger": "reger", "explicit-mailboxer": "mailboxer",
         "metadata-db": "db", "metadata-ks": "ks", "metadata-acdc": "acdc"}
# Metadata-only stores: the LMDBer tails of Baser, Keeper and RegBaser at this
# tree. They are located and stat-checked, never opened (ADR-014 L1=A).
TAILS = {"db": ("keri", "db"), "ks": ("keri", "ks"), "acdc": ("keri", "acdc", "reg")}
# An openable (Reger or Mailboxer) owner whose head or path names one of these
# trees, under the primary or the alternate root, is refused as metadata-store.
_ROOTS = frozenset({"keri", ".keri"})
_METADATA_TREES = frozenset({"db", "ks", "acdc", "clean"})
ROLES = frozenset({"witness", "issuer", "watcher", "controller", "other"})
ENV_FILES = frozenset({"data.mdb", "lock.mdb"})

_TOKEN = re.compile(r"[A-Za-z0-9_-]{1,64}")
_SEGMENT = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_.-]{0,254}")   # "." and ".." refused separately
_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
_HEX32 = re.compile(rb"[0-9a-f]{32}")
_B64 = re.compile(rb"[A-Za-z0-9_-]{1,200}")
_DB_RECORD = 48     # size of an LMDB MDB_db record stored for a named database


# ---------------------------------------------------------------- inputs

@dataclass(frozen=True)
class Owner:
    """One declared legacy user of a store, exactly the packet's input tuple.

    actualRelativePath is relative to the head slot; headSlot is relative to
    the snapshot descriptor. originIdentity is (device, inode) of the
    original environment directory recorded at capture.
    """
    opaqueSlot: str
    role: str
    headSlot: str
    base: str
    haberyName: str
    habName: str
    alias: str
    kind: str
    actualRelativePath: str
    originIdentity: tuple


@dataclass(frozen=True)
class Evidence:
    """Operator attestations L1 cannot produce itself (packet step 1).

    Each must be True: every issuer, witness, CLI and direct writer was
    verified shut down before capture and stays down through inventory; the
    image is a verified immutable point-in-time snapshot; recoverable backup
    evidence exists. Absent evidence means refusal before LMDB access.
    """
    shutdown: bool = False
    image: bool = False
    backup: bool = False


@dataclass(frozen=True)
class Budget:
    """Limits (at most LIMITS), custody evidence and a cancellation check."""
    evidence: Evidence = field(default_factory=Evidence)
    cancelled: object = None          # callable returning True to stop, or None
    clock: object = time.monotonic
    owners: int = LIMITS["owners"]
    environments: int = LIMITS["environments"]
    tables: int = LIMITS["tables"]
    file_bytes: int = LIMITS["file_bytes"]
    total_bytes: int = LIMITS["total_bytes"]
    entries: int = LIMITS["entries"]
    key_bytes: int = LIMITS["key_bytes"]
    value_bytes: int = LIMITS["value_bytes"]
    memory_bytes: int = LIMITS["memory_bytes"]
    seconds: float = LIMITS["seconds"]


@dataclass(frozen=True)
class Summary:
    """Redacted result for one opaque slot. Counts are None when not measured.

    tables is a tuple of (table name, entry count or None for absent) for
    the manifest tables of the store kind; table names are schema names,
    never owner data.
    """
    slot: str
    status: str
    reasons: tuple = ()
    tables: tuple = ()
    unsupported: object = None
    gaps: object = None
    dangling: object = None
    orphans: object = None
    mismatches: object = None
    pending: object = None
    group: object = None


# ---------------------------------------------------------------- internal signals

class _Refuse(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class _Incomplete(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class _Meter:
    """Shared budget: entries, retained bytes, time and cancellation."""

    def __init__(self, budget):
        self.budget = budget
        self.entries = 0
        self.memory = 0
        self.environments = 0
        self.total = 0
        self.start = budget.clock()

    def check(self):
        if self.budget.cancelled is not None and self.budget.cancelled():
            raise _Incomplete("cancelled")
        if self.budget.clock() - self.start > self.budget.seconds:
            raise _Incomplete("over-budget")

    def entry(self, key, value):
        """Account one raw entry before any copy; buffers are memoryviews."""
        self.check()
        self.entries += 1
        if self.entries > self.budget.entries:
            raise _Incomplete("over-budget")
        if len(key) > self.budget.key_bytes or len(value) > self.budget.value_bytes:
            raise _Incomplete("over-budget")

    def retain(self, size):
        self.memory += size
        if self.memory > self.budget.memory_bytes:
            raise _Incomplete("over-budget")


# ---------------------------------------------------------------- validation

def _validBudget(budget):
    if not isinstance(budget, Budget) or not isinstance(budget.evidence, Evidence):
        return False
    if budget.cancelled is not None and not callable(budget.cancelled):
        return False
    if not callable(budget.clock):
        return False
    for name, cap in LIMITS.items():
        value = getattr(budget, name)
        kind = float if name == "seconds" else int
        if type(value) not in ((int, float) if kind is float else (int,)) or not 0 < value <= cap:
            return False
    return True


def _segments(path, pattern=_SEGMENT):
    """Split a declared relative path into safe segments, or raise _Refuse."""
    if type(path) is not str or not path or path.startswith("/") or "\x00" in path:
        raise _Refuse("unsafe-path")
    parts = path.split("/")
    for part in parts:
        if part in ("", ".", "..") or not pattern.fullmatch(part):
            raise _Refuse("unsafe-path")
    return tuple(parts)


def _expected(owner):
    """The default physical path, relative to the head, or None if explicit."""
    if owner.kind == "default-reger":
        return ("keri", "reg", owner.habName)
    if owner.kind == "default-mailboxer":
        return ("keri", "mbx") + ((owner.base,) if owner.base else ()) + (owner.alias,)
    store = KINDS[owner.kind]
    if store in TAILS:
        return TAILS[store] + ((owner.base,) if owner.base else ()) + (owner.haberyName,)
    return None


def _namesMetadataTree(segments):
    """True if a keri or .keri segment is followed by a metadata-only tree."""
    return any(a in _ROOTS and b in _METADATA_TREES for a, b in zip(segments, segments[1:]))


def _checkOwner(owner):
    """Field types and shapes. Returns (head segments, path segments)."""
    if not isinstance(owner, Owner):
        raise _Refuse("owner-invalid")
    strs = (owner.opaqueSlot, owner.role, owner.headSlot, owner.base, owner.haberyName,
            owner.habName, owner.alias, owner.kind, owner.actualRelativePath)
    if any(type(s) is not str for s in strs):
        raise _Refuse("owner-invalid")
    if not _TOKEN.fullmatch(owner.opaqueSlot) or owner.role not in ROLES or owner.kind not in KINDS:
        raise _Refuse("owner-invalid")
    for name in (owner.haberyName, owner.habName, owner.alias):
        if not _NAME.fullmatch(name):
            raise _Refuse("owner-invalid")
    if owner.base and not _NAME.fullmatch(owner.base):
        raise _Refuse("owner-invalid")
    ident = owner.originIdentity
    if (type(ident) is not tuple or len(ident) != 2
            or any(type(v) is not int or v < 0 for v in ident)):
        raise _Refuse("owner-invalid")
    head, rel = _segments(owner.headSlot), _segments(owner.actualRelativePath)
    if KINDS[owner.kind] in MANIFEST and _namesMetadataTree(head + rel):
        raise _Refuse("metadata-store")         # never open a Baser, Keeper or RegBaser as Reger or Mailboxer
    return head, rel


def _readonlyMount(fd):
    try:
        info = os.fstatvfs(fd)
    except OSError:
        return False
    return bool(info.f_flag & os.ST_RDONLY)


def _pathOf(fd):
    """The kernel's path for a verified directory descriptor (lmdb needs one)."""
    if sys.platform == "darwin":
        import fcntl
        raw = fcntl.fcntl(fd, fcntl.F_GETPATH, bytes(1024))
        return os.fsdecode(raw.split(b"\x00", 1)[0])
    if sys.platform.startswith("linux"):
        return os.readlink(f"/proc/self/fd/{fd}")
    raise _Refuse("unsupported-platform")


# ---------------------------------------------------------------- safe walk

def _ident(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


@dataclass
class _Located:
    fd: int                  # descriptor of the environment directory, owned
    identity: tuple          # (device, inode) of that directory in the snapshot
    before: dict             # name -> _ident(stat) for ".", data.mdb, lock.mdb
    lock: bool               # lock.mdb present
    size: int                # data.mdb size


def _openDir(name, parent, device, fds):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    except FileNotFoundError:
        raise _Incomplete("store-missing") from None
    except OSError as ex:
        if ex.errno in (errno.ELOOP, errno.EMLINK):
            raise _Refuse("link-traversal") from None
        if ex.errno == errno.ENOTDIR:
            try:
                st = os.stat(name, dir_fd=parent, follow_symlinks=False)
            except OSError:
                raise _Refuse("special-file") from None
            raise _Refuse("link-traversal" if stat.S_ISLNK(st.st_mode) else "special-file") from None
        raise _Refuse("unsafe-path") from None
    fds.append(fd)
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode):
        raise _Refuse("special-file")
    if st.st_dev != device:
        raise _Refuse("mount-transition")
    if st.st_mode & 0o022 and st.st_uid != os.geteuid():
        raise _Refuse("foreign-writable")
    return fd, st


def _locate(snapshot_fd, device, head, rel):
    """Walk head then rel below the snapshot with no-follow descriptors."""
    fds = []
    try:
        parent = snapshot_fd
        for name in head + rel:
            parent, st = _openDir(name, parent, device, fds)
    except BaseException:
        for fd in fds:
            os.close(fd)
        raise
    envfd = fds.pop()                           # keep only the environment directory open
    for fd in fds:
        os.close(fd)
    try:
        before = {".": _ident(st)}
        names = set(os.listdir(envfd))
        if names - ENV_FILES:
            raise _Refuse("unexpected-entry")
        for name in sorted(ENV_FILES & names):
            fst = os.stat(name, dir_fd=envfd, follow_symlinks=False)
            if stat.S_ISLNK(fst.st_mode):
                raise _Refuse("link-traversal")
            if not stat.S_ISREG(fst.st_mode):
                raise _Refuse("special-file")
            if fst.st_nlink != 1:
                raise _Refuse("multiple-links")
            if fst.st_dev != device:
                raise _Refuse("mount-transition")
            before[name] = _ident(fst)
        if "data.mdb" not in names:
            raise _Incomplete("data-missing")
        return _Located(fd=envfd, identity=(st.st_dev, st.st_ino), before=before,
                        lock="lock.mdb" in names, size=before["data.mdb"][4])
    except BaseException:
        os.close(envfd)
        raise


def _restat(loc):
    after = {".": _ident(os.fstat(loc.fd))}
    for name in loc.before:
        if name != ".":
            after[name] = _ident(os.stat(name, dir_fd=loc.fd, follow_symlinks=False))
    names = set(os.listdir(loc.fd))
    return after == loc.before and names == {n for n in loc.before if n != "."}


# ---------------------------------------------------------------- grouping

def _groups(entries):
    """Union owners sharing a declared physical path, origin or snapshot identity.

    entries: list of (index, keys) where keys is a list of hashable claims.
    Returns {index: group number}, numbering groups by first appearance.
    """
    parent = {}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    owner_of = {}
    for index, keys in entries:
        parent.setdefault(("o", index), ("o", index))
        for key in keys:
            if key in owner_of:
                a, b = find(("o", index)), find(("o", owner_of[key]))
                if a != b:
                    parent[a] = b
            else:
                owner_of[key] = index
    numbers, out = {}, {}
    for index, _ in entries:
        root = find(("o", index))
        numbers.setdefault(root, len(numbers) + 1)
        out[index] = numbers[root]
    return out


# ---------------------------------------------------------------- raw LMDB inspection

def _openEnv(loc):
    path = _pathOf(loc.fd)
    st = os.stat(path, follow_symlinks=False)
    if (st.st_dev, st.st_ino) != loc.identity:
        raise _Refuse("link-traversal")
    env = lmdb.open(path, subdir=True, readonly=True, create=False, lock=False, max_dbs=128,
                    max_spare_txns=0, readahead=False)
    try:
        dst = os.stat(os.path.join(path, "data.mdb"), follow_symlinks=False)
        if (dst.st_dev, dst.st_ino) != loc.before["data.mdb"][:2]:
            raise _Refuse("link-traversal")
    except BaseException:
        env.close()
        raise
    return env


def _names(env, txn, meter):
    """Named databases listed in the main database, without opening any."""
    names, unknown = [], 0
    with txn.cursor() as cur:
        for key, value in cur:
            meter.entry(key, value)
            if bytes(key) in METADATA_KEYS:
                continue
            if len(value) != _DB_RECORD:
                raise _Incomplete("malformed-key")
            try:
                names.append(bytes(key).decode("ascii"))
            except UnicodeDecodeError:
                unknown += 1
    return names, unknown


def _openTable(env, txn, name, dupsort):
    # Without create, LMDB adopts the stored flags, so the comparison below is the
    # control; IncompatibleError (a reopened handle with other flags) is defensive.
    try:
        db = env.open_db(name.encode("ascii"), txn=txn, create=False, dupsort=dupsort)
    except lmdb.IncompatibleError:
        raise _Incomplete("flags-mismatch") from None
    flags = db.flags(txn)
    if bool(flags.get("dupsort")) != dupsort or any(v for k, v in flags.items() if k != "dupsort"):
        raise _Incomplete("flags-mismatch")
    return db


def _scan(txn, db, meter):
    """Yield (key, value) memoryviews of every entry, budget checked first."""
    with txn.cursor(db=db) as cur:
        for key, value in cur.iternext(keys=True, values=True):
            meter.entry(key, value)
            yield key, value


def _split(key, count):
    """Split a raw key on its last count-1 dots; each part must be non-empty."""
    parts = bytes(key).rsplit(b".", count - 1)
    if len(parts) != count or any(not p for p in parts):
        raise _Incomplete("malformed-key")
    return parts


def _inspectReger(env, txn, present, meter, counts):
    tables = {name: _openTable(env, txn, name, MANIFEST["reger"][name]) for name in present
              if name in REGER_INSPECTED}
    events = set()
    if "tvts." in tables:
        for key, _ in _scan(txn, tables["tvts."], meter):
            pre, dig = _split(key, 2)
            if not (_B64.fullmatch(pre) and _B64.fullmatch(dig)):
                raise _Incomplete("malformed-key")
            meter.retain(len(key))
            events.add(bytes(key))
    gaps = dangling = pending = 0
    if "tels." in tables:
        seqs = {}
        for key, value in _scan(txn, tables["tels."], meter):
            pre, sn = _split(key, 2)
            if not (_B64.fullmatch(pre) and _HEX32.fullmatch(sn)) or not _B64.fullmatch(value):
                raise _Incomplete("malformed-key")
            meter.retain(len(pre) + 8)
            seqs.setdefault(bytes(pre), []).append(int(sn, 16))
            if bytes(pre) + b"." + bytes(value) not in events:
                dangling += 1
        for sns in seqs.values():
            gaps += (max(sns) + 1) - len(set(sns))
    for name in ("ancs.", "baks.", "tibs."):
        if name in tables:
            for key, _ in _scan(txn, tables[name], meter):
                pre, dig = _split(key, 2)
                if not (_B64.fullmatch(pre) and _B64.fullmatch(dig)):
                    raise _Incomplete("malformed-key")
                if bytes(key) not in events:
                    dangling += 1
    for name in ("stts.", "regs."):
        if name in tables:
            for _ in _scan(txn, tables[name], meter):
                pass
    for name in REGER_PENDING:
        if name in tables:
            for key, _ in _scan(txn, tables[name], meter):
                if b"." not in bytes(key):
                    raise _Incomplete("malformed-key")
                pending += 1
    counts.update(gaps=gaps, dangling=dangling, orphans=0, mismatches=0, pending=pending)
    return set()


def _inspectMailbox(env, txn, present, meter, counts):
    from keri.core import Diger, MtrDex       # the existing Blake3_256 Diger convention
    tables = {name: _openTable(env, txn, name, False) for name in present if name in MAILBOX_INSPECTED}
    bodies, mismatches = {}, 0
    if "msgs." in tables:
        for key, value in _scan(txn, tables["msgs."], meter):
            if not _B64.fullmatch(key):
                raise _Incomplete("malformed-key")
            meter.retain(len(key) + len(value))
            digest = Diger(ser=bytes(value), code=MtrDex.Blake3_256).qb64b
            if digest != bytes(key):
                mismatches += 1
            bodies[bytes(key)] = False
            meter.retain(-len(value))            # the payload copy is dropped at once
    gaps = dangling = 0
    reasons = set()
    if "tpcs." in tables:
        topics = {}
        for key, value in _scan(txn, tables["tpcs."], meter):
            topic, on = _split(key, 2)
            if not _HEX32.fullmatch(on) or not _B64.fullmatch(value):
                raise _Incomplete("malformed-key")
            meter.retain(len(topic) + 8)
            topics.setdefault(bytes(topic), []).append(int(on, 16))   # duplicates kept distinct
            if bytes(value) in bodies:
                bodies[bytes(value)] = True
            else:
                dangling += 1
        for ons in topics.values():
            gaps += (max(ons) + 1) - len(set(ons))
            if min(ons) != 0:
                reasons.add("topic-nonzero-start")
    orphans = sum(1 for used in bodies.values() if not used)
    counts.update(gaps=gaps, dangling=dangling, orphans=orphans, mismatches=mismatches, pending=0)
    return reasons


def _inspect(owner, loc, meter):
    """Open one verified environment read-only, inspect, close. Returns fields."""
    store = KINDS[owner.kind]
    if store not in MANIFEST:
        raise RuntimeError("metadata-only store reached inspection")     # an invariant, never a result
    manifest = MANIFEST[store]
    meter.environments += 1
    if meter.environments > meter.budget.environments:
        raise _Incomplete("over-budget")
    if loc.size > meter.budget.file_bytes:
        raise _Incomplete("over-budget")
    meter.total += loc.size
    if meter.total > meter.budget.total_bytes:
        raise _Incomplete("over-budget")
    meter.check()
    env = _openEnv(loc)
    try:
        env.stat()                               # main database metadata only
        txn = env.begin(write=False, buffers=True)
        try:
            names, undecodable = _names(env, txn, meter)
            if len(names) + undecodable > meter.budget.tables:
                raise _Incomplete("over-budget")
            present = [n for n in names if n in manifest]
            unsupported = undecodable + sum(1 for n in names if n not in manifest)
            tables = []
            for name in sorted(manifest):
                if name in present:
                    db = _openTable(env, txn, name, manifest[name])
                    tables.append((name, txn.stat(db)["entries"]))
                else:
                    tables.append((name, None))
            counts = {}
            inspect = _inspectReger if store == "reger" else _inspectMailbox
            extra = inspect(env, txn, present, meter, counts)
        finally:
            txn.abort()
    finally:
        env.close()
    reasons = set(extra)
    expected = REGER_INSPECTED if store == "reger" else MAILBOX_INSPECTED
    if any(name not in present for name in expected):
        reasons.add("table-absent")
    if unsupported:
        reasons.add("unsupported-table")
    return dict(tables=tuple(tables), unsupported=unsupported, **counts), reasons


# ---------------------------------------------------------------- entry point

def _summary(slot, status, reasons=(), group=None, **fields):
    assert status in STATUSES and set(reasons) <= REASONS
    return Summary(slot=slot, status=status, reasons=tuple(sorted(set(reasons))), group=group, **fields)


def _wholeRun(snapshot_fd, owners, budget):
    """The first whole-run refusal (WHOLE_RUN order) and the snapshot stat, or (None, stat)."""
    if not isinstance(owners, (list, tuple)) or not owners:
        return "owners-invalid", None
    if not _validBudget(budget):
        return "budget-invalid", None
    if len(owners) > budget.owners:
        return "owners-over-limit", None
    if not (sys.platform == "darwin" or sys.platform.startswith("linux")):
        return "unsupported-platform", None
    ev = budget.evidence
    if not (ev.shutdown is True and ev.image is True and ev.backup is True):
        return "evidence-absent", None
    try:
        root = os.fstat(snapshot_fd)
    except (OSError, TypeError, ValueError):
        return "snapshot-not-directory", None
    if not stat.S_ISDIR(root.st_mode):
        return "snapshot-not-directory", None
    if not _readonlyMount(snapshot_fd):
        return "snapshot-not-readonly", None
    return None, root


def inventory(*, snapshot_fd, owners, budget):
    """Inventory declared legacy stores on a verified read-only snapshot.

    Parameters:
        snapshot_fd (int): retained descriptor of the snapshot root directory
            on a read-only mount. Borrowed: never closed here.
        owners (list | tuple of Owner): the complete private manifest.
        budget (Budget): limits, custody evidence and cancellation.

    Returns:
        tuple of Summary, one per owner in input order.
    """
    return _run(snapshot_fd, owners, budget)[1]


def _run(snapshot_fd, owners, budget):
    """Both entry points: (whole-run refusal or None, tuple of Summary)."""
    slots = [o.opaqueSlot if isinstance(o, Owner) and type(o.opaqueSlot) is str
             and _TOKEN.fullmatch(o.opaqueSlot) else "" for o in (owners if isinstance(owners, (list, tuple))
                                                                   else ())]

    def everyone(reason):
        return tuple(_summary(slot, "refused", (reason,)) for slot in slots)

    refusal, root = _wholeRun(snapshot_fd, owners, budget)
    if refusal is not None:
        return refusal, everyone(refusal)

    results = [None] * len(owners)
    located = {}
    claims = []
    seen = set()
    meter = _Meter(budget)
    stopped = None                 # "cancelled" or "over-budget" once the run must stop
    try:
        for i, owner in enumerate(owners):
            if stopped:
                results[i] = _summary(slots[i], "incomplete", (stopped,))
                continue
            try:
                head, rel = _checkOwner(owner)
                if owner.opaqueSlot in seen:
                    raise _Refuse("duplicate-slot")
                seen.add(owner.opaqueSlot)
                keys = [("path", head, rel), ("origin",) + owner.originIdentity]
                expected = _expected(owner)
                reasons = set()
                if expected is not None and expected != rel:
                    reasons.add("path-mismatch")
                meter.check()
                loc = _locate(snapshot_fd, root.st_dev, head, rel)
                located[i] = (loc, reasons)
                keys.append(("snapshot",) + loc.identity)
                claims.append((i, keys))
            except _Refuse as ex:
                results[i] = _summary(slots[i], "refused", (ex.reason,))
            except OSError:
                # an unreadable entry; the exception (which may name it) is not propagated
                results[i] = _summary(slots[i], "incomplete", ("io-error",))
            except _Incomplete as ex:
                results[i] = _summary(slots[i], "incomplete", (ex.reason,))
                if ex.reason in ("cancelled", "over-budget"):
                    stopped = ex.reason
                else:
                    claims.append((i, [("path", head, rel), ("origin",) + owner.originIdentity]))
        groups = _groups(claims)
        sizes = {}
        for number in groups.values():
            sizes[number] = sizes.get(number, 0) + 1
        for i, owner in enumerate(owners):
            if i not in located:
                if results[i] is not None and i in groups:
                    results[i] = _summary(slots[i], results[i].status, results[i].reasons, groups[i])
                continue
            loc, reasons = located[i]
            group = groups[i]
            if stopped:
                results[i] = _summary(slots[i], "incomplete", reasons | {stopped}, group)
                continue
            if sizes[group] > 1:
                reasons.add("shared-store")
            if reasons & {"shared-store", "path-mismatch"}:
                # never open a store whose ownership is unresolved
                results[i] = _summary(slots[i], "ambiguous", reasons, group)
                continue
            if not loc.lock:
                reasons.add("lock-missing")
            try:
                if KINDS[owner.kind] in TAILS:
                    # metadata only: the walk's identities rechecked, nothing opened or read
                    meter.check()
                    fields, more = {}, {"metadata-only"}
                else:
                    fields, more = _inspect(owner, loc, meter)
                if not _restat(loc):
                    raise _Incomplete("changed-during-read")
            except _Incomplete as ex:
                results[i] = _summary(slots[i], "incomplete", reasons | {ex.reason}, group)
                if ex.reason in ("cancelled", "over-budget"):
                    stopped = ex.reason
                continue
            except _Refuse as ex:
                results[i] = _summary(slots[i], "refused", reasons | {ex.reason}, group)
                continue
            except lmdb.Error:
                results[i] = _summary(slots[i], "incomplete", reasons | {"lmdb-error"}, group)
                continue
            except OSError:
                results[i] = _summary(slots[i], "incomplete", reasons | {"io-error"}, group)
                continue
            reasons |= more
            status = "incomplete" if reasons & {"table-absent", "unsupported-table"} else "complete"
            results[i] = _summary(slots[i], status, reasons, group, **fields)
    finally:
        for loc, _ in located.values():
            os.close(loc.fd)
    if stopped:
        # never report a clean inventory for a partial scan
        results = [_summary(r.slot, "incomplete", r.reasons + (stopped,), r.group)
                   if r.status == "complete" else r for r in results]
    return None, tuple(results)


@dataclass(frozen=True)
class CheckedInventory:
    """The closed result of checked_inventory_v1: exactly a reason and summaries.

    reason is None when the owner collection was accepted and summaries
    holds one Summary per owner, in input order, with per-owner refusals
    (owner-invalid, duplicate-slot, ...) inside them. Otherwise reason is
    the first WHOLE_RUN code and summaries is empty.
    """
    reason: object
    summaries: tuple


def checked_inventory_v1(*, snapshot_fd, owners, budget):
    """Version 1 of the checked wrapper around inventory.

    The collection is validated before any element is read: it must be
    exactly a list or tuple of 1 to LIMITS["owners"] entries (owners-invalid
    if not a list or tuple, or empty; owners-over-limit if longer). It is
    then copied once and run exactly as inventory runs it, with the
    whole-run checks evaluated once.

    Returns:
        CheckedInventory
    """
    if type(owners) not in (list, tuple) or len(owners) == 0:
        return CheckedInventory(reason="owners-invalid", summaries=())
    if len(owners) > LIMITS["owners"]:
        return CheckedInventory(reason="owners-over-limit", summaries=())
    refusal, summaries = _run(snapshot_fd, tuple(owners), budget)
    return CheckedInventory(reason=refusal, summaries=() if refusal is not None else summaries)
