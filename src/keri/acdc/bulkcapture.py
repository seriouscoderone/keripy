# -*- encoding: utf-8 -*-
"""
keri.acdc.bulkcapture module

Preserve an issuer's original signed bulk publication (P8-CHO section C).

``Registrar.finalizeBulk`` keeps the signed disclosure of each finalized
batch only in a process-local map. Stored registry bodies alone cannot
reproduce it. ``finalizeCaptured`` finalizes one staged and anchored batch
exactly once and writes the frozen ``PublishedBatch`` as an immutable record
into a private export directory the caller holds open, together with a
cumulative manifest whose SHA-256 the operator authenticates outside the
export medium.

Layout of the export directory, all owner 0600 single-link regular files:

- ``b:`` plus 16 lowercase hex digits of the master sequence number n: the
  exact ``bulkreading.encodeRecord`` bytes of batch n;
- ``manifest-`` plus the same 16 hex digits plus ``.json``: canonical JSON
  ``{"issuer","master","records":[[key,length,sha256],...],"v":1}`` over
  records 1..n, published after record n; every earlier manifest is kept;
- ``pending``: the exclusive intent ``[master,n,updateSaid]`` while one
  finalization is in flight. Any ``pending`` left behind quarantines the
  directory: issuance may have happened and the record may be missing.

No other name may exist. Nothing here signs, retries issuance, regenerates
attachments, listens or fetches. ``readCapture`` verifies a directory
offline against a separately held manifest digest; ``checkCapture``
compares it with the issuer's own accepted history after a restart.
"""

import hashlib
import json
import os
import re
import stat
import threading
import weakref
from dataclasses import dataclass

from ..kering import ValidationError, Vrsn_2_0
from . import bulkreading as br
from . import regeventing
from .registraring import BulkBatch, PublishedBatch, Registrar

__all__ = ["Capture", "CaptureError", "REASONS", "checkCapture", "finalizeCaptured", "readCapture",
           "surveyCapture", "verifyStream"]

REASONS = frozenset({
    "capture-invalid",       # malformed request, file, name, mode or record
    "capture-exists",        # height n is already exported
    "capture-gap",           # the issuer is ahead of the export, or heights are missing
    "capture-mismatch",      # export and issuer history or authenticated digest differ
    "capture-quarantined",   # an unresolved intent or unverifiable tail remains
    "capture-busy",          # another capture holds this issuer
    "directory-unsafe",      # the held directory is not a private 0700 directory, or changed
    "batch-invalid",         # a record's reply, signatures or chain do not verify
    "over-budget",
    "cancelled",
})

PENDING = "pending"
MANIFEST_MAX = 32768
_RECORD_NAME = re.compile(r"b:[0-9a-f]{16}")
_MANIFEST_NAME = re.compile(r"manifest-([0-9a-f]{16})\.json")
_FILE_FLAGS = os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
_LOCKS = weakref.WeakKeyDictionary()
_LOCKS_GUARD = threading.Lock()


class CaptureError(ValidationError):
    """Refusal with one fixed reason code and, where it applies, the last
    independently verified height. The message never carries a path, an
    identifier or payload bytes."""

    def __init__(self, reason, prefix=None):
        assert reason in REASONS
        super().__init__(reason)
        self.reason = reason
        self.prefix = prefix


@dataclass(frozen=True)
class Capture:
    """A verified export: heights 1..height, their exact record bytes and the
    decoded batches, and the SHA-256 of the final manifest."""
    issuer: str
    master: str
    height: int
    records: tuple
    batches: tuple
    manifest: str


# ---------------------------------------------------------------- canonical bytes

def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def recordName(n):
    """The export file name of height n, exactly bulkreading.recordKey(n) as ASCII."""
    return br.recordKey(n).decode("ascii")


def manifestName(n):
    return "manifest-%016x.json" % n


def _manifest(issuer, master, records):
    return _canonical({"issuer": issuer, "master": master, "v": 1,
                       "records": [[recordName(n), len(raw), _sha(raw)]
                                   for n, raw in enumerate(records, 1)]})


# ---------------------------------------------------------------- budget

def _meter(budget):
    try:
        budget = br._budget(budget)
    except br.BulkReadError:
        raise CaptureError("over-budget") from None
    return budget, br._Meter(budget, budget.rebuild_seconds)


def _retain(meter, size):
    try:
        meter.retain(size)
    except br.BulkReadError:
        raise CaptureError("over-budget") from None


def _check(meter):
    try:
        meter.check()
    except br.BulkReadError as ex:
        raise CaptureError("cancelled" if ex.reason == "cancelled" else "over-budget") from None


# ---------------------------------------------------------------- the held directory

def _fsync(fd):
    os.fsync(fd)


def _unlink(dirfd, name):
    os.unlink(name, dir_fd=dirfd)


def _directory(directory):
    """(dev, ino) of a private 0700 directory owned by this user, still linked."""
    if type(directory) is not int or directory < 0:
        raise CaptureError("directory-unsafe")
    try:
        st = os.fstat(directory)
    except OSError:
        raise CaptureError("directory-unsafe") from None
    if (not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700
            or st.st_nlink < 1):
        raise CaptureError("directory-unsafe")
    return st.st_dev, st.st_ino


def _same(directory, identity):
    if _directory(directory) != identity:
        raise CaptureError("directory-unsafe")


def _names(directory, budget):
    """The directory's names, each one allowed; bounded before sorting."""
    try:
        names = os.listdir(directory)
    except OSError:
        raise CaptureError("directory-unsafe") from None
    if len(names) > 2 * budget.updates + 1:
        raise CaptureError("over-budget")
    for name in names:
        if name != PENDING and not _RECORD_NAME.fullmatch(name) and not _MANIFEST_NAME.fullmatch(name):
            raise CaptureError("capture-invalid")
    return set(names)


def _read(directory, name, cap):
    """Exact bytes of one private regular file, no symlink, single link."""
    try:
        fd = os.open(name, os.O_RDONLY | _FILE_FLAGS, dir_fd=directory)
    except OSError:
        raise CaptureError("capture-invalid") from None
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1
                or stat.S_IMODE(st.st_mode) != 0o600):
            raise CaptureError("capture-invalid")
        if st.st_size > cap:
            raise CaptureError("over-budget")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, min(1 << 16, cap + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > cap:
                raise CaptureError("over-budget")
        return b"".join(chunks), (st.st_dev, st.st_ino)
    finally:
        os.close(fd)


def _publish(directory, identity, name, data):
    """Exclusive, no-follow, owner 0600 write; full write, fsync, close,
    directory fsync, then an exact reread of the same file."""
    _same(directory, identity)
    try:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _FILE_FLAGS, 0o600, dir_fd=directory)
    except FileExistsError:
        raise CaptureError("capture-quarantined") from None
    except OSError:
        raise CaptureError("directory-unsafe") from None
    try:
        os.fchmod(fd, 0o600)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.geteuid():
            raise CaptureError("capture-quarantined")
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise CaptureError("capture-quarantined")
            view = view[written:]
        _fsync(fd)
        made = (st.st_dev, st.st_ino)
    finally:
        os.close(fd)
    _fsync(directory)
    again, ident = _read(directory, name, len(data))
    if again != data or ident != made:
        raise CaptureError("capture-quarantined")


def _clear(directory, identity, intent):
    """Remove the pending intent after checking it is ours, then sync."""
    _same(directory, identity)
    raw, _ = _read(directory, PENDING, len(intent))
    if raw != intent:
        raise CaptureError("capture-quarantined")
    _unlink(directory, PENDING)
    _fsync(directory)


# ---------------------------------------------------------------- record verification

def verifyStream(stream, budget=None):
    """W-116: prove the reply is exactly one complete V2 message with its
    attachments in a single bounded parser step, never by spinning."""
    budget = br._budget(budget) if budget is not None else br.Budget()
    if type(stream) is not bytes or len(stream) > budget.stream_bytes:
        raise CaptureError("batch-invalid")
    try:
        br._signatures(stream, budget)
    except br.BulkReadError:
        raise CaptureError("batch-invalid") from None


def _decode(raw, budget):
    try:
        return br.decodeRecord(raw, budget)
    except br.BulkReadError as ex:
        raise CaptureError("over-budget" if ex.reason == "over-budget" else "batch-invalid") from None


def _reply(batch, issuer, master, tuid):
    """The stream's leading body is the exact /acdc/bulk/create reply by issuer."""
    from ..core.serdering import SerderKERI
    try:
        response = SerderKERI(raw=bytearray(batch.stream))
    except Exception:
        raise CaptureError("batch-invalid") from None
    if (not batch.stream.startswith(response.raw) or response.pvrsn != Vrsn_2_0 or response.ilk != "rpy"
            or response.pre != issuer or response.route != "/acdc/bulk/create"):
        raise CaptureError("batch-invalid")
    expected = dict(rd=master, d=batch.event.said, sn=batch.event.sad.get("n"), tuid=tuid)
    if response.ked.get("a") != expected:
        raise CaptureError("batch-invalid")
    return response


def _replay(batches, db, issuer, master, meter, budget):
    """Replay heights 1..n in order on fresh state: W-116 proof, reply shape,
    ingestSitBatch with the issuer KEL in db, and both anchors."""
    working, tuid = None, None
    for n, batch in enumerate(batches, 1):
        _check(meter)
        if (batch.rip.said != master or batch.rip.sad.get("i") != issuer or batch.event.sn != n
                or batch.event.sad.get("rd") != master):
            raise CaptureError("capture-mismatch")
        verifyStream(batch.stream, budget)
        tree = working.tuid if working is not None else None
        try:
            working = regeventing.ingestSitBatch(batch, db=db, previous=working)
            regeventing.vetAnchor(batch.rip, db=db, issuer=issuer)
            regeventing.vetAnchor(batch.event, db=db, issuer=issuer)
        except CaptureError:
            raise
        except Exception:
            raise CaptureError("batch-invalid") from None
        tuid = working.tuid if tree is None else tree
        if working.tuid != tuid or working.head.said != batch.event.said:
            raise CaptureError("batch-invalid")
        _reply(batch, issuer, master, working.tuid)
    return working


def _scan(directory, budget, meter, *, allow_pending=False):
    """Structure only: records 1..m, manifests 1..m each the exact cumulative
    manifest of the records before it. Returns (issuer, master, records,
    final manifest bytes, pending bytes or None)."""
    names = _names(directory, budget)
    pending = None
    if PENDING in names:
        if not allow_pending:
            raise CaptureError("capture-quarantined")
        pending, _ = _read(directory, PENDING, 512)
    heights = sorted(int(name[2:], 16) for name in names if _RECORD_NAME.fullmatch(name))
    marks = sorted(int(_MANIFEST_NAME.fullmatch(name).group(1), 16) for name in names
                   if _MANIFEST_NAME.fullmatch(name))
    if len(heights) > budget.updates:
        raise CaptureError("over-budget")
    count = len(heights)
    if heights != list(range(1, count + 1)) or marks != heights:
        raise CaptureError("capture-invalid")
    records, issuer, master, final = [], None, None, None
    for n in range(1, count + 1):
        _check(meter)
        raw, _ = _read(directory, recordName(n), budget.page_bytes)
        _retain(meter, len(raw))
        records.append(raw)
        batch = _decode(raw, budget)
        issuer = issuer or batch.rip.sad.get("i")
        master = master or batch.rip.said
        data, _ = _read(directory, manifestName(n), MANIFEST_MAX)
        if data != _manifest(issuer, master, records):
            raise CaptureError("capture-invalid")
        final = data
    return issuer, master, records, final, pending


# ---------------------------------------------------------------- public readers

def readCapture(*, directory, manifest, db, issuer=None, master=None, budget=None):
    """Verify an export offline against a separately authenticated manifest
    SHA-256, replaying every height against the independently verified issuer
    KEL in db. Idempotent; never finalizes, writes or regenerates anything.

    Parameters:
        directory (int): held descriptor of the private 0700 export directory.
        manifest (str): lowercase SHA-256 of the final manifest, authenticated
            through operator custody outside the export medium.
        db (Baser): holds the independently verified issuer KEL. Only read.
        issuer, master (str | None): expected identifiers, when known.
        budget (bulkreading.Budget | None): limits, clocks, cancellation.

    Returns:
        Capture
    """
    budget, meter = _meter(budget)
    if type(manifest) is not str or not re.fullmatch(r"[0-9a-f]{64}", manifest):
        raise CaptureError("capture-invalid")
    _directory(directory)
    found, mrip, records, final, _ = _scan(directory, budget, meter)
    if not records:
        raise CaptureError("capture-invalid")
    if _sha(final) != manifest:
        raise CaptureError("capture-mismatch")
    if (issuer is not None and found != issuer) or (master is not None and mrip != master):
        raise CaptureError("capture-mismatch")
    batches = tuple(_decode(raw, budget) for raw in records)
    _replay(batches, db, found, mrip, meter, budget)
    return Capture(issuer=found, master=mrip, height=len(records), records=tuple(records),
                   batches=batches, manifest=manifest)


def surveyCapture(*, directory, manifest, budget=None):
    """Structural offline check of an export against a separately
    authenticated manifest SHA-256, for use before the issuer KEL is
    available: names, modes, the cumulative manifest chain, the digest,
    canonical records and the W-116 framing proof of every stream. No
    signature, anchor or SIT replay: readCapture does that against a KEL.

    Returns:
        Capture: with the decoded batches; nothing replayed.
    """
    budget, meter = _meter(budget)
    if type(manifest) is not str or not re.fullmatch(r"[0-9a-f]{64}", manifest):
        raise CaptureError("capture-invalid")
    _directory(directory)
    issuer, master, records, final, _ = _scan(directory, budget, meter)
    if not records:
        raise CaptureError("capture-invalid")
    if _sha(final) != manifest:
        raise CaptureError("capture-mismatch")
    batches = []
    for n, raw in enumerate(records, 1):
        _check(meter)
        batch = _decode(raw, budget)
        if (batch.rip.said != master or batch.rip.sad.get("i") != issuer or batch.event.sn != n
                or batch.event.sad.get("rd") != master):
            raise CaptureError("capture-mismatch")
        verifyStream(batch.stream, budget)
        batches.append(batch)
    return Capture(issuer=issuer, master=master, height=len(records), records=tuple(records),
                   batches=tuple(batches), manifest=manifest)


def _history(registrar, master, meter):
    """The issuer's accepted master TEL as (rip, [update, ...]) from its store."""
    store = registrar.rgy.store
    rip = store.seqEvent(master, 0)
    if rip is None:
        raise CaptureError("capture-mismatch")
    updates, sn = [], 1
    while True:
        _check(meter)
        event = store.seqEvent(master, sn)
        if event is None:
            return rip, updates
        updates.append(event)
        sn += 1


def _compare(registrar, batch, rip, update):
    """One exported record against the issuer's accepted rows."""
    store = registrar.rgy.store
    if batch.rip.raw != rip.raw or batch.event.raw != update.raw:
        raise CaptureError("capture-mismatch")
    for child in batch.children:
        stored = store.event(child.said)
        if stored is None or stored.raw != child.raw:
            raise CaptureError("capture-mismatch")


def checkCapture(*, registrar, master, directory, budget=None):
    """Compare an export with the issuer's independent accepted history, as on
    restart, even when no intent is pending.

    A pending intent, a record or manifest that does not verify, or a tail
    beyond the issuer's history quarantines the directory; an issuer ahead of
    the export is a capture gap. Either reports the last verified height in
    ``prefix``. Nothing is retried or regenerated.
    """
    budget, meter = _meter(budget)
    if not isinstance(registrar, Registrar) or type(master) is not str:
        raise CaptureError("capture-invalid")
    _directory(directory)
    rip, updates = _history(registrar, master, meter)
    db = registrar.rgy.hby.db
    issuer = rip.sad.get("i")
    try:
        found, mrip, records, final, pending = _scan(directory, budget, meter, allow_pending=True)
    except CaptureError as ex:
        prefix = _prefix(registrar, directory, rip, updates, db, issuer, master, budget)
        raise CaptureError("capture-quarantined" if ex.reason != "over-budget" else ex.reason,
                           prefix=prefix) from None
    prefix = _verified(registrar, records, rip, updates, db, issuer, master, meter, budget)
    if pending is not None or prefix != len(records):
        raise CaptureError("capture-quarantined", prefix=prefix)
    if len(updates) > len(records):
        raise CaptureError("capture-gap", prefix=prefix)
    if not records:
        raise CaptureError("capture-gap", prefix=0)
    return Capture(issuer=found, master=mrip, height=len(records), records=tuple(records),
                   batches=tuple(_decode(raw, budget) for raw in records), manifest=_sha(final))


def _verified(registrar, records, rip, updates, db, issuer, master, meter, budget):
    """The longest prefix of records that decodes, matches history and replays."""
    batches = []
    for n, raw in enumerate(records, 1):
        try:
            batch = _decode(raw, budget)
            if n > len(updates):
                return n - 1
            _compare(registrar, batch, rip, updates[n - 1])
            batches.append(batch)
            _replay(batches, db, issuer, master, meter, budget)
        except CaptureError as ex:
            if ex.reason in ("cancelled", "over-budget"):
                raise
            return n - 1
    return len(records)


def _prefix(registrar, directory, rip, updates, db, issuer, master, budget):
    """Best-effort verified prefix of a directory whose structure is broken:
    consecutive records from 1 whose manifests are intact."""
    budget, meter = _meter(budget)
    records = []
    for n in range(1, budget.updates + 1):
        try:
            raw, _ = _read(directory, recordName(n), budget.page_bytes)
            data, _ = _read(directory, manifestName(n), MANIFEST_MAX)
        except CaptureError:
            break
        if data != _manifest(issuer, master, records + [raw]):
            break
        records.append(raw)
    return _verified(registrar, records, rip, updates, db, issuer, master, meter, budget)


# ---------------------------------------------------------------- finalization

def _lock(registrar):
    with _LOCKS_GUARD:
        lock = _LOCKS.get(registrar.rgy)
        if lock is None:
            lock = _LOCKS[registrar.rgy] = threading.Lock()
    if not lock.acquire(blocking=False):
        raise CaptureError("capture-busy")
    return lock


def finalizeCaptured(*, registrar, batch, directory, budget=None):
    """Finalize one staged, anchored batch exactly once and export it.

    The caller holds exclusive issuer and export custody and supplies the
    original ``BulkBatch`` from ``stageBulk`` and a retained private 0700
    directory descriptor outside every store.

    Order: preflight (bounds, cancellation, directory, verified contiguous
    prior export through n-1 matching the issuer history, master, prior SAID
    and accepted frontier, no competing work, n absent); exclusive ``pending``
    intent written and synced; ``finalizeBulk`` called once; the published
    batch frozen and compared byte for byte; record n and then the cumulative
    manifest n published; ``pending`` removed.

    Returns:
        tuple: ``(response, stream, manifest)``: the signed reply serder, the
            exact immutable stream bytes and the manifest's SHA-256 hex. The
            operator authenticates that digest outside the export medium.

    Raises:
        CaptureError: before finalization, with nothing written; after it,
            ``capture-quarantined`` with ``prefix`` = n - 1 and ``pending``
            left in place, since issuance may have happened.
    """
    budget, meter = _meter(budget)
    if not isinstance(registrar, Registrar) or type(batch) is not BulkBatch:
        raise CaptureError("capture-invalid")
    _check(meter)
    identity = _directory(directory)
    lock = _lock(registrar)
    try:
        master = batch.master
        regk = master.regk
        issuer = master.hab.pre
        n = batch.event.sn
        if type(n) is not int or not 1 <= n <= budget.updates:
            raise CaptureError("over-budget" if type(n) is int and n > budget.updates else "capture-invalid")
        pending = registrar.rgy._bulkPending.get(regk)
        if pending is None or pending[0] is not batch:
            raise CaptureError("capture-invalid")
        status = registrar.bulkStatus(master, batch.event.said)
        if status is None or status.phase != "anchored" or status.batch is not batch:
            raise CaptureError("capture-invalid")

        # The prior export through n-1, verified against the issuer's own history
        _, mrip, records, _, _ = _scan(directory, budget, meter)
        if len(records) >= n:
            raise CaptureError("capture-exists")
        if len(records) < n - 1:
            raise CaptureError("capture-gap", prefix=len(records))
        rip, updates = _history(registrar, regk, meter)
        if rip.sad.get("i") != issuer or (records and mrip != regk):
            raise CaptureError("capture-mismatch")
        accepted = updates[:n - 1]
        if len(accepted) != n - 1:
            raise CaptureError("capture-mismatch")
        priors = []
        for k, raw in enumerate(records, 1):
            prior = _decode(raw, budget)
            _compare(registrar, prior, rip, accepted[k - 1])
            priors.append(prior)
        if priors:
            _replay(priors, registrar.rgy.hby.db, issuer, regk, meter, budget)
        before = priors[-1].event.said if priors else rip.said
        if batch.event.sad.get("p") != before or batch.event.sad.get("rd") != regk:
            raise CaptureError("capture-mismatch")
        if len(updates) > n or (len(updates) == n and updates[n - 1].said != batch.event.said):
            raise CaptureError("capture-mismatch")     # the issuer moved past this batch
        _check(meter)

        intent = _canonical([regk, n, batch.event.said])
        _publish(directory, identity, PENDING, intent)

        # From here any failure may follow issuance: quarantine, never retry.
        try:
            response, stream = registrar.finalizeBulk(batch)
            stream = bytes(stream)
            status = registrar.bulkStatus(master, batch.event.said)
            if status is None or status.phase != "published" or status.batch is not None:
                raise CaptureError("capture-quarantined")
            frozen = registrar.rgy._bulkStates[regk].batches[batch.event.said]
            if type(frozen) is not PublishedBatch:
                raise CaptureError("capture-quarantined")
            if (frozen.rip.raw != rip.raw or frozen.event.raw != batch.event.raw
                    or tuple(c.raw for c in frozen.children) != tuple(c.raw for c in batch.children)
                    or bytes(frozen.stream) != stream or not stream.startswith(response.raw)):
                raise CaptureError("capture-quarantined")
            if _reply(frozen, issuer, regk, batch.tuid).raw != response.raw:
                raise CaptureError("capture-quarantined")
            _replay(priors + [frozen], registrar.rgy.hby.db, issuer, regk, meter, budget)
            record = br.encodeRecord(frozen)
            manifest = _manifest(issuer, regk, records + [record])
            if len(manifest) > MANIFEST_MAX:
                raise CaptureError("capture-quarantined")
            _publish(directory, identity, recordName(n), record)
            _publish(directory, identity, manifestName(n), manifest)
            _clear(directory, identity, intent)
        except CaptureError as ex:
            raise CaptureError("capture-quarantined", prefix=n - 1) from ex
        except Exception as ex:
            raise CaptureError("capture-quarantined", prefix=n - 1) from ex
        return response, stream, _sha(manifest)
    except br.BulkReadError as ex:
        raise CaptureError("over-budget" if ex.reason == "over-budget" else "capture-invalid") from None
    finally:
        lock.release()
