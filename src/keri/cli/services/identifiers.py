# -*- encoding: utf-8 -*-
"""
keri.cli.services.identifiers module

Typed local identifier reads for the Tier-1 read commands (W-23 /
P2-T1-reads; ADR-005 §2, ADR-006 §2). Each operation is a frozen request
plus an ``Operation`` whose declared access is shared (READ) claims on the
keystore's Keeper and Baser directories. Its factory opens them only
through ``ReadSession`` (readonly, no creation, no repair) and records
exactly one ``ServiceOutcome``. No Habery, Manager, MailboxDirector or
writable store is constructed.

Passcode admission reproduces the legacy decision without the Manager
(advisor W-23/Q1): the stored aeid is checked first, then the readonly
Baser is opened (migration/orphan refusal), then the passcode is verified
with ``Encrypter(verkey=aeid).verifySeed`` over the seed Habery would
derive. The passcode travels as a private ``Credential`` beside the public
request and never enters a result, failure, log or repr.

No argparse, environment, prompt, stream, catalog or keri.cli.common /
keri.cli.commands dependency. Library classes are imported at execution
time only, so importing this module opens and loads nothing.
"""
import base64
import binascii
import json
from dataclasses import dataclass
from types import MappingProxyType

from .locking import lock_identity
from .storage import ReadSession, StoreMissing, StoreUnsupported, cleanup_failed, resolve_store_path, _component
from ...kering import KeriError
from .types import (AccessMode, AccessProfile, Observation, Operation, OperationRequest, ResourceClaim,
                    ServiceFailure, ServiceOutcome)

STAGE = "read"

# Identified persisted-row decode/validation failures (architect W-25/A9, Q1).
ROW_ERRORS = (ValueError, KeriError)

# Public failure codes of this service and their failure kinds (architect
# W-25/A2). Fixed public wording and remediation belong to the CLI leaves.
FAILURE_KINDS = MappingProxyType({
    "KEYSTORE_NOT_FOUND": "missing_resource",
    "KEYSTORE_UNREADABLE": "invalid_state",
    "PASSPHRASE_NOT_APPLICABLE": "invalid_input",
    "INPUT_REQUIRED": "needs_input",
    "KEYSTORE_AUTH_FAILED": "authentication",
    "ALIAS_NOT_FOUND": "missing_resource",
    "ALIAS_REQUIRED": "needs_input",
    "NO_IDENTIFIERS": "missing_resource",
    "UNSUPPORTED_RECORD": "invalid_state",
    "STATE_INVALID": "invalid_state",
    "HISTORY_INCOMPLETE": "invalid_state",
    "INVALID_CURSOR": "invalid_input",
})

KINDS = ("single", "group", "external", "external-group")
LIST_FIELDS = ("alias", "prefix", "kind", "namespace", "accepted", "current_event")


class Credential:
    """Private passcode material for one operation. Never printed, compared
    for equality, pickled or serialized; only ``reveal`` returns it."""

    __slots__ = ("_value",)

    def __init__(self, value):
        if not isinstance(value, str) or not value:
            raise ValueError("credential must be a nonempty string")
        self._value = value

    def reveal(self):
        return self._value

    def __repr__(self):
        return "Credential(<redacted>)"

    __str__ = __repr__

    def __reduce__(self):
        raise TypeError("a credential cannot be serialized")


# ---------------------------------------------------------------------------
# Requests
# ---------------------------------------------------------------------------

def _check_bool(name, value):
    if not isinstance(value, bool):
        raise TypeError(f"{name} must be a bool")


def _check_opt_str(name, value):
    if value is not None and (not isinstance(value, str) or not value):
        raise ValueError(f"{name} must be a nonempty string or None")


@dataclass(frozen=True)
class KeystoreSelector:
    """Public keystore selection: one name component and an optional base."""
    name: str
    base: str = ""

    def __post_init__(self):
        _component(self.name, "name", required=True)
        _component(self.base, "base", required=False)
        for label, value in (("name", self.name), ("base", self.base)):
            if any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in value):
                raise ValueError(f"{label} must not contain control characters")


@dataclass(frozen=True, kw_only=True)
class TimeRequest(OperationRequest):
    operation: str = "identifiers.time"


@dataclass(frozen=True, kw_only=True)
class VersionRequest(OperationRequest):
    operation: str = "identifiers.version"
    keystore: KeystoreSelector | None = None

    def __post_init__(self):
        super().__post_init__()
        if self.keystore is not None and not isinstance(self.keystore, KeystoreSelector):
            raise TypeError("keystore must be a KeystoreSelector or None")


@dataclass(frozen=True, kw_only=True)
class _KeystoreRequest(OperationRequest):
    keystore: KeystoreSelector

    def __post_init__(self):
        super().__post_init__()
        if not isinstance(self.keystore, KeystoreSelector):
            raise TypeError("keystore must be a KeystoreSelector")


@dataclass(frozen=True, kw_only=True)
class ListRequest(_KeystoreRequest):
    operation: str = "identifiers.list"
    verbose: bool = False
    limit: int | None = None
    cursor: str | None = None
    fields: tuple | None = None

    def __post_init__(self):
        super().__post_init__()
        _check_bool("verbose", self.verbose)
        if self.limit is not None and (isinstance(self.limit, bool) or not isinstance(self.limit, int)
                                       or self.limit < 1):
            raise ValueError("limit must be an integer >= 1 or None")
        _check_opt_str("cursor", self.cursor)
        if self.fields is not None:
            fields = tuple(self.fields)
            if not fields or len(set(fields)) != len(fields) or any(f not in LIST_FIELDS for f in fields):
                raise ValueError("fields must be distinct names from the documented item fields")
            # prefix is the row identity and is always retained (architect W-25/A6)
            object.__setattr__(self, "fields", tuple(f for f in LIST_FIELDS if f in fields or f == "prefix"))


@dataclass(frozen=True, kw_only=True)
class AidRequest(_KeystoreRequest):
    operation: str = "identifiers.aid"
    alias: str

    def __post_init__(self):
        super().__post_init__()
        _check_opt_str("alias", self.alias)
        if self.alias is None:
            raise ValueError("alias is required")


@dataclass(frozen=True, kw_only=True)
class StatusRequest(_KeystoreRequest):
    operation: str = "identifiers.status"
    alias: str | None = None
    verbose: bool = False

    def __post_init__(self):
        super().__post_init__()
        _check_opt_str("alias", self.alias)
        _check_bool("verbose", self.verbose)


@dataclass(frozen=True, kw_only=True)
class EventRequest(_KeystoreRequest):
    operation: str = "identifiers.event"
    alias: str

    def __post_init__(self):
        super().__post_init__()
        _check_opt_str("alias", self.alias)
        if self.alias is None:
            raise ValueError("alias is required")


# ---------------------------------------------------------------------------
# Outcomes
# ---------------------------------------------------------------------------

class IdentifierRefusal(Exception):
    """A recognized refusal of the readonly identifier seam (W-24/D2,
    architect #1608/#1612): a fixed public ``code`` from FAILURE_KINDS, the
    observed ``cleanup`` evidence and fixed public ``details`` only. Callers
    catch it explicitly and map ``kind`` into their own recorded outcome,
    preserving any effects they made earlier; anything else stays internal."""

    def __init__(self, code, cleanup="unknown", **details):
        super().__init__(code)
        self.code = code
        self.cleanup = cleanup
        self.details = details

    @property
    def kind(self):
        return FAILURE_KINDS[self.code]


_Refused = IdentifierRefusal          # W-23 internal name, unchanged behaviour


def _observation(cleanup="unknown", aid=None, sn=None, said=None):
    return Observation(local="unchanged", network="not-started", cleanup=cleanup, stage=STAGE,
                       aid=aid, sn=sn, said=said)


def failure(code, *, cleanup="unknown", **details):
    """The typed failure outcome for one of this service's public codes."""
    kind = FAILURE_KINDS[code]
    return ServiceOutcome(value=None, failure=ServiceFailure(kind=kind, code=code, public_details=details),
                          observation=_observation(cleanup))


def _success(value, *, aid=None, sn=None, said=None):
    return ServiceOutcome(value=value, failure=None, observation=_observation(aid=aid, sn=sn, said=said))


# ---------------------------------------------------------------------------
# Access declaration
# ---------------------------------------------------------------------------

def read_access(selector, lock_root):
    """Shared claims on the Keeper and Baser directories of one keystore,
    leased under ``lock_root`` (the installation lock directory the caller
    resolved with the accepted CLI rule, architect W-25/A4). Readers never
    take an exclusive lease; writers of the same canonical paths serialize
    against them. Resolving the paths creates nothing."""
    from ...app.keeping import Keeper
    from ...db.basing import Baser
    claims = []
    for kind, klas in (("ks", Keeper), ("db", Baser)):
        resolved = resolve_store_path(klas, name=selector.name, base=selector.base)
        claims.append(ResourceClaim(kind=kind, path=resolved.path, mode=AccessMode.READ,
                                    identity=lock_identity(path=resolved.path)))
    return AccessProfile(claims=tuple(claims), lock_root=lock_root)


# ---------------------------------------------------------------------------
# Execution plumbing
# ---------------------------------------------------------------------------

def _operation(request, access, read):
    """An Operation whose single doer runs ``read(scope)`` once and records
    its outcome; typed refusals become failures, nothing else is caught
    here (the runner maps an escape to INTERNAL_ERROR)."""

    def factory(scope):
        from hio.base import doing

        class ReadDoer(doing.Doer):
            def recur(self, tyme):
                try:
                    outcome = read(scope)
                except _Refused as refused:
                    outcome = failure(refused.code, cleanup=refused.cleanup, **refused.details)
                scope.record(outcome)
                return True

        return [ReadDoer()]

    return Operation(request=request, access=access, factory=factory, finish=lambda scope: None)


def verify_passcode(aeid, credential):
    """Legacy-equivalent passcode check against the stored aeid (advisor
    W-23/Q1; architect W-25/A9): hyphens removed, the first 21 characters,
    the Habery seed derivation with tier None and temp False, then
    verifySeed. User material the library cannot derive from (short, or a
    ConversionError such as a non-Base64 character) does not verify; a
    stored marker that does not decode is an invalid state."""
    from ...core.signing import Encrypter
    try:
        encrypter = Encrypter(verkey=aeid)
    except (ValueError, KeriError):
        raise _Refused("STATE_INVALID", resource_type="keystore") from None
    signer = _passcode_signer(credential)
    if signer is None:
        return False
    return bool(encrypter.verifySeed(signer.qb64))


def _passcode_signer(credential):
    """The Habery seed signer of a passcode (habbing.py:262-269): hyphens
    removed, the first 21 characters, tier None, temp False. None when the
    library cannot derive from the material (short or not Base64)."""
    from ...core.coring import MtrDex
    from ...core.signing import Salter
    from ...kering import ConversionError
    bran = credential.reveal().replace("-", "")
    if len(bran) < 21:
        return None
    try:
        return Salter(qb64=MtrDex.Salt_128 + "A" + bran[:21]).signer(transferable=False, tier=None, temp=False)
    except (ValueError, ConversionError):
        return None                        # fixed redaction: no text of the material escapes


@dataclass(frozen=True)
class ReadonlyKeystore:
    """Borrowed readonly handles of one admitted keystore. They are owned by
    the operation scope that opened them and are valid only inside it;
    never return them, or anything that holds them, in a public result."""
    ks: object
    db: object

    def __repr__(self):
        return "ReadonlyKeystore(<borrowed>)"

    def __reduce__(self):
        raise TypeError("borrowed keystore handles cannot be serialized")


def open_readonly_keystore(scope, selector, credential, *, session=None):
    """Public seam (W-24/D2): the W-23 admitted readonly open, unchanged.
    Lazily opens, under the operation's already-admitted claims, a
    ReadSession owned by ``scope`` before the first open; refusals raise
    IdentifierRefusal in the legacy order (aeid, Baser, passcode).

    ``session`` (W-24/D-B2-1, architect #1680): a ReadSession the caller
    already registered with this same ``scope``. It is borrowed: the seam
    neither registers nor closes it, so the caller may close the readonly
    phase early; no handle or view survives that close."""
    return _open_admitted(scope, selector, credential, session=session)


def _open_keystore(scope, selector, credential):
    """W-23 internal entry: the readonly Baser of the admitted open."""
    return _open_admitted(scope, selector, credential).db


def _open_admitted(scope, selector, credential, *, session=None):
    """Open the keystore readonly in the legacy order: aeid present, then
    the Baser (migration/orphan refusal), then passcode verification.
    Returns both readonly handles; refusals raise _Refused."""
    from ...app.keeping import Keeper
    from ...db.basing import Baser
    if session is None:
        session = scope.own(ReadSession())
    elif not isinstance(session, ReadSession):
        raise TypeError("session must be a ReadSession owned by this operation")
    try:
        ks = session.open(Keeper, name=selector.name, base=selector.base)
    except StoreMissing:
        raise _Refused("KEYSTORE_NOT_FOUND", resource_type="keystore") from None
    except StoreUnsupported as unsupported:
        raise _Refused("KEYSTORE_UNREADABLE", cleanup="failed" if cleanup_failed(unsupported) else "unknown",
                       resource_type="keystore") from None
    aeid = ks.gbls.get("aeid")
    if aeid is None:
        raise _Refused("KEYSTORE_NOT_FOUND", resource_type="keystore")
    if aeid == "":
        if credential is not None:
            raise _Refused("PASSPHRASE_NOT_APPLICABLE", argument="--passcode")
    elif credential is None:
        raise _Refused("INPUT_REQUIRED", argument="--passcode")
    try:
        db = session.open(Baser, name=selector.name, base=selector.base)
    except StoreMissing:
        raise _Refused("KEYSTORE_UNREADABLE", resource_type="keystore") from None
    except StoreUnsupported as unsupported:
        raise _Refused("KEYSTORE_UNREADABLE", cleanup="failed" if cleanup_failed(unsupported) else "unknown",
                       resource_type="keystore") from None
    except ROW_ERRORS:
        # the readonly open replays every habitat record (Baser.reload); an
        # undecodable row is stored-state damage, and the session still owns
        # and closes the half-opened store
        raise _Refused("STATE_INVALID", resource_type="state") from None
    if aeid and not verify_passcode(aeid, credential):
        raise _Refused("KEYSTORE_AUTH_FAILED", resource_type="keystore")
    return ReadonlyKeystore(ks=ks, db=db)


def current_kever(db, pre):
    """Public seam (W-24/D2): accepted key state of ``pre`` from a readonly
    Baser, or None only when no state record exists; damaged references
    raise IdentifierRefusal(STATE_INVALID)."""
    return _kever(db, pre)


def select_habitat(db, alias):
    """Public seam (W-24/D2): the W-25/A1 selection (explicit alias, else
    the only local identifier) returning the habitat record."""
    return _select(db, alias)


def keystore_decrypter(ks, credential):
    """Public seam (W-24/D2, advisor W-24/Q1 B-Q1): the Decrypter of an
    admitted encrypted keystore, from the same legacy seed derivation as
    verify_passcode; None for an unencrypted keystore. Call only after
    open_readonly_keystore admitted ``credential``; never expose the result."""
    from ...core.signing import Decrypter
    aeid = ks.gbls.get("aeid")
    if not aeid:
        return None
    signer = _passcode_signer(credential)
    if signer is None:
        raise _Refused("KEYSTORE_AUTH_FAILED", resource_type="keystore")
    return Decrypter(seed=signer.qb64)


# ---------------------------------------------------------------------------
# Public-table projections (advisor W-19/Q1 §1, W-23/Q1)
# ---------------------------------------------------------------------------

def record_kind(habord):
    """Legacy loadHabs classification by mid/sid (habbing.py:292-361)."""
    if habord.mid and not habord.sid:
        return "group"
    if habord.sid and not habord.mid:
        return "external"
    if habord.sid and habord.mid:
        return "external-group"
    return "single"


def display_prefix(habord):
    """The prefix legacy shows: sid for an sid-only record, else hid."""
    return habord.sid if record_kind(habord) == "external" else habord.hid


def _records(db):
    """Every habitat record in legacy (key) order, wrapped so a corrupt row
    is an invalid state, never an omission."""
    try:
        return [habord for _, habord in db.habs.getTopItemIter()]
    except ROW_ERRORS:
        raise _Refused("STATE_INVALID", resource_type="state") from None


def _kever(db, pre):
    """Accepted key state for pre: None when no state record exists (not
    accepted); a state whose events cannot be loaded is invalid state
    (statedict would report it as merely absent)."""
    try:
        state = db.states.get(keys=pre)
    except ROW_ERRORS:
        raise _Refused("STATE_INVALID", resource_type="state") from None
    if state is None:
        return None
    try:
        return db.kevers[pre]
    except (KeyError,) + ROW_ERRORS:      # KeyError: a referenced event row is missing
        raise _Refused("STATE_INVALID", resource_type="state") from None


def _habord_by_alias(db, alias):
    try:
        pre = db.names.get(keys=("", alias))
    except ROW_ERRORS:
        raise _Refused("STATE_INVALID", resource_type="state") from None
    if pre is None:
        raise _Refused("ALIAS_NOT_FOUND", argument="--alias", resource_type="alias")
    try:
        habord = db.habs.get(keys=pre)
    except ROW_ERRORS:
        raise _Refused("STATE_INVALID", resource_type="state") from None
    if habord is None:
        raise _Refused("STATE_INVALID", resource_type="state")      # a name row without its record
    return habord


def _list_item(db, habord, with_event):
    """One list row: alias, displayed prefix, record kind, namespace ("" is
    the default namespace), accepted flag;
    with ``with_event`` the current accepted event body (``None`` when the
    identifier has no accepted event, e.g. a pending group), never history."""
    kind = record_kind(habord)
    pre = display_prefix(habord)
    kever = _kever(db, pre)
    item = {"alias": habord.name, "prefix": pre, "kind": kind, "namespace": habord.domain or "",
            "accepted": kever is not None}
    if with_event:
        item["current_event"] = dict(kever.serder.sad) if kever is not None else None
    return item


def _member_check(db, habord):
    """A group's member record must exist (advisor W-19/Q1 pitfalls)."""
    try:
        member = db.habs.get(keys=habord.mid)
    except ROW_ERRORS:
        raise _Refused("STATE_INVALID", resource_type="state") from None
    if member is None:
        raise _Refused("UNSUPPORTED_RECORD", resource_type="state")


def _status_view(db, habord, verbose):
    kind = record_kind(habord)
    if kind in ("external", "external-group"):
        raise _Refused("UNSUPPORTED_RECORD", resource_type="state")
    if kind == "group":
        _member_check(db, habord)
    pre = habord.hid
    kever = _kever(db, pre)
    view = {"alias": habord.name, "prefix": pre, "kind": kind, "accepted": kever is not None,
            "group": {"member": habord.mid, "fully_signed": kever is not None} if kind == "group" else None}
    if kever is None:
        if kind != "group":
            raise _Refused("STATE_INVALID", resource_type="state")    # legacy refuses an unaccepted single
        view.update(sn=0, said=None, delegated=False, delegator=None, delegation_anchored=None,
                    witnesses=[], receipts=0, threshold=0, public_keys=[])
        if verbose:
            view["history"] = []
        return view, None
    serder = kever.serder
    last = kever.lastEst.d
    try:
        wigs = db.wigs.get(keys=(serder.preb, last))
        seal = db.aess.get(keys=(serder.preb, last))
    except ROW_ERRORS:
        raise _Refused("STATE_INVALID", resource_type="state") from None
    view.update(sn=kever.sner.num, said=serder.said, delegated=bool(kever.delegated),
                delegator=kever.delpre if kever.delegated else None,
                delegation_anchored=(seal is not None) if kever.delegated else None,
                witnesses=list(kever.wits), receipts=len(wigs), threshold=kever.toader.num,
                public_keys=[verfer.qb64 for verfer in kever.verfers])
    if verbose:
        view["history"] = _history(db, pre, kever)
    return view, kever


def _history(db, pre, kever):
    """Every first-seen event, fail-closed (advisor W-23/Q1 §3): ordinals
    0..f contiguous, every row clones, the last SAID is the accepted one."""
    from ...core.serdering import SerderKERI
    try:
        state = db.states.get(keys=pre)
        expected = int(state.f, 16) + 1
        rows = list(db.fels.getAllItemIter(keys=pre, on=0))
    except ROW_ERRORS:
        raise _Refused("HISTORY_INCOMPLETE", resource_type="state") from None
    if len(rows) != expected:
        raise _Refused("HISTORY_INCOMPLETE", resource_type="state")
    events = []
    last = None
    for ordinal, (_, fn, dig) in enumerate(rows):
        if fn != ordinal:
            raise _Refused("HISTORY_INCOMPLETE", resource_type="state")
        try:
            msg = db.cloneEvtMsg(pre=pre, fn=fn, dig=dig)
            serder = SerderKERI(raw=bytes(msg))
        except ROW_ERRORS:                    # fail closed instead of skipping
            raise _Refused("HISTORY_INCOMPLETE", resource_type="state") from None
        events.append(serder)
        last = serder.said
    if last != state.d:
        raise _Refused("STATE_INVALID", resource_type="state")
    return events


def protocol_version(serder):
    """The event's protocol version as "major.minor"."""
    pvrsn = serder.pvrsn
    return f"{pvrsn.major}.{pvrsn.minor}"


# ---------------------------------------------------------------------------
# Operations
# ---------------------------------------------------------------------------

def time_operation(request=None):
    """UTC time; opens nothing."""
    request = request or TimeRequest()

    def read(scope):
        from ...help import helping
        return _success({"time": helping.nowIso8601()})

    return _operation(request, AccessProfile(), read)


def library_version():
    """The installed keripy package version."""
    from ... import __version__
    return __version__


def version_operation(request, *, credential=None, lock_root=None):
    """Package version, and the selected store's database version when a
    keystore is named; success only after every requested observation."""
    from ... import __version__
    if request.keystore is None:
        return _operation(request, AccessProfile(), lambda scope: _success({"library": __version__, "database": None}))

    def read(scope):
        db = _open_keystore(scope, request.keystore, credential)
        try:
            database = db.version
        except ROW_ERRORS:
            raise _Refused("STATE_INVALID", resource_type="state") from None
        return _success({"library": __version__, "database": database})

    return _operation(request, read_access(request.keystore, lock_root), read)


_CURSOR_PREFIX = "c1."


def encode_cursor(key):
    """Opaque continuation token naming the record key of the last row returned."""
    body = json.dumps({"v": 1, "after": key}, separators=(",", ":")).encode("utf-8")
    return _CURSOR_PREFIX + base64.urlsafe_b64encode(body).decode("ascii").rstrip("=")


def decode_cursor(token):
    """The record key inside a token, or None when the token is malformed."""
    if not isinstance(token, str) or not token.startswith(_CURSOR_PREFIX):
        return None
    text = token[len(_CURSOR_PREFIX):]
    try:
        body = json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)).decode("utf-8"))
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return None
    if not isinstance(body, dict) or set(body) != {"v", "after"} or body["v"] != 1 or not isinstance(body["after"], str):
        return None
    return body["after"]


def list_operation(request, *, credential=None, lock_root=None):
    """Local identifiers in record-key (prefix) order, which is unique and
    total, with explicit bounds: ``limit`` rows after the opaque ``cursor``.
    A cursor names the record key of the last row returned; the next page
    starts at the first current key after it, so rows deleted since are
    skipped and rows added before the position are not revisited.
    ``truncated`` is true only with a non-null ``next_cursor``. ``fields``
    projects each row (prefix always kept); ``verbose`` adds the current
    accepted event unless a projection leaves it out."""

    def read(scope):
        db = _open_keystore(scope, request.keystore, credential)
        records = _records(db)
        start = 0
        if request.cursor is not None:
            after = decode_cursor(request.cursor)
            if after is None:
                raise _Refused("INVALID_CURSOR", argument="--cursor")
            start = next((i for i, habord in enumerate(records) if habord.hid > after), len(records))
        stop = len(records) if request.limit is None else min(len(records), start + request.limit)
        fields = request.fields
        with_event = "current_event" in fields if fields is not None else request.verbose
        items = []
        for habord in records[start:stop]:
            item = _list_item(db, habord, with_event)
            if fields is not None:
                item = {k: item[k] for k in fields}
            items.append(item)
        truncated = stop < len(records)
        return _success({"identifiers": items, "truncated": truncated,
                         "next_cursor": encode_cursor(records[stop - 1].hid) if truncated else None})

    return _operation(request, read_access(request.keystore, lock_root), read)


def aid_operation(request, *, credential=None, lock_root=None):
    """The authoritative AID behind an alias in the default namespace."""

    def read(scope):
        db = _open_keystore(scope, request.keystore, credential)
        habord = _habord_by_alias(db, request.alias)
        pre = display_prefix(habord)
        return _success({"alias": request.alias, "prefix": pre, "kind": record_kind(habord)}, aid=pre)

    return _operation(request, read_access(request.keystore, lock_root), read)


def _select(db, alias):
    """status: an explicit alias, or the only local identifier."""
    if alias is not None:
        return _habord_by_alias(db, alias)
    records = _records(db)
    if not records:
        raise _Refused("NO_IDENTIFIERS", resource_type="alias")
    if len(records) > 1:
        raise _Refused("ALIAS_REQUIRED", argument="--alias", resource_type="alias")
    return records[0]


def status_operation(request, *, credential=None, lock_root=None):
    """Accepted public state of one local identifier (printIdentifier's
    data); with ``verbose`` also the witness list and the complete
    first-seen history (fail-closed)."""

    def read(scope):
        db = _open_keystore(scope, request.keystore, credential)
        habord = _select(db, request.alias)
        view, _ = _status_view(db, habord, request.verbose)
        if request.verbose:
            view["history"] = [dict(serder.sad) for serder in view["history"]]
        return _success(view, aid=view["prefix"], sn=view["sn"], said=view["said"])

    return _operation(request, read_access(request.keystore, lock_root), read)


def event_operation(request, *, credential=None, lock_root=None):
    """The current accepted event of one local identifier: SAID, sequence
    number, seal, protocol version, body and the original body bytes."""

    def read(scope):
        db = _open_keystore(scope, request.keystore, credential)
        habord = _habord_by_alias(db, request.alias)
        if record_kind(habord) in ("external", "external-group"):
            raise _Refused("UNSUPPORTED_RECORD", resource_type="state")
        pre = habord.hid
        kever = _kever(db, pre)
        if kever is None:
            raise _Refused("STATE_INVALID", resource_type="state")
        serder = kever.serder
        try:
            raw = bytes(serder.raw).decode("utf-8")
        except UnicodeDecodeError:
            raise _Refused("STATE_INVALID", resource_type="state") from None
        value = {"alias": request.alias, "prefix": pre, "said": serder.said, "sn": kever.sner.num,
                 "snh": serder.snh, "ilk": serder.ilk, "version": protocol_version(serder),
                 "seal": {"i": pre, "s": serder.snh, "d": serder.said},
                 "event": dict(serder.sad), "raw": raw}
        return _success(value, aid=pre, sn=kever.sner.num, said=serder.said)

    return _operation(request, read_access(request.keystore, lock_root), read)
