# -*- encoding: utf-8 -*-
"""
keri.cli.services.operations module

W-42 (W-22/P3-T2-ops): typed escrow and notification operations.

* ``escrow_list_operation``: readonly inspection of the Baser escrows and,
  when the registry exists, the Reger credential/TEL escrows. Shared claims
  only, noncreating opens, the corrected ((pre,), on, dig) unpacking of the
  ordinal escrows, and no silently lost row: an entry whose event or
  credential body is missing is counted and reported.
* ``escrow_clear_operation``: the exact Baser-only collection set of
  ``Baser.clearEscrows`` (human #2366 P3-D2=A), planned readonly, approved,
  rechecked and trimmed under one exclusive lease. No Reger/TEL access; the
  Reger pending-work risk is disclosed, never reconciled.
* ``notice_list_operation``: readonly, keystore-wide notice inspection with
  each notice verified by the signator's accepted KEL verifier (no Signator
  is constructed). Empty is a successful inspection; there is no wait.
* ``notice_change_operation``: ``remove`` (human #2366 P3-D4=A) or ``mark``
  of a frozen selection (one rid, or every notice for --all). Every selected
  notice is verified before any mutation; removal uses the public
  ``Noter.rem`` on an independently owned Noter, marking uses the public
  ``Notifier.mar`` over a Habery set up through the accepted W-29 custody.

Services never parse flags, resolve environment or configuration, prompt,
render or exit; they import only the standard library, hio, lmdb and keri.
"""
import hashlib
import os
from dataclasses import dataclass, field
from types import MappingProxyType

from .locking import lock_identity
from .types import (AccessMode, AccessProfile, Observation, Operation, OperationRequest, ResourceClaim,
                    ServiceFailure, ServiceOutcome)

FAILURE_KINDS = MappingProxyType({
    "STALE_CONFIRMATION": "invalid_state",
    "READONLY_CLOSE_FAILED": "internal",
    "STORE_PATH_CHANGED": "invalid_state",
    "STATE_INVALID": "invalid_state",
    "REGISTRY_UNREADABLE": "invalid_state",
    "NOTICES_UNREADABLE": "invalid_state",
    "ESCROW_CLEAR_INCOMPLETE": "internal",
    "NOTICE_NOT_FOUND": "missing_resource",
    "NOTICE_INVALID": "verification",
    "NOTICE_CHANGE_INCOMPLETE": "internal",
    "SIGNATOR_INVALID": "invalid_state",
    "KEYSTORE_INCOMPLETE": "invalid_state",
    "KEYSTORE_AUTH_FAILED": "authentication",
    "MODE_NOT_LOCAL": "invalid_input",
})

# ---------------------------------------------------------------------------
# Escrow inventory (legacy escrow/list.py order and labels)
# ---------------------------------------------------------------------------

# (selector, store, collection, shape)
ESCROWS = (
    ("out-of-order-events", "db", "ooes", "ordinal"),
    ("partially-witnessed-events", "db", "pwes", "ordinal"),
    ("partially-signed-events", "db", "pses", "ordinal"),
    ("likely-duplicitous-events", "db", "ldes", "ordinal"),
    ("partially-delegated-events", "db", "pdes", "ordinal"),
    ("query-not-found", "db", "qnfs", "keyed-event"),
    ("misfits", "db", "misfits", "keyed-event"),
    ("missing-registry-escrow", "reg", "mre", "credential"),
    ("broken-chain-escrow", "reg", "mce", "credential"),
    ("missing-schema-escrow", "reg", "mse", "credential"),
    ("tel-partial-witness-escrow", "reg", "tpwe", "tel-witness"),
    ("group-partially-signed-events", "db", "gpse", "group"),
    ("group-delegated-events", "db", "gdee", "group"),
    ("group-partially-witnessed-events", "db", "gpwe", "group"),
    ("escrowed-partially-signed-exchange", "db", "epse", "serder"),
    ("escrowed-exchange-datetime", "db", "epsd", "datetime"),
    ("delegated-partially-witnessed-events", "db", "dpwe", "serder"),
    ("delegated-unverified-events", "db", "dune", "serder"),
    ("delegated-partially-unduplicated-backer", "db", "dpub", "serder"),
    ("reply-escrow", "db", "rpes", "reply"),
    ("delegable-events", "db", "delegables", "count"),
    ("unverified-delegated-events", "db", "udes", "count"),
    ("escrowed-oobi", "db", "eoobi", "count"),
    ("unverified-receipt-escrow", "db", "ures", "count"),
    ("unverified-witness-escrow", "db", "uwes", "count"),
    ("unverified-transferable-receipt-escrow", "db", "vres", "count"),
)
ESCROW_SELECTORS = tuple(row[0] for row in ESCROWS)

# Baser.clearEscrows (basing.py:1545-1551) in its order; it names qnfs twice,
# and trimming an already empty collection is a no-op, so it appears once.
CLEAR_COLLECTIONS = ("ures", "vres", "pses", "pwes", "ooes", "qnfs", "uwes", "misfits", "delegables", "pdes",
                     "udes", "rpes", "ldes", "epsd", "emsd", "eoobi", "dpub", "gpwe", "gdee", "dpwe", "gpse",
                     "epse", "emse", "dune")
CLEAR_OPERATION = "operations.escrow_clear"
CLEAR_ANCHOR_DOMAIN = b"kli-baser-escrow-collections-v1"
# W-22 Q1: trimming gpse/gpwe/gdee can leave registry (Reger) work waiting on a
# completion that will no longer arrive; the Reger is neither read nor changed.
TEL_PENDING_RISK = {
    "code": "ESCROW_CLEAR_TEL_PENDING_RISK",
    "message": "only the key event log escrows are cleared; registry (TEL) work that waits on a cleared group "
               "escrow may stay pending and is not reconciled",
}

NOTICE_OPERATION = "operations.notice_change"
NOTICE_ANCHOR_DOMAIN = b"kli-notice-selection-v1"
NOTICE_ACTIONS = ("remove", "mark")
SIGNER_MARKER = "__signatory__"         # habbing.SIGNER


class _Refused(Exception):
    """Internal carrier of a typed failure out of an operation body."""

    def __init__(self, code, *, local="unchanged", cleanup="unknown", warnings=(), **details):
        super().__init__(code)
        self.code = code
        self.local = local
        self.cleanup = cleanup
        self.warnings = tuple(warnings)
        self.details = details


def _observation(stage, *, local="unchanged", cleanup="unknown"):
    return Observation(local=local, network="not-started", cleanup=cleanup, stage=stage, aid=None, sn=None,
                       said=None)


def failure(code, *, stage, local="unchanged", cleanup="unknown", kind=None, warnings=(), **details):
    """The typed failure outcome for a public code of this service, or (with
    ``kind``) a recognized identifier-seam refusal mapped unchanged."""
    return ServiceOutcome(value=None,
                          failure=ServiceFailure(kind=kind or FAILURE_KINDS[code], code=code, public_details=details),
                          observation=_observation(stage, local=local, cleanup=cleanup),
                          public_warnings=tuple(warnings))


def _success(value, *, stage, local="unchanged", warnings=()):
    return ServiceOutcome(value=value, failure=None, observation=_observation(stage, local=local),
                          public_warnings=tuple(warnings))


def _operation(request, access, body, *, stage, planner=None):
    """An Operation whose single doer runs ``body(scope)`` once and records
    its outcome; typed refusals become failures, nothing else is caught here
    (the runner maps an escape to INTERNAL_ERROR, local unknown)."""

    def factory(scope):
        from hio.base import doing

        class BodyDoer(doing.Doer):
            def recur(self, tyme):
                from .identifiers import IdentifierRefusal
                from .storage import cleanup_failed
                try:
                    outcome = body(scope)
                except _Refused as refused:
                    cleanup = "failed" if cleanup_failed(refused) else refused.cleanup
                    outcome = failure(refused.code, stage=stage, local=refused.local, cleanup=cleanup,
                                      warnings=refused.warnings, **refused.details)
                except IdentifierRefusal as refusal:
                    cleanup = "failed" if cleanup_failed(refusal) else refusal.cleanup
                    outcome = failure(refusal.code, stage=stage, cleanup=cleanup, kind=refusal.kind,
                                      **refusal.details)
                scope.record(outcome)
                return True

        return [BodyDoer()]

    return Operation(request=request, access=access, factory=factory, finish=lambda scope: None, planner=planner)


def _check_selector(keystore):
    from .identifiers import KeystoreSelector
    if not isinstance(keystore, KeystoreSelector):
        raise TypeError("keystore must be a KeystoreSelector")


def _check_approval(approval, token):
    if approval not in ("plan", "yes", "token"):
        raise ValueError("approval must be plan, yes or token")
    if (approval == "token") != isinstance(token, str) or (token is not None and not token):
        raise ValueError("a token approval needs exactly one nonempty token")


def store_paths(selector):
    """The frozen canonical role paths (ks, db, reg, not) of one keystore,
    as the writable openers would resolve them; creates nothing."""
    from ...app.keeping import Keeper
    from ...app.notifying import Noter
    from ...db.basing import Baser
    from ...vdr.eventing import Reger
    from .storage import resolve_store_path
    return MappingProxyType({role: resolve_store_path(klas, name=selector.name, base=selector.base).path
                             for role, klas in (("ks", Keeper), ("db", Baser), ("reg", Reger), ("not", Noter))})


def _claims(paths, modes):
    """Claims for the given roles, canonical, deduplicated and sorted by identity."""
    from .storage import canonical_path
    claims = {}
    for role, mode in modes:
        path = canonical_path(paths[role])
        identity = lock_identity(path=path)
        prior = claims.get(identity)
        if prior is None or (prior.mode is AccessMode.READ and mode is AccessMode.WRITE):
            claims[identity] = ResourceClaim(kind=role, path=path, mode=mode, identity=identity)
    return tuple(claims[k] for k in sorted(claims, key=lambda i: i.encode("ascii")))


def _admit(scope, keystore, credential, paths, session):
    """Readonly admission through a borrowed ReadSession (aeid, Baser,
    passcode); refuses a store whose writable open would repair it (orphan
    habitat records, migrations) because a readonly Baser reload cannot
    write. Returns the readonly view."""
    from .identifiers import open_readonly_keystore
    view = open_readonly_keystore(scope, keystore, credential, session=session)
    if view.ks.path != paths["ks"] or view.db.path != paths["db"]:
        raise _Refused("STORE_PATH_CHANGED", resource_type="keystore")
    return view


def _close_readonly(session):
    from .storage import CloseFailed
    try:
        session.close()
    except CloseFailed:
        raise _Refused("READONLY_CLOSE_FAILED", cleanup="failed") from None


# ---------------------------------------------------------------------------
# escrow list
# ---------------------------------------------------------------------------

@dataclass(frozen=True, kw_only=True)
class EscrowListRequest(OperationRequest):
    """Readonly escrow inspection: every escrow, or the one ``escrow``."""
    operation: str = "operations.escrow_list"
    keystore: object
    escrow: str | None = None

    def __post_init__(self):
        super().__post_init__()
        _check_selector(self.keystore)
        if self.escrow is not None and self.escrow not in ESCROW_SELECTORS:
            raise ValueError("escrow must be one of the known escrow selectors")


def _text(value):
    return bytes(value).decode("utf-8") if isinstance(value, (bytes, bytearray, memoryview)) else value


def _event_rows(db, rows, unreadable):
    """Load each escrowed (prefix, digest) event; a missing body is counted."""
    from ...core.eventing import loadEvent
    events = []
    for pre, dig in rows:
        try:
            events.append(loadEvent(db, _text(pre), _text(dig)))
        except ValueError:
            unreadable[0] += 1
    return events


def _escrow_rows(selector, store, collection, shape, db, reger):
    """(items, unreadable count) of one escrow; raises on undecodable rows."""
    from ...kering import MissingEntryError
    unreadable = [0]
    if store == "reg":
        if reger is None:
            return [], 0
        sub = getattr(reger, collection)
    else:
        sub = getattr(db, collection)
    if shape == "ordinal":                              # OnIoDupSuber: ((pre,), on, dig)
        rows = [(keys[0], dig) for keys, _, dig in sub.getAllItemIter(keys=b"")]
        return _event_rows(db, rows, unreadable), unreadable[0]
    if shape == "keyed-event":                          # ((pre, said|snh), said)
        rows = [(keys[0], said) for keys, said in sub.getTopItemIter()]
        return _event_rows(db, rows, unreadable), unreadable[0]
    if shape == "credential":
        items = []
        for (said,), _ in sub.getTopItemIter():
            try:
                creder, *_ = reger.cloneCred(said)
            except (MissingEntryError, TypeError, ValueError):
                unreadable[0] += 1
                continue
            items.append(creder.sad)
        return items, unreadable[0]
    if shape == "tel-witness":
        return [dict(registry=regk, prefix=prefixer.qb64, sn=number.sn, digest=diger.qb64)
                for (regk, _), (prefixer, number, diger) in sub.getTopItemIter()], 0
    if shape == "group":
        return [dict(prefix=keys[0], sn=number.sn, digest=diger.qb64)
                for keys, (number, diger) in sub.getTopItemIter()], 0
    if shape == "serder":
        return [serder.sad for _, serder in sub.getTopItemIter()], 0
    if shape == "datetime":
        return [dict(said=keys[0], datetime=dater.dts) for keys, dater in sub.getTopItemIter()], 0
    if shape == "reply":
        return [dict(route=keys[0], said=diger.qb64) for keys, diger in sub.getTopItemIter()], 0
    return {"count": sub.cnt()}, 0                       # "count"


def escrow_list_operation(request, *, credential=None, lock_root=None):
    """Readonly escrow inspection under shared claims on the Keeper, Baser
    and registry directories. The registry is opened readonly only when it
    exists; an absent registry is reported and never created."""
    if not isinstance(request, EscrowListRequest):
        raise TypeError("request must be an EscrowListRequest")
    paths = store_paths(request.keystore)
    stage = "escrow-list"
    access = AccessProfile(claims=_claims(paths, (("ks", AccessMode.READ), ("db", AccessMode.READ),
                                                  ("reg", AccessMode.READ))), lock_root=lock_root)

    def body(scope):
        from ...kering import KeriError
        from ...vdr.eventing import Reger
        from .storage import ReadSession, StoreMissing, StoreUnsupported, cleanup_failed
        session = scope.own(ReadSession())
        view = _admit(scope, request.keystore, credential, paths, session)
        wanted = [row for row in ESCROWS if request.escrow in (None, row[0])]
        reger = None
        if any(row[1] == "reg" for row in wanted):
            try:
                reger = session.open(Reger, name=request.keystore.name, base=request.keystore.base, db=view.db)
            except StoreMissing:
                reger = None
            except StoreUnsupported as unsupported:
                raise _Refused("REGISTRY_UNREADABLE", cleanup="failed" if cleanup_failed(unsupported) else "unknown",
                               resource_type="state") from None
            if reger is not None and reger.path != paths["reg"]:
                raise _Refused("STORE_PATH_CHANGED", resource_type="state")
        escrows, unreadable = {}, {}
        for selector, store, collection, shape in wanted:
            try:
                items, missing = _escrow_rows(selector, store, collection, shape, view.db, reger)
            except (KeriError, ValueError, TypeError, KeyError):
                # an undecodable row is stored-state damage; nothing is repaired
                raise _Refused("STATE_INVALID", resource_type="state") from None
            escrows[selector] = items
            if missing:
                unreadable[selector] = missing
        warnings = tuple({"code": "ESCROW_ENTRY_UNREADABLE",
                          "message": f"{count} {selector} entries could not be loaded and are not listed"}
                         for selector, count in unreadable.items())
        value = {"escrows": escrows, "registry": "absent" if reger is None and any(r[1] == "reg" for r in wanted)
                 else "present" if reger is not None else "not-read", "unreadable": unreadable}
        return _success(value, stage=stage, warnings=warnings)

    return _operation(request, access, body, stage=stage)


# ---------------------------------------------------------------------------
# escrow clear (Baser only, human #2366 P3-D2=A)
# ---------------------------------------------------------------------------

@dataclass(frozen=True, kw_only=True)
class EscrowClearRequest(OperationRequest):
    """Clear the fixed Baser escrow collection set. ``approval`` is "plan",
    "yes" or "token" (compared against a fresh plan under the lease)."""
    operation: str = CLEAR_OPERATION
    keystore: object
    approval: str = "plan"
    token: object = None

    def __post_init__(self):
        super().__post_init__()
        _check_selector(self.keystore)
        _check_approval(self.approval, self.token)


def collection_state(db):
    """Per collection: (count of stored rows, sha256 of the exact stored
    key/value bytes in LMDB order). Readonly; works on any opened Baser."""
    state = {}
    with db.env.begin(write=False) as txn:
        for name in CLEAR_COLLECTIONS:
            sub = getattr(db, name)
            digest = hashlib.sha256(CLEAR_ANCHOR_DOMAIN + b"\x00" + name.encode("ascii"))
            count = 0
            cursor = txn.cursor(db=sub.sdb)
            for key, val in cursor.iternext(keys=True, values=True):
                count += 1
                for part in (key, val):
                    digest.update(len(part).to_bytes(8, "big"))
                    digest.update(part)
            state[name] = (count, digest.hexdigest())
    return state


def escrow_clear_plan(*, aeid, paths, state):
    """The PublicPlan of the Baser-only clear: one escrow anchor binding the
    exact stored rows of every collection, the collection set and counts."""
    from .planning import Anchor, Checks, PublicPlan, canonical_bytes, keystore_ref
    ref = keystore_ref(state="encrypted" if aeid else "unencrypted", aeid=aeid or None,
                       paths={role: paths[role] for role in ("ks", "db", "reg")})
    anchor_digest = hashlib.sha256(CLEAR_ANCHOR_DOMAIN + b"\x00" + canonical_bytes(
        {name: list(state[name]) for name in CLEAR_COLLECTIONS})).hexdigest()
    counts = {name: state[name][0] for name in CLEAR_COLLECTIONS}
    parameters = {"scope": "baser-only", "collections": list(CLEAR_COLLECTIONS), "counts": counts,
                  "total": sum(counts.values()), "registry": "not-read",
                  "risk": TEL_PENDING_RISK["code"]}
    return PublicPlan(operation=CLEAR_OPERATION, keystore_ref=ref, targets=(),
                      anchors=(Anchor("baser-escrows", None, None, None, anchor_digest, True),),
                      parameters=MappingProxyType(parameters), planned_effects=("read", "local-write"),
                      checks=Checks(performed=("keystore-admitted", "escrow-collections-read"),
                                    deferred=("recheck-under-lease",)))


def escrow_clear_operation(request, *, credential=None, lock_root=None):
    """Plan, or check-then-clear, under ONE exclusive lease on the Keeper and
    Baser directories (the registry is not claimed: it is not touched):

    1. readonly admission (a store a writable open would repair is refused);
    2. the fresh plan; "plan" returns it; a token is compared against it
       (stale 5, nothing opened writable);
    3. the readonly phase closes;
    4. a Baser-only writable open on the same path (no Keeper write, Habery,
       Signator or Configer); the stored rows are rechecked against the plan;
    5. each collection is trimmed in clearEscrows order. A failure part way
       reports local changed with the collections already cleared; nothing
       is rolled back or retried."""
    if not isinstance(request, EscrowClearRequest):
        raise TypeError("request must be an EscrowClearRequest")
    paths = store_paths(request.keystore)
    stage = "escrow-clear"
    access = AccessProfile(claims=_claims(paths, (("ks", AccessMode.WRITE), ("db", AccessMode.WRITE))),
                           lock_root=lock_root)

    def body(scope):
        from .planning import confirmation_token, token_matches
        from .storage import ReadSession
        session = scope.own(ReadSession())
        view = _admit(scope, request.keystore, credential, paths, session)
        aeid = view.ks.gbls.get("aeid")
        try:
            state = collection_state(view.db)
        except Exception:  # noqa: BLE001 - an unreadable collection is invalid state, never library text
            raise _Refused("STATE_INVALID", resource_type="state") from None
        plan = escrow_clear_plan(aeid=aeid, paths=paths, state=state)
        view = None
        if request.approval == "token" and not token_matches(confirmation_token(plan), request.token):
            raise _Refused("STALE_CONFIRMATION", argument="--confirm-token", resource_type="state")
        if request.approval == "plan":
            return _success(plan.to_dict(), stage=stage, warnings=(TEL_PENDING_RISK,))
        _close_readonly(session)
        return _clear(scope, state)

    def _clear(scope, state):
        from ...db.basing import Baser
        store = Baser(name=request.keystore.name, base=request.keystore.base, temp=False, reopen=False)
        store.path = paths["db"]
        scope.own(store)                     # owned before it can open (ADR-005 §4)
        if not os.path.isfile(os.path.join(paths["db"], "data.mdb")):
            raise _Refused("KEYSTORE_INCOMPLETE", resource_type="keystore")
        store.reopen(readonly=False, reuse=True)
        if store.path != paths["db"] or getattr(store, "readonly", False):
            raise _Refused("STORE_PATH_CHANGED", local="unknown", resource_type="keystore")
        if collection_state(store) != state:
            raise _Refused("STALE_CONFIRMATION", local="unknown", resource_type="state")
        cleared = []
        for name in CLEAR_COLLECTIONS:
            try:
                getattr(store, name).trim()
            except Exception:  # noqa: BLE001 - report the observed partial effect, never library text
                done = ", ".join(c for c, _ in cleared) or "none"
                raise _Refused("ESCROW_CLEAR_INCOMPLETE", local="changed" if cleared else "unknown",
                               warnings=(TEL_PENDING_RISK,
                                         {"code": "ESCROW_CLEAR_PARTIAL",
                                          "message": f"cleared before the failure: {done}; failed at: {name}; "
                                                     f"the remaining collections were not cleared"}),
                               resource_type="state") from None
            cleared.append((name, state[name][0]))
        value = {"scope": "baser-only", "cleared": [{"collection": c, "count": n} for c, n in cleared],
                 "total": sum(n for _, n in cleared), "registry": "not-read"}
        return _success(value, stage=stage, local="changed", warnings=(TEL_PENDING_RISK,))

    return _operation(request, access, body, stage=stage)


# ---------------------------------------------------------------------------
# notices
# ---------------------------------------------------------------------------

def notice_verifier(db):
    """The signator's current verifier from accepted readonly key state
    (Signator.verify's verfers[0], habbing.py:944), or None when the marker
    or its state is absent. Never constructs a Signator or Hab."""
    from .identifiers import current_kever
    spre = db.hbys.get(keys=SIGNER_MARKER)
    if spre is None:
        return None
    kever = current_kever(db, spre)
    if kever is None or not kever.verfers:
        return None
    return kever.verfers[0]


def verified(verfer, note, cig):
    """True only for a complete note and signature that verify."""
    if verfer is None or note is None or cig is None:
        return False
    try:
        return bool(verfer.verify(cig.raw, note.raw))
    except Exception:  # noqa: BLE001 - an unverifiable signature is not verified
        return False


def _projection(note, *, verbose):
    item = {"rid": note.rid, "datetime": note.datetime, "read": bool(note.read),
            "route": note.attrs.get("r") if isinstance(note.attrs, dict) else None}
    if verbose:
        item["attrs"] = note.attrs
    return item


@dataclass(frozen=True, kw_only=True)
class NoticeListRequest(OperationRequest):
    """Keystore-wide notice inspection (alias is not a filter at the pin)."""
    operation: str = "operations.notice_list"
    keystore: object
    verbose: bool = False

    def __post_init__(self):
        super().__post_init__()
        _check_selector(self.keystore)
        if not isinstance(self.verbose, bool):
            raise TypeError("verbose must be a bool")


def _open_noter(session, keystore, paths):
    """The readonly Noter, or None when the notice store does not exist
    (it is never created)."""
    from ...app.notifying import Noter
    from .storage import StoreMissing, StoreUnsupported, cleanup_failed
    try:
        noter = session.open(Noter, name=keystore.name, base=keystore.base)
    except StoreMissing:
        return None
    except StoreUnsupported as unsupported:
        raise _Refused("NOTICES_UNREADABLE", cleanup="failed" if cleanup_failed(unsupported) else "unknown",
                       resource_type="state") from None
    if noter.path != paths["not"]:
        raise _Refused("STORE_PATH_CHANGED", resource_type="state")
    return noter


def _all_rids(noter):
    return [note.rid for note, _ in noter.getNotes(start=0, end=-1)]


def notice_list_operation(request, *, credential=None, lock_root=None):
    """Readonly notice inspection under shared claims on the Keeper, Baser
    and notice store. Verified notices are listed; a notice that does not
    verify is reported by record id only, without its body."""
    if not isinstance(request, NoticeListRequest):
        raise TypeError("request must be a NoticeListRequest")
    paths = store_paths(request.keystore)
    stage = "notice-list"
    access = AccessProfile(claims=_claims(paths, (("ks", AccessMode.READ), ("db", AccessMode.READ),
                                                  ("not", AccessMode.READ))), lock_root=lock_root)

    def body(scope):
        from .storage import ReadSession
        session = scope.own(ReadSession())
        view = _admit(scope, request.keystore, credential, paths, session)
        noter = _open_noter(session, request.keystore, paths)
        notes, unverified = [], []
        if noter is not None:
            try:
                verfer = notice_verifier(view.db)
                for note, cig in noter.getNotes(start=0, end=-1):
                    if verified(verfer, note, cig):
                        notes.append(_projection(note, verbose=request.verbose))
                    else:
                        unverified.append(note.rid)
            except _Refused:
                raise
            except Exception:  # noqa: BLE001 - an undecodable notice row is invalid state
                raise _Refused("STATE_INVALID", resource_type="state") from None
        warnings = ()
        if unverified:
            warnings = ({"code": "NOTICE_UNVERIFIED",
                         "message": f"{len(unverified)} stored notices did not verify and are listed by record id "
                                    f"only"},)
        value = {"notices": notes, "unverified": unverified, "store": "present" if noter is not None else "absent"}
        return _success(value, stage=stage, warnings=warnings)

    return _operation(request, access, body, stage=stage)


@dataclass(frozen=True, kw_only=True)
class NoticeChangeRequest(OperationRequest):
    """Remove or mark-as-read a frozen selection: one ``rid``, or every
    stored notice (``all``). ``config`` (mark only) is the frozen W-34
    configuration snapshot of the keystore's own Configer."""
    operation: str = NOTICE_OPERATION
    keystore: object
    action: str
    rid: str | None = None
    all: bool = False
    approval: str = "plan"
    token: object = None
    config: object = None

    def __post_init__(self):
        super().__post_init__()
        _check_selector(self.keystore)
        if self.action not in NOTICE_ACTIONS:
            raise ValueError("action must be remove or mark")
        if not isinstance(self.all, bool):
            raise TypeError("all must be a bool")
        if self.all == (self.rid is not None):
            raise ValueError("exactly one of rid or all selects the notices")
        if self.rid is not None and (not isinstance(self.rid, str) or not self.rid):
            raise ValueError("rid must be a nonempty string")
        _check_approval(self.approval, self.token)
        if self.action == "mark":
            from .lifecycle import ConfigSnapshot
            if not isinstance(self.config, ConfigSnapshot):
                raise TypeError("mark needs the frozen configuration snapshot")
        elif self.config is not None:
            raise ValueError("remove takes no configuration")


def _note_state(note, cig):
    """The public state a notice plan binds (P3-T2-ops criterion 6, H10):
    record id, datetime, read flag and stored signature. The note body is
    never hashed into the plan; the stored signature is the public
    commitment over it, and ``verified`` checks that signature against the
    current body again before any change, so a changed body fails closed."""
    return {"rid": note.rid, "datetime": note.datetime, "read": bool(note.read), "signature": cig.qb64}


def consistent(noter, rid, res):
    """The stored notice is whole and self-consistent (architect #2441): the
    record id, its index datetime and the note body agree, and a signature
    is present. Uses the public Noter subdbs only."""
    if res is None:
        return False
    note, cig = res
    if note is None or cig is None or note.rid != rid:
        return False
    dt = noter.nidx.get(keys=(rid,))
    return dt is not None and _text(dt) == note.datetime


def notice_plan(request, *, aeid, paths, states):
    """The PublicPlan of a notice change: the selection and one anchor over
    the exact public state (record id, datetime, read flag and stored
    signature) of every selected notice; no notice body is hashed."""
    from .planning import Anchor, Checks, PublicPlan, canonical_bytes, keystore_ref
    ref = keystore_ref(state="encrypted" if aeid else "unencrypted", aeid=aeid or None,
                       paths={role: paths[role] for role in ("ks", "db", "reg")})
    digest = hashlib.sha256(NOTICE_ANCHOR_DOMAIN + b"\x00" + canonical_bytes(
        {"store": paths["not"], "notices": states})).hexdigest()
    parameters = {"action": request.action, "selection": "all" if request.all else "rid",
                  "rids": [s["rid"] for s in states], "count": len(states)}
    if request.action == "mark":
        parameters["already_read"] = [s["rid"] for s in states if s["read"]]
        parameters["configuration"] = request.config.projection()
    performed = ["keystore-admitted", "notices-read", "notices-verified"]
    if request.action == "mark":
        performed.append("signator-valid")
    return PublicPlan(operation=NOTICE_OPERATION, keystore_ref=ref, targets=(),
                      anchors=(Anchor("notices", None, None, None, digest, bool(states)),),
                      parameters=MappingProxyType(parameters), planned_effects=("read", "local-write"),
                      checks=Checks(performed=tuple(performed), deferred=("recheck-under-lease",)))


def _select(noter, verfer, request):
    """The verified frozen states of the selection; a missing rid is
    NOTICE_NOT_FOUND and any notice that does not verify is NOTICE_INVALID,
    before anything is changed (an invalid notice is never mutated)."""
    rids = [request.rid] if request.rid is not None else (_all_rids(noter) if noter is not None else [])
    states = []
    for rid in rids:
        res = noter.get(rid) if noter is not None else None
        if res is None:
            raise _Refused("NOTICE_NOT_FOUND", argument="--rid", resource_type="state")
        note, cig = res
        if not consistent(noter, rid, res) or not verified(verfer, note, cig):
            raise _Refused("NOTICE_INVALID", argument="--rid" if request.rid is not None else "--all",
                           resource_type="signature")
        states.append(_note_state(note, cig))
    return states


def notice_change_access(request, paths, lock_root):
    if request.action == "remove":
        modes = (("ks", AccessMode.READ), ("db", AccessMode.READ), ("not", AccessMode.WRITE))
        return AccessProfile(claims=_claims(paths, modes), lock_root=lock_root)
    from .lifecycle import lifecycle_claims
    claims = lifecycle_claims(paths, request.config.selection.physical_path)
    extra = _claims(paths, (("not", AccessMode.WRITE),))
    merged = {c.identity: c for c in claims + extra}
    return AccessProfile(claims=tuple(merged[k] for k in sorted(merged, key=lambda i: i.encode("ascii"))),
                         lock_root=lock_root)


def notice_change_operation(request, *, credential=None, lock_root=None):
    """Plan, or verify-then-change, under ONE exclusive lease (remove: the
    notice store; mark: the Keeper, Baser, Configer file and notice store):

    1. readonly admission; the selection is frozen (--all is every stored
       notice, not the 0..24 page) and every selected notice must load
       complete and verify against the signator's accepted key state;
    2. the fresh plan; "plan" returns it; a token is compared against it;
    3. the readonly phase closes;
    4. remove: an independently owned Noter alone reopens writable; each
       selected notice is reloaded, compared with its frozen state and
       verified again, then removed with the public Noter.rem.
       mark: the W-29 custody (owned Keeper/Baser/Configer, Habery over the
       closed stores, one public setup); each notice is reloaded, compared
       and verified again, then marked with the public Notifier.mar, whose
       False is honoured.
    A failure part way reports local changed with what was already done;
    nothing is rolled back or retried."""
    if not isinstance(request, NoticeChangeRequest):
        raise TypeError("request must be a NoticeChangeRequest")
    paths = store_paths(request.keystore)
    stage = "notice-" + request.action

    def body(scope):
        from .planning import confirmation_token, token_matches
        from .storage import ReadSession
        session = scope.own(ReadSession())
        view = _admit(scope, request.keystore, credential, paths, session)
        aeid = view.ks.gbls.get("aeid")
        if request.action == "mark":
            _mark_admissible(view.ks, view.db)
            try:
                reasons = mark_not_local(request, view.db)
            except Exception:  # noqa: BLE001 - damaged queue rows or configuration are invalid state
                raise _Refused("STATE_INVALID", resource_type="state") from None
            if reasons:
                raise _Refused("MODE_NOT_LOCAL", reasons=",".join(reasons))
        noter = _open_noter(session, request.keystore, paths)
        try:
            verfer = notice_verifier(view.db)
            states = _select(noter, verfer, request)
        except _Refused:
            raise
        except Exception:  # noqa: BLE001 - an undecodable notice row is invalid state
            raise _Refused("STATE_INVALID", resource_type="state") from None
        plan = notice_plan(request, aeid=aeid, paths=paths, states=states)
        view = None
        if request.approval == "token" and not token_matches(confirmation_token(plan), request.token):
            raise _Refused("STALE_CONFIRMATION", argument="--confirm-token", resource_type="state")
        if request.approval == "plan":
            return _success(plan.to_dict(), stage=stage)
        _close_readonly(session)
        if request.action == "remove":
            return _remove(scope, states, verfer)
        return _mark(scope, states)

    def _writable_noter(scope):
        from ...app.notifying import Noter
        store = Noter(name=request.keystore.name, base=request.keystore.base, temp=False, reopen=False)
        store.path = paths["not"]
        scope.own(store)                     # owned before it can open (ADR-005 §4)
        if not os.path.isfile(os.path.join(paths["not"], "data.mdb")):
            raise _Refused("STALE_CONFIRMATION", local="unknown", resource_type="state")
        store.reopen(readonly=False, reuse=True)
        if store.path != paths["not"] or getattr(store, "readonly", False):
            raise _Refused("STORE_PATH_CHANGED", local="unknown", resource_type="state")
        return store

    def _recheck(noter, state, verfer, done):
        res = noter.get(state["rid"])
        if (not consistent(noter, state["rid"], res) or not verified(verfer, res[0], res[1])
                or _note_state(*res) != state):
            raise _Refused("STALE_CONFIRMATION", local="changed" if done else "unknown",
                           warnings=_partial(done), resource_type="state")
        return res

    def _partial(done):
        if not done:
            return ()
        verb = "removed" if request.action == "remove" else "marked as read"
        return ({"code": "NOTICE_CHANGE_PARTIAL",
                 "message": f"{len(done)} notices were {verb} before the failure: {', '.join(done)}"},)

    def _remove(scope, states, verfer):
        if not states:
            return _success({"action": "remove", "removed": [], "count": 0}, stage=stage)
        noter = _writable_noter(scope)
        done = []
        for state in states:
            _recheck(noter, state, verfer, done)
            try:
                removed = noter.rem(state["rid"])
            except Exception:  # noqa: BLE001 - Noter.rem is three separate deletes: report, never retry
                removed = False
            if not removed:
                # its nidx/ncigs deletes precede notes.rem (architect #2441): this notice may be partly removed
                raise _Refused("NOTICE_CHANGE_INCOMPLETE", local="changed" if done else "unknown",
                               warnings=_partial(done), resource_type="state")
            done.append(state["rid"])
        return _success({"action": "remove", "removed": done, "count": len(done)}, stage=stage, local="changed")

    def _mark(scope, states):
        from ...app.notifying import Notifier
        from ...kering import AuthError
        from . import lifecycle
        unread = [s for s in states if not s["read"]]
        already = [s["rid"] for s in states if s["read"]]
        if not unread:
            return _success({"action": "mark", "marked": [], "already_read": already, "count": 0}, stage=stage)
        lifecycle.revalidate_config(request.config, budget=scope.budget)
        sel = request.keystore
        try:
            from ...kering import Version
            hby = lifecycle.open_owned_stores(scope, name=sel.name, base=sel.base, paths=paths,
                                              config=request.config, version=Version)   # legacy setupHby default
            _mark_admissible(hby.ks, hby.db)
            bran = credential.reveal().replace("-", "") if credential is not None else None
            try:
                hby.setup(bran=bran, free=True, temp=False)
            finally:
                bran = None
        except lifecycle.ConfigRefused as refused:
            raise _Refused("STALE_CONFIRMATION" if refused.code == "STALE_CONFIRMATION" else "STATE_INVALID",
                           local="unknown", resource_type="file") from None
        except _Refused as refused:
            if refused.local == "unchanged":
                refused.local = "unknown"
            raise
        except AuthError:
            raise _Refused("KEYSTORE_AUTH_FAILED", local="unknown", resource_type="keystore") from None
        if not hby.inited:
            raise _Refused("STATE_INVALID", local="unknown", resource_type="keystore")
        noter = _writable_noter(scope)
        notifier = Notifier(hby=hby, noter=noter)
        verfer = notice_verifier(hby.db)
        done = []
        for state in unread:
            _recheck(noter, state, verfer, done)
            try:
                marked = notifier.mar(state["rid"])
            except Exception:  # noqa: BLE001 - mar re-signs and rewrites three rows: report, never retry
                marked = False
            if not marked:
                raise _Refused("NOTICE_CHANGE_INCOMPLETE", local="changed" if done else "unknown",
                               warnings=_partial(done), resource_type="state")
            done.append(state["rid"])
        return _success({"action": "mark", "marked": done, "already_read": already, "count": len(done)},
                        stage=stage, local="changed")

    return _operation(request, notice_change_access(request, paths, lock_root), body, stage=stage)


def mark_not_local(request, db):
    """Reasons the public Habery setup that mark needs would reach work this
    operation does not declare (W-29 T4): configuration OOBIs or pending
    OOBI queues. The adapter delegates (human) or refuses (machine)."""
    reasons = []
    global_urls, _ = request.config.effects()
    if global_urls:
        reasons.append("configuration-oobis")
    if (next(iter(db.oobis.getTopItemIter()), None) is not None
            or next(iter(db.woobi.getTopItemIter()), None) is not None):
        reasons.append("pending-oobis")
    return tuple(reasons)


def _mark_admissible(ks, db):
    """Before any writable setup for mark: the manager globals and an
    existing usable signator must be present, so the public Habery setup
    neither creates nor repairs them (W-29 T1/T3 checks, consumed)."""
    from . import lifecycle
    try:
        lifecycle._check_globals(ks)
        lifecycle._check_signator(ks, db)
    except lifecycle._Refused as refused:
        raise _Refused("SIGNATOR_INVALID" if refused.code == "SIGNATOR_INVALID" else
                       "KEYSTORE_INCOMPLETE" if refused.code == "KEYSTORE_INCOMPLETE" else "STATE_INVALID",
                       resource_type="keystore") from None
