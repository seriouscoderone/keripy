# -*- encoding: utf-8 -*-
"""
keri.cli.services.contacts module

W-46 (W-22/P3-T2-ops Part B): typed contact operations over the public
Organizer stores of one keystore (Baser ``cons``, ``ccigs``, ``cfld``).

* ``contact_get_operation``: readonly; one contact selected by AID or by an
  exact, case-sensitive alias. Its signed record must verify against the
  signator's accepted key state (the readonly verifier of W-42; no Signator
  is constructed). The public challenge and well-known augmentation of the
  legacy command is kept.
* ``contact_list_operation``: readonly; every contact the field index
  (``cfld``) discovers, projected from its verified signed record with the
  authoritative AID from the index key (architect #2561). A missing or
  invalid record is listed by AID only with ``verified`` false.
* ``contact_find_operation``: readonly; the legacy case-insensitive
  ``.*value.*`` match, rechecked against the signed field value; a
  discovered match whose record does not verify is listed by AID only.
* ``contact_change_operation``: ``delete``, ``rename`` or ``replace`` of a
  frozen selection (the authoritative AID and its stored signature), planned
  readonly, approved, rechecked and changed under one exclusive lease.
  ``delete`` is Baser-only (``Organizer.rem`` signs nothing); ``rename`` and
  ``replace`` sign, so they use the accepted W-29 custody (owned stores and
  one public Habery setup) exactly as notice marking does.

Previews bind only public selection state: the AID, the stored contact
signature (the public commitment over the private record), the action and
the supplied new alias. Contact field values are never hashed into a plan.

Services never parse flags, resolve environment or configuration, prompt,
render or exit; they import only the standard library, hio, lmdb and keri.
"""
import hashlib
import json
import os
import re
from dataclasses import dataclass
from types import MappingProxyType

from . import operations as _ops
from .operations import _Refused, _check_approval, _check_selector, _claims
from .types import AccessMode, AccessProfile, Observation, Operation, OperationRequest, ServiceFailure, ServiceOutcome

FAILURE_KINDS = MappingProxyType({
    **_ops.FAILURE_KINDS,
    "CONTACT_NOT_FOUND": "missing_resource",
    "CONTACT_ALIAS_AMBIGUOUS": "invalid_input",
    "CONTACT_INVALID": "verification",
    "CONTACT_CHANGE_INCOMPLETE": "internal",
    "CONTACTS_UNREADABLE": "invalid_state",
    "AID_NOT_FOUND": "missing_resource",
    "PATTERN_INVALID": "invalid_input",
    "CHALLENGE_UNREADABLE": "invalid_state",
})

CONTACT_ACTIONS = ("delete", "rename", "replace")
CHANGE_OPERATION = "contacts.change"
CONTACT_ANCHOR_DOMAIN = b"kli-contact-selection-v1"

UNVERIFIED_WARNING = "CONTACT_UNVERIFIED"
IMAGE_KEPT = {"code": "CONTACT_IMAGE_KEPT",
              "message": "the contact's stored image is not removed with the contact"}
REPLACED_UNVERIFIED = {"code": "CONTACT_REPLACED_UNVERIFIED",
                       "message": "the replaced contact record did not verify; it is discarded, not repaired"}


def _observation(stage, *, local="unchanged", cleanup="unknown"):
    return Observation(local=local, network="not-started", cleanup=cleanup, stage=stage, aid=None, sn=None,
                       said=None)


def failure(code, *, stage, local="unchanged", cleanup="unknown", kind=None, warnings=(), **details):
    return ServiceOutcome(value=None,
                          failure=ServiceFailure(kind=kind or FAILURE_KINDS[code], code=code, public_details=details),
                          observation=_observation(stage, local=local, cleanup=cleanup),
                          public_warnings=tuple(warnings))


def _success(value, *, stage, local="unchanged", warnings=()):
    return ServiceOutcome(value=value, failure=None, observation=_observation(stage, local=local),
                          public_warnings=tuple(warnings))


def _operation(request, access, body, *, stage):
    """One doer runs ``body(scope)`` once; typed refusals become failures,
    anything else escapes to the runner (INTERNAL_ERROR, local unknown)."""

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

    return Operation(request=request, access=access, factory=factory, finish=lambda scope: None, planner=None)


def store_paths(selector):
    """The frozen canonical role paths (ks, db, reg) of one keystore; creates nothing."""
    paths = _ops.store_paths(selector)
    return MappingProxyType({role: paths[role] for role in ("ks", "db", "reg")})


def _text(value):
    return bytes(value).decode("utf-8") if isinstance(value, (bytes, bytearray, memoryview)) else value


def _check_name(value, label):
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} must be a nonempty string")


def _read_access(paths, lock_root):
    return AccessProfile(claims=_claims(paths, (("ks", AccessMode.READ), ("db", AccessMode.READ))),
                         lock_root=lock_root)


# ---------------------------------------------------------------------------
# readonly contact records
# ---------------------------------------------------------------------------

def _record(db, pre):
    """(raw text, cigar) of the stored signed contact record, either None."""
    raw = db.cons.get(keys=(pre,))
    cigar = db.ccigs.get(keys=(pre,))
    return (_text(raw) if raw is not None else None), cigar


def _verifies(verfer, raw, cigar):
    """Organizer.get's check (signator verfers[0] over the stored bytes),
    made with the readonly verifier; incomplete records do not verify."""
    if verfer is None or raw is None or cigar is None:
        return False
    try:
        return bool(verfer.verify(cigar.raw, raw.encode("utf-8")))
    except Exception:  # noqa: BLE001 - an unverifiable signature is not verified
        return False


def _contact(pre, raw):
    """The legacy contact projection of a verified record (Organizer.get),
    or None for a stored JSON null; any other non-object is invalid."""
    data = json.loads(raw)
    if data is None:
        return None
    if not isinstance(data, dict):
        raise ValueError("contact record is not an object")
    data["id"] = pre
    return data


def discovered(db):
    """The field index (``cfld``) as discovery only: {AID: {field: value}}
    in index order. The AID is the index key, never a projected ``id``."""
    rows = {}
    for (pre, field), val in db.cfld.getTopItemIter():
        rows.setdefault(pre, {})[field] = _text(val)
    return rows


def signed(db, verfer, pre):
    """The verified signed projection of one contact (Organizer.get, with
    ``id`` set to the authoritative AID last), or None when the record is
    missing, does not verify, or is a stored JSON null."""
    raw, cigar = _record(db, pre)
    if not _verifies(verfer, raw, cigar):
        return None
    return _contact(pre, raw)


def _alias_matches(db, verfer, alias, argument):
    """Organizer.findExact, rechecked against the signed record: every
    discovered contact whose verified ``alias`` equals ``alias`` exactly
    (case-sensitive). A contact whose index claims the alias but whose
    record does not verify is refused, never silently skipped."""
    pres = []
    for pre, fields in discovered(db).items():
        data = signed(db, verfer, pre)
        if data is None:
            if fields.get("alias") == alias:
                raise _Refused("CONTACT_INVALID", argument=argument, resource_type="signature")
            continue
        if data.get("alias") == alias:
            pres.append(pre)
    return pres


def _select(db, verfer, *, aid=None, alias=None, argument):
    """Resolve the one selected contact: (pre, raw, cigar, data); a contact
    whose signed record does not verify is refused before any use."""
    if aid is not None:
        pre = aid
    else:
        pres = _alias_matches(db, verfer, alias, argument)
        if not pres:
            raise _Refused("CONTACT_NOT_FOUND", argument=argument, resource_type="alias")
        if len(pres) > 1:
            raise _Refused("CONTACT_ALIAS_AMBIGUOUS", argument=argument, resource_type="alias")
        pre = pres[0]
    raw, cigar = _record(db, pre)
    if raw is None:
        raise _Refused("CONTACT_NOT_FOUND", argument=argument,
                       resource_type="aid" if aid is not None else "alias")
    if not _verifies(verfer, raw, cigar):
        raise _Refused("CONTACT_INVALID", argument=argument, resource_type="signature")
    data = _contact(pre, raw)
    if data is None:
        raise _Refused("CONTACT_NOT_FOUND", argument=argument,
                       resource_type="aid" if aid is not None else "alias")
    return pre, raw, cigar, data


def augmentation(db, pre):
    """The legacy public augmentation of one contact: challenges accepted
    and received (chas ∩ reps) with the exn's ``dt`` and ``words``, and the
    well-known authentications (``url``, ``dt``), through the public
    SerderSuber/IoSetKomer reads only (the private ``_tokey`` raw-JSON
    fallback is gone; advisor #2564: it was unreachable). A challenge exn
    that is missing or does not deserialize makes the result incomplete, so
    it is a typed damaged-state failure naming only the SAID (architect
    #2562); its words and the library error are never shown."""
    accepted = {d.qb64 for d in db.chas.get(keys=(pre,))}
    received = {d.qb64 for d in db.reps.get(keys=(pre,))}
    challenges, unreadable = [], []
    for said in sorted(accepted & received):
        try:
            exn = db.exns.get(keys=(said,))
            item = dict(dt=exn.ked["dt"], words=exn.ked["a"]["words"])
        except Exception:  # noqa: BLE001 - missing (None) or undecodable exn
            unreadable.append(said)
            continue
        challenges.append(item)
    if unreadable:
        raise _Refused("CHALLENGE_UNREADABLE", resource_type="state",
                       warnings=({"code": "CHALLENGE_UNREADABLE",
                                  "message": "challenge exchange(s) that could not be read: " + ", ".join(unreadable)},))
    challenges.sort(key=lambda c: (str(c["dt"]), json.dumps(c["words"], sort_keys=True)))
    wellknowns = [dict(url=w.url, dt=w.dt) for w in db.wkas.get(keys=(pre,))]
    return challenges, wellknowns


def _unverified_warning(aids):
    return {"code": UNVERIFIED_WARNING,
            "message": f"{len(aids)} contact(s) have no verifiable signed record and are listed by AID only"}


# ---------------------------------------------------------------------------
# get / list / find
# ---------------------------------------------------------------------------

@dataclass(frozen=True, kw_only=True)
class ContactGetRequest(OperationRequest):
    """One contact, selected by ``aid`` or by exact ``alias``."""
    operation: str = "contacts.get"
    keystore: object
    aid: str | None = None
    alias: str | None = None

    def __post_init__(self):
        super().__post_init__()
        _check_selector(self.keystore)
        if (self.aid is None) == (self.alias is None):
            raise ValueError("exactly one of aid or alias selects the contact")
        _check_name(self.aid if self.aid is not None else self.alias, "the selector")


@dataclass(frozen=True, kw_only=True)
class ContactListRequest(OperationRequest):
    operation: str = "contacts.list"
    keystore: object

    def __post_init__(self):
        super().__post_init__()
        _check_selector(self.keystore)


@dataclass(frozen=True, kw_only=True)
class ContactFindRequest(OperationRequest):
    """The legacy ``.*value.*`` case-insensitive match over ``field``."""
    operation: str = "contacts.find"
    keystore: object
    field: str = "alias"
    value: str

    def __post_init__(self):
        super().__post_init__()
        _check_selector(self.keystore)
        _check_name(self.field, "field")
        if not isinstance(self.value, str):
            raise TypeError("value must be a string")


def _readonly(scope, request, credential, paths):
    from .storage import ReadSession
    session = scope.own(ReadSession())
    view = _ops._admit(scope, request.keystore, credential, paths, session)
    return session, view


def contact_get_operation(request, *, credential=None, lock_root=None):
    if not isinstance(request, ContactGetRequest):
        raise TypeError("request must be a ContactGetRequest")
    paths = store_paths(request.keystore)
    stage = "contact-get"

    def body(scope):
        _, view = _readonly(scope, request, credential, paths)
        db = view.db
        try:
            verfer = _ops.notice_verifier(db)
            pre, _, _, data = _select(db, verfer, aid=request.aid, alias=request.alias,
                                      argument="--aid" if request.aid is not None else "--alias")
            challenges, wellknowns = augmentation(db, pre)
        except _Refused:
            raise
        except Exception:  # noqa: BLE001 - undecodable contact rows are invalid state
            raise _Refused("CONTACTS_UNREADABLE", resource_type="state") from None
        data["challenges"] = challenges
        data["wellKnowns"] = wellknowns
        return _success({"contact": data}, stage=stage)

    return _operation(request, _read_access(paths, lock_root), body, stage=stage)


def contact_list_operation(request, *, credential=None, lock_root=None):
    """Every discovered contact (architect #2561): its verified signed
    projection with the public augmentation and ``verified`` true, or, for a
    missing or invalid record, the AID alone with ``verified`` false. Index
    values are never presented, and nothing index-derived is called verified."""
    if not isinstance(request, ContactListRequest):
        raise TypeError("request must be a ContactListRequest")
    paths = store_paths(request.keystore)
    stage = "contact-list"

    def body(scope):
        _, view = _readonly(scope, request, credential, paths)
        db = view.db
        try:
            verfer = _ops.notice_verifier(db)
            contacts, unverified = [], []
            for pre in discovered(db):
                data = signed(db, verfer, pre)
                if data is None:
                    unverified.append(pre)
                    contacts.append({"id": pre, "verified": False})
                    continue
                data["challenges"], data["wellKnowns"] = augmentation(db, pre)
                data["verified"] = True
                contacts.append(data)
        except _Refused:
            raise
        except Exception:  # noqa: BLE001 - undecodable contact rows are invalid state
            raise _Refused("CONTACTS_UNREADABLE", resource_type="state") from None
        return _success({"contacts": contacts}, stage=stage,
                        warnings=(_unverified_warning(unverified),) if unverified else ())

    return _operation(request, _read_access(paths, lock_root), body, stage=stage)


def contact_find_operation(request, *, credential=None, lock_root=None):
    """Organizer.find with the readonly verifier: the index discovers the
    contacts that have ``field``; the match is decided on the verified
    signed value (architect #2561). A contact whose index value matches but
    whose record does not verify is listed by AID only, never crashed on."""
    if not isinstance(request, ContactFindRequest):
        raise TypeError("request must be a ContactFindRequest")
    paths = store_paths(request.keystore)
    stage = "contact-find"

    def body(scope):
        try:
            prog = re.compile(f".*{request.value}.*", re.I)
        except (re.error, RecursionError, OverflowError):
            raise _Refused("PATTERN_INVALID", argument="--value") from None
        _, view = _readonly(scope, request, credential, paths)
        db = view.db
        try:
            verfer = _ops.notice_verifier(db)
            contacts, unverified = [], []
            for pre, fields in discovered(db).items():
                if request.field not in fields:
                    continue
                data = signed(db, verfer, pre)
                if data is None:
                    if prog.match(fields[request.field]):
                        unverified.append(pre)
                        contacts.append({"id": pre, "verified": False})
                    continue
                value = data.get(request.field)
                if isinstance(value, str) and prog.match(value):
                    data["verified"] = True
                    contacts.append(data)
        except _Refused:
            raise
        except Exception:  # noqa: BLE001 - undecodable contact rows are invalid state
            raise _Refused("CONTACTS_UNREADABLE", resource_type="state") from None
        return _success({"contacts": contacts}, stage=stage,
                        warnings=(_unverified_warning(unverified),) if unverified else ())

    return _operation(request, _read_access(paths, lock_root), body, stage=stage)


# ---------------------------------------------------------------------------
# delete / rename / replace
# ---------------------------------------------------------------------------

@dataclass(frozen=True, kw_only=True)
class ContactChangeRequest(OperationRequest):
    """A frozen contact change. ``delete`` and ``rename`` select an existing
    contact by ``aid`` or exact ``alias``; ``replace`` names the identifier
    ``aid`` (which must have accepted key state) and need not be a contact
    yet. ``rename`` and ``replace`` set ``new_alias`` and need the frozen
    configuration snapshot (they sign through a set-up Habery)."""
    operation: str = CHANGE_OPERATION
    keystore: object
    action: str
    aid: str | None = None
    alias: str | None = None
    new_alias: str | None = None
    approval: str = "plan"
    token: str | None = None
    config: object = None

    def __post_init__(self):
        super().__post_init__()
        _check_selector(self.keystore)
        if self.action not in CONTACT_ACTIONS:
            raise ValueError("action must be delete, rename or replace")
        if self.action == "replace":
            if self.aid is None or self.alias is not None:
                raise ValueError("replace names exactly one identifier prefix")
        elif (self.aid is None) == (self.alias is None):
            raise ValueError("exactly one of aid or alias selects the contact")
        _check_name(self.aid if self.aid is not None else self.alias, "the selector")
        if self.action == "delete":
            if self.new_alias is not None or self.config is not None:
                raise ValueError("delete takes no new alias or configuration")
        else:
            _check_name(self.new_alias, "new_alias")
            from .lifecycle import ConfigSnapshot
            if not isinstance(self.config, ConfigSnapshot):
                raise TypeError(f"{self.action} needs the frozen configuration snapshot")
        _check_approval(self.approval, self.token)


def contact_change_access(request, paths, lock_root):
    if request.action == "delete":
        return AccessProfile(claims=_claims(paths, (("ks", AccessMode.WRITE), ("db", AccessMode.WRITE))),
                             lock_root=lock_root)
    from .lifecycle import lifecycle_claims
    return AccessProfile(claims=lifecycle_claims(paths, request.config.selection.physical_path),
                         lock_root=lock_root)


def _state(pre, cigar, status):
    return {"aid": pre, "signature": cigar.qb64 if cigar is not None else None, "record": status}


def contact_plan(request, *, aeid, paths, state):
    """The PublicPlan of a contact change: one anchor over the public
    selection state (AID, stored signature, record status) and the intent
    (action, the supplied new alias). No stored contact value, the current
    alias included, appears in the plan or its token (H10)."""
    from .planning import Anchor, Checks, PublicPlan, canonical_bytes, keystore_ref
    ref = keystore_ref(state="encrypted" if aeid else "unencrypted", aeid=aeid or None, paths=dict(paths))
    intent = {"action": request.action, "new_alias": request.new_alias}
    digest = hashlib.sha256(CONTACT_ANCHOR_DOMAIN + b"\x00" + canonical_bytes(
        {"selection": state, "intent": intent})).hexdigest()
    parameters = {"action": request.action, "aid": state["aid"], "record": state["record"],
                  "new_alias": request.new_alias}
    if request.action == "delete":
        parameters["images"] = "kept"
    if request.action != "delete":
        parameters["configuration"] = request.config.projection()
    performed = ["keystore-admitted", "contact-selected"]
    if state["record"] == "verified":
        performed.append("contact-verified")
    if request.action != "delete":
        performed.append("signator-valid")
    return PublicPlan(operation=CHANGE_OPERATION, keystore_ref=ref, targets=(),
                      anchors=(Anchor("contact", state["aid"], None, None, digest, state["record"] != "absent"),),
                      parameters=MappingProxyType(parameters), planned_effects=("read", "local-write"),
                      checks=Checks(performed=tuple(performed), deferred=("recheck-under-lease",)))


def contact_change_operation(request, *, credential=None, lock_root=None):
    """Plan, or verify-then-change, under ONE exclusive lease:

    1. readonly admission; the selection is frozen to the authoritative AID
       and its stored signature; delete and rename require the record to
       verify (a tampered contact is refused, never changed); replace needs
       accepted key state for the AID and discards whatever record exists;
    2. the fresh plan; "plan" returns it; a token is compared against it;
    3. the readonly phase closes;
    4. delete: a Baser-only writable open and the public Organizer.rem
       (three deletes; images are not touched). rename/replace: the W-29
       custody (owned stores, one public Habery setup with an existing
       usable signator) and the public Organizer.set / Organizer.replace.
       The selection is rechecked (same signature, still verifying) first.
    A failure part way reports what is known; nothing is rolled back or
    retried."""
    if not isinstance(request, ContactChangeRequest):
        raise TypeError("request must be a ContactChangeRequest")
    paths = store_paths(request.keystore)
    stage = "contact-" + request.action
    argument = "--prefix" if request.action == "replace" else (
        "--aid" if request.aid is not None else ("--old-alias" if request.action == "rename" else "--alias"))

    def body(scope):
        from .identifiers import current_kever
        from .planning import confirmation_token, token_matches
        session, view = _readonly(scope, request, credential, paths)
        aeid = view.ks.gbls.get("aeid")
        db = view.db
        if request.action != "delete":
            _ops._mark_admissible(view.ks, db)
            try:
                reasons = _ops.mark_not_local(request, db)
            except Exception:  # noqa: BLE001 - damaged queue rows or configuration are invalid state
                raise _Refused("STATE_INVALID", resource_type="state") from None
            if reasons:
                raise _Refused("MODE_NOT_LOCAL", reasons=",".join(reasons))
        try:
            verfer = _ops.notice_verifier(db)
            if request.action == "replace":
                if current_kever(db, request.aid) is None:
                    raise _Refused("AID_NOT_FOUND", argument=argument, resource_type="aid")
                pre = request.aid
                raw, cigar = _record(db, pre)
                status = "absent" if raw is None else ("verified" if _verifies(verfer, raw, cigar) else "unverified")
                alias = None
                if status == "verified":
                    data = _contact(pre, raw)
                    alias = data.get("alias") if data else None
            else:
                pre, raw, cigar, data = _select(db, verfer, aid=request.aid, alias=request.alias, argument=argument)
                status = "verified"
                alias = data.get("alias")
            images = _has_image(db, pre)
        except _Refused:
            raise
        except Exception:  # noqa: BLE001 - undecodable contact rows are invalid state
            raise _Refused("CONTACTS_UNREADABLE", resource_type="state") from None
        state = _state(pre, cigar if raw is not None else None, status)
        plan = contact_plan(request, aeid=aeid, paths=paths, state=state)
        view = db = None
        warnings = []
        if request.action == "delete" and images:
            warnings.append(IMAGE_KEPT)
        if request.action == "replace" and status == "unverified":
            warnings.append(REPLACED_UNVERIFIED)
        if request.approval == "token" and not token_matches(confirmation_token(plan), request.token):
            raise _Refused("STALE_CONFIRMATION", argument="--confirm-token", resource_type="state")
        if request.approval == "plan":
            return _success(plan.to_dict(), stage=stage, warnings=warnings)
        _close_readonly(session)
        if request.action == "delete":
            return _delete(scope, state, alias, images, warnings)
        return _sign_change(scope, state, alias, warnings)

    def _close_readonly(session):
        _ops._close_readonly(session)

    def _recheck(db, verfer, state):
        raw, cigar = _record(db, state["aid"])
        if state["record"] == "absent":
            ok = raw is None
        else:
            ok = (raw is not None and cigar is not None and cigar.qb64 == state["signature"]
                  and (state["record"] == "unverified" or _verifies(verfer, raw, cigar)))
        if not ok:
            raise _Refused("STALE_CONFIRMATION", local="unknown", resource_type="state")

    def _delete(scope, state, alias, images, warnings):
        from ...app.organizing import BaseOrganizer
        from ...db.basing import Baser
        store = Baser(name=request.keystore.name, base=request.keystore.base, temp=False, reopen=False)
        store.path = paths["db"]
        scope.own(store)                     # owned before it can open (ADR-005 §4)
        if not os.path.isfile(os.path.join(paths["db"], "data.mdb")):
            raise _Refused("STALE_CONFIRMATION", local="unknown", resource_type="state")
        store.reopen(readonly=False, reuse=True)
        if store.path != paths["db"] or getattr(store, "readonly", False):
            raise _Refused("STORE_PATH_CHANGED", local="unknown", resource_type="keystore")
        _recheck(store, _ops.notice_verifier(store), state)
        org = BaseOrganizer(hby=None, cigsdb=store.ccigs, datadb=store.cons, fielddb=store.cfld, imgsdb=store.imgs)
        try:
            org.rem(state["aid"])            # ccigs, cons, then the cfld rows: three separate deletes
        except Exception:  # noqa: BLE001 - report, never retry
            raise _Refused("CONTACT_CHANGE_INCOMPLETE", local="unknown", warnings=warnings,
                           resource_type="state") from None
        return _success({"action": "delete", "aid": state["aid"], "alias": alias, "images": "kept"},
                        stage=stage, local="changed", warnings=warnings)

    def _sign_change(scope, state, alias, warnings):
        from ...app.organizing import Organizer
        from ...kering import AuthError, Version
        from . import lifecycle
        lifecycle.revalidate_config(request.config, budget=scope.budget)
        sel = request.keystore
        try:
            hby = lifecycle.open_owned_stores(scope, name=sel.name, base=sel.base, paths=paths,
                                              config=request.config, version=Version)   # legacy setupHby default
            _ops._mark_admissible(hby.ks, hby.db)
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
        _recheck(hby.db, _ops.notice_verifier(hby.db), state)
        org = Organizer(hby=hby)
        try:
            if request.action == "rename":
                org.set(state["aid"], "alias", request.new_alias)     # get, rem, re-sign, then the field pin
            else:
                org.replace(state["aid"], dict(alias=request.new_alias))   # rem, then re-sign: merge is not kept
        except Exception:  # noqa: BLE001 - several writes: report, never retry
            raise _Refused("CONTACT_CHANGE_INCOMPLETE", local="unknown", warnings=warnings,
                           resource_type="state") from None
        value = {"action": request.action, "aid": state["aid"], "old_alias": alias, "alias": request.new_alias}
        if request.action == "replace":
            value["previous"] = state["record"]
        return _success(value, stage=stage, local="changed", warnings=warnings)

    return _operation(request, contact_change_access(request, paths, lock_root), body, stage=stage)


def _has_image(db, pre):
    """True when Organizer.setImg stored an image for ``pre``."""
    key = f"{pre}.content-length".encode("utf-8")
    return db.getVal(db=db.imgs.sdb, key=key) is not None
