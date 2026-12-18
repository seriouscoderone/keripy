# -*- encoding: utf-8 -*-
"""
keri.cli.services.planning module

ADR-004 / ADR-006 pure public planning: typed immutable requests, the
canonical keystore identity (`keystore_ref`), public Keeper anchors read
through an approved readonly ReadSession, `PublicPlan`, the preview object
and the domain-separated confirmation token. Nothing here calls an
execution factory, opens a writable store, creates a directory, reads a
secret, or reveals an unrevealed next public key (ADR-004 §3, P3 criteria
6-8; advisor W-7/Q1; architect #1291-#1293).
"""
import hashlib
import hmac
import json
from dataclasses import dataclass, field
from types import MappingProxyType

from . import storage
from .types import AccessProfile, Operation, OperationRequest

PLAN_VERSION = "1"
TOKEN_DOMAIN = b"kli-confirm-v1"
KEYSTORE_REF_DOMAIN = b"kli-keystore-ref-v1"
KEYSTORE_STATES = ("absent", "unencrypted", "encrypted")
STORE_ROLES = ("ks", "db", "reg")
EFFECTS = ("read", "local-write", "kel-irreversible", "tel-irreversible", "network-coord")


class PreviewUnsupported(Exception):
    """The operation has no honest zero-mutation preview (ADR-004 §1): the
    adapter maps this to PREVIEW_UNSUPPORTED / usage 2."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def canonical_bytes(obj):
    """ADR-004 §3 canonical JSON bytes."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _digest(domain, obj):
    return hashlib.sha256(domain + b"\x00" + canonical_bytes(obj)).hexdigest()


# ---------------------------------------------------------------------------
# keystore identity
# ---------------------------------------------------------------------------

def keystore_ref(*, state, aeid, paths):
    """Canonical keystore identity (architect #1291-#1293): a domain-separated
    SHA-256 over {state, aeid, paths}. absent/unencrypted carry aeid null;
    encrypted carries the public aeid; every store role is present, null only
    for registered non-applicability. The preimage stays internal."""
    if state not in KEYSTORE_STATES:
        raise ValueError("unknown keystore state")
    if state == "encrypted":
        if not isinstance(aeid, str) or not aeid:
            raise ValueError("an encrypted keystore needs its public aeid")
    elif aeid is not None:
        raise ValueError("absent/unencrypted keystores encode aeid null")
    if not isinstance(paths, dict) or set(paths) != set(STORE_ROLES):
        raise ValueError("paths must name exactly the ks, db and reg roles")
    if any(not (v is None or (isinstance(v, str) and v)) for v in paths.values()):
        raise ValueError("a store path is a nonempty string or null")
    pre = {"state": state, "aeid": aeid, "paths": {role: paths[role] for role in STORE_ROLES}}
    return _digest(KEYSTORE_REF_DOMAIN, pre)


def _role_paths(name, base):
    from ...app.keeping import Keeper
    from ...db.basing import Baser
    from ...vdr.eventing import Reger
    out = {}
    for role, klas in (("ks", Keeper), ("db", Baser), ("reg", Reger)):
        try:
            out[role] = storage.resolve_store_path(klas, name=name, base=base).path
        except ValueError as ex:
            raise PreviewUnsupported("store-path-unresolvable") from ex
    return out


def keystore_identity(name, base="", *, session):
    """Resolve the intended store paths and, when a session is given,
    observe the Keeper credential marker. Returns a dict with keys
    ``paths``, ``state``, ``aeid`` (public, may be None) and ``keeper`` (the
    readonly Keeper handle or None). Without a session only ``paths`` is
    filled. An existing store whose marker is missing or unreadable is
    PreviewUnsupported, never "absent" (keeping.py:840 writes '' for an
    unencrypted keystore; None means the row does not exist)."""
    paths = _role_paths(name, base)
    out = {"paths": paths, "state": None, "aeid": None, "keeper": None}
    if session is None:
        return out
    from ...app.keeping import Keeper
    try:
        ks = session.open(Keeper, name=name, base=base)
    except storage.StoreMissing:
        out["state"] = "absent"
        return out
    except storage.StoreUnsupported as ex:
        raise PreviewUnsupported("keystore-" + ex.reason) from None
    marker = ks.gbls.get("aeid")
    if marker is None:
        raise PreviewUnsupported("keystore-marker-missing")
    out["keeper"] = ks
    if marker == "":
        out["state"] = "unencrypted"
    else:
        out["state"], out["aeid"] = "encrypted", marker
    return out


# ---------------------------------------------------------------------------
# requests and plans
# ---------------------------------------------------------------------------

def _freeze(value):
    if isinstance(value, dict):
        return MappingProxyType({str(k): _freeze(v) for k, v in sorted(value.items())})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(v) for v in value)
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    raise TypeError("plan parameters must be JSON data")


def _thaw(value):
    if isinstance(value, MappingProxyType):
        return {k: _thaw(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [_thaw(v) for v in value]
    return value


@dataclass(frozen=True)
class PlanRequest(OperationRequest):
    """Normalized public intent frozen once (P3 criterion 7): keystore
    coordinates, the resolved public target AIDs (never aliases) and the
    already-validated public parameters."""
    name: str = ""
    base: str = ""
    targets: tuple = ()
    parameters: MappingProxyType = field(default_factory=lambda: MappingProxyType({}))
    planned_effects: tuple = ("read",)

    def __post_init__(self):
        super().__post_init__()
        if not isinstance(self.name, str) or not self.name:
            raise ValueError("name must be a nonempty string")
        if any(not isinstance(t, str) or not t for t in self.targets):
            raise ValueError("targets are nonempty public identifiers")
        object.__setattr__(self, "targets", tuple(sorted(set(self.targets))))
        object.__setattr__(self, "parameters", _freeze(dict(self.parameters)))
        if any(e not in EFFECTS for e in self.planned_effects) or "read" not in self.planned_effects:
            raise ValueError("planned_effects must be registered effects including read")
        object.__setattr__(self, "planned_effects", tuple(sorted(set(self.planned_effects), key=EFFECTS.index)))


@dataclass(frozen=True)
class Anchor:
    store: str
    aid: str | None
    sn: int | None
    said: str | None
    public_state_digest: str | None
    exists: bool


@dataclass(frozen=True)
class Prediction:
    precision: str = "intent-only"
    event_said: str | None = None
    next_key_digests: tuple | None = None
    reason: str | None = "no pure public prediction path is registered for this operation"


@dataclass(frozen=True)
class Checks:
    performed: tuple = ()
    deferred: tuple = ()


@dataclass(frozen=True)
class PublicPlan:
    operation: str
    keystore_ref: str
    targets: tuple
    anchors: tuple
    parameters: MappingProxyType
    planned_effects: tuple
    prediction: Prediction = Prediction()
    checks: Checks = Checks()
    plan_version: str = PLAN_VERSION

    def to_dict(self):
        pred = self.prediction
        return {
            "plan_version": self.plan_version,
            "operation": self.operation,
            "keystore_ref": self.keystore_ref,
            "targets": list(self.targets),
            "anchors": [vars(a).copy() for a in self.anchors],
            "parameters": _thaw(self.parameters),
            "planned_effects": list(self.planned_effects),
            "prediction": {"precision": pred.precision, "event_said": pred.event_said,
                           "next_key_digests": None if pred.next_key_digests is None else list(pred.next_key_digests),
                           "reason": pred.reason},
            "checks": {"performed": list(self.checks.performed), "deferred": list(self.checks.deferred)},
        }


# ---------------------------------------------------------------------------
# Keeper anchor planner (advisor W-7/Q1 (b))
# ---------------------------------------------------------------------------

def _public_lot(lot):
    """Public projection of a PubLot: current keys and indexes only."""
    return {"pubs": list(lot.pubs), "ridx": lot.ridx, "kidx": lot.kidx}


def keeper_anchor(ks, pre):
    """Public Keeper anchor for one prefix: pidx/algo/tier/stem, the current
    (already revealed) key set and the next set's indexes without its keys.
    Never reads prms.salt, gbls.salt or pris."""
    prm = ks.prms.get(keys=pre)
    sit = ks.sits.get(keys=pre)
    if prm is None or sit is None:
        return Anchor("keeper", pre, None, None, None, False)
    projection = {
        "pidx": prm.pidx, "algo": prm.algo, "tier": prm.tier, "stem": prm.stem,
        "new": _public_lot(sit.new),
        "nxt": {"ridx": sit.nxt.ridx, "kidx": sit.nxt.kidx, "count": len(sit.nxt.pubs)},
    }
    return Anchor("keeper", pre, None, None, _digest(b"kli-keeper-anchor-v1", projection), True)


def keeper_planner(request, session):
    """Plan over the Keeper only: intent-only prediction, explicit absence
    for a missing keystore or unknown AID."""
    if not isinstance(request, PlanRequest):
        raise PreviewUnsupported("request-not-plannable")
    ident = keystore_identity(request.name, request.base, session=session)
    ref = keystore_ref(state=ident["state"], aeid=ident["aeid"], paths=ident["paths"])
    performed, deferred = ["keystore-paths-resolved"], ["lease", "domain-validation"]
    ks = ident["keeper"]
    if ks is None:
        performed.append("keystore-absent")
        anchors = tuple(Anchor("keeper", pre, None, None, None, False) for pre in request.targets)
    else:
        performed.append("keeper-readonly-anchor")
        anchors = tuple(keeper_anchor(ks, pre) for pre in request.targets)
    return PublicPlan(operation=request.operation, keystore_ref=ref, targets=request.targets, anchors=anchors,
                      parameters=request.parameters, planned_effects=request.planned_effects,
                      prediction=Prediction(), checks=Checks(tuple(performed), tuple(deferred)))


def keeper_operation(request, *, factory=None, finish=None):
    """Operation whose planner is the Keeper-anchor planner; the factory is
    never called by planning (P3 criterion 6)."""
    return Operation(request=request, access=AccessProfile(), factory=factory or (lambda scope: None),
                     finish=finish or (lambda: True), planner=keeper_planner)


def plan(operation, *, session):
    """ADR-006 `plan(operation, *, session) -> PublicPlan`."""
    if not isinstance(operation, Operation):
        raise TypeError("operation must be an Operation")
    if operation.planner is None:
        raise PreviewUnsupported("no-planner")
    result = operation.planner(operation.request, session)
    if not isinstance(result, PublicPlan):
        raise PreviewUnsupported("planner-returned-non-plan")
    return result


# ---------------------------------------------------------------------------
# token and preview
# ---------------------------------------------------------------------------

def _plan_dict(plan_obj):
    return plan_obj.to_dict() if isinstance(plan_obj, PublicPlan) else plan_obj


def confirmation_token(plan_obj):
    """ADR-004 §3: "v1." + sha256(domain || 0x00 || canonical plan bytes)."""
    return "v1." + _digest(TOKEN_DOMAIN, _plan_dict(plan_obj))


def token_matches(expected, supplied):
    if not isinstance(expected, str) or not isinstance(supplied, str):
        return False
    return hmac.compare_digest(expected.encode("utf-8"), supplied.encode("utf-8"))


def preview(plan_obj, aliases=()):
    """Preview object: the plan, display-only aliases (outside the token) and
    the confirmation token."""
    d = _plan_dict(plan_obj)
    return {"plan": d, "display": {"aliases": [{"aid": aid, "alias": alias} for aid, alias in aliases]},
            "confirm_token": confirmation_token(d)}
