# -*- encoding: utf-8 -*-
"""
keri.cli.services.group_observation module

The ``groups.inception`` v1 observation (ADR-015, W-151 / P9-D): one
readonly sample of the local evidence for one KERI 2.0 group inception.
The request names a keystore and the group's prefix, sequence number zero
and SAID (equal to the prefix). The operation claims the keystore's Keeper
and Baser for reading only, opens them through the admitted readonly seam
of ``services.identifiers`` and returns exactly one record::

    {"pre": ..., "sn": 0, "said": ..., "state": ..., "reason": ...}

with one of four closed (state, reason) pairs:

* ``complete`` / ``local_completion``: the inception is accepted (KEL at
  sequence zero, first-seen ordinal linked in both directions, the stored
  body) and the local Counselor completion marker (``cgms``) names it.
* ``accepted`` / ``local_kel``: the same acceptance without ``cgms``. A
  matching ``gpwe`` row may be present; it is post-acceptance processing
  and never proves completion. Counselor completion is unknown.
* ``pending`` / ``partial_signatures``: the stored body and a matching
  group partial signature escrow (``gpse``) row, without acceptance.
* ``unknown`` / ``insufficient_evidence``: not enough matching evidence,
  including a body whose escrow row has gone. Missing escrow alone never
  means completion or failure.

Contradictory, damaged or incomplete evidence is ``STATE_INVALID``
(invalid_state, exit 5). A known but unsupported identifier kind or group
mode (single, external, v1, non-JSON, delegated or witnessed) is
``GROUP_UNSUPPORTED`` (invalid_input, exit 2). No record for the prefix is
``GROUP_NOT_FOUND`` (missing_resource, exit 3). Keystore admission failures
are the identifier service's own codes.

This module observes only. It constructs no Habery, Manager, Kevery,
Counselor or other Doer of the protocol, signs nothing, sends nothing,
processes no escrow and repairs nothing. A sample reports what the stores
held in its read transactions; the next sample may differ.

No argparse, environment, prompt, stream, catalog, gateway or keri.cli
adapter dependency. Library classes are imported at execution time only.
"""
from dataclasses import dataclass
from types import MappingProxyType

from .identifiers import (ROW_ERRORS, IdentifierRefusal, KeystoreSelector, open_readonly_keystore, read_access,
                          record_kind)
from .types import Observation, Operation, OperationRequest, ServiceFailure, ServiceOutcome

OPERATION = "groups.inception"
STAGE = "read"

# The closed (state, reason) pairs, in evaluation order (ADR-015).
COMPLETE = ("complete", "local_completion")
ACCEPTED = ("accepted", "local_kel")
PENDING = ("pending", "partial_signatures")
UNKNOWN = ("unknown", "insufficient_evidence")
STATES = (COMPLETE, ACCEPTED, PENDING, UNKNOWN)

# Public failure codes of this observation and their kinds (architect
# W-151/Q2). Keystore admission reuses the identifier service's codes.
FAILURE_KINDS = MappingProxyType({
    "KEYSTORE_NOT_FOUND": "missing_resource",
    "KEYSTORE_UNREADABLE": "invalid_state",
    "PASSPHRASE_NOT_APPLICABLE": "invalid_input",
    "INPUT_REQUIRED": "needs_input",
    "KEYSTORE_AUTH_FAILED": "authentication",
    "GROUP_NOT_FOUND": "missing_resource",
    "GROUP_UNSUPPORTED": "invalid_input",
    "STATE_INVALID": "invalid_state",
})


def _digest(name, value):
    """A canonical, fully consumed qualified self-addressing digest."""
    from ...core.coring import DigDex, Diger
    from ...kering import KeriError
    if type(value) is not str:
        raise TypeError(f"{name} must be a str")
    try:
        diger = Diger(qb64=value)
    except (KeriError, ValueError, TypeError, IndexError, UnicodeError):
        raise ValueError(f"{name} must be a qualified self-addressing digest") from None
    if diger.code not in DigDex or diger.qb64 != value:
        raise ValueError(f"{name} must be a qualified self-addressing digest")


@dataclass(frozen=True, kw_only=True)
class GroupRequest(OperationRequest):
    """One group inception target: the keystore, the group prefix, sequence
    number zero and the inception SAID, which equals the prefix."""
    operation: str = OPERATION
    keystore: KeystoreSelector
    pre: str
    sn: int
    said: str

    def __post_init__(self):
        if self.operation != OPERATION:
            raise ValueError(f"operation must be {OPERATION}")
        if type(self.keystore) is not KeystoreSelector:
            raise TypeError("keystore must be a KeystoreSelector")
        _digest("pre", self.pre)
        if type(self.sn) is not int:
            raise TypeError("sn must be a plain int")
        if self.sn != 0:
            raise ValueError("sn must be 0")
        _digest("said", self.said)
        if self.said != self.pre:
            raise ValueError("said must equal pre for a self-addressing group inception")


class _Refusal(Exception):
    """A recognized refusal with a fixed public code and fixed details."""

    def __init__(self, code, cleanup="unknown", **details):
        super().__init__(code)
        self.code = code
        self.cleanup = cleanup
        self.details = details


def _invalid():
    return _Refusal("STATE_INVALID", resource_type="state")


def _failure(code, cleanup="unknown", **details):
    return ServiceOutcome(value=None,
                          failure=ServiceFailure(kind=FAILURE_KINDS[code], code=code, public_details=details),
                          observation=Observation(local="unchanged", network="not-started", cleanup=cleanup,
                                                  stage=STAGE, aid=None, sn=None, said=None))


def _record(pre, said, pair):
    state, reason = pair
    return ServiceOutcome(value={"pre": pre, "sn": 0, "said": said, "state": state, "reason": reason},
                          failure=None,
                          observation=Observation(local="unchanged", network="not-started", cleanup="unknown",
                                                  stage=STAGE, aid=pre, sn=0, said=said))


def _read(read):
    """Run one row read; an undecodable row is an invalid state."""
    try:
        return read()
    except ROW_ERRORS:
        raise _invalid() from None


def _group(db, pre):
    """The local group record for pre, linked to a distinct local member:
    the member is one of the group's signing members, is not the group, and
    has its own single (not external) habitat record keyed by its prefix."""
    habord = _read(lambda: db.habs.get(keys=pre))
    if habord is None:
        raise _Refusal("GROUP_NOT_FOUND", resource_type="aid")
    if record_kind(habord) != "group":
        raise _Refusal("GROUP_UNSUPPORTED", resource_type="aid")
    mid, smids = habord.mid, list(habord.smids or ())
    if habord.hid != pre or mid == pre or pre in smids or mid not in smids:
        raise _invalid()                       # not a group of distinct members
    member = _read(lambda: db.habs.get(keys=mid))
    if member is None or record_kind(member) != "single" or member.hid != mid:
        raise _invalid()                       # no distinct local member
    return habord


def _body(db, pre, said):
    """The stored inception (pre, said), or None, accepted only when it is
    exactly the canonical serialization of its own fields: the stored bytes
    are copied inside one readonly transaction, parsed, then rebuilt with
    every said and the size recomputed. Both steps pass verify=False
    explicitly: the library verifier logs the whole body on failure, and
    Serder defaults to verify=True on the sad path too. The byte comparison
    is the integrity check. Any difference, a changed field under the
    original digest, trailing bytes, or an unparseable row, is an invalid
    state. Coordinates are compared by the caller."""
    from ...core.serdering import SerderKERI
    from ...kering import KeriError
    key = _read(lambda: db.evts._tokey((pre, said)))
    with db.env.begin(db=db.evts.sdb, write=False, buffers=False) as txn:
        stored = txn.get(key)                  # bytes owned by the caller, not a borrowed buffer
    if stored is None:
        return None
    try:
        serder = SerderKERI(raw=bytearray(stored), verify=False)
        rebuilt = SerderKERI(sad=dict(serder.sad), makify=True, verify=False)
    except (KeriError, ValueError, TypeError, KeyError, IndexError, UnicodeError):
        raise _invalid() from None
    if bytes(rebuilt.raw) != stored or bytes(serder.raw) != stored:
        raise _invalid()                       # not the body its digest commits to
    return serder


def _matching(rows, said):
    """True when a (Number, Diger) escrow row at sequence zero names said.
    Rows for later sequence numbers belong to later events and are ignored;
    a row at zero naming a different digest is a contradiction."""
    found = False
    for number, diger in rows:
        if number.num != 0:
            continue
        if diger.qb64 != said:
            raise _invalid()
        found = True
    return found


def _unsupported(serder):
    """True for a well-formed inception outside the supported mode: not
    KERI 2.0, not JSON, delegated, or witnessed."""
    from ...kering import Ilks, Kinds, Vrsn_2_0
    if serder.pvrsn != Vrsn_2_0 or serder.kind != Kinds.json or serder.ilk == Ilks.dip:
        return True
    ked = serder.ked
    backs, toad = ked.get("b"), ked.get("bt")
    try:
        witnessed = bool(backs) or int(toad, 16) != 0
    except (TypeError, ValueError):
        raise _invalid() from None
    return witnessed


def observe(db, pre, said):
    """The (state, reason) pair for the group inception (pre, 0, said) from
    one readonly Baser. Raises _Refusal for every failure."""
    from ...core.coring import Number
    from ...kering import Ilks
    _group(db, pre)
    serder = _body(db, pre, said)
    kels = _read(lambda: db.kels.get(keys=pre, on=0))
    fon = _read(lambda: db.fons.get(keys=(pre, said)))
    gpse = _read(lambda: db.gpse.get(keys=(pre,)))
    gpwe = _read(lambda: db.gpwe.get(keys=(pre,)))
    cgms = _read(lambda: db.cgms.get(keys=(pre, Number(num=0).qb64)))

    pending = _matching(gpse, said)
    witnessing = _matching(gpwe, said)
    if any(dig != said for dig in kels):
        raise _invalid()                       # a different accepted digest: never select a fork
    if cgms is not None and cgms.qb64 != said:
        raise _invalid()

    if serder is None:
        if kels or fon is not None or cgms is not None or witnessing:
            raise _invalid()                   # acceptance or completion without its body
        return UNKNOWN

    try:
        coordinates = (serder.pre, serder.said, serder.sn, serder.ilk)
    except ROW_ERRORS:
        raise _invalid() from None
    if coordinates[:3] != (pre, said, 0) or coordinates[3] not in (Ilks.icp, Ilks.dip):
        raise _invalid()
    if _unsupported(serder):
        raise _Refusal("GROUP_UNSUPPORTED", resource_type="state")

    accepted = bool(kels)
    if accepted:
        if fon is None or _read(lambda: db.fels.get(keys=pre, on=fon.num)) != said:
            raise _invalid()                   # an incomplete first-seen link
    elif fon is not None or cgms is not None or witnessing:
        raise _invalid()                       # a marker of acceptance without the KEL
    if accepted:
        return COMPLETE if cgms is not None else ACCEPTED
    return PENDING if pending else UNKNOWN


def group_operation(request, *, credential=None, lock_root=None):
    """One readonly sample of the group inception ``request`` names: shared
    claims on the keystore's Keeper and Baser under ``lock_root``, opened
    by the admitted readonly seam (aeid, Baser, passcode order), one
    recorded outcome."""
    if type(request) is not GroupRequest:
        raise TypeError("request must be a GroupRequest")

    def read(scope):
        db = open_readonly_keystore(scope, request.keystore, credential).db
        return _record(request.pre, request.said, observe(db, request.pre, request.said))

    def factory(scope):
        from hio.base import doing

        class ObserveDoer(doing.Doer):
            def recur(self, tyme):
                try:
                    outcome = read(scope)
                except IdentifierRefusal as refused:
                    outcome = _failure(refused.code, refused.cleanup, **refused.details)
                except _Refusal as refused:
                    outcome = _failure(refused.code, refused.cleanup, **refused.details)
                scope.record(outcome)
                return True

        return [ObserveDoer()]

    return Operation(request=request, access=read_access(request.keystore, lock_root), factory=factory,
                     finish=lambda scope: None)
