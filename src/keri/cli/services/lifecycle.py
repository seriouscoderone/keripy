# -*- encoding: utf-8 -*-
"""
KERI
keri.cli.services.lifecycle module

Typed operations for the Tier-1 lifecycle and cryptographic commands (W-24 /
P2-T1-mutations). Each operation is a frozen request plus a pure factory run
by ``services.runtime.execute``. Like ``services.identifiers``, this module
never imports ``keri.cli.common`` or ``keri.cli.commands``, never reads the
environment or configuration, never prompts and never writes to stdout or
stderr. Library classes are imported at execution time only.

Delivered here:
- secret generation (``salt``, ``passcode generate``) published only through
  the approved atomic no-clobber publisher (ADR-003 §4, H-3 #211).
"""
import string
from dataclasses import dataclass
from types import MappingProxyType

import os

from .locking import lock_identity
from .types import (AccessMode, AccessProfile, Observation, Operation, OperationRequest, ResourceClaim,
                    ServiceFailure, ServiceOutcome)


# Public failure codes of this service -> ServiceFailure kind (errors.KIND_TO_CATEGORY).
# The publication codes mirror ``services.secrets.publish_secret_file`` exactly (W-6/W-7).
FAILURE_KINDS = MappingProxyType({
    "DESTINATION_INVALID": "invalid_input",
    "DESTINATION_EXISTS": "invalid_state",
    "DESTINATION_DIR_UNSAFE": "authentication",
    "DESTINATION_DIR_NOT_FOUND": "missing_resource",
    "PUBLICATION_FAILED": "internal",
    "PUBLICATION_INCOMPLETE": "internal",
    "NO_WITNESSES": "missing_resource",
    "ENDPOINT_NOT_FOUND": "missing_resource",
    "ENDPOINT_INVALID": "invalid_state",
    "SIGNING_UNSUPPORTED": "invalid_input",
    "SIGNING_KEY_MISSING": "invalid_state",
    "SIGNATURE_MALFORMED": "invalid_input",
    "SIGNATURE_INDEX_INVALID": "invalid_input",
    "PREFIX_NOT_FOUND": "missing_resource",
    "SIGNATURE_INVALID": "verification",
    "OOBI_NOT_FOUND": "missing_resource",
    "STALE_CONFIRMATION": "invalid_state",
    "OOBI_NOT_PENDING": "invalid_state",
    "READONLY_CLOSE_FAILED": "internal",
    "STORE_PATH_CHANGED": "internal",
})

MAX_PAYLOAD_BYTES = 16 * 1024 * 1024

OOBI_ROLES = ("witness", "controller", "mailbox")

GENERATOR_KINDS = ("salt", "passcode")

# The legacy generator algorithms (salt.py:27, passcode/generate.py:23-33).
PASSCODE_SIZE = 21
PASSCODE_CHARS = string.ascii_lowercase + string.ascii_uppercase + '123456789'


class _Refused(Exception):
    """Internal carrier of a typed failure out of an operation body."""

    def __init__(self, code, *, local="unchanged", cleanup="unknown", **details):
        super().__init__(code)
        self.code = code
        self.local = local
        self.cleanup = cleanup
        self.details = details


def _observation(stage, *, local="unchanged", cleanup="unknown", aid=None, sn=None, said=None):
    return Observation(local=local, network="not-started", cleanup=cleanup, stage=stage,
                       aid=aid, sn=sn, said=said)


def failure(code, *, stage, local="unchanged", cleanup="unknown", kind=None, **details):
    """The typed failure outcome for a public code of this service, or (with
    ``kind``) a recognized identifier-seam refusal mapped unchanged."""
    return ServiceOutcome(value=None,
                          failure=ServiceFailure(kind=kind or FAILURE_KINDS[code], code=code, public_details=details),
                          observation=_observation(stage, local=local, cleanup=cleanup))


def _operation(request, access, body, *, stage):
    """An Operation whose single doer runs ``body(scope)`` once and records
    its outcome; typed refusals become failures, nothing else is caught here
    (the runner maps an escape to INTERNAL_ERROR)."""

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
                                      **refused.details)
                except IdentifierRefusal as refusal:
                    # a recognized readonly-seam refusal: its own stable kind; the body
                    # had made no effect before the seam refused (architect #1612). Both
                    # its cleanup field and an unwind marker are kept (architect #1683).
                    cleanup = "failed" if cleanup_failed(refusal) else refusal.cleanup
                    outcome = failure(refusal.code, stage=stage, cleanup=cleanup, kind=refusal.kind,
                                      **refusal.details)
                scope.record(outcome)
                return True

        return [BodyDoer()]

    return Operation(request=request, access=access, factory=factory, finish=lambda scope: None)


# ---------------------------------------------------------------------------
# Secret generation
# ---------------------------------------------------------------------------

def _destination(value):
    if not isinstance(value, str) or not value or value.endswith(("/", "\\")):
        raise ValueError("destination must be a file path")
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in value):
        raise ValueError("destination must not contain control characters")
    return value


@dataclass(frozen=True, kw_only=True)
class GenerateRequest(OperationRequest):
    """One generated secret published to ``destination``. The destination is
    required: this service never returns a secret to its caller."""
    operation: str = "lifecycle.generate"
    kind: str
    destination: str

    def __post_init__(self):
        super().__post_init__()
        if self.kind not in GENERATOR_KINDS:
            raise ValueError("kind must be one of " + ", ".join(GENERATOR_KINDS))
        _destination(self.destination)


def generate_secret(kind):
    """A new secret by the legacy algorithm of ``kind``. For the terminal
    display path of the CLI adapter only (ADR-003 §4); never logged."""
    if kind == "salt":
        # legacy salt.py:27 passes 32 libsodium random bytes and Salt_128 keeps
        # the first 16; Salter() draws exactly 16 from the same libsodium
        # randombytes: identical source and distribution, through keri only
        from ...core import Salter
        return Salter().qb64
    if kind == "passcode":
        import secrets
        return "".join(PASSCODE_CHARS[secrets.randbelow(len(PASSCODE_CHARS))] for _ in range(PASSCODE_SIZE))
    raise ValueError("kind must be one of " + ", ".join(GENERATOR_KINDS))


def output_claim(destination):
    """The exclusive claim on one output file (ADR-008 Decision A §3/§4):
    kind-qualified identity of the canonical path, i.e. the resolved parent
    directory plus the final name. Resolving creates nothing; a missing
    parent is reported by the publisher."""
    directory, basename = os.path.split(os.path.abspath(destination))
    path = os.path.join(os.path.realpath(directory), basename)
    return ResourceClaim(kind="out", path=path, mode=AccessMode.WRITE, identity=lock_identity(kind="out", path=path))


def generate_operation(request, *, lock_root):
    """Generate one secret and publish it atomically (0600, no clobber),
    under an exclusive lease on the destination taken before generation.

    Success returns only ``{kind, path, mode, written}``. Once the final
    name is linked the destination stays published: an incomplete staging
    removal, directory sync or directory close is PUBLICATION_INCOMPLETE
    (internal), observed ``local=changed`` and ``cleanup=failed``; the final
    file is never deleted or rewritten (architect #1596)."""
    if not isinstance(request, GenerateRequest):
        raise TypeError("request must be a GenerateRequest")
    stage = "publish"
    access = AccessProfile(claims=(output_claim(request.destination),), lock_root=lock_root)

    def body(scope):
        from .secrets import SecretSourceError, publish_secret_file
        from .storage import cleanup_failed
        secret = generate_secret(request.kind)
        try:
            published = publish_secret_file(request.destination, secret)
        except SecretSourceError as error:
            if FAILURE_KINDS.get(error.code) != error.kind:
                raise           # an unmapped publisher failure is internal, never relabelled
            if cleanup_failed(error):
                # this call's own staging file could not be removed: a private file may remain
                raise _Refused(error.code, local="unknown", cleanup="failed", resource_type="file") from None
            raise _Refused(error.code, cleanup="complete", resource_type="file") from None
        finally:
            secret = None
        incomplete = [key for key in ("staging_removed", "synced", "dir_closed") if published.get(key) is False]
        if incomplete:
            raise _Refused("PUBLICATION_INCOMPLETE", local="changed", cleanup="failed", resource_type="file",
                           written=True)
        value = {"kind": request.kind, "path": request.destination, "mode": "0600", "written": True}
        return ServiceOutcome(value=value, failure=None,
                              observation=_observation(stage, local="changed", cleanup="complete"))

    return _operation(request, access, body, stage=stage)


# ---------------------------------------------------------------------------
# OOBI generation (readonly; advisor W-24/Q1 A-Q2, F-25)
# ---------------------------------------------------------------------------

@dataclass(frozen=True, kw_only=True)
class OobiGenerateRequest(OperationRequest):
    """Role OOBIs of one local identifier, formatted from stored endpoints.
    ``alias`` None selects the only local identifier (W-25/A1)."""
    operation: str = "lifecycle.oobi-generate"
    keystore: object
    alias: str | None = None
    role: str

    def __post_init__(self):
        super().__post_init__()
        from .identifiers import KeystoreSelector
        if not isinstance(self.keystore, KeystoreSelector):
            raise TypeError("keystore must be a KeystoreSelector")
        if self.alias is not None and (not isinstance(self.alias, str) or not self.alias):
            raise ValueError("alias must be a nonempty string or None")
        if self.role not in OOBI_ROLES:
            raise ValueError("role must be one of " + ", ".join(OOBI_ROLES))


def fetch_urls(db, eid, scheme):
    """``BaseHab.fetchUrls`` over a readonly Baser, unchanged
    (habbing.py:2002-2017): the same top-key prefix iteration, so
    ``scheme="http"`` also yields ``https`` rows (F-25), the same
    first-value Mict and the same empty-url filter."""
    from hio.help import hicting
    return hicting.Mict([(keys[1], loc.url) for keys, loc in db.locs.getTopItemIter(keys=(eid, scheme))
                         if loc.url])


def _choose(urls):
    """Legacy generate.py:66/74/86: HTTPS when present, else HTTP. A prefix
    match on another ``http``-prefixed scheme only, which legacy dropped into
    a KeyError, is a typed invalid endpoint."""
    from ...kering import Schemes
    if Schemes.https in urls:
        return urls[Schemes.https]
    if Schemes.http in urls:
        return urls[Schemes.http]
    raise _Refused("ENDPOINT_INVALID", resource_type="oobi")


def _endpoint_urls(db, eid):
    from ...kering import Schemes
    return fetch_urls(db, eid, Schemes.http) or fetch_urls(db, eid, Schemes.https)


def oobi_generate_operation(request, *, credential=None, lock_root=None):
    """The legacy role OOBIs (oobi/generate.py:54-87) from readonly state.

    witness: every witness of the accepted state, each needing an http(s)
    endpoint; none -> NO_WITNESSES, a witness without one ->
    ENDPOINT_NOT_FOUND. controller: the controller endpoint, or an empty
    result marked incomplete. mailbox: each allowed and enabled mailbox end
    in stored order; legacy stops at the first one without an endpoint, so
    the result keeps the OOBIs before it and is marked incomplete."""
    if not isinstance(request, OobiGenerateRequest):
        raise TypeError("request must be an OobiGenerateRequest")
    from .identifiers import read_access
    stage = "read"

    def body(scope):
        from .identifiers import current_kever, open_readonly_keystore, select_habitat
        from ...kering import Roles
        db = open_readonly_keystore(scope, request.keystore, credential).db
        habord = select_habitat(db, request.alias)
        pre = habord.hid
        oobis, complete, missing = [], True, None
        if request.role == Roles.witness:
            kever = current_kever(db, pre)
            if kever is None:
                from .identifiers import IdentifierRefusal
                raise IdentifierRefusal("STATE_INVALID", resource_type="aid")
            if not kever.wits:
                raise _Refused("NO_WITNESSES", resource_type="aid")
            for wit in kever.wits:
                urls = _endpoint_urls(db, wit)
                if not urls:
                    raise _Refused("ENDPOINT_NOT_FOUND", resource_type="oobi")
                oobis.append({"eid": wit, "url": f"{_choose(urls).rstrip('/')}/oobi/{pre}/witness"})
        elif request.role == Roles.controller:
            urls = _endpoint_urls(db, pre)
            if urls:
                oobis.append({"eid": pre, "url": f"{_choose(urls).rstrip('/')}/oobi/{pre}/controller"})
            else:
                complete, missing = False, pre
        else:
            for (_, _, eid), end in db.ends.getTopItemIter(keys=(pre, Roles.mailbox, )):
                if not (end.allowed and end.enabled is not False):
                    continue
                urls = _endpoint_urls(db, eid)
                if not urls:
                    complete, missing = False, eid
                    break
                oobis.append({"eid": eid, "url": f"{_choose(urls).rstrip('/')}/oobi/{pre}/mailbox/{eid}"})
        value = {"alias": habord.name, "prefix": pre, "role": request.role, "oobis": oobis,
                 "complete": complete, "missing_endpoint": missing}
        return ServiceOutcome(value=value, failure=None, observation=_observation(stage, aid=pre))

    return _operation(request, read_access(request.keystore, lock_root), body, stage=stage)


# ---------------------------------------------------------------------------
# Signing arbitrary data (advisor W-24/Q1 B-Q1: readonly Keeper path)
# ---------------------------------------------------------------------------

@dataclass(frozen=True, kw_only=True)
class SignRequest(OperationRequest):
    """Indexed signatures of ``payload`` by the current keys of a local
    single-controller identifier. The payload is frozen bytes; it never
    appears in a result, a failure or a repr."""
    operation: str = "lifecycle.sign"
    keystore: object
    alias: str
    payload: bytes

    def __post_init__(self):
        super().__post_init__()
        from .identifiers import KeystoreSelector
        if not isinstance(self.keystore, KeystoreSelector):
            raise TypeError("keystore must be a KeystoreSelector")
        if not isinstance(self.alias, str) or not self.alias:
            raise ValueError("alias must be a nonempty string")
        if not isinstance(self.payload, bytes):
            raise TypeError("payload must be bytes")
        if len(self.payload) > MAX_PAYLOAD_BYTES:
            raise ValueError("payload is too large")

    def __repr__(self):
        return (f"SignRequest(keystore={self.keystore!r}, alias={self.alias!r}, "
                f"payload=<{len(self.payload)} bytes>)")


def sign_operation(request, *, credential=None, lock_root=None):
    """``Hab.sign(ser, verfers=kever.verfers, indexed=True)`` without a
    writable open (advisor W-24/Q1 B-Q1, reproduced byte-identical): the
    admitted readonly Keeper's ``pris`` row of each current key, decrypted
    with the passcode-derived decrypter, signs with ``index=i, only=False,
    ondex=i`` exactly as ``Manager.sign``'s default branch. No KEL event,
    no index advance, no write. Group (member key contribution) and
    external (no local keys) records are refused as unsupported; a missing
    or unreadable private-key row is SIGNING_KEY_MISSING. No signer, seed,
    decrypter or library text enters an outcome."""
    if not isinstance(request, SignRequest):
        raise TypeError("request must be a SignRequest")
    from .identifiers import read_access
    stage = "sign"

    def body(scope):
        from .identifiers import (IdentifierRefusal, current_kever, keystore_decrypter, open_readonly_keystore,
                                  record_kind, select_habitat)
        from ...kering import KeriError
        view = open_readonly_keystore(scope, request.keystore, credential)
        habord = select_habitat(view.db, request.alias)
        if record_kind(habord) != "single":
            raise _Refused("SIGNING_UNSUPPORTED", argument="--alias", resource_type="aid")
        pre = habord.hid
        kever = current_kever(view.db, pre)
        if kever is None:
            raise IdentifierRefusal("STATE_INVALID", resource_type="aid")
        decrypter = keystore_decrypter(view.ks, credential)
        signatures = []
        try:
            for i, verfer in enumerate(kever.verfers):
                try:
                    signer = view.ks.pris.get(verfer.qb64, decrypter=decrypter)
                except (ValueError, KeriError):
                    signer = None
                if signer is None:
                    raise _Refused("SIGNING_KEY_MISSING", resource_type="aid")
                signatures.append(signer.sign(request.payload, index=i, only=False, ondex=i).qb64)
                signer = None
        finally:
            decrypter = None
        value = {"alias": habord.name, "prefix": pre, "sn": kever.sn, "said": kever.serder.said,
                 "signatures": signatures}
        return ServiceOutcome(value=value, failure=None,
                              observation=_observation(stage, aid=pre, sn=kever.sn, said=kever.serder.said))

    return _operation(request, read_access(request.keystore, lock_root), body, stage=stage)


# ---------------------------------------------------------------------------
# Verifying signatures on arbitrary data (advisor W-24/Q1 A-Q1)
# ---------------------------------------------------------------------------

@dataclass(frozen=True, kw_only=True)
class VerifyRequest(OperationRequest):
    """Indexed signatures to check against the current keys of ``prefix``."""
    operation: str = "lifecycle.verify"
    keystore: object
    prefix: str
    payload: bytes
    signatures: tuple

    def __post_init__(self):
        super().__post_init__()
        from .identifiers import KeystoreSelector
        if not isinstance(self.keystore, KeystoreSelector):
            raise TypeError("keystore must be a KeystoreSelector")
        if not isinstance(self.prefix, str) or not self.prefix:
            raise ValueError("prefix must be a nonempty string")
        if not isinstance(self.payload, bytes):
            raise TypeError("payload must be bytes")
        if len(self.payload) > MAX_PAYLOAD_BYTES:
            raise ValueError("payload is too large")
        if (not isinstance(self.signatures, tuple) or not self.signatures
                or not all(isinstance(sig, str) and sig for sig in self.signatures)):
            raise ValueError("signatures must be a nonempty tuple of strings")

    def __repr__(self):
        return (f"VerifyRequest(keystore={self.keystore!r}, prefix={self.prefix!r}, "
                f"payload=<{len(self.payload)} bytes>, signatures=<{len(self.signatures)}>)")


def verify_operation(request, *, credential=None, lock_root=None):
    """Legacy ``kli verify`` semantics (verify.py:46-75): each indexed
    signature is checked on its own against the CURRENT establishment keys
    of ``prefix`` (keripy's currency rule; no threshold, no history, no
    duplicate-index check). Every signature is parsed before the keystore
    opens; the first invalid one is SIGNATURE_INVALID (verification/9).
    The key state is the readonly ``states`` view legacy ``hby.kevers``
    builds (A-Q1)."""
    if not isinstance(request, VerifyRequest):
        raise TypeError("request must be a VerifyRequest")
    from .identifiers import read_access
    stage = "verify"

    def body(scope):
        from .identifiers import current_kever, open_readonly_keystore
        from ...core import Siger
        from ...kering import KeriError
        sigers = []
        for qb64 in request.signatures:
            try:
                sigers.append(Siger(qb64=qb64))
            except (ValueError, KeriError):
                raise _Refused("SIGNATURE_MALFORMED", argument="--signature", resource_type="signature") from None
        db = open_readonly_keystore(scope, request.keystore, credential).db
        kever = current_kever(db, request.prefix)
        if kever is None:
            raise _Refused("PREFIX_NOT_FOUND", argument="--prefix", resource_type="aid")
        verfers = kever.verfers
        results = []
        for siger in sigers:
            if siger.index >= len(verfers):
                raise _Refused("SIGNATURE_INDEX_INVALID", argument="--signature", resource_type="signature")
            if not verfers[siger.index].verify(siger.raw, request.payload):
                raise _Refused("SIGNATURE_INVALID", resource_type="signature")
            results.append({"index": siger.index, "valid": True})
        value = {"prefix": request.prefix, "sn": kever.sn, "said": kever.serder.said, "scope": "current-keys",
                 "signatures": results}
        return ServiceOutcome(value=value, failure=None,
                              observation=_observation(stage, aid=request.prefix, sn=kever.sn,
                                                       said=kever.serder.said))

    return _operation(request, read_access(request.keystore, lock_root), body, stage=stage)


# ---------------------------------------------------------------------------
# Pending OOBI resolution queue (db.oobis): inventory, plan, approved removal
# (P2-T1 B2; architect #1601/#1678/#1680-#1684/#1688, advisor #1677/#1686)
#
# db.oobis is keripy's queue of config-loaded OOBIs waiting to be resolved
# asynchronously (basing.py, comment above self.oobis). It is not a KERI
# event-validation escrow: "escrow" below is only the preview-v1 wire
# category of the anchor. Only the selected queue row is ever removed.
# ---------------------------------------------------------------------------

OOBI_ROW_DOMAIN = b"kli-pending-oobi-row-v1"
OOBI_ROW_FIELDS = ("oobialias", "said", "cid", "eid", "role", "date", "state", "urls")
CLEAN_OPERATION = "oobi.clean"


def _oobi_url(value):
    if not isinstance(value, str) or not value:
        raise ValueError("oobi must be a nonempty URL string")
    if ">" in value or any(ord(c) < 0x20 or ord(c) == 0x7f for c in value):
        raise ValueError("oobi must not contain '>' or control characters")
    return value


@dataclass(frozen=True, kw_only=True)
class OobiInventoryRequest(OperationRequest):
    """The URLs of the pending OOBI resolution queue, readonly."""
    operation: str = "lifecycle.oobi_inventory"
    keystore: object

    def __post_init__(self):
        super().__post_init__()
        from .identifiers import KeystoreSelector
        if not isinstance(self.keystore, KeystoreSelector):
            raise TypeError("keystore must be a KeystoreSelector")


@dataclass(frozen=True, kw_only=True)
class OobiCleanRequest(OperationRequest):
    """Remove one pending queue row. ``approval`` is "plan" (build the
    public plan only), "yes" (approved without a token) or "token" (approved
    by ``token``, compared against a fresh plan inside the exclusive scope)."""
    operation: str = "lifecycle.oobi_clean"
    keystore: object
    oobi: str
    approval: str = "plan"
    token: object = None

    def __post_init__(self):
        super().__post_init__()
        from .identifiers import KeystoreSelector
        if not isinstance(self.keystore, KeystoreSelector):
            raise TypeError("keystore must be a KeystoreSelector")
        _oobi_url(self.oobi)
        if self.approval not in ("plan", "yes", "token"):
            raise ValueError("approval must be plan, yes or token")
        if (self.approval == "token") != isinstance(self.token, str) or (self.token is not None and not self.token):
            raise ValueError("a token approval needs exactly one nonempty token")


def store_paths(selector):
    """The frozen canonical role paths of one keystore (ks, db, reg), as the
    writable opener would resolve them; creates nothing."""
    from ...app.keeping import Keeper
    from ...db.basing import Baser
    from ...vdr.eventing import Reger
    from .storage import resolve_store_path
    return {role: resolve_store_path(klas, name=selector.name, base=selector.base).path
            for role, klas in (("ks", Keeper), ("db", Baser), ("reg", Reger))}


def _clean_access(paths, lock_root):
    """Exclusive claims on the Keeper and Baser directories for the whole
    plan-check-remove sequence (one lease, architect #1601)."""
    claims = tuple(ResourceClaim(kind=kind, path=paths[kind], mode=AccessMode.WRITE,
                                 identity=lock_identity(path=paths[kind])) for kind in ("ks", "db"))
    return AccessProfile(claims=claims, lock_root=lock_root)


def oobi_row_digest(url, record):
    """Domain-separated digest of the exact closed public projection of one
    queue row (architect #1684); None when the row is absent."""
    import hashlib
    from .planning import canonical_bytes
    if record is None:
        return None
    projection = {field: getattr(record, field) for field in OOBI_ROW_FIELDS}
    projection["urls"] = None if projection["urls"] is None else list(projection["urls"])
    return hashlib.sha256(OOBI_ROW_DOMAIN + b"\x00" + canonical_bytes({"oobi": url, "record": projection})).hexdigest()


def oobi_clean_plan(*, aeid, paths, url, digest):
    """The PublicPlan of removing one queue row: keystore_ref from the
    admitted Keeper marker and the frozen role paths, one escrow-category
    anchor, intent-only prediction."""
    from .planning import Anchor, Checks, PublicPlan, keystore_ref
    state = "encrypted" if aeid else "unencrypted"
    ref = keystore_ref(state=state, aeid=aeid or None, paths=dict(paths))
    anchor = Anchor("escrow", None, None, None, digest, digest is not None)
    return PublicPlan(operation=CLEAN_OPERATION, keystore_ref=ref, targets=(), anchors=(anchor,),
                      parameters=MappingProxyType({"oobi": url}), planned_effects=("read", "local-write"),
                      checks=Checks(performed=("keystore-admitted", "pending-oobi-queue-row-read"),
                                    deferred=()))


def oobi_inventory_operation(request, *, credential=None, lock_root=None):
    """Readonly list of the pending OOBI resolution queue (legacy order)."""
    if not isinstance(request, OobiInventoryRequest):
        raise TypeError("request must be an OobiInventoryRequest")
    from .identifiers import read_access
    stage = "oobi-inventory"

    def body(scope):
        from .identifiers import open_readonly_keystore
        db = open_readonly_keystore(scope, request.keystore, credential).db
        urls = [keys[0] for keys, _ in db.oobis.getTopItemIter()]
        return ServiceOutcome(value={"oobis": urls}, failure=None, observation=_observation(stage))

    return _operation(request, read_access(request.keystore, lock_root), body, stage=stage)


def oobi_clean_operation(request, *, credential=None, lock_root=None):
    """Plan, or check-then-remove, one pending queue row under ONE exclusive
    lease on the Keeper and Baser directories:

    1. readonly admission through a borrowed ReadSession (D-B2-1); the
       admission is also the orphan/missing-database predicate (advisor
       #1677): a store that a writable open would repair is refused here;
    2. a fresh PublicPlan from the admitted marker, the frozen paths and the
       row digest; "plan" returns it; an absent row is OOBI_NOT_FOUND, or
       STALE_CONFIRMATION for a token approval; a token is compared in
       constant time against the fresh plan (stale 5, nothing opened writable);
    3. the readonly phase closes; a close failure aborts before writable
       setup (internal, cleanup failed);
    4. a Baser-only writable open on the same revalidated path (no Keeper
       write, no Habery, no Signator, no reconfigure), the row digest
       rechecked, then exactly one ``db.oobis.rem``. Any failure after the
       writable open reports local unknown (ADR-004:180-185)."""
    if not isinstance(request, OobiCleanRequest):
        raise TypeError("request must be an OobiCleanRequest")
    paths = MappingProxyType(store_paths(request.keystore))
    stage = "oobi-clean"
    url = request.oobi

    def body(scope):
        from .identifiers import open_readonly_keystore
        from .planning import confirmation_token, token_matches
        from .storage import CloseFailed, ReadSession
        session = scope.own(ReadSession())
        view = open_readonly_keystore(scope, request.keystore, credential, session=session)
        if view.ks.path != paths["ks"] or view.db.path != paths["db"]:
            raise _Refused("STORE_PATH_CHANGED", resource_type="keystore")
        aeid = view.ks.gbls.get("aeid")
        digest = oobi_row_digest(url, view.db.oobis.get(keys=(url,)))
        plan = oobi_clean_plan(aeid=aeid, paths=paths, url=url, digest=digest)
        view = None
        if request.approval == "token":
            if digest is None or not token_matches(confirmation_token(plan), request.token):
                raise _Refused("STALE_CONFIRMATION", argument="--confirm-token", resource_type="oobi")
        elif digest is None:
            raise _Refused("OOBI_NOT_FOUND", argument="--oobi", resource_type="oobi")
        if request.approval == "plan":
            return ServiceOutcome(value=plan.to_dict(), failure=None, observation=_observation(stage))
        try:
            session.close()
        except CloseFailed:
            raise _Refused("READONLY_CLOSE_FAILED", cleanup="failed") from None
        return _remove(scope, digest)

    def _remove(scope, digest):
        from ...db.basing import Baser
        store = Baser(name=request.keystore.name, base=request.keystore.base, temp=False, reopen=False)
        store.path = paths["db"]
        scope.own(store)                     # owned before it can open (ADR-005 §4)
        # from here on every typed failure reports local unknown; an escape is
        # INTERNAL_ERROR with the runner's unknown observation
        store.reopen(reuse=True)
        if store.path != paths["db"] or getattr(store, "readonly", False):
            raise _Refused("STORE_PATH_CHANGED", local="unknown", resource_type="keystore")
        if oobi_row_digest(url, store.oobis.get(keys=(url,))) != digest:
            raise _Refused("STALE_CONFIRMATION", local="unknown", resource_type="oobi")
        if not store.oobis.rem(keys=(url,)):
            raise _Refused("OOBI_NOT_PENDING", local="unknown", resource_type="oobi")
        return ServiceOutcome(value={"oobi": url, "deleted": True}, failure=None,
                              observation=_observation(stage, local="changed"))

    return _operation(request, _clean_access(paths, lock_root), body, stage=stage)
