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
    # W-29 local KEL lifecycle and its configuration (W-34)
    "CONFIG_UNSUPPORTED": "invalid_state",
    "CONFIG_INVALID": "invalid_state",
    "CONFIG_SECRET_FORBIDDEN": "invalid_input",
    "OPERATION_TIMEOUT": "deadline",
    "INTERRUPTED": "interrupted",
    "ALIAS_EXISTS": "invalid_state",
    "STATE_INVALID": "invalid_state",
    "KEYSTORE_INCOMPLETE": "invalid_state",
    "SIGNATOR_INVALID": "invalid_state",
    "NEXT_KEYS_MISMATCH": "invalid_state",
    "ROTATION_UNSUPPORTED": "invalid_state",
    "ESTABLISHMENT_ONLY": "invalid_state",
    "THRESHOLD_INVALID": "invalid_input",
    "MODE_NOT_LOCAL": "invalid_input",
    "EVENT_REJECTED": "invalid_state",
    "KEYSTORE_AUTH_FAILED": "authentication",
    "EVENT_NOT_ACCEPTED": "internal",
    # W-60 kli init (W-58 D-INIT-FRESH-PATH)
    "STORE_ROOTS_MIXED": "invalid_input",
    "STORE_TARGET_UNSUPPORTED": "invalid_input",
    "STORE_TARGET_MISSING": "missing_resource",
    "STORE_TARGET_CONFLICT": "invalid_state",
    "PASSPHRASE_NOT_APPLICABLE": "invalid_input",
    "INPUT_REQUIRED": "needs_input",
    "INIT_REJECTED": "invalid_state",
    "INIT_NOT_VERIFIED": "internal",
    "OOBI_RESOLUTION_FAILED": "verification",
    "WELL_KNOWN_AUTH_FAILED": "verification",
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


def refusal(exc):
    """(code, kind, local) of a lifecycle refusal raised outside an operation
    body (the human legacy binding), or None for any other exception."""
    if isinstance(exc, _Refused) and exc.code in FAILURE_KINDS:
        return exc.code, FAILURE_KINDS[exc.code], exc.local
    return None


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


# ---------------------------------------------------------------------------
# Lifecycle configuration (W-29 / W-34 explicit pre-effect Configer selection)
# ---------------------------------------------------------------------------

CONFIG_BRANCHES = ("F1", "F2", "F3", "F4")
CONFIG_INTERPRETATIONS = MappingProxyType({".json": "hjson", ".mgpk": "msgpack", ".cbor": "cbor"})
MAX_CONFIG_BYTES = 16 * 1024 * 1024
CONFIG_CHUNK_BYTES = 64 * 1024
CONFIG_URL_FIELDS = ("iurls", "durls", "wurls")
# ADR-003: a configuration that declares secret material is refused even when inert.
CONFIG_SECRET_KEYS = frozenset({"bran", "passcode", "salt", "seed", "secret", "secrets"})

class ConfigRefused(_Refused):
    """A fixed, public refusal of the selected configuration file. Carries a
    stable code only; never a path, content or decoder text."""

    def __init__(self, code, **details):
        if code not in FAILURE_KINDS:
            raise ValueError("unregistered configuration refusal")
        super().__init__(code, **details)
        self.kind = FAILURE_KINDS[code]


@dataclass(frozen=True)
class ConfigSelection:
    """The frozen pre-effect choice of one Configer file (W-34 F1–F4):
    the logical spelling (used for the extension), its canonical physical
    target (used for the claim), the branch and whether a file exists."""
    logical_path: str
    physical_path: str
    branch: str
    presence: str
    name: str = ""
    base: str = ""
    head: str | None = None

    def __post_init__(self):
        if self.branch not in CONFIG_BRANCHES or self.presence not in ("present", "absent"):
            raise ValueError("invalid configuration selection")
        if (self.presence == "present") != (self.branch in ("F1", "F3")):
            raise ValueError("branch and presence disagree")


def config_filename(name):
    """Filer's filed name rule: append .json only when there is no extension."""
    root, ext = os.path.splitext(name)
    return name if ext else f"{name}.json"


def _accessible_file(path):
    return os.path.isfile(path) and os.access(path, os.F_OK | os.R_OK | os.W_OK)


def select_config(*, name, base="", head=None):
    """Select the Configer file a reuse-open would bind, without opening or
    creating anything (W-34 explicit pre-effect rule, supervisor #1943):

    - F1: the primary exists and is a readable/writable file;
    - F2: the primary is absent and creatable;
    - F3: the primary is absent and not creatable, and the alternate is an
      existing readable/writable file;
    - F4: the primary is absent and not creatable, and the alternate is
      absent and creatable.

    An existing primary without access (HIO's F5/F6), an existing
    inaccessible or non-file alternate, a dangling link or an uncreatable
    F4 target is refused before effects. ``head`` None is the class
    default; "" stays relative to the working directory."""
    from ...app.configing import Configer
    from .storage import canonical_path, creatable
    if not isinstance(name, str) or not name or not isinstance(base, str):
        raise ConfigRefused("CONFIG_UNSUPPORTED")
    if head is not None and not isinstance(head, str):
        raise ConfigRefused("CONFIG_UNSUPPORTED")
    coords = (name, base, head)
    fname = config_filename(name)
    if os.path.isabs(fname):
        raise ConfigRefused("CONFIG_UNSUPPORTED")
    head = Configer.HeadDirPath if head is None else head
    primary = os.path.abspath(os.path.expanduser(os.path.join(head, Configer.TailDirPath, base, fname)))
    alternate = os.path.abspath(os.path.expanduser(os.path.join(Configer.AltHeadDirPath, Configer.AltTailDirPath,
                                                                base, fname)))
    if os.path.exists(primary):
        if not _accessible_file(primary):
            raise ConfigRefused("CONFIG_UNSUPPORTED")
        return ConfigSelection(primary, canonical_path(primary), "F1", "present", *coords)
    if os.path.lexists(primary):
        raise ConfigRefused("CONFIG_UNSUPPORTED")
    if creatable(primary):
        return ConfigSelection(primary, canonical_path(primary), "F2", "absent", *coords)
    if os.path.exists(alternate):
        if not _accessible_file(alternate):
            raise ConfigRefused("CONFIG_UNSUPPORTED")
        return ConfigSelection(alternate, canonical_path(alternate), "F3", "present", *coords)
    if os.path.lexists(alternate) or not creatable(alternate):
        raise ConfigRefused("CONFIG_UNSUPPORTED")
    return ConfigSelection(alternate, canonical_path(alternate), "F4", "absent", *coords)


def _check_budget(budget):
    if budget is None:
        return
    if budget.cancel.requested:
        raise ConfigRefused("INTERRUPTED")
    if budget.expired():
        raise ConfigRefused("OPERATION_TIMEOUT")


def _read_selected(selection, budget):
    """Bounded raw bytes of the selected existing file through an ordinary
    noncreating readonly descriptor, with its (device, inode) identity. The
    logical spelling must still resolve to the frozen physical file."""
    import stat
    _check_budget(budget)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(selection.logical_path, flags)
    except FileNotFoundError:
        raise ConfigRefused("STALE_CONFIRMATION") from None
    except OSError:
        raise ConfigRefused("CONFIG_UNSUPPORTED") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ConfigRefused("CONFIG_UNSUPPORTED")
        try:
            physical = os.stat(selection.physical_path)
        except OSError:
            raise ConfigRefused("STALE_CONFIRMATION") from None
        if (physical.st_dev, physical.st_ino) != (st.st_dev, st.st_ino):
            raise ConfigRefused("STALE_CONFIRMATION")
        chunks, total = [], 0
        while True:
            _check_budget(budget)
            chunk = os.read(fd, CONFIG_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_CONFIG_BYTES:
                raise ConfigRefused("CONFIG_UNSUPPORTED")
            chunks.append(chunk)
        _check_budget(budget)
        return b"".join(chunks), (st.st_dev, st.st_ino)
    finally:
        os.close(fd)


def decode_config(raw, logical_path):
    """Configer.get's interpretation of the selected bytes (configing.py
    171-216, human=True): empty is {} before the extension switch; .json is
    HJSON, .mgpk msgpack, .cbor CBOR; any other nonempty file is refused.
    The decoded value must be a mapping. Returns (interpretation, data)."""
    if not raw:
        return "empty", {}
    ext = os.path.splitext(logical_path)[1]
    interpretation = CONFIG_INTERPRETATIONS.get(ext)
    if interpretation is None:
        raise ConfigRefused("CONFIG_UNSUPPORTED")
    from ...app import configing          # the very decoders Configer.get calls (ADR-006 §1: no direct import)
    try:
        if interpretation == "hjson":
            data = configing.hjson.loads(raw.decode("utf-8"))
        elif interpretation == "msgpack":
            data = configing.msgpack.loads(raw)
        else:
            data = configing.cbor.loads(raw)
    except Exception:  # noqa: BLE001 - decoder text is never exposed
        raise ConfigRefused("CONFIG_INVALID") from None
    from collections.abc import Mapping
    if not isinstance(data, Mapping):
        raise ConfigRefused("CONFIG_INVALID")
    return interpretation, data


def _declares_secret(value, depth=0):
    from collections.abc import Mapping
    if depth > 64:
        raise ConfigRefused("CONFIG_INVALID")
    if isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(key, str) and key.lower() in CONFIG_SECRET_KEYS:
                return True
            if _declares_secret(item, depth + 1):
                return True
    elif isinstance(value, (list, tuple)):
        return any(_declares_secret(item, depth + 1) for item in value)
    return False


def _valid_dt(value):
    from ...help.helping import fromIso8601
    if not isinstance(value, str):
        raise ConfigRefused("CONFIG_INVALID")
    try:
        fromIso8601(value)
    except Exception:  # noqa: BLE001 - fixed refusal, no parser text
        raise ConfigRefused("CONFIG_INVALID") from None


def _url_list(value):
    if not isinstance(value, (list, tuple)) or not all(isinstance(url, str) for url in value):
        raise ConfigRefused("CONFIG_INVALID")
    return tuple(value)


def config_effects(data, *, alias=None):
    """The reached public effects of a decoded configuration (habbing.py
    851-865 global dated OOBI queues; 1198-1225 the new Hab's dated named
    section, reached only at inception). Validates every reached shape: a
    present global ``dt`` must be ISO-8601 even with no URL lists. Returns
    (global_urls_effect, named_endpoint_effect)."""
    from collections.abc import Mapping
    if _declares_secret(data):
        raise ConfigRefused("CONFIG_SECRET_FORBIDDEN")
    global_urls = False
    if "dt" in data:
        _valid_dt(data["dt"])
        for field in CONFIG_URL_FIELDS:
            if field in data and _url_list(data[field]):
                global_urls = True
    named = False
    if alias is not None and alias in data:
        section = data[alias]
        if not isinstance(section, Mapping):
            raise ConfigRefused("CONFIG_INVALID")
        if "dt" in section:
            _valid_dt(section["dt"])
            if "curls" in section:
                _url_list(section["curls"])
            named = True
    return global_urls, named


class ConfigSnapshot:
    """The private frozen meaning of the selected file: selection, raw bytes,
    identity and decoded map. Redacted repr; not copyable or serializable;
    the bytes never reach public plan or result data."""
    __slots__ = ("selection", "interpretation", "identity", "_raw", "_data")

    def __init__(self, selection, interpretation, identity, raw, data):
        object.__setattr__(self, "selection", selection)
        object.__setattr__(self, "interpretation", interpretation)
        object.__setattr__(self, "identity", identity)
        object.__setattr__(self, "_raw", bytes(raw))
        object.__setattr__(self, "_data", data)

    def __setattr__(self, key, value):
        raise AttributeError("ConfigSnapshot is immutable")

    def __repr__(self):
        return f"ConfigSnapshot(branch={self.selection.branch!r}, presence={self.selection.presence!r}, <redacted>)"

    def __reduce_ex__(self, protocol):
        raise TypeError("ConfigSnapshot is not serializable")

    def __copy__(self):
        raise TypeError("ConfigSnapshot is not copyable")

    def __deepcopy__(self, memo):
        raise TypeError("ConfigSnapshot is not copyable")

    @property
    def raw(self):
        return self._raw

    def decoded(self):
        """A defensive deep copy of the decoded map."""
        import copy
        return copy.deepcopy(self._data)

    def effects(self, *, alias=None):
        return config_effects(self._data, alias=alias)

    def same_meaning(self, other):
        return (isinstance(other, ConfigSnapshot) and other.selection == self.selection
                and other.interpretation == self.interpretation and other._raw == self._raw
                and other.identity == self.identity)

    def projection(self, *, alias=None):
        """The closed public W-34 configuration object."""
        global_urls, named = self.effects(alias=alias)
        return {"logical_path": self.selection.logical_path, "physical_path": self.selection.physical_path,
                "branch": self.selection.branch, "presence": self.selection.presence,
                "interpretation": self.interpretation, "global_urls_effect": global_urls,
                "named_endpoint_effect": named}

    def carrier(self):
        """The private configuration_snapshot carried through LegacyDelegation."""
        return {"logical_path": self.selection.logical_path, "physical_path": self.selection.physical_path,
                "branch": self.selection.branch, "presence": self.selection.presence,
                "interpretation": self.interpretation, "human": True, "bytes": self._raw,
                "identity": self.identity,
                "name": self.selection.name, "base": self.selection.base, "head": self.selection.head}


def snapshot_config(selection, *, budget=None):
    """Observe the selected file once (no Configer, no create): an absent
    selection must still be absent; a present one is read with the bounded
    noncreating descriptor and decoded with Configer.get's rules."""
    if not isinstance(selection, ConfigSelection):
        raise TypeError("selection must be a ConfigSelection")
    if selection.presence == "absent":
        _check_budget(budget)
        if os.path.lexists(selection.logical_path) or os.path.lexists(selection.physical_path):
            raise ConfigRefused("STALE_CONFIRMATION")
        return ConfigSnapshot(selection, "empty", None, b"", {})
    raw, identity = _read_selected(selection, budget)
    interpretation, data = decode_config(raw, selection.logical_path)
    config_effects(data)                       # shape and secret checks before anything is bound
    return ConfigSnapshot(selection, interpretation, identity, raw, data)


def snapshot_from_carrier(carrier):
    """Rebuild the frozen snapshot from its delegation carrier by pure
    decoding of the same immutable bytes (no file read), keeping the
    observed (st_dev, st_ino) so a same-bytes replacement stays stale."""
    selection = ConfigSelection(carrier["logical_path"], carrier["physical_path"], carrier["branch"],
                                carrier["presence"], carrier["name"], carrier["base"], carrier["head"])
    raw = bytes(carrier["bytes"])
    interpretation, data = decode_config(raw, selection.logical_path)
    if interpretation != carrier["interpretation"]:
        raise ConfigRefused("STALE_CONFIRMATION")
    identity = carrier["identity"]
    return ConfigSnapshot(selection, interpretation, None if identity is None else tuple(identity), raw, data)


def revalidate_config(snapshot, *, budget=None):
    """Under the exclusive lease, before any writable or creating open: the
    whole selection is recomputed from its coordinates and must be equal,
    then the file is observed again and must carry the same bytes (and, for
    an existing file, the same identity). Drift is stale, never a new
    selection or a late claim."""
    sel = snapshot.selection
    try:
        again = select_config(name=sel.name, base=sel.base, head=sel.head)
    except ConfigRefused:
        raise ConfigRefused("STALE_CONFIRMATION") from None
    if again != sel:
        raise ConfigRefused("STALE_CONFIRMATION")
    fresh = snapshot_config(snapshot.selection, budget=budget)
    if fresh.interpretation != snapshot.interpretation or fresh.raw != snapshot.raw:
        raise ConfigRefused("STALE_CONFIRMATION")
    if snapshot.identity is not None and fresh.identity != snapshot.identity:
        raise ConfigRefused("STALE_CONFIRMATION")
    return fresh


class FrozenConfigView:
    """The CLI-owned duck-typed configuration handed to Habery(cf=...)
    (W-34; advisor W-34/Q1 Addendum B4): get() returns a defensive copy of
    the frozen decoded map; opened, truthy, temp False and a no-op close.
    It never touches the real file, which its own owner closes."""
    __slots__ = ("_snapshot",)
    temp = False
    opened = True

    def __init__(self, snapshot):
        if not isinstance(snapshot, ConfigSnapshot):
            raise TypeError("snapshot must be a ConfigSnapshot")
        object.__setattr__(self, "_snapshot", snapshot)

    def __setattr__(self, key, value):
        raise AttributeError("FrozenConfigView is immutable")

    def __bool__(self):
        return True

    def __repr__(self):
        return "FrozenConfigView(<redacted>)"

    def __reduce_ex__(self, protocol):
        raise TypeError("FrozenConfigView is not serializable")

    def get(self, human=None):
        return self._snapshot.decoded()

    def close(self, clear=False):
        return True


class _OwnedFd:
    """An owned raw descriptor: closed once by its owner."""

    def __init__(self, fd):
        self.fd = fd

    def close(self):
        fd, self.fd = self.fd, None
        if fd is not None:
            os.close(fd)


def open_config_resource(scope, snapshot, *, name, base=""):
    """After consent and under the exact claim: open the real selected file.
    F1/F3 preset the path and reuse-open exactly that file (no remake, no
    chmod, no fallback); F2/F4 create it with O_EXCL at the frozen target,
    set Configer.Perm through the descriptor, close, then reuse-open. The
    identity and bytes are verified before any store opens. Every resource
    is owned by ``scope`` before it can open. EEXIST is stale."""
    from ...app.configing import Configer
    sel = snapshot.selection
    cf = Configer(name=name, base=base, temp=False, reopen=False)
    scope.own(cf)
    if sel.presence == "absent":
        parent = os.path.dirname(sel.physical_path)
        os.makedirs(parent, exist_ok=True)
        try:
            fd = os.open(sel.physical_path, os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_CLOEXEC", 0), 0o600)
        except FileExistsError:
            raise ConfigRefused("STALE_CONFIRMATION") from None
        owned = scope.own(_OwnedFd(fd))
        os.fchmod(fd, Configer.Perm)
        owned.close()
    cf.path = sel.logical_path
    cf.reopen(reuse=True)
    if not cf.opened or cf.path != sel.logical_path:
        raise ConfigRefused("STALE_CONFIRMATION")
    st = os.fstat(cf.file.fileno())
    physical = os.stat(sel.physical_path)
    if (st.st_dev, st.st_ino) != (physical.st_dev, physical.st_ino):
        raise ConfigRefused("STALE_CONFIRMATION")
    if snapshot.identity is not None and (st.st_dev, st.st_ino) != snapshot.identity:
        raise ConfigRefused("STALE_CONFIRMATION")
    cf.file.seek(0)
    if cf.file.read(MAX_CONFIG_BYTES + 1) != snapshot.raw:
        raise ConfigRefused("STALE_CONFIRMATION")
    return cf


# ---------------------------------------------------------------------------
# Local KEL lifecycle: incept / rotate / interact (W-29; W-34 T1–T5)
# ---------------------------------------------------------------------------

LIFECYCLE_OPERATIONS = MappingProxyType({"incept": "kel.incept", "rotate": "kel.rotate", "interact": "kel.interact"})
MANAGER_DEFAULTS_DOMAIN = b"kli-manager-defaults-v1"
KEL_STATE_DOMAIN = b"kli-kel-state-v1"
MANAGER_GLOBALS = ("aeid", "pidx", "algo", "salt", "tier")
SIGNER_MARKER = "__signatory__"
LIFECYCLE_EFFECTS = ("read", "local-write", "kel-irreversible")
LOCAL_CHECKS = ("keystore-admitted", "manager-globals-present", "signator-valid", "configuration-frozen",
                "oobi-queues-empty", "local-mode")
RESIDUE_WARNING = {"code": "REPLAY_RESIDUE",
                   "message": "the keystore holds a replay key set beyond the next rotation index; "
                              "rotation will use it"}


SUPPORTED_VERSIONS = ((1, 0), (2, 0))


def _version_pair(value):
    """None (the library default, unchanged by legacy) or a supported
    (major, minor) protocol version (public Versionage validation)."""
    if value is None:
        return None
    if (not isinstance(value, (tuple, list)) or len(value) != 2
            or not all(isinstance(v, int) and not isinstance(v, bool) for v in value)
            or (value[0], value[1]) not in SUPPORTED_VERSIONS):
        raise ValueError("version must be a supported (major, minor) pair")
    return (value[0], value[1])


def _versionage(pair):
    from ...kering import Version, Versionage
    return Version if pair is None else Versionage(major=pair[0], minor=pair[1])


def default_version():
    from ...kering import Version
    return (Version.major, Version.minor)


def _freeze_json(value, depth=0):
    """Deep-frozen JSON data (anchor seals): dicts become read-only maps."""
    if depth > 64:
        raise ValueError("data is nested too deeply")
    if isinstance(value, dict):
        if not all(isinstance(k, str) for k in value):
            raise ValueError("data keys must be strings")
        return MappingProxyType({k: _freeze_json(v, depth + 1) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_json(v, depth + 1) for v in value)
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    raise ValueError("data must be JSON")


def _thaw_json(value):
    if isinstance(value, MappingProxyType):
        return {k: _thaw_json(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [_thaw_json(v) for v in value]
    return value


def _sith(value, label):
    """A signing threshold as the library takes it: None, a nonnegative int,
    a string (hex or fractional) or a (nested) list of weights."""
    if value is None or isinstance(value, str):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, (list, tuple)):
        return _freeze_json(list(value))
    raise ValueError(f"{label} is not a threshold")


def _count(value, label, *, minimum, optional=True):
    if value is None and optional:
        return None
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise ValueError(f"{label} must be an integer of at least {minimum}")
    return value


def _strings(value, label):
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)) or not all(isinstance(v, str) and v for v in value):
        raise ValueError(f"{label} must be a list of identifiers")
    return tuple(value)


def _data(value):
    if value is None:
        return None
    if not isinstance(value, (list, tuple)):
        raise ValueError("data must be a list")
    return _freeze_json(list(value))


def incept_intent(*, transferable, icount, isith, ncount, nsith, toad, wits, delpre, est_only, data, version):
    """The merged, validated inception intent (W-34 incept row), frozen."""
    if not isinstance(transferable, bool) or not isinstance(est_only, bool):
        raise ValueError("transferable and est_only are booleans")
    if delpre is not None and (not isinstance(delpre, str) or not delpre):
        raise ValueError("delpre must be an identifier")
    toad = None if toad is None else _count(toad, "toad", minimum=0)
    return MappingProxyType({
        "transferable": transferable, "icount": _count(icount, "icount", minimum=1, optional=False),
        "isith": _sith(isith, "isith"), "ncount": _count(ncount, "ncount", minimum=0),
        "nsith": _sith(nsith, "nsith"), "toad": toad, "wits": _strings(wits, "wits"), "delpre": delpre,
        "est_only": est_only, "data": _data(data), "version": _version_pair(version)})


def rotate_intent(*, isith, nsith, ncount, toad, wits, cuts, adds, data, version):
    """The merged, validated rotation intent (B4 already applied), frozen."""
    toad = None if toad is None else _count(toad, "toad", minimum=0)
    return MappingProxyType({
        "isith": _sith(isith, "isith"), "nsith": _sith(nsith, "nsith"), "ncount": _count(ncount, "ncount", minimum=0),
        "toad": toad, "wits": _strings(wits, "wits"), "cuts": _strings(cuts, "cuts"), "adds": _strings(adds, "adds"),
        "data": _data(data), "version": _version_pair(version)})


def interact_intent(*, data, version):
    return MappingProxyType({"data": _data(data), "version": _version_pair(version)})


# W-34:31 / W-39: the typed path emits only the library default (v2); an
# explicit v1 publication stays the human legacy mode (machine: unsupported 2).
TYPED_VERSION = (2, 0)


def intent_not_local(kind, intent):
    """The intent-level reasons a request leaves the local subset (witnesses,
    delegation, an explicit non-v2 protocol version); empty when local so
    far. Stored state is checked separately under the lease."""
    reasons = []
    if intent["version"] is not None and tuple(intent["version"]) != TYPED_VERSION:
        reasons.append("protocol-version")
    if kind == "incept":
        if intent["wits"] or (intent["toad"] or 0) != 0:
            reasons.append("witnesses")
        if intent["delpre"] is not None:
            reasons.append("delegation")
    elif kind == "rotate":
        if intent["wits"] or intent["cuts"] or intent["adds"] or (intent["toad"] or 0) != 0:
            reasons.append("witnesses")
    return tuple(reasons)


def _check_threshold(sith, count, *, label, minimum):
    """Pre-effect mirror of eventing.incept/rotate threshold validation."""
    from ...core.coring import Tholder
    try:
        tholder = Tholder(sith=_thaw_json(sith) if isinstance(sith, tuple) else sith)
    except Exception:  # noqa: BLE001 - fixed refusal
        raise _Refused("THRESHOLD_INVALID", argument=label) from None
    if tholder.num is not None and tholder.num < minimum:
        raise _Refused("THRESHOLD_INVALID", argument=label)
    if tholder.size > count:
        raise _Refused("THRESHOLD_INVALID", argument=label)


def _check_incept_thresholds(intent):
    from math import ceil
    icount = intent["icount"]
    if not intent["transferable"]:
        if icount != 1:
            raise _Refused("THRESHOLD_INVALID", argument="--icount")
        ncount, nsith = 0, "0"
    else:
        ncount = intent["ncount"] if intent["ncount"] is not None else icount
        nsith = intent["nsith"] if intent["nsith"] is not None else intent["isith"]
    isith = intent["isith"] if intent["isith"] is not None else max(1, ceil(icount / 2))
    _check_threshold(isith, icount, label="--isith", minimum=1)
    if nsith is None:
        nsith = max(0, ceil(ncount / 2))
    _check_threshold(nsith, ncount, label="--nsith", minimum=0)


def _check_rotate_thresholds(intent, new_count, prior_next_count):
    ncount = intent["ncount"] if intent["ncount"] is not None else prior_next_count
    if intent["isith"] is not None:
        _check_threshold(intent["isith"], new_count, label="--isith", minimum=1)
    if intent["nsith"] is not None:
        _check_threshold(intent["nsith"], ncount, label="--nsith", minimum=0)


@dataclass(frozen=True, kw_only=True)
class LifecycleRequest(OperationRequest):
    """One local KEL mutation. ``kind`` is incept, rotate or interact;
    ``intent`` the frozen validated intent; ``config`` the private frozen
    configuration snapshot; ``approval`` plan, yes or token."""
    operation: str = ""
    kind: str
    keystore: object
    alias: str
    intent: MappingProxyType
    config: object
    approval: str = "plan"
    token: object = None

    def __post_init__(self):
        if self.kind not in LIFECYCLE_OPERATIONS:
            raise ValueError("kind must be incept, rotate or interact")
        object.__setattr__(self, "operation", LIFECYCLE_OPERATIONS[self.kind])
        super().__post_init__()
        from .identifiers import KeystoreSelector
        if not isinstance(self.keystore, KeystoreSelector):
            raise TypeError("keystore must be a KeystoreSelector")
        if (not isinstance(self.alias, str) or not self.alias
                or any(ord(c) < 0x20 or ord(c) == 0x7f for c in self.alias)):
            raise ValueError("alias must be a nonempty string without control characters")
        if not isinstance(self.intent, MappingProxyType):
            raise TypeError("intent must be a frozen intent")
        if not isinstance(self.config, ConfigSnapshot):
            raise TypeError("config must be a ConfigSnapshot")
        if self.approval not in ("plan", "yes", "token"):
            raise ValueError("approval must be plan, yes or token")
        if (self.approval == "token") != isinstance(self.token, str) or (self.token is not None and not self.token):
            raise ValueError("a token approval needs exactly one nonempty token")

    def __repr__(self):
        return (f"LifecycleRequest(kind={self.kind!r}, keystore={self.keystore!r}, alias={self.alias!r}, "
                f"approval={self.approval!r}, config=<redacted>)")


def lifecycle_claims(paths, config_path):
    """Exclusive claims on the Keeper, Baser and the selected Configer file
    (physical target), canonical, deduplicated by identity and sorted by
    identity (the W-36 delegation order). Shared by the local operation and
    the human legacy delegation profile."""
    from .storage import canonical_path
    claims = {}
    for kind, path in (("ks", paths["ks"]), ("db", paths["db"]), ("cf", config_path)):
        path = canonical_path(path)
        identity = lock_identity(path=path)
        claims.setdefault(identity, ResourceClaim(kind=kind, path=path, mode=AccessMode.WRITE, identity=identity))
    return tuple(claims[k] for k in sorted(claims, key=lambda i: i.encode("ascii")))


def lifecycle_access(request, paths, lock_root):
    return AccessProfile(claims=lifecycle_claims(paths, request.config.selection.physical_path), lock_root=lock_root)


def thaw_json(value):
    """Plain mutable copy of frozen JSON-like data (mappings, tuples)."""
    return _thaw_json(value)


def manager_defaults_anchor(ks):
    """W-34 incept root-defaults anchor: {pidx, algo, tier} only, never the salt."""
    from .planning import Anchor, canonical_bytes
    import hashlib
    pidx = ks.gbls.get("pidx")
    projection = {"pidx": int(pidx, 16), "algo": ks.gbls.get("algo"), "tier": ks.gbls.get("tier")}
    digest = hashlib.sha256(MANAGER_DEFAULTS_DOMAIN + b"\x00" + canonical_bytes(projection)).hexdigest()
    return Anchor(store="keeper", aid=None, sn=None, said=None, public_state_digest=digest, exists=True)


def _state_projection(state):
    return {"i": state.i, "s": state.s, "d": state.d, "et": state.et, "kt": _jsonable(state.kt),
            "k": list(state.k), "nt": _jsonable(state.nt), "n": list(state.n), "bt": state.bt,
            "b": list(state.b), "c": list(state.c), "di": state.di}


def _jsonable(value):
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    return value


def kel_anchor(db, pre):
    from .planning import Anchor, _digest
    state = db.states.get(keys=pre)
    if state is None:
        return Anchor("kel", pre, None, None, None, False)
    return Anchor("kel", pre, int(state.s, 16), state.d, _digest(KEL_STATE_DOMAIN, _state_projection(state)), True)


class _Observed:
    """What the readonly (or re-read writable) phase saw; compared whole."""

    def __init__(self, *, aeid, anchors, targets, pre, residue, parameters, reasons):
        self.aeid = aeid
        self.anchors = anchors
        self.targets = targets
        self.pre = pre
        self.residue = residue
        self.parameters = parameters
        self.reasons = reasons


def _check_globals(ks):
    for key in MANAGER_GLOBALS:
        try:
            if ks.gbls.get(key) is None:
                raise _Refused("KEYSTORE_INCOMPLETE", resource_type="keystore")
        except _Refused:
            raise
        except Exception:  # noqa: BLE001 - undecodable row
            raise _Refused("STATE_INVALID", resource_type="keystore") from None


def _check_signator(ks, db):
    """T3 (advisor W-29/Q2 A4): an existing hidden signator marker with
    accepted non-transferable state, a readable KEL head and its signing key
    present. An absent marker would make setup create one: not local."""
    from ...core.coring import Prefixer
    try:
        spre = db.hbys.get(keys=SIGNER_MARKER)
        if spre is None:
            raise _Refused("SIGNATOR_INVALID", resource_type="keystore")
        state = db.states.get(keys=spre)
        if state is None or Prefixer(qb64=spre).transferable:
            raise _Refused("SIGNATOR_INVALID", resource_type="keystore")
        sn = int(state.s, 16)
        if db.kels.getLast(keys=spre, on=sn) is None or not state.k:
            raise _Refused("SIGNATOR_INVALID", resource_type="keystore")
        if ks.getVal(db=ks.pris.sdb, key=state.k[0].encode("utf-8")) is None:      # presence only
            raise _Refused("SIGNATOR_INVALID", resource_type="keystore")
    except _Refused:
        raise
    except Exception:  # noqa: BLE001 - damaged rows are invalid state
        raise _Refused("SIGNATOR_INVALID", resource_type="keystore") from None


def _keys_present(ks, pubs):
    """W-29/Q2 B4 (#2100/#2103): every public key the event will be signed
    with has its private key stored: presence only, never decrypted."""
    pubs = list(pubs)
    if not pubs:
        return False
    try:
        return all(ks.getVal(db=ks.pris.sdb, key=pub.encode("utf-8")) is not None for pub in pubs)
    except Exception:  # noqa: BLE001 - a damaged row is a missing key
        return False


def _queues_empty(db):
    return next(iter(db.oobis.getTopItemIter()), None) is None and next(iter(db.woobi.getTopItemIter()), None) is None


def _target(db, ks, request):
    """rotate/interact: the local target's prefix and anchors, or reasons it
    is not local (group, witnessed, delegated)."""
    from .identifiers import select_habitat
    habord = select_habitat(db, request.alias)
    pre = habord.hid
    reasons = []
    if getattr(habord, "mid", None) or getattr(habord, "sid", None):
        raise _Refused("MODE_NOT_LOCAL", reasons="group")     # a group event is coordinated, never local
    state = db.states.get(keys=pre)
    if state is None:
        raise _Refused("STATE_INVALID", resource_type="state")
    if state.b:
        reasons.append("witnesses")
    if state.di:
        reasons.append("delegation")
    return pre, state, reasons


def _observe(ks, db, request, *, writable=False):
    """T1, T3, T4 and the target/alias facts, from raw rows only."""
    from .planning import keeper_anchor
    _check_globals(ks)
    _check_signator(ks, db)
    reasons = list(intent_not_local(request.kind, request.intent))
    alias = request.alias if request.kind == "incept" else None
    global_urls, named = request.config.effects(alias=alias)
    if global_urls:
        reasons.append("configuration-oobis")
    if named:
        reasons.append("configuration-endpoint")
    if not _queues_empty(db):
        reasons.append("pending-oobis")
    aeid = ks.gbls.get("aeid")
    intent = request.intent
    parameters = {"alias": request.alias, "configuration": request.config.projection(alias=alias),
                  "version": "{}.{}".format(*(intent["version"] or default_version()))}
    residue = False
    if request.kind == "incept":
        if db.names.get(keys=("", request.alias)) is not None:
            raise _Refused("ALIAS_EXISTS", argument="--alias", resource_type="alias")
        _check_incept_thresholds(intent)
        parameters.update({"alias_absent": True, "transferable": intent["transferable"],
                           "icount": intent["icount"], "isith": _thaw_json(intent["isith"]),
                           "ncount": intent["ncount"], "nsith": _thaw_json(intent["nsith"]),
                           "toad": intent["toad"], "est_only": intent["est_only"],
                           "data": _thaw_json(intent["data"])})
        anchors = (manager_defaults_anchor(ks),)
        targets, pre = (), None
    else:
        pre, state, more = _target(db, ks, request)
        reasons.extend(more)
        if request.kind == "rotate" and not more:
            from .storage import rotation_integrity
            if not state.n or not state.k:
                raise _Refused("ROTATION_UNSUPPORTED", resource_type="aid")
            integrity = rotation_integrity(ks, db, pre)
            if not integrity.checked:
                raise _Refused("ROTATION_UNSUPPORTED", resource_type="aid")
            if not integrity.digests_match:
                raise _Refused("NEXT_KEYS_MISMATCH", resource_type="aid")
            residue = integrity.residue
            sit = ks.sits.get(keys=pre)
            if not _keys_present(ks, sit.nxt.pubs):      # the next keys sign the rotation
                raise _Refused("KEYSTORE_INCOMPLETE", resource_type="aid")
            _check_rotate_thresholds(intent, len(state.n), len(state.n))
            parameters.update({"isith": _thaw_json(intent["isith"]), "nsith": _thaw_json(intent["nsith"]),
                               "ncount": intent["ncount"], "data": _thaw_json(intent["data"])})
        elif request.kind == "interact" and not more:
            from ...kering import TraitDex
            if TraitDex.EstOnly in state.c:
                raise _Refused("ESTABLISHMENT_ONLY", resource_type="aid")
            if not _keys_present(ks, state.k):           # the current keys sign the interaction
                raise _Refused("KEYSTORE_INCOMPLETE", resource_type="aid")
            parameters.update({"data": _thaw_json(intent["data"])})
        anchors = (keeper_anchor(ks, pre), kel_anchor(db, pre))
        targets = (pre,)
    return _Observed(aeid=aeid, anchors=anchors, targets=targets, pre=pre, residue=residue,
                     parameters=parameters, reasons=tuple(dict.fromkeys(reasons)))


def lifecycle_plan(request, paths, observed):
    from .planning import Checks, PublicPlan, keystore_ref
    state = "encrypted" if observed.aeid else "unencrypted"
    ref = keystore_ref(state=state, aeid=observed.aeid or None, paths={"ks": paths["ks"], "db": paths["db"],
                                                                         "reg": None})
    performed = LOCAL_CHECKS + (("alias-absent", "thresholds-valid") if request.kind == "incept" else
                                ("target-local", "signing-keys-present") + (
                                    ("next-keys-match", "thresholds-valid") if request.kind == "rotate"
                                    else ("not-establishment-only",)))
    return PublicPlan(operation=request.operation, keystore_ref=ref, targets=observed.targets,
                      anchors=observed.anchors, parameters=MappingProxyType(observed.parameters),
                      planned_effects=LIFECYCLE_EFFECTS, checks=Checks(performed=performed, deferred=()))


def _readback(hby, pre):
    """Exact accepted evidence (W-34): state sn/said, the KEL row at sn, the
    first-seen ordinal and the stored event bytes with the matching SAID."""
    db = hby.db
    state = db.states.get(keys=pre)
    if state is None:
        raise _Refused("EVENT_NOT_ACCEPTED", local="changed")
    sn = int(state.s, 16)
    said = db.kels.getLast(keys=pre, on=sn)
    if said is None or said != state.d:
        raise _Refused("EVENT_NOT_ACCEPTED", local="changed")
    if db.fons.get(keys=(pre, said)) is None:
        raise _Refused("EVENT_NOT_ACCEPTED", local="changed")
    serder = db.evts.get(keys=(pre, said))
    if serder is None or serder.said != said or serder.pre != pre or serder.sn != sn:
        raise _Refused("EVENT_NOT_ACCEPTED", local="changed")
    return {"aid": pre, "sn": sn, "said": said, "ilk": serder.ilk, "public_keys": list(state.k)}


def open_owned_stores(scope, *, name, base, paths, config, version):
    """The accepted custody order (W-34:114, architect #2097/#2149), shared by
    the typed commit and the human legacy binding:

    1. closed Keeper and Baser with preset admitted paths, each independently
       owned; a missing environment is refused before any open (#2153);
    2. the real selected configuration file (opened, or O_EXCL-created);
    3. Habery constructed over the still-closed stores (its setup is
       deferred) with the frozen configuration view, and owned;
    4. the same Keeper/Baser objects reopen writable in place; paths checked.

    The caller runs the public ``hby.setup`` exactly once. LIFO draining
    closes the Habery, then the Baser and the Keeper independently, so a
    store close failure inside ``Habery.close`` never skips the other store
    (LMDBer.close is idempotent)."""
    from ...app.habbing import Habery
    from ...app.keeping import Keeper
    from ...db.basing import Baser
    ks = Keeper(name=name, base=base, temp=False, reopen=False)
    ks.path = paths["ks"]
    scope.own(ks)
    db = Baser(name=name, base=base, temp=False, reopen=False)
    db.path = paths["db"]
    scope.own(db)                                  # owned before anything can open (ADR-005 §4)
    open_config_resource(scope, config, name=config.selection.name, base=config.selection.base)
    hby = Habery(name=name, base=base, temp=False, ks=ks, db=db, cf=FrozenConfigView(config), version=version)
    scope.own(hby)
    if hby.inited:
        raise _Refused("STORE_PATH_CHANGED", local="unknown", resource_type="keystore")
    _check_budget(scope.budget)
    # architect #2153: only the admitted existing environments are reused; a
    # missing one is refused here, never created, remade or fallen back from
    for role in ("ks", "db"):
        if not os.path.isfile(os.path.join(paths[role], "data.mdb")):
            raise _Refused("KEYSTORE_INCOMPLETE", resource_type="keystore")
    ks.reopen(readonly=False, reuse=True)
    db.reopen(readonly=False, reuse=True)
    if ks.path != paths["ks"] or db.path != paths["db"] or ks.readonly or db.readonly:
        raise _Refused("STORE_PATH_CHANGED", local="unknown", resource_type="keystore")
    return hby


def lifecycle_operation(request, *, credential=None, lock_root=None):
    """Plan, or check-then-commit, one local incept/rotate/interact under ONE
    exclusive lease on the Keeper, Baser and selected Configer file:

    1. readonly admission (T2) through a borrowed ReadSession, then T1/T3/T4
       and the target facts from raw rows; a request outside the local subset
       is MODE_NOT_LOCAL before effects (the adapter delegates or refuses);
    2. a fresh PublicPlan; "plan" returns it; a token is compared in constant
       time against it (stale 5 before any writable open);
    3. the readonly phase closes (a close failure aborts);
    4. the selection and bytes of the configuration are recomputed (stale 5);
    5. owned closed Keeper/Baser with preset paths and the real Configer
       (opened, or created with O_EXCL for F2/F4) are registered before
       opening; Keeper/Baser reopen writable in place and the observation is
       rebuilt from raw rows and compared whole (stale, local unknown);
    6. the Habery was constructed over the still-closed stores and owned
       before they reopened (architect #2097); its public setup runs exactly
       once; the event is made; the exact accepted event is read back.

    Every failure from step 5 on reports local changed/unknown."""
    if not isinstance(request, LifecycleRequest):
        raise TypeError("request must be a LifecycleRequest")
    paths = MappingProxyType(store_paths(request.keystore))
    stage = request.kind

    def body(scope):
        from .identifiers import open_readonly_keystore
        from .planning import confirmation_token, token_matches
        from .storage import CloseFailed, ReadSession
        from ...kering import AuthError, KeriError
        session = scope.own(ReadSession())
        view = open_readonly_keystore(scope, request.keystore, credential, session=session)
        if view.ks.path != paths["ks"] or view.db.path != paths["db"]:
            raise _Refused("STORE_PATH_CHANGED", resource_type="keystore")
        from .identifiers import IdentifierRefusal
        try:
            observed = _observe(view.ks, view.db, request)
        except (_Refused, IdentifierRefusal):
            raise                                  # typed readonly refusals keep their code (#2098)
        except Exception:  # noqa: BLE001 - an undecodable row is invalid state, never library text
            raise _Refused("STATE_INVALID", resource_type="state") from None
        view = None
        if observed.reasons:
            raise _Refused("MODE_NOT_LOCAL", reasons=",".join(observed.reasons))
        plan = lifecycle_plan(request, paths, observed)
        warnings = (RESIDUE_WARNING,) if observed.residue else ()
        if request.approval == "token" and not token_matches(confirmation_token(plan), request.token):
            raise _Refused("STALE_CONFIRMATION", argument="--confirm-token", resource_type="aid")
        if request.approval == "plan":
            return ServiceOutcome(value=plan.to_dict(), failure=None, observation=_observation(stage),
                                  public_warnings=warnings)
        try:
            session.close()
        except CloseFailed:
            raise _Refused("READONLY_CLOSE_FAILED", cleanup="failed") from None
        revalidate_config(request.config, budget=scope.budget)
        try:
            return _commit(scope, observed, plan, warnings)
        except _Refused as refused:
            if refused.local == "unchanged":
                refused.local = "unknown"
            raise
        except AuthError:
            # the passcode no longer opens the keystore (it changed after admission): auth 4
            raise _Refused("KEYSTORE_AUTH_FAILED", local="unknown", resource_type="keystore") from None
        except (KeriError, ValueError):
            # the library refused the event itself (architect #2098: only these are
            # relabelled; cancellation and any other escape stay interrupt/internal 1,
            # and the runner reports local unknown for them)
            raise _Refused("EVENT_REJECTED", local="unknown") from None

    def _commit(scope, observed, plan, warnings):
        from ...kering import Kinds
        from .planning import confirmation_token
        sel = request.keystore
        intent = request.intent
        version = intent["version"]
        hby = open_owned_stores(scope, name=sel.name, base=sel.base, paths=paths, config=request.config,
                                version=_versionage(version))
        ks, db = hby.ks, hby.db
        again = _observe(ks, db, request, writable=True)
        if again.reasons or confirmation_token(lifecycle_plan(request, paths, again)) != confirmation_token(plan):
            raise _Refused("STALE_CONFIRMATION", local="unknown", resource_type="aid")
        _check_budget(scope.budget)
        bran = credential.reveal().replace("-", "") if credential is not None else None
        try:
            hby.setup(bran=bran, free=True, temp=False)
        finally:
            bran = None
        if not hby.inited:
            raise _Refused("EVENT_REJECTED", local="unknown")
        if request.kind == "incept":
            if db.names.get(keys=("", request.alias)) is not None:      # advisor W-29/Q2 A6
                raise _Refused("STALE_CONFIRMATION", local="changed", resource_type="alias")
            hab = hby.makeHab(name=request.alias, transferable=intent["transferable"], icount=intent["icount"],
                              isith=_thaw_json(intent["isith"]), ncount=intent["ncount"],
                              nsith=_thaw_json(intent["nsith"]), toad=intent["toad"], wits=[],
                              estOnly=intent["est_only"], data=_thaw_json(intent["data"]),
                              version=_versionage(version), kind=Kinds.json)
        else:
            hab = hby.habByName(request.alias)
            if hab is None or hab.pre != observed.pre:
                raise _Refused("STALE_CONFIRMATION", local="changed", resource_type="aid")
            kwa = {} if version is None else dict(version=_versionage(version), gvrsn=_versionage(version))
            if request.kind == "rotate":
                hab.rotate(isith=_thaw_json(intent["isith"]), nsith=_thaw_json(intent["nsith"]),
                           ncount=intent["ncount"], toad=intent["toad"], cuts=[], adds=[],
                           data=_thaw_json(intent["data"]), framed=True, **kwa)
            else:
                hab.interact(data=_thaw_json(intent["data"]), framed=True, **kwa)
        value = _readback(hby, hab.pre)
        value["alias"] = request.alias
        expected = 0 if request.kind == "incept" else int(observed.anchors[1].sn) + 1
        if value["sn"] != expected:
            raise _Refused("EVENT_NOT_ACCEPTED", local="changed")
        outcome = ServiceOutcome(value=value, failure=None,
                                 observation=_observation(stage, local="changed", aid=value["aid"],
                                                          sn=value["sn"], said=value["said"]),
                                 public_warnings=warnings)
        scope.record(outcome)          # the accepted event is recorded before any unwind
        return outcome

    return _operation(request, lifecycle_access(request, paths, lock_root), body, stage=stage)


# ---------------------------------------------------------------------------
# kli init (W-60; W-58 D-INIT-FRESH-PATH, W-18, ADR-012 Set S, B5)
# ---------------------------------------------------------------------------

INIT_OPERATION = "keystore.init"
INIT_STAGE = "init"
INIT_ROLES = ("ks", "db", "reg")
INIT_ENCRYPTIONS = ("passcode", "seed", "none")
INIT_EFFECTS_FRESH = ("read", "local-write", "kel-irreversible")
INIT_EFFECTS_EXISTING = ("read", "local-write")
INIT_CHECKS = ("store-roots-shared", "store-targets-exact", "keystore-marker-classified", "credential-applicable",
               "configuration-frozen", "oobi-queues-empty", "local-mode")
SIGNATOR_EFFECT = "hidden-signator-inception"
OOBI_PENDING_TABLES = ("oobis", "coobi", "eoobi", "moobi")
WELL_KNOWN_PENDING_TABLES = ("woobi", "mfa")

_ALT_CLASSES = None


def init_store_classes(branch):
    """The Keeper, Baser and Reger classes of one storage branch (ADR-012:28,
    W-58 G1 option (c)): the library classes for the primary root, and for
    the alternate root static CLI-only subclasses that override only
    TailDirPath with the class's own AltTailDirPath, so that
    ``exactPath(AltHeadDirPath, base, name)`` names the alternate store
    literally. Defined once per process; no user-controlled tail."""
    global _ALT_CLASSES
    from ...app.keeping import Keeper
    from ...db.basing import Baser
    from ...vdr.eventing import Reger
    if branch == "primary":
        return MappingProxyType({"ks": Keeper, "db": Baser, "reg": Reger})
    if branch != "alternate":
        raise ValueError("branch must be primary or alternate")
    if _ALT_CLASSES is None:
        class AltKeeper(Keeper):
            """CLI-only exact alternate-root Keeper (W-60)."""
            TailDirPath = Keeper.AltTailDirPath

        class AltBaser(Baser):
            """CLI-only exact alternate-root Baser (W-60)."""
            TailDirPath = Baser.AltTailDirPath

        class AltReger(Reger):
            """CLI-only exact alternate-root Reger (W-60)."""
            TailDirPath = Reger.AltTailDirPath

        _ALT_CLASSES = MappingProxyType({"ks": AltKeeper, "db": AltBaser, "reg": AltReger})
    return _ALT_CLASSES


@dataclass(frozen=True)
class InitStore:
    """One frozen store target: role, exact canonical path, presence and the
    (st_dev, st_ino) of an existing leaf directory."""
    role: str
    path: str
    presence: str
    identity: tuple | None = None


@dataclass(frozen=True)
class InitTargets:
    """The one shared preselection of the Keeper, Baser and Reger targets
    (W-58 "Select, plan and revalidate"): one canonical head and branch for
    all three roles, the name/base and each role's frozen target."""
    name: str
    base: str
    head: str
    branch: str
    stores: tuple

    def store(self, role):
        for store in self.stores:
            if store.role == role:
                return store
        raise KeyError(role)

    @property
    def paths(self):
        return {store.role: store.path for store in self.stores}

    @property
    def fresh(self):
        return all(store.presence == "absent" for store in self.stores)


def _leaf(path):
    """Presence and identity of an exact store leaf without following links
    or creating anything. A leaf directory without its data file is an
    incomplete store, never a fresh target."""
    import stat
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return "absent", None
    except OSError:
        raise _Refused("STORE_TARGET_UNSUPPORTED", resource_type="keystore") from None
    if not stat.S_ISDIR(st.st_mode):
        raise _Refused("STORE_TARGET_UNSUPPORTED", resource_type="keystore")
    try:
        data = os.lstat(os.path.join(path, "data.mdb"))
    except FileNotFoundError:
        raise _Refused("KEYSTORE_INCOMPLETE", resource_type="keystore") from None
    except OSError:
        raise _Refused("STORE_TARGET_UNSUPPORTED", resource_type="keystore") from None
    if not stat.S_ISREG(data.st_mode):
        raise _Refused("STORE_TARGET_UNSUPPORTED", resource_type="keystore")
    return "present", (st.st_dev, st.st_ino)


def select_init_stores(name, base=""):
    """One shared preselection for ``kli init`` (W-58, advisor #3161
    Addendum A, architect #3166), without creating or opening anything:

    - each role's directory is resolved with the hio rule of
      storage.resolve_store_path (W-17 G12);
    - the three roles must share one canonical head and one branch, else
      STORE_ROOTS_MIXED (2) before any creation;
    - the head must be an existing directory (missing: 3);
    - each role's ``exactPath(head, base, name)`` must equal its resolved
      canonical target (a symlink or alias below the head: 2);
    - presence: Keeper and Baser agree; a Reger may be absent beside an
      intact pair (explicit fresh registry creation); an orphan registry or
      a partial pair is incomplete state (5)."""
    from .storage import _component, canonical_path, resolve_store_path
    try:
        _component(name, "name", required=True)
        _component(base, "base", required=False)
    except ValueError:
        raise _Refused("STORE_TARGET_UNSUPPORTED", argument="--name", resource_type="keystore") from None
    primary = init_store_classes("primary")
    picks = []
    for role in INIT_ROLES:
        klas = primary[role]
        sp = resolve_store_path(klas, name=name, base=base)
        branch = "alternate" if sp.alt else "primary"
        head = canonical_path(klas.AltHeadDirPath if sp.alt else klas.HeadDirPath)
        picks.append((role, branch, head, sp.path))
    if len({p[1] for p in picks}) != 1 or len({p[2] for p in picks}) != 1:
        raise _Refused("STORE_ROOTS_MIXED", resource_type="keystore")
    branch, head = picks[0][1], picks[0][2]
    if not os.path.lexists(head):
        raise _Refused("STORE_TARGET_MISSING", resource_type="keystore")
    if not os.path.isdir(head) or os.path.islink(head):
        raise _Refused("STORE_TARGET_UNSUPPORTED", resource_type="keystore")
    classes = init_store_classes(branch)
    stores = []
    for role, _, _, resolved in picks:
        try:
            exact = classes[role].exactPath(head, base, name)
        except (TypeError, ValueError):
            raise _Refused("STORE_TARGET_UNSUPPORTED", resource_type="keystore") from None
        if exact != resolved or canonical_path(exact) != exact:
            raise _Refused("STORE_TARGET_UNSUPPORTED", resource_type="keystore")
        presence, identity = _leaf(exact)
        stores.append(InitStore(role=role, path=exact, presence=presence, identity=identity))
    if len({s.path for s in stores}) != len(stores):
        raise _Refused("STORE_TARGET_UNSUPPORTED", resource_type="keystore")
    presence = {s.role: s.presence for s in stores}
    if presence["ks"] != presence["db"] or (presence["reg"] == "present" and presence["ks"] == "absent"):
        raise _Refused("KEYSTORE_INCOMPLETE", resource_type="keystore")
    return InitTargets(name=name, base=base, head=head, branch=branch, stores=tuple(stores))


def _overlaps(path, other):
    return path == other or path.startswith(other + os.sep) or other.startswith(path + os.sep)


@dataclass(frozen=True, kw_only=True)
class InitRequest(OperationRequest):
    """One ``kli init`` (W-58 D-INIT-FRESH-PATH). ``targets`` is the frozen
    shared preselection (None for a temporary keystore); ``config`` the
    frozen persistent configuration snapshot (None: a unique temporary
    default configuration); ``encryption`` the public credential mode;
    ``aeid`` a supplied public aeid (fresh targets only, never a derived
    one); ``salted`` whether a signing salt is supplied (its value stays in
    the private credential bundle); ``typed`` the public plan/token/yes
    route (False: the plain human route); ``approval`` plan, yes or token."""
    operation: str = INIT_OPERATION
    keystore: object
    temp: bool = False
    targets: object = None
    config: object = None
    encryption: str = "passcode"
    aeid: str | None = None
    salted: bool = False
    version: tuple | None = None
    typed: bool = True
    approval: str = "plan"
    token: object = None

    def __post_init__(self):
        object.__setattr__(self, "operation", INIT_OPERATION)
        super().__post_init__()
        from .identifiers import KeystoreSelector
        if not isinstance(self.keystore, KeystoreSelector):
            raise TypeError("keystore must be a KeystoreSelector")
        for label in ("temp", "salted", "typed"):
            if not isinstance(getattr(self, label), bool):
                raise TypeError(f"{label} must be a bool")
        if self.temp != (self.targets is None):
            raise ValueError("a persistent init needs targets; a temporary one has none")
        if self.targets is not None:
            if not isinstance(self.targets, InitTargets):
                raise TypeError("targets must be InitTargets")
            if (self.targets.name, self.targets.base) != (self.keystore.name, self.keystore.base):
                raise ValueError("targets do not match the keystore selection")
            if self.config is None:
                raise ValueError("a persistent init binds one configuration file")
        if self.config is not None:
            if not isinstance(self.config, ConfigSnapshot):
                raise TypeError("config must be a ConfigSnapshot")
            if self.targets is not None and any(_overlaps(self.config.selection.physical_path, path)
                                                for path in self.targets.paths.values()):
                raise ValueError("the configuration file overlaps a store target")
        if self.encryption not in INIT_ENCRYPTIONS:
            raise ValueError("unknown encryption mode")
        if self.aeid is not None and (not isinstance(self.aeid, str) or not self.aeid):
            raise ValueError("aeid must be a nonempty string or None")
        if self.encryption == "none" and self.aeid is not None:
            raise ValueError("an unencrypted init takes no aeid")
        if self.encryption == "seed" and self.aeid is None:
            raise ValueError("a seed credential needs an explicit aeid")
        object.__setattr__(self, "version", _version_pair(self.version))
        if self.approval not in ("plan", "yes", "token"):
            raise ValueError("approval must be plan, yes or token")
        if not self.typed and self.approval != "yes":
            raise ValueError("the plain human route approves immediately")
        if self.typed and (self.temp or self.salted or self.encryption == "seed" or self.version == (1, 0)):
            raise ValueError("this init mode has no typed public plan (H-10)")
        if (self.approval == "token") != isinstance(self.token, str) or (self.token is not None and not self.token):
            raise ValueError("a token approval needs exactly one nonempty token")

    def __repr__(self):
        return (f"InitRequest(keystore={self.keystore!r}, temp={self.temp!r}, encryption={self.encryption!r}, "
                f"typed={self.typed!r}, approval={self.approval!r}, config=<redacted>)")


def init_claims(request):
    """ADR-008 claims on ks, db, reg and the selected persistent
    configuration file: canonical, deduplicated and sorted by identity;
    shared for planning, exclusive for execution (setup, waits, teardown).
    Temporary stores are unique and claim nothing."""
    from .storage import canonical_path
    mode = AccessMode.READ if request.approval == "plan" else AccessMode.WRITE
    items = []
    if request.targets is not None:
        items.extend((store.role, store.path) for store in request.targets.stores)
    if request.config is not None:
        items.append(("cf", request.config.selection.physical_path))
    claims = {}
    for kind, path in items:
        path = canonical_path(path)
        identity = lock_identity(path=path)
        claims.setdefault(identity, ResourceClaim(kind=kind, path=path, mode=mode, identity=identity))
    return tuple(claims[k] for k in sorted(claims, key=lambda i: i.encode("ascii")))


def _exact_refusal(exc, target, *, writable):
    """ExactTargetError -> the public refusal, by type and never by text
    (kering.py ExactTargetError): a missing prerequisite is 3; an existing
    collision, a change or a selected store that disappeared is 5; an
    unsafe or unsupported target or version is 2. ``created`` proves only
    the leaf; after a writable attempt local is unknown unless changed."""
    from ...kering import (ExactTargetChangedError, ExactTargetExistsError, ExactTargetMissingError)
    from .storage import mark_cleanup_failed
    if isinstance(exc, ExactTargetMissingError):
        code = "STORE_TARGET_CONFLICT" if target.presence == "present" else "STORE_TARGET_MISSING"
    elif isinstance(exc, (ExactTargetExistsError, ExactTargetChangedError)):
        code = "STORE_TARGET_CONFLICT"
    else:
        code = "STORE_TARGET_UNSUPPORTED"
    local = "changed" if getattr(exc, "created", False) else ("unknown" if writable else "unchanged")
    refused = _Refused(code, local=local, resource_type="keystore")
    if getattr(exc, "cleanupFailed", False):
        mark_cleanup_failed(refused)
    return refused


def _exact_open(store, target, *, readonly):
    """Open one selected store exactly once: existing for a present target,
    fresh for an absent one; then verify opened, mode, path and identity."""
    import lmdb
    from ...kering import ConfigurationError, DatabaseError, ExactTargetError
    mode = "existing" if target.presence == "present" else "fresh"
    writable = not readonly
    try:
        store.reopen(readonly=readonly, exact=mode)
    except ExactTargetError as exc:
        raise _exact_refusal(exc, target, writable=writable) from None
    except (DatabaseError, ConfigurationError):
        # Baser's migration gate and a newer store (tests/db/test_exact_stores.py:222): unsupported, no repair
        raise _Refused("STORE_TARGET_UNSUPPORTED", local="unknown" if writable else "unchanged",
                       resource_type="keystore") from None
    except lmdb.ReadonlyError:
        raise _Refused("KEYSTORE_INCOMPLETE", resource_type="keystore") from None
    if not store.opened or bool(store.readonly) != readonly or store.path != target.path:
        raise _Refused("STORE_TARGET_CONFLICT", local="unknown" if writable else "unchanged",
                       resource_type="keystore")
    if target.identity is not None:
        try:
            st = os.lstat(target.path)
        except OSError:
            raise _Refused("STORE_TARGET_CONFLICT", local="unknown" if writable else "unchanged",
                           resource_type="keystore") from None
        if (st.st_dev, st.st_ino) != target.identity:
            raise _Refused("STORE_TARGET_CONFLICT", local="unknown" if writable else "unchanged",
                           resource_type="keystore")
    return store


def _closed_store(scope, klas, targets, **kwa):
    """An unused closed exact-selectable store, owned before it can open."""
    store = klas(name=targets.name, base=targets.base, headDirPath=targets.head, temp=False, reopen=False, **kwa)
    scope.own(store)
    return store


def init_passcode_signer(passcode, *, temp):
    """Habery.setup's seed derivation for init (habbing.py:262-269, W-18):
    the raw first 21 characters (no hyphen removal), the Salt_128 'A'
    prefix, empty path, tier None and the actual temp. None when the
    library cannot derive from the material."""
    from ...core.coring import MtrDex
    from ...core.signing import Salter
    from ...kering import ConversionError
    if not isinstance(passcode, str) or len(passcode) < 21:
        return None
    try:
        return Salter(qb64=MtrDex.Salt_128 + "A" + passcode[:21]).signer(transferable=False, tier=None, temp=temp)
    except (ValueError, ConversionError):
        return None


def init_credential_verifies(aeid, credential, *, temp):
    """Manager's public predicate (keeping.py:810, W-18):
    Encrypter(verkey=aeid).verifySeed(seed) for the selected seed or the
    init passcode derivation. Both supported verifier encodings verify;
    anything that cannot be parsed or derived does not."""
    from ...core.signing import Encrypter
    seed = credential.get("seed") if credential is not None else None
    if seed is None:
        signer = init_passcode_signer(credential.get("passcode") if credential is not None else None, temp=temp)
        if signer is None:
            return False
        seed = signer.qb64
    try:
        return bool(Encrypter(verkey=aeid).verifySeed(seed))
    except Exception:  # noqa: BLE001 - fixed result; no material or library text escapes
        return False


def _selected(credential):
    if credential is None:
        return None
    if credential.get("seed") is not None:
        return "--seed"
    if credential.get("passcode") is not None:
        return "--passcode"
    return None


def init_applicability(marker, *, present, request, credential):
    """The H-12 / W-18 credential decision against the actual Keeper:
    ``marker`` is the stored aeid (None when absent or missing).

    - fresh target: a supplied aeid must verify against the selected seed or
      the init passcode derivation (4);
    - existing empty or missing marker (residue included) plus any selected
      credential: PASSPHRASE_NOT_APPLICABLE (2); no credential and a missing
      marker: incomplete (5); a supplied aeid would convert: 2;
    - existing encrypted marker: a credential is required (8, nopasscode
      included) and must verify against the stored aeid (4); a supplied
      initialization aeid is ignored as Manager ignores it."""
    selected = _selected(credential)
    if not present:
        if request.aeid is not None and selected is not None:
            if not init_credential_verifies(request.aeid, credential, temp=request.temp):
                raise _Refused("KEYSTORE_AUTH_FAILED", resource_type="keystore")
        return "absent"
    if not marker:
        if selected is not None:
            raise _Refused("PASSPHRASE_NOT_APPLICABLE", argument=selected, resource_type="keystore")
        if marker is None:
            raise _Refused("KEYSTORE_INCOMPLETE", resource_type="keystore")
        if request.aeid is not None:
            raise _Refused("PASSPHRASE_NOT_APPLICABLE", argument="--aeid", resource_type="keystore")
        return "unencrypted"
    if selected is None:
        raise _Refused("INPUT_REQUIRED", argument="--passcode", resource_type="keystore")
    if not init_credential_verifies(marker, credential, temp=False):
        raise _Refused("KEYSTORE_AUTH_FAILED", resource_type="keystore")
    return "encrypted"


def classify_init_marker(targets):
    """The adapter's readonly pre-classification of the selected Keeper,
    used only to decide whether a terminal prompt is eligible (the
    operation classifies again under its lease): "absent", "unencrypted",
    "encrypted" or "incomplete". Nothing is created."""
    import lmdb
    from ...kering import ConfigurationError, DatabaseError, ExactTargetError
    ks_target = targets.store("ks")
    if ks_target.presence == "absent":
        return "absent"
    ks = init_store_classes(targets.branch)["ks"](name=targets.name, base=targets.base, headDirPath=targets.head,
                                                  temp=False, reopen=False)
    try:
        try:
            ks.reopen(readonly=True, exact="existing")
        except ExactTargetError as exc:
            raise _exact_refusal(exc, ks_target, writable=False) from None
        except (DatabaseError, ConfigurationError):
            raise _Refused("STORE_TARGET_UNSUPPORTED", resource_type="keystore") from None
        except lmdb.ReadonlyError:
            return "incomplete"
        try:
            marker = ks.gbls.get("aeid")
        except Exception:  # noqa: BLE001 - an undecodable marker is invalid state
            raise _Refused("STATE_INVALID", resource_type="keystore") from None
    finally:
        try:
            ks.close()
        except Exception:  # noqa: BLE001 - the operation re-reads under its lease
            from .storage import mark_cleanup_failed
            raise mark_cleanup_failed(_Refused("READONLY_CLOSE_FAILED", cleanup="failed")) from None
    if marker is None:
        return "incomplete"
    return "encrypted" if marker else "unencrypted"


class _InitObserved:
    def __init__(self, *, state, aeid, anchors, reasons, signator):
        self.state = state
        self.aeid = aeid
        self.anchors = anchors
        self.reasons = reasons
        self.signator = signator


def _pending_queues(db):
    tables = OOBI_PENDING_TABLES + WELL_KNOWN_PENDING_TABLES
    return any(next(iter(getattr(db, table).getTopItemIter()), None) is not None for table in tables)


def _observe_init(scope, request, credential):
    """Readonly exact observation of the selected stores under the lease
    (independent closed instances, reopen(readonly=True, exact="existing")):
    H-12 marker first, then Manager globals, the hidden Signator, pending
    network queues and the public keeper/kel/tel anchors. Returns the
    observation and the readers, which the caller closes before any
    writable open."""
    from .planning import Anchor
    targets = request.targets
    classes = init_store_classes(targets.branch)
    readers = []
    ks_target = targets.store("ks")
    marker = None
    if ks_target.presence == "present":
        ks = _closed_store(scope, classes["ks"], targets)
        readers.append(ks)
        _exact_open(ks, ks_target, readonly=True)
        try:
            marker = ks.gbls.get("aeid")
        except Exception:  # noqa: BLE001 - an undecodable marker is invalid state
            raise _Refused("STATE_INVALID", resource_type="keystore") from None
    state = init_applicability(marker, present=ks_target.presence == "present", request=request,
                               credential=credential)
    reasons = []
    if state == "absent":
        anchors = (Anchor("keeper", None, None, None, None, False), Anchor("kel", None, None, None, None, False),
                   Anchor("tel", None, None, None, None, False))
        return _InitObserved(state=state, aeid=None, anchors=anchors, reasons=(), signator=None), readers
    ks = readers[0]
    db = _closed_store(scope, classes["db"], targets)
    readers.append(db)
    _exact_open(db, targets.store("db"), readonly=True)
    try:
        _check_globals(ks)
        _check_signator(ks, db)
        spre = db.hbys.get(keys=SIGNER_MARKER)
        keeper = manager_defaults_anchor(ks)
        kel = kel_anchor(db, spre)
        if not _queues_empty(db) or _pending_queues(db):
            reasons.append("pending-oobis")
    except _Refused:
        raise
    except Exception:  # noqa: BLE001 - an undecodable row is invalid state, never library text
        raise _Refused("STATE_INVALID", resource_type="state") from None
    reg_target = targets.store("reg")
    tel = Anchor("tel", None, None, None, None, reg_target.presence == "present")
    if reg_target.presence == "present":
        reg = _closed_store(scope, classes["reg"], targets, db=db)
        readers.append(reg)
        _exact_open(reg, reg_target, readonly=True)
    return _InitObserved(state=state, aeid=marker or None, anchors=(keeper, kel, tel), reasons=tuple(reasons),
                         signator=spre), readers


def init_plan(request, observed):
    """The public ``keystore.init`` plan (ADR-004): keystore_ref over the
    three exact paths and the observed state, keeper/kel/tel presence
    anchors, and every public effect choice. Intent-only prediction; no
    credential, derived aeid, salt or configuration content."""
    from .planning import Checks, PublicPlan, keystore_ref
    targets = request.targets
    state = observed.state
    ref = keystore_ref(state=state, aeid=observed.aeid if state == "encrypted" else None, paths=dict(targets.paths))
    fresh = state == "absent"
    configuration = request.config.projection()
    configuration["effect"] = "create" if request.config.selection.presence == "absent" else "read"
    parameters = {
        "name": targets.name, "base": targets.base, "temporary": False, "branch": targets.branch,
        "mode": "fresh" if fresh else "existing",
        "stores": {store.role: ("create" if store.presence == "absent" else "open") for store in targets.stores},
        "encryption": request.encryption if fresh else state,
        "algorithm": "randy",
        "version": "{}.{}".format(*(request.version or default_version())),
        "configuration": configuration,
        "initialization": [SIGNATOR_EFFECT] if fresh else [],
    }
    return PublicPlan(operation=INIT_OPERATION, keystore_ref=ref, targets=(), anchors=observed.anchors,
                      parameters=MappingProxyType(parameters),
                      planned_effects=INIT_EFFECTS_FRESH if fresh else INIT_EFFECTS_EXISTING,
                      checks=Checks(performed=INIT_CHECKS, deferred=()))


def _open_init_config(scope, snapshot):
    """Bind the selected persistent configuration file before store setup
    (lifecycle.open_config_resource pattern, W-58 step 2): F1/F3 reuse the
    verified file; F2/F4 create only the selected parents and the empty file
    with exclusive no-follow private create, own the descriptor at once,
    apply Configer.Perm by descriptor and keep the created identity. The
    opened file must be the frozen identity with the exact bytes; a
    replacement is stale even with identical bytes."""
    from ...app.configing import Configer
    sel = snapshot.selection
    cf = Configer(name=sel.name, base=sel.base, temp=False, reopen=False)
    scope.own(cf)
    identity = snapshot.identity
    if sel.presence == "absent":
        os.makedirs(os.path.dirname(sel.physical_path), mode=0o700, exist_ok=True)
        flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(sel.physical_path, flags, 0o600)
        except FileExistsError:
            raise ConfigRefused("STALE_CONFIRMATION") from None
        owned = scope.own(_OwnedFd(fd))
        os.fchmod(fd, Configer.Perm)
        st = os.fstat(fd)
        identity = (st.st_dev, st.st_ino)
        owned.close()
    cf.path = sel.logical_path
    cf.reopen(reuse=True)
    if not cf.opened or cf.path != sel.logical_path:
        raise ConfigRefused("STALE_CONFIRMATION")
    st = os.fstat(cf.file.fileno())
    physical = os.stat(sel.physical_path)
    if (st.st_dev, st.st_ino) != (physical.st_dev, physical.st_ino) or (st.st_dev, st.st_ino) != identity:
        raise ConfigRefused("STALE_CONFIRMATION")
    cf.file.seek(0)
    if cf.file.read(MAX_CONFIG_BYTES + 1) != snapshot.raw:
        raise ConfigRefused("STALE_CONFIRMATION")
    return cf


def _setup_kwargs(request, credential, *, fresh):
    """Habery.setup inputs with init's original semantics (init.py:94-103):
    raw passcode (no hyphen removal), seed, a fresh target's supplied aeid,
    the supplied salt or random keys, tier None and the actual temp."""
    from ...app.keeping import Algos
    kwa = {"free": True, "temp": request.temp}
    seed = credential.get("seed") if credential is not None else None
    bran = credential.get("passcode") if credential is not None else None
    salt = credential.get("salt") if credential is not None else None
    if seed is not None:
        kwa["seed"] = seed
    elif bran is not None:
        kwa["bran"] = bran
    if fresh and request.aeid is not None:
        kwa["aeid"] = request.aeid
    if salt is not None:
        kwa["salt"] = salt
    else:
        kwa["algo"] = Algos.randy
    return kwa


def _verify_initialized(hby, rgy, *, encrypted):
    """Completion evidence before success: the effective marker, Manager
    globals, the hidden Signator mapping and its exact accepted inception
    (lifecycle._check_signator and _readback) and an initialized Regery."""
    ks, db = hby.ks, hby.db
    if not hby.inited or not rgy.inited:
        raise _Refused("INIT_NOT_VERIFIED", local="changed")
    marker = ks.gbls.get("aeid")
    if marker is None or bool(marker) != encrypted:
        raise _Refused("INIT_NOT_VERIFIED", local="changed")
    try:
        _check_globals(ks)
        _check_signator(ks, db)
    except _Refused:
        raise _Refused("INIT_NOT_VERIFIED", local="changed") from None
    spre = db.hbys.get(keys=SIGNER_MARKER)
    signator = hby.signator
    if signator is None or signator.pre != spre:
        raise _Refused("INIT_NOT_VERIFIED", local="changed")
    _readback(hby, spre)
    return marker


class _TempOwned:
    """Owner of one unique temporary resource: closed and cleared, also when
    another owner (Habery, Regery) already closed it without clearing; a
    second close of a closed store only removes its temporary directory."""

    def __init__(self, resource):
        self.resource = resource

    def close(self):
        if getattr(self.resource, "temp", False):
            self.resource.close(clear=True)


def _init_temp(scope, request, credential):
    """A temporary init: unique temporary Keeper, Baser, Reger and (without
    a custom file) default configuration; no permanent namesake lookup, no
    exact selection, the temporary KDF; cleared on close. A custom
    configuration file stays persistent and is bound like any other."""
    from ...app.configing import Configer
    from ...app.habbing import Habery
    from ...app.keeping import Keeper
    from ...db.basing import Baser
    from ...vdr.credentialing import Regery
    from ...vdr.eventing import Reger
    sel = request.keystore
    ks = Keeper(name=sel.name, base=sel.base, temp=True, reopen=False)
    scope.own(_TempOwned(ks))
    db = Baser(name=sel.name, base=sel.base, temp=True, reopen=False)
    scope.own(_TempOwned(db))
    if request.config is not None:
        _open_init_config(scope, request.config)
        cf = FrozenConfigView(request.config)
    else:
        cf = Configer(name=sel.name, base=sel.base, temp=True, reopen=False)
        scope.own(_TempOwned(cf))
        cf.reopen()
    hby = Habery(name=sel.name, base=sel.base, temp=True, ks=ks, db=db, cf=cf, version=_versionage(request.version))
    scope.own(hby)                     # Habery.close clears its temporary stores and configuration
    reger = Reger(name=sel.name, base=sel.base, db=db, temp=True, reopen=False)
    scope.own(_TempOwned(reger))
    _check_budget(scope.budget)
    for store in (ks, db, reger):
        store.reopen()
    hby.setup(**_setup_kwargs(request, credential, fresh=True))
    rgy = Regery(hby=hby, name=sel.name, base=sel.base, temp=True, reger=reger)
    scope.own(rgy)
    return hby, rgy, {"ks": "created", "db": "created", "reg": "created"}


def _init_commit(scope, request, credential, observed):
    """The persistent execution graph (W-58 "One execution graph"): closed
    Keeper/Baser owned, the configuration bound, Habery built over the
    still-closed stores with the frozen view, Reger on the same Baser, then
    Keeper, Baser and Reger opened exactly once (fresh or existing) before
    the one public setup; Regery takes the opened Reger."""
    from ...app.habbing import Habery
    from ...vdr.credentialing import Regery
    targets = request.targets
    classes = init_store_classes(targets.branch)
    ks = _closed_store(scope, classes["ks"], targets)
    db = _closed_store(scope, classes["db"], targets)
    _open_init_config(scope, request.config)
    hby = Habery(name=targets.name, base=targets.base, temp=False, ks=ks, db=db,
                 cf=FrozenConfigView(request.config), version=_versionage(request.version))
    scope.own(hby)
    if hby.inited:
        raise _Refused("STORE_TARGET_CONFLICT", local="unknown", resource_type="keystore")
    reger = _closed_store(scope, classes["reg"], targets, db=db)
    _check_budget(scope.budget)
    for role, store in (("ks", ks), ("db", db), ("reg", reger)):
        _exact_open(store, targets.store(role), readonly=False)
    hby.setup(**_setup_kwargs(request, credential, fresh=observed.state == "absent"))
    rgy = Regery(hby=hby, name=targets.name, base=targets.base, temp=False, reger=reger)
    scope.own(rgy)
    stores = {store.role: ("created" if store.presence == "absent" else "opened") for store in targets.stores}
    return hby, rgy, stores


def init_goals(db):
    """The exact network goals of this invocation (B5): the pending OOBI
    keys and well-known keys present once setup has run, which includes
    existing pending queues and the dated iurls/durls/wurls that
    Habery.reconfigure reached (habbing.py:851-865). Sorted, so ordinals are
    stable; the keys stay private."""
    oobis = set()
    for table in OOBI_PENDING_TABLES:
        oobis.update(keys[0] for keys, _ in getattr(db, table).getTopItemIter())
    wells = set()
    for table in WELL_KNOWN_PENDING_TABLES:
        wells.update(keys[0] for keys, _ in getattr(db, table).getTopItemIter())
    return tuple(sorted(oobis)), tuple(sorted(wells))


def _pending(db, tables, url):
    return any(getattr(db, table).get(keys=(url,)) is not None for table in tables)


def _oobi_processable(url):
    """Whether Oobiery.processOobis (oobiing.py:444-507) can ever request a
    queued URL: a parseable URL whose path is /oobi or matches OOBI_RE,
    DOOBI_RE or WOOBI_RE. Any other queued URL stays queued forever, so it
    is a known failure, never a wait for the deadline (B5)."""
    from urllib import parse
    from ...end.ending import DOOBI_RE, OOBI_RE, WOOBI_RE
    try:
        path = parse.urlparse(url).path
    except ValueError:
        return False
    return path == "/oobi" or any(r.match(path) for r in (OOBI_RE, DOOBI_RE, WOOBI_RE))


def oobi_goal_state(db, url):
    """One selected OOBI key by its own record (init.py:129-136 read
    obr.state): still queued, in flight or retrying (404) is pending;
    Result.failed is failed; Result.resolved with any reported identity
    accepted is resolved; a queued key Oobiery can never request, a key that
    left every table without a record (dropped) or any other state is
    failed."""
    from ...app.oobiing import Result
    if db.oobis.get(keys=(url,)) is not None and not _oobi_processable(url):
        return "failed"
    if _pending(db, OOBI_PENDING_TABLES, url):
        return "pending"
    obr = db.roobi.get(keys=(url,))
    if obr is None:
        return "failed"
    if obr.state == Result.resolved:
        if obr.cid and db.states.get(keys=obr.cid) is None:
            return "failed"
        return "resolved"
    return "failed"


def well_known_goal_state(db, url):
    """One selected well-known key: pending while queued or in flight;
    authenticated only with a successful rmfa record for this URL and a
    matching wkas entry for its CID and URL; otherwise failed (an invalid
    well-known is dropped by the Authenticator)."""
    from ...app.oobiing import Result
    if _pending(db, WELL_KNOWN_PENDING_TABLES, url):
        return "pending"
    obr = db.rmfa.get(keys=(url,))
    if obr is None or obr.state != Result.resolved or not obr.cid:
        return "failed"
    for keys, wk in db.wkas.getTopItemIter():
        if keys and keys[0] == obr.cid and getattr(wk, "url", None) == url:
            return "authenticated"
    return "failed"


def _goal_warning(kind, states):
    label = "OOBI" if kind == "oobi" else "well-known"
    parts = "; ".join(f"{label} {i} {state}" for i, state in enumerate(states, start=1))
    return {"code": "OOBI_OUTCOMES" if kind == "oobi" else "WELL_KNOWN_OUTCOMES", "message": parts}


def _network_failure(code, warnings):
    from .types import Observation
    return ServiceOutcome(value=None,
                          failure=ServiceFailure(kind=FAILURE_KINDS[code], code=code,
                                                 public_details={"resource_type": "oobi"}),
                          observation=Observation(local="changed", network="complete", cleanup="unknown",
                                                  stage=INIT_STAGE, aid=None, sn=None, said=None),
                          public_warnings=tuple(warnings))


def _await_goals(scope, request, hby, root, oobis, wells, diagnostics):
    """B5: Oobiery then Authenticator under the original budget, each goal
    judged by its own record. A known failure stops at once (9); pending
    work waits for the deadline (the runner reports 7) or interruption
    (130). Returns (resolved, authenticated, warnings) or a failure."""
    from ...app.oobiing import Authenticator, Oobiery
    db = hby.db
    resolved = authenticated = 0
    if oobis:
        kwa = {} if request.version is None else {"version": _versionage(request.version)}
        obi = Oobiery(hby=hby, diagnostic=diagnostics.append, **kwa)
        root.extend(obi.doers)
        while True:
            states = [oobi_goal_state(db, url) for url in oobis]
            if "failed" in states:
                return _network_failure("OOBI_RESOLUTION_FAILED", [_goal_warning("oobi", states)])
            if all(state == "resolved" for state in states):
                break
            yield root.tock
        root.remove(obi.doers)
        resolved = len(oobis)
    if wells:
        authn = Authenticator(hby=hby, diagnostic=diagnostics.append)
        root.extend(authn.doers)
        while True:
            states = [well_known_goal_state(db, url) for url in wells]
            if "failed" in states:
                return _network_failure("WELL_KNOWN_AUTH_FAILED", [_goal_warning("oobi", ["resolved"] * resolved),
                                                                   _goal_warning("well-known", states)]
                                        if resolved else [_goal_warning("well-known", states)])
            if all(state == "authenticated" for state in states):
                break
            yield root.tock
        root.remove(authn.doers)
        authenticated = len(wells)
    return resolved, authenticated, ()


def _init_run(scope, request, credential, root):
    """The init body (a generator so the network phase can wait inside the
    runner's one scheduler). Returns the terminal ServiceOutcome."""
    from .planning import confirmation_token, token_matches
    from .types import Observation
    from ...kering import AuthError, KeriError
    if request.temp:
        observed = None
        if request.aeid is not None and _selected(credential) is not None:
            if not init_credential_verifies(request.aeid, credential, temp=True):
                raise _Refused("KEYSTORE_AUTH_FAILED", resource_type="keystore")
    else:
        if select_init_stores(request.keystore.name, request.keystore.base) != request.targets:
            raise _Refused("STALE_CONFIRMATION", resource_type="keystore")
        observed, readers = _observe_init(scope, request, credential)
        if request.typed and observed.reasons:
            raise _Refused("MODE_NOT_LOCAL", reasons=",".join(observed.reasons))
        if request.typed:
            plan = init_plan(request, observed)
            if request.approval == "token" and not token_matches(confirmation_token(plan), request.token):
                raise _Refused("STALE_CONFIRMATION", argument="--confirm-token", resource_type="keystore")
            if request.approval == "plan":
                return ServiceOutcome(value=plan.to_dict(), failure=None, observation=_observation(INIT_STAGE))
        try:
            for reader in reversed(readers):
                reader.close()
        except Exception:  # noqa: BLE001 - a reader that did not close aborts before any writable open
            raise _Refused("READONLY_CLOSE_FAILED", cleanup="failed") from None
        revalidate_config(request.config, budget=scope.budget)
    _check_budget(scope.budget)
    try:
        if request.temp:
            hby, rgy, stores = _init_temp(scope, request, credential)
        else:
            hby, rgy, stores = _init_commit(scope, request, credential, observed)
        encrypted = request.encryption != "none" if (request.temp or observed.state == "absent") \
            else observed.state == "encrypted"
        _verify_initialized(hby, rgy, encrypted=encrypted)
    except _Refused as refused:
        if refused.local == "unchanged":
            refused.local = "unknown"
        raise
    except AuthError:
        raise _Refused("KEYSTORE_AUTH_FAILED", local="unknown", resource_type="keystore") from None
    except (KeriError, ValueError):
        raise _Refused("INIT_REJECTED", local="unknown") from None
    value = {"name": request.keystore.name, "base": request.keystore.base, "temporary": request.temp,
             "encrypted": encrypted, "stores": stores, "resolved": 0, "authenticated": 0,
             "paths": {"ks": hby.ks.path, "db": hby.db.path, "reg": rgy.reger.path}}
    oobis, wells = init_goals(hby.db)
    network = "not-started"
    warnings = ()
    if oobis or wells:
        network = "complete"
        result = yield from _await_goals(scope, request, hby, root, oobis, wells, [])
        if isinstance(result, ServiceOutcome):
            return result
        value["resolved"], value["authenticated"], warnings = result
    return ServiceOutcome(value=value, failure=None,
                          observation=Observation(local="changed", network=network, cleanup="unknown",
                                                  stage=INIT_STAGE, aid=None, sn=None, said=None),
                          public_warnings=warnings)


def init_operation(request, *, credential=None, lock_root=None):
    """``kli init`` as one typed operation (W-58 D-INIT-FRESH-PATH, ADR-006):
    under shared claims for a plan and exclusive claims for execution on
    ks, db, reg and the persistent configuration file, the frozen
    preselection is recomputed (drift: stale 5), the stores are observed
    readonly (H-12 first), the plan and token are checked, the readers
    close, the configuration is revalidated, and the one execution graph
    runs, verifies its completion and then waits for the selected network
    goals. ``credential`` is a SecretBundle (passcode, seed, salt); it is
    never returned, logged or projected."""
    if not isinstance(request, InitRequest):
        raise TypeError("request must be an InitRequest")
    access = AccessProfile(claims=init_claims(request), lock_root=lock_root)

    def factory(scope):
        from hio.base import doing

        class InitDoer(doing.DoDoer):
            """The init root: one body, extended by the network doers it owns."""

            def __init__(self):
                super().__init__(doers=[doing.doify(self.initDo)])

            def initDo(self, tymth, tock=0.0, **kwa):
                self.wind(tymth)
                self.tock = tock
                _ = (yield self.tock)
                from .storage import cleanup_failed
                try:
                    outcome = yield from _init_run(scope, request, credential, self)
                except _Refused as refused:
                    cleanup = "failed" if cleanup_failed(refused) else refused.cleanup
                    outcome = failure(refused.code, stage=INIT_STAGE, local=refused.local, cleanup=cleanup,
                                      **refused.details)
                scope.record(outcome)
                return True

        return [InitDoer()]

    return Operation(request=request, access=access, factory=factory, finish=lambda scope: None)
