# -*- encoding: utf-8 -*-
"""
keri.cli.services.credentials module

W-43 S1 (W-22/P3-T2-credentials): typed credential operations that need no
network, Regery, Registrar, Tevery or Verifier construction.

* ``registry_list_operation``: readonly; the registries recorded in the
  Reger ``regs`` table (name, registry identifier, issuer prefix). The
  registry store is opened readonly through the accepted ``ReadSession``
  with the readonly Baser injected as ``db=`` (W-22 Q1); an absent store is
  reported and never created.
* ``schema_import_operation``: the frozen, already-validated bytes of one
  ACDC JSON schema are pinned into the Baser ``schema`` table under its
  SAID, planned readonly, approved, rechecked and written under one
  exclusive lease through a Baser-only writable open (no Keeper write,
  Habery or Signator), then read back and compared byte for byte.
* ``credential_export_operation``: readonly; see its docstring.

Services never parse flags, resolve environment or configuration, prompt,
render or exit; they import only the standard library, hio, lmdb and keri.
"""
import hashlib
import os
from dataclasses import dataclass
from types import MappingProxyType

from . import operations as _ops
from .operations import _Refused, _check_approval, _check_selector, _claims
from .types import AccessMode, AccessProfile, Observation, Operation, OperationRequest, ServiceFailure, ServiceOutcome

FAILURE_KINDS = MappingProxyType({
    **_ops.FAILURE_KINDS,
    "REGISTRY_UNREADABLE": "invalid_state",
    "SCHEMA_INVALID": "invalid_input",
    "SCHEMA_IMPORT_INCOMPLETE": "internal",
    "CREDENTIAL_NOT_FOUND": "missing_resource",
    "CREDENTIAL_UNREADABLE": "invalid_state",
    "EXPORT_FILE_EXISTS": "invalid_state",
    "EXPORT_CONFLICT": "invalid_state",
    "EXPORT_DIRECTORY_CHANGED": "invalid_state",
    "EXPORT_INCOMPLETE": "internal",
})

SCHEMA_OPERATION = "vc.schema.import"
SCHEMA_ANCHOR_DOMAIN = b"kli-schema-import-v1"
MAX_SCHEMA_BYTES = 1 << 20

OPTION_UNUSED = {"code": "OPTION_UNUSED",
                 "message": "--verbose is accepted for compatibility; it never changed the listing"}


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


def _readonly(scope, request, credential, paths):
    from .storage import ReadSession
    session = scope.own(ReadSession())
    view = _ops._admit(scope, request.keystore, credential, paths, session)
    return session, view


def _open_reger(session, request, view, paths):
    """The registry store, readonly, over the readonly Baser (W-22 Q1: a
    Reger has no reload/repair; ``db=`` keeps its tever cache on the Baser).
    None when the store does not exist: it is never created."""
    from ...vdr.eventing import Reger
    from .storage import StoreMissing, StoreUnsupported, cleanup_failed
    try:
        reger = session.open(Reger, name=request.keystore.name, base=request.keystore.base, db=view.db)
    except StoreMissing:
        return None
    except StoreUnsupported as unsupported:
        raise _Refused("REGISTRY_UNREADABLE", cleanup="failed" if cleanup_failed(unsupported) else "unknown",
                       resource_type="state") from None
    if reger.path != paths["reg"]:
        raise _Refused("STORE_PATH_CHANGED", resource_type="state")
    return reger


# ---------------------------------------------------------------------------
# vc registry list

@dataclass(frozen=True, kw_only=True)
class RegistryListRequest(OperationRequest):
    operation: str = "vc.registry.list"
    keystore: object
    verbose: bool = False

    def __post_init__(self):
        super().__post_init__()
        _check_selector(self.keystore)
        if not isinstance(self.verbose, bool):
            raise TypeError("verbose must be a bool")


def registry_list_operation(request, *, credential=None, lock_root=None):
    """Readonly registry listing: ``{"registries": [{name, registry,
    issuer}], "store": "present"|"absent"}`` in ``regs`` order (by name).
    No Regery is built, so no Tevery, Parser or Registry object exists and
    a registry whose issuer is not a local identifier is still listed."""
    if not isinstance(request, RegistryListRequest):
        raise TypeError("request must be a RegistryListRequest")
    paths = store_paths(request.keystore)
    stage = "registry-list"
    access = AccessProfile(claims=_claims(paths, (("ks", AccessMode.READ), ("db", AccessMode.READ),
                                                  ("reg", AccessMode.READ))), lock_root=lock_root)

    def body(scope):
        session, view = _readonly(scope, request, credential, paths)
        reger = _open_reger(session, request, view, paths)
        warnings = (OPTION_UNUSED,) if request.verbose else ()
        if reger is None:
            return _success({"registries": [], "store": "absent"}, stage=stage, warnings=warnings)
        try:
            registries = [{"name": name, "registry": record.registryKey, "issuer": record.prefix}
                          for (name,), record in reger.regs.getTopItemIter()]
        except Exception:  # noqa: BLE001 - an undecodable registry row is stored-state damage
            raise _Refused("REGISTRY_UNREADABLE", resource_type="state") from None
        return _success({"registries": registries, "store": "present"}, stage=stage, warnings=warnings)

    return _operation(request, access, body, stage=stage)


# ---------------------------------------------------------------------------
# vc schema import_

def parse_schema(raw):
    """Validate one schema before any effect: (said, bytes). Fixed errors
    only (no file or library text): SCHEMA_INVALID for anything Schemer
    does not accept as a self-addressed JSON schema."""
    from ...core import Schemer
    if not isinstance(raw, (bytes, bytearray)) or not raw or len(raw) > MAX_SCHEMA_BYTES:
        raise ValueError("schema bytes must be nonempty and at most 1 MiB")
    try:
        schemer = Schemer(raw=bytes(raw))
    except Exception:  # noqa: BLE001 - every rejection is the same public fact
        return None
    return schemer.said, bytes(schemer.raw)


@dataclass(frozen=True, kw_only=True)
class SchemaImportRequest(OperationRequest):
    """One validated schema (its SAID and exact bytes, frozen once by the
    adapter); approval plan|yes|token."""
    operation: str = SCHEMA_OPERATION
    keystore: object
    said: str
    raw: bytes
    approval: str = "plan"
    token: str | None = None

    def __post_init__(self):
        super().__post_init__()
        _check_selector(self.keystore)
        _check_approval(self.approval, self.token)
        if not isinstance(self.raw, bytes):
            raise TypeError("raw must be bytes")
        parsed = parse_schema(self.raw)
        if parsed is None or parsed[0] != self.said:
            raise ValueError("raw must be the validated schema with this SAID")


def _schema_state(db, said):
    """The stored state under the SAID: absent, or the sha256 of its bytes."""
    found = db.schema.get(keys=(said,))
    if found is None:
        return {"said": said, "stored": "absent", "digest": None}
    return {"said": said, "stored": "present", "digest": hashlib.sha256(bytes(found.raw)).hexdigest()}


def schema_plan(request, *, aeid, paths, state):
    from .planning import Anchor, Checks, PublicPlan, canonical_bytes, keystore_ref
    ref = keystore_ref(state="encrypted" if aeid else "unencrypted", aeid=aeid or None, paths=dict(paths))
    intent = {"said": request.said, "digest": hashlib.sha256(request.raw).hexdigest()}
    digest = hashlib.sha256(SCHEMA_ANCHOR_DOMAIN + b"\x00" + canonical_bytes(
        {"stored": state, "intent": intent})).hexdigest()
    same = state["stored"] == "present" and state["digest"] == intent["digest"]
    parameters = {"said": request.said, "size": len(request.raw), "stored": state["stored"],
                  "action": "none" if same else "pin"}
    return PublicPlan(operation=SCHEMA_OPERATION, keystore_ref=ref, targets=(),
                      anchors=(Anchor("schema", request.said, None, None, digest, state["stored"] == "present"),),
                      parameters=MappingProxyType(parameters),
                      planned_effects=("read",) if same else ("read", "local-write"),
                      checks=Checks(performed=("keystore-admitted", "schema-validated", "schema-state-read"),
                                    deferred=("recheck-under-lease",)))


def schema_import_operation(request, *, credential=None, lock_root=None):
    """Plan, or check-then-pin, under ONE exclusive lease on the Keeper and
    Baser: readonly admission and the stored state under the SAID; the plan;
    a token compare; the readonly close; a Baser-only writable reopen, the
    recheck (stale 5), ``schema.pin`` and a byte-for-byte read back. A
    schema already stored with the same bytes is reported, not rewritten."""
    if not isinstance(request, SchemaImportRequest):
        raise TypeError("request must be a SchemaImportRequest")
    paths = store_paths(request.keystore)
    stage = "schema-import"
    access = AccessProfile(claims=_claims(paths, (("ks", AccessMode.WRITE), ("db", AccessMode.WRITE))),
                           lock_root=lock_root)

    def body(scope):
        from .planning import confirmation_token, token_matches
        session, view = _readonly(scope, request, credential, paths)
        aeid = view.ks.gbls.get("aeid")
        try:
            state = _schema_state(view.db, request.said)
        except Exception:  # noqa: BLE001 - an undecodable stored schema is stored-state damage
            raise _Refused("STATE_INVALID", resource_type="state") from None
        plan = schema_plan(request, aeid=aeid, paths=paths, state=state)
        view = None
        if request.approval == "token" and not token_matches(confirmation_token(plan), request.token):
            raise _Refused("STALE_CONFIRMATION", argument="--confirm-token", resource_type="state")
        if request.approval == "plan":
            return _success(plan.to_dict(), stage=stage)
        result = {"said": request.said, "imported": plan.parameters["action"] == "pin"}
        if not result["imported"]:
            return _success(result, stage=stage)
        _ops._close_readonly(session)
        return _pin(scope, state, result)

    def _pin(scope, state, result):
        from ...core import Schemer
        from ...db.basing import Baser
        store = Baser(name=request.keystore.name, base=request.keystore.base, temp=False, reopen=False)
        store.path = paths["db"]
        scope.own(store)                     # owned before it can open (ADR-005 §4)
        if not os.path.isfile(os.path.join(paths["db"], "data.mdb")):
            raise _Refused("STALE_CONFIRMATION", local="unknown", resource_type="state")
        store.reopen(readonly=False, reuse=True)
        if store.path != paths["db"] or getattr(store, "readonly", False):
            raise _Refused("STORE_PATH_CHANGED", local="unknown", resource_type="keystore")
        try:
            fresh = _schema_state(store, request.said)
        except Exception:  # noqa: BLE001
            raise _Refused("STATE_INVALID", local="unknown", resource_type="state") from None
        if fresh != state:
            raise _Refused("STALE_CONFIRMATION", local="unknown", resource_type="state")
        try:
            store.schema.pin(keys=(request.said,), val=Schemer(raw=request.raw))
            back = store.schema.get(keys=(request.said,))
        except Exception:  # noqa: BLE001 - report, never retry
            raise _Refused("SCHEMA_IMPORT_INCOMPLETE", local="unknown", resource_type="state") from None
        if back is None or bytes(back.raw) != request.raw:
            raise _Refused("SCHEMA_IMPORT_INCOMPLETE", local="changed", resource_type="state")
        return _success(result, stage=stage, local="changed")

    return _operation(request, access, body, stage=stage)


# ---------------------------------------------------------------------------
# vc export

EXPORT_KINDS = ("acdc", "tel", "kel")
_QB64 = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def _identifier(value):
    """A stored identifier used in a filename must be plain qb64 text."""
    if not isinstance(value, str) or not 4 <= len(value) <= 256 or not set(value) <= _QB64:
        raise _Refused("CREDENTIAL_UNREADABLE", resource_type="state")
    return value


def export_name(kind, ident):
    return f"{ident}-{kind}.cesr"


@dataclass(frozen=True, kw_only=True)
class CredentialExportRequest(OperationRequest):
    """``said`` None exports every stored credential. ``directory`` with its
    ``identity`` (st_dev, st_ino), bound by the adapter at intake, selects
    file output; None returns the bytes in the result."""
    operation: str = "vc.export"
    keystore: object
    said: str | None = None
    tels: bool = False
    kels: bool = False
    chains: bool = False
    directory: str | None = None
    identity: tuple | None = None

    def __post_init__(self):
        super().__post_init__()
        _check_selector(self.keystore)
        if self.said is not None:
            if not isinstance(self.said, str) or not self.said or not set(self.said) <= _QB64:
                raise ValueError("said must be a qb64 SAID")
        for flag in (self.tels, self.kels, self.chains):
            if not isinstance(flag, bool):
                raise TypeError("tels, kels and chains are bools")
        if (self.directory is None) != (self.identity is None):
            raise ValueError("directory and identity come together")
        if self.directory is not None and (not os.path.isabs(self.directory) or len(self.identity) != 2):
            raise ValueError("directory must be absolute with a (st_dev, st_ino) identity")


def export_artifacts(db, reger, request):
    """The legacy export, in its order, as [(kind, identifier, bytes)]: per
    credential its issuer KEL (--kels), its registry TEL then its own TEL
    (--tels), its chained credentials recursively (--chains), then the
    credential with its anchor attachment. Reads only; a missing credential
    or proof is a typed failure, and a chain that returns to a credential on
    its own path is refused rather than followed forever."""
    from ...app import serialize
    from ...vdr.eventing import edgesOf
    artifacts = []

    def stream(pairs):
        return b"".join(bytes(msg) for msg in pairs)

    def one(said, path):
        if said in path:
            raise _Refused("CREDENTIAL_UNREADABLE", resource_type="state")
        creder = reger.creds.get(keys=(said,))
        if creder is None:
            raise _Refused("CREDENTIAL_NOT_FOUND", argument="--said" if not path else None, resource_type="state")
        couple = reger.cancs.get(keys=(said,))
        if couple is None:
            raise _Refused("CREDENTIAL_UNREADABLE", resource_type="state")
        if request.kels:
            issuer = _identifier(creder.israid)
            artifacts.append(("kel", issuer, stream(db.clonePreIter(pre=issuer))))
        if request.tels and creder.regid is not None:
            artifacts.append(("tel", _identifier(creder.regid), stream(reger.clonePreIter(pre=creder.regid))))
            artifacts.append(("tel", _identifier(creder.said), stream(reger.clonePreIter(pre=creder.said))))
        if request.chains:
            edges = creder.edge if creder.edge is not None else {}
            for _, edge in edgesOf(edges):
                one(edge["n"], path | {said})
        prefixer, number, diger = couple
        artifacts.append(("acdc", _identifier(creder.said), bytes(serialize(creder, prefixer, number, diger))))

    saids = [request.said] if request.said is not None else [said for (said,), _ in reger.creds.getTopItemIter()]
    for said in saids:
        one(said, frozenset())
    return artifacts


def _encode(kind, ident, raw):
    import base64
    return {"kind": kind, "id": ident, "encoding": "base64", "data": base64.b64encode(raw).decode("ascii")}


def _file_set(artifacts):
    """Name -> bytes; identical repeats collapse, a name reused for
    different bytes is a conflict (nothing is written)."""
    files = {}
    for kind, ident, raw in artifacts:
        name = export_name(kind, ident)
        if name in files and files[name] != raw:
            raise _Refused("EXPORT_CONFLICT", resource_type="file")
        files[name] = raw
    return files


def _write_files(request, files, artifacts, stage):
    """Create every file new in the bound directory, or none if any name
    exists. Each file is staged under an exclusive 0600 temporary name and
    then hard-linked to its final name (a link never replaces an existing
    file). A failure after the first file is reported with the completed
    files; nothing that existed before is touched or cleaned up."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(request.directory, flags)
    except OSError:
        raise _Refused("EXPORT_DIRECTORY_CHANGED", resource_type="file") from None
    try:
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) != tuple(request.identity):
            raise _Refused("EXPORT_DIRECTORY_CHANGED", resource_type="file")
        for name in files:                                   # preflight the whole set, symlinks included
            try:
                os.lstat(name, dir_fd=fd)
            except FileNotFoundError:
                continue
            raise _Refused("EXPORT_FILE_EXISTS", resource_type="file")
        done = []
        for name, raw in files.items():
            temp = f".{name}.{os.urandom(6).hex()}.tmp"
            try:
                tfd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600,
                              dir_fd=fd)
                try:
                    view = memoryview(raw)
                    while view:
                        view = view[os.write(tfd, view):]
                    os.fsync(tfd)
                finally:
                    os.close(tfd)
                os.link(temp, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
            except OSError:
                _unlink(temp, fd)
                raise _Refused("EXPORT_INCOMPLETE", local="changed" if done else "unknown", resource_type="file",
                               warnings=(_completed(done),) if done else ()) from None
            _unlink(temp, fd)
            done.append(name)
        return [{"kind": kind, "id": ident, "file": export_name(kind, ident), "size": len(raw),
                 "sha256": hashlib.sha256(raw).hexdigest()} for kind, ident, raw in _unique(artifacts)]
    finally:
        os.close(fd)


def _unique(artifacts):
    seen, out = set(), []
    for kind, ident, raw in artifacts:
        if (kind, ident) not in seen:
            seen.add((kind, ident))
            out.append((kind, ident, raw))
    return out


def _unlink(name, fd):
    try:
        os.unlink(name, dir_fd=fd)
    except OSError:
        pass


def _completed(names):
    return {"code": "EXPORT_PARTIAL",
            "message": "files completed before the failure: " + ", ".join(names)}


def credential_export_operation(request, *, credential=None, lock_root=None):
    """Readonly export under shared claims on the Keeper, Baser and registry
    store (W-22 Q1 public reads: ``creds``, ``cancs``, ``tels``/``tvts``
    through ``clonePreIter``, the Baser KEL through ``clonePreIter``). The
    result is ``{"artifacts": [...], "output": "data"|"files"}``: with no
    directory each artifact carries its exact bytes base64-encoded; with a
    directory the artifacts are written there as new files and the result
    lists each file's name, size and sha256."""
    if not isinstance(request, CredentialExportRequest):
        raise TypeError("request must be a CredentialExportRequest")
    paths = store_paths(request.keystore)
    stage = "credential-export"
    access = AccessProfile(claims=_claims(paths, (("ks", AccessMode.READ), ("db", AccessMode.READ),
                                                  ("reg", AccessMode.READ))), lock_root=lock_root)

    def body(scope):
        from ...kering import KeriError
        session, view = _readonly(scope, request, credential, paths)
        reger = _open_reger(session, request, view, paths)
        if reger is None:
            if request.said is not None:
                raise _Refused("CREDENTIAL_NOT_FOUND", argument="--said", resource_type="state")
            artifacts = []
        else:
            try:
                artifacts = export_artifacts(view.db, reger, request)
            except _Refused:
                raise
            except (KeriError, ValueError, TypeError, KeyError, UnicodeError):
                raise _Refused("CREDENTIAL_UNREADABLE", resource_type="state") from None
        if request.directory is None:
            return _success({"artifacts": [_encode(*a) for a in artifacts], "output": "data"}, stage=stage)
        files = _file_set(artifacts)
        _ops._close_readonly(session)
        listed = _write_files(request, files, artifacts, stage)
        return _success({"artifacts": listed, "output": "files"}, stage=stage,
                        local="changed" if files else "unchanged")

    return _operation(request, access, body, stage=stage)
