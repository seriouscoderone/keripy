# -*- encoding: utf-8 -*-
"""
keri.cli.common.runtime module

CLI adapter for bounded execution (ADR-005, ADR-006 §1, ADR-008): runtime
flags, the invocation budget, and the source-pinned dispatch profile that
says, before any legacy import, which stores a command will touch, which
lease that needs, and which invocations are held or unsupported.

Profile inventory (Phase 1, legacy handlers unchanged; every entry below
was read from src/keri/cli/commands at the W-6 base commit):

* keystore-free leaves (no Parsery.keystore(), no Habery/existingHby):
  time, salt, nonce, saidify, passcode generate, challenge generate,
  ipex {offer,agree,apply}; version is keystore-free unless --name is
  given. (contacts * and did generate open the keystore via existingHby.)
* every other leaf opens Keeper/Baser/Configer for --name/--base through
  Habery (writable in Phase 1, so readers also take the exclusive lease:
  readonly services arrive with the command packets).
* Notifier(hby) sites (18): delegate confirm, ends add, ipex admit/grant/
  join/list/spurn, location add, multisig incept/interact/join/rotate,
  notifications list/mark/rem, vc create, vc registry incept, vc revoke
  -> claim not/<base>/<name>, NOTIFICATION_NAMESPACE_CHANGED when base set.
* Regery sites (15): init, ipex admit/grant/join/list/spurn, multisig join,
  vc create/export/import/list/revoke, vc registry incept/list/status
  -> claim reg/<base>/<name>.
* Configer --config-dir/--config-file: incept (--config), init, witness
  start -> claim the configuration file path.
* witness start (indirecting.setupWitness): Reger(name=alias) unbased,
  Mailboxer(name=alias, base=base); runs its own runController loop inside
  the handler (own_loop: the runner's bounds and flag-only SIGINT handler
  do not reach inside it).
* Rotation sites: rotate (guarded in Phase 1); delegate confirm (default
  path unless --interact), vc registry incept (--establishment-only),
  vc create / vc revoke (establishment-only registries) rotate too and are
  recorded as a scoped coverage gap, not guarded and not refused.
* Holds (Choice X #680 / W-9): multisig demo, witness demo, witness start
  with a nonempty base. witness start with an empty base and an existing
  reg/<alias> in either root is unsupported ("ownership-unknown": the
  Reger records no owner; alias == name is not evidence) until the human
  rules (W-6/H1).
"""
import math
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from ..services.locking import lock_identity, lock_root
from ..services.types import AccessMode, ResourceClaim, RunPolicy
from .errors import Category, KliError
from .secrets import RUNTIME_SLOT_FLAGS

DEFAULT_TIMEOUT = 30.0
TIMEOUT_ENV = "KLI_TIMEOUT"
RUNTIME_FLAGS = ("--timeout", "--lock-timeout", "--once", "--non-interactive")

NAMESPACE_WARNING = {
    "code": "NOTIFICATION_NAMESPACE_CHANGED",
    "message": "Notification storage now follows --base. Older shared notices are not moved. Pending requests "
               "must be reconciled with the previous kli before upgrading; this invocation cannot show or "
               "migrate those notices.",
}

KEYSTORE_FREE = frozenset({
    ("time",), ("salt",), ("nonce",), ("saidify",), ("passcode", "generate"), ("challenge", "generate"),
    ("ipex", "offer"), ("ipex", "agree"), ("ipex", "apply"),
})
NOTIFIER_SITES = frozenset({
    ("delegate", "confirm"), ("ends", "add"), ("ipex", "admit"), ("ipex", "grant"), ("ipex", "join"),
    ("ipex", "list"), ("ipex", "spurn"), ("location", "add"), ("multisig", "incept"), ("multisig", "interact"),
    ("multisig", "join"), ("multisig", "rotate"), ("notifications", "list"), ("notifications", "mark"),
    ("notifications", "rem"), ("vc", "create"), ("vc", "registry", "incept"), ("vc", "revoke"),
})
REGERY_SITES = frozenset({
    ("escrow", "list"),          # commands/escrow/list.py: Reger(name=hby.name, base=hby.base) (W-17 G09)
    ("init",), ("ipex", "admit"), ("ipex", "grant"), ("ipex", "join"), ("ipex", "list"), ("ipex", "spurn"),
    ("multisig", "join"), ("vc", "create"), ("vc", "export"), ("vc", "import"), ("vc", "list"),
    ("vc", "registry", "incept"), ("vc", "registry", "list"), ("vc", "registry", "status"), ("vc", "revoke"),
})
CREATE_SITES = frozenset({("init",)})
HELD_DEMOS = frozenset({("multisig", "demo"), ("witness", "demo")})
ROTATION_GUARDED = frozenset({("rotate",)})
# conditional hab.rotate sites outside the Phase 1 guard (advisor W-15/Q1 #750, architect #756)
ROTATION_GAP = frozenset({("delegate", "confirm"), ("vc", "registry", "incept"), ("vc", "create"), ("vc", "revoke")})


@dataclass(frozen=True)
class RuntimeFlags:
    timeout: float
    explicit_timeout: bool
    lock_timeout: float | None
    once: bool
    non_interactive: bool
    argv: tuple
    secret_flags: Mapping = field(default_factory=lambda: MappingProxyType({}))   # "passcode-fd" -> raw text
    # W-87 (ADR-011 C adapter): the canonical name of every stripped control, in argv order, repeats
    # kept, values never. Last-wins fields above cannot show a repeated --lock-timeout or which of
    # --timeout and KLI_TIMEOUT made the timeout explicit; a continuous service leaf needs both.
    controls: tuple = ()


def _parse_number(raw, flag, code, *, positive):
    try:
        value = float(raw)
    except (TypeError, ValueError):
        value = math.nan
    if not math.isfinite(value) or value < 0 or (positive and value <= 0):
        raise KliError(code, Category.USAGE, f"{flag} must be a finite {'positive' if positive else 'nonnegative'}"
                                             f" number of seconds", argument=flag)
    return value


# Literal secret flags owned by the leaves (ADR-003 slots); counted here only to refuse repeats.
LITERAL_SECRET_FLAGS = frozenset({"--passcode", "--salt", "--seed"})


def parse_runtime_flags(argv, env, *, raising=True):
    """Strip the entrypoint-owned runtime flags (and the --*-file/--*-fd
    secret source flags) from argv. Tokens after a bare "--" belong to the
    command and are left untouched. With raising=False the result is
    (flags, error) so the caller can pick the output mode first."""
    argv = list(argv)
    kept = []
    timeout = None
    lock_timeout = None
    once = False
    non_interactive = False
    secret_flags = {}
    controls = []
    literal_seen = set()
    error = None

    def fail(exc):
        nonlocal error
        if raising:
            raise exc
        if error is None:
            error = exc

    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == "--":
            kept.extend(argv[i:])
            break
        name, has_value, inline = tok.partition("=")
        if name.startswith("--") and name[2:] in RUNTIME_SLOT_FLAGS:
            controls.append(name)
            if name[2:] in secret_flags:
                # W-17 G15 / ADR-003:64-65: a singleton source given twice conflicts, equal values included.
                fail(KliError("SECRET_SOURCE_CONFLICT", Category.USAGE,
                              "a secret may be supplied through one source only", argument=name))
            if has_value:
                secret_flags[name[2:]] = inline
                i += 1
            elif i + 1 < len(argv):
                secret_flags[name[2:]] = argv[i + 1]
                i += 2
            else:
                fail(KliError("MISSING_ARGUMENT", Category.USAGE, f"{name} needs a value", argument=name))
                i += 1
            continue
        if name in ("--timeout", "--lock-timeout"):
            controls.append(name)
            if has_value:
                raw = inline
                i += 1
            elif i + 1 < len(argv):
                raw = argv[i + 1]
                i += 2
            else:
                raw = None
                i += 1
            try:
                if name == "--timeout":
                    timeout = _parse_number(raw, name, "INVALID_TIMEOUT", positive=True)
                else:
                    lock_timeout = _parse_number(raw, name, "INVALID_LOCK_TIMEOUT", positive=False)
            except KliError as exc:
                fail(exc)
            continue
        if tok == "--once":
            once = True
            controls.append(tok)
        elif tok == "--non-interactive":
            non_interactive = True
            controls.append(tok)
        else:
            if name in LITERAL_SECRET_FLAGS:
                if name in literal_seen:      # W-17 G15: repeated literal source (the leaf's argparse would keep the last)
                    fail(KliError("SECRET_SOURCE_CONFLICT", Category.USAGE,
                                  "a secret may be supplied through one source only", argument=name))
                literal_seen.add(name)
            kept.append(tok)
        i += 1
    explicit = timeout is not None
    if timeout is None and TIMEOUT_ENV in env:
        try:
            timeout = _parse_number(env[TIMEOUT_ENV], "--timeout", "INVALID_TIMEOUT", positive=True)
        except KliError as exc:
            fail(exc)
        explicit = True
    if timeout is None:
        timeout = DEFAULT_TIMEOUT
    flags = RuntimeFlags(timeout=timeout, explicit_timeout=explicit, lock_timeout=lock_timeout, once=once,
                         non_interactive=non_interactive, argv=tuple(kept),
                         secret_flags=MappingProxyType(dict(secret_flags)), controls=tuple(controls))
    return flags if raising else (flags, error)


def start_budget(flags):
    """The single monotonic budget of the invocation (ADR-005 §1)."""
    from ..services.runtime import begin_budget   # hio: never imported for machine-mode guards
    return begin_budget(RunPolicy(timeout_s=flags.timeout, lock_timeout_s=flags.lock_timeout, once=flags.once))


def namespace_warning():
    return dict(NAMESPACE_WARNING)


@dataclass(frozen=True)
class DispatchProfile:
    path: tuple
    mode: str = "none"                 # none | read | write | create
    claims: tuple = ()
    lock_root: str | None = None
    hold: str | None = None            # demo-command | based-witness
    supported: bool = True
    reason: str | None = None          # ownership-unknown
    name: str | None = None
    base: str = ""
    aeid_guard: bool = False
    notifier_based: bool = False
    rotation_guard: bool = False
    rotation_gap: bool = False
    own_loop: bool = False

    def __post_init__(self):
        if self.mode not in ("none", "read", "write", "create"):
            raise ValueError("mode must be none, read, write or create")
        if self.claims and self.lock_root is None:
            raise ValueError("claims require a lock root")


# W-17 G08 (architect #1140): static leaf defaults that the inert catalog parser does not carry,
# pinned to the leaf source. Applied in admission before the environment default, exactly as
# the leaf's own parser resolves them (explicit > static; the leaf reads no environment).
STATIC_DEFAULTS = {
    ("witness", "start"): {"name": "witness"},      # commands/witness/start.py: parser --name default="witness"
}


def apply_static_defaults(path, args):
    """Fill the leaf's static defaults into an inert pre-parse namespace
    for attributes it left None. Returns the attributes it set."""
    applied = []
    for attribute, value in STATIC_DEFAULTS.get(tuple(path), {}).items():
        if getattr(args, attribute, None) is None:
            setattr(args, attribute, value)
            applied.append(attribute)
    return tuple(applied)


def _filed_name(name, fext="json"):
    """hio Filer: a filed store's name gets the extension only when it has
    none (filing.py: os.path.splitext(name)) (W-17 G09)."""
    return name if os.path.splitext(name)[1] else f"{name}.{fext}"


def _claim(kind, klas, name, base="", *, filed=False):
    """A claim's identity is its physical canonical path alone (W-17 G10):
    kind is metadata, so kind aliases and symlink aliases of one resource
    dedupe to one lock. filed=True names the file hio opens (Configer)."""
    from ..services.storage import resolve_store_path
    resolved = resolve_store_path(klas, name=_filed_name(name) if filed else name, base=base)
    return ResourceClaim(kind=kind, path=resolved.path, mode=AccessMode.WRITE,
                         identity=lock_identity(path=resolved.path)), resolved


def _path_claim(kind, path):
    """A claim on a file or directory the leaf writes outside the stores
    (W-17 G09: export --files, ssh export, saidify)."""
    from ..services.storage import canonical_path
    path = canonical_path(path)
    return ResourceClaim(kind=kind, path=path, mode=AccessMode.WRITE, identity=lock_identity(path=path))


def _config_claim(config_dir, config_file, base):
    """The Configer a leaf constructs itself: Configer(name=config_file,
    base=base, headDirPath=config_dir) opens <head>/keri/cf/<base>/<file>
    with the filed extension rule; base is "" for init/incept and the
    Configer default "main" for witness start (W-17 G09)."""
    from ...app.configing import Configer   # library class only; no handler import
    from ..services.storage import canonical_path
    head = config_dir if config_dir else Configer.HeadDirPath
    path = canonical_path(os.path.join(head, Configer.TailDirPath, base, _filed_name(config_file)))
    return ResourceClaim(kind="cf", path=path, mode=AccessMode.WRITE, identity=lock_identity(path=path))


def installation_lock_root(klas):
    """One lock namespace per installation (W-17 G10, architect #1160):
    the primary lock directory when it is usable or creatable, otherwise
    the alternate; never derived from where one profile's store resolves."""
    from ..services.storage import canonical_path, creatable
    primary = canonical_path(lock_root(klas.HeadDirPath, False))
    if os.path.isdir(primary):
        if os.access(primary, os.R_OK | os.W_OK | os.X_OK):
            return primary
    elif not os.path.lexists(primary) and creatable(primary):
        return primary
    return canonical_path(lock_root(klas.AltHeadDirPath, True))


def profile_for(path, args):
    """Dispatch profile for one catalog leaf from the inert pre-parse of
    its argv (catalog.build_parser). Reads the filesystem only through
    resolve_store_path, which creates nothing."""
    path = tuple(path)
    name = getattr(args, "name", None)
    base = getattr(args, "base", None) or ""
    if path in HELD_DEMOS:
        return DispatchProfile(path=path, hold="demo-command")
    if path == ("saidify",):
        # commands/saidify.py:40-45 reads and then overwrites --file in place: not resource-free (W-17 G09).
        target = getattr(args, "file", None)
        if not target:
            return DispatchProfile(path=path)   # the legacy parser reports the missing argument
        from ...app.keeping import Keeper
        return DispatchProfile(path=path, mode="write", claims=(_path_claim("file", target),),
                               lock_root=installation_lock_root(Keeper), aeid_guard=False)
    if path in KEYSTORE_FREE or (path == ("version",) and not name) or name is None:
        return DispatchProfile(path=path)

    from ...app.keeping import Keeper
    from ...app.configing import Configer
    from ...app.notifying import Noter
    from ...app.storing import Mailboxer
    from ...db.basing import Baser
    from ...vdr.eventing import Reger

    if path == ("witness", "start") and base:
        return DispatchProfile(path=path, hold="based-witness", name=name, base=base)

    claims = []
    ks_claim, ks_path = _claim("ks", Keeper, name, base)
    claims.append(ks_claim)
    claims.append(_claim("db", Baser, name, base)[0])
    # The Configer actually opened (W-17 G09): a leaf that constructs its own replaces Habery's.
    config_file = getattr(args, "config_file", None)
    config_dir = getattr(args, "config_dir", None)
    if path == ("incept",) and getattr(args, "config", None):
        claims.append(_config_claim(getattr(args, "config"), name, ""))        # incept.py:162-166
    elif path == ("init",) and config_file:
        claims.append(_config_claim(config_dir, config_file, ""))              # init.py:106-109
    elif path == ("witness", "start") and config_file:
        claims.append(_config_claim(config_dir, config_file, "main"))          # witness/start.py:135, Configer default base
    else:
        claims.append(_claim("cf", Configer, name, base, filed=True)[0])       # Habery's own Configer(name, base)
    root = installation_lock_root(Keeper)
    notifier = path in NOTIFIER_SITES
    if notifier:
        claims.append(_claim("not", Noter, name, base)[0])
    if path in REGERY_SITES:
        claims.append(_claim("reg", Reger, name, base)[0])
    if path in (("export",), ("vc", "export")) and getattr(args, "files", False):
        claims.append(_path_claim("out", os.getcwd()))                        # export.py:87/104, vc/export.py:123-150
    if path == ("ssh", "export"):
        from pathlib import Path
        filename = getattr(args, "username", None) or getattr(args, "alias", None)
        if filename:
            ssh = os.path.join(str(Path.home()), ".ssh")                      # ssh/export.py:65/76
            claims.append(_path_claim("out", os.path.join(ssh, filename)))
            claims.append(_path_claim("out", os.path.join(ssh, f"{filename}.pub")))

    mode = "create" if path in CREATE_SITES else "write"
    own_loop = False
    if path == ("witness", "start"):
        alias = getattr(args, "alias", None)
        if not alias:
            return DispatchProfile(path=path)   # --alias is required: the legacy parser reports it
        reg_claim, reg_path = _claim("reg", Reger, alias, "")
        if reg_path.exists:
            return DispatchProfile(path=path, supported=False, reason="ownership-unknown", name=name, base=base)
        claims.append(reg_claim)
        claims.append(_claim("mbx", Mailboxer, alias, base)[0])
        mode = "create"
        own_loop = True

    return DispatchProfile(path=path, mode=mode, claims=tuple(claims), lock_root=root, name=name, base=base,
                           aeid_guard=mode != "create", notifier_based=notifier,
                           rotation_guard=path in ROTATION_GUARDED, rotation_gap=path in ROTATION_GAP,
                           own_loop=own_loop)
