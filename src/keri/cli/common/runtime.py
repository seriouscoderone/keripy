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


def _parse_number(raw, flag, code, *, positive):
    try:
        value = float(raw)
    except (TypeError, ValueError):
        value = math.nan
    if not math.isfinite(value) or value < 0 or (positive and value <= 0):
        raise KliError(code, Category.USAGE, f"{flag} must be a finite {'positive' if positive else 'nonnegative'}"
                                             f" number of seconds", argument=flag)
    return value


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
        elif tok == "--non-interactive":
            non_interactive = True
        else:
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
                         secret_flags=MappingProxyType(dict(secret_flags)))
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


def _claim(kind, klas, name, base=""):
    from ..services.storage import resolve_store_path
    resolved = resolve_store_path(klas, name=name, base=base)
    return ResourceClaim(kind=kind, path=resolved.path, mode=AccessMode.WRITE,
                         identity=lock_identity(kind=kind, path=resolved.path)), resolved


def _config_claim(config_dir, config_file):
    from ...app.configing import Configer   # library class only; no handler import
    head = config_dir if config_dir else Configer.HeadDirPath
    path = os.path.abspath(os.path.expanduser(os.path.join(head, Configer.TailDirPath, config_file + ".json")))
    return ResourceClaim(kind="cf", path=path, mode=AccessMode.WRITE, identity=lock_identity(kind="cf", path=path))


def profile_for(path, args):
    """Dispatch profile for one catalog leaf from the inert pre-parse of
    its argv (catalog.build_parser). Reads the filesystem only through
    resolve_store_path, which creates nothing."""
    path = tuple(path)
    name = getattr(args, "name", None)
    base = getattr(args, "base", None) or ""
    if path in HELD_DEMOS:
        return DispatchProfile(path=path, hold="demo-command")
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
    claims.append(_claim("cf", Configer, name, base)[0])
    root = lock_root(Keeper.AltHeadDirPath if ks_path.alt else Keeper.HeadDirPath, ks_path.alt)
    notifier = path in NOTIFIER_SITES
    if notifier:
        claims.append(_claim("not", Noter, name, base)[0])
    if path in REGERY_SITES:
        claims.append(_claim("reg", Reger, name, base)[0])
    config_file = getattr(args, "config_file", None) or (getattr(args, "config", None) if path == ("incept",) else None)
    if config_file:
        claims.append(_config_claim(getattr(args, "config_dir", None), config_file))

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
