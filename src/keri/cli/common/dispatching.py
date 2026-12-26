# -*- encoding: utf-8 -*-
"""
keri.cli.common.dispatching module

CLI-only bridge from an upgraded leaf's inert descriptor to its adapter
(W-20 / P1-upgraded-dispatch; ADR-001/002/005/006). The entrypoint uses it
in three steps:

1. ``prepare(lexed, mode)``: metadata-only. Formats, preserved holds and a
   strict fresh descriptor parse (arity, payloads, unknown flags) decide
   before anything is imported. The result carries ``parsed``: an
   immutable mapping of the values the user explicitly supplied, so a
   parser-synthesized False/None/default never masquerades as input.
2. ``resolve_adapter(prepared)``: import exactly the leaf module named by
   the validated canonical path under ``keri.cli.commands`` and return its
   ``run_cli``. The import is the only one; parents initialise lazily. A
   missing or non-callable hook is a fixed catalog error, never a legacy
   fallback.
3. ``invoke(adapter, prepared, *, flags, budget, renderer)``: call the
   hook once with the original context, keep the central error boundary
   (fixed redacted templates), and enforce exactly one terminal record in
   machine modes. In human mode only, an adapter may instead return a
   validated ``LegacyDelegation`` control record (W-36 / BC-1A,
   P2-human-legacy-delegation), which invoke hands back to the entrypoint
   for the legacy continuation; ``resolve_legacy_hook`` then looks up the
   leaf's fixed ``run_legacy`` attribute on the same canonical module.

Nothing here reads a secret, an environment default, a configuration
file or a store, and nothing is logged.
"""
import difflib
import importlib
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType, MethodType

from . import errors
from . import catalog
from .runtime import HELD_DEMOS, ROTATION_GUARDED, DispatchProfile
from .secrets import RUNTIME_SLOT_FLAGS

COMMANDS_PACKAGE = "keri.cli.commands"
HOOK = "run_cli"
LEGACY_HOOK = "run_legacy"
_TOKEN_RE = re.compile(r"^[a-z][a-z0-9_-]*$")


@dataclass(frozen=True)
class Prepared:
    path: tuple
    spec: dict
    parsed: MappingProxyType
    module: str
    tokens: tuple = ()        # W-87: the original ordered leaf tokens the parse saw, before dict collapse


# W-87 (ADR-011 C): the only paths the entrypoint's continuous-service branch
# serves. They are routed after metadata admission and before the finite
# budget. A path whose descriptor is not installed never lexes as a leaf.
NODE_SERVICE_PATHS = frozenset(catalog.NODE_SERVICE_PATHS)


def is_node_service(path):
    """True only for one of the four reserved node service paths."""
    return tuple(path) in NODE_SERVICE_PATHS


# W-128 (P8-P section E): the five offline custody paths have their own
# predicate, tested before the online node branch. A custody path never
# reaches the online child, the normal write planner or the legacy parser.
NODE_CUSTODY_PATHS = frozenset(catalog.NODE_CUSTODY_PATHS)


def is_node_custody(path):
    """True only for one of the five offline node custody paths."""
    return tuple(path) in NODE_CUSTODY_PATHS


def _silent_error(parser, message):
    """A custody leaf's parse failure: no usage text or argparse message,
    which can quote a rejected value, reaches stderr (P8-P section A)."""
    raise SystemExit(2)


def module_name(path):
    """Import target for a validated canonical path: underscore spellings
    are preserved, nothing descriptor-supplied is trusted."""
    path = tuple(path)
    if not path or any(not isinstance(t, str) or not _TOKEN_RE.match(t) for t in path):
        raise errors.internal_error("CATALOG_INVALID")
    return COMMANDS_PACKAGE + "." + ".".join(path)


def hold_for(path, parsed):
    """Preserved applicable holds (common/runtime.py): demo commands and a
    based witness start."""
    path = tuple(path)
    if path in HELD_DEMOS:
        return "demo-command"
    if path == ("witness", "start") and parsed.get("base"):
        return "based-witness"
    return None


def _explicit(spec, tokens, namespace):
    """Values the user actually supplied: an option is present when one of
    its flag tokens appears before ``--`` (``--flag=value`` and ``-cVALUE``
    included); a positional is present when the parser bound a value."""
    before_sep = []
    for tok in tokens:
        if tok == "--":
            break
        before_sep.append(tok)
    present = {}
    for p in spec["parameters"]:
        name = p["name"]
        if p["flags"]:
            hit = False
            for tok in before_sep:
                if tok in p["flags"]:
                    hit = True
                elif tok.startswith("--") and "=" in tok and tok.split("=", 1)[0] in p["flags"]:
                    hit = True
                elif (tok.startswith("-") and not tok.startswith("--") and len(tok) > 2
                      and tok[:2] in p["flags"]):
                    hit = True
                if hit:
                    break
            if not hit:
                continue
        value = getattr(namespace, name, None)
        if value is None:
            continue
        if not p["flags"] and p["arity"] in ("*", "+") and not value:
            continue
        present[name] = list(value) if isinstance(value, (list, tuple)) else value
    return MappingProxyType(present)


def prepare(lexed, mode):
    """Metadata-only admission of an upgraded leaf request."""
    spec = catalog.describe(lexed.path)
    if spec["status"] != "upgraded":
        raise errors.usage_error("UNSUPPORTED_CAPABILITY", resource_type="command")
    if mode.value not in spec["formats"]:
        raise errors.usage_error("UNSUPPORTED_CAPABILITY", resource_type="command")
    tokens = list(lexed.argv)[len(lexed.path):]
    parser = catalog.build_parser(spec)
    if is_node_custody(lexed.path):
        parser.error = MethodType(_silent_error, parser)
    try:
        namespace, extras = parser.parse_known_args(tokens)
    except SystemExit:
        raise errors.usage_error("INVALID_ARGUMENT") from None
    if extras:
        known = sorted(catalog.public_flags(lexed.path))
        hints = []
        for tok in extras:
            if tok.startswith("-"):
                hints.extend(difflib.get_close_matches(tok.split("=", 1)[0], known, n=2, cutoff=0.6))
        code = "UNRECOGNIZED_ARGUMENT" if any(t.startswith("-") for t in extras) else "INVALID_ARGUMENT"
        raise errors.usage_error(code, did_you_mean=tuple(dict.fromkeys(hints)))
    parsed = _explicit(spec, tokens, namespace)
    hold = hold_for(lexed.path, parsed)
    if hold is not None:
        raise errors.usage_error("UNSUPPORTED_CAPABILITY", resource_type="command",
                                 message=f"this command is held in this release ({hold})")
    return Prepared(path=tuple(lexed.path), spec=spec, parsed=parsed, module=module_name(lexed.path),
                    tokens=tuple(tokens))


def help_text(spec):
    """Explicit help for an upgraded leaf from its descriptor alone."""
    return catalog.build_parser(spec).format_help()


def resolve_adapter(prepared):
    """Import only the leaf module and return its ``run_cli``."""
    try:
        module = importlib.import_module(prepared.module)
    except ImportError:
        raise errors.internal_error("CATALOG_INVALID") from None
    hook = getattr(module, HOOK, None)
    if not callable(hook):
        raise errors.internal_error("CATALOG_INVALID")
    return hook


def invoke(adapter, prepared, *, flags, budget, renderer):
    """Call the adapter once; map escapes through the fixed templates and
    enforce one terminal record in machine modes. Returns the exit code, or
    in human mode a validated ``LegacyDelegation`` for the entrypoint's
    legacy continuation (W-36). A record is recognised before the integer
    and no-terminal checks: after a terminal record it is a late failure;
    in a machine mode, under a forbidden control or with a well-formed but
    unsupported profile it is UNSUPPORTED_CAPABILITY/2; malformed it is
    internal/1. Every refusal clears the record's secret custody."""
    machine = renderer.mode.machine
    restore = _arm_single_terminal(renderer)
    try:
        code = adapter(prepared.parsed, flags=flags, budget=budget, renderer=renderer)
    except errors.KliError as error:
        if renderer.terminal:
            return _late(renderer)
        return renderer.error(error)
    except KeyboardInterrupt:
        if renderer.terminal:
            return _late(renderer)
        return renderer.error(errors.interrupted_error())
    except Exception as exc:  # noqa: BLE001 - central boundary; nothing of exc is printed
        if renderer.terminal:
            return _late(renderer)
        for line in errors.diagnostic_record(exc) if _debug() else ():
            renderer.diagnostic(line)
        return renderer.error(errors.internal_error())
    finally:
        restore()
    if isinstance(code, LegacyDelegation):
        return _accept_delegation(code, prepared, flags=flags, renderer=renderer)
    if machine and not renderer.terminal:
        return renderer.error(errors.internal_error("NO_TERMINAL_RESULT"))
    if not isinstance(code, int) or isinstance(code, bool) or code < 0 or code > 255:
        if renderer.terminal:
            return _late(renderer)
        return renderer.error(errors.internal_error())
    return code


def _arm_single_terminal(renderer):
    """While the adapter runs, a second terminal record (result or error
    after one was written) is a programming failure raised at the call
    site, so nothing late reaches stdout. Returns the restore callable."""
    original_result, original_error = renderer.result, renderer.error

    def result(*args, **kwargs):
        if renderer.terminal:
            raise errors.internal_error()          # a second terminal record is a programming failure
        return original_result(*args, **kwargs)

    def error(*args, **kwargs):
        if renderer.terminal:
            raise errors.internal_error()          # a second terminal record is a programming failure
        return original_error(*args, **kwargs)

    renderer.result, renderer.error = result, error

    def restore():
        del renderer.result
        del renderer.error
    return restore


def _debug():
    import os
    return bool(os.environ.get("DEBUG_KLI"))


# ---------------------------------------------------------------------------
# W-36 / BC-1A: human-only legacy delegation control record
# (P2-human-legacy-delegation, W-34 @ 9cb572a7). CLI-only: no wire field,
# service ABI, feature enum or exit is added.
# ---------------------------------------------------------------------------

_SCALARS = (str, int, float, bool, type(None))
_REQUIRED_SLOT = "passcode"          # core's H-12 admission reads this receipt for every binding
_FORBIDDEN_TEXT = "this command mode cannot run with --dry-run, --confirm-token, --yes or --once"
_UNWIRED_TEXT = "this secret source is not delivered to this command in this release"


def _freeze(value):
    """Defensive deep copy into immutable primitives: mappings with string
    keys, tuples, frozensets, bytes and scalars. Anything else (callables,
    objects, modules, complex numbers) is a TypeError: the record carries
    data only."""
    if isinstance(value, _SCALARS):
        if isinstance(value, float) and not math.isfinite(value):
            raise TypeError("delegated values must be finite")
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, Mapping):
        out = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("delegated mapping keys must be strings")
            out[key] = _freeze(item)
        return MappingProxyType(out)
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    if isinstance(value, (set, frozenset)):
        return frozenset(_freeze(item) for item in value)
    raise TypeError("delegated values admit primitive data only")


class LegacyDelegation:
    """CLI-only control record an upgraded leaf's ``run_cli`` returns, in
    human mode only, to hand a gated mode to its legacy doer flow. Never a
    result or ServiceOutcome. Fields: ``values`` (deeply frozen effective
    inputs, no secrets), ``secrets`` (a SecretBundle whose custody passes to
    the entrypoint), ``resolved_slots`` (the complete frozenset of applicable
    secret-slot names, absent selections included) and ``profile`` (the
    leaf's DispatchProfile). Its text is constant and redacted, it compares
    by identity, it has no ``__dict__`` and it refuses copying and
    serialization."""

    __slots__ = ("values", "secrets", "resolved_slots", "profile")

    def __init__(self, *, values, secrets, resolved_slots, profile):
        from ..services.secrets import SecretBundle
        if not isinstance(values, Mapping):
            raise TypeError("values must be a mapping")
        if not isinstance(secrets, SecretBundle):
            raise TypeError("secrets must be a SecretBundle")
        if isinstance(resolved_slots, (str, bytes)) or not isinstance(resolved_slots, (set, frozenset, tuple, list)):
            raise TypeError("resolved_slots must be a collection of slot names")
        slots = frozenset(resolved_slots)
        if any(not isinstance(slot, str) or not slot for slot in slots):
            raise TypeError("resolved_slots must name slots")
        if not isinstance(profile, DispatchProfile):
            raise TypeError("profile must be a DispatchProfile")
        object.__setattr__(self, "values", _freeze(values))
        object.__setattr__(self, "secrets", secrets)
        object.__setattr__(self, "resolved_slots", slots)
        object.__setattr__(self, "profile", profile)

    def __setattr__(self, name, value):
        raise AttributeError("LegacyDelegation is immutable")

    def __delattr__(self, name):
        raise AttributeError("LegacyDelegation is immutable")

    def __repr__(self):
        return "LegacyDelegation(<redacted>)"

    __str__ = __repr__

    def __eq__(self, other):
        return self is other

    def __hash__(self):
        return id(self)

    def __reduce_ex__(self, protocol):
        raise TypeError("LegacyDelegation is not serializable")

    def __reduce__(self):
        raise TypeError("LegacyDelegation is not serializable")

    def __copy__(self):
        raise TypeError("LegacyDelegation is not copyable")

    def __deepcopy__(self, memo):
        raise TypeError("LegacyDelegation is not copyable")


def _clear(record):
    from ..services.secrets import SecretBundle
    if isinstance(getattr(record, "secrets", None), SecretBundle):
        record.secrets.clear()


def _forbidden_controls(prepared, flags):
    """The original invocation's controls (P2 step 3): never keys guessed in
    merged operation data."""
    parsed = prepared.parsed
    return bool(flags.once or parsed.get("dry_run", False) or parsed.get("yes", False)
                or parsed.get("confirm_token") is not None)


def _malformed():
    return errors.internal_error()


def _check_values(record):
    values = record.values
    for key in ("name", "alias"):
        if not isinstance(values.get(key), str) or not values.get(key):
            raise _malformed()
    if not isinstance(values.get("base"), str):
        raise _malformed()


def _check_custody(record):
    slots = record.resolved_slots
    if _REQUIRED_SLOT not in slots or not set(record.secrets.slots()) <= slots:
        raise _malformed()


def _profile_capability(profile):
    """A well-formed profile this ABI does not enable is a capability
    refusal, not an extension (P2 step 2)."""
    return (profile.supported and profile.hold is None and profile.mode == "write"
            and not profile.own_loop and not profile.notifier_based)


def _check_binding(record, prepared):
    """The profile names this leaf's store: path/name/base equal the
    prepared path and the frozen values, and rotation admission matches the
    public ROTATION_GUARDED set (no caller-controlled exemption)."""
    profile, values = record.profile, record.values
    if tuple(profile.path) != tuple(prepared.path):
        raise _malformed()
    if profile.name != values["name"] or profile.base != values["base"]:
        raise _malformed()
    if bool(profile.rotation_guard) != (tuple(profile.path) in ROTATION_GUARDED):
        raise _malformed()


def _check_claims(profile):
    """Generic claim checks for a supported write profile (P2 ABI):
    nonempty canonical WRITE claims with recomputed identities, canonically
    ordered and deduplicated, under the protected installation lock root.
    W-29 pins each leaf's actual kinds and paths."""
    from ...app.keeping import Keeper
    from ..services.locking import lock_identity
    from ..services.storage import canonical_path
    from ..services.types import AccessMode, ResourceClaim
    from .runtime import installation_lock_root
    claims = profile.claims
    if not isinstance(claims, tuple) or not claims:
        raise _malformed()
    identities = []
    for claim in claims:
        if not isinstance(claim, ResourceClaim) or claim.mode is not AccessMode.WRITE:
            raise _malformed()
        try:
            canonical = canonical_path(claim.path)
        except Exception:  # noqa: BLE001 - any unresolvable path is a malformed binding
            raise _malformed() from None
        if canonical != claim.path or claim.identity != lock_identity(path=claim.path):
            raise _malformed()
        identities.append(claim.identity)
    if identities != sorted(identities, key=lambda k: k.encode("ascii")) or len(set(identities)) != len(identities):
        raise _malformed()
    if profile.lock_root is None or profile.lock_root != installation_lock_root(Keeper):
        raise _malformed()


def _accept_delegation(record, prepared, *, flags, renderer):
    """Validate a returned record (P2 step 2-3). Returns the record for the
    continuation, or the exit code of a rendered refusal."""
    if renderer.terminal:
        _clear(record)
        return _late(renderer)
    try:
        if renderer.mode.machine:
            raise errors.usage_error("UNSUPPORTED_CAPABILITY", resource_type="command")
        if _forbidden_controls(prepared, flags):
            raise errors.usage_error("UNSUPPORTED_CAPABILITY", resource_type="command", message=_FORBIDDEN_TEXT)
        _check_values(record)
        _check_custody(record)
        for flag in flags.secret_flags:
            if RUNTIME_SLOT_FLAGS[flag][0] not in record.resolved_slots:
                raise errors.usage_error("UNSUPPORTED_CAPABILITY", argument="--" + flag, message=_UNWIRED_TEXT)
        _check_binding(record, prepared)
        if not _profile_capability(record.profile):
            # well-formed but not enabled by this ABI: a capability refusal, not an extension
            raise errors.usage_error("UNSUPPORTED_CAPABILITY", resource_type="command")
        _check_claims(record.profile)
    except errors.KliError as error:
        _clear(record)
        return renderer.error(error)
    except Exception:  # noqa: BLE001 - validation itself failing is a malformed binding, nothing printed
        _clear(record)
        return renderer.error(_malformed())
    return record


def resolve_legacy_hook(prepared):
    """The leaf's fixed ``run_legacy`` attribute on the already validated
    canonical module: no registry, no payload-supplied name. Missing or not
    callable is a fixed catalog error, never a fallback to the legacy
    parser."""
    try:
        module = importlib.import_module(prepared.module)
    except ImportError:
        raise errors.internal_error("CATALOG_INVALID") from None
    hook = getattr(module, LEGACY_HOOK, None)
    if not callable(hook):
        raise errors.internal_error("CATALOG_INVALID")
    return hook


def _late(renderer):
    """A raise or bad status after the terminal record: no second record,
    a fixed diagnostic, internal status."""
    renderer.diagnostic("INTERNAL_ERROR: the command failed after its result was recorded")
    return errors.EXIT_CODES[errors.Category.INTERNAL]
