# -*- encoding: utf-8 -*-
"""
keri.cli.common.errors module

ADR-001 §4/§5 error model: the frozen semantic exit table, the typed
``KliError`` carried from the adapter boundary to the renderer, the mapping
from ADR-006 ``ServiceFailure.kind`` to public categories, outcome
finalization (missing terminal result, cleanup failure, retryable rules)
and the redacted ``DEBUG_KLI`` diagnostic record (ADR-003 §5).

Nothing here ever renders ``str(exc)``/``repr(exc)``: public messages are
fixed templates keyed by stable code strings.
"""
import re
import traceback
from enum import Enum
from types import MappingProxyType

from ..services.types import Observation, ServiceOutcome

_CODE_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")


class Category(str, Enum):
    INTERNAL = "internal"
    USAGE = "usage"
    NOT_FOUND = "not-found"
    AUTH = "auth"
    CONFLICT = "conflict"
    LOCK = "lock"
    TIMEOUT = "timeout"
    INPUT_REQUIRED = "input-required"
    VERIFICATION = "verification"
    INTERRUPTED = "interrupted"


EXIT_SUCCESS = 0
EXIT_DRY_RUN = 10

EXIT_CODES = MappingProxyType({
    Category.INTERNAL: 1,
    Category.USAGE: 2,
    Category.NOT_FOUND: 3,
    Category.AUTH: 4,
    Category.CONFLICT: 5,
    Category.LOCK: 6,
    Category.TIMEOUT: 7,
    Category.INPUT_REQUIRED: 8,
    Category.VERIFICATION: 9,
    Category.INTERRUPTED: 130,
})

# Frozen public table (manifest-v1.json "exit_codes"); keys are strings on the wire.
EXIT_TABLE = MappingProxyType({
    "0": "success",
    **{str(code): cat.value for cat, code in EXIT_CODES.items() if code != 130},
    "10": "dry-run-success",
    "130": "interrupted",
})

# ADR-006 §2: ServiceFailure.kind -> ADR-001 category (pending is conflict).
KIND_TO_CATEGORY = MappingProxyType({
    "internal": Category.INTERNAL,
    "invalid_input": Category.USAGE,
    "missing_resource": Category.NOT_FOUND,
    "authentication": Category.AUTH,
    "invalid_state": Category.CONFLICT,
    "busy": Category.LOCK,
    "deadline": Category.TIMEOUT,
    "needs_input": Category.INPUT_REQUIRED,
    "verification": Category.VERIFICATION,
    "interrupted": Category.INTERRUPTED,
    "pending": Category.CONFLICT,
})

RESOURCE_TYPES = (None, "keystore", "alias", "aid", "credential", "oobi", "file",
                  "command", "signature", "state")

UNKNOWN_OBSERVATION = Observation(local="unknown", network="unknown", cleanup="unknown",
                                  stage="bootstrap", aid=None, sn=None, said=None)
PRISTINE_OBSERVATION = Observation(local="unchanged", network="not-started", cleanup="complete",
                                   stage="bootstrap", aid=None, sn=None, said=None)

# Fixed public templates. Unknown codes fall back to the generic internal text.
_MESSAGES = {
    "INTERNAL_ERROR": "an internal error occurred; no outcome was recorded",
    "NO_TERMINAL_RESULT": "the command finished without a recorded terminal result",
    "SERIALIZATION_ERROR": "the result could not be serialized as JSON",
    "OUTPUT_WRITE_FAILED": "the result could not be written to standard output",
    "CLEANUP_FAILED": "resource cleanup failed after the operation finished",
    "INTERRUPTED": "the command was interrupted before completion",
    "OPERATION_TIMEOUT": "the command did not complete within its deadline",
    "COMMAND_REQUIRED": "a command path is required in machine output mode",
    "UNKNOWN_COMMAND": "unknown command",
    "UNSUPPORTED_CAPABILITY": "this command does not support the requested machine output mode or feature",
    "INVALID_OUTPUT": "the output selector must be one of human, json, ndjson",
    "DUPLICATE_OUTPUT": "the output selector may be given only once",
    "INVALID_ARGUMENT": "an argument value is invalid",
    "MISSING_ARGUMENT": "a required argument is missing",
    "UNRECOGNIZED_ARGUMENT": "an argument was not recognized",
    "CATALOG_INVALID": "the installed command catalog is invalid",
    "PREVIEW_UNSUPPORTED": "this command cannot produce a zero-mutation preview yet",
    "STALE_CONFIRMATION": "the confirmation does not match the current public plan; no changes were made",
    # Stored node failures that kli node run's finalize_outcome reaches (W-89,
    # architect #4162/#4163). Fixed, valid for every caller that stores the
    # code; no claim about rollback, publication or retry.
    "INVALID_STATE": "the existing state does not allow this operation",
    "DESTINATION_EXISTS": "the destination already exists",
    "PUBLICATION_FAILED": "publishing a required report failed",
    "KEYSTORE_AUTH_FAILED": "the keystore could not be opened with the supplied passcode",
    "KEYSTORE_BUSY": "another process holds a required lock",
    "INVALID_PERMISSIONS": "a required file or directory is not safely owned and protected",
    "LOCK_UNSAFE": "a lock file or lock directory is not safely owned and protected",
    "KEYSTORE_NOT_FOUND": "a required keystore or store does not exist",
    "INPUT_REQUIRED": "a required input is missing",
    "NODE_NOT_RUNNING": "no running node was found for this installation",
}

_SUGGESTIONS = {
    "UNSUPPORTED_CAPABILITY": "run the command without --output json/ndjson or --describe, "
                              "or use kli capabilities once introspection is available",
    "INVALID_OUTPUT": "pass --output human, --output json or --output ndjson, or set KLI_OUTPUT accordingly",
    "DUPLICATE_OUTPUT": "pass --output at most once",
    "COMMAND_REQUIRED": "name a command, for example kli status",
    "INTERNAL_ERROR": "set DEBUG_KLI=1 to print a redacted diagnostic trace to stderr",
    "NO_TERMINAL_RESULT": "inspect the keystore state before retrying; absence of output is not rollback",
    "CLEANUP_FAILED": "inspect the keystore state; the recorded effect may have been applied",
    "PREVIEW_UNSUPPORTED": "run the command without --dry-run, or check kli schema for a preview-capable command",
    "STALE_CONFIRMATION": "re-run with --dry-run to obtain a fresh preview and confirmation token",
}


def public_message(code):
    """Fixed public template for a stable code; never exception text."""
    return _MESSAGES.get(code, _MESSAGES["INTERNAL_ERROR"])


def _check_code(code):
    if not isinstance(code, str) or not _CODE_RE.match(code):
        raise ValueError("code must match ^[A-Z][A-Z0-9_]*$")
    return code


def _check_resource_type(value):
    if value not in RESOURCE_TYPES:
        raise ValueError("resource_type is not a registered public resource type")
    return value


class KliError(Exception):
    """Typed CLI failure carrying the frozen public error fields.

    ``message`` and ``suggested_action`` must be fixed public templates;
    ``argument``/``did_you_mean`` only from installed public flag/command
    tables; ``next_commands`` is always empty in this phase.
    """

    def __init__(self, code, category, message, *, retryable=False, argument=None,
                 did_you_mean=(), resource_type=None, observation=PRISTINE_OBSERVATION,
                 suggested_action=None, warnings=()):
        self.code = _check_code(code)
        self.category = Category(category)
        if not isinstance(message, str) or not message:
            raise ValueError("message must be a non-empty public template")
        self.message = message
        self.retryable = bool(retryable)
        if argument is not None and not isinstance(argument, str):
            raise TypeError("argument must be a string or None")
        self.argument = argument
        self.did_you_mean = tuple(dict.fromkeys(str(d) for d in did_you_mean))
        self.resource_type = _check_resource_type(resource_type)
        if not isinstance(observation, Observation):
            raise TypeError("observation must be an Observation")
        self.observation = observation
        self.suggested_action = _SUGGESTIONS.get(code, "") if suggested_action is None else suggested_action
        self.warnings = tuple({"code": _check_code(w["code"]), "message": str(w["message"])} for w in warnings)
        super().__init__(self.code)

    @property
    def exit_code(self):
        return EXIT_CODES[self.category]

    def with_observation(self, observation, **changes):
        """Copy with a replaced/adjusted observation (and optional field changes)."""
        fields = dict(code=self.code, category=self.category, message=self.message,
                      retryable=self.retryable, argument=self.argument,
                      did_you_mean=self.did_you_mean, resource_type=self.resource_type,
                      observation=observation, suggested_action=self.suggested_action,
                      warnings=self.warnings)
        fields.update(changes)
        return KliError(**fields)

    def to_error_object(self):
        """The frozen envelope ``error`` object (ADR-001 §5)."""
        obs = self.observation
        return {
            "code": self.code,
            "category": self.category.value,
            "message": self.message,
            "retryable": self.retryable,
            "details": {
                "argument": self.argument,
                "did_you_mean": list(self.did_you_mean),
                "resource_type": self.resource_type,
            },
            "partial_state": {
                "local": obs.local, "network": obs.network, "cleanup": obs.cleanup,
                "stage": obs.stage, "aid": obs.aid, "sn": obs.sn, "said": obs.said,
            },
            "suggested_action": self.suggested_action,
            "next_commands": [],
        }


def usage_error(code, *, argument=None, did_you_mean=(), resource_type=None, message=None):
    return KliError(code, Category.USAGE, message or public_message(code), argument=argument,
                    did_you_mean=did_you_mean, resource_type=resource_type)


def internal_error(code="INTERNAL_ERROR", *, observation=UNKNOWN_OBSERVATION, warnings=()):
    return KliError(code, Category.INTERNAL, public_message(code), observation=observation,
                    warnings=warnings)


def interrupted_error(observation=UNKNOWN_OBSERVATION):
    return KliError("INTERRUPTED", Category.INTERRUPTED, public_message("INTERRUPTED"),
                    observation=observation)


def timeout_error(code="OPERATION_TIMEOUT", observation=UNKNOWN_OBSERVATION):
    return KliError(code, Category.TIMEOUT, public_message(code), observation=observation)


_CLEANUP_WARNING = {"code": "CLEANUP_FAILED", "message": _MESSAGES["CLEANUP_FAILED"]}


def _replace_cleanup(observation, cleanup):
    return Observation(local=observation.local, network=observation.network, cleanup=cleanup,
                       stage=observation.stage, aid=observation.aid, sn=observation.sn,
                       said=observation.said)


def _mapped_details(details, public_flags, public_names):
    """Allowlist mapping of ServiceFailure.public_details -> error details."""
    argument = details.get("argument")
    if argument not in public_flags:
        argument = None
    resource_type = details.get("resource_type")
    if resource_type not in RESOURCE_TYPES:
        resource_type = None
    hints = details.get("did_you_mean", ())
    if not isinstance(hints, (list, tuple)):
        hints = ()
    did_you_mean = tuple(h for h in hints if isinstance(h, str) and h in public_names)
    return argument, did_you_mean, resource_type


def _retryable(failure, observation):
    if KIND_TO_CATEGORY[failure.kind] not in (Category.LOCK, Category.TIMEOUT):
        return False
    if (observation.local, observation.network, observation.cleanup) != ("unchanged", "not-started", "complete"):
        return False
    return failure.public_details.get("safe_to_repeat") is True


def finalize_outcome(outcome, *, interrupted=False, timed_out=False, cleanup_failed=False,
                     public_flags=(), public_names=()):
    """Map a stored terminal ServiceOutcome (or its absence) to public data.

    Returns ``(data, warnings, error)`` where exactly one of data/error is
    present. Absence of a stored result is failure (ADR-001 §5).
    """
    public_flags = frozenset(public_flags)
    public_names = frozenset(public_names)
    if outcome is None:
        if interrupted:
            return None, (), interrupted_error()
        if timed_out:
            return None, (), timeout_error()
        return None, (), internal_error("NO_TERMINAL_RESULT")
    if not isinstance(outcome, ServiceOutcome):
        raise TypeError("outcome must be a ServiceOutcome or None")
    warnings = tuple(dict(w) for w in outcome.public_warnings)
    observation = outcome.observation
    if cleanup_failed:
        warnings = warnings + (dict(_CLEANUP_WARNING),)
        observation = _replace_cleanup(observation, "failed")
    if outcome.failure is None:
        if cleanup_failed:
            return None, warnings, KliError("CLEANUP_FAILED", Category.INTERNAL,
                                            public_message("CLEANUP_FAILED"),
                                            observation=observation, warnings=warnings)
        return dict(_thaw(outcome.value)), warnings, None
    failure = outcome.failure
    argument, did_you_mean, resource_type = _mapped_details(failure.public_details, public_flags, public_names)
    retryable = False if cleanup_failed else _retryable(failure, outcome.observation)
    error = KliError(failure.code, KIND_TO_CATEGORY[failure.kind], public_message(failure.code),
                     retryable=retryable, argument=argument, did_you_mean=did_you_mean,
                     resource_type=resource_type, observation=observation, warnings=warnings)
    return None, warnings, error


def _thaw(value):
    """Plain JSON-compatible copy of a frozen public value."""
    if isinstance(value, MappingProxyType) or isinstance(value, dict):
        return {k: _thaw(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [_thaw(v) for v in value]
    return value


_SAFE_MODULE_PREFIXES = ("keri.", "hio.")
_SAFE_CLASS_MODULES = ("keri.", "hio.", "lmdb", "builtins")


def _class_id(exc):
    cls = type(exc)
    module = cls.__module__ or ""
    if module.startswith(_SAFE_CLASS_MODULES) or module in _SAFE_CLASS_MODULES:
        return f"{module}.{cls.__qualname__}"
    return "<unlisted exception class>"


def _frames(tb):
    for frame in traceback.extract_tb(tb):
        # traceback.FrameSummary has no module name; resolve via filename -> loaded module.
        module = _module_for_filename(frame.filename)
        if module is None or not module.startswith(_SAFE_MODULE_PREFIXES):
            continue
        yield f"at {module}:{frame.name}:{frame.lineno}"


def _module_for_filename(filename):
    import sys
    for name, mod in list(sys.modules.items()):
        path = getattr(mod, "__file__", None)
        if path and path == filename:
            return name
    return None


def diagnostic_record(exc, *, max_depth=4):
    """Redacted DEBUG_KLI record (ADR-003 §5).

    Only installed keri/hio frames as ``module:function:line`` and the
    exception class identifier when its module is keri/hio/lmdb/builtins.
    No messages, reprs, source lines, locals, argv or environment.
    """
    lines = []
    seen = set()
    label = "exception"
    current = exc
    depth = 0
    while current is not None and id(current) not in seen and depth < max_depth:
        seen.add(id(current))
        lines.append(f"{label}: {_class_id(current)}")
        lines.extend(_frames(current.__traceback__))
        nxt = current.__cause__ if current.__cause__ is not None else (
            None if current.__suppress_context__ else current.__context__)
        label = "cause"
        current = nxt
        depth += 1
    return lines
