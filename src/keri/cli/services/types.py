# -*- encoding: utf-8 -*-
"""
keri.cli.services.types module

Frozen public outcome/policy types from ADR-006 §2. These are inert,
immutable contracts: no namespace, live store, secret representation or
process-exit dependency enters them. Standard library only.
"""
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

FAILURE_KINDS = ("internal", "invalid_input", "missing_resource", "authentication",
                 "invalid_state", "busy", "deadline", "needs_input", "verification",
                 "interrupted", "pending")
LOCAL_STATES = ("unchanged", "changed", "unknown")
NETWORK_STATES = ("not-started", "started", "complete", "unknown")
CLEANUP_STATES = ("complete", "failed", "unknown")

_CODE_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_STAGE_RE = re.compile(r"^[a-z][a-z0-9_-]*$")


def freeze(value):
    """Return an immutable, JSON-compatible defensive copy of value.

    Mappings become MappingProxyType (recursively), lists/tuples/sets become
    tuples, scalars are returned unchanged. Non-finite floats and non-JSON
    scalars (bytes, arbitrary objects) raise.
    """
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("non-finite float is not JSON-compatible")
        return value
    if isinstance(value, Mapping):
        out = {}
        for key, val in value.items():
            if not isinstance(key, str):
                raise TypeError("mapping keys must be strings")
            out[key] = freeze(val)
        return MappingProxyType(out)
    if isinstance(value, (list, tuple, set, frozenset)):
        return tuple(freeze(item) for item in value)
    raise TypeError(f"unsupported value type for public data: {type(value).__name__}")


def _finite(name, value, *, positive=False, allow_none=False):
    if value is None and allow_none:
        return
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a number")
    if not math.isfinite(value):
        raise ValueError(f"{name} must be finite")
    if positive and value <= 0:
        raise ValueError(f"{name} must be > 0")
    if not positive and value < 0:
        raise ValueError(f"{name} must be >= 0")


def _enum(name, value, allowed):
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    if value not in allowed:
        raise ValueError(f"{name} must be one of {allowed}")


def _opt_str(name, value):
    if value is not None and not isinstance(value, str):
        raise TypeError(f"{name} must be a string or None")


@dataclass(frozen=True)
class RunPolicy:
    """Bounded execution policy (ADR-005/006): finite positive timeout,
    optional nonnegative lock timeout (capped by the deadline at runtime)."""
    timeout_s: float = 30.0
    lock_timeout_s: float | None = None
    once: bool = False

    def __post_init__(self):
        _finite("timeout_s", self.timeout_s, positive=True)
        _finite("lock_timeout_s", self.lock_timeout_s, allow_none=True)
        if not isinstance(self.once, bool):
            raise TypeError("once must be a bool")


@dataclass(frozen=True)
class Observation:
    """Last observed public state of one invocation (ADR-001 §5 partial_state)."""
    local: str
    network: str
    cleanup: str
    stage: str
    aid: str | None
    sn: int | None
    said: str | None

    def __post_init__(self):
        _enum("local", self.local, LOCAL_STATES)
        _enum("network", self.network, NETWORK_STATES)
        _enum("cleanup", self.cleanup, CLEANUP_STATES)
        if not isinstance(self.stage, str) or not _STAGE_RE.match(self.stage):
            raise ValueError("stage must be a registered public stage name")
        _opt_str("aid", self.aid)
        _opt_str("said", self.said)
        if self.sn is not None:
            if isinstance(self.sn, bool) or not isinstance(self.sn, int):
                raise TypeError("sn must be an int or None")
            if self.sn < 0:
                raise ValueError("sn must be >= 0")


@dataclass(frozen=True)
class ServiceFailure:
    """Typed domain failure: a kind (not a process exit status), a stable
    public code, and public details as an immutable defensive copy."""
    kind: str
    code: str
    public_details: Mapping = field(default_factory=dict)

    def __post_init__(self):
        _enum("kind", self.kind, FAILURE_KINDS)
        if not isinstance(self.code, str) or not _CODE_RE.match(self.code):
            raise ValueError("code must match ^[A-Z][A-Z0-9_]*$")
        if not isinstance(self.public_details, Mapping):
            raise TypeError("public_details must be a mapping")
        object.__setattr__(self, "public_details", freeze(self.public_details))


def _freeze_warning(warning):
    if not isinstance(warning, Mapping) or set(warning) != {"code", "message"}:
        raise ValueError("warning must have exactly code and message")
    if not isinstance(warning["message"], str):
        raise TypeError("warning message must be a string")
    if not isinstance(warning["code"], str) or not _CODE_RE.match(warning["code"]):
        raise ValueError("warning code must match ^[A-Z][A-Z0-9_]*$")
    return freeze(warning)


@dataclass(frozen=True)
class ServiceOutcome:
    """Terminal service result: exactly one of value/failure, plus the
    observation and public warnings. Stored before HIO unwinding."""
    value: Mapping | None
    failure: ServiceFailure | None
    observation: Observation
    public_warnings: tuple = ()

    def __post_init__(self):
        if (self.value is None) == (self.failure is None):
            raise ValueError("exactly one of value or failure must be present")
        if self.failure is not None and not isinstance(self.failure, ServiceFailure):
            raise TypeError("failure must be a ServiceFailure")
        if not isinstance(self.observation, Observation):
            raise TypeError("observation must be an Observation")
        if self.value is not None:
            if not isinstance(self.value, Mapping):
                raise TypeError("value must be a mapping")
            object.__setattr__(self, "value", freeze(self.value))
        object.__setattr__(self, "public_warnings",
                           tuple(_freeze_warning(w) for w in self.public_warnings))
