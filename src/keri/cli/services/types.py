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


# ---------------------------------------------------------------------------
# P2 additions (ADR-005/006 §2, ADR-008 Decision A). The four P1 types above
# are frozen; everything below is appended by W-6.
# ---------------------------------------------------------------------------

import threading as _threading
from collections.abc import Callable
from enum import Enum

_HEX_RE = re.compile(r"^[0-9a-f]{8,128}$")


class Cancellation:
    """Caller-owned cooperative cancellation observation. Mutable by design:
    observers mark it, runners poll it. Never raises into library commits."""

    __slots__ = ("_event",)

    def __init__(self):
        self._event = _threading.Event()

    def mark(self):
        self._event.set()

    @property
    def requested(self):
        return self._event.is_set()

    def __repr__(self):
        return f"Cancellation(requested={self.requested})"


@dataclass(frozen=True)
class ExecutionBudget:
    """One immutable monotonic start/deadline plus the cancellation observation.
    Passing a budget through loaders and execution never resets it."""
    started: float
    deadline: float
    cancel: Cancellation

    def __post_init__(self):
        _finite("started", self.started)
        _finite("deadline", self.deadline)
        if self.deadline < self.started:
            raise ValueError("deadline must be >= started")
        if not isinstance(self.cancel, Cancellation):
            raise TypeError("cancel must be a Cancellation")

    def remaining(self, now=None):
        import time
        now = time.monotonic() if now is None else now
        return self.deadline - now

    def expired(self, now=None):
        return self.remaining(now) <= 0


class AccessMode(str, Enum):
    READ = "read"
    WRITE = "write"


@dataclass(frozen=True)
class ResourceClaim:
    """One physical resource the operation declares before any constructor
    runs: kind (ks/db/cf/reg/not/mbx/keystore), resolved path, access mode and
    the canonical lock identity digest (hex)."""
    kind: str
    path: str
    mode: AccessMode
    identity: str

    def __post_init__(self):
        if not isinstance(self.kind, str) or not self.kind:
            raise ValueError("kind must be a nonempty string")
        if not isinstance(self.path, str) or not self.path:
            raise ValueError("path must be a nonempty string")
        if not isinstance(self.mode, AccessMode):
            raise TypeError("mode must be an AccessMode")
        if not isinstance(self.identity, str) or not _HEX_RE.match(self.identity):
            raise ValueError("identity must be a lowercase hex digest")


@dataclass(frozen=True)
class AccessProfile:
    """Deduplicated, globally ordered claim set. Exclusive (WRITE) wins over
    shared (READ) for the same identity; order is by identity bytes so every
    process acquires in the same order."""
    claims: tuple = ()
    supported: bool = True
    reason: str | None = None
    lock_root: str | None = None   # protected lock directory for the claims' leases

    def __post_init__(self):
        _opt_str("lock_root", self.lock_root)
        if not isinstance(self.supported, bool):
            raise TypeError("supported must be a bool")
        if not self.supported and not self.reason:
            raise ValueError("an unsupported profile must carry a public reason")
        _opt_str("reason", self.reason)
        merged = {}
        for claim in self.claims:
            if not isinstance(claim, ResourceClaim):
                raise TypeError("claims must be ResourceClaim instances")
            prior = merged.get(claim.identity)
            if prior is None or (prior.mode is AccessMode.READ and claim.mode is AccessMode.WRITE):
                merged[claim.identity] = claim
        ordered = tuple(merged[key] for key in sorted(merged, key=lambda k: k.encode("ascii")))
        object.__setattr__(self, "claims", ordered)


@dataclass(frozen=True)
class OperationRequest:
    """Base of operation-specific frozen request types (ADR-006 §2)."""
    operation: str

    def __post_init__(self):
        if not isinstance(self.operation, str) or not self.operation:
            raise ValueError("operation must be a nonempty string")


@dataclass(frozen=True)
class Operation:
    """Side-effect-free operation specification: typed request, declared
    access, lazy root-doer factory and the goal check. Construction opens
    nothing; the runner calls factory(scope) only after admission."""
    request: OperationRequest
    access: AccessProfile
    factory: Callable
    finish: Callable
    planner: Callable | None = None

    def __post_init__(self):
        if not isinstance(self.request, OperationRequest):
            raise TypeError("request must be an OperationRequest")
        if not isinstance(self.access, AccessProfile):
            raise TypeError("access must be an AccessProfile")
        if not callable(self.factory) or not callable(self.finish):
            raise TypeError("factory and finish must be callable")
        if self.planner is not None and not callable(self.planner):
            raise TypeError("planner must be callable or None")
