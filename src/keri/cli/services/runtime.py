# -*- encoding: utf-8 -*-
"""
keri.cli.services.runtime module

Bounded execution of one Operation (ADR-005, ADR-006 §2). The runner owns
the budget check, the declared lease, every registered store, the HIO
scheduler and the outcome slot. It drives hio 0.7.21's Doist directly
(doers assigned, enter(), repeated recur(), exit() until deeds is empty)
because Doist.do() swallows KeyboardInterrupt and discards results.

No argparse, environment, prompt, stream or exit-code dependency. Stream
quarantine for legacy library prints is a CLI adapter concern (ADR-006 §1).
"""
import signal
import threading
import time
from contextlib import contextmanager
from dataclasses import replace

from hio.base import doing

from .locking import Lease, LeaseBusy, LeaseCancelled, LeaseUnsafe
from .types import (AccessMode, Cancellation, ExecutionBudget, Observation, Operation, RunPolicy,
                    ServiceFailure, ServiceOutcome)

TOCK = 0.03125      # scheduler tyme increment (seconds) between recurrences
_UNKNOWN = Observation(local="unknown", network="unknown", cleanup="unknown", stage="bootstrap",
                       aid=None, sn=None, said=None)
_PRISTINE = Observation(local="unchanged", network="not-started", cleanup="complete", stage="bootstrap",
                        aid=None, sn=None, said=None)


def begin_budget(policy, *, cancel=None, now=time.monotonic):
    """One immutable monotonic budget for the whole invocation. Create it
    before secret/input resolution; passing it along never resets it."""
    if not isinstance(policy, RunPolicy):
        raise TypeError("policy must be a RunPolicy")
    started = now()
    return ExecutionBudget(started=started, deadline=started + policy.timeout_s,
                           cancel=cancel if cancel is not None else Cancellation())


def _is_main_thread():
    return threading.current_thread() is threading.main_thread()


@contextmanager
def _observer(cancel, raise_interrupt):
    if not isinstance(cancel, Cancellation):
        raise TypeError("cancel must be a Cancellation")
    if not _is_main_thread():
        yield cancel
        return

    def handler(signum, frame):
        cancel.mark()
        if raise_interrupt:
            raise KeyboardInterrupt
    previous = signal.signal(signal.SIGINT, handler)
    try:
        yield cancel
    finally:
        signal.signal(signal.SIGINT, previous)


def sigint_observer(cancel):
    """Flag-only SIGINT observer for execution and commit windows: never
    raises into a library commit. Main thread only; restores the previous
    handler on exit. In other threads it installs nothing."""
    return _observer(cancel, raise_interrupt=False)


def interrupting_observer(cancel):
    """SIGINT observer for bounded input phases before any write: marks the
    observation and raises KeyboardInterrupt to unblock the read."""
    return _observer(cancel, raise_interrupt=True)


class ExecutionScope:
    """Runtime-owned mutable state of one execute(): budget, lease, owned
    resources (closed in reverse order) and the outcome slot (first record
    wins). Never returned to callers; the factory and finish callables
    receive it for the duration of the run only."""

    def __init__(self, budget, policy, lease=None):
        self.budget = budget
        self.policy = policy
        self.lease = lease
        self.once = policy.once
        self._owned = []
        self._outcome = None

    def own(self, resource, closer="close"):
        if not callable(getattr(resource, closer, None)):
            raise TypeError("owned resource must expose a close callable")
        self._owned.append((resource, closer))
        return resource

    def record(self, outcome):
        if not isinstance(outcome, ServiceOutcome):
            raise TypeError("outcome must be a ServiceOutcome")
        if self._outcome is None:
            self._outcome = outcome

    @property
    def outcome(self):
        return self._outcome

    def _close_owned(self):
        errors = []
        while self._owned:
            resource, closer = self._owned.pop()
            try:
                getattr(resource, closer)()
            except Exception as ex:  # noqa: BLE001 - every resource must still be attempted
                errors.append(ex)
        return errors


def _failure(kind, code, observation=_UNKNOWN, **details):
    return ServiceOutcome(value=None, failure=ServiceFailure(kind=kind, code=code, public_details=details),
                          observation=observation)


def _with_cleanup_failed(outcome):
    """Normalize a cleanup failure: a recorded success becomes an internal
    CLEANUP_FAILED failure that keeps its observed effects; a recorded
    failure keeps its kind/code with cleanup marked failed."""
    observation = replace(outcome.observation, cleanup="failed")
    if outcome.failure is None:
        return ServiceOutcome(value=None,
                              failure=ServiceFailure(kind="internal", code="CLEANUP_FAILED"),
                              observation=observation, public_warnings=outcome.public_warnings)
    return replace(outcome, observation=observation)


def execute(operation, *, policy, budget=None):
    """Run one Operation to a normalized ServiceOutcome after best-effort
    cleanup. The declared access profile is enforced here: an unsupported
    profile fails before anything runs, declared claims are leased before
    the factory, and the lease is released only after the scheduler and
    every owned resource have been closed."""
    if not isinstance(operation, Operation):
        raise TypeError("operation must be an Operation")
    if not isinstance(policy, RunPolicy):
        raise TypeError("policy must be a RunPolicy")
    own_observer = budget is None and _is_main_thread()
    if budget is None:
        budget = begin_budget(policy)
    elif not isinstance(budget, ExecutionBudget):
        raise TypeError("budget must be an ExecutionBudget")
    if own_observer:
        with sigint_observer(budget.cancel):
            return _execute(operation, policy, budget)
    return _execute(operation, policy, budget)


def _preflight(operation, budget):
    if budget.cancel.requested:
        return _failure("interrupted", "INTERRUPTED", _PRISTINE)
    if budget.expired():
        return _failure("deadline", "OPERATION_TIMEOUT", _PRISTINE)
    access = operation.access
    if not access.supported:
        return _failure("invalid_input", "UNSUPPORTED_CAPABILITY", _PRISTINE, reason=access.reason)
    if access.claims and access.lock_root is None:
        return _failure("invalid_input", "LOCK_ROOT_REQUIRED", _PRISTINE)
    return None


def _lock_deadline(policy, budget):
    if policy.lock_timeout_s is None:
        return budget.deadline
    return min(budget.deadline, time.monotonic() + policy.lock_timeout_s)


def _execute(operation, policy, budget):
    early = _preflight(operation, budget)
    if early is not None:
        return early
    lease = None
    if operation.access.claims:
        lease = Lease(operation.access.lock_root, operation.access.claims)
        try:
            lease.acquire(deadline=_lock_deadline(policy, budget), once=policy.lock_timeout_s == 0,
                          cancel=budget.cancel)
        except LeaseBusy:
            return _failure("busy", "KEYSTORE_BUSY", _PRISTINE)
        except LeaseCancelled:
            return _failure("interrupted", "INTERRUPTED", _PRISTINE)
        except LeaseUnsafe:
            return _failure("authentication", "LOCK_UNSAFE", _PRISTINE)
    scope = ExecutionScope(budget, policy, lease)
    try:
        return _run(operation, scope)
    finally:
        if lease is not None:
            lease.release()


def _run(operation, scope):
    budget = scope.budget
    doist = doing.Doist(tock=TOCK, real=False)
    cleanup_errors = []
    outcome = None
    try:
        if budget.cancel.requested:
            outcome = _failure("interrupted", "INTERRUPTED", _PRISTINE)
        elif budget.expired():
            outcome = _failure("deadline", "OPERATION_TIMEOUT", _PRISTINE)
        else:
            try:
                doist.doers = list(operation.factory(scope))
                doist.enter()           # inside the try: a failing later enter leaves earlier doers running
            except Exception:  # noqa: BLE001 - constructor/entry failure is an internal failure
                outcome = _failure("internal", "INTERNAL_ERROR")
            else:
                outcome = _loop(operation, scope, doist)
    finally:
        while doist.deeds:
            try:
                doist.exit()
            except Exception as ex:  # noqa: BLE001 - keep draining
                cleanup_errors.append(ex)
        cleanup_errors.extend(scope._close_owned())
    if outcome is None:
        outcome = _failure("internal", "NO_TERMINAL_RESULT")
    if cleanup_errors:
        return _with_cleanup_failed(outcome)
    if outcome.observation.cleanup == "unknown":
        # The runner drained its root scheduler and closed every owned
        # resource without error. This covers the owned tree only; children
        # a nested DoDoer abandoned are outside this claim (W-3/Q2).
        outcome = replace(outcome, observation=replace(outcome.observation, cleanup="complete"))
    return outcome


def _loop(operation, scope, doist):
    budget = scope.budget
    passes = 0
    while True:
        if budget.cancel.requested:
            return scope.outcome or _failure("interrupted", "INTERRUPTED")
        if budget.expired():
            return scope.outcome or _failure("deadline", "OPERATION_TIMEOUT")
        started = time.monotonic()
        try:
            doist.recur()
        except Exception:  # noqa: BLE001 - a doer raised (its own exit included)
            result = operation.finish(scope)
            if result is not None:
                scope.record(result)
                return _with_cleanup_failed(scope.outcome)
            return scope.outcome or _failure("internal", "INTERNAL_ERROR")
        passes += 1
        result = operation.finish(scope)
        if result is not None:
            scope.record(result)
            return scope.outcome
        if scope.outcome is not None:
            return scope.outcome
        if scope.policy.once:
            return _failure("pending", "OPERATION_PENDING")
        if not doist.deeds:
            return _failure("internal", "NO_TERMINAL_RESULT")
        if budget.cancel.requested:
            return _failure("interrupted", "INTERRUPTED")
        remaining = budget.remaining()
        if remaining <= 0:
            return _failure("deadline", "OPERATION_TIMEOUT")
        time.sleep(max(0.0, min(TOCK - (time.monotonic() - started), remaining)))
