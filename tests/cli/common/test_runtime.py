# -*- encoding: utf-8 -*-
"""
tests.cli.common.test_runtime module

W-6 (P2): service types additions and the bounded runner (ADR-005/006).
"""
import dataclasses
import threading

import pytest

from keri.cli.services import types


# ---------------------------------------------------------------------------
# Section A: types additions (Task 1)
# ---------------------------------------------------------------------------

def test_p1_types_unchanged():
    """The four frozen P1 types keep their exact field names and defaults."""
    def names(klas):
        return tuple((f.name, f.default) for f in dataclasses.fields(klas))

    assert names(types.RunPolicy) == (("timeout_s", 30.0), ("lock_timeout_s", None), ("once", False))
    assert [f.name for f in dataclasses.fields(types.Observation)] == [
        "local", "network", "cleanup", "stage", "aid", "sn", "said"]
    assert [f.name for f in dataclasses.fields(types.ServiceFailure)] == ["kind", "code", "public_details"]
    assert [f.name for f in dataclasses.fields(types.ServiceOutcome)] == [
        "value", "failure", "observation", "public_warnings"]


def test_cancellation_mark_is_idempotent_and_thread_safe():
    cancel = types.Cancellation()
    assert cancel.requested is False
    threads = [threading.Thread(target=cancel.mark) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert cancel.requested is True
    cancel.mark()
    assert cancel.requested is True


def test_budget_remaining_and_expired_use_injected_clock():
    cancel = types.Cancellation()
    budget = types.ExecutionBudget(started=100.0, deadline=130.0, cancel=cancel)
    assert budget.remaining(now=110.0) == pytest.approx(20.0)
    assert budget.expired(now=129.9) is False
    assert budget.expired(now=130.0) is True
    assert budget.remaining(now=131.0) == pytest.approx(-1.0)
    with pytest.raises(dataclasses.FrozenInstanceError):
        budget.deadline = 1.0
    assert budget.cancel is cancel


def test_budget_rejects_nonfinite_or_inverted_bounds():
    cancel = types.Cancellation()
    with pytest.raises(ValueError):
        types.ExecutionBudget(started=10.0, deadline=5.0, cancel=cancel)
    with pytest.raises(ValueError):
        types.ExecutionBudget(started=0.0, deadline=float("inf"), cancel=cancel)
    with pytest.raises(TypeError):
        types.ExecutionBudget(started=0.0, deadline=1.0, cancel=None)


def test_access_profile_dedupes_write_wins_and_sorts_by_identity():
    a_read = types.ResourceClaim(kind="db", path="/x/db/a", mode=types.AccessMode.READ, identity="bbbbbbbb")
    a_write = types.ResourceClaim(kind="db", path="/x/db/a", mode=types.AccessMode.WRITE, identity="bbbbbbbb")
    b_read = types.ResourceClaim(kind="ks", path="/x/ks/b", mode=types.AccessMode.READ, identity="aaaaaaaa")
    profile = types.AccessProfile(claims=(a_read, b_read, a_write))
    assert [c.identity for c in profile.claims] == ["aaaaaaaa", "bbbbbbbb"]
    assert profile.claims[1].mode is types.AccessMode.WRITE
    assert profile.supported is True and profile.reason is None
    with pytest.raises(dataclasses.FrozenInstanceError):
        profile.claims = ()


def test_access_profile_unsupported_requires_reason():
    with pytest.raises(ValueError):
        types.AccessProfile(claims=(), supported=False)
    profile = types.AccessProfile(claims=(), supported=False, reason="ownership-unknown")
    assert profile.reason == "ownership-unknown"


def test_resource_claim_validates_fields():
    with pytest.raises(ValueError):
        types.ResourceClaim(kind="db", path="", mode=types.AccessMode.READ, identity="aaaaaaaa")
    with pytest.raises(ValueError):
        types.ResourceClaim(kind="db", path="/x", mode=types.AccessMode.READ, identity="not-hex!")
    with pytest.raises(TypeError):
        types.ResourceClaim(kind="db", path="/x", mode="write", identity="aaaaaaaa")


def test_operation_construction_is_effect_free():
    calls = []

    def factory(scope):
        calls.append("factory")
        return ()

    def finish(scope):
        calls.append("finish")
        return None

    request = types.OperationRequest(operation="noop")
    op = types.Operation(request=request, access=types.AccessProfile(claims=()),
                         factory=factory, finish=finish)
    assert op.planner is None
    assert calls == []
    with pytest.raises(TypeError):
        types.Operation(request=request, access=types.AccessProfile(claims=()),
                        factory=None, finish=finish)
    with pytest.raises(TypeError):
        types.Operation(request="noop", access=types.AccessProfile(claims=()),
                        factory=factory, finish=finish)


# ---------------------------------------------------------------------------
# Section B: bounded runner (Task 5)
# ---------------------------------------------------------------------------

import os
import signal
import time

from hio.base import doing

from keri.cli.services import locking, runtime
from keri.cli.services.types import (AccessMode, AccessProfile, Cancellation, ExecutionBudget, Observation,
                                     Operation, OperationRequest, ResourceClaim, RunPolicy, ServiceFailure,
                                     ServiceOutcome)

OBS = Observation(local="unchanged", network="not-started", cleanup="complete", stage="bootstrap",
                  aid=None, sn=None, said=None)


def success(value=None):
    return ServiceOutcome(value=value or {"ok": True}, failure=None, observation=OBS)


class Ticker(doing.Doer):
    """Real doer: counts recurrences, finishes after n, records lifecycle."""

    def __init__(self, n=3, log=None, bad_exit=False, bad_enter=False, **kwa):
        super().__init__(**kwa)
        self.n, self.count, self.log = n, 0, log if log is not None else []
        self.bad_exit, self.bad_enter = bad_exit, bad_enter

    def enter(self, **kwa):
        if self.bad_enter:
            raise RuntimeError("enter")
        self.log.append("+")

    def recur(self, tyme):
        self.count += 1
        return self.count >= self.n

    def exit(self):
        self.log.append("-")
        if self.bad_exit:
            raise RuntimeError("exit")


class Resource:
    def __init__(self, log, name, bad=False):
        self.log, self.name, self.bad, self.closed = log, name, bad, False

    def close(self, clear=False):
        self.log.append("close:" + self.name)
        self.closed = True
        if self.bad:
            raise OSError("close")


def make_op(factory, finish, claims=(), lock_root=None):
    return Operation(request=OperationRequest(operation="test"),
                     access=AccessProfile(claims=tuple(claims), lock_root=lock_root),
                     factory=factory, finish=finish)


def test_begin_budget_uses_policy_timeout_and_clock():
    cancel = Cancellation()
    budget = runtime.begin_budget(RunPolicy(timeout_s=2.5), cancel=cancel, now=lambda: 100.0)
    assert budget.started == 100.0 and budget.deadline == 102.5 and budget.cancel is cancel
    budget2 = runtime.begin_budget(RunPolicy())
    assert budget2.deadline - budget2.started == pytest.approx(30.0)


def test_execute_runs_a_real_doer_and_returns_recorded_outcome():
    log = []
    ticker = Ticker(n=3, log=log)

    def finish(scope):
        return success({"count": ticker.count}) if ticker.count >= 3 else None
    out = runtime.execute(make_op(lambda scope: [ticker], finish), policy=RunPolicy(timeout_s=5))
    assert out.failure is None and out.value["count"] == 3
    assert log == ["+", "-"]
    assert out.observation.cleanup == "complete"


def test_execute_deadline_expiry_is_deadline_failure_with_cleanup():
    log = []
    op = make_op(lambda scope: [Ticker(n=10 ** 9, log=log)], lambda scope: None)
    start = time.monotonic()
    out = runtime.execute(op, policy=RunPolicy(timeout_s=0.3))
    assert time.monotonic() - start < 2.0
    assert out.failure.kind == "deadline" and out.failure.code == "OPERATION_TIMEOUT"
    assert out.observation.cleanup == "complete" and log == ["+", "-"]


def test_execute_expired_budget_fails_before_factory():
    calls = []
    cancel = Cancellation()
    budget = ExecutionBudget(started=0.0, deadline=0.0, cancel=cancel)
    out = runtime.execute(make_op(lambda s: calls.append("f") or [], lambda s: None),
                          policy=RunPolicy(), budget=budget)
    assert out.failure.kind == "deadline" and calls == []


def test_execute_cancellation_from_thread_is_interrupted():
    cancel = Cancellation()
    budget = runtime.begin_budget(RunPolicy(timeout_s=5), cancel=cancel)
    log = []
    op = make_op(lambda scope: [Ticker(n=10 ** 9, log=log)], lambda scope: None)
    threading.Timer(0.2, cancel.mark).start()
    out = runtime.execute(op, policy=RunPolicy(timeout_s=5), budget=budget)
    assert out.failure.kind == "interrupted" and out.failure.code == "INTERRUPTED"
    assert log == ["+", "-"]


def test_execute_once_unmet_goal_is_pending():
    log = []
    op = make_op(lambda scope: [Ticker(n=50, log=log)], lambda scope: None)
    out = runtime.execute(op, policy=RunPolicy(timeout_s=5, once=True))
    assert out.failure.kind == "pending" and out.failure.code == "OPERATION_PENDING"
    assert log == ["+", "-"]


def test_execute_unsupported_profile_fails_before_factory():
    calls = []
    op = Operation(request=OperationRequest(operation="t"),
                   access=AccessProfile(claims=(), supported=False, reason="ownership-unknown"),
                   factory=lambda s: calls.append("f") or [], finish=lambda s: None)
    out = runtime.execute(op, policy=RunPolicy())
    assert out.failure.kind == "invalid_input" and out.failure.code == "UNSUPPORTED_CAPABILITY"
    assert out.failure.public_details["reason"] == "ownership-unknown"
    assert calls == []


def test_execute_exit_failure_after_success_is_internal_cleanup_failed_with_effects_kept():
    log = []
    ticker = Ticker(n=1, log=log, bad_exit=True)
    changed = Observation(local="changed", network="not-started", cleanup="complete", stage="accepted",
                          aid=None, sn=1, said=None)

    def finish(scope):
        return ServiceOutcome(value={"ok": True}, failure=None, observation=changed) if ticker.count else None
    out = runtime.execute(make_op(lambda s: [ticker], finish), policy=RunPolicy(timeout_s=5))
    assert out.failure.kind == "internal" and out.failure.code == "CLEANUP_FAILED"
    assert out.observation.local == "changed" and out.observation.cleanup == "failed"
    assert out.value is None


def test_execute_cleanup_failure_after_failure_keeps_primary_failure():
    log = []
    op = make_op(lambda s: [Ticker(n=10 ** 9, log=log, bad_exit=True)], lambda s: None)
    out = runtime.execute(op, policy=RunPolicy(timeout_s=0.2))
    assert out.failure.kind == "deadline" and out.observation.cleanup == "failed"


def test_execute_drains_all_doers_when_several_exits_fail():
    log = []
    doers = [Ticker(n=10 ** 9, log=log, bad_exit=True), Ticker(n=10 ** 9, log=log, bad_exit=True),
             Ticker(n=10 ** 9, log=log)]
    out = runtime.execute(make_op(lambda s: doers, lambda s: None), policy=RunPolicy(timeout_s=0.2))
    assert log.count("+") == 3 and log.count("-") == 3
    assert out.observation.cleanup == "failed"


def test_execute_owned_resources_close_reverse_order_and_factory_failure_closes_owned():
    log = []

    def factory(scope):
        scope.own(Resource(log, "a"))
        scope.own(Resource(log, "b"))
        raise RuntimeError("constructor")
    out = runtime.execute(make_op(factory, lambda s: None), policy=RunPolicy(timeout_s=5))
    assert out.failure.kind == "internal" and out.failure.code == "INTERNAL_ERROR"
    assert log == ["close:b", "close:a"]
    assert "constructor" not in repr(out)


def test_execute_enter_failure_exits_already_entered_doers():
    log = []
    doers = [Ticker(n=5, log=log), Ticker(n=5, log=log, bad_enter=True)]
    out = runtime.execute(make_op(lambda s: doers, lambda s: None), policy=RunPolicy(timeout_s=5))
    assert out.failure.kind == "internal"
    # hio runs the failing doer's own exit inside enter(); the runner must still exit the first doer
    assert log == ["+", "-", "-"]


def test_execute_owned_close_failure_marks_cleanup_failed():
    log = []
    ticker = Ticker(n=1, log=log)

    def factory(scope):
        scope.own(Resource(log, "x", bad=True))
        return [ticker]
    out = runtime.execute(make_op(factory, lambda s: success() if ticker.count else None),
                          policy=RunPolicy(timeout_s=5))
    assert out.failure.code == "CLEANUP_FAILED" and "close:x" in log


def test_execute_records_outcome_before_exit_and_first_record_wins():
    order = []

    class Recorder(Ticker):
        def exit(self):
            order.append("exit")
            super().exit()
    rec = Recorder(n=10 ** 9)   # does not finish itself: exit happens at cleanup, after the record

    def finish(scope):
        if rec.count:
            order.append("record")
            scope.record(success({"first": True}))
            scope.record(success({"first": False}))
            return scope.outcome
        return None
    out = runtime.execute(make_op(lambda s: [rec], finish), policy=RunPolicy(timeout_s=5))
    assert order == ["record", "exit"] and out.value["first"] is True


def test_execute_finishing_without_result_is_no_terminal_result():
    out = runtime.execute(make_op(lambda s: [Ticker(n=1)], lambda s: None), policy=RunPolicy(timeout_s=5))
    assert out.failure.kind == "internal" and out.failure.code == "NO_TERMINAL_RESULT"


def test_execute_acquires_declared_lease_and_releases_after_cleanup(tmp_path):
    root = str(tmp_path / "locks")
    ident = locking.lock_identity(kind="keystore", root="/r", base="", name="n")
    claim = ResourceClaim(kind="keystore", path="/r/keri/ks/n", mode=AccessMode.WRITE, identity=ident)
    seen = {}

    def factory(scope):
        seen["held"] = scope.lease.held
        t = Ticker(n=1)
        return [t]
    out = runtime.execute(make_op(factory, lambda s: success(), claims=[claim], lock_root=root),
                          policy=RunPolicy(timeout_s=5))
    assert out.failure is None and seen["held"] == (ident,)
    with locking.Lease(root, (claim,)) as lease:       # released after execute returned
        assert lease.held == (ident,)


def test_execute_lease_contention_is_busy_before_factory(tmp_path):
    root = str(tmp_path / "locks")
    ident = "e" * 64
    claim = ResourceClaim(kind="keystore", path="/r/x", mode=AccessMode.WRITE, identity=ident)
    holder = locking.Lease(root, (claim,))
    holder.acquire(deadline=time.monotonic() + 5)
    calls = []
    try:
        out = runtime.execute(make_op(lambda s: calls.append("f") or [], lambda s: None, claims=[claim],
                                      lock_root=root), policy=RunPolicy(timeout_s=5, lock_timeout_s=0.2))
    finally:
        holder.release()
    assert out.failure.kind == "busy" and out.failure.code == "KEYSTORE_BUSY" and calls == []


def test_execute_lock_wait_honours_cancellation(tmp_path):
    root = str(tmp_path / "locks")
    claim = ResourceClaim(kind="keystore", path="/r/x", mode=AccessMode.WRITE, identity="f" * 64)
    holder = locking.Lease(root, (claim,))
    holder.acquire(deadline=time.monotonic() + 5)
    cancel = Cancellation()
    budget = runtime.begin_budget(RunPolicy(timeout_s=5), cancel=cancel)
    threading.Timer(0.2, cancel.mark).start()
    try:
        start = time.monotonic()
        out = runtime.execute(make_op(lambda s: [], lambda s: None, claims=[claim], lock_root=root),
                              policy=RunPolicy(timeout_s=5), budget=budget)
        assert time.monotonic() - start < 2.0
    finally:
        holder.release()
    assert out.failure.kind == "interrupted"


def test_declared_write_without_lock_root_is_refused():
    claim = ResourceClaim(kind="keystore", path="/r/x", mode=AccessMode.WRITE, identity="a" * 64)
    out = runtime.execute(make_op(lambda s: [], lambda s: None, claims=[claim]), policy=RunPolicy())
    assert out.failure.kind == "invalid_input" and out.failure.code == "LOCK_ROOT_REQUIRED"


def test_sigint_observer_flag_only_in_main_thread_and_restores_handler():
    cancel = Cancellation()
    before = signal.getsignal(signal.SIGINT)
    with runtime.sigint_observer(cancel):
        os.kill(os.getpid(), signal.SIGINT)
        time.sleep(0.05)
        assert cancel.requested is True
    assert signal.getsignal(signal.SIGINT) is before


def test_sigint_observer_installs_nothing_in_worker_thread():
    cancel = Cancellation()
    before = signal.getsignal(signal.SIGINT)
    seen = {}

    def work():
        with runtime.sigint_observer(cancel):
            seen["handler"] = signal.getsignal(signal.SIGINT)
    t = threading.Thread(target=work)
    t.start()
    t.join()
    assert seen["handler"] is before and cancel.requested is False


def test_interrupting_observer_raises_and_marks():
    cancel = Cancellation()
    before = signal.getsignal(signal.SIGINT)
    with pytest.raises(KeyboardInterrupt):
        with runtime.interrupting_observer(cancel):
            os.kill(os.getpid(), signal.SIGINT)
            time.sleep(0.5)
    assert cancel.requested is True and signal.getsignal(signal.SIGINT) is before


def test_execute_in_main_thread_observes_sigint_as_interrupted_without_raising():
    log = []
    op = make_op(lambda s: [Ticker(n=10 ** 9, log=log)], lambda s: None)
    threading.Timer(0.2, lambda: os.kill(os.getpid(), signal.SIGINT)).start()
    before = signal.getsignal(signal.SIGINT)
    out = runtime.execute(op, policy=RunPolicy(timeout_s=5))
    assert out.failure.kind == "interrupted" and log == ["+", "-"]
    assert signal.getsignal(signal.SIGINT) is before
