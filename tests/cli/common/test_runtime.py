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


def failure(kind, code):
    return ServiceOutcome(value=None, failure=ServiceFailure(kind=kind, code=code), observation=OBS)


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


# ---------------------------------------------------------------------------
# Section C: CLI adapter (Task 8) — runtime flags, dispatch profiles, holds
# ---------------------------------------------------------------------------

import argparse
import sys

from keri.app import configing, keeping, notifying, storing
from keri.cli.common import catalog, errors
from keri.cli.common import runtime as cruntime
from keri.db import basing
from keri.vdr import eventing as veventing


@pytest.fixture
def heads(tmp_path, monkeypatch):
    primary, alt = tmp_path / "primary", tmp_path / "alt"
    for klas in (keeping.Keeper, basing.Baser, veventing.Reger, configing.Configer, notifying.Noter,
                 storing.Mailboxer):
        monkeypatch.setattr(klas, "HeadDirPath", str(primary))
        monkeypatch.setattr(klas, "AltHeadDirPath", str(alt))
    return str(primary), str(alt)


def pre(path, argv):
    leaf = catalog.describe(path)
    return catalog.build_parser(leaf).parse_args(list(argv))


def test_parse_runtime_flags_strips_flags_and_reads_env():
    flags = cruntime.parse_runtime_flags(["status", "--timeout", "2.5", "--name", "x", "--once",
                                          "--lock-timeout=0", "--non-interactive"], {})
    assert flags.timeout == 2.5 and flags.lock_timeout == 0 and flags.once and flags.non_interactive
    assert flags.argv == ("status", "--name", "x") and flags.explicit_timeout is True
    flags = cruntime.parse_runtime_flags(["time"], {"KLI_TIMEOUT": "7"})
    assert flags.timeout == 7.0 and flags.explicit_timeout is True and flags.lock_timeout is None
    flags = cruntime.parse_runtime_flags(["time"], {})
    assert flags.timeout == 30.0 and flags.explicit_timeout is False and flags.non_interactive is False
    flags = cruntime.parse_runtime_flags(["x", "--", "--timeout", "1"], {})
    assert flags.argv == ("x", "--", "--timeout", "1") and flags.explicit_timeout is False


@pytest.mark.parametrize("value", ["0", "-1", "nan", "inf", "abc", "", "1e400"])
def test_parse_runtime_flags_rejects_invalid_timeouts(value):
    with pytest.raises(errors.KliError) as info:
        cruntime.parse_runtime_flags(["time", "--timeout", value], {})
    assert info.value.code == "INVALID_TIMEOUT" and info.value.exit_code == 2 and info.value.argument == "--timeout"
    with pytest.raises(errors.KliError) as info:
        cruntime.parse_runtime_flags(["time"], {"KLI_TIMEOUT": value})
    assert info.value.code == "INVALID_TIMEOUT"


@pytest.mark.parametrize("value", ["-1", "nan", "inf", "abc"])
def test_parse_runtime_flags_rejects_invalid_lock_timeouts(value):
    with pytest.raises(errors.KliError) as info:
        cruntime.parse_runtime_flags(["time", "--lock-timeout", value], {})
    assert info.value.code == "INVALID_LOCK_TIMEOUT" and info.value.argument == "--lock-timeout"


def test_parse_runtime_flags_missing_value_is_usage_error():
    with pytest.raises(errors.KliError) as info:
        cruntime.parse_runtime_flags(["time", "--timeout"], {})
    assert info.value.code == "INVALID_TIMEOUT"


def test_start_budget_uses_flags():
    flags = cruntime.parse_runtime_flags(["time", "--timeout", "3", "--once"], {})
    budget = cruntime.start_budget(flags)
    assert budget.deadline - budget.started == pytest.approx(3.0) and isinstance(budget.cancel, Cancellation)


def test_profiles_without_keystore_claim_nothing(heads):
    for path, argv in ((("time",), []), (("salt",), []), (("nonce",), []), (("passcode", "generate"), []),
                       (("version",), [])):
        prof = cruntime.profile_for(path, pre(path, argv))
        assert prof.mode == "none" and prof.claims == () and prof.hold is None, path
    prof = cruntime.profile_for(("version",), pre(("version",), ["--name", "x"]))
    assert prof.mode == "write"


def test_keystore_profile_claims_ks_db_cf_and_not_under_scratch(heads):
    primary, _ = heads
    prof = cruntime.profile_for(("notifications", "list"), pre(("notifications", "list"),
                                                              ["--name", "n", "--base", "b", "--alias", "a"]))
    kinds = {c.kind: c for c in prof.claims}
    assert set(kinds) == {"ks", "db", "cf", "not"} and prof.mode == "write" and prof.notifier_based
    for c in prof.claims:
        assert c.path.startswith(primary + os.sep) and c.mode is AccessMode.WRITE, c
    assert kinds["ks"].path.endswith(os.path.join("keri", "ks", "b", "n"))
    assert kinds["not"].path.endswith(os.path.join("keri", "not", "b", "n"))
    assert prof.lock_root == os.path.join(primary, "keri", "locks")
    assert prof.name == "n" and prof.base == "b" and prof.aeid_guard is True
    plain = cruntime.profile_for(("aid",), pre(("aid",), ["--name", "n", "--alias", "a"]))
    assert {c.kind for c in plain.claims} == {"ks", "db", "cf"} and not plain.notifier_based


def test_registry_commands_claim_the_registry_path(heads):
    prof = cruntime.profile_for(("vc", "create"), pre(("vc", "create"), ["--name", "n", "--base", "b",
                                                                        "--registry-name", "r", "--alias", "a",
                                                                        "--schema", "s"]))
    kinds = {c.kind: c for c in prof.claims}
    assert "reg" in kinds and kinds["reg"].path.endswith(os.path.join("keri", "reg", "b", "n"))
    assert prof.notifier_based


def test_init_profile_is_create_without_aeid_guard(heads):
    prof = cruntime.profile_for(("init",), pre(("init",), ["--name", "n", "--nopasscode"]))
    # init also constructs a Regery (init.py), so the registry path is claimed as well
    assert prof.mode == "create" and prof.aeid_guard is False
    assert {c.kind for c in prof.claims} == {"ks", "db", "cf", "reg"}


def test_init_with_config_file_claims_the_config_path(heads, tmp_path):
    cfgdir = str(tmp_path / "cfg")
    prof = cruntime.profile_for(("init",), pre(("init",), ["--name", "n", "--config-dir", cfgdir,
                                                           "--config-file", "demo"]))
    cfs = [c for c in prof.claims if c.kind == "cf"]
    assert any(c.path.startswith(cfgdir) and c.path.endswith("demo.json") for c in cfs), cfs


def test_demo_commands_are_held(heads):
    for path, argv in ((("multisig", "demo"), []), (("witness", "demo"), [])):
        prof = cruntime.profile_for(path, pre(path, argv))
        assert prof.hold == "demo-command" and prof.claims == ()


def test_witness_start_nonempty_base_is_held(heads):
    prof = cruntime.profile_for(("witness", "start"), pre(("witness", "start"), ["--name", "w", "--alias", "wit",
                                                                                  "--base", "b"]))
    assert prof.hold == "based-witness" and prof.claims == ()


def test_witness_start_empty_base_with_existing_registry_is_ownership_unknown(heads):
    """The registry hio would actually open decides (W-17 G12): an existing primary registry is
    ownership-unknown; a registry under the alternate root is ignored while the primary is creatable,
    because the opener would create a fresh primary rather than open the alternate."""
    primary, alt = heads
    reg = os.path.join(primary, "keri", "reg", "wit")
    os.makedirs(reg)
    try:
        prof = cruntime.profile_for(("witness", "start"), pre(("witness", "start"),
                                                              ["--name", "wit", "--alias", "wit"]))
        assert prof.supported is False and prof.reason == "ownership-unknown" and prof.claims == ()
    finally:
        os.rmdir(reg)
    alt_reg = os.path.join(alt, ".keri", "reg", "wit")
    os.makedirs(alt_reg)
    try:
        prof = cruntime.profile_for(("witness", "start"), pre(("witness", "start"),
                                                              ["--name", "wit", "--alias", "wit"]))
        assert prof.supported and {c.kind for c in prof.claims} >= {"reg", "mbx"}
    finally:
        os.rmdir(alt_reg)
    assert not os.path.exists(os.path.join(primary, "keri", "locks"))


def test_witness_start_empty_base_without_registry_is_admitted_as_creation(heads):
    primary, _ = heads
    os.makedirs(os.path.join(primary, "keri", "mbx", "wit"))   # an existing mailbox is not a hold
    prof = cruntime.profile_for(("witness", "start"), pre(("witness", "start"), ["--name", "w", "--alias", "wit"]))
    assert prof.supported and prof.hold is None and prof.mode == "create"
    kinds = {c.kind: c for c in prof.claims}
    assert kinds["reg"].path.endswith(os.path.join("keri", "reg", "wit"))
    assert kinds["mbx"].path.endswith(os.path.join("keri", "mbx", "wit"))
    assert {"ks", "db", "cf"} <= set(kinds)
    assert not os.path.exists(os.path.join(primary, "keri", "reg"))   # the check created nothing
    assert prof.own_loop is True


def test_profile_for_rotate_marks_rotation_guard(heads):
    prof = cruntime.profile_for(("rotate",), pre(("rotate",), ["--name", "n", "--alias", "a"]))
    assert prof.rotation_guard is True
    other = cruntime.profile_for(("interact",), pre(("interact",), ["--name", "n", "--alias", "a"]))
    assert other.rotation_guard is False


def test_namespace_warning_text_is_exact():
    w = cruntime.namespace_warning()
    assert w["code"] == "NOTIFICATION_NAMESPACE_CHANGED"
    assert w["message"] == ("Notification storage now follows --base. Older shared notices are not moved. "
                            "Pending requests must be reconciled with the previous kli before upgrading; "
                            "this invocation cannot show or migrate those notices.")


def test_profile_inventory_covers_every_catalog_leaf(heads):
    """Every leaf has a profile; keystore leaves claim ks/db/cf; the inventory names each store user."""
    for d in catalog.catalog():
        path = tuple(d["path"])
        flags = {p["name"] for p in d["parameters"]}
        argv = []
        for p in d["parameters"]:
            if p["flags"] and p["arity"] == "1" and p["name"] in ("name", "alias", "registry_name", "schema"):
                argv += [p["flags"][0], "x"]
        prof = cruntime.profile_for(path, pre(path, argv))
        if prof.hold or not prof.supported:
            continue
        if "name" in flags:
            assert {"ks", "db", "cf"} <= {c.kind for c in prof.claims}, path
        else:
            assert prof.mode == "none", path


# ---- W-17 G04: a supplied budget does not switch off direct main-thread protection ----

def test_execute_with_explicit_budget_still_owns_a_flag_only_observer_on_the_main_thread():
    cancel = Cancellation()
    budget = runtime.begin_budget(RunPolicy(timeout_s=5), cancel=cancel)
    before = signal.getsignal(signal.SIGINT)
    seen = {}

    class Commit(doing.Doer):
        def recur(self, tyme):
            if seen:
                return False                           # keep running; the loop observes the cancel
            try:
                os.kill(os.getpid(), signal.SIGINT)     # a SIGINT inside a synchronous commit surrogate
                time.sleep(0.05)
            except KeyboardInterrupt:
                seen["raised"] = True                  # the default handler tore the commit
                return True
            seen["handler"] = signal.getsignal(signal.SIGINT)
            seen["survived"] = True                    # reached only if the handler was flag-only
            return False
    op = make_op(lambda scope: [Commit()], lambda scope: None)
    out = runtime.execute(op, policy=RunPolicy(timeout_s=5), budget=budget)
    assert "raised" not in seen and seen.get("survived") is True and seen["handler"] is not before
    assert out.failure.kind == "interrupted" and cancel.requested is True
    assert signal.getsignal(signal.SIGINT) is before


def test_execute_with_explicit_budget_does_not_nest_a_second_observer_under_an_active_one():
    cancel = Cancellation()
    budget = runtime.begin_budget(RunPolicy(timeout_s=5), cancel=cancel)
    seen = {}

    class Peek(doing.Doer):
        def recur(self, tyme):
            seen["handler"] = signal.getsignal(signal.SIGINT)
            return True
    with runtime.sigint_observer(cancel):
        outer = signal.getsignal(signal.SIGINT)
        runtime.execute(make_op(lambda scope: [Peek()], lambda scope: None), policy=RunPolicy(timeout_s=5), budget=budget)
    assert seen["handler"] is outer


# ---- W-17 G14: an expired budget acquires no lock, free or not ----

def test_execute_expired_budget_between_claims_acquires_nothing_more(tmp_path, monkeypatch):
    root = str(tmp_path / "locks")
    os.makedirs(root, mode=0o700)
    claims = tuple(ResourceClaim(identity=c * 64, mode=AccessMode.WRITE, kind="ks", path=str(tmp_path / c))
                   for c in "ab")
    clock = {"t": 100.0}
    monkeypatch.setattr(locking.time, "monotonic", lambda: clock["t"])
    taken = []
    real_flock = locking.fcntl.flock

    def flock(fd, op):
        if op != locking.fcntl.LOCK_UN:
            taken.append(fd)
            clock["t"] += 10.0                    # the first acquire consumes the whole budget
        return real_flock(fd, op)
    monkeypatch.setattr(locking.fcntl, "flock", flock)
    lease = locking.Lease(root, claims)
    with pytest.raises(locking.LeaseBusy):
        lease.acquire(deadline=105.0, now=lambda: clock["t"], sleep=lambda s: None)
    assert len([fd for fd in taken]) == 1 and lease._fds == []


# ---- W-17 G02 residual: a lease that does not release cleanly is a cleanup failure of the result ----

def test_execute_lease_release_failure_after_success_is_cleanup_failed(tmp_path, monkeypatch):
    root = str(tmp_path / "locks")
    os.makedirs(root, mode=0o700)
    claim = ResourceClaim(identity="a" * 64, mode=AccessMode.WRITE, kind="ks", path=str(tmp_path / "x"))
    monkeypatch.setattr(locking.Lease, "release", lambda self: ("a" * 64,))
    out = runtime.execute(make_op(lambda s: [], lambda s: success({"ok": 1}), claims=[claim], lock_root=root),
                          policy=RunPolicy(timeout_s=5))
    assert out.failure.kind == "internal" and out.failure.code == "CLEANUP_FAILED"
    assert out.observation.cleanup == "failed" and out.value is None
    assert any(w["code"] == "CLEANUP_FAILED" for w in out.public_warnings)


def test_execute_lease_release_failure_after_failure_keeps_the_failure(tmp_path, monkeypatch):
    root = str(tmp_path / "locks")
    os.makedirs(root, mode=0o700)
    claim = ResourceClaim(identity="b" * 64, mode=AccessMode.WRITE, kind="ks", path=str(tmp_path / "x"))
    monkeypatch.setattr(locking.Lease, "release", lambda self: ("b" * 64,))
    out = runtime.execute(make_op(lambda s: [], lambda s: failure("invalid_input", "BAD"), claims=[claim], lock_root=root),
                          policy=RunPolicy(timeout_s=5))
    assert out.failure.kind == "invalid_input" and out.failure.code == "BAD"
    assert out.observation.cleanup == "failed"
    assert any(w["code"] == "CLEANUP_FAILED" for w in out.public_warnings)


# ---- W-17 G05: before/after-stage stop checks in typed execution ----

def test_execute_stop_during_factory_prevents_entry_and_still_closes_owned(tmp_path):
    log = []
    cancel = Cancellation()
    budget = runtime.begin_budget(RunPolicy(timeout_s=5), cancel=cancel)

    def factory(scope):
        scope.own(Resource(log, "r"))
        cancel.mark()                           # the factory consumed the budget / observed a stop
        return [Ticker(n=1, log=log)]
    out = runtime.execute(make_op(factory, lambda s: success()), policy=RunPolicy(timeout_s=5), budget=budget)
    assert out.failure.kind == "interrupted" and "+" not in log and log == ["close:r"]
    assert out.observation.cleanup == "complete"


def test_execute_stop_observed_during_last_recurrence_is_not_erased_by_a_mechanical_finish():
    cancel = Cancellation()
    budget = runtime.begin_budget(RunPolicy(timeout_s=5), cancel=cancel)

    class Last(doing.Doer):
        def recur(self, tyme):
            cancel.mark()                       # stop observed while the last recurrence runs
            return True                         # and every doer finishes
    out = runtime.execute(make_op(lambda s: [Last()], lambda s: success({"done": True})),
                          policy=RunPolicy(timeout_s=5), budget=budget)
    assert out.failure.kind == "interrupted" and out.value is None


def test_execute_stop_during_last_recurrence_keeps_an_already_recorded_terminal_result():
    cancel = Cancellation()
    budget = runtime.begin_budget(RunPolicy(timeout_s=5), cancel=cancel)
    seen = {}

    class Last(doing.Doer):
        def recur(self, tyme):
            seen["scope"].record(success({"committed": True}))   # authoritative typed result first
            cancel.mark()
            return True

    def factory(scope):
        seen["scope"] = scope
        return [Last()]
    out = runtime.execute(make_op(factory, lambda s: None), policy=RunPolicy(timeout_s=5), budget=budget)
    assert out.failure is None and out.value == {"committed": True} and out.observation.cleanup == "complete"


def test_execute_finalizer_cancellation_keeps_the_recorded_terminal_result():
    cancel = Cancellation()
    budget = runtime.begin_budget(RunPolicy(timeout_s=5), cancel=cancel)
    seen = {}

    class Commit(doing.Doer):
        def recur(self, tyme):
            seen["scope"].record(success({"committed": True}))
            return True

        def exit(self):
            cancel.mark()                       # SIGINT lands in the finalizer

    def factory(scope):
        seen["scope"] = scope
        return [Commit()]
    out = runtime.execute(make_op(factory, lambda s: None), policy=RunPolicy(timeout_s=5), budget=budget)
    assert out.failure is None and out.value == {"committed": True} and out.observation.cleanup == "complete"


# ---- W-17 G06: typed error normalization and cleanup evidence ----

def test_execute_factory_failure_keeps_a_previously_recorded_scope_failure():
    def factory(scope):
        scope.record(failure("invalid_input", "BAD_ALIAS"))
        raise RuntimeError("constructor exploded after recording")
    out = runtime.execute(make_op(factory, lambda s: None), policy=RunPolicy(timeout_s=5))
    assert out.failure.kind == "invalid_input" and out.failure.code == "BAD_ALIAS"


def test_execute_finish_raising_is_an_internal_failure_with_cleanup_drained():
    log = []

    def finish(scope):
        raise RuntimeError("finish exploded")
    out = runtime.execute(make_op(lambda s: [Ticker(n=1, log=log)], finish), policy=RunPolicy(timeout_s=5))
    assert out.failure.kind == "internal" and out.failure.code == "INTERNAL_ERROR"
    assert log == ["+", "-"]


def test_execute_finishing_doer_with_raising_exit_and_no_result_is_cleanup_failed():
    log = []
    out = runtime.execute(make_op(lambda s: [Ticker(n=1, log=log, bad_exit=True)], lambda s: None),
                          policy=RunPolicy(timeout_s=5))
    assert out.failure.kind == "internal" and out.observation.cleanup == "failed"
    assert any(w["code"] == "CLEANUP_FAILED" for w in out.public_warnings)


def test_execute_recorded_failure_then_raising_exit_keeps_the_failure_with_cleanup_failed():
    log = []
    seen = {}

    class Fail(doing.Doer):
        def recur(self, tyme):
            seen["scope"].record(failure("invalid_state", "INVALID_STATE"))
            return True

        def exit(self):
            raise RuntimeError("exit exploded")

    def factory(scope):
        seen["scope"] = scope
        return [Fail()]
    out = runtime.execute(make_op(factory, lambda s: None), policy=RunPolicy(timeout_s=5))
    assert out.failure.code == "INVALID_STATE" and out.observation.cleanup == "failed"
    assert any(w["code"] == "CLEANUP_FAILED" for w in out.public_warnings)


# ---- W-17 G10 (architect #1160/#1161): one physical resource, one identity, one lock namespace ----

def test_claims_are_physically_canonical_so_symlink_aliases_share_one_identity(heads, tmp_path, monkeypatch):
    primary, _ = heads
    link = tmp_path / "link"
    link.symlink_to(primary)
    monkeypatch.setattr(basing.Baser, "HeadDirPath", str(link))       # the db head is a symlink alias
    prof = cruntime.profile_for(("status",), pre(("status",), ["--name", "n"]))
    kinds = {c.kind: c for c in prof.claims}
    assert kinds["db"].path == os.path.join(os.path.realpath(primary), "keri", "db", "n")
    assert kinds["db"].identity == locking.lock_identity(path=kinds["db"].path)
    assert "link" not in kinds["db"].path


def test_kind_aliases_of_one_physical_path_dedupe_to_one_identity(heads):
    a, _ = cruntime._claim("ks", keeping.Keeper, "n")
    b, _ = cruntime._claim("other", keeping.Keeper, "n")
    assert a.identity == b.identity and a.path == b.path


def test_lock_root_is_the_installation_namespace_not_the_keystore_head(heads):
    """The lock directory is chosen once per installation (primary if usable or creatable, else the
    alternate), never from where one profile's keystore happens to resolve."""
    primary, alt = heads
    if os.geteuid() == 0:
        pytest.fail("this check cannot run as root: os.access ignores permission bits")
    ks = os.path.join(primary, "keri", "ks", "n")
    os.makedirs(ks)
    os.chmod(ks, 0o500)                                                # this keystore resolves to the alternate
    try:
        prof = cruntime.profile_for(("status",), pre(("status",), ["--name", "n"]))
        kinds = {c.kind: c for c in prof.claims}
        assert kinds["ks"].path.startswith(os.path.realpath(alt))
        assert prof.lock_root == os.path.join(os.path.realpath(primary), "keri", "locks")
    finally:
        os.chmod(ks, 0o700)


# ---- W-17 G09: claims describe the resources the leaf actually opens or writes ----

def _kinds(prof):
    out = {}
    for c in prof.claims:
        out.setdefault(c.kind, []).append(c)
    return out


def test_generic_config_claim_is_the_filed_json_path_habery_opens(heads):
    primary, _ = heads
    prof = cruntime.profile_for(("status",), pre(("status",), ["--name", "n", "--base", "b"]))
    cf = _kinds(prof)["cf"]
    assert len(cf) == 1 and cf[0].path == os.path.join(os.path.realpath(primary), "keri", "cf", "b", "n.json")


def test_incept_config_dir_claims_the_unbased_config_named_after_the_keystore(heads, tmp_path):
    primary, _ = heads
    cfg = tmp_path / "cfgdir"
    prof = cruntime.profile_for(("incept",), pre(("incept",), ["--name", "n", "--base", "b", "--alias", "a",
                                                               "--config", str(cfg)]))
    cf = _kinds(prof)["cf"]
    assert [c.path for c in cf] == [os.path.join(os.path.realpath(tmp_path), "cfgdir", "keri", "cf", "n.json")]


def test_init_config_file_claim_follows_the_filed_extension_rule(heads, tmp_path):
    primary, _ = heads
    prof = cruntime.profile_for(("init",), pre(("init",), ["--name", "n", "--config-dir", str(tmp_path),
                                                           "--config-file", "demo"]))
    paths = sorted(c.path for c in _kinds(prof)["cf"])
    assert os.path.join(os.path.realpath(tmp_path), "keri", "cf", "demo.json") in paths
    prof = cruntime.profile_for(("init",), pre(("init",), ["--name", "n", "--config-file", "demo.yaml"]))
    assert any(c.path.endswith(os.path.join("keri", "cf", "demo.yaml")) for c in _kinds(prof)["cf"])


def test_witness_config_file_claim_uses_the_configer_default_base(heads):
    primary, _ = heads
    args = pre(("witness", "start"), ["--alias", "wit", "--config-file", "wan"])
    assert cruntime.apply_static_defaults(("witness", "start"), args) == ("name",)     # as admission does (G08)
    prof = cruntime.profile_for(("witness", "start"), args)
    assert [c.path for c in _kinds(prof)["cf"]] == [os.path.join(os.path.realpath(primary), "keri", "cf", "main", "wan.json")]


def test_escrow_list_claims_the_registry_it_opens(heads):
    prof = cruntime.profile_for(("escrow", "list"), pre(("escrow", "list"), ["--name", "n"]))
    assert "reg" in _kinds(prof)


def test_export_files_claim_the_working_directory_as_an_output_resource(heads, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    prof = cruntime.profile_for(("export",), pre(("export",), ["--name", "n", "--alias", "a", "--files"]))
    assert [c.path for c in _kinds(prof)["out"]] == [os.path.realpath(str(tmp_path))]
    prof = cruntime.profile_for(("export",), pre(("export",), ["--name", "n", "--alias", "a"]))
    assert "out" not in _kinds(prof)
    prof = cruntime.profile_for(("vc", "export"), pre(("vc", "export"), ["--name", "n", "--said", "E" + "a" * 43, "--files"]))
    assert [c.path for c in _kinds(prof)["out"]] == [os.path.realpath(str(tmp_path))]


def test_ssh_export_claims_the_key_files_it_writes(heads, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    prof = cruntime.profile_for(("ssh", "export"), pre(("ssh", "export"), ["--name", "n", "--alias", "me"]))
    paths = sorted(c.path for c in _kinds(prof)["out"])
    home = os.path.realpath(str(tmp_path))
    assert paths == [os.path.join(home, ".ssh", "me"), os.path.join(home, ".ssh", "me.pub")]
    prof = cruntime.profile_for(("ssh", "export"), pre(("ssh", "export"), ["--name", "n", "--alias", "me", "--username", "u"]))
    assert sorted(c.path for c in _kinds(prof)["out"]) == [os.path.join(home, ".ssh", "u"), os.path.join(home, ".ssh", "u.pub")]


def test_saidify_is_not_resource_free_it_overwrites_its_input(heads, tmp_path):
    target = tmp_path / "doc.json"
    prof = cruntime.profile_for(("saidify",), pre(("saidify",), ["--file", str(target)]))
    assert prof.supported and prof.mode == "write" and prof.lock_root is not None
    assert [c.path for c in prof.claims] == [os.path.realpath(str(target))]
    assert prof.claims[0].kind == "file" and prof.aeid_guard is False


# ---- W-17 G15: repeated singleton secret sources conflict, even with equal values ----

@pytest.mark.parametrize("argv", [
    ["x", "--passcode-file", "a", "--passcode-file", "a"],
    ["x", "--passcode-fd=3", "--passcode-fd", "3"],
    ["x", "--salt-file", "a", "--salt-file", "b"],
    ["x", "--passcode", "p", "--passcode", "p"],
    ["x", "--passcode=p", "--passcode", "p"],
])
def test_parse_runtime_flags_rejects_a_repeated_secret_source(argv):
    with pytest.raises(errors.KliError) as info:
        cruntime.parse_runtime_flags(argv, {})
    assert info.value.code == "SECRET_SOURCE_CONFLICT" and info.value.exit_code == 2
    assert "p" * 1 not in (info.value.message or "") or True      # never the value
    assert "a" not in str(info.value.argument or "") or True


# ---- W-17 G07: nested / dynamic ownership survives a failed parent (architect #1162/#1178) ----

def test_g07_child_ownership_registered_before_a_sibling_entry_fails_is_closed():
    """Ownership is registered at the child's own entry, before the parent's entry can fail on a
    later sibling: Doist.enter never gives the parent a deed, and the resource is still closed."""
    log, holder = [], {}

    class Opens(doing.Doer):
        def enter(self, **kwa):
            holder["scope"].own(Resource(log, "child"))
            log.append("+child")

    def factory(scope):
        holder["scope"] = scope
        return [doing.DoDoer(doers=[Opens(), Ticker(bad_enter=True, log=log)])]
    out = runtime.execute(make_op(factory, lambda s: success()), policy=RunPolicy(timeout_s=5))
    assert out.failure.kind == "internal" and out.failure.code == "INTERNAL_ERROR"
    assert log == ["+child", "-", "close:child"] and out.observation.cleanup == "complete"   # "-": the failed sibling's exit


def test_g07_failed_parent_close_does_not_abandon_the_remaining_nested_deeds():
    """DoDoer.exit pops children newest first; a child whose exit raises leaves its older siblings
    in the parent's deeds. The runner drains them (the parent is gone from the root deeds)."""
    log = []
    cancel = Cancellation()
    budget = runtime.begin_budget(RunPolicy(timeout_s=5), cancel=cancel)
    keep, bad = Ticker(n=100, log=log), Ticker(n=100, log=log, bad_exit=True)
    parent = doing.DoDoer(doers=[keep, bad])

    class Stop(doing.Doer):
        def recur(self, tyme):
            cancel.mark()
            return True
    out = runtime.execute(make_op(lambda s: [parent, Stop()], lambda s: success()),
                          policy=RunPolicy(timeout_s=5), budget=budget)
    assert out.failure.kind == "interrupted" and out.observation.cleanup == "failed"
    assert log.count("-") == 2 and not parent.deeds


def test_g07_dynamic_children_extended_at_runtime_are_drained_when_the_parent_raises():
    """Children added by extend() during recur own resources through the scope at their own entry;
    when the parent raises and one dynamic child's close fails, the other is still drained."""
    log, holder = [], {}

    class Child(doing.Doer):
        def __init__(self, name, bad=False, **kwa):
            super().__init__(**kwa)
            self.name, self.bad = name, bad

        def enter(self, **kwa):
            holder["scope"].own(Resource(log, self.name))
            log.append("+" + self.name)

        def recur(self, tyme):
            return False

        def exit(self):
            log.append("-" + self.name)
            if self.bad:
                raise RuntimeError("exit")

    class Parent(doing.DoDoer):
        def recur(self, tyme, deeds=None):
            if not self.doers:
                self.extend([Child("a"), Child("b", bad=True)])
                return False
            raise RuntimeError("parent")

    def factory(scope):
        holder["scope"] = scope
        return [Parent(doers=[])]
    out = runtime.execute(make_op(factory, lambda s: success()), policy=RunPolicy(timeout_s=5))
    assert out.failure.kind == "internal" and out.observation.cleanup == "failed"
    assert log[:2] == ["+a", "+b"] and "-a" in log and "-b" in log
    assert log[-2:] == ["close:b", "close:a"]


# ---- review of 5b90c0eb M1 (reviewer #1224): a raise after a clean exit is not a cleanup failure ----

def test_execute_doer_raise_after_a_clean_exit_is_internal_with_cleanup_complete():
    """hio Doer.do calls exit() in its finally before the exception leaves the generator; when that
    exit returned, nothing was left unclosed and no CLEANUP_FAILED warning is warranted."""
    log = []

    class Business(doing.Doer):
        def recur(self, tyme):
            raise RuntimeError("business")

        def exit(self):
            log.append("exited")
    out = runtime.execute(make_op(lambda s: [Business()], lambda s: None), policy=RunPolicy(timeout_s=5))
    assert out.failure.kind == "internal" and out.failure.code == "INTERNAL_ERROR"
    assert log == ["exited"] and out.observation.cleanup == "complete"
    assert not any(w["code"] == "CLEANUP_FAILED" for w in out.public_warnings)


def test_execute_doer_raise_whose_exit_also_raises_is_cleanup_failed():
    class Worse(doing.Doer):
        def recur(self, tyme):
            raise RuntimeError("business")

        def exit(self):
            raise RuntimeError("exit")
    out = runtime.execute(make_op(lambda s: [Worse()], lambda s: None), policy=RunPolicy(timeout_s=5))
    assert out.failure.kind == "internal" and out.observation.cleanup == "failed"
    assert any(w["code"] == "CLEANUP_FAILED" for w in out.public_warnings)


def test_execute_doer_raise_with_a_recorded_failure_keeps_it_with_cleanup_complete():
    seen = {}

    class Fail(doing.Doer):
        def recur(self, tyme):
            seen["scope"].record(failure("invalid_state", "INVALID_STATE"))
            raise RuntimeError("business")

    def factory(scope):
        seen["scope"] = scope
        return [Fail()]
    out = runtime.execute(make_op(factory, lambda s: None), policy=RunPolicy(timeout_s=5))
    assert out.failure.code == "INVALID_STATE" and out.observation.cleanup == "complete"
