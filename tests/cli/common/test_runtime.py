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
