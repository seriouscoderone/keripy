# -*- encoding: utf-8 -*-
"""
tests.cli.common.test_errors module

W-5 / W-3-P1: frozen ADR-006 service types (section A) and the ADR-001
error model in keri.cli.common.errors (section B).
"""
import math
import subprocess
import sys
from types import MappingProxyType

import pytest

from keri.cli.services import types as svc


# ---------------------------------------------------------------------------
# Section A: keri.cli.services.types
# ---------------------------------------------------------------------------

def _obs(**kwa):
    base = dict(local="unchanged", network="not-started", cleanup="complete",
                stage="bootstrap", aid=None, sn=None, said=None)
    base.update(kwa)
    return svc.Observation(**base)


def test_services_types_cold_import_constructs_nothing():
    """Importing the service types must not pull in stores, HIO, argparse or
    any CLI presentation package (ADR-006 §1, packet criterion 8)."""
    code = (
        "import sys\n"
        "import keri.cli.services.types\n"
        "bad = ('hio.base', 'hio.core', 'lmdb', 'keri.app', 'keri.db', 'keri.cli.commands',"
        " 'keri.cli.common', 'argparse')\n"
        "hit = sorted(m for m in sys.modules if m.startswith(bad))\n"
        "print(hit)\n"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "[]"


def test_run_policy_defaults_and_validation():
    pol = svc.RunPolicy()
    assert pol.timeout_s == 30.0 and pol.lock_timeout_s is None and pol.once is False
    assert svc.RunPolicy(timeout_s=1.5, lock_timeout_s=0.0, once=True).lock_timeout_s == 0.0
    for bad in (0, -1, math.inf, math.nan, "30"):
        with pytest.raises((ValueError, TypeError)):
            svc.RunPolicy(timeout_s=bad)
    for bad in (-0.1, math.inf, math.nan, "0"):
        with pytest.raises((ValueError, TypeError)):
            svc.RunPolicy(lock_timeout_s=bad)
    with pytest.raises(TypeError):
        svc.RunPolicy(once="yes")


def test_observation_enums_are_validated():
    assert _obs().local == "unchanged"
    with pytest.raises(ValueError):
        _obs(local="maybe")
    with pytest.raises(ValueError):
        _obs(network="done")
    with pytest.raises(ValueError):
        _obs(cleanup="ok")
    with pytest.raises(ValueError):
        _obs(stage="")
    with pytest.raises(ValueError):
        _obs(sn=-1)
    with pytest.raises(TypeError):
        _obs(aid=b"E...")


def test_service_failure_kind_and_code_validation():
    for kind in svc.FAILURE_KINDS:
        svc.ServiceFailure(kind=kind, code="SOME_CODE", public_details={})
    assert len(svc.FAILURE_KINDS) == 11
    with pytest.raises(ValueError):
        svc.ServiceFailure(kind="exploded", code="X", public_details={})
    with pytest.raises(ValueError):
        svc.ServiceFailure(kind="internal", code="lower_case", public_details={})


def test_service_failure_details_are_defensive_immutable_copies():
    details = {"argument": "--name", "nested": {"k": [1, 2]}}
    fail = svc.ServiceFailure(kind="invalid_input", code="INVALID_ARGUMENT", public_details=details)
    assert fail.public_details is not details
    assert isinstance(fail.public_details, MappingProxyType)
    assert isinstance(fail.public_details["nested"], MappingProxyType)
    assert fail.public_details["nested"]["k"] == (1, 2)
    details["argument"] = "--other"
    assert fail.public_details["argument"] == "--name"
    with pytest.raises(TypeError):
        fail.public_details["argument"] = "x"  # type: ignore[index]


def test_service_outcome_requires_exactly_one_of_value_or_failure():
    fail = svc.ServiceFailure(kind="busy", code="KEYSTORE_BUSY", public_details={})
    svc.ServiceOutcome(value={"ok": 1}, failure=None, observation=_obs())
    svc.ServiceOutcome(value=None, failure=fail, observation=_obs())
    with pytest.raises(ValueError):
        svc.ServiceOutcome(value=None, failure=None, observation=_obs())
    with pytest.raises(ValueError):
        svc.ServiceOutcome(value={}, failure=fail, observation=_obs())


def test_service_outcome_value_and_warnings_are_frozen_json_values():
    out = svc.ServiceOutcome(value={"a": [1, {"b": 2}]}, failure=None, observation=_obs(),
                             public_warnings=({"code": "W_ONE", "message": "one"},))
    assert isinstance(out.value, MappingProxyType)
    assert out.value["a"] == (1, MappingProxyType({"b": 2}))
    assert isinstance(out.public_warnings, tuple)
    assert isinstance(out.public_warnings[0], MappingProxyType)
    with pytest.raises(TypeError):
        out.value["a"] = 0  # type: ignore[index]
    with pytest.raises((ValueError, TypeError)):
        svc.ServiceOutcome(value={"n": math.nan}, failure=None, observation=_obs())
    with pytest.raises((ValueError, TypeError)):
        svc.ServiceOutcome(value={"b": b"raw"}, failure=None, observation=_obs())
    with pytest.raises((ValueError, TypeError)):
        svc.ServiceOutcome(value={}, failure=None, observation=_obs(),
                           public_warnings=({"code": "W", "extra": "no"},))


def test_freeze_helper_round_trips_scalars_and_rejects_non_json():
    assert svc.freeze("s") == "s" and svc.freeze(3) == 3 and svc.freeze(None) is None
    assert svc.freeze([1, (2, 3), {4}]) == (1, (2, 3), (4,))
    with pytest.raises((ValueError, TypeError)):
        svc.freeze(math.inf)
    with pytest.raises((ValueError, TypeError)):
        svc.freeze(object())
