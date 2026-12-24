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


# ---------------------------------------------------------------------------
# Section B: keri.cli.common.errors
# ---------------------------------------------------------------------------
import json
import pathlib

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from keri.cli.common import errors as err

CONTRACTS = pathlib.Path(__file__).resolve().parents[3] / "docs" / "decisions" / "contracts"
MANIFEST = json.loads((CONTRACTS / "manifest-v1.json").read_text(encoding="utf-8"))


def _registry():
    reg = Registry()
    for name in ("envelope-v1", "command-v1", "capabilities-v1", "preview-v1"):
        doc = json.loads((CONTRACTS / f"{name}.schema.json").read_text(encoding="utf-8"))
        reg = reg.with_resource(doc["$id"], Resource.from_contents(doc))
    return reg


def error_object_validator():
    env = json.loads((CONTRACTS / "envelope-v1.schema.json").read_text(encoding="utf-8"))
    schema = {"$ref": "urn:keri:kli:envelope:1#/$defs/error"}
    return Draft202012Validator(schema, registry=_registry().with_resource(env["$id"], Resource.from_contents(env)))


def test_exit_table_matches_frozen_manifest():
    assert err.EXIT_TABLE == MANIFEST["exit_codes"]
    assert {c.value for c in err.Category} == set(MANIFEST["exit_codes"].values()) - {"success", "dry-run-success"}
    assert err.EXIT_CODES[err.Category.USAGE] == 2
    assert err.EXIT_CODES[err.Category.INTERRUPTED] == 130
    assert err.EXIT_SUCCESS == 0 and err.EXIT_DRY_RUN == 10
    assert set(err.KIND_TO_CATEGORY) == set(svc.FAILURE_KINDS)
    assert err.KIND_TO_CATEGORY["pending"] is err.Category.CONFLICT
    assert err.KIND_TO_CATEGORY["busy"] is err.Category.LOCK
    assert err.KIND_TO_CATEGORY["deadline"] is err.Category.TIMEOUT
    assert err.KIND_TO_CATEGORY["needs_input"] is err.Category.INPUT_REQUIRED


@pytest.mark.parametrize("category", list(err.Category))
def test_kli_error_object_validates_against_envelope_error_schema(category):
    e = err.KliError(code="SOME_CODE", category=category, message="public template")
    obj = e.to_error_object()
    error_object_validator().validate(obj)
    assert obj["next_commands"] == []
    assert obj["retryable"] is False
    assert obj["partial_state"]["local"] == "unchanged"
    assert e.exit_code == err.EXIT_CODES[category]


def test_usage_error_factory_populates_allowlisted_details():
    e = err.usage_error("UNRECOGNIZED_ARGUMENT", argument="--name", did_you_mean=("--name",),
                        resource_type="command")
    obj = e.to_error_object()
    error_object_validator().validate(obj)
    assert obj["details"] == {"argument": "--name", "did_you_mean": ["--name"], "resource_type": "command"}
    assert e.exit_code == 2
    with pytest.raises(ValueError):
        err.usage_error("X", resource_type="galaxy")
    with pytest.raises(ValueError):
        err.KliError(code="lower", category=err.Category.USAGE, message="m")


def test_public_message_is_a_fixed_template_never_exception_text():
    assert err.public_message("INTERNAL_ERROR")
    assert err.public_message("NOT_A_REGISTERED_CODE") == err.public_message("INTERNAL_ERROR")
    e = err.internal_error()
    assert e.code == "INTERNAL_ERROR" and e.exit_code == 1
    assert e.observation.local == "unknown"


def _pristine():
    return svc.Observation(local="unchanged", network="not-started", cleanup="complete",
                           stage="bootstrap", aid=None, sn=None, said=None)


def _failure(kind, **details):
    return svc.ServiceFailure(kind=kind, code="SOME_FAILURE", public_details=details)


@pytest.mark.parametrize("kind,obs_kwargs,details,expected", [
    ("busy", {}, {"safe_to_repeat": True}, True),
    ("deadline", {}, {"safe_to_repeat": True}, True),
    ("busy", {}, {}, False),
    ("deadline", {"local": "changed"}, {"safe_to_repeat": True}, False),
    ("deadline", {"network": "started"}, {"safe_to_repeat": True}, False),
    ("verification", {}, {"safe_to_repeat": True}, False),
    ("internal", {}, {"safe_to_repeat": True}, False),
])
def test_retryable_only_for_lock_or_timeout_with_pristine_state_and_proof(kind, obs_kwargs, details, expected):
    obs = _pristine()
    if obs_kwargs:
        obs = svc.Observation(**{**obs.__dict__, **obs_kwargs})
    outcome = svc.ServiceOutcome(value=None, failure=_failure(kind, **details), observation=obs)
    data, warnings, e = err.finalize_outcome(outcome)
    assert data is None and e is not None
    assert e.retryable is expected
    assert e.category is err.KIND_TO_CATEGORY[kind]
    error_object_validator().validate(e.to_error_object())


def test_failure_public_details_are_mapped_only_through_allowlist():
    outcome = svc.ServiceOutcome(
        value=None,
        failure=svc.ServiceFailure(kind="missing_resource", code="ALIAS_NOT_FOUND", public_details={
            "argument": "--alias", "resource_type": "alias", "did_you_mean": ["main"],
            "secret": "S3CR3T-A", "raw": "S3CR3T-B"}),
        observation=_pristine())
    _, _, e = err.finalize_outcome(outcome, public_flags=("--alias", "--name"), public_names=("main",))
    obj = e.to_error_object()
    assert obj["code"] == "ALIAS_NOT_FOUND" and e.exit_code == 3
    assert obj["details"] == {"argument": "--alias", "did_you_mean": ["main"], "resource_type": "alias"}
    assert "S3CR3T" not in json.dumps(obj)
    # argument / did_you_mean not in the installed public tables are dropped, not reflected
    outcome2 = svc.ServiceOutcome(
        value=None,
        failure=svc.ServiceFailure(kind="invalid_input", code="INVALID_ARGUMENT",
                                   public_details={"argument": "--S3CR3T-C", "did_you_mean": ["S3CR3T-D"]}),
        observation=_pristine())
    _, _, e2 = err.finalize_outcome(outcome2, public_flags=("--alias",), public_names=("main",))
    assert e2.to_error_object()["details"] == {"argument": None, "did_you_mean": [], "resource_type": None}


def test_missing_terminal_result_is_failure_not_success():
    data, warnings, e = err.finalize_outcome(None)
    assert data is None and e.code == "NO_TERMINAL_RESULT" and e.exit_code == 1
    assert e.observation.local == "unknown"
    _, _, e = err.finalize_outcome(None, interrupted=True)
    assert e.code == "INTERRUPTED" and e.exit_code == 130
    _, _, e = err.finalize_outcome(None, timed_out=True)
    assert e.category is err.Category.TIMEOUT and e.exit_code == 7
    _, _, e = err.finalize_outcome(None, interrupted=True, timed_out=True)
    assert e.exit_code == 130


def test_success_outcome_yields_data_and_warnings():
    outcome = svc.ServiceOutcome(value={"pre": "EAID", "n": 1}, failure=None, observation=_pristine(),
                                 public_warnings=({"code": "W_X", "message": "x"},))
    data, warnings, e = err.finalize_outcome(outcome)
    assert e is None
    assert data == {"pre": "EAID", "n": 1} and isinstance(data, dict)
    assert warnings == ({"code": "W_X", "message": "x"},)


def test_cleanup_failure_after_success_reports_cleanup_failed_with_known_state():
    obs = svc.Observation(local="changed", network="complete", cleanup="complete",
                          stage="commit", aid="EAID", sn=3, said="ESAID")
    outcome = svc.ServiceOutcome(value={"pre": "EAID"}, failure=None, observation=obs)
    data, warnings, e = err.finalize_outcome(outcome, cleanup_failed=True)
    assert data is None
    assert e.code == "CLEANUP_FAILED" and e.exit_code == 1 and e.retryable is False
    ps = e.to_error_object()["partial_state"]
    assert ps == {"local": "changed", "network": "complete", "cleanup": "failed",
                  "stage": "commit", "aid": "EAID", "sn": 3, "said": "ESAID"}
    assert any(w["code"] == "CLEANUP_FAILED" for w in warnings)


def test_cleanup_failure_after_failure_keeps_original_error_and_forces_not_retryable():
    outcome = svc.ServiceOutcome(value=None, failure=_failure("busy", safe_to_repeat=True),
                                 observation=_pristine())
    _, warnings, e = err.finalize_outcome(outcome, cleanup_failed=True)
    assert e.code == "SOME_FAILURE" and e.category is err.Category.LOCK
    assert e.retryable is False
    assert e.observation.cleanup == "failed"
    assert any(w["code"] == "CLEANUP_FAILED" for w in warnings)
    error_object_validator().validate(e.to_error_object())


def test_diagnostic_record_never_reflects_exception_text_or_foreign_frames():
    def inner():
        try:
            raise KeyError("S3CR3T-A")
        except KeyError as cause:
            raise RuntimeError("S3CR3T-B") from cause

    try:
        inner()
    except RuntimeError as exc:
        lines = err.diagnostic_record(exc)
    text = "\n".join(lines)
    assert "S3CR3T" not in text
    assert "test_errors" not in text          # frames outside keri/hio are suppressed
    assert any(line.startswith("exception: builtins.RuntimeError") for line in lines)
    assert any(line.startswith("cause: builtins.KeyError") for line in lines)


def test_diagnostic_record_lists_installed_keri_frames_with_line_numbers():
    def boom():
        raise err.KliError(code="X_CODE", category=err.Category.USAGE, message="m")

    try:
        err.usage_error  # noqa: B018
        boom()
    except err.KliError as exc:
        lines = err.diagnostic_record(exc)
    assert any(line.startswith("exception: keri.cli.common.errors.KliError") for line in lines)
    assert all(":" in line for line in lines if line.startswith("at "))


# ---------------------------------------------------------------------------
# W-89 (architect #4162/#4163): fixed templates for the node failure codes
# that kli node run's finalize_outcome can reach
# ---------------------------------------------------------------------------

# The codes run_session/run_node can store (node_coordination._RUN_PAIRS)
# that had no template at aa49a55f and so rendered as the INTERNAL_ERROR text.
NODE_TEMPLATES = {
    "INVALID_STATE": "the existing state does not allow this operation",
    "DESTINATION_EXISTS": "the destination already exists",
    "PUBLICATION_FAILED": "publishing a required report failed",
    "KEYSTORE_AUTH_FAILED": "the keystore could not be opened with the supplied passcode",
    "KEYSTORE_BUSY": "another process holds a required lock",
    "INVALID_PERMISSIONS": "a required file or directory is not safely owned and protected",
    "LOCK_UNSAFE": "a lock file or lock directory is not safely owned and protected",
    "KEYSTORE_NOT_FOUND": "a required keystore or store does not exist",
    "INPUT_REQUIRED": "a required input is missing",
}

# Stored codes deliberately left without a template, each unreachable through
# finalize_outcome from kli node run: the adapter always passes
# authorized=True (its own consent refusal carries text), and
# INPUT_FILE_NOT_FOUND is declared in the pair table but never stored.
NODE_UNREACHABLE = {"CONFIRMATION_REQUIRED", "INPUT_FILE_NOT_FOUND"}

# No claim about rollback, publication absence, retry or what was (not) done.
CLAIMS = ("roll", "no outcome", "not published", "unpublished", "retry", "again", "was not", "were not",
          "unchanged", "applied", "no change", "nothing")


def _node_pairs():
    from keri.cli.services import node_coordination
    return sorted(node_coordination._RUN_PAIRS)


def test_every_node_failure_code_has_a_template_except_the_unreachable_ones():
    stored = {code for _, code in _node_pairs()}
    assert stored - set(err._MESSAGES) == NODE_UNREACHABLE
    assert set(NODE_TEMPLATES) <= stored and not set(NODE_TEMPLATES) & NODE_UNREACHABLE


@pytest.mark.parametrize("code", sorted(NODE_TEMPLATES))
def test_a_node_code_template_is_fixed_redacted_text(code):
    text = err.public_message(code)
    assert text == NODE_TEMPLATES[code] != err.public_message("INTERNAL_ERROR")
    assert text.isascii() and text == text.strip() and text[0].islower() and not text.endswith(".")
    assert not any(c in text for c in "{}%<>") and "\n" not in text
    assert not [claim for claim in CLAIMS if claim in text.lower()], text


@pytest.mark.parametrize("kind,code", [p for p in _node_pairs() if p[1] in NODE_TEMPLATES])
def test_each_reachable_node_failure_finalizes_to_its_template(kind, code):
    obs = svc.Observation(local="changed", network="complete", cleanup="complete", stage="bootstrap",
                          aid=None, sn=None, said=None)
    failure = svc.ServiceFailure(kind=kind, code=code, public_details={"argument": "--http"})
    outcome = svc.ServiceOutcome(value=None, failure=failure, observation=obs)
    data, warnings, error = err.finalize_outcome(outcome, public_flags=("--http",))
    assert data is None and warnings == ()
    assert error.code == code and error.message == NODE_TEMPLATES[code]
    assert error.category == err.KIND_TO_CATEGORY[kind] and error.exit_code == err.EXIT_CODES[error.category]
    assert error.argument == "--http" and error.observation == obs          # details and partial_state kept
    data, warnings, error = err.finalize_outcome(outcome, cleanup_failed=True, public_flags=("--http",))
    assert error.code == code and error.message == NODE_TEMPLATES[code] and error.retryable is False
    assert error.observation.cleanup == "failed" and [w["code"] for w in warnings] == ["CLEANUP_FAILED"]


def test_an_unknown_stored_code_still_finalizes_to_the_internal_text_with_its_own_code():
    failure = svc.ServiceFailure(kind="invalid_state", code="NOT_A_REGISTERED_CODE", public_details={})
    outcome = svc.ServiceOutcome(value=None, failure=failure, observation=_pristine())
    _, _, error = err.finalize_outcome(outcome)
    assert error.code == "NOT_A_REGISTERED_CODE" and error.exit_code == 5
    assert error.message == err.public_message("INTERNAL_ERROR")


def test_shared_callers_with_their_own_texts_keep_them():
    from keri.cli.common import dryrun, node_addressing, node_options, secrets
    for code in ("KEYSTORE_AUTH_FAILED", "KEYSTORE_NOT_FOUND", "INPUT_REQUIRED"):
        assert secrets._error(code, err.Category.AUTH).message == secrets._MESSAGES[code]   # first in the chain
    assert node_addressing._MESSAGES["INVALID_STATE"] == "the selected node profile changed while it was being read"
    assert node_addressing._MESSAGES["INVALID_PERMISSIONS"].startswith("the selected node profile file")
    assert node_options.confirmation_required().message == "running a node needs explicit consent"
    assert dryrun.stale_confirmation().message == err.public_message("STALE_CONFIRMATION")
    assert secrets._error("SECRET_MALFORMED", err.Category.USAGE).message == secrets._MESSAGES["SECRET_MALFORMED"]


# ---------------------------------------------------------------------------
# W-92 (W-90/Q2, architect #4284/#4285, supervisor #4287): the stop target a
# detached node service proves missing has its own fixed text
# ---------------------------------------------------------------------------

NOT_RUNNING = "no running node was found for this installation"


def test_node_not_running_has_its_fixed_template():
    text = err.public_message("NODE_NOT_RUNNING")
    assert text == NOT_RUNNING != err.public_message("INTERNAL_ERROR")
    assert text.isascii() and text == text.strip() and text[0].islower() and not text.endswith(".")
    assert not any(c in text for c in "{}%<>") and "\n" not in text
    assert not [claim for claim in CLAIMS if claim in text.lower()], text


def test_a_stop_with_no_running_node_finalizes_to_missing_resource_3_with_that_text():
    from keri.cli.services import node_daemon
    kind, code = node_daemon._NOT_RUNNING
    assert (kind, code) == ("missing_resource", "NODE_NOT_RUNNING")
    obs = svc.Observation(local="unchanged", network="not-started", cleanup="complete", stage="bootstrap",
                          aid=None, sn=None, said=None)
    outcome = svc.ServiceOutcome(value=None, failure=svc.ServiceFailure(kind=kind, code=code, public_details={}),
                                 observation=obs)
    data, warnings, error = err.finalize_outcome(outcome)
    assert data is None and warnings == ()
    assert (error.code, error.message, error.exit_code) == ("NODE_NOT_RUNNING", NOT_RUNNING, 3)
    assert error.category == err.KIND_TO_CATEGORY["missing_resource"] and error.observation == obs
