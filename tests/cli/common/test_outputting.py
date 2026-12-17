# -*- encoding: utf-8 -*-
"""
tests.cli.common.test_outputting module

W-5 / W-3-P1: terminal policy and B9 (section T), output selection (S),
envelope shape (E) and renderers (R).
"""
import io
import sys

import pytest

from keri.cli.common import terming


# ---------------------------------------------------------------------------
# Section T: terminal policy (NO_COLOR / CLICOLOR / TERM / TTY / machine mode)
# ---------------------------------------------------------------------------

class _Tty(io.StringIO):
    def isatty(self):
        return True


@pytest.fixture
def plain_env(monkeypatch):
    for var in ("NO_COLOR", "CLICOLOR", "CLICOLOR_FORCE", "TERM"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(terming, "_MACHINE_MODE", False)
    yield


def test_colors_emit_escapes_on_tty_without_overrides(plain_env, monkeypatch):
    monkeypatch.setattr(sys, "stdout", _Tty())
    assert terming.color_enabled() is True
    assert terming.Colors.OKGREEN == "\033[92m"
    assert terming.Colors.ENDC == "\033[0m"


def test_colors_are_empty_when_stdout_is_not_a_tty(plain_env, monkeypatch):
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    assert terming.color_enabled() is False
    assert terming.Colors.OKGREEN == ""
    assert terming.Colors.FAIL == ""
    assert terming.Colors.ENDC == ""


@pytest.mark.parametrize("var,value", [("NO_COLOR", "1"), ("CLICOLOR", "0"), ("TERM", "dumb")])
def test_colors_honor_standard_disable_variables_on_tty(plain_env, monkeypatch, var, value):
    monkeypatch.setattr(sys, "stdout", _Tty())
    monkeypatch.setenv(var, value)
    assert terming.Colors.OKGREEN == ""


def test_clicolor_force_enables_color_on_non_tty_but_no_color_wins(plain_env, monkeypatch):
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    monkeypatch.setenv("CLICOLOR_FORCE", "1")
    assert terming.Colors.OKGREEN == "\033[92m"
    monkeypatch.setenv("NO_COLOR", "1")
    assert terming.Colors.OKGREEN == ""


def test_machine_mode_disables_color_even_on_tty(plain_env, monkeypatch):
    monkeypatch.setattr(sys, "stdout", _Tty())
    terming.set_machine_mode(True)
    assert terming.color_enabled() is False
    assert terming.Colors.WARNING == ""
    terming.set_machine_mode(False)
    assert terming.Colors.WARNING == "\033[93m"


def test_colors_unknown_attribute_raises_and_symbols_unchanged():
    with pytest.raises(AttributeError):
        terming.Colors.NOPE  # noqa: B018
    assert terming.Symbols.CHECKMARK == "\u2714"
    assert terming.Symbols.FAILED == "\u2718"


# B9: displaying.printIdentifier label typo and unconditional ANSI

class _FakeDb:
    class _Table:
        def __init__(self, value):
            self._value = value

        def get(self, keys):
            return self._value

    def __init__(self):
        self.wigs = self._Table([])
        self.aess = self._Table(None)


class _FakeKever:
    def __init__(self):
        self.serder = type("S", (), {"preb": b"E", "d": "E"})()
        self.lastEst = type("L", (), {"d": "E"})()
        self.sner = type("N", (), {"num": 0})()
        self.delegated = False
        self.wits = []
        self.toader = type("T", (), {"num": 0})()
        self.verfers = []


def _fake_hby(group_cls, accepted=True):
    hab = group_cls()
    hab.name = "grp"
    hab.pre = "EGROUP"
    hab.accepted = accepted
    hab.db = _FakeDb()
    hab.kever = _FakeKever()
    hab.mhab = type("M", (), {"pre": "ELOCAL"})()
    return type("H", (), {"habs": {"EGROUP": hab}})()


def test_b9_group_identifier_label_is_spelled_correctly(plain_env, monkeypatch, capsys):
    from keri.cli.common import displaying

    class FakeGroupHab:
        pass

    monkeypatch.setattr(displaying, "GroupHab", FakeGroupHab)
    monkeypatch.setattr(sys, "stdout", io.StringIO())  # non-TTY: no ANSI
    hby = _fake_hby(FakeGroupHab)
    displaying.printIdentifier(hby, "EGROUP")
    out = sys.stdout.getvalue()
    assert "Local Identifier:  ELOCAL" in out
    assert "Indentifier" not in out
    assert "\033[" not in out
    assert "\u2714 Fully Signed" in out


# ---------------------------------------------------------------------------
# Section S/E/R: keri.cli.common.outputting
# ---------------------------------------------------------------------------
import json
import math
import pathlib

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from keri.cli.common import errors as err
from keri.cli.common import outputting as out

CONTRACTS = pathlib.Path(__file__).resolve().parents[3] / "docs" / "decisions" / "contracts"


def envelope_validator():
    reg = Registry()
    for name in ("envelope-v1", "command-v1", "capabilities-v1", "preview-v1"):
        doc = json.loads((CONTRACTS / f"{name}.schema.json").read_text(encoding="utf-8"))
        reg = reg.with_resource(doc["$id"], Resource.from_contents(doc))
    return Draft202012Validator({"$ref": "urn:keri:kli:envelope:1"}, registry=reg)


def sel(value, position=0, valid=None):
    return out.Selector(value=value, valid=(value in ("human", "json", "ndjson")) if valid is None else valid,
                        position=position, source="argv")


# -- S: selector precedence (ADR-001 §2)

@pytest.mark.parametrize("explicit,env,mode,code,argument", [
    ((), None, "human", None, None),
    ((sel("json"),), None, "json", None, None),
    ((sel("ndjson"),), "json", "ndjson", None, None),
    ((), "json", "json", None, None),
    ((), "ndjson", "ndjson", None, None),
    ((), "bogus", "json", "INVALID_OUTPUT", "KLI_OUTPUT"),
    ((), "", "json", "INVALID_OUTPUT", "KLI_OUTPUT"),
    ((sel("human"),), "bogus", "human", None, None),
    ((sel("bogus"),), None, "json", "INVALID_OUTPUT", "--output"),
    ((sel("bogus"),), "ndjson", "json", "INVALID_OUTPUT", "--output"),
    ((sel(None, valid=False),), None, "json", "INVALID_OUTPUT", "--output"),
    ((sel("json"), sel("json", 3)), None, "json", "DUPLICATE_OUTPUT", "--output"),
    ((sel("ndjson"), sel("bogus", 3)), None, "ndjson", "DUPLICATE_OUTPUT", "--output"),
    ((sel("human"), sel("json", 3)), None, "human", "DUPLICATE_OUTPUT", "--output"),
    ((sel("bogus"), sel("json", 3)), None, "json", "INVALID_OUTPUT", "--output"),
])
def test_resolve_output_precedence_table(explicit, env, mode, code, argument):
    got_mode, error = out.resolve_output(explicit, env)
    assert got_mode is out.OutputMode(mode)
    if code is None:
        assert error is None
    else:
        assert error.code == code and error.exit_code == 2
        assert error.argument == argument
        assert "bogus" not in error.message  # never echo the invalid value


def test_command_string_uses_catalog_path_tokens():
    assert out.command_string(()) == "kli"
    assert out.command_string(("vc", "registry", "incept")) == "kli vc registry incept"


# -- E: envelope shape

def test_result_item_and_error_envelopes_validate_against_frozen_schema():
    v = envelope_validator()
    res = out.result_envelope(command="kli status", data={"pre": "E"}, warnings=({"code": "W", "message": "m"},),
                              keystore="alice", duration_ms=12, exit_code=0)
    v.validate(res)
    assert res["ok"] is True and res["meta"]["record_type"] == "result" and res["meta"]["sequence"] == 0
    dry = out.result_envelope(command="kli rotate", data={}, duration_ms=1, dry_run=True, exit_code=10)
    v.validate(dry)
    item = out.item_envelope(command="kli vc list", data={"said": "E"}, duration_ms=3, sequence=2)
    v.validate(item)
    assert item["meta"]["exit_code"] is None and item["error"] is None
    e = err.usage_error("UNKNOWN_COMMAND", resource_type="command")
    bad = out.error_envelope(command="kli", error=e, duration_ms=0)
    v.validate(bad)
    assert bad["ok"] is False and bad["data"] is None and bad["meta"]["exit_code"] == 2
    assert set(bad) == {"schema_version", "ok", "command", "data", "warnings", "meta", "error"}


def test_envelope_fixture_harness_rejects_inconsistent_records():
    v = envelope_validator()
    res = out.result_envelope(command="kli status", data={}, duration_ms=0, exit_code=0)
    res["ok"] = False
    with pytest.raises(Exception):
        v.validate(res)


def test_result_envelope_rejects_bad_inputs_before_serialization():
    with pytest.raises(ValueError):
        out.result_envelope(command="kli status", data={}, duration_ms=0, exit_code=3)
    with pytest.raises(ValueError):
        out.result_envelope(command="kli status", data={}, duration_ms=0, exit_code=0, dry_run=True)
    with pytest.raises(ValueError):
        out.result_envelope(command="kli status", data={}, duration_ms=0, exit_code=0, truncated=True)
    with pytest.raises(ValueError):
        out.result_envelope(command="kli status", data=[], duration_ms=0, exit_code=0)
    with pytest.raises(ValueError):
        out.result_envelope(command="status", data={}, duration_ms=0, exit_code=0)


def test_serialize_is_compact_utf8_and_rejects_non_finite():
    assert out.serialize({"k": "ü✓", "n": 1}) == '{"k":"ü✓","n":1}\n'
    with pytest.raises(err.KliError) as info:
        out.serialize({"n": math.nan})
    assert info.value.code == "SERIALIZATION_ERROR" and info.value.exit_code == 1
    with pytest.raises(err.KliError):
        out.serialize({"b": b"raw"})


# -- R: renderers

class _Streams:
    def __init__(self):
        self.stdout = io.StringIO()
        self.stderr = io.StringIO()

    def renderer(self, mode, command="kli status", **kwa):
        return out.Renderer(out.OutputMode(mode), command, stdout=self.stdout, stderr=self.stderr, **kwa)

    def lines(self):
        return [json.loads(line) for line in self.stdout.getvalue().splitlines()]


def test_json_result_writes_exactly_one_object_and_returns_exit_code():
    s = _Streams()
    r = s.renderer("json", keystore="alice")
    assert r.result({"pre": "E"}) == 0
    raw = s.stdout.getvalue()
    assert raw.endswith("\n") and raw.count("\n") == 1
    rec = json.loads(raw)
    envelope_validator().validate(rec)
    assert rec["data"] == {"pre": "E"} and rec["meta"]["exit_code"] == 0 and rec["meta"]["keystore"] == "alice"
    assert rec["meta"]["duration_ms"] >= 0
    assert s.stderr.getvalue() == ""


def test_json_dry_run_result_returns_ten():
    s = _Streams()
    assert s.renderer("json").result({"plan": 1}, dry_run=True) == 10
    assert s.lines()[0]["meta"]["exit_code"] == 10 and s.lines()[0]["meta"]["dry_run"] is True


def test_json_error_writes_one_error_envelope_and_returns_its_exit_code():
    s = _Streams()
    e = err.usage_error("UNKNOWN_COMMAND", resource_type="command", did_you_mean=("status",))
    assert s.renderer("json", command="kli").error(e) == 2
    recs = s.lines()
    assert len(recs) == 1
    envelope_validator().validate(recs[0])
    assert recs[0]["error"]["code"] == "UNKNOWN_COMMAND" and recs[0]["meta"]["exit_code"] == 2
    assert s.stderr.getvalue() == ""


def test_ndjson_stream_has_contiguous_sequence_and_one_terminal_result():
    s = _Streams()
    r = s.renderer("ndjson", command="kli vc list")
    for i in range(3):
        r.item({"i": i})
    assert r.result({"count": 3}) == 0
    recs = s.lines()
    assert len(recs) == 4
    v = envelope_validator()
    for rec in recs:
        v.validate(rec)
    assert [rec["meta"]["sequence"] for rec in recs] == [0, 1, 2, 3]
    assert [rec["meta"]["record_type"] for rec in recs] == ["item"] * 3 + ["result"]
    assert all(rec["meta"]["exit_code"] is None for rec in recs[:3])
    assert recs[3]["meta"]["exit_code"] == 0


def test_ndjson_failure_after_items_ends_with_one_error_result():
    s = _Streams()
    r = s.renderer("ndjson", command="kli vc list")
    r.item({"i": 0})
    assert r.error(err.internal_error()) == 1
    recs = s.lines()
    assert len(recs) == 2 and recs[1]["ok"] is False and recs[1]["meta"]["sequence"] == 1
    assert recs[1]["meta"]["exit_code"] == 1


def test_ndjson_empty_stream_still_emits_one_result():
    s = _Streams()
    assert s.renderer("ndjson").result({}) == 0
    assert len(s.lines()) == 1


def test_items_are_refused_outside_ndjson():
    s = _Streams()
    with pytest.raises(err.KliError):
        s.renderer("json").item({"i": 0})


def test_non_finite_result_data_yields_serialization_error_envelope():
    s = _Streams()
    assert s.renderer("json").result({"n": math.inf}) == 1
    recs = s.lines()
    assert len(recs) == 1 and recs[0]["error"]["code"] == "SERIALIZATION_ERROR"
    envelope_validator().validate(recs[0])


def test_human_result_is_silent_and_human_error_goes_to_stderr():
    s = _Streams()
    r = s.renderer("human")
    assert r.result({"pre": "E"}) == 0
    assert s.stdout.getvalue() == ""
    e = err.usage_error("UNKNOWN_COMMAND", resource_type="command", did_you_mean=("status",))
    assert r.error(e) == 2
    assert s.stdout.getvalue() == ""
    text = s.stderr.getvalue()
    assert "kli: error [UNKNOWN_COMMAND]: unknown command" in text
    assert "status" in text  # did_you_mean hint from the public table
    assert "\033[" not in text


def test_diagnostic_goes_to_stderr_in_every_mode():
    for mode in ("human", "json", "ndjson"):
        s = _Streams()
        s.renderer(mode).diagnostic("progress note")
        assert s.stdout.getvalue() == "" and s.stderr.getvalue() == "progress note\n"


class _Broken(io.StringIO):
    def write(self, s):
        raise BrokenPipeError(32, "Broken pipe")


def test_broken_stdout_returns_one_without_traceback_and_reports_on_stderr(monkeypatch):
    s = _Streams()
    s.stdout = _Broken()
    monkeypatch.setattr(out, "_silence_stdout_fd", lambda: None)
    r = s.renderer("json")
    assert r.result({"pre": "E"}) == 1
    text = s.stderr.getvalue()
    assert "OUTPUT_WRITE_FAILED" in text
    assert "Traceback" not in text and "Broken pipe" not in text


def test_broken_stdout_during_error_rendering_still_returns_one(monkeypatch):
    s = _Streams()
    s.stdout = _Broken()
    monkeypatch.setattr(out, "_silence_stdout_fd", lambda: None)
    assert s.renderer("json").error(err.usage_error("UNKNOWN_COMMAND")) == 1
