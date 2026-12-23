# -*- encoding: utf-8 -*-
"""
W-87 (ADR-011 C, W-80 packet at keripy-wt-arch 22ba121a): unit tests of
``keri.cli.common.node_options``, the CLI-only option, control, consent,
input and sink layer of ``kli node run``.

Everything here is in memory or in pytest's private temporary directory.
No store, lock, listener or service is opened. The service seam is never
imported (a fake ``run_node`` lives in tests/cli/commands/test_node_run.py).
"""
import copy
import hashlib
import json
import os
import pickle
import signal
import subprocess
import sys
import textwrap
import threading
import time
from importlib import resources
from types import MappingProxyType, SimpleNamespace

import pytest

from keri.cli.common import catalog, dispatching, node_options as no
from keri.cli.common.catalog import lex
from keri.cli.common.errors import Category, KliError
from keri.cli.common.outputting import OutputMode, Renderer
from keri.cli.common.runtime import parse_runtime_flags
from keri.cli.services.types import (Cancellation, ExecutionBudget, Observation, ServiceFailure,
                                     ServiceOutcome)

AID = "BKxy2sgzfplyr-tgwIxS19f2OchFHtLwPWD3v4oYimBx"
GEN = "0123456789abcdef0123456789abcdef"
SECRET = "W87SENTINELpasscodeVALUE"
BASE_ARGS = ("--head-dir", "/srv/nodes/east", "--alias", "east", "--expected-aid", AID, "--yes")


def prepared(*args, env=None):
    """The entrypoint's own path to a Prepared node run request."""
    argv = ["node", "run", *args]
    flags, error = parse_runtime_flags(argv, {} if env is None else env, raising=False)
    if error is not None:
        raise error
    lexed = lex(list(flags.argv))
    return dispatching.prepare(lexed, OutputMode.JSON), flags


def admit(*args, env=None):
    env = {} if env is None else env
    prep, flags = prepared(*args, env=env)
    return no.admit(prep, flags, env)


def refusal(fn, *args, **kwargs):
    with pytest.raises(KliError) as info:
        fn(*args, **kwargs)
    return info.value


def expect(error, code, category, argument="<any>"):
    assert error.code == code and error.category is category, (error.code, error.category)
    assert error.exit_code == {Category.USAGE: 2, Category.INPUT_REQUIRED: 8, Category.INTERNAL: 1,
                               Category.TIMEOUT: 7, Category.INTERRUPTED: 130, Category.AUTH: 4,
                               Category.NOT_FOUND: 3, Category.CONFLICT: 5}[category]
    if argument != "<any>":
        assert error.argument == argument, error.argument
    return error


# ---------------------------------------------------------------------------
# Admission: refused controls and selections
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("control", [("--timeout", "5"), ("--timeout=5",), ("--once",), ("--salt-file", "/x"),
                                     ("--seed-fd", "3"), ("--new-file", "/x"), ("--new-fd", "4"),
                                     ("--salt-fd", "3"), ("--seed-file", "/x")])
def test_refused_runtime_controls_are_unsupported_capability_naming_the_control(control):
    error = expect(refusal(admit, *BASE_ARGS, *control), "UNSUPPORTED_CAPABILITY", Category.USAGE)
    assert error.argument == control[0].split("=")[0]
    assert "5" not in error.message and "/x" not in error.message


def test_selected_kli_timeout_is_refused_even_without_the_flag():
    expect(refusal(admit, *BASE_ARGS, env={"KLI_TIMEOUT": "5"}), "UNSUPPORTED_CAPABILITY", Category.USAGE,
           "KLI_TIMEOUT")


def test_ambient_passcode_environment_is_refused_without_reading_it():
    error = expect(refusal(admit, *BASE_ARGS, env={"KLI_KEYSTORE_PASSCODE": SECRET}), "UNSUPPORTED_CAPABILITY",
                   Category.USAGE, "KLI_KEYSTORE_PASSCODE")
    assert SECRET not in repr(error.to_error_object())


@pytest.mark.parametrize("control", ["--lock-timeout", "--non-interactive"])
def test_a_repeated_stripped_control_is_refused_before_last_wins(control):
    twice = (control, "1", control, "2") if control == "--lock-timeout" else (control, control)
    expect(refusal(admit, *BASE_ARGS, *twice), "INVALID_ARGUMENT", Category.USAGE, control)


def test_both_passcode_sources_conflict_before_any_read():
    expect(refusal(admit, *BASE_ARGS, "--passcode-file", "/p", "--passcode-fd", "5"), "SECRET_SOURCE_CONFLICT",
           Category.USAGE, "--passcode-fd")


def test_a_non_integer_passcode_descriptor_is_usage():
    expect(refusal(admit, *BASE_ARGS, "--passcode-fd", "seven"), "INVALID_ARGUMENT", Category.USAGE,
           "--passcode-fd")


def test_accepted_controls_pass_admission_once_each():
    req = admit(*BASE_ARGS, "--lock-timeout", "2.5", "--non-interactive", "--passcode-fd", "5")
    assert req.lock_timeout_s == 2.5


@pytest.mark.parametrize("args", [("--passcode", SECRET), ("--dry-run",), ("--confirm-token", "t"), ("--tls",),
                                  ("--host", "0.0.0.0"), ("-n", "x"), ("--keystore", "x")])
def test_undeclared_flags_including_cleartext_secrets_are_usage_without_echo(args):
    error = refusal(prepared, *BASE_ARGS, *args)
    assert error.code == "UNRECOGNIZED_ARGUMENT" and error.exit_code == 2
    assert SECRET not in json.dumps(error.to_error_object())


# ---------------------------------------------------------------------------
# Admission: role, expected AID, syntax, consent and precedence
# ---------------------------------------------------------------------------

def test_role_defaults_to_witness_and_witness_is_accepted():
    assert admit(*BASE_ARGS).role == "witness"
    assert admit(*BASE_ARGS, "--role", "witness").role == "witness"


@pytest.mark.parametrize("role", sorted(no.UNSUPPORTED_ROLES))
def test_known_unsupported_roles_are_unsupported_capability(role):
    expect(refusal(admit, *BASE_ARGS, "--role", role), "UNSUPPORTED_CAPABILITY", Category.USAGE, "--role")


@pytest.mark.parametrize("role", ["nosuch", "Witness", "witness ", "", "w" * 40, "witness\n", "-x"])
def test_unknown_or_malformed_roles_are_invalid_argument(role):
    error = refusal(admit, *BASE_ARGS, f"--role={role}")
    assert error.code == "INVALID_ARGUMENT" and error.exit_code == 2


def test_unsupported_role_is_refused_before_consent_and_expected_aid():
    expect(refusal(admit, "--role", "watcher"), "UNSUPPORTED_CAPABILITY", Category.USAGE, "--role")


def test_missing_expected_aid_is_invalid_argument_naming_the_flag():
    expect(refusal(admit, "--head-dir", "/srv/n", "--alias", "a", "--yes"), "INVALID_ARGUMENT", Category.USAGE,
           "--expected-aid")


@pytest.mark.parametrize("aid", ["", "B" * 257, "Bad aid", "B\n", "B/1", "B=1"])
def test_malformed_expected_aid_is_invalid_argument(aid):
    expect(refusal(admit, "--head-dir", "/srv/n", "--alias", "a", "--yes", f"--expected-aid={aid}"),
           "INVALID_ARGUMENT", Category.USAGE, "--expected-aid")


def test_missing_consent_is_confirmation_required_in_every_format():
    for mode in (OutputMode.HUMAN, OutputMode.JSON, OutputMode.NDJSON):
        flags, _ = parse_runtime_flags(["node", "run", "--head-dir", "/srv/n", "--alias", "a", "--expected-aid", AID],
                                       {}, raising=False)
        prep = dispatching.prepare(lex(list(flags.argv)), mode)
        expect(refusal(no.admit, prep, flags, {}), "CONFIRMATION_REQUIRED", Category.INPUT_REQUIRED, "--yes")


def test_syntax_is_checked_before_consent():
    expect(refusal(admit, "--expected-aid", AID, "--http", "x"), "INVALID_ARGUMENT", Category.USAGE, "--http")


def test_controls_are_refused_before_role_syntax_and_consent():
    expect(refusal(admit, "--role", "watcher", "--http", "x", "--once"), "UNSUPPORTED_CAPABILITY", Category.USAGE,
           "--once")


@pytest.mark.parametrize("flag", ["--startup-timeout", "--duration"])
@pytest.mark.parametrize("raw", ["0", "0.0", "-1", "nan", "inf", "Infinity", "1e999", "", "1_0", " 1", "1\n",
                                 "true", "+1", "0x10", "1" * 33])
def test_seconds_must_be_finite_positive_digits(flag, raw):
    error = refusal(admit, *BASE_ARGS, f"{flag}={raw}")
    assert error.code == "INVALID_ARGUMENT" and error.argument == flag


@pytest.mark.parametrize("raw,value", [("30", 30.0), ("0.5", 0.5), (".25", 0.25), ("1e2", 100.0), ("7", 7.0)])
def test_seconds_accept_finite_positive_values(raw, value):
    req = admit(*BASE_ARGS, "--startup-timeout", raw, "--duration", raw)
    assert req.startup_timeout_s == value and req.duration_s == value


def test_defaults_are_the_descriptor_documented_values():
    req = admit(*BASE_ARGS)
    assert req.startup_timeout_s == no.DEFAULT_STARTUP_TIMEOUT == 30.0
    assert req.duration_s is None and req.ready_name is None and req.lock_timeout_s is None
    props = catalog.describe(no.RUN_PATH)["input_schema"]["properties"]
    assert float(props["startup_timeout"]["default"]) == no.DEFAULT_STARTUP_TIMEOUT
    assert props["role"]["default"] == no.DEFAULT_ROLE and props["role"]["enum"] == sorted(no.ROLES)


@pytest.mark.parametrize("name", ["ready.json", "r", "A-1_b.c", "x" * 128])
def test_ready_file_accepts_a_safe_basename(name):
    assert admit(*BASE_ARGS, "--ready-file", name).ready_name == name


@pytest.mark.parametrize("name", ["node.lock", "NODE.LOCK", "Node.Json", "node.log", "control", "CONTROL", "x.tmp",
                                  "x.TMP", "x.part", "x~", ".hidden", "a/b", "..", ".", "", "x" * 129, "a b",
                                  "ready\n", "-r"])
def test_ready_file_refuses_unsafe_or_reserved_names(name):
    error = refusal(admit, *BASE_ARGS, f"--ready-file={name}")
    assert error.code == "INVALID_ARGUMENT" and error.argument == "--ready-file"


@pytest.mark.parametrize("flag,value", [("--http", "0x1"), ("--tcp", "-5"), ("--name", "a/b"), ("--alias", ".a"),
                                        ("--base", "a b"), ("--head-dir", "relative"), ("--node", "x")])
def test_address_option_syntax_is_checked_naming_the_flag(flag, value):
    expect(refusal(admit, "--expected-aid", AID, "--yes", f"{flag}={value}"), "INVALID_ARGUMENT", Category.USAGE,
           flag)


@pytest.mark.parametrize("args", [("--yes",), ("--no-tcp", "--no-tcp"), ("--http", "1", "--http=2"),
                                  ("--alias", "a", "--alias", "a"), ("--role", "witness", "--role=witness")])
def test_duplicate_options_and_switches_are_refused_naming_the_canonical_flag(args):
    error = refusal(prepared, *BASE_ARGS, *args)
    assert error.code == "INVALID_ARGUMENT" and error.argument in {a.split("=")[0] for a in args}


def test_the_ordered_token_walk_refuses_a_repeat_independently_of_the_parser():
    prep, flags = prepared(*BASE_ARGS)
    forged = dispatching.Prepared(path=prep.path, spec=prep.spec, parsed=prep.parsed, module=prep.module,
                                  tokens=prep.tokens + ("--alias", "east"))
    expect(refusal(no.admit, forged, flags, {}), "INVALID_ARGUMENT", Category.USAGE, "--alias")


def test_a_parse_that_disagrees_with_the_ordered_tokens_is_internal():
    prep, flags = prepared(*BASE_ARGS)
    forged = dispatching.Prepared(path=prep.path, spec=prep.spec,
                                  parsed=MappingProxyType({**prep.parsed, "alias": "west"}), module=prep.module,
                                  tokens=prep.tokens)
    expect(refusal(no.admit, forged, flags, {}), "INTERNAL_ERROR", Category.INTERNAL)


def test_admission_has_no_rules_for_an_unshipped_node_path():
    # W-91 (#4223): start ships in D, so the unshipped premise uses a path no
    # packet reserves; a shipped leaf carrying the run descriptor is forged.
    prep, flags = prepared(*BASE_ARGS)
    for path in (("node", "watch"), ("node", "start")):
        other = dispatching.Prepared(path=path, spec=prep.spec, parsed=prep.parsed, module=prep.module,
                                     tokens=prep.tokens)
        expect(refusal(no.admit, other, flags, {}), "CATALOG_INVALID", Category.INTERNAL)


# ---------------------------------------------------------------------------
# Admission: address tokens and selector environment, frozen
# ---------------------------------------------------------------------------

def test_only_address_tokens_reach_the_parser_in_original_order_split_from_inline_form():
    req = admit("--expected-aid", AID, "--tcp=6000", "--alias", "east", "--yes", "--duration", "5",
                "--head-dir=/srv/nodes/east", "--name", "w1", "--base=b", "--http", "6001", "--role", "witness",
                "--ready-file", "r.json")
    assert req.address_tokens == ("--tcp", "6000", "--alias", "east", "--head-dir", "/srv/nodes/east",
                                  "--name", "w1", "--base", "b", "--http", "6001")


def test_no_tcp_and_node_selector_pass_as_address_tokens():
    req = admit("--expected-aid", AID, "--yes", "--node", "/srv/p.json", "--no-tcp")
    assert req.address_tokens == ("--node", "/srv/p.json", "--no-tcp")


def test_selector_environment_is_taken_from_the_descriptor_names_only_and_frozen():
    env = {"KLI_NODE": "/srv/p.json", "KLI_HEAD_DIR": "/srv/h", "KLI_KEYSTORE_NAME": "n", "HOME": "/x"}
    prep, flags = prepared("--expected-aid", AID, "--yes", env=env)
    req = no.admit(prep, flags, env)
    assert dict(req.selector_env) == {"KLI_NODE": "/srv/p.json", "KLI_HEAD_DIR": "/srv/h"}
    env["KLI_NODE"] = "/elsewhere"
    assert req.selector_env["KLI_NODE"] == "/srv/p.json"
    with pytest.raises(TypeError):
        req.selector_env["KLI_NODE"] = "x"


def test_request_repr_is_redacted():
    req = admit(*BASE_ARGS)
    assert repr(req) == "NodeRunRequest(<redacted>)" and "east" not in repr(req) and AID not in repr(req)


def test_admission_imports_no_address_parser_planner_or_service_in_a_fresh_process():
    code = textwrap.dedent("""
        import sys
        from keri.cli.common import dispatching, node_options
        from keri.cli.common.catalog import lex
        from keri.cli.common.outputting import OutputMode
        from keri.cli.common.runtime import parse_runtime_flags
        flags = parse_runtime_flags(["node", "run", "--head-dir", "/srv/n", "--alias", "a", "--expected-aid", "B1",
                                     "--yes"], {})
        req = node_options.admit(dispatching.prepare(lex(list(flags.argv)), OutputMode.JSON), flags, {})
        loaded = sorted(m for m in sys.modules if m.endswith(("node_addressing", "node_planning", "node_runtime",
                                                              "node_coordination", "node_admission"))
                        or m.startswith(("keri.app", "keri.db", "hio.base", "lmdb")))
        print(repr(req), loaded)
    """)
    res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=os.environ["TMPDIR"],
                         stdin=subprocess.DEVNULL)
    assert res.returncode == 0, res.stderr[-800:]
    assert res.stdout.strip() == "NodeRunRequest(<redacted>) []"


# ---------------------------------------------------------------------------
# Budget, observers and the call binding
# ---------------------------------------------------------------------------

def test_startup_budget_starts_at_the_original_main_start():
    req = admit(*BASE_ARGS, "--startup-timeout", "12")
    started = time.monotonic() - 5
    budget = no.startup_budget(started, req)
    assert budget.started == started and budget.deadline == started + 12
    assert not budget.cancel.requested


def test_signal_observer_latches_the_first_signal_marks_cancel_and_restores_handlers():
    before = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
    cancel = Cancellation()
    with no.signal_observer(cancel) as latch:
        assert latch.observe() is None
        assert signal.getsignal(signal.SIGINT) == latch.handle and signal.getsignal(signal.SIGTERM) == latch.handle
        os.kill(os.getpid(), signal.SIGTERM)
        os.kill(os.getpid(), signal.SIGINT)
        time.sleep(0.05)
        assert latch.observe() == signal.SIGTERM and cancel.requested
    assert {s: signal.getsignal(s) for s in before} == before and not latch.restore_failed


def test_signal_observer_restores_handlers_after_a_raise():
    before = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
    with pytest.raises(RuntimeError):
        with no.signal_observer(Cancellation()):
            raise RuntimeError("sink failure")
    assert {s: signal.getsignal(s) for s in before} == before


def test_signal_observer_installs_nothing_off_the_main_thread():
    seen = {}

    def work():
        with no.signal_observer(Cancellation()) as latch:
            seen["sigint"] = signal.getsignal(signal.SIGINT)
            seen["observe"] = latch.observe()
    before = signal.getsignal(signal.SIGINT)
    t = threading.Thread(target=work)
    t.start()
    t.join()
    assert seen == {"sigint": before, "observe": None}


def test_signal_observer_records_a_restore_failure_without_raising(monkeypatch):
    real = signal.signal
    calls = []

    def flaky(signum, handler):
        calls.append(signum)
        if len(calls) > 2:
            raise ValueError("cannot restore")
        return real(signum, handler)
    before = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
    monkeypatch.setattr(no.signal, "signal", flaky)
    try:
        with no.signal_observer(Cancellation()) as latch:
            pass
        assert latch.restore_failed is True
    finally:
        for s, h in before.items():
            real(s, h)


def test_bound_requires_the_exact_binding_for_this_leaf_and_parse():
    req = admit(*BASE_ARGS)
    expect(refusal(no.bound, no.RUN_PATH, req.parsed), "INTERNAL_ERROR", Category.INTERNAL)
    with no.bind(req, observe=lambda: None):
        assert no.bound(no.RUN_PATH, req.parsed).request is req
        expect(refusal(no.bound, no.RUN_PATH, MappingProxyType(dict(req.parsed))), "INTERNAL_ERROR",
               Category.INTERNAL)
        expect(refusal(no.bound, ("node", "start"), req.parsed), "INTERNAL_ERROR", Category.INTERNAL)
    expect(refusal(no.bound, no.RUN_PATH, req.parsed), "INTERNAL_ERROR", Category.INTERNAL)


# ---------------------------------------------------------------------------
# Packaged schemas: byte-identical, embedded equal, offline, fail closed
# ---------------------------------------------------------------------------

def test_packaged_schemas_match_their_digests_and_the_embedded_descriptor_schemas():
    spec = catalog.describe(no.RUN_PATH)
    for key, (name, urn, digest) in no.SCHEMAS.items():
        data = resources.files(no.SCHEMA_PACKAGE).joinpath(name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == digest
        assert json.loads(data)["$id"] == urn
    schemas = no.packaged_schemas(spec)
    assert spec["item_schema"] == schemas.ready.schema and spec["result_schema"] == schemas.stopped.schema
    assert urn not in catalog.SCHEMA_URNS and no.SCHEMAS["ready"][1] not in catalog.SCHEMA_URNS


@pytest.mark.parametrize("damage", ["missing", "altered", "not-json", "wrong-id"])
def test_a_missing_or_corrupt_packaged_schema_fails_closed_as_internal(monkeypatch, damage):
    spec = catalog.describe(no.RUN_PATH)
    good = resources.files(no.SCHEMA_PACKAGE).joinpath(no.SCHEMAS["ready"][0]).read_bytes()
    data = {"missing": None, "altered": good.replace(b"65535", b"65534"), "not-json": b"{",
            "wrong-id": good.replace(b"node-ready:1", b"node-ready:2")}[damage]

    class Fake:
        def joinpath(self, name):
            return self

        def read_bytes(self):
            if data is None:
                raise FileNotFoundError("absent")
            return data
    monkeypatch.setattr(no.resources, "files", lambda package: Fake())
    expect(refusal(no.packaged_schemas, spec), "INTERNAL_ERROR", Category.INTERNAL)


def test_a_descriptor_whose_embedded_schema_drifted_fails_closed():
    spec = catalog.describe(no.RUN_PATH)
    spec["item_schema"]["properties"]["pid"]["minimum"] = 0
    expect(refusal(no.packaged_schemas, spec), "INTERNAL_ERROR", Category.INTERNAL)


def test_validators_resolve_only_their_own_defs():
    schemas = no.packaged_schemas(catalog.describe(no.RUN_PATH))
    assert schemas.ready.is_valid(ready())
    assert not schemas.ready.is_valid({**ready(), "ports": {"http": 0, "tcp": None}})
    with pytest.raises(Exception):
        type(schemas.ready)({"$ref": "https://example.invalid/x"}, registry=schemas.ready._registry).is_valid({})


# ---------------------------------------------------------------------------
# Passcode capability and the one read
# ---------------------------------------------------------------------------

def test_passcode_capability_is_single_use_redacted_and_uncopyable():
    cap = no.Passcode(SECRET)
    assert SECRET not in repr(cap) and SECRET not in str(cap) and cap == cap and cap != no.Passcode(SECRET)
    for attempt in (lambda: pickle.dumps(cap), lambda: copy.copy(cap), lambda: copy.deepcopy(cap)):
        with pytest.raises(TypeError):
            attempt()
    assert not hasattr(cap, "__dict__")
    assert cap() == SECRET and cap.consumed
    with pytest.raises(RuntimeError):
        cap()
    other = no.Passcode(SECRET)
    other.discard()
    with pytest.raises(RuntimeError):
        other()
    with pytest.raises(TypeError):
        no.Passcode("")


def _budget(seconds=5.0):
    now = time.monotonic()
    return ExecutionBudget(started=now, deadline=now + seconds, cancel=Cancellation())


def _flags(*args):
    flags, error = parse_runtime_flags(["node", "run", *args], {}, raising=False)
    assert error is None
    return flags


def test_no_passcode_source_is_none_and_the_environment_is_never_read(monkeypatch):
    monkeypatch.setenv("KLI_KEYSTORE_PASSCODE", SECRET)
    assert no.read_passcode(_flags(), _budget()) is None


def test_passcode_descriptor_is_read_once_through_the_guarded_loader():
    r, w = os.pipe()
    try:
        os.write(w, (SECRET + "\n").encode())
        os.close(w)
        w = None
        cap = no.read_passcode(_flags("--passcode-fd", str(r)), _budget())
        assert isinstance(cap, no.Passcode) and cap() == SECRET
    finally:
        os.close(r)
        if w is not None:
            os.close(w)


def test_passcode_file_must_be_private(tmp_path):
    path = tmp_path / "pc"
    path.write_text(SECRET + "\n")
    os.chmod(path, 0o644)
    error = refusal(no.read_passcode, _flags("--passcode-file", str(path)), _budget())
    assert error.code == "SECRET_FILE_UNSAFE" and error.argument == "--passcode-file" and error.exit_code == 4
    os.chmod(path, 0o600)
    assert no.read_passcode(_flags("--passcode-file", str(path)), _budget())() == SECRET


@pytest.mark.parametrize("fd", ["1", "2"])
def test_passcode_descriptor_refuses_output_descriptors(fd):
    error = refusal(no.read_passcode, _flags("--passcode-fd", fd), _budget())
    assert error.code == "SECRET_FD_INVALID" and error.exit_code == 2


def test_passcode_read_honours_the_budget_deadline_and_cancellation():
    r, w = os.pipe()
    try:
        error = refusal(no.read_passcode, _flags("--passcode-fd", str(r)), _budget(0.2))
        assert error.code == "SECRET_READ_TIMEOUT" and error.exit_code == 7
        budget = _budget()
        budget.cancel.mark()
        expect(refusal(no.read_passcode, _flags("--passcode-fd", str(r)), budget), "INTERRUPTED",
               Category.INTERRUPTED)
    finally:
        os.close(r)
        os.close(w)


def test_oversized_passcode_is_refused_without_echo(tmp_path):
    path = tmp_path / "pc"
    path.write_bytes(b"x" * 4097)
    os.chmod(path, 0o600)
    error = refusal(no.read_passcode, _flags("--passcode-file", str(path)), _budget())
    assert error.code == "SECRET_TOO_LARGE" and "xxxx" not in json.dumps(error.to_error_object())


# ---------------------------------------------------------------------------
# Address resolution (lazy, once)
# ---------------------------------------------------------------------------

def test_address_resolves_once_into_one_node_address(monkeypatch):
    from keri.cli.common import node_addressing
    from keri.cli.services.node_planning import NodeAddress
    calls = []
    real = node_addressing.resolve_address

    def spy(argv, *, environ):
        calls.append((argv, dict(environ)))
        return real(argv, environ=environ)
    monkeypatch.setattr(node_addressing, "resolve_address", spy)
    req = admit("--expected-aid", AID, "--yes", "--alias", "east", "--http", "7001", "--no-tcp",
                env={"KLI_HEAD_DIR": "/srv/nodes/east"})
    address = no.resolve_address(req)
    assert isinstance(address, NodeAddress)
    assert (address.head_dir, address.name, address.base, address.alias, address.http_port, address.tcp_port) == \
        ("/srv/nodes/east", "witness", "", "east", 7001, None)
    assert calls == [(("--alias", "east", "--http", "7001", "--no-tcp"), {"KLI_HEAD_DIR": "/srv/nodes/east"})]


@pytest.mark.parametrize("args,code", [(("--alias", "east"), "INVALID_ARGUMENT"),           # no head dir
                                       (("--head-dir", "/srv/x"), "INPUT_REQUIRED"),       # no alias
                                       (("--head-dir", "/srv/x", "--alias", "a", "--http", "70000"),
                                        "INVALID_ARGUMENT"),
                                       (("--head-dir", "/srv/x", "--alias", "a", "--tcp", "6000", "--no-tcp"),
                                        "INVALID_ARGUMENT"),
                                       (("--head-dir", "/srv/x", "--alias", "a", "--http", "6000", "--tcp",
                                         "6000"), "INVALID_ARGUMENT")])
def test_address_failures_are_the_unchanged_parser_classifications(args, code):
    req = admit("--expected-aid", AID, "--yes", *args)
    assert refusal(no.resolve_address, req).code == code


# ---------------------------------------------------------------------------
# The ready sink and the terminal record
# ---------------------------------------------------------------------------

class Stream:
    def __init__(self, broken=False):
        self.parts = []
        self.broken = broken

    def write(self, text):
        if self.broken:
            raise BrokenPipeError(32, "broken")
        self.parts.append(text)

    def flush(self):
        if self.broken:
            raise BrokenPipeError(32, "broken")

    def text(self):
        return "".join(self.parts)


def ready(aid=AID, http=5631, tcp=5632, pid=None, gen=GEN):
    return {"schema_version": "1", "kind": "keri.node.ready", "role": "witness",
            "pid": os.getpid() if pid is None else pid, "generation": gen, "aid": aid,
            "ports": {"http": http, "tcp": tcp}, "oobis": [f"http://127.0.0.1:{http}/oobi/{aid}/controller"]}


def stopped(aid=AID, gen=GEN):
    return {"schema_version": "1", "kind": "keri.node.stopped", "role": "witness", "generation": gen, "aid": aid,
            "reason": "duration-expired"}


def sink_for(mode, stdout=None, *args):
    req = admit(*BASE_ARGS, *args)
    address = SimpleNamespace(http_port=5631, tcp_port=5632)
    out, err = stdout or Stream(), Stream()
    renderer = Renderer(mode, "kli node run", stdout=out, stderr=err)
    schemas = no.packaged_schemas(catalog.describe(no.RUN_PATH))
    return no.ReadySink(renderer, address=address, request=req, validator=schemas.ready, pid=os.getpid()), \
        renderer, out, err, req, schemas


def test_ndjson_publish_writes_one_item_and_json_keeps_it_for_the_final_result(monkeypatch):
    monkeypatch.setattr("keri.cli.common.outputting._silence_stdout_fd", lambda: None)
    sink, renderer, out, err, _, _ = sink_for(OutputMode.NDJSON)
    sink(MappingProxyType({**ready(), "ports": MappingProxyType({"http": 5631, "tcp": 5632}),
                           "oobis": tuple(ready()["oobis"])}))
    record = json.loads(out.text())
    assert record["meta"]["record_type"] == "item" and record["data"] == ready() and err.text() == ""
    assert dict(sink.published) == ready()
    sink, renderer, out, err, _, _ = sink_for(OutputMode.JSON)
    sink(ready())
    assert out.text() == "" and err.text() == "" and dict(sink.published) == ready()


def test_human_publish_writes_one_stdout_line():
    sink, renderer, out, err, _, _ = sink_for(OutputMode.HUMAN)
    sink(ready())
    assert out.text().count("\n") == 1 and AID in out.text() and "oobi http://127.0.0.1:5631/" in out.text()
    assert err.text() == ""


@pytest.mark.parametrize("bad", [ready(aid="Bother"), ready(http=5640), ready(tcp=None), ready(pid=1),
                                 {**ready(), "role": "watcher"}, {**ready(), "extra": 1},
                                 {**ready(), "oobis": ["http://127.0.0.1:5631/oobi/Bother/controller"]},
                                 {**ready(), "oobis": ["https://127.0.0.1:5631/oobi/" + AID + "/controller"]},
                                 {**ready(), "generation": "XYZ"}, {**ready(), "pid": True},
                                 {**ready(), "pid": 1.5}, "not a mapping", None])
def test_publish_refuses_anything_inconsistent_with_this_invocation_and_writes_nothing(bad):
    sink, renderer, out, err, _, _ = sink_for(OutputMode.NDJSON)
    with pytest.raises(KliError) as info:
        sink(bad)
    assert info.value.exit_code == 1 and out.text() == "" and sink.published is None


def test_publish_refuses_non_json_values():
    sink, *_ = sink_for(OutputMode.JSON)
    with pytest.raises(KliError):
        sink({**ready(), "pid": object()})
    sink, *_ = sink_for(OutputMode.JSON)
    with pytest.raises(KliError):
        sink({**ready(), "generation": b"0" * 32})


def test_a_second_publish_raises_even_after_a_refused_first():
    sink, renderer, out, *_ = sink_for(OutputMode.NDJSON)
    with pytest.raises(KliError):
        sink(ready(aid="Bother"))
    with pytest.raises(KliError):
        sink(ready())
    assert out.text() == ""


@pytest.mark.parametrize("mode", [OutputMode.NDJSON, OutputMode.HUMAN])
def test_a_broken_stdout_raises_output_write_failed(monkeypatch, mode):
    monkeypatch.setattr("keri.cli.common.outputting._silence_stdout_fd", lambda: None)
    sink, renderer, out, err, _, _ = sink_for(mode, Stream(broken=True))
    with pytest.raises(KliError) as info:
        sink(ready())
    assert info.value.code == "OUTPUT_WRITE_FAILED" and info.value.exit_code == 1 and sink.published is None


def _obs(local="changed"):
    return Observation(local=local, network="complete", cleanup="complete", stage="drain", aid=None, sn=None,
                       said=None)


def _render(sink, renderer, req, schemas, outcome):
    return no.render_outcome(renderer, outcome, sink=sink, validator=schemas.stopped, request=req,
                             public_flags=catalog.public_flags(no.RUN_PATH), public_names=catalog.public_paths())


def test_success_renders_the_stopped_object_after_the_ready_item():
    sink, renderer, out, err, req, schemas = sink_for(OutputMode.NDJSON)
    sink(ready())
    code = _render(sink, renderer, req, schemas, ServiceOutcome(value=MappingProxyType(stopped()), failure=None,
                                                                observation=_obs()))
    lines = [json.loads(line) for line in out.text().splitlines()]
    assert code == 0 and [r["meta"]["record_type"] for r in lines] == ["item", "result"]
    assert lines[1]["data"] == stopped() and lines[1]["meta"]["sequence"] == 1 and err.text() == ""


def test_human_success_writes_one_stopped_line_and_exits_zero():
    sink, renderer, out, err, req, schemas = sink_for(OutputMode.HUMAN)
    sink(ready())
    code = _render(sink, renderer, req, schemas, ServiceOutcome(value=stopped(), failure=None, observation=_obs()))
    assert code == 0 and out.text().splitlines()[-1].startswith("witness stopped: duration expired")


@pytest.mark.parametrize("value", [stopped(gen="f" * 32), stopped(aid="Bother"), {**stopped(), "reason": "x"},
                                   {**stopped(), "extra": True}])
def test_success_inconsistent_with_the_ready_item_is_internal(value):
    sink, renderer, out, err, req, schemas = sink_for(OutputMode.JSON)
    sink(ready())
    code = _render(sink, renderer, req, schemas, ServiceOutcome(value=value, failure=None, observation=_obs()))
    rec = json.loads(out.text())
    assert code == 1 and rec["data"] is None and rec["error"]["code"] == "INTERNAL_ERROR"


def test_success_without_a_published_ready_item_is_internal():
    sink, renderer, out, err, req, schemas = sink_for(OutputMode.JSON)
    code = _render(sink, renderer, req, schemas, ServiceOutcome(value=stopped(), failure=None, observation=_obs()))
    assert code == 1 and json.loads(out.text())["error"]["code"] == "INTERNAL_ERROR"


@pytest.mark.parametrize("kind,code,exit_code", [("interrupted", "INTERRUPTED", 130),
                                                 ("needs_input", "INPUT_REQUIRED", 8),
                                                 ("authentication", "KEYSTORE_AUTH_FAILED", 4),
                                                 ("invalid_state", "DESTINATION_EXISTS", 5),
                                                 ("internal", "PUBLICATION_FAILED", 1),
                                                 ("busy", "LOCK_BUSY", 6), ("deadline", "OPERATION_TIMEOUT", 7),
                                                 ("missing_resource", "KEYSTORE_NOT_FOUND", 3),
                                                 ("verification", "AID_MISMATCH", 9)])
def test_failures_after_a_ready_item_are_contiguous_terminal_errors_with_null_data(kind, code, exit_code):
    sink, renderer, out, err, req, schemas = sink_for(OutputMode.NDJSON)
    sink(ready())
    outcome = ServiceOutcome(value=None, failure=ServiceFailure(kind=kind, code=code), observation=_obs())
    assert _render(sink, renderer, req, schemas, outcome) == exit_code
    lines = [json.loads(line) for line in out.text().splitlines()]
    assert [r["meta"]["sequence"] for r in lines] == [0, 1]
    assert lines[1]["data"] is None and lines[1]["error"]["code"] == code and lines[1]["meta"]["exit_code"] == exit_code


def test_a_non_outcome_return_is_internal():
    sink, renderer, out, err, req, schemas = sink_for(OutputMode.JSON)
    assert _render(sink, renderer, req, schemas, {"ok": True}) == 1
