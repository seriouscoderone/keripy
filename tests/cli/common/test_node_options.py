# -*- encoding: utf-8 -*-
"""
W-87 (ADR-011 C, W-80 packet at keripy-wt-arch 22ba121a): unit tests of
``keri.cli.common.node_options``, the CLI-only option, control, consent,
input and sink layer of ``kli node run``.

Everything here is in memory or in pytest's private temporary directory.
No store, lock, listener or service is opened. The service seam is never
imported (a fake ``run_node`` lives in tests/cli/commands/test_node_run.py).

W-104 (M1 section N, P7-M1-mailbox.md at keripy-wt-arch dda20f22) adds the
mailbox role: admission, role-threaded address resolution, the ``anyOf``
pairs of packaged alternatives and the exact-type result checks.

W-136 (P8-CHO section N, P8-CHO-hosted-bulk.md at keripy-wt-arch 8b64819a)
adds the registrar role: admission on the mailbox terms, the frozen v4
transform of v3, the ordered four-branch ``anyOf`` with its drift and decoy
refusals, and the ready report with no OOBI that a registrar must publish.

W-139 (P8-CHO section N5, the same packet) adds the observer role on the
same terms: the frozen v5 transform of v3, the ordered five-branch
``anyOf`` with its drift and v6/v7 decoy refusals, and an observer ready
report that, like a registrar's, carries no OOBI. Backer stays unsupported.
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
# A complete explicit mailbox request (no profile): all six address fields,
# --role mailbox, the expected AID, consent and one explicit passcode source.
MBX_ADDRESS = ("--head-dir", "/srv/nodes/post", "--name", "post", "--base", "east", "--alias", "box",
               "--http", "5641", "--no-tcp")
MBX_ARGS = ("--role", "mailbox", *MBX_ADDRESS, "--expected-aid", AID, "--yes", "--passcode-fd", "9")
# W1 N and P8-CHO N4/N5: a watcher, a registrar and an observer are admitted
# on exactly the mailbox terms (no TCP, no defaults, one explicit passcode
# source), so the same request serves all four.
EXPLICIT = ("mailbox", "watcher", "registrar", "observer")
ALL_ROLES = ["witness", "mailbox", "watcher", "registrar", "observer"]
NO_OOBI = ("registrar", "observer")


def explicit_args(role):
    return ("--role", role, *MBX_ARGS[2:])


def prepared(*args, env=None, leaf="run"):
    """The entrypoint's own path to a Prepared node request."""
    argv = ["node", leaf, *args]
    flags, error = parse_runtime_flags(argv, {} if env is None else env, raising=False)
    if error is not None:
        raise error
    lexed = lex(list(flags.argv))
    return dispatching.prepare(lexed, OutputMode.JSON), flags


def admit(*args, env=None, leaf="run"):
    env = {} if env is None else env
    prep, flags = prepared(*args, env=env, leaf=leaf)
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
    expect(refusal(admit, "--role", "backer"), "UNSUPPORTED_CAPABILITY", Category.USAGE, "--role")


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
    expect(refusal(admit, "--role", "backer", "--http", "x", "--once"), "UNSUPPORTED_CAPABILITY", Category.USAGE,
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
    assert props["role"]["default"] == no.DEFAULT_ROLE == "witness"
    assert props["role"]["enum"] == list(no.BRANCH_ROLES) == ALL_ROLES


# ---------------------------------------------------------------------------
# M1 N, W1 N and P8-CHO N4/N5: mailbox, watcher, registrar and observer admission
# ---------------------------------------------------------------------------

def test_the_five_roles_and_the_still_gated_negative_roles():
    assert no.ROLES == set(ALL_ROLES) and no.DEFAULT_ROLE == "witness"
    assert no.BRANCH_ROLES == tuple(ALL_ROLES)
    assert no.EXPLICIT_ROLES == set(EXPLICIT) and no.NO_OOBI_ROLES == set(NO_OOBI)
    assert not set(ALL_ROLES) & no.UNSUPPORTED_ROLES
    assert no.UNSUPPORTED_ROLES == {"backer", "registry", "oobi", "query"}
    for leaf in ("run", "start"):
        for role in ("backer", "registry", "oobi", "query"):          # backer stays gated after N5
            expect(refusal(admit, *MBX_ARGS[2:], "--role", role, leaf=leaf), "UNSUPPORTED_CAPABILITY",
                   Category.USAGE, "--role")


@pytest.mark.parametrize("role", EXPLICIT)
@pytest.mark.parametrize("leaf", ["run", "start"])
def test_an_explicit_role_must_be_asked_for_and_is_admitted_with_every_requirement(leaf, role):
    req = admit(*explicit_args(role), leaf=leaf)
    assert req.role == role and req.expected_aid == AID and req.path == ("node", leaf)
    assert req.address_tokens == MBX_ADDRESS
    assert admit(*BASE_ARGS, leaf=leaf).role == "witness"          # never by default, never from the address
    req = admit(*explicit_args(role)[:-2], "--passcode-file", "/srv/secret/passcode", leaf=leaf)
    assert req.role == role


@pytest.mark.parametrize("role", EXPLICIT)
@pytest.mark.parametrize("leaf", ["run", "start"])
@pytest.mark.parametrize("tcp", [("--tcp", "5642"), ("--tcp=5642",)])
def test_explicit_role_tcp_is_invalid_argument_before_consent_and_secret(leaf, tcp, role):
    args = ("--role", role, "--head-dir", "/srv/nodes/post", "--alias", "box", "--expected-aid", AID, *tcp)
    expect(refusal(admit, *args, leaf=leaf), "INVALID_ARGUMENT", Category.USAGE, "--tcp")
    expect(refusal(admit, *args, "--yes", "--passcode-fd", "9", leaf=leaf), "INVALID_ARGUMENT", Category.USAGE,
           "--tcp")


@pytest.mark.parametrize("role", EXPLICIT)
@pytest.mark.parametrize("leaf", ["run", "start"])
def test_explicit_role_without_an_explicit_passcode_source_needs_input_after_consent(leaf, role):
    args = explicit_args(role)[:-2]
    error = refusal(admit, *args, leaf=leaf)
    expect(error, "INPUT_REQUIRED", Category.INPUT_REQUIRED, "--passcode-file")
    assert error.message == f"kli node {leaf} --role {role} needs the keystore passcode from one explicit source"
    without_consent = tuple(a for a in args if a != "--yes")
    expect(refusal(admit, *without_consent, leaf=leaf), "CONFIRMATION_REQUIRED", Category.INPUT_REQUIRED, "--yes")
    # the witness keeps its optional source (unchanged precedence and behaviour)
    assert admit(*BASE_ARGS, leaf=leaf).role == "witness"


@pytest.mark.parametrize("role", EXPLICIT)
@pytest.mark.parametrize("leaf", ["run", "start"])
def test_explicit_role_takes_no_ambient_secret_generic_timeout_or_preview(leaf, role):
    args = explicit_args(role)
    expect(refusal(admit, *args, env={"KLI_KEYSTORE_PASSCODE": SECRET}, leaf=leaf), "UNSUPPORTED_CAPABILITY",
           Category.USAGE, "KLI_KEYSTORE_PASSCODE")
    expect(refusal(admit, *args, env={"KLI_TIMEOUT": "5"}, leaf=leaf), "UNSUPPORTED_CAPABILITY",
           Category.USAGE, "KLI_TIMEOUT")
    expect(refusal(admit, *args, "--timeout", "5", leaf=leaf), "UNSUPPORTED_CAPABILITY", Category.USAGE,
           "--timeout")
    for extra in (("--dry-run",), ("--confirm-token", "x")):
        assert refusal(admit, *args, *extra, leaf=leaf).exit_code == 2


@pytest.mark.parametrize("role", EXPLICIT)
def test_explicit_role_admission_keeps_the_existing_precedence(role):
    # controls, then role, then syntax, then consent, then the secret requirement
    expect(refusal(admit, "--role", role, "--http", "x", "--once"), "UNSUPPORTED_CAPABILITY", Category.USAGE,
           "--once")
    expect(refusal(admit, "--role", role, "--http", "x"), "INVALID_ARGUMENT", Category.USAGE)
    expect(refusal(admit, "--role", role, "--head-dir", "/srv/n"), "INVALID_ARGUMENT", Category.USAGE,
           "--expected-aid")
    expect(refusal(admit, "--role", role, "--expected-aid", AID), "CONFIRMATION_REQUIRED",
           Category.INPUT_REQUIRED, "--yes")


@pytest.mark.parametrize("leaf,args", [("status", ("--head-dir", "/srv/nodes/post")),
                                       ("stop", ("--head-dir", "/srv/nodes/post", "--generation", GEN, "--yes"))])
def test_status_and_stop_stay_role_free(leaf, args):
    req = admit(*args, leaf=leaf)
    assert type(req) is no.NodeControlRequest and not hasattr(req, "role")
    assert refusal(admit, *args, "--role", "mailbox", leaf=leaf).exit_code == 2
    assert refusal(admit, *args, "--role", "watcher", leaf=leaf).exit_code == 2
    assert refusal(admit, *args, "--role", "registrar", leaf=leaf).exit_code == 2
    assert refusal(admit, *args, "--role", "observer", leaf=leaf).exit_code == 2
    assert "role" not in {p["name"] for p in catalog.describe(("node", leaf))["parameters"]}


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

# The frozen v2 transform (P7-M1-mailbox.md "Three versioned resources") and
# the frozen v3 transform (P7-W1-watcher.md "Frozen schemas and examples").
FROZEN_V2 = {"node-ready-v2.schema.json": (1564, "628455e7e6f7438c8cc0fc8baaaf84cd1e3487117bb52ea3116c0c054ed90032"),
             "node-run-result-v2.schema.json":
                 (785, "a0b1744ed91e3c0f7b891704b71bf6779df5db935afe2c64a8f81267221f7f8b")}
FROZEN_V3 = {"node-profile-v3.schema.json":
                 (1322, "744b979c2a9548cf634c4ec148e169659bea3bfa407fc2297ad545fff64c484a"),
             "node-ready-v3.schema.json": (1564, "0063b0f573f5fd23c86489dd0cf149e3c6aeca3324d4bc21eb5e5c556043df08"),
             "node-run-result-v3.schema.json":
                 (785, "85a2d1e4a61ebdecfe8943e321e47758e4daadacd75b0d9e0fc77c3b5fc1d651")}
# P8-CHO-hosted-bulk.md section N (8b64819a:420-422): the frozen v4 bytes.
FROZEN_V4 = {"node-profile-v4.schema.json":
                 (1326, "d5fb31b1fcace15245bfd8a982c22e08cf9e06719a203e6b09db969c262c59d6"),
             "node-ready-v4.schema.json": (1285, "afa4fc6f9d9f3edea01da890221175afcba0d32b90e913f43fd13455b5137ba8"),
             "node-run-result-v4.schema.json":
                 (789, "d404888ee9fd5cd366b8500d09e39a5edf7017fc33c399186a3e0f208d578422")}
# P8-CHO-hosted-bulk.md section N (8b64819a:423-425): the frozen v5 bytes.
FROZEN_V5 = {"node-profile-v5.schema.json":
                 (1324, "f7290c499f991cefecb466ee30ee8d6af3bf82eceaa5e78fe808e12ebacb253e"),
             "node-ready-v5.schema.json": (1283, "fb56d1140e2caad6ecb1fd8ff68149c5356086d95e195ffbee1dab5acc77a504"),
             "node-run-result-v5.schema.json":
                 (787, "0e8b420c185e3cd8d6738529db150e628571ea9e4aa1ee34dd34a8f749ff52f6")}
FROZEN = {**FROZEN_V2, **FROZEN_V3, **FROZEN_V4, **FROZEN_V5}


def _packaged(name):
    return resources.files(no.SCHEMA_PACKAGE).joinpath(name).read_bytes()


def test_packaged_schemas_match_their_digests_and_the_embedded_descriptor_schemas():
    spec = catalog.describe(no.RUN_PATH)
    start = catalog.describe(no.START_PATH)
    for kind, alternatives in no.SCHEMAS.items():
        assert [urn for _, urn, _ in alternatives] == [f"urn:keri:kli:{alternatives[0][0][:-15]}:{v}"
                                                       for v in (1, 2, 3, 4, 5)]
        docs = []
        for name, urn, digest in alternatives:
            data = _packaged(name)
            assert hashlib.sha256(data).hexdigest() == digest
            if name in FROZEN:
                assert (len(data), digest) == FROZEN[name]
            docs.append(json.loads(data))
            assert docs[-1]["$id"] == urn and urn not in catalog.SCHEMA_URNS
        assert no.embedded(kind) == {"anyOf": docs}
    assert spec["item_schema"] == no.embedded("ready") == start["result_schema"]
    assert spec["result_schema"] == no.embedded("stopped") and start["item_schema"] is None
    assert all(name in FROZEN for name, _, _ in alternatives[1:])
    for role, index in (("witness", 0), ("mailbox", 1), ("watcher", 2), ("registrar", 3), ("observer", 4)):
        schemas = no.packaged_schemas(spec, role)
        assert schemas.ready.schema == spec["item_schema"]["anyOf"][index]
        assert schemas.stopped.schema == spec["result_schema"]["anyOf"][index]
    assert no.packaged_schemas(spec).ready.schema["$id"] == "urn:keri:kli:node-ready:1"     # default witness


def test_the_v2_documents_are_the_frozen_transform_of_v1():
    for stem in ("node-profile", "node-ready", "node-run-result"):
        v1 = json.loads(_packaged(f"{stem}-v1.schema.json"))
        v2 = _packaged(f"{stem}-v2.schema.json")
        v1["$id"], v1["title"] = f"urn:keri:kli:{stem}:2", f"Standalone mailbox {stem} v2"
        v1["properties"]["schema_version"], v1["properties"]["role"] = {"const": "2"}, {"const": "mailbox"}
        if stem == "node-profile":
            v1["properties"]["tcp_port"] = {"type": "null"}
        if stem == "node-ready":
            v1["properties"]["ports"]["properties"]["tcp"] = {"type": "null"}
        assert v2 == (json.dumps(v1, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def test_the_v3_documents_are_the_frozen_transform_of_v1_at_the_frozen_bytes_and_digests():
    for stem in ("node-profile", "node-ready", "node-run-result"):
        v1 = json.loads(_packaged(f"{stem}-v1.schema.json"))
        v3 = _packaged(f"{stem}-v3.schema.json")
        v1["$id"], v1["title"] = f"urn:keri:kli:{stem}:3", f"Standalone watcher {stem} v3"
        v1["properties"]["schema_version"], v1["properties"]["role"] = {"const": "3"}, {"const": "watcher"}
        if stem == "node-profile":
            v1["properties"]["tcp_port"] = {"type": "null"}
        if stem == "node-ready":
            v1["properties"]["ports"]["properties"]["tcp"] = {"type": "null"}
        assert v3 == (json.dumps(v1, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        assert (len(v3), hashlib.sha256(v3).hexdigest()) == FROZEN_V3[f"{stem}-v3.schema.json"]


def test_the_v4_documents_are_the_packet_transform_of_v3_at_the_frozen_bytes_and_digests():
    """The executable definition of P8-CHO section N, run on the packaged v3
    resources, reproduces the packaged v4 bytes exactly."""
    for stem in ("node-profile", "node-ready", "node-run-result"):
        doc = json.loads(_packaged(f"{stem}-v3.schema.json"))
        doc["$id"] = f"urn:keri:kli:{stem}:4"
        doc["title"] = f"Standalone registrar {stem} v4"
        p = doc["properties"]
        p["role"] = {"const": "registrar"}
        p["schema_version"] = {"const": "4"}
        if stem == "node-ready":
            p["oobis"] = dict(type="array", minItems=0, maxItems=0)
        raw = (json.dumps(doc, sort_keys=True, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode("utf-8")
        assert _packaged(f"{stem}-v4.schema.json") == raw
        assert (len(raw), hashlib.sha256(raw).hexdigest()) == FROZEN_V4[f"{stem}-v4.schema.json"]


def test_the_v5_documents_are_the_packet_transform_of_v3_at_the_frozen_bytes_and_digests():
    """The same executable definition, for (5, "observer"), reproduces the
    packaged v5 bytes exactly; the v1-v4 bytes stay as frozen."""
    for stem in ("node-profile", "node-ready", "node-run-result"):
        doc = json.loads(_packaged(f"{stem}-v3.schema.json"))
        doc["$id"] = f"urn:keri:kli:{stem}:5"
        doc["title"] = f"Standalone observer {stem} v5"
        p = doc["properties"]
        p["role"] = {"const": "observer"}
        p["schema_version"] = {"const": "5"}
        if stem == "node-ready":
            p["oobis"] = dict(type="array", minItems=0, maxItems=0)
        raw = (json.dumps(doc, sort_keys=True, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode("utf-8")
        assert _packaged(f"{stem}-v5.schema.json") == raw
        assert (len(raw), hashlib.sha256(raw).hexdigest()) == FROZEN_V5[f"{stem}-v5.schema.json"]
        assert raw != _packaged(f"{stem}-v4.schema.json")
    for name, (size, digest) in {**FROZEN_V2, **FROZEN_V3, **FROZEN_V4}.items():
        data = _packaged(name)
        assert (len(data), hashlib.sha256(data).hexdigest()) == (size, digest)


ALL_NAMES = [name for alternatives in no.SCHEMAS.values() for name, _, _ in alternatives]


@pytest.mark.parametrize("role", ALL_ROLES)
@pytest.mark.parametrize("target", ALL_NAMES)
@pytest.mark.parametrize("damage", ["missing", "altered", "not-json", "wrong-id"])
def test_a_missing_or_corrupt_packaged_schema_fails_closed_as_internal(monkeypatch, damage, target, role):
    """Any alternative of either kind fails the leaf closed, whichever
    role was admitted: all are verified before any result is checked."""
    spec = catalog.describe(no.RUN_PATH)
    good = _packaged(target)
    version = target[-13]
    data = {"missing": None, "altered": good.replace(b"65535", b"65534").replace(b"duration-expired", b"x"),
            "not-json": b"{", "wrong-id": good.replace(f":{version}\"".encode(), b":9\"")}[damage]
    assert data != good
    real = no.resources.files

    class Fake:
        def __init__(self, package):
            self.root = real(package)

        def joinpath(self, name):
            return self if name == target else self.root.joinpath(name)

        def read_bytes(self):
            if data is None:
                raise FileNotFoundError("absent")
            return data
    monkeypatch.setattr(no.resources, "files", Fake)
    expect(refusal(no.packaged_schemas, spec, role), "INTERNAL_ERROR", Category.INTERNAL)
    if "ready" in target:
        expect(refusal(no.result_validator, catalog.describe(no.START_PATH), role), "INTERNAL_ERROR",
               Category.INTERNAL)


def _v(kind, index):
    return copy.deepcopy(no.embedded(kind)["anyOf"][index])


def _decoy(kind, version, role):
    """A well-formed later-version document cut from v5 (a v6/v7 decoy)."""
    doc = _v(kind, 4)
    doc["$id"] = doc["$id"].rsplit(":", 1)[0] + f":{version}"
    doc["properties"]["schema_version"], doc["properties"]["role"] = {"const": str(version)}, {"const": role}
    return doc


@pytest.mark.parametrize("shape", [
    "drift-v1", "drift-v2", "drift-v3", "drift-v4", "drift-v5", "drift-v4-oobis", "drift-v5-oobis", "drift-v5-role",
    "duplicate-v1", "duplicate-v3", "duplicate-v4", "duplicate-v5", "swapped-12", "swapped-23", "swapped-13",
    "swapped-34", "swapped-45", "swapped-35", "swapped-15", "reversed", "extra", "v1-only", "v3-only", "v4-only",
    "v5-only", "m1-pair", "w1-triple", "n4-quad", "missing-v2", "missing-v3", "missing-v4", "bare-v1", "bare-v3",
    "bare-v4", "bare-v5", "substituted", "substituted-v4", "substituted-v5", "decoy-v6-appended", "decoy-v6-for-v5",
    "decoy-v7-appended", "decoy-v6-backer", "wrapper-key", "oneOf", "allOf", "tuple"])
@pytest.mark.parametrize("role", ALL_ROLES)
def test_a_descriptor_whose_embedded_alternatives_drifted_fails_closed(shape, role):
    """Exactly the ordered {"anyOf": [v1, v2, v3, v4, v5]}: no duplicate,
    swapped, extra, missing, substituted or later-version decoy branch (the
    M1 pair, W1 triple and N4 quadruple included), no other combinator, no
    extra wrapper key, even where a sample instance would still validate."""
    v1, v2, v3, v4, v5 = (_v("ready", i) for i in range(5))
    drift1, drift2, drift3, drift4, drift5, drift4o, drift5o, drift5r = (_v("ready", i)
                                                                         for i in (0, 1, 2, 3, 4, 3, 4, 4))
    drift1["properties"]["pid"]["minimum"] = 0
    drift2["properties"]["ports"]["properties"]["tcp"] = {"type": ["null", "integer"]}
    drift3["properties"]["role"] = {"const": "mailbox"}
    drift4["properties"]["ports"]["properties"]["tcp"] = {"$ref": "#/$defs/port"}
    drift5["properties"]["ports"]["properties"]["tcp"] = {"$ref": "#/$defs/port"}
    drift4o["properties"]["oobis"]["maxItems"] = 1
    drift5o["properties"]["oobis"]["maxItems"] = 1
    drift5r["properties"]["role"] = {"const": "registrar"}
    other = _v("stopped", 2)
    bad = {"drift-v1": {"anyOf": [drift1, v2, v3, v4, v5]}, "drift-v2": {"anyOf": [v1, drift2, v3, v4, v5]},
           "drift-v3": {"anyOf": [v1, v2, drift3, v4, v5]}, "drift-v4": {"anyOf": [v1, v2, v3, drift4, v5]},
           "drift-v5": {"anyOf": [v1, v2, v3, v4, drift5]}, "drift-v4-oobis": {"anyOf": [v1, v2, v3, drift4o, v5]},
           "drift-v5-oobis": {"anyOf": [v1, v2, v3, v4, drift5o]},
           "drift-v5-role": {"anyOf": [v1, v2, v3, v4, drift5r]},
           "duplicate-v1": {"anyOf": [v1, v1, v3, v4, v5]}, "duplicate-v3": {"anyOf": [v1, v3, v3, v4, v5]},
           "duplicate-v4": {"anyOf": [v1, v2, v3, v4, v4]}, "duplicate-v5": {"anyOf": [v1, v2, v3, v5, v5]},
           "swapped-12": {"anyOf": [v2, v1, v3, v4, v5]}, "swapped-23": {"anyOf": [v1, v3, v2, v4, v5]},
           "swapped-13": {"anyOf": [v3, v2, v1, v4, v5]}, "swapped-34": {"anyOf": [v1, v2, v4, v3, v5]},
           "swapped-45": {"anyOf": [v1, v2, v3, v5, v4]}, "swapped-35": {"anyOf": [v1, v2, v5, v4, v3]},
           "swapped-15": {"anyOf": [v5, v2, v3, v4, v1]}, "reversed": {"anyOf": [v5, v4, v3, v2, v1]},
           "extra": {"anyOf": [v1, v2, v3, v4, v5, v5]},
           "v1-only": {"anyOf": [v1]}, "v3-only": {"anyOf": [v3]}, "v4-only": {"anyOf": [v4]},
           "v5-only": {"anyOf": [v5]}, "m1-pair": {"anyOf": [v1, v2]}, "w1-triple": {"anyOf": [v1, v2, v3]},
           "n4-quad": {"anyOf": [v1, v2, v3, v4]}, "missing-v2": {"anyOf": [v1, v3, v4, v5]},
           "missing-v3": {"anyOf": [v1, v2, v4, v5]}, "missing-v4": {"anyOf": [v1, v2, v3, v5]},
           "bare-v1": v1, "bare-v3": v3, "bare-v4": v4, "bare-v5": v5,
           "substituted": {"anyOf": [v1, v2, other, v4, v5]}, "substituted-v4": {"anyOf": [v1, v2, v3, other, v5]},
           "substituted-v5": {"anyOf": [v1, v2, v3, v4, other]},
           "decoy-v6-appended": {"anyOf": [v1, v2, v3, v4, v5, _decoy("ready", 6, "observer")]},
           "decoy-v6-for-v5": {"anyOf": [v1, v2, v3, v4, _decoy("ready", 6, "observer")]},
           "decoy-v7-appended": {"anyOf": [v1, v2, v3, v4, v5, _decoy("ready", 7, "observer")]},
           "decoy-v6-backer": {"anyOf": [v1, v2, v3, v4, v5, _decoy("ready", 6, "backer")]},
           "wrapper-key": {"anyOf": [v1, v2, v3, v4, v5], "$id": "urn:keri:kli:node-ready:any"},
           "oneOf": {"oneOf": [v1, v2, v3, v4, v5]}, "allOf": {"allOf": [v1, v2, v3, v4, v5]},
           "tuple": {"anyOf": (v1, v2, v3, v4, v5)}}[shape]
    spec = catalog.describe(no.RUN_PATH)
    spec["item_schema"] = bad
    expect(refusal(no.packaged_schemas, spec, role), "INTERNAL_ERROR", Category.INTERNAL)
    start = catalog.describe(no.START_PATH)
    start["result_schema"] = bad
    expect(refusal(no.result_validator, start, role), "INTERNAL_ERROR", Category.INTERNAL)
    spec = catalog.describe(no.RUN_PATH)
    spec["result_schema"] = {"anyOf": [_v("stopped", i) for i in (0, 1, 2, 4, 3)]}
    expect(refusal(no.packaged_schemas, spec, role), "INTERNAL_ERROR", Category.INTERNAL)
    spec["result_schema"] = {"anyOf": [_v("stopped", i) for i in range(4)]}
    expect(refusal(no.packaged_schemas, spec, role), "INTERNAL_ERROR", Category.INTERNAL)
    spec["result_schema"] = {"anyOf": [*(_v("stopped", i) for i in range(5)), _decoy("stopped", 6, "observer")]}
    expect(refusal(no.packaged_schemas, spec, role), "INTERNAL_ERROR", Category.INTERNAL)


@pytest.mark.parametrize("role", [None, "", "Mailbox", "Watcher", "Registrar", "registrar ", "Observer", "observer ",
                                  "backer", "registry", "nosuch"])
def test_an_unadmitted_role_selects_no_branch(role):
    if role is None:
        expect(refusal(no.packaged_schemas, catalog.describe(no.RUN_PATH), role), "INTERNAL_ERROR",
               Category.INTERNAL)
        return
    expect(refusal(no.packaged_schemas, catalog.describe(no.RUN_PATH), role), "INTERNAL_ERROR", Category.INTERNAL)
    expect(refusal(no.result_validator, catalog.describe(no.START_PATH), role), "INTERNAL_ERROR", Category.INTERNAL)


def test_status_and_stop_result_validators_take_no_role():
    for path in no.CONTROL_PATHS:
        assert no.result_validator(catalog.describe(path)).schema == no.CONTROL_RESULTS[path]
        for role in ("mailbox", "watcher", "registrar", "observer"):
            expect(refusal(no.result_validator, catalog.describe(path), role), "INTERNAL_ERROR", Category.INTERNAL)


@pytest.mark.parametrize("role", ALL_ROLES)
def test_validators_resolve_only_their_own_defs(role):
    schemas = no.packaged_schemas(catalog.describe(no.RUN_PATH), role)
    good = READY[role]()
    assert schemas.ready.is_valid(good)
    assert not any(schemas.ready.is_valid(READY[other]()) for other in READY if other != role)
    assert not schemas.ready.is_valid({**good, "ports": {**good["ports"], "http": 0}})
    assert schemas.ready.is_valid({**good, "ports": {**good["ports"], "http": 65535}})
    # each branch resolves "#/$defs/port" under its own $id, offline, and only those five documents exist
    registry = schemas.ready._registry
    assert sorted(registry) == ["urn:keri:kli:node-ready:1", "urn:keri:kli:node-ready:2",
                                "urn:keri:kli:node-ready:3", "urn:keri:kli:node-ready:4",
                                "urn:keri:kli:node-ready:5"]
    with pytest.raises(Exception):
        type(schemas.ready)({"$ref": "https://example.invalid/x"}, registry=registry).is_valid({})
    with pytest.raises(Exception):
        type(schemas.ready)({"$ref": "urn:keri:kli:node-profile:2"}, registry=registry).is_valid({})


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

    def spy(argv, *, environ, role="<missing>"):
        calls.append((argv, dict(environ), role))
        return real(argv, environ=environ, role=role)
    monkeypatch.setattr(node_addressing, "resolve_address", spy)
    req = admit("--expected-aid", AID, "--yes", "--alias", "east", "--http", "7001", "--no-tcp",
                env={"KLI_HEAD_DIR": "/srv/nodes/east"})
    address = no.resolve_address(req)
    assert isinstance(address, NodeAddress)
    assert (address.head_dir, address.name, address.base, address.alias, address.http_port, address.tcp_port) == \
        ("/srv/nodes/east", "witness", "", "east", 7001, None)
    assert calls == [(("--alias", "east", "--http", "7001", "--no-tcp"), {"KLI_HEAD_DIR": "/srv/nodes/east"},
                      "witness")]
    calls.clear()
    address = no.resolve_address(admit(*MBX_ARGS, env={"KLI_HEAD_DIR": "/srv/other"}))
    assert (address.head_dir, address.name, address.base, address.alias, address.http_port, address.tcp_port) == \
        ("/srv/nodes/post", "post", "east", "box", 5641, None)
    assert calls == [(MBX_ADDRESS, {"KLI_HEAD_DIR": "/srv/other"}, "mailbox")]


@pytest.mark.parametrize("role", EXPLICIT)
@pytest.mark.parametrize("missing", ["--head-dir", "--name", "--base", "--alias", "--http", "--no-tcp"])
def test_an_explicit_role_address_without_a_profile_needs_every_field_explicitly(missing, role):
    address = list(MBX_ADDRESS)
    i = address.index(missing)
    del address[i:i + (1 if missing == "--no-tcp" else 2)]
    args = ("--role", role, *address, "--expected-aid", AID, "--yes", "--passcode-fd", "9")
    env = {"KLI_HEAD_DIR": "/srv/nodes/post"}                 # the environment head does not stand in
    error = refusal(no.resolve_address, admit(*args, env=env))
    assert (error.code, error.exit_code) == ("INVALID_ARGUMENT", 2)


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


def ready2(aid=AID, http=5641, pid=None, gen=GEN):
    """The F0 v2 ready template with this test's values."""
    return {"schema_version": "2", "kind": "keri.node.ready", "role": "mailbox",
            "pid": os.getpid() if pid is None else pid, "generation": gen, "aid": aid,
            "ports": {"http": http, "tcp": None}, "oobis": [f"http://127.0.0.1:{http}/oobi/{aid}/controller"]}


def stopped2(aid=AID, gen=GEN):
    return {"schema_version": "2", "kind": "keri.node.stopped", "role": "mailbox", "generation": gen, "aid": aid,
            "reason": "duration-expired"}


def ready3(aid=AID, http=5641, pid=None, gen=GEN):
    """The W1 N frozen v3 ready example with this test's values."""
    return {"schema_version": "3", "kind": "keri.node.ready", "role": "watcher",
            "pid": os.getpid() if pid is None else pid, "generation": gen, "aid": aid,
            "ports": {"http": http, "tcp": None}, "oobis": [f"http://127.0.0.1:{http}/oobi/{aid}/controller"]}


def stopped3(aid=AID, gen=GEN):
    return {"schema_version": "3", "kind": "keri.node.stopped", "role": "watcher", "generation": gen, "aid": aid,
            "reason": "duration-expired"}


def ready4(aid=AID, http=5641, pid=None, gen=GEN):
    """A P8-CHO N v4 registrar ready report: TCP null and no OOBI at all."""
    return {"schema_version": "4", "kind": "keri.node.ready", "role": "registrar",
            "pid": os.getpid() if pid is None else pid, "generation": gen, "aid": aid,
            "ports": {"http": http, "tcp": None}, "oobis": []}


def stopped4(aid=AID, gen=GEN):
    return {"schema_version": "4", "kind": "keri.node.stopped", "role": "registrar", "generation": gen, "aid": aid,
            "reason": "duration-expired"}


def ready5(aid=AID, http=5641, pid=None, gen=GEN):
    """A P8-CHO N5 v5 observer ready report: TCP null and no OOBI at all."""
    return {"schema_version": "5", "kind": "keri.node.ready", "role": "observer",
            "pid": os.getpid() if pid is None else pid, "generation": gen, "aid": aid,
            "ports": {"http": http, "tcp": None}, "oobis": []}


def stopped5(aid=AID, gen=GEN):
    return {"schema_version": "5", "kind": "keri.node.stopped", "role": "observer", "generation": gen, "aid": aid,
            "reason": "duration-expired"}


READY = {"witness": ready, "mailbox": ready2, "watcher": ready3, "registrar": ready4, "observer": ready5}
STOPPED = {"witness": stopped, "mailbox": stopped2, "watcher": stopped3, "registrar": stopped4,
           "observer": stopped5}
CONTROLLER = f"http://127.0.0.1:5641/oobi/{AID}/controller"


def sink_for(mode, stdout=None, *args, role="witness"):
    if role in EXPLICIT:
        req = admit(*explicit_args(role), *args)
        address = SimpleNamespace(http_port=5641, tcp_port=None)
    else:
        req = admit(*BASE_ARGS, *args)
        address = SimpleNamespace(http_port=5631, tcp_port=5632)
    out, err = stdout or Stream(), Stream()
    renderer = Renderer(mode, "kli node run", stdout=out, stderr=err)
    schemas = no.packaged_schemas(catalog.describe(no.RUN_PATH), req.role)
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


# ---------------------------------------------------------------------------
# M1 N, W1 N and P8-CHO N4/N5: mailbox, watcher, registrar and observer results, exact
# native types, the admitted branch only
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("role", EXPLICIT)
@pytest.mark.parametrize("mode", [OutputMode.NDJSON, OutputMode.JSON, OutputMode.HUMAN])
def test_an_explicit_role_run_publishes_its_ready_item_then_its_stopped_result(monkeypatch, mode, role):
    monkeypatch.setattr("keri.cli.common.outputting._silence_stdout_fd", lambda: None)
    sink, renderer, out, err, req, schemas = sink_for(mode, role=role)
    sink(READY[role]())
    assert dict(sink.published) == READY[role]()
    code = _render(sink, renderer, req, schemas, ServiceOutcome(value=MappingProxyType(STOPPED[role]()),
                                                                failure=None, observation=_obs()))
    assert code == 0 and err.text() == ""
    if mode == OutputMode.HUMAN:
        first, last = out.text().splitlines()
        assert first.startswith(f"{role} ready: aid " + AID + " http 5641 tcp disabled oobi ")
        assert (first == f"{role} ready: aid {AID} http 5641 tcp disabled oobi none generation {GEN}"
                if role in NO_OOBI else f" oobi {CONTROLLER} " in first)
        assert last == f"{role} stopped: duration expired, generation " + GEN
    else:
        records = [json.loads(line) for line in out.text().splitlines()]
        if mode == OutputMode.NDJSON:
            assert [r["meta"]["record_type"] for r in records] == ["item", "result"]
            assert records[0]["data"] == READY[role]()
        assert records[-1]["data"] == STOPPED[role]() and records[-1]["meta"]["exit_code"] == 0


def _exact_type_variants(good):
    pid = good["pid"]
    return [{**good, "pid": float(pid)}, {**good, "pid": True if pid == 1 else str(pid)},
            {**good, "ports": {**good["ports"], "http": float(good["ports"]["http"])}},
            {**good, "ports": {**good["ports"], "http": True}},
            {**good, "ports": {**good["ports"], "tcp": False}}, {**good, "ports": {**good["ports"], "tcp": 0.0}}]


@pytest.mark.parametrize("role", ALL_ROLES)
def test_ready_values_must_have_exact_native_json_types(role):
    good = READY[role]()
    sink, *_ = sink_for(OutputMode.JSON, role=role)
    variants = _exact_type_variants(good)
    assert sink._validator.is_valid(variants[0]) and variants[0] == good    # schema and == alone would pass it
    for bad in variants:
        sink, renderer, out, *_ = sink_for(OutputMode.NDJSON, role=role)
        with pytest.raises(KliError) as info:
            sink(bad)
        assert info.value.exit_code == 1 and out.text() == "" and sink.published is None


def _explicit_bad(role):
    good = READY[role]
    other = {"mailbox": ready3, "watcher": ready2, "registrar": ready3, "observer": ready4}[role]
    version = good()["schema_version"]
    if role in NO_OOBI:           # a registrar or observer publishes no OOBI: any OOBI at all is refused
        oobis = [[CONTROLLER], [CONTROLLER, CONTROLLER]]
    else:
        oobis = [[], [CONTROLLER, CONTROLLER]]
    return [ready(http=5641, tcp=None), other(), {**good(), "role": "witness"},
            {**good(), "role": {"mailbox": "watcher", "watcher": "registrar", "registrar": "observer",
                                "observer": "registrar"}[role]},
            {**good(), "schema_version": "1"}, {**other(), "role": role},
            {**good(), "schema_version": {"2": "3", "3": "4", "4": "5", "5": "4"}[version]},
            {**good(), "ports": {"http": 5641, "tcp": 5642}},
            {**good(), "ports": {"http": 5641}}, good(aid="Bother"), good(http=5640),
            good(pid=1), {**good(), "oobis": oobis[0]},
            {**good(), "oobis": oobis[1]},
            {**good(), "oobis": ["http://127.0.0.1:5641/oobi/Bother/controller"]},
            {**good(), "oobis": ["http://localhost:5641/oobi/" + AID + "/controller"]},
            {**good(), "generation": GEN.upper()}, {**good(), "extra": 1}]


@pytest.mark.parametrize("role", EXPLICIT)
@pytest.mark.parametrize("index", range(18))
def test_an_explicit_role_sink_refuses_other_branches_tcp_and_anything_else_inconsistent(role, index):
    bad = _explicit_bad(role)
    assert len(bad) == 18
    sink, renderer, out, err, _, _ = sink_for(OutputMode.NDJSON, role=role)
    with pytest.raises(KliError) as info:
        sink(bad[index])
    assert info.value.exit_code == 1 and out.text() == "" and sink.published is None


def test_a_witness_sink_refuses_the_v2_mailbox_v3_watcher_v4_registrar_and_v5_observer_shapes():
    for bad in (ready2(http=5631), {**ready2(http=5631), "ports": {"http": 5631, "tcp": 5632}},
                ready3(http=5631), {**ready3(http=5631), "ports": {"http": 5631, "tcp": 5632}},
                ready4(http=5631), {**ready4(http=5631), "ports": {"http": 5631, "tcp": 5632}},
                {**ready4(http=5631), "role": "witness", "schema_version": "1"},
                ready5(http=5631), {**ready5(http=5631), "ports": {"http": 5631, "tcp": 5632}},
                {**ready5(http=5631), "role": "witness", "schema_version": "1"}):
        sink, renderer, out, *_ = sink_for(OutputMode.NDJSON)
        with pytest.raises(KliError):
            sink(bad)
        assert out.text() == "" and sink.published is None


@pytest.mark.parametrize("role,value", [
    ("mailbox", stopped()), ("mailbox", {**stopped2(), "role": "witness"}), ("mailbox", stopped2(gen="f" * 32)),
    ("mailbox", stopped2(aid="Bother")), ("mailbox", {**stopped2(), "schema_version": "1"}),
    ("mailbox", {**stopped2(), "reason": "signal"}), ("witness", stopped2()),
    ("witness", {**stopped(), "role": "mailbox"}), ("mailbox", stopped3()), ("watcher", stopped2()),
    ("watcher", stopped()), ("witness", stopped3()), ("watcher", {**stopped3(), "role": "mailbox"}),
    ("watcher", {**stopped3(), "schema_version": "2"}), ("watcher", stopped3(gen="f" * 32)),
    ("watcher", stopped3(aid="Bother")), ("watcher", {**stopped3(), "reason": "signal"}),
    ("watcher", {**stopped2(), "role": "watcher"}), ("registrar", stopped3()), ("registrar", stopped()),
    ("watcher", stopped4()), ("witness", stopped4()), ("registrar", {**stopped4(), "role": "watcher"}),
    ("registrar", {**stopped4(), "schema_version": "3"}), ("registrar", stopped4(gen="f" * 32)),
    ("registrar", stopped4(aid="Bother")), ("registrar", {**stopped4(), "reason": "signal"}),
    ("registrar", {**stopped3(), "role": "registrar"}), ("registrar", {**stopped4(), "extra": 1}),
    ("observer", stopped4()), ("observer", stopped()), ("registrar", stopped5()), ("witness", stopped5()),
    ("observer", {**stopped5(), "role": "registrar"}), ("observer", {**stopped5(), "schema_version": "4"}),
    ("observer", stopped5(gen="f" * 32)), ("observer", stopped5(aid="Bother")),
    ("observer", {**stopped5(), "reason": "signal"}), ("observer", {**stopped4(), "role": "observer"}),
    ("observer", {**stopped5(), "extra": 1}), ("observer", {**stopped5(), "schema_version": "6"})])
def test_a_stopped_result_of_the_other_branch_or_inconsistent_is_internal(role, value):
    sink, renderer, out, err, req, schemas = sink_for(OutputMode.JSON, role=role)
    sink(READY[role]())
    code = _render(sink, renderer, req, schemas, ServiceOutcome(value=value, failure=None, observation=_obs()))
    rec = json.loads(out.text())
    assert code == 1 and rec["data"] is None and rec["error"]["code"] == "INTERNAL_ERROR"


def test_stopped_values_must_have_exact_native_json_types():
    for role, make in STOPPED.items():
        good = make()
        for bad in ({**good, "generation": list(GEN)}, {**good, "aid": [AID]},
                    {**good, "reason": ["duration-expired"]}):
            sink, renderer, out, err, req, schemas = sink_for(OutputMode.JSON, role=role)
            sink(READY[role]())
            code = _render(sink, renderer, req, schemas, ServiceOutcome(value=bad, failure=None,
                                                                        observation=_obs()))
            assert code == 1 and json.loads(out.text())["error"]["code"] == "INTERNAL_ERROR"


def test_same_compares_exact_native_types_at_every_level():
    assert no.same({"a": [1, None, "x"]}, {"a": [1, None, "x"]})
    for value, expected in ((1.0, 1), (True, 1), (1, True), (0, None), ([1], (1,)), ({"a": 1}, {"a": 1, "b": 2}),
                            ({"a": 1.0}, {"a": 1}), ([1, 2], [1]), ("1", 1)):
        assert not no.same(value, expected), (value, expected)


def _started(role, data, *, pid=None):
    req = admit(*(explicit_args(role) if role in EXPLICIT else BASE_ARGS), leaf="start")
    address = SimpleNamespace(http_port=5641, tcp_port=None) if role in EXPLICIT else \
        SimpleNamespace(http_port=5631, tcp_port=5632)
    out, err = Stream(), Stream()
    renderer = Renderer(OutputMode.JSON, "kli node start", stdout=out, stderr=err)
    validator = no.result_validator(catalog.describe(no.START_PATH), req.role)
    code = no.render_result(renderer, ServiceOutcome(value=data, failure=None, observation=_obs()),
                            path=no.START_PATH, validator=validator, check=no.started_check(req, address),
                            public_flags=catalog.public_flags(no.START_PATH), public_names=catalog.public_paths())
    return code, json.loads(out.text())


def test_start_success_is_the_committed_ready_report_of_the_admitted_branch():
    child = os.getpid() + 1
    code, rec = _started("mailbox", ready2(pid=child))
    assert code == 0 and rec["data"] == ready2(pid=child)
    code, rec = _started("witness", ready(pid=child))
    assert code == 0 and rec["data"] == ready(pid=child)
    code, rec = _started("watcher", ready3(pid=child))
    assert code == 0 and rec["data"] == ready3(pid=child)
    code, rec = _started("registrar", ready4(pid=child))
    assert code == 0 and rec["data"] == ready4(pid=child)
    code, rec = _started("observer", ready5(pid=child))
    assert code == 0 and rec["data"] == ready5(pid=child)


@pytest.mark.parametrize("role,bad", [
    ("mailbox", "own-pid"), ("mailbox", "v1"), ("mailbox", "tcp"), ("mailbox", "float-pid"), ("mailbox", "aid"),
    ("mailbox", "http"), ("mailbox", "oobi"), ("witness", "v2"), ("witness", "float-pid"), ("witness", "own-pid"),
    ("mailbox", "v3"), ("witness", "v3"), ("watcher", "v2"), ("watcher", "v1"), ("watcher", "own-pid"),
    ("watcher", "tcp"), ("watcher", "float-pid"), ("watcher", "aid"), ("watcher", "http"), ("watcher", "oobi"),
    ("watcher", "v4"), ("mailbox", "v4"), ("witness", "v4"), ("registrar", "v3"), ("registrar", "v2"),
    ("registrar", "v1"), ("registrar", "own-pid"), ("registrar", "tcp"), ("registrar", "float-pid"),
    ("registrar", "aid"), ("registrar", "http"), ("registrar", "oobi"), ("registrar", "controller-oobi"),
    ("registrar", "v5"), ("watcher", "v5"), ("witness", "v5"), ("observer", "v4"), ("observer", "v3"),
    ("observer", "v1"), ("observer", "own-pid"), ("observer", "tcp"), ("observer", "float-pid"),
    ("observer", "aid"), ("observer", "http"), ("observer", "oobi"), ("observer", "controller-oobi")])
def test_start_success_of_the_wrong_branch_or_identity_is_internal(role, bad):
    child = os.getpid() + 1
    make = READY[role]
    good = make(pid=child)
    http = 5641 if role in EXPLICIT else 5631
    data = {"own-pid": {**good, "pid": os.getpid()}, "v1": ready(http=5641, tcp=None, pid=child),
            "tcp": {**good, "ports": {"http": 5641, "tcp": 5642}}, "float-pid": {**good, "pid": float(child)},
            "aid": make(aid="Bother", pid=child), "http": make(http=5640, pid=child),
            "oobi": {**good, "oobis": ["http://127.0.0.1:5641/oobi/Bother/controller"]},
            "v2": ready2(http=http, pid=child), "v3": ready3(http=http, pid=child),
            "v4": ready4(http=http, pid=child), "v5": ready5(http=http, pid=child),
            "controller-oobi": {**good, "oobis": [CONTROLLER]}}[bad]
    code, rec = _started(role, data)
    assert code == 1 and rec["data"] is None and rec["error"]["code"] == "INTERNAL_ERROR"


# W-104/Q1 erratum (board #4841), extended for W1 N by board #4928 and by
# P8-CHO N4/N5: the three embeddings are the ordered {"anyOf": [v1, v2, v3, v4, v5]}. The whole embedded
# schema, not only the admitted branch, must validate every role's instances
# offline without a referencing error, and the required, distinct
# schema_version and role consts must keep the branches exclusive.
_WHOLE = [("run-item", no.RUN_PATH, "item_schema", "ready"), ("run-result", no.RUN_PATH, "result_schema", "stopped"),
          ("start-result", no.START_PATH, "result_schema", "ready")]


def _whole_validators(path, key):
    from jsonschema import Draft202012Validator
    from referencing import Registry
    from referencing.jsonschema import DRAFT202012
    whole = catalog.describe(path)[key]
    assert list(whole) == ["anyOf"] and len(whole["anyOf"]) == 5
    Draft202012Validator.check_schema(whole)
    explicit = Registry().with_resources([(d["$id"], DRAFT202012.create_resource(d)) for d in whole["anyOf"]])
    return whole, [Draft202012Validator(whole, registry=Registry()), Draft202012Validator(whole, registry=explicit)]


def _instances(kind):
    if kind == "ready":
        good = {"v1": ready(), "v1-witness-without-tcp": {**ready(), "ports": {"http": 5631, "tcp": None}},
                "v2": ready2(), "v3": ready3(), "v4": ready4(), "v5": ready5()}
        bad = {"v1-as-mailbox": {**ready(), "role": "mailbox"}, "v2-as-witness": {**ready2(), "role": "witness"},
               "v2-with-version-1": {**ready2(), "schema_version": "1"},
               "v1-with-version-2": {**ready(), "schema_version": "2"},
               "v2-with-tcp": {**ready2(), "ports": {"http": 5641, "tcp": 5642}},
               "v1-port-out-of-range": {**ready(), "ports": {"http": 70000, "tcp": 5632}},
               "v2-port-out-of-range": {**ready2(), "ports": {"http": 0, "tcp": None}},
               "v2-extra-key": {**ready2(), "extra": 1}, "v1-extra-key": {**ready(), "extra": 1},
               "other-kind": stopped2(), "v3-as-mailbox": {**ready3(), "role": "mailbox"},
               "v3-as-witness": {**ready3(), "role": "witness"}, "v2-as-watcher": {**ready2(), "role": "watcher"},
               "v1-as-watcher": {**ready(), "role": "watcher"}, "v3-with-version-2": {**ready3(), "schema_version": "2"},
               "v2-with-version-3": {**ready2(), "schema_version": "3"},
               "v3-with-tcp": {**ready3(), "ports": {"http": 5641, "tcp": 5642}},
               "v3-port-out-of-range": {**ready3(), "ports": {"http": 65536, "tcp": None}},
               "v3-extra-key": {**ready3(), "extra": 1}, "v3-other-kind": stopped3(),
               "v4-as-watcher": {**ready4(), "role": "watcher"}, "v3-as-registrar": {**ready3(), "role": "registrar"},
               "v4-with-version-3": {**ready4(), "schema_version": "3"},
               "v3-with-version-4": {**ready3(), "schema_version": "4"},
               "v4-with-tcp": {**ready4(), "ports": {"http": 5641, "tcp": 5642}},
               "v4-with-controller-oobi": {**ready4(), "oobis": [CONTROLLER]},
               "v4-with-empty-string-oobi": {**ready4(), "oobis": [""]},
               "v4-port-out-of-range": {**ready4(), "ports": {"http": 65536, "tcp": None}},
               "v4-extra-key": {**ready4(), "extra": 1}, "v4-other-kind": stopped4(),
               "v4-as-observer": {**ready4(), "role": "observer"}, "v5-as-registrar": {**ready5(), "role": "registrar"},
               "v5-with-version-4": {**ready5(), "schema_version": "4"},
               "v4-with-version-5": {**ready4(), "schema_version": "5"},
               "v5-with-tcp": {**ready5(), "ports": {"http": 5641, "tcp": 5642}},
               "v5-with-controller-oobi": {**ready5(), "oobis": [CONTROLLER]},
               "v5-with-empty-string-oobi": {**ready5(), "oobis": [""]},
               "v5-port-out-of-range": {**ready5(), "ports": {"http": 65536, "tcp": None}},
               "v5-extra-key": {**ready5(), "extra": 1}, "v5-other-kind": stopped5(),
               "v6-observer-decoy": {**ready5(), "schema_version": "6"},
               "v6-backer-decoy": {**ready5(), "role": "backer", "schema_version": "6"}}
    else:
        good = {"v1": stopped(), "v2": stopped2(), "v3": stopped3(), "v4": stopped4(), "v5": stopped5()}
        bad = {"v1-as-mailbox": {**stopped(), "role": "mailbox"}, "v2-as-witness": {**stopped2(), "role": "witness"},
               "v2-with-version-1": {**stopped2(), "schema_version": "1"},
               "v1-with-version-2": {**stopped(), "schema_version": "2"},
               "v2-unknown-reason": {**stopped2(), "reason": "bogus"}, "v1-extra-key": {**stopped(), "extra": 1},
               "v2-extra-key": {**stopped2(), "extra": 1}, "other-kind": ready2(),
               "v3-as-mailbox": {**stopped3(), "role": "mailbox"}, "v2-as-watcher": {**stopped2(), "role": "watcher"},
               "v3-with-version-1": {**stopped3(), "schema_version": "1"},
               "v3-unknown-reason": {**stopped3(), "reason": "bogus"}, "v3-extra-key": {**stopped3(), "extra": 1},
               "v3-other-kind": ready3(), "v4-as-watcher": {**stopped4(), "role": "watcher"},
               "v3-as-registrar": {**stopped3(), "role": "registrar"},
               "v4-with-version-3": {**stopped4(), "schema_version": "3"},
               "v4-unknown-reason": {**stopped4(), "reason": "bogus"}, "v4-extra-key": {**stopped4(), "extra": 1},
               "v4-other-kind": ready4(), "v4-as-observer": {**stopped4(), "role": "observer"},
               "v5-as-registrar": {**stopped5(), "role": "registrar"},
               "v5-with-version-4": {**stopped5(), "schema_version": "4"},
               "v5-unknown-reason": {**stopped5(), "reason": "bogus"}, "v5-extra-key": {**stopped5(), "extra": 1},
               "v5-other-kind": ready5(), "v6-observer-decoy": {**stopped5(), "schema_version": "6"},
               "v6-backer-decoy": {**stopped5(), "role": "backer", "schema_version": "6"}}
    return good, bad


@pytest.mark.parametrize("label, path, key, kind", _WHOLE)
def test_the_whole_embedded_any_of_validates_every_branch_offline_and_exclusively(label, path, key, kind):
    whole, validators = _whole_validators(path, key)
    good, bad = _instances(kind)
    branches = {role: (no.packaged_schemas(catalog.describe(path), role).ready if key == "item_schema"
                       else no.packaged_schemas(catalog.describe(path), role).stopped) if path == no.RUN_PATH
                else no.result_validator(catalog.describe(path), role) for role in no.BRANCH_ROLES}
    for validator in validators:
        for name, instance in good.items():
            assert validator.is_valid(instance), (label, name)
            assert list(validator.iter_errors(instance)) == [], (label, name)
        for name, instance in bad.items():
            assert not validator.is_valid(instance), (label, name)
            assert list(validator.iter_errors(instance)), (label, name)
    # exclusivity: each valid instance matches exactly the branch of its role
    for name, instance in good.items():
        assert [role for role, v in branches.items() if v.is_valid(instance)] == [instance["role"]], (label, name)
    assert [b["$id"] for b in whole["anyOf"]] == [d["$id"] for d in no.embedded(kind)["anyOf"]]
    # ordered: witness v1, mailbox v2, watcher v3, registrar v4, observer v5, matching BRANCH_ROLES
    assert [(b["properties"]["schema_version"].get("const"), b["properties"]["role"].get("const"))
            for b in whole["anyOf"]][1:] == [("2", "mailbox"), ("3", "watcher"), ("4", "registrar"),
                                             ("5", "observer")]
    assert [b["$id"].rsplit(":", 1)[1] for b in whole["anyOf"]] == ["1", "2", "3", "4", "5"]
