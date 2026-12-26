# -*- encoding: utf-8 -*-
"""
tests.cli.test_node_planning_contract module

W-75 · ADR-011 Step (b) Join (P6-ADR011-step-b.md at 697fa225): pure
composition of the private address parser (Part B, W-74
``keri.cli.common.node_addressing.resolve_address``) and the pure planner
(Part A, W-73 ``keri.cli.services.node_planning``). There is no production
glue: the composition below lives only in this test.

Every input is in memory. --node and KLI_NODE are always omitted, so no
profile or schema is read; paths are imaginary and never created, queried or
opened. Tripwires deny filesystem, environment, process, clock, random,
signal, lock, store, runtime and profile/schema entry points, and each is
shown to fire on a harmless synthetic call. Profile precedence and schema
resources are exercised in Part B's own tests only.
"""
import ast
import contextlib
import dataclasses
import fcntl
import importlib
import inspect
import json
import logging
import os
import pathlib
import posixpath
import random
import signal
import subprocess
import sys
import textwrap
import time
from types import MappingProxyType

import pytest

from keri.cli.common import catalog
from keri.cli.common import node_addressing as na
from keri.cli.common.errors import KliError
from keri.cli.services import node_planning as np_

FIELDS = ("head_dir", "name", "base", "alias", "http_port", "tcp_port")
ROOT = "/virtual/east"
DEFAULTS = dict(head_dir=ROOT, name="witness", base="", alias="east", http_port=5631, tcp_port=5632)
SENTINEL = "zzJoinSentinelW75"

# Public catalog revision at the common parent 14ab4735 (and at the W-74 and
# W-73 parents): Step (b) adds no command, flag, route or schema URN.
# P8-CHO C and B join (W-134): the registrar and observer roles and their two revise leaves; the
# W-133 reviewed digest at 6c34e6ef (tests/cli/common/test_node_addressing.py), was the P8-P Wave 3
# W-129 digest 800c165d (the five custody leaves; W-128 at cab2c0ad), and before it the W1 join W-119
# 0840c7db digest ac09b47b
PARENT_CATALOG_REVISION = "65eac37058818b4297ca554c56ecdeccb8d08565cbfd8faabf7a882977eebfaa"   # P8-O and N5 join (W-140), was 1a771738
# reviewed digest (tests/cli/common/test_node_addressing.py), was the M1 join W-104 f28b36e4 digest 4910cb62,
# and before it the Wave D Join W-91 e9567bb2 digest 0b0e34a8
NODE_LEAVES = {("node", "run"), ("node", "start"), ("node", "status"), ("node", "stop")}   # Wave D Join (W-92)
CUSTODY_LEAVES = {("node", "init"), ("node", "provision"), ("node", "client", "provision"),   # P8-P Wave 3 (W-129)
                  ("node", "mailbox", "revise"), ("node", "mailbox", "deny"),
                  ("node", "registrar", "revise"), ("node", "observer", "revise")}       # P8-CHO join (W-134)


# ---------------------------------------------------------------------------
# The composition under test, with stage spies
# ---------------------------------------------------------------------------

def compose(argv, environ=None, stages=None):
    """B → A: resolve the six fields, build the address, plan it."""
    stages = [] if stages is None else stages
    stages.append("resolve")
    fields = na.resolve_address(tuple(argv), environ={} if environ is None else environ)
    stages.append("address")
    address = np_.NodeAddress(**fields)
    stages.append("plan")
    return np_.plan(address)


def direct(**over):
    return np_.plan(np_.NodeAddress(**{**DEFAULTS, **over}))


# ---------------------------------------------------------------------------
# Tripwires (T4/T6): armed only inside deny(); each proven to fire
# ---------------------------------------------------------------------------

class Tripped(Exception):
    """A denied entry point was reached."""


_ARMED = [False]
_AUDIT_DENY = ("open", "os.", "fcntl.", "shutil.", "subprocess.", "socket.", "signal.", "import", "glob.",
               "tempfile.", "pathlib.", "ctypes.", "time.sleep", "sqlite3.", "urllib.", "http.")


def _audit(event, args):
    if _ARMED[0] and event.startswith(_AUDIT_DENY):
        raise Tripped(event)


sys.addaudithook(_audit)   # inert unless a deny() block is active


def _trip(name):
    def raiser(*a, **k):
        raise Tripped(name)
    return raiser


class _DeniedEnv(dict):
    def _no(self, *a, **k):
        raise Tripped("os.environ")
    __getitem__ = get = __contains__ = __iter__ = __len__ = keys = items = values = copy = _no


DENIED = [
    (os, n) for n in ("stat", "lstat", "fstat", "open", "mkdir", "makedirs", "getcwd", "getpid", "getppid",
                      "kill", "listdir", "scandir", "access", "readlink", "urandom", "getenv", "replace",
                      "rename", "remove", "unlink", "chmod", "getuid", "geteuid", "fsync", "write")
] + [(os.path, n) for n in ("exists", "isdir", "isfile", "realpath", "expanduser", "expandvars", "abspath",
                            "samefile", "lexists")] + [
    (posixpath, n) for n in ("exists", "realpath", "expanduser", "expandvars", "abspath", "isdir")
] + [(fcntl, n) for n in ("flock", "lockf", "fcntl")] + [
    (time, n) for n in ("time", "monotonic", "perf_counter", "time_ns", "monotonic_ns", "sleep")
] + [(random, n) for n in ("random", "randint", "getrandbits")] + [
    (signal, n) for n in ("signal", "getsignal", "alarm", "setitimer")
] + [(logging.Logger, "_log"), (logging, "getLogger"), (pathlib.Path, "open"), (pathlib.Path, "stat")]

# Store constructors, the lease, the HIO scheduler, and Part B's only
# profile/schema readers (never reached without --node/KLI_NODE).
CLASS_ENTRY_POINTS = [
    ("keri.db.dbing", "LMDBer", "__init__"), ("keri.db.dbing", "LMDBer", "exactPath"),
    ("keri.db.basing", "Baser", "__init__"), ("keri.app.keeping", "Keeper", "__init__"),
    ("keri.app.configing", "Configer", "__init__"), ("keri.vdr.eventing", "Reger", "__init__"),
    ("keri.app.storing", "Mailboxer", "__init__"), ("keri.app.notifying", "Noter", "__init__"),
    ("keri.cli.services.locking", "Lease", "__init__"), ("hio.base.doing", "Doist", "__init__"),
]
MODULE_ENTRY_POINTS = [
    ("keri.cli.common.node_addressing", "_schema_validator"), ("keri.cli.common.node_addressing", "_read_profile"),
    ("keri.cli.services.locking", "lock_root"), ("keri.cli.services.locking", "_open_root"),
]
# Every function of the runtime and dispatch layers.
RUNTIME_MODULES = ("keri.cli.common.runtime", "keri.cli.services.runtime", "keri.cli.common.dispatching")


def _runtime_functions():
    for modname in RUNTIME_MODULES:
        module = importlib.import_module(modname)
        for name, fn in vars(module).items():
            if inspect.isfunction(fn) and fn.__module__ == modname:
                yield module, name


@contextlib.contextmanager
def deny(monkeypatch):
    """Arm every tripwire. All imports happen before anything is armed."""
    classes = [(getattr(importlib.import_module(m), c), c, a) for m, c, a in CLASS_ENTRY_POINTS]
    modules = [(importlib.import_module(m), n) for m, n in MODULE_ENTRY_POINTS]
    runtime = list(_runtime_functions())
    try:
        for klass, cls, attr in classes:
            monkeypatch.setattr(klass, attr, _trip(f"{cls}.{attr}"))
        for module, name in modules + runtime:
            monkeypatch.setattr(module, name, _trip(f"{module.__name__}.{name}"))
        for module, name in DENIED:
            monkeypatch.setattr(module, name, _trip(f"{getattr(module, '__name__', module)}.{name}"))
        monkeypatch.setattr(os, "environ", _DeniedEnv())
        _ARMED[0] = True
        yield
    finally:
        _ARMED[0] = False
        monkeypatch.undo()


def test_t6_every_join_tripwire_fires_on_a_harmless_synthetic_call(monkeypatch):
    from hio.base import doing
    from keri.cli.common import runtime as common_runtime
    from keri.cli.services import locking, runtime as services_runtime
    probes = {
        "stat": lambda: os.stat("/"), "fstat": lambda: os.fstat(0), "getcwd": lambda: os.getcwd(), "getpid": lambda: os.getpid(),
        "exists": lambda: os.path.exists("/"), "realpath": lambda: os.path.realpath("/"),
        "expanduser": lambda: os.path.expanduser("~"), "expandvars": lambda: os.path.expandvars("$HOME"),
        "mkdir": lambda: os.mkdir("/nonexistent-w75-never"), "write": lambda: os.write(1, b""),
        "builtin open": lambda: open("/dev/null"), "pathlib": lambda: pathlib.Path("/").stat(),
        "flock": lambda: fcntl.flock(0, fcntl.LOCK_SH), "time": lambda: time.time(), "monotonic": lambda: time.monotonic(),
        "random": lambda: random.random(), "signal": lambda: signal.getsignal(signal.SIGINT),
        "environ": lambda: os.environ.get("HOME"), "getLogger": lambda: logging.getLogger("x"),
        "log": lambda: logging.Logger("x").warning("x"),
        "Baser": lambda: importlib.import_module("keri.db.basing").Baser(),
        "Keeper": lambda: importlib.import_module("keri.app.keeping").Keeper(),
        "Configer": lambda: importlib.import_module("keri.app.configing").Configer(),
        "Reger": lambda: importlib.import_module("keri.vdr.eventing").Reger(),
        "Mailboxer": lambda: importlib.import_module("keri.app.storing").Mailboxer(),
        "Noter": lambda: importlib.import_module("keri.app.notifying").Noter(),
        "exactPath": lambda: importlib.import_module("keri.db.dbing").LMDBer.exactPath("/a", "", "b"),
        "Lease": lambda: locking.Lease(), "lock_root": lambda: locking.lock_root("/a", False),
        "Doist": lambda: doing.Doist(), "schema": lambda: na._schema_validator(), "profile": lambda: na._read_profile("/x"),
        "common runtime": lambda: common_runtime.start_budget(None),
        "services runtime": lambda: services_runtime.execute(None, policy=None),
        "import": lambda: importlib.import_module(fresh),               # refused before it loads
    }
    fresh = next(m for m in ("wave", "colorsys", "sndhdr", "nturl2path") if m not in sys.modules)
    with deny(monkeypatch):
        for label, probe in probes.items():
            with pytest.raises(Tripped):
                probe()
            assert _ARMED[0], label
    assert not _ARMED[0] and os.environ.get("HOME") is not None
    assert fresh not in sys.modules


# ---------------------------------------------------------------------------
# The packet's own Join example
# ---------------------------------------------------------------------------

def test_join_packet_example_verbatim(monkeypatch):
    with deny(monkeypatch):
        fields = na.resolve_address(
            ("--alias", "east", "--base", "", "--no-tcp"),
            environ={"KLI_HEAD_DIR": "/virtual/east"},
        )
        address = np_.NodeAddress(**fields)
        result = np_.plan(address)
    assert result.run_dir == "/virtual/east/run"
    assert result.targets[2] == ("cf", "/virtual/east/keri/cf/witness.json")
    assert result.address.tcp_port is None


# ---------------------------------------------------------------------------
# T7: six exact keys, matrix without profile, equivalence to direct A
# ---------------------------------------------------------------------------

def test_t7_the_seam_is_six_exact_native_fields_in_address_order():
    fields = na.resolve_address(("--head-dir", ROOT, "--alias", "east"), environ={})
    assert type(fields) is MappingProxyType
    assert tuple(fields) == FIELDS == tuple(f.name for f in dataclasses.fields(np_.NodeAddress))
    assert [type(fields[k]) for k in FIELDS] == [str, str, str, str, int, int]
    assert dict(fields) == DEFAULTS
    no_tcp = na.resolve_address(("--head-dir", ROOT, "--alias", "east", "--no-tcp"), environ={})
    assert no_tcp["tcp_port"] is None


SAME_PLAN_SOURCES = [
    (("--head-dir", ROOT, "--alias", "east"), {}),
    (("--alias", "east"), {"KLI_HEAD_DIR": ROOT}),
    (("--head-dir=" + ROOT, "--alias=east"), {}),
    (("--alias", "east", "--head-dir", ROOT), {}),
    (("--head-dir", ROOT, "--name", "witness", "--base", "", "--alias", "east", "--http", "5631", "--tcp", "5632"),
     {}),
    (("--head-dir", ROOT, "--alias", "east", "--http=05631", "--tcp=5632"), {}),
    (("--head-dir", ROOT, "--alias", "east"), {"KLI_HEAD_DIR": "/virtual/west"}),     # shadowed
    (("--head-dir", ROOT, "--alias", "east"), {"KLI_HEAD_DIR": "not/absolute"}),      # shadowed, bad
    (("--head-dir", ROOT, "--alias", "east"), {"KLI_HEAD_DIR": "/virtual/~bad"}),     # shadowed, bad
]


def test_t7_every_selection_source_of_the_same_typed_input_gives_one_plan(monkeypatch):
    expected = direct()
    with deny(monkeypatch):
        plans = [compose(argv, environ) for argv, environ in SAME_PLAN_SOURCES]
    assert all(p == expected for p in plans)
    assert len({id(p) for p in plans}) == len(plans)                   # equal, never shared


MATRIX = [
    (("--name", "wit.1"), dict(name="wit.1")),
    (("--name", "east.json"), dict(name="east.json")),
    (("--base", "prod_2"), dict(base="prod_2")),
    (("--alias", "West-A"), dict(alias="West-A")),
    (("--http", "7000"), dict(http_port=7000)),
    (("--tcp", "7001"), dict(tcp_port=7001)),
    (("--no-tcp",), dict(tcp_port=None)),
    (("--http", "5632", "--no-tcp"), dict(http_port=5632, tcp_port=None)),
    (("--http", "1", "--tcp", "65535"), dict(http_port=1, tcp_port=65535)),
    (("--head-dir", "/srv/$HOME"), dict(head_dir="/srv/$HOME")),                       # literal, never expanded
    (("--head-dir", "/srv/é/东"), dict(head_dir="/srv/é/东")),
]


@pytest.mark.parametrize("extra,expected", MATRIX)
def test_t7_matrix_without_profile_equals_direct_a(monkeypatch, extra, expected):
    argv = list(extra)
    if "--head-dir" not in argv:
        argv += ["--head-dir", ROOT]
    if "--alias" not in argv:
        argv += ["--alias", "east"]
    with deny(monkeypatch):
        got = compose(argv)
        want = direct(**expected)
    assert got == want
    assert got.address == np_.NodeAddress(**{**DEFAULTS, **expected})


def test_t7_cf_and_reserved_layout_survive_composition():
    p = compose(("--head-dir", "/v/n", "--name", "east.1", "--base", "b", "--alias", "a"))
    assert dict(p.targets) == {
        "ks": "/v/n/keri/ks/b/east.1", "db": "/v/n/keri/db/b/east.1", "cf": "/v/n/keri/cf/b/east.1.json",
        "reg": "/v/n/keri/reg/b/a", "mbx": "/v/n/keri/mbx/b/a"}
    assert p.node_lock == "/v/n/run/node.lock" and len(p.claims) == 5


# ---------------------------------------------------------------------------
# T7: typed failures end at the right boundary
# ---------------------------------------------------------------------------

B_FAILURES = [
    (("--alias", "east"), {}, "INVALID_ARGUMENT", 2),                                   # no head anywhere
    (("--head-dir", ROOT), {}, "INPUT_REQUIRED", 8),                                    # no alias
    (("--alias", "east"), {"KLI_HEAD_DIR": "not/absolute"}, "INVALID_ARGUMENT", 2),
    (("--alias", "east"), {"KLI_HEAD_DIR": ""}, "INVALID_ARGUMENT", 2),
    (("--head-dir", "", "--alias", "east"), {}, "INVALID_ARGUMENT", 2),
    (("--head-dir", "/virtual/~x", "--alias", "east"), {}, "INVALID_ARGUMENT", 2),
    (("--head-dir", "/virtual/../x", "--alias", "east"), {}, "INVALID_ARGUMENT", 2),
    (("--head-dir", ROOT, "--alias", ""), {}, "INVALID_ARGUMENT", 2),
    (("--head-dir", ROOT, "--alias", "east", "--alias", "east"), {}, "INVALID_ARGUMENT", 2),   # equal repeat
    (("--head-dir", ROOT, "--alias", "east", "--no-tcp", "--no-tcp"), {}, "INVALID_ARGUMENT", 2),
    (("--head-dir", ROOT, "--alias", "east", "--tcp", "7001", "--no-tcp"), {}, "INVALID_ARGUMENT", 2),
    (("--head-dir", ROOT, "--alias", "east", "--http", "5632"), {}, "INVALID_ARGUMENT", 2),   # collides
    (("--head-dir", ROOT, "--alias", "east", "--http", "0"), {}, "INVALID_ARGUMENT", 2),
    (("--head-dir", ROOT, "--alias", "east", "--tcp", "65536"), {}, "INVALID_ARGUMENT", 2),
    (("--head-dir", ROOT, "--alias", "east", "--http", "+1"), {}, "INVALID_ARGUMENT", 2),
    (("--head-dir", ROOT, "--alias", "east", "--http", "0x10"), {}, "INVALID_ARGUMENT", 2),
    (("--head-dir", ROOT, "--alias", "east", "--http", "٣"), {}, "INVALID_ARGUMENT", 2),   # non-ASCII digit
    (("--hea", ROOT, "--alias", "east"), {}, "INVALID_ARGUMENT", 2),                       # no abbreviation
    (("--head-dir", ROOT, "--alias", "east", "extra"), {}, "INVALID_ARGUMENT", 2),         # no positional
    (("--head-dir", ROOT, "--alias", "-x"), {}, "INVALID_ARGUMENT", 2),
    (("--head-dir", ROOT, "--alias", "east", "--name", "a" * 129), {}, "INVALID_ARGUMENT", 2),
    (("--head-dir", ROOT, "--alias", "east", "--base", "."), {}, "INVALID_ARGUMENT", 2),
    (("--head-dir", ROOT, "--alias", "east", "--alias"), {}, "INVALID_ARGUMENT", 2),       # missing value
]


@pytest.mark.parametrize("argv,environ,code,exit_code", B_FAILURES)
def test_t7_invalid_address_input_stops_at_the_parser_and_never_reaches_a(monkeypatch, argv, environ, code,
                                                                        exit_code):
    stages = []
    with deny(monkeypatch):
        with pytest.raises(KliError) as info:
            compose(argv, environ, stages)
    assert stages == ["resolve"]
    e = info.value
    assert (e.code, e.exit_code) == (code, exit_code)
    assert e.__cause__ is None and e.__context__ is None and e.argument is None


@pytest.mark.parametrize("edit,exc", [
    (dict(http_port=True), TypeError), (dict(tcp_port="5632"), TypeError), (dict(name=b"witness"), TypeError),
    (dict(head_dir="/virtual/../x"), ValueError), (dict(alias="-x"), ValueError),
    (dict(http_port=5632), ValueError),
])
def test_t7_an_edited_seam_mapping_stops_at_the_address_and_never_plans(monkeypatch, edit, exc):
    fields = dict(na.resolve_address(("--head-dir", ROOT, "--alias", "east"), environ={}))
    calls = []
    monkeypatch.setattr(np_, "plan", lambda a: calls.append(a))
    with pytest.raises(exc):
        np_.plan(np_.NodeAddress(**{**fields, **edit}))
    assert calls == []


def test_t7_a_rejects_a_non_address_and_b_rejects_untyped_seams():
    with pytest.raises(TypeError):
        np_.plan(na.resolve_address(("--head-dir", ROOT, "--alias", "east"), environ={}))
    with pytest.raises(TypeError):
        na.resolve_address(["--head-dir", ROOT], environ={})
    with pytest.raises(TypeError):
        na.resolve_address(("--alias", "east"), environ={"KLI_HEAD_DIR": b"/virtual/east"})


# ---------------------------------------------------------------------------
# A and B agree on every shared rule (W-73/Q1, architect #3699)
# ---------------------------------------------------------------------------

HEADS = [
    "/a", "/srv/east", "/" + "a" * 4095, "/srv/$HOME", "/srv/${NAME}", "/$", "/srv/é/东", "/srv/a b", "/srv/a:b",
    "/", "", "x", "rel/path", "//srv", "/srv//east", "/srv/east/", "/srv/./east", "/srv/../east", "/srv/east/..",
    "/srv/.", "/~", "/srv/~east", "/srv/east~", "/srv/a\\b", "/srv/a\x00", "/srv/a\nb", "/srv/a\tb",
    "/srv/a\x7f", "/srv/a\x85", "/srv/a\x9f", "/srv/a\u2028", "/srv/a\u2029", "/srv/a\ud800", "/srv/a\udfff",
    "/" + "a" * 4096, "/srv/a\u200b", "/srv/a\xa0",
]
COMPONENTS = ["a", "A9", "9", "a.b-c_d", "x" * 128, "east.", "", ".", "..", "-x", "_x", ".x", "a/b", "a b",
              "a~", "a$", "é", "a\x00", "x" * 129, "a\\b", "ａ", "a\u200b"]


def _b_accepts(argv):
    try:
        na.resolve_address(tuple(argv), environ={})
        return True
    except KliError as e:
        assert (e.code, e.exit_code) == ("INVALID_ARGUMENT", 2)
        return False


def _a_accepts(**over):
    try:
        np_.NodeAddress(**{**DEFAULTS, **over})
        return True
    except ValueError:
        return False


@pytest.mark.parametrize("head", HEADS, ids=range(len(HEADS)))
def test_join_a_and_b_agree_on_every_head(head):
    assert _b_accepts(["--head-dir", head, "--alias", "east"]) == _a_accepts(head_dir=head)


@pytest.mark.parametrize("field", ["name", "alias", "base"])
@pytest.mark.parametrize("value", COMPONENTS, ids=range(len(COMPONENTS)))
def test_join_a_and_b_agree_on_every_component(field, value):
    others = [] if field == "alias" else ["--alias", "east"]
    assert _b_accepts(["--head-dir", ROOT, f"--{field}", value, *others]) == _a_accepts(**{field: value})


@pytest.mark.parametrize("http,tcp", [(1, 2), (65535, 1), (0, 2), (65536, 2), (1, 0), (1, 65536), (7, 7),
                                      (5631, None), (5632, None)])
def test_join_a_and_b_agree_on_every_port_pair(http, tcp):
    argv = ["--head-dir", ROOT, "--alias", "east", "--http", str(http)]
    argv += ["--no-tcp"] if tcp is None else ["--tcp", str(tcp)]
    assert _b_accepts(argv) == _a_accepts(http_port=http, tcp_port=tcp)


# ---------------------------------------------------------------------------
# T4: determinism, no aliasing, no cross-invocation state
# ---------------------------------------------------------------------------

def test_t4_repeated_valid_and_invalid_compositions_are_identical_under_denial(monkeypatch):
    expected = direct(name="wit.1", tcp_port=None)
    with deny(monkeypatch):
        for _ in range(3):
            assert compose(("--head-dir", ROOT, "--alias", "east", "--name", "wit.1", "--no-tcp")) == expected
            with pytest.raises(KliError) as first:
                compose(("--head-dir", ROOT))
            assert (first.value.code, first.value.message) == ("INPUT_REQUIRED", first.value.message)
            assert compose(("--head-dir", ROOT, "--alias", "east")) == direct()     # nothing carried over


def test_t4_results_are_fresh_immutable_and_unaliased():
    environ = {"KLI_HEAD_DIR": ROOT}
    a = na.resolve_address(("--alias", "east"), environ=environ)
    b = na.resolve_address(("--alias", "east"), environ=environ)
    assert a == b and a is not b
    with pytest.raises(TypeError):
        a["alias"] = "west"
    environ["KLI_HEAD_DIR"] = "/virtual/west"
    assert a["head_dir"] == ROOT                                       # the caller's mapping is not retained
    pa, pb = np_.plan(np_.NodeAddress(**a)), np_.plan(np_.NodeAddress(**b))
    assert pa == pb and pa is not pb and pa.address is not pb.address
    with pytest.raises(dataclasses.FrozenInstanceError):
        pa.address.head_dir = "/x"
    assert type(pa.targets) is tuple and type(pa.claims) is tuple


def test_t4_the_composition_is_the_same_in_a_fresh_interpreter():
    code = textwrap.dedent("""
        import json
        from keri.cli.common.node_addressing import resolve_address
        from keri.cli.services.node_planning import NodeAddress, plan
        p = plan(NodeAddress(**resolve_address(("--alias", "east", "--base", "b", "--no-tcp"),
                                               environ={"KLI_HEAD_DIR": "/virtual/east"})))
        print(json.dumps([p.targets, p.run_dir, p.node_lock, [[c.kind, c.path, c.identity] for c in p.claims]]))
    """)
    env = dict(os.environ, PYTHONHASHSEED="777", KLI_HEAD_DIR="/elsewhere", KLI_NODE="/elsewhere/profile.json")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env,
                         cwd=os.environ["TMPDIR"], check=True).stdout
    p = direct(base="b", tcp_port=None)
    assert json.loads(out) == json.loads(json.dumps(
        [p.targets, p.run_dir, p.node_lock, [[c.kind, c.path, c.identity] for c in p.claims]]))


# ---------------------------------------------------------------------------
# T7: environment, streams, logs and diagnostics
# ---------------------------------------------------------------------------

class RecordingEnv(dict):
    """An explicit environ that records every key the parser looks at."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.seen = []

    def __getitem__(self, key):
        self.seen.append(key)
        return super().__getitem__(key)

    def __contains__(self, key):
        self.seen.append(key)
        return super().__contains__(key)

    def get(self, key, default=None):
        self.seen.append(key)
        return super().get(key, default)


def test_t7_only_kli_head_dir_is_consulted_and_no_name_base_or_port_aliases():
    env = RecordingEnv({"KLI_HEAD_DIR": ROOT, "KLI_KEYSTORE_NAME": "nm" + SENTINEL,
                        "KLI_KEYSTORE_BASE": "bs" + SENTINEL, "KLI_ALIAS": "al" + SENTINEL,
                        "KLI_HTTP": "7777", "KLI_TCP": "7778", "HOME": "/" + SENTINEL})
    p = compose(("--alias", "east"), env)
    assert p == direct()
    assert set(env.seen) <= {"KLI_NODE", "KLI_HEAD_DIR"} and "KLI_HEAD_DIR" in env.seen


def test_t7_no_stream_log_or_diagnostic_carries_an_input(capsys, caplog):
    caplog.set_level(logging.DEBUG)
    head = "/virtual/" + SENTINEL
    p = compose(("--head-dir", head, "--alias", "al" + SENTINEL, "--name", "nm" + SENTINEL))
    for text in (repr(p), str(p), repr(p.address), repr([p])):
        assert SENTINEL not in text and "/virtual" not in text, text
    failures = [("--head-dir", head + "/..", "--alias", "east"), ("--head-dir", head),
                ("--head-dir", head, "--alias", "-" + SENTINEL), ("--" + SENTINEL, head)]
    for argv in failures:
        with pytest.raises(KliError) as info:
            compose(argv)
        e = info.value
        blob = str(e) + repr(e) + json.dumps(e.to_error_object(), default=str)
        assert SENTINEL not in blob and "/virtual" not in blob, blob
    out, err = capsys.readouterr()
    assert out == "" and err == "" and caplog.records == []


# ---------------------------------------------------------------------------
# T5 / T7: no command activation, no reverse imports, catalog unchanged
# ---------------------------------------------------------------------------

def test_t5_catalog_revision_flags_and_routes_are_unchanged_with_poisoned_selectors(monkeypatch):
    poison = "/virtual/" + SENTINEL
    monkeypatch.setenv("KLI_NODE", poison + "/profile.json")
    monkeypatch.setenv("KLI_HEAD_DIR", poison)
    opened = []

    def record(event, args):
        if event == "open" and args and isinstance(args[0], str):
            opened.append(args[0])
    sys.addaudithook(record)                         # records only; never blocks
    caps = catalog.capabilities()
    assert caps["catalog_revision"] == catalog.catalog_revision() == PARENT_CATALOG_REVISION
    assert not [path for path in opened if SENTINEL in path]
    seen_flags = {}
    for d in caps["commands"]:
        flags = {f for p in d["parameters"] for f in p["flags"]}
        env = {e for p in d["parameters"] for e in p["env"]}
        if tuple(d["path"]) in CUSTODY_LEAVES:                          # W-129: an explicit head, no selector
            assert "--head-dir" in flags and not {"--node"} & flags, d["path"]
            assert not {"KLI_NODE", "KLI_HEAD_DIR"} & env, d["path"]
            assert ({"--http", "--tcp", "--no-tcp"} & flags) == (
                {"--http", "--tcp", "--no-tcp"} if d["path"] == ["node", "init"] else set()), d["path"]
        elif tuple(d["path"]) not in NODE_LEAVES:                       # Wave D: the four online node leaves
            assert "node" not in d["path"], d["path"]
            assert not {"--node", "--head-dir", "--no-tcp"} & flags, d["path"]
            assert not {"KLI_NODE", "KLI_HEAD_DIR"} & env, d["path"]
        elif tuple(d["path"]) in {("node", "status"), ("node", "stop")}:  # an explicit head only (D2)
            assert {"--node", "--head-dir", "--no-tcp", "--http", "--tcp"} & flags == {"--head-dir"}, d["path"]
            assert not {"KLI_NODE", "KLI_HEAD_DIR"} & env, d["path"]
        if {"--http", "--tcp"} & flags:
            seen_flags[tuple(d["path"])] = d["status"]
    assert seen_flags == {("witness", "start"): "legacy", ("node", "run"): "upgraded",
                          ("node", "start"): "upgraded",                 # witness start still held
                          ("node", "init"): "upgraded"}                  # W-129: init chooses the new ports


def test_t7_no_production_module_imports_either_part_and_the_parts_do_not_import_each_other():
    """Step (b2) amendment (W-77/Q2, architect #3894, supervisor #3899), Wave C
    Join edges (W-88; W-87 #4070, W-86): the b2 services import only
    node_planning and not each other; node_options is the one adapter-side
    importer of the parts; node_runtime alone imports both b2 services and the
    witness driver; only the node run adapter imports node_runtime. Wave D
    Join (W-92): node_daemon imports node_planning and node_coordination, and
    node_runtime lazily for the start screen; the start, status and stop
    adapters reach node_daemon lazily, which this scan does not target."""
    src = pathlib.Path(np_.__file__).resolve().parents[3]          # .../src
    parts = ("node_addressing", "node_planning", "node_coordination", "node_admission", "node_runtime",
             "node_witness")
    importers = {}
    for path in (src / "keri").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""] + [a.name for a in node.names]
            hits = {part for n in names for part in parts if part in n}
            if hits:
                importers.setdefault(path.relative_to(src).as_posix(), set()).update(hits)
    assert importers == {
        "keri/cli/services/node_coordination.py": {"node_planning"},
        "keri/cli/services/node_admission.py": {"node_planning"},
        "keri/cli/common/node_options.py": {"node_addressing", "node_planning"},
        "keri/cli/services/node_runtime.py": {"node_admission", "node_coordination", "node_witness"},
        "keri/cli/commands/node/run.py": {"node_runtime"},
        "keri/cli/services/node_daemon.py": {"node_coordination", "node_planning", "node_runtime"},
        # P8-P Wave 3 (W-129): the custody session reuses the planning targets, the coordination
        # session and (lazily) the admission inspection
        "keri/cli/services/node_custody.py": {"node_admission", "node_coordination", "node_planning"},
    }, importers


def test_t7_cli_entry_points_and_discovery_never_load_either_part():
    code = textwrap.dedent("""
        import sys
        from keri.cli.common import catalog, dispatching
        from keri.cli import kli
        catalog.capabilities()
        catalog.describe(("witness", "start"))
        loaded = [n for n in sys.modules if n.endswith(("node_addressing", "node_planning"))]
        assert loaded == [], loaded
        print("ok")
    """)
    env = dict(os.environ, KLI_NODE="/virtual/poison.json", KLI_HEAD_DIR="/virtual/poison")
    res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env,
                         cwd=os.environ["TMPDIR"])
    assert res.returncode == 0 and res.stdout.strip() == "ok", res.stderr
