# -*- encoding: utf-8 -*-
"""
tests.cli.services.test_node_planning module

W-73 · ADR-011 Step (b) Part A (P6-ADR011-step-b.md at 697fa225): the pure
immutable NodeAddress, the lexical NodePlan and the prospective WRITE claim
order. Every input is an imaginary absolute path; nothing here creates,
queries or opens a node file. T6 tripwires deny filesystem, process, clock,
random, signal, lock and store entry points and each is shown to fire on a
harmless synthetic call before it guards a plan.
"""
import contextlib
import dataclasses
import fcntl
import json
import logging
import os
import posixpath
import random
import signal
import subprocess
import sys
import textwrap
import time

import pytest

from keri.cli.services import node_planning as np_
from keri.cli.services.locking import lock_identity
from keri.cli.services.types import AccessMode, ResourceClaim

SENTINEL = "zzSentinelW73"
ROOT = "/virtual/" + SENTINEL


def addr(**over):
    fields = dict(head_dir=ROOT, name="witness", base="", alias="east", http_port=5631, tcp_port=5632)
    fields.update(over)
    return np_.NodeAddress(**fields)


# ---------------------------------------------------------------------------
# T6 / T4 tripwires: deny effects, prove each fires on a harmless call
# ---------------------------------------------------------------------------

class Tripped(Exception):
    """A denied entry point was reached."""


_ARMED = [False]
_AUDIT_DENY = ("open", "os.", "fcntl.", "shutil.", "subprocess.", "socket.", "signal.", "import", "glob.",
               "tempfile.", "pathlib.", "ctypes.", "time.sleep")


def _audit(event, args):
    if _ARMED[0] and event.startswith(_AUDIT_DENY):
        raise Tripped(event)


sys.addaudithook(_audit)   # inert unless a deny() block is active


class _DeniedEnv(dict):
    def _trip(self, *a, **k):
        raise Tripped("environ")
    __getitem__ = get = __contains__ = __iter__ = __len__ = keys = items = values = copy = _trip


def _trip(name):
    def raiser(*a, **k):
        raise Tripped(name)
    return raiser


DENIED = [
    (os, "stat"), (os, "lstat"), (os, "fstat"), (os, "open"), (os, "mkdir"), (os, "makedirs"),
    (os, "getcwd"), (os, "getpid"), (os, "getppid"), (os, "kill"), (os, "listdir"), (os, "scandir"),
    (os, "access"), (os, "readlink"), (os, "urandom"), (os, "getenv"), (os, "replace"), (os, "rename"),
    (os, "remove"), (os, "unlink"), (os, "chmod"), (os, "getuid"), (os, "geteuid"),
    (os.path, "exists"), (os.path, "isdir"), (os.path, "isfile"), (os.path, "realpath"),
    (os.path, "expanduser"), (os.path, "expandvars"), (os.path, "abspath"), (os.path, "samefile"),
    (posixpath, "exists"), (posixpath, "realpath"), (posixpath, "expanduser"), (posixpath, "abspath"),
    (posixpath, "expandvars"), (posixpath, "isdir"), (posixpath, "lexists"),
    (fcntl, "flock"), (fcntl, "lockf"), (fcntl, "fcntl"),
    (time, "time"), (time, "monotonic"), (time, "perf_counter"), (time, "time_ns"), (time, "sleep"),
    (time, "monotonic_ns"), (random, "random"), (random, "randint"), (random, "getrandbits"),
    (signal, "signal"), (signal, "getsignal"), (signal, "alarm"), (signal, "setitimer"),
    (logging.Logger, "_log"), (logging, "getLogger"),
]

STORE_ENTRY_POINTS = [
    ("keri.db.dbing", "LMDBer", "__init__"), ("keri.db.dbing", "LMDBer", "exactPath"),
    ("keri.db.basing", "Baser", "__init__"), ("keri.app.keeping", "Keeper", "__init__"),
    ("keri.app.configing", "Configer", "__init__"), ("keri.vdr.eventing", "Reger", "__init__"),
    ("keri.app.storing", "Mailboxer", "__init__"), ("keri.app.notifying", "Noter", "__init__"),
    ("keri.cli.services.locking", "Lease", "__init__"),
]


@contextlib.contextmanager
def deny(monkeypatch):
    """Deny effects for the duration of the block. Imports happen before arming."""
    import importlib
    stores = [(getattr(importlib.import_module(mod), cls), cls, attr) for mod, cls, attr in STORE_ENTRY_POINTS]
    try:
        for klass, cls, attr in stores:
            monkeypatch.setattr(klass, attr, _trip(f"{cls}.{attr}"))
        for module, name in DENIED:
            monkeypatch.setattr(module, name, _trip(f"{getattr(module, '__name__', module)}.{name}"))
        monkeypatch.setattr(os, "environ", _DeniedEnv())
        _ARMED[0] = True
        yield
    finally:
        _ARMED[0] = False
        monkeypatch.undo()


def test_t6_every_tripwire_fires_on_a_harmless_synthetic_call(monkeypatch):
    """Positive controls: each denial raises before doing anything."""
    probes = [
        lambda: os.stat("/"), lambda: os.lstat("/"), lambda: os.getcwd(), lambda: os.getpid(),
        lambda: os.path.exists("/"), lambda: os.path.realpath("/"), lambda: os.path.expanduser("~"),
        lambda: posixpath.realpath("/"), lambda: os.path.abspath("x"),
        lambda: fcntl.flock(0, fcntl.LOCK_SH), lambda: time.time(), lambda: time.monotonic(),
        lambda: random.random(), lambda: signal.getsignal(signal.SIGINT), lambda: os.environ.get("HOME"),
        lambda: logging.getLogger("x"), lambda: logging.Logger("x").warning("x"),
        lambda: open("/dev/null"), lambda: __import__("io").open("/dev/null"),
        lambda: os.listdir("/"), lambda: os.mkdir("/nonexistent-w73-never"),
        lambda: __import__("keri.db.basing", fromlist=["Baser"]).Baser(),
        lambda: __import__("keri.app.keeping", fromlist=["Keeper"]).Keeper(),
        lambda: __import__("keri.app.configing", fromlist=["Configer"]).Configer(),
        lambda: __import__("keri.vdr.eventing", fromlist=["Reger"]).Reger(),
        lambda: __import__("keri.app.storing", fromlist=["Mailboxer"]).Mailboxer(),
        lambda: __import__("keri.db.dbing", fromlist=["LMDBer"]).LMDBer.exactPath("/a", "", "b"),
    ]
    with deny(monkeypatch):
        for i, probe in enumerate(probes):
            with pytest.raises(Tripped):
                probe()
            assert _ARMED[0], i
    assert not _ARMED[0] and os.environ.get("HOME") is not None     # undone afterwards


def test_t6_t4_valid_and_invalid_plans_reach_no_denied_entry_point(monkeypatch):
    expected = np_.plan(addr())                          # computed before arming
    with deny(monkeypatch):
        for _ in range(3):
            assert np_.plan(addr()) == expected
            with pytest.raises(ValueError):
                addr(head_dir="/virtual/../east")
            with pytest.raises(TypeError):
                addr(http_port=True)
            with pytest.raises(TypeError):
                np_.plan(dict(head_dir=ROOT))
    assert np_.plan(addr()) == expected


# ---------------------------------------------------------------------------
# T2: lexical layout
# ---------------------------------------------------------------------------

def test_t2_five_exact_targets_with_empty_base_omitted():
    p = np_.plan(addr(head_dir="/srv/nodes/east", name="witness", base="", alias="east"))
    assert p.targets == (
        ("ks", "/srv/nodes/east/keri/ks/witness"),
        ("db", "/srv/nodes/east/keri/db/witness"),
        ("cf", "/srv/nodes/east/keri/cf/witness.json"),
        ("reg", "/srv/nodes/east/keri/reg/east"),
        ("mbx", "/srv/nodes/east/keri/mbx/east"),
    )
    assert p.run_dir == "/srv/nodes/east/run"
    assert p.node_lock == "/srv/nodes/east/run/node.lock"


def test_t2_nonempty_base_and_distinct_alias_and_name():
    p = np_.plan(addr(head_dir="/srv/n", name="wit-1", base="prod_2", alias="East.A"))
    assert p.targets == (
        ("ks", "/srv/n/keri/ks/prod_2/wit-1"),
        ("db", "/srv/n/keri/db/prod_2/wit-1"),
        ("cf", "/srv/n/keri/cf/prod_2/wit-1.json"),
        ("reg", "/srv/n/keri/reg/prod_2/East.A"),
        ("mbx", "/srv/n/keri/mbx/prod_2/East.A"),
    )


@pytest.mark.parametrize("name,cf", [("east.1", "east.1.json"), ("east.json", "east.json.json"),
                                     ("a", "a.json"), ("east.", "east..json")])
def test_t2_cf_always_appends_the_literal_json_suffix(name, cf):
    p = np_.plan(addr(head_dir="/r", name=name))
    assert dict(p.targets)["cf"] == "/r/keri/cf/" + cf


def test_t2_reserved_stores_are_absent_from_targets_and_claims():
    p = np_.plan(addr(head_dir="/r", base="b"))
    kinds = [k for k, _ in p.targets]
    assert kinds == ["ks", "db", "cf", "reg", "mbx"]
    paths = [path for _, path in p.targets] + [c.path for c in p.claims]
    assert not any("/keri/not/" in path or "/keri/acdc/" in path for path in paths)
    assert {c.kind for c in p.claims} == set(kinds) and len(p.claims) == 5


def test_t2_identical_labels_under_distinct_roots_differ_only_by_root():
    a, b = np_.plan(addr(head_dir="/r/east")), np_.plan(addr(head_dir="/r/west"))
    assert a != b
    for (ka, pa), (kb, pb) in zip(a.targets, b.targets):
        assert ka == kb and pa.removeprefix("/r/east") == pb.removeprefix("/r/west")
    assert not {c.identity for c in a.claims} & {c.identity for c in b.claims}


def test_t2_a_nonexistent_root_and_run_dir_plan_lexically():
    p = np_.plan(addr(head_dir="/nonexistent-w73/never/created"))
    assert p.run_dir == "/nonexistent-w73/never/created/run"
    assert p.node_lock == p.run_dir + "/node.lock"


BAD_HEADS = [
    "/", "", "x", "relative/path", "//srv", "/srv//east", "/srv/east/", "/srv/./east", "/srv/../east",
    "/srv/east/..", "/srv/.", "/~", "/srv/~east", "/srv/east~", "/srv/a\\b", "/srv/a\x00",
    "/srv/a\nb", "/srv/a\rb", "/srv/a\tb", "/srv/a\x7f", "/srv/a\x85", "/srv/a\x9f", "/srv/a\u2028",
    "/srv/a\u2029", "/srv/a\ud800", "/srv/a\udfff", "/" + "a" * 4096,
]


@pytest.mark.parametrize("head", BAD_HEADS)
def test_t2_unsafe_heads_are_value_errors_without_echo(head):
    with pytest.raises(ValueError) as info:
        addr(head_dir=head)
    assert head not in str(info.value) or head in ("", "/", "x")
    assert info.value.__cause__ is None and info.value.__context__ is None


def test_t2_head_length_bounds():
    assert addr(head_dir="/a").head_dir == "/a"                 # 2 characters
    assert addr(head_dir="/" + "a" * 4095).head_dir            # 4096 characters
    assert addr(head_dir="/srv/é/东").head_dir == "/srv/é/东"   # non-ASCII is otherwise allowed


@pytest.mark.parametrize("head", ["/srv/$HOME", "/srv/${NAME}", "/$", "/srv/a$b/$"])
def test_t2_a_literal_dollar_head_is_kept_unchanged_without_any_lookup(monkeypatch, head):
    """W-73/Q1 (architect #3699): no expansion means no interpolation; '$'
    is literal and the environment is never consulted."""
    with deny(monkeypatch):
        p = np_.plan(addr(head_dir=head))
    assert p.address.head_dir == head and p.run_dir == head + "/run"
    assert all(path.startswith(head + "/keri/") for _, path in p.targets)


BAD_COMPONENTS = ["", ".", "..", "-x", "_x", ".x", "a/b", "a b", "a~", "a$", "é", "a\x00", "a" * 129, "a\\b"]


@pytest.mark.parametrize("field", ["name", "alias", "base"])
@pytest.mark.parametrize("value", BAD_COMPONENTS)
def test_t2_unsafe_components_are_value_errors(field, value):
    if field == "base" and value == "":
        assert addr(base="").base == ""
        return
    with pytest.raises(ValueError) as info:
        addr(**{field: value})
    assert (value not in str(info.value)) or len(value) < 3


@pytest.mark.parametrize("value", ["a", "A9", "9", "a.b-c_d", "x" * 128, "witness"])
def test_t2_safe_components_are_accepted(value):
    a = addr(name=value, alias=value, base=value)
    assert (a.name, a.alias, a.base) == (value, value, value)


@pytest.mark.parametrize("over,exc", [
    (dict(head_dir=b"/srv"), TypeError), (dict(head_dir=None), TypeError),
    (dict(name=1), TypeError), (dict(base=None), TypeError), (dict(alias=b"east"), TypeError),
    (dict(http_port=True), TypeError), (dict(http_port=False), TypeError), (dict(tcp_port=True), TypeError),
    (dict(http_port="5631"), TypeError), (dict(http_port=5631.0), TypeError), (dict(http_port=None), TypeError),
    (dict(tcp_port="5632"), TypeError), (dict(tcp_port=5632.0), TypeError),
    (dict(http_port=0), ValueError), (dict(http_port=65536), ValueError), (dict(http_port=-1), ValueError),
    (dict(tcp_port=0), ValueError), (dict(tcp_port=65536), ValueError),
    (dict(http_port=5631, tcp_port=5631), ValueError),
])
def test_t2_invalid_types_and_ports(over, exc):
    with pytest.raises(exc):
        addr(**over)


def test_t2_str_and_int_subclasses_are_not_native():
    class S(str):
        pass

    class I(int):
        pass
    with pytest.raises(TypeError):
        addr(name=S("witness"))
    with pytest.raises(TypeError):
        addr(http_port=I(5631))


def test_t2_port_bounds_and_disabled_tcp():
    assert addr(http_port=1, tcp_port=65535).tcp_port == 65535
    a = addr(tcp_port=None)
    assert a.tcp_port is None and np_.plan(a).address.tcp_port is None


def test_t2_all_six_fields_are_required_and_keyword_only():
    with pytest.raises(TypeError):
        np_.NodeAddress("/r", "witness", "", "east", 5631, 5632)
    for missing in ("head_dir", "name", "base", "alias", "http_port", "tcp_port"):
        fields = dict(head_dir="/r", name="witness", base="", alias="east", http_port=5631, tcp_port=5632)
        del fields[missing]
        with pytest.raises(TypeError):
            np_.NodeAddress(**fields)
    assert [f.name for f in dataclasses.fields(np_.NodeAddress)] == [
        "head_dir", "name", "base", "alias", "http_port", "tcp_port"]


def test_t2_plan_accepts_only_a_validated_address():
    for bad in (None, {"head_dir": "/r"}, "/r", ("/r",)):
        with pytest.raises(TypeError):
            np_.plan(bad)
    a = addr()
    object.__setattr__(a, "head_dir", "/r/../x")         # a bypassed frozen field is re-validated
    with pytest.raises(ValueError):
        np_.plan(a)


# ---------------------------------------------------------------------------
# T3: prospective claim order
# ---------------------------------------------------------------------------

def test_t3_five_distinct_write_claims_with_path_only_identity_in_ascii_order():
    p = np_.plan(addr(head_dir="/srv/nodes/east", base="b"))
    targets = dict(p.targets)
    assert len(p.claims) == 5 and all(type(c) is ResourceClaim for c in p.claims)
    for c in p.claims:
        assert c.mode is AccessMode.WRITE
        assert c.path == targets[c.kind]
        assert c.identity == lock_identity(path=c.path)
        assert c.identity != lock_identity(kind=c.kind, path=c.path)         # no kind in the digest
    ids = [c.identity.encode("ascii") for c in p.claims]
    assert ids == sorted(ids) and len(set(ids)) == 5
    assert len({c.path for c in p.claims}) == 5


def test_t3_claim_order_is_independent_of_target_table_order():
    orders = set()
    for i in range(40):
        p = np_.plan(addr(head_dir=f"/srv/n{i}"))
        expected = sorted((ResourceClaim(kind=k, path=path, mode=AccessMode.WRITE,
                                         identity=lock_identity(path=path)) for k, path in p.targets),
                          key=lambda c: c.identity.encode("ascii"))
        assert list(p.claims) == expected
        orders.add(tuple(c.kind for c in p.claims))
    assert len(orders) > 1                                      # the order follows identities, not the table


def test_t3_node_lock_is_rank_zero_and_never_a_claim():
    p = np_.plan(addr(head_dir="/srv/east"))
    assert p.node_lock == "/srv/east/run/node.lock" and type(p.node_lock) is str
    assert p.node_lock not in {c.path for c in p.claims}
    assert lock_identity(path=p.node_lock) not in {c.identity for c in p.claims}
    assert p.run_dir not in {c.path for c in p.claims}


def test_t3_duplicate_candidate_paths_or_identities_are_rejected():
    good = (("ks", "/r/keri/ks/a"), ("db", "/r/keri/db/a"))
    assert len(np_._claims(good)) == 2
    with pytest.raises(ValueError):
        np_._claims((("ks", "/r/x"), ("db", "/r/x")))


def test_t3_plan_holds_no_lease_or_lock_root():
    p = np_.plan(addr())
    assert [f.name for f in dataclasses.fields(p)] == ["address", "targets", "run_dir", "node_lock", "claims",
                                                       "role"]
    assert not hasattr(p, "lock_root") and not hasattr(p, "lease")


# ---------------------------------------------------------------------------
# T4: determinism and immutability
# ---------------------------------------------------------------------------

def test_t4_equal_inputs_give_equal_independent_immutable_results():
    a, b = addr(), addr()
    assert a == b and hash(a) == hash(b) and a is not b
    pa, pb = np_.plan(a), np_.plan(b)
    assert pa == pb and hash(pa) == hash(pb)
    assert type(pa.targets) is tuple and all(type(t) is tuple for t in pa.targets)
    assert type(pa.claims) is tuple
    for obj, field in ((a, "head_dir"), (pa, "targets"), (pa, "claims"), (pa, "address"), (pa.claims[0], "path")):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(obj, field, None)
    assert not hasattr(pa, "__dict__") and not hasattr(a, "__dict__")


def test_t4_inputs_alone_determine_the_plan_in_a_fresh_interpreter():
    """Same plan, byte for byte, from another process with a different
    environment, cwd, hash seed and clock."""
    p = np_.plan(addr(head_dir="/srv/east", base="b"))
    code = textwrap.dedent("""
        import json
        from keri.cli.services import node_planning as m
        p = m.plan(m.NodeAddress(head_dir="/srv/east", name="witness", base="b", alias="east",
                                 http_port=5631, tcp_port=5632))
        print(json.dumps([p.targets, p.run_dir, p.node_lock,
                          [[c.kind, c.path, c.mode.value, c.identity] for c in p.claims]]))
    """)
    env = dict(os.environ, PYTHONHASHSEED="12345", KLI_HEAD_DIR="/elsewhere", KLI_NODE="/elsewhere.json")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env,
                         cwd=os.environ["TMPDIR"], check=True).stdout
    mine = json.loads(json.dumps([p.targets, p.run_dir, p.node_lock,
                                  [[c.kind, c.path, c.mode.value, c.identity] for c in p.claims]]))
    assert json.loads(out) == mine


# ---------------------------------------------------------------------------
# T7 direct A: privacy and layering
# ---------------------------------------------------------------------------

def test_t7_no_path_bearing_repr_streams_or_logs(capsys, caplog):
    caplog.set_level(logging.DEBUG)
    a = addr(base=SENTINEL[:8] + "b", alias="al" + SENTINEL, name="nm" + SENTINEL)
    p = np_.plan(a)
    for text in (repr(a), str(a), repr(p), str(p), f"{p!r}", repr([p, a])):
        assert SENTINEL not in text and "/virtual" not in text, text
    out, err = capsys.readouterr()
    assert out == "" and err == "" and caplog.records == []
    for bad in (dict(head_dir="/v/" + SENTINEL + "/../x"), dict(name="-" + SENTINEL), dict(http_port=70000)):
        with pytest.raises((ValueError, TypeError)) as info:
            addr(**bad)
        assert SENTINEL not in str(info.value) + repr(info.value) and "70000" not in str(info.value)
    out, err = capsys.readouterr()
    assert out == "" and err == "" and caplog.records == []


def test_t7_direct_a_works_with_common_commands_store_and_renderer_poisoned():
    code = textwrap.dedent("""
        import sys
        POISON = ("keri.cli.common", "keri.cli.commands", "keri.cli.kli", "keri.db", "keri.app",
                  "keri.vdr", "keri.core", "keri.peer", "keri.cli.services.planning",
                  "keri.cli.services.runtime", "keri.cli.services.storage", "argparse", "lmdb")
        class Poison:
            def find_spec(self, name, path=None, target=None):
                if name.startswith(POISON):
                    raise ImportError("poisoned " + name)
        sys.meta_path.insert(0, Poison())
        from keri.cli.services import node_planning as m
        p = m.plan(m.NodeAddress(head_dir="/virtual/east", name="witness", base="", alias="east",
                                 http_port=5631, tcp_port=None))
        assert p.targets[2] == ("cf", "/virtual/east/keri/cf/witness.json")
        loaded = sorted(n for n in sys.modules if n.startswith("keri"))
        assert not [n for n in loaded if n.startswith(POISON)], loaded
        print(",".join(n for n in loaded if n.startswith("keri.cli")))
    """)
    res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         cwd=os.environ["TMPDIR"])
    assert res.returncode == 0, res.stderr
    assert set(res.stdout.strip().split(",")) == {
        "keri.cli", "keri.cli.services", "keri.cli.services.locking",
        "keri.cli.services.node_planning", "keri.cli.services.types"}


def test_t7_module_imports_only_stdlib_and_the_two_service_modules():
    import ast
    tree = ast.parse(open(np_.__file__, encoding="utf-8").read())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add(("." * node.level) + (node.module or ""))
    assert imported <= {"dataclasses", "posixpath", "re", ".locking", ".types"}, imported
    assert "logging" not in imported and "os" not in imported


# ---------------------------------------------------------------------------
# W-105 (P7-M1 S.1): a closed role table selects the kinds
# ---------------------------------------------------------------------------

def test_m1_the_default_role_is_witness_with_five_kinds():
    p = np_.plan(addr())
    assert p.role == "witness" and p == np_.plan(addr(), role="witness")
    assert [k for k, _ in p.targets] == ["ks", "db", "cf", "reg", "mbx"] and len(p.claims) == 5


def test_m1_a_mailbox_plan_is_exactly_ks_db_cf_mbx_with_four_claims():
    a = addr(head_dir="/srv/m", name="post", base="east", alias="box", tcp_port=None)
    p = np_.plan(a, role="mailbox")
    assert p.role == "mailbox"
    assert p.targets == (
        ("ks", "/srv/m/keri/ks/east/post"),
        ("db", "/srv/m/keri/db/east/post"),
        ("cf", "/srv/m/keri/cf/east/post.json"),
        ("mbx", "/srv/m/keri/mbx/east/box"),
    )
    targets = dict(p.targets)
    assert len(p.claims) == 4 and {c.kind for c in p.claims} == {"ks", "db", "cf", "mbx"}
    assert all(c.mode is AccessMode.WRITE and c.path == targets[c.kind] and c.identity == lock_identity(path=c.path)
               for c in p.claims)
    keys = [c.identity.encode("ascii") for c in p.claims]
    assert keys == sorted(keys)
    # the four claims and paths are the witness plan's own, minus reg: same identity and order
    w = np_.plan(addr(head_dir="/srv/m", name="post", base="east", alias="box", tcp_port=None))
    assert tuple(c for c in w.claims if c.kind != "reg") == p.claims
    assert run_and_lock(p) == run_and_lock(w)
    assert not any("/keri/reg/" in path for _, path in p.targets)


def run_and_lock(p):
    return p.run_dir, p.node_lock


def test_m1_a_mailbox_plan_requires_tcp_disabled():
    with pytest.raises(ValueError) as ex:
        np_.plan(addr(tcp_port=5632), role="mailbox")
    assert SENTINEL not in str(ex.value)


@pytest.mark.parametrize("role, exc", [("backer", ValueError), ("Mailbox", ValueError), ("Watcher", ValueError),
                                       ("", ValueError), (None, TypeError), (b"watcher", TypeError), (1, TypeError)])
def test_m1_only_the_table_roles_plan(role, exc):
    with pytest.raises(exc):
        np_.plan(addr(tcp_port=None), role=role)


def test_m1_a_str_subclass_role_is_not_native():
    class S(str):
        pass
    with pytest.raises(TypeError):
        np_.plan(addr(tcp_port=None), role=S("mailbox"))


def test_m1_the_role_is_checked_before_any_target_is_built(monkeypatch):
    calls = []
    monkeypatch.setattr(np_, "_targets", lambda *pa: calls.append(1))
    with pytest.raises(ValueError):
        np_.plan(addr(tcp_port=None), role="backer")
    with pytest.raises(ValueError):
        np_.plan(addr(tcp_port=5632), role="mailbox")
    with pytest.raises(ValueError):
        np_.plan(addr(tcp_port=5632), role="observer")
    assert calls == []


def test_m1_role_is_keyword_only_and_the_role_table_is_closed():
    with pytest.raises(TypeError):
        np_.plan(addr(), "witness")
    assert dict(np_._ROLE_KINDS) == {"witness": ("ks", "db", "cf", "reg", "mbx"),
                                     "mailbox": ("ks", "db", "cf", "mbx"),
                                     "watcher": ("ks", "db", "cf"),
                                     "registrar": ("ks", "db", "cf", "acdc"),       # W-135 · P8-CHO §N4
                                     "observer": ("ks", "db", "cf", "acdc")}        # W-138 · P8-CHO §N5
    with pytest.raises(TypeError):
        np_._ROLE_KINDS["backer"] = ("ks",)


def test_m1_the_plan_role_is_immutable():
    p = np_.plan(addr(tcp_port=None), role="mailbox")
    with pytest.raises(dataclasses.FrozenInstanceError):
        p.role = "witness"


# ---------------------------------------------------------------------------
# W-118 (P7-W1 N.2): the watcher owns exactly ks, db and cf, with TCP disabled
# ---------------------------------------------------------------------------

def test_n2_a_watcher_plan_is_exactly_ks_db_cf_with_three_claims():
    a = addr(head_dir="/srv/w", name="watch", base="east", alias="eye", tcp_port=None)
    p = np_.plan(a, role="watcher")
    assert p.role == "watcher" and np_.role_kinds("watcher") == ("ks", "db", "cf")
    assert p.targets == (
        ("ks", "/srv/w/keri/ks/east/watch"),
        ("db", "/srv/w/keri/db/east/watch"),
        ("cf", "/srv/w/keri/cf/east/watch.json"),
    )
    targets = dict(p.targets)
    assert len(p.claims) == 3 and {c.kind for c in p.claims} == {"ks", "db", "cf"}
    assert all(c.mode is AccessMode.WRITE and c.path == targets[c.kind] and c.identity == lock_identity(path=c.path)
               for c in p.claims)
    keys = [c.identity.encode("ascii") for c in p.claims]
    assert keys == sorted(keys)
    # the witness plan's own claims and order, minus reg and mbx; the same run directory and node lock
    w = np_.plan(addr(head_dir="/srv/w", name="watch", base="east", alias="eye", tcp_port=None))
    assert tuple(c for c in w.claims if c.kind not in ("reg", "mbx")) == p.claims
    assert run_and_lock(p) == run_and_lock(w) == ("/srv/w/run", "/srv/w/run/node.lock")
    assert not any(part in path for _, path in p.targets for part in ("/keri/reg/", "/keri/mbx/", "/acdc", "/not/"))


def test_n2_a_watcher_plan_requires_tcp_disabled():
    with pytest.raises(ValueError) as ex:
        np_.plan(addr(tcp_port=5632), role="watcher")
    assert str(ex.value) == "this role runs without TCP"            # a known role, refused for its TCP


def test_n2_the_watcher_role_and_its_tcp_are_checked_before_any_target_is_built(monkeypatch):
    calls = []
    monkeypatch.setattr(np_, "_targets", lambda *pa: calls.append(1))
    with pytest.raises(ValueError):
        np_.plan(addr(tcp_port=5632), role="watcher")
    assert calls == []


def test_n2_the_witness_and_mailbox_plans_are_unchanged():
    a = addr(head_dir="/srv/w", name="watch", base="east", alias="eye", tcp_port=None)
    assert [k for k, _ in np_.plan(a).targets] == ["ks", "db", "cf", "reg", "mbx"]
    assert [k for k, _ in np_.plan(a, role="mailbox").targets] == ["ks", "db", "cf", "mbx"]


# ---------------------------------------------------------------------------
# W-127 · P8-P §B.1: the custody-only target builder (portless, client too)
# ---------------------------------------------------------------------------

def custody(**over):
    fields = dict(head_dir=ROOT, name="witness", base="", alias="east", role="witness")
    fields.update(over)
    return np_.custody_targets(**fields)


@pytest.mark.parametrize("role", ["witness", "mailbox", "watcher"])
def test_p8_custody_targets_equal_the_role_plan_targets_without_ports(role):
    online = np_.plan(addr(tcp_port=None), role=role)
    targets, claims = custody(role=role)
    assert targets == online.targets
    assert claims == online.claims


def test_p8_client_custody_is_exactly_ks_db_cf_of_the_controller_root():
    targets, claims = custody(role="client", name="ctl", alias="me", base="b")
    assert targets == (("ks", ROOT + "/keri/ks/b/ctl"), ("db", ROOT + "/keri/db/b/ctl"),
                       ("cf", ROOT + "/keri/cf/b/ctl.json"))
    assert [c.kind for c in sorted(claims, key=lambda c: c.kind)] == ["cf", "db", "ks"]
    assert all(c.mode is AccessMode.WRITE for c in claims)
    assert [c.identity for c in claims] == sorted((c.identity for c in claims), key=lambda i: i.encode("ascii"))


def test_p8_client_never_joins_the_online_role_table():
    with pytest.raises(ValueError):
        np_.role_kinds("client")
    with pytest.raises(ValueError):
        np_.plan(addr(tcp_port=None), role="client")


@pytest.mark.parametrize("over, exc", [
    (dict(role="backer"), ValueError), (dict(role=None), TypeError),
    (dict(head_dir="rel"), ValueError), (dict(head_dir=b"/x"), TypeError),
    (dict(name="a/b"), ValueError), (dict(alias=""), ValueError),
    (dict(base="../x"), ValueError), (dict(name=1), TypeError),
])
def test_p8_custody_targets_reject_bad_inputs_with_fixed_messages(over, exc):
    with pytest.raises(exc) as info:
        custody(**over)
    assert SENTINEL not in str(info.value)
    assert not any(v in str(info.value) for v in over.values() if isinstance(v, str) and len(v) > 3)


# ---------------------------------------------------------------------------
# W-132 · P8-CHO §B: hosted bulk registrar and observer custody targets
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("role", ["registrar", "observer"])
@pytest.mark.parametrize("base", ["", "b"])
def test_b1_bulk_custody_is_exactly_ks_db_cf_and_the_acdc_registry(role, base):
    targets, claims = custody(role=role, name="svc", alias="me", base=base)
    tail = (base + "/") if base else ""
    assert targets == (("ks", ROOT + "/keri/ks/" + tail + "svc"), ("db", ROOT + "/keri/db/" + tail + "svc"),
                       ("cf", ROOT + "/keri/cf/" + tail + "svc.json"),
                       ("acdc", ROOT + "/keri/acdc/reg/" + tail + "svc"))
    assert all(c.mode is AccessMode.WRITE for c in claims) and len(claims) == 4
    assert [c.identity for c in claims] == sorted((c.identity for c in claims), key=lambda i: i.encode("ascii"))
    # no issuer key, legacy registry, mailbox or alias path
    assert not any(p.endswith("/me") or "/keri/reg/" in p or "/keri/mbx/" in p for _, p in targets)


def test_b1_bulk_kinds_stay_out_of_every_other_online_role():
    for online in ("witness", "mailbox", "watcher"):
        assert all(kind != "acdc" for kind, _ in np_.plan(addr(tcp_port=None), role=online).targets)


def test_the_registrar_node_plan_targets_its_keeper_baser_config_and_bulk_registry_without_tcp():
    from keri.cli.services import node_planning as np_
    a = np_.NodeAddress(head_dir="/srv/p", name="svc", base="", alias="node", http_port=5701, tcp_port=None)
    plan = np_.plan(a, role="registrar")
    assert [k for k, _ in plan.targets] == ["ks", "db", "cf", "acdc"]
    assert dict(plan.targets)["acdc"] == "/srv/p/keri/acdc/reg/svc"
    assert len(plan.claims) == 4 and np_.role_kinds("registrar") == ("ks", "db", "cf", "acdc")
    with pytest.raises(ValueError):
        np_.plan(np_.NodeAddress(head_dir="/srv/p", name="svc", base="", alias="node", http_port=5701,
                                 tcp_port=5702), role="registrar")
    assert np_.role_kinds("observer") == ("ks", "db", "cf", "acdc")    # W-138 · P8-CHO §N5: O joins in wave O
    plan = np_.plan(a, role="observer")
    assert [k for k, _ in plan.targets] == ["ks", "db", "cf", "acdc"] and len(plan.claims) == 4
    with pytest.raises(ValueError):
        np_.plan(np_.NodeAddress(head_dir="/srv/p", name="svc", base="", alias="node", http_port=5701,
                                 tcp_port=5702), role="observer")
