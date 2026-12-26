# -*- encoding: utf-8 -*-
"""
W-74 · ADR-011 Step (b) Part B (P6-ADR011-step-b.md at keripy-wt-arch 697fa225):
the private ``resolve_address`` parser, its one bounded profile read and the
packaged node-profile-v1 schema.

T1 addressing/privacy, T5 schema and CLI boundary, T6 no coordination.

W-104 (M1 section N, P7-M1-mailbox.md at keripy-wt-arch dda20f22): the
keyword-only ``role``; M tests cover the mailbox address (v2 profile, no
defaults, no TCP, role and version checked before projection) and that the
witness resolution is unchanged.

W-136 (P8-CHO section N, P8-CHO-hosted-bulk.md at keripy-wt-arch 8b64819a):
G tests cover the registrar address on the same terms with the frozen v4
profile schema.

W-139 (P8-CHO section N5, the same packet): O tests cover the observer
address on the same terms with the frozen v5 profile schema.

Profile fixtures live under a canonical private parent outside world-writable
temp ancestors (the macOS per-user temporary directory, or XDG_RUNTIME_DIR),
because the parser refuses profiles below group/other-writable directories
such as /tmp. Every fixture directory is created fresh and removed after each
test. No fixture is a node file and no test touches a store or ~/.keri.
"""
import builtins
import contextlib
import errno
import hashlib
import importlib.resources
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
from collections.abc import Mapping
from importlib import resources
from types import MappingProxyType

import pytest

# Pre-import the lazily used validator stack, so monitored calls below see
# only data reads (the profile, its ancestors and the packaged schema).
import jsonschema  # noqa: F401
import referencing  # noqa: F401

from keri.cli.common import catalog
from keri.cli.common import node_addressing as na
from keri.cli.common.errors import Category, KliError

_REAL_FSTAT = os.fstat                                   # the unguarded functions (W-75/Q1 regression)
_REAL_OPEN = builtins.open

R = na.resolve_address

VALID = {"schema_version": "1", "kind": "keri.node.profile", "role": "witness",
         "head_dir": "/srv/nodes/east", "name": "witness", "base": "", "alias": "east",
         "http_port": 5631, "tcp_port": None}
# The F0 v2 profile template (P7-M1-mailbox.md "Frozen fixtures").
VALID2 = {"schema_version": "2", "kind": "keri.node.profile", "role": "mailbox",
          "head_dir": "/srv/nodes/post", "name": "post", "base": "east", "alias": "box",
          "http_port": 5631, "tcp_port": None}
MBX = ("--head-dir", "/virtual/post", "--name", "post", "--base", "", "--alias", "box", "--http", "5641",
       "--no-tcp")
# The W1 N frozen v3 profile example (P7-W1-watcher.md "Frozen schemas and
# examples") with a verified absolute head in place of R.
VALID3 = {"schema_version": "3", "kind": "keri.node.profile", "role": "watcher",
          "head_dir": "/srv/nodes/watch", "name": "watch", "base": "east", "alias": "eye",
          "http_port": 5632, "tcp_port": None}
WATCH = ("--head-dir", "/virtual/watch", "--name", "watch", "--base", "", "--alias", "eye", "--http", "5651",
         "--no-tcp")
# A v4 registrar profile (P8-CHO section N): the v3 shape with role registrar.
VALID4 = {"schema_version": "4", "kind": "keri.node.profile", "role": "registrar",
          "head_dir": "/srv/nodes/pub", "name": "pub", "base": "east", "alias": "reg",
          "http_port": 5661, "tcp_port": None}
REG = ("--head-dir", "/virtual/pub", "--name", "pub", "--base", "", "--alias", "reg", "--http", "5662",
       "--no-tcp")
# A v5 observer profile (P8-CHO section N5): the v3 shape with role observer.
VALID5 = {"schema_version": "5", "kind": "keri.node.profile", "role": "observer",
          "head_dir": "/srv/nodes/obs", "name": "obs", "base": "east", "alias": "seer",
          "http_port": 5671, "tcp_port": None}
OBS = ("--head-dir", "/virtual/obs", "--name", "obs", "--base", "", "--alias", "seer", "--http", "5672",
       "--no-tcp")

# W-119 (W1 section N): the catalog digest after the run and start
# descriptors took the three-role enum, the updated summaries and the
# ordered {"anyOf": [v1, v2, v3]} operation-data schemas (board #4928).
# W-104 (M1 section N) gave 4910cb62a1bb7dce2eb62c75faf76ea3a98b28abd4456c34e6061e9302c4effb
# with the two-role enum and {"anyOf": [v1, v2]} (W-104/Q1 erratum; the packet's
# oneOf form gave ead74768241ab4762b8a1026a6fdba23910b49a8085a05a1ccbd1c975f0aaeab).
# The W-91 revision with the four witness-only node descriptors was
# 0b0e34a870144a57aedcd52257e079d1047911a579cc8f1d1f2f46933b0d8b4b, the W-87
# revision with `node run` alone b57482098ce2dcddbbb424ecac02685ce856bce71682b59a40be2d1d93fce01f and
# the b2 parent revision 1181ceda9080cbb297b690abdae9408018de88725b0c7c7d354b553aa93f0888.
# W-128 (P8-P sections A and E, W-128/Q2 ruling #5668): the five offline
# custody descriptors gave 800c165dd06899f6dcab72e5feb0acaf430cdb1ba003c2d6550dc41435f00a66;
# W-119's revision was
# ac09b47b66b37a14503ecd1eaf4112980e6473a4f318d8872f83c642b1950d46.
# W-133 (P8-CHO section B): the registrar and observer roles on init and
# provision, --capture-fd, the TEL effect and the two bulk revise leaves gave
# 42fbf8ea007599cbab27d89aa224213afbdac6425d1e743a9831729696813afc.
# W-136 (P8-CHO section N): the run and start descriptors took the four-role
# enum, the registrar summaries and the ordered {"anyOf": [v1, v2, v3, v4]},
# which gave 1a7717388a12f156711d0c10184e3ee925cec9f7a6211d0fa185829ff1ecd76a.
# W-139 (P8-CHO section N5): the five-role enum, the observer summaries and
# the ordered {"anyOf": [v1, v2, v3, v4, v5]}.
PARENT_CATALOG_REVISION = "65eac37058818b4297ca554c56ecdeccb8d08565cbfd8faabf7a882977eebfaa"
NODE_RUN = ["node", "run"]
NODE_LEAVES = [["node", "run"], ["node", "start"], ["node", "status"], ["node", "stop"]]
CUSTODY_LEAVES = [["node", "client", "provision"], ["node", "init"], ["node", "mailbox", "deny"],
                  ["node", "mailbox", "revise"], ["node", "observer", "revise"], ["node", "provision"],
                  ["node", "registrar", "revise"]]
PUBLIC_SCHEMA_URNS = {
    "urn:keri:kli:envelope:1": "envelope-v1.schema.json",
    "urn:keri:kli:command:1": "command-v1.schema.json",
    "urn:keri:kli:capabilities:1": "capabilities-v1.schema.json",
    "urn:keri:kli:preview:1": "preview-v1.schema.json",
}
SECRET = "W74SENTINELsecretVALUE"


# ---------------------------------------------------------------------------
# Fixture helpers
# ---------------------------------------------------------------------------

def _ancestors_safe(path):
    """Independent check: every component from / is a real directory owned
    by root or the effective user without group/other write."""
    euid = os.geteuid()
    current = "/"
    for part in [""] + path.strip("/").split("/"):
        current = os.path.join(current, part) if part else "/"
        st = os.lstat(current)
        if (stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, euid)
                or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
            return False
    return True


def private_parent():
    candidates = []
    if sys.platform == "darwin":
        out = subprocess.run(["/usr/bin/getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True, text=True)
        if out.returncode == 0 and out.stdout.strip():
            candidates.append(out.stdout.strip())
    if os.environ.get("XDG_RUNTIME_DIR"):
        candidates.append(os.environ["XDG_RUNTIME_DIR"])
    for candidate in candidates:
        real = os.path.realpath(candidate)
        if os.path.isdir(real) and _ancestors_safe(real):
            return real
    pytest.fail("no canonical private test parent outside world-writable temp ancestors is available")


@pytest.fixture
def pdir():
    """A fresh 0700 fixture directory under the private parent."""
    path = tempfile.mkdtemp(prefix="kli-w74-", dir=private_parent())
    os.chmod(path, 0o700)
    assert _ancestors_safe(path)
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def write(path, data, mode=0o600):
    if isinstance(data, dict):
        data = json.dumps(data).encode()
    elif isinstance(data, str):
        data = data.encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.chmod(path, mode)
    return path


def profile(pdir, doc=None, fname="node.json", mode=0o600, **changes):
    data = dict(VALID if doc is None else doc)
    data.update(changes)
    return write(os.path.join(pdir, fname), data, mode)


def fail(argv, environ=None, role=None):
    kwargs = {} if role is None else {"role": role}
    with pytest.raises(KliError) as info:
        R(tuple(argv), environ={} if environ is None else environ, **kwargs)
    err = info.value
    assert err.__cause__ is None and err.__context__ is None and err.__suppress_context__ is False
    return err


def expect(err, code, category, exit_code):
    assert (err.code, err.category, err.exit_code) == (code, category, exit_code)


def usage(err):
    expect(err, "INVALID_ARGUMENT", Category.USAGE, 2)


def open_fds():
    root = "/dev/fd" if sys.platform == "darwin" else "/proc/self/fd"
    return set(os.listdir(root))


BASE = ("--head-dir", "/virtual/east", "--alias", "east")


# ---------------------------------------------------------------------------
# T1 · in-memory resolution, precedence, defaults
# ---------------------------------------------------------------------------

def test_t1_in_memory_resolution_returns_exactly_the_six_native_fields():
    got = R(("--alias", "east", "--base", "", "--no-tcp"), environ={"KLI_HEAD_DIR": "/virtual/east"})
    assert isinstance(got, Mapping) and list(got) == list(na.FIELDS)
    assert dict(got) == {"head_dir": "/virtual/east", "name": "witness", "base": "", "alias": "east",
                         "http_port": 5631, "tcp_port": None}
    assert [type(got[k]) for k in na.FIELDS] == [str, str, str, str, int, type(None)]
    with pytest.raises(TypeError):
        got["alias"] = "west"


def test_t1_defaults_and_explicit_values():
    assert dict(R(BASE, environ={})) == {"head_dir": "/virtual/east", "name": "witness", "base": "",
                                          "alias": "east", "http_port": 5631, "tcp_port": 5632}
    got = R(("--head-dir=/v/w", "--name", "n.1", "--base=b-2", "--alias", "a_3", "--http", "7001",
             "--tcp=7002"), environ={})
    assert dict(got) == {"head_dir": "/v/w", "name": "n.1", "base": "b-2", "alias": "a_3",
                         "http_port": 7001, "tcp_port": 7002}


@pytest.mark.parametrize("field,option,value,native,default", [
    ("name", "--name", "cli-name", "cli-name", "witness"),
    ("base", "--base", "cli-base", "cli-base", ""),
    ("alias", "--alias", "cli-alias", "cli-alias", None),
    ("http_port", "--http", "7101", 7101, 5631),
    ("tcp_port", "--tcp", "7102", 7102, 5632),
])
def test_t1_each_row_resolves_explicit_then_profile_then_default(pdir, field, option, value, native, default):
    prof = profile(pdir, fname="p.json", **{"name": "prof-name", "base": "prof-base", "alias": "prof-alias",
                                          "http_port": 7201, "tcp_port": 7202})
    from_profile = {"name": "prof-name", "base": "prof-base", "alias": "prof-alias",
                    "http_port": 7201, "tcp_port": 7202}[field]
    # explicit beats profile
    assert R(("--node", prof, option, value), environ={})[field] == native
    # profile beats default
    assert R(("--node", prof), environ={})[field] == from_profile
    # default without a profile (alias has none: it is required)
    argv = ("--head-dir", "/v") + (() if field == "alias" else ("--alias", "east"))
    if default is None:
        expect(fail(argv), "INPUT_REQUIRED", Category.INPUT_REQUIRED, 8)
    else:
        assert R(argv, environ={})[field] == default


def test_t1_head_dir_row_explicit_then_environment_then_profile_then_missing(pdir):
    prof = profile(pdir, head_dir="/from/profile")
    assert R(("--node", prof, "--head-dir", "/from/cli"), environ={"KLI_HEAD_DIR": "/from/env"})["head_dir"] \
        == "/from/cli"
    assert R(("--node", prof), environ={"KLI_HEAD_DIR": "/from/env"})["head_dir"] == "/from/env"
    assert R(("--node", prof), environ={})["head_dir"] == "/from/profile"
    usage(fail(("--alias", "east")))


def test_t1_profile_row_explicit_then_environment_then_absent(pdir):
    cli = profile(pdir, fname="cli.json", alias="from-cli")
    env = profile(pdir, fname="env.json", alias="from-env")
    assert R(("--node", cli), environ={"KLI_NODE": env})["alias"] == "from-cli"
    assert R((), environ={"KLI_NODE": env})["alias"] == "from-env"
    expect(fail(("--head-dir", "/v")), "INPUT_REQUIRED", Category.INPUT_REQUIRED, 8)


def test_t1_shadowed_environment_values_are_ignored_even_when_bad(pdir):
    prof = profile(pdir)
    for bad in ("", "relative", "/a/../b", "/x~", "/missing/profile.json"):
        assert R(("--node", prof), environ={"KLI_NODE": bad})["alias"] == "east"
        assert R(BASE, environ={"KLI_HEAD_DIR": bad})["head_dir"] == "/virtual/east"


def test_t1_missing_versus_empty():
    usage(fail(("--alias", "east"), {"KLI_HEAD_DIR": ""}))       # defined but empty
    usage(fail(BASE, {"KLI_NODE": ""}))                           # empty selector
    for option in ("--node", "--head-dir", "--name", "--alias", "--http", "--tcp"):
        usage(fail(BASE + (option, "")))
    assert R(BASE + ("--base", ""), environ={})["base"] == ""     # empty base is valid


def test_t1_null_tcp_and_switch_precedence(pdir):
    null = profile(pdir, fname="null.json", tcp_port=None)
    port = profile(pdir, fname="port.json", tcp_port=7302)
    assert R(("--node", null), environ={})["tcp_port"] is None
    assert R(("--node", null, "--tcp", "7303"), environ={})["tcp_port"] == 7303
    assert R(("--node", port, "--no-tcp"), environ={})["tcp_port"] is None
    assert R(BASE + ("--no-tcp",), environ={})["tcp_port"] is None
    assert R(BASE + ("--no-tcp", "--http", "5632"), environ={})["http_port"] == 5632


@pytest.mark.parametrize("argv", [
    BASE + ("--tcp", "7000", "--no-tcp"),
    BASE + ("--no-tcp", "--tcp=7000"),
    BASE + ("--alias", "east"),                    # repeated even if equal
    BASE + ("--head-dir=/virtual/east",),
    BASE + ("--no-tcp", "--no-tcp"),
    BASE + ("--name", "a", "--name", "b"),
    BASE + ("--http", "7000", "--http", "7000"),
    BASE + ("--al", "east"),                       # no abbreviations
    BASE + ("--head", "/x"),
    BASE + ("--unknown", "x"),
    BASE + ("--passcode", SECRET),
    BASE + ("-a", "east"),
    BASE + ("positional",),
    BASE + ("--",),
    BASE + ("--no-tcp=1",),
    BASE + ("--name",),                            # missing value
    BASE + ("--http", "5632"),                     # collides with the default tcp 5632
    BASE + ("--http", "7000", "--tcp", "7000"),
])
def test_t1_cli_syntax_conflicts_and_duplicates_are_usage(argv):
    usage(fail(argv))


@pytest.mark.parametrize("port", ["0", "65536", "-1", "+5", "5631.0", "0x10", " 5631", "5631 ",
                                  "\u0665\u0666\u0663\u0661", "１２３", "99999999999999999999"])
def test_t1_invalid_cli_ports_are_usage(port):
    usage(fail(BASE + ("--http", port)))
    usage(fail(BASE + ("--tcp", port)))


def test_t1_cli_ports_are_decimal_with_bounds():
    assert R(BASE + ("--http", "1", "--tcp", "65535"), environ={})["tcp_port"] == 65535
    assert R(BASE + ("--http", "08080"), environ={})["http_port"] == 8080


@pytest.mark.parametrize("value", ["", "-lead", ".lead", "_lead", "has/slash", "has space", "ünï", "a" * 129,
                                   "tab\tx", "new\nline", "..", "~x"])
def test_t1_invalid_components_are_usage(value):
    usage(fail(BASE + ("--name", value)))
    usage(fail(("--head-dir", "/v", "--alias", value)))
    if value:
        usage(fail(BASE + ("--base", value)))


def test_t1_component_bounds():
    assert R(BASE + ("--name", "a" * 128), environ={})["name"] == "a" * 128
    assert R(BASE + ("--name", "east.json"), environ={})["name"] == "east.json"


@pytest.mark.parametrize("path", ["relative", "/", "//a", "/a//b", "/a/", "/a/./b", "/a/../b", "/..", "/.",
                                  "/~", "/a~b", "~/x", "/a\\b", "/a\x00b", "/a\x1fb", "/a\x7fb", "/a\x85b",
                                  "/a\u2028b", "/a\u2029b", "/a\ud800b", "/" + "a" * 4096])
def test_t1_invalid_paths_are_usage_for_head_dir_and_selector(path):
    usage(fail(("--head-dir", path, "--alias", "east")))
    usage(fail(("--alias", "east"), {"KLI_HEAD_DIR": path}))
    usage(fail(BASE + ("--node", path)))
    usage(fail(BASE, {"KLI_NODE": path}))


@pytest.mark.parametrize("path", ["/srv/$HOME", "/srv/${NAME}", "/$", "/a/$x$y/b"])
def test_t1_dollar_is_literal_never_expanded(pdir, monkeypatch, path):
    """W-73/Q1 (architect #3699): no expansion means never interpolate; a
    literal dollar is kept unchanged, with no HOME or other variable lookup."""
    monkeypatch.setenv("HOME", "/ambient/home")
    monkeypatch.setenv("NAME", "ambient")
    environ = {"HOME": "/explicit/home", "NAME": "explicit"}
    assert R(("--head-dir", path, "--alias", "east"), environ=environ)["head_dir"] == path
    assert R(("--alias", "east"), environ={**environ, "KLI_HEAD_DIR": path})["head_dir"] == path
    assert R(("--node", profile(pdir, head_dir=path)), environ=environ)["head_dir"] == path


def test_t1_path_length_bounds():
    longest = "/" + "a" * 4095
    assert R(("--head-dir", longest, "--alias", "east"), environ={})["head_dir"] == longest
    assert R(("--head-dir", "/a", "--alias", "east"), environ={})["head_dir"] == "/a"


def test_t1_no_name_base_or_port_environment_aliases():
    environ = {"KLI_HEAD_DIR": "/virtual/east", "KLI_KEYSTORE_NAME": "other", "KLI_KEYSTORE_BASE": "other",
               "KLI_NAME": "other", "KLI_BASE": "other", "KLI_ALIAS": "other", "KLI_HTTP": "7001",
               "KLI_TCP": "7002", "KLI_HTTP_PORT": "7003", "KLI_TCP_PORT": "7004"}
    assert dict(R(("--alias", "east"), environ=environ)) == {
        "head_dir": "/virtual/east", "name": "witness", "base": "", "alias": "east",
        "http_port": 5631, "tcp_port": 5632}


def test_t1_no_ambient_environment_or_sys_argv(monkeypatch, pdir):
    monkeypatch.setenv("KLI_HEAD_DIR", "/ambient/head")
    monkeypatch.setenv("KLI_NODE", profile(pdir))
    monkeypatch.setattr(sys, "argv", ["kli", "--head-dir", "/ambient", "--alias", "ambient"])
    usage(fail(("--alias", "east")))
    assert R(BASE, environ={})["alias"] == "east"


def test_t1_type_errors_for_wrong_containers():
    for argv in (["--alias", "east"], ("--alias", 5), None, "--alias east"):
        with pytest.raises(TypeError):
            R(argv, environ={})
    for environ in (None, [("KLI_HEAD_DIR", "/v")], {"KLI_HEAD_DIR": b"/v"}, {"KLI_NODE": 1}):
        with pytest.raises(TypeError):
            R(BASE, environ=environ)
    with pytest.raises(TypeError):
        R(BASE)                                    # environ is keyword-only and required


# ---------------------------------------------------------------------------
# T1 · the selected profile file
# ---------------------------------------------------------------------------

def test_t1_valid_profile_resolves_and_is_validated_even_when_fully_overridden(pdir):
    prof = profile(pdir)
    assert dict(R(("--node", prof), environ={})) == {
        "head_dir": "/srv/nodes/east", "name": "witness", "base": "", "alias": "east",
        "http_port": 5631, "tcp_port": None}
    everything = ("--node", None, "--head-dir", "/c", "--name", "c", "--base", "c", "--alias", "c",
                  "--http", "7001", "--tcp", "7002")
    bad = profile(pdir, fname="bad.json", extra="field")
    usage(fail(tuple(bad if t is None else t for t in everything)))
    assert R(tuple(prof if t is None else t for t in everything), environ={})["alias"] == "c"


def test_t1_absent_selected_file_has_no_fallback(pdir):
    other = profile(pdir, fname="other.json")
    for path in (os.path.join(pdir, "absent.json"), os.path.join(pdir, "no-dir", "node.json"),
                 os.path.join(other, "node.json")):
        err = fail(("--node", path), {"KLI_NODE": other})
        expect(err, "INPUT_FILE_NOT_FOUND", Category.NOT_FOUND, 3)
        assert err.resource_type == "file"


def test_t1_size_boundary_65536_accepts_and_65537_rejects(pdir):
    raw = json.dumps(VALID).encode()
    ok = write(os.path.join(pdir, "max.json"), raw + b" " * (65536 - len(raw)))
    big = write(os.path.join(pdir, "big.json"), raw + b" " * (65537 - len(raw)))
    assert os.path.getsize(ok) == 65536 and os.path.getsize(big) == 65537
    assert R(("--node", ok), environ={})["alias"] == "east"
    usage(fail(("--node", big)))


@pytest.mark.parametrize("label,raw", [
    ("bom", b"\xef\xbb\xbf" + json.dumps(VALID).encode()),
    ("invalid-utf8", json.dumps(VALID).encode().replace(b'"east"', b'"e\xffst"')),
    ("utf16", json.dumps(VALID).encode("utf-16")),
    ("duplicate-key", json.dumps(VALID).encode().replace(b'"alias": "east"', b'"alias": "east", "alias": "east"')),
    ("nested-duplicate", json.dumps({**VALID, "x": 1}).encode().replace(b'"x": 1', b'"x": {"a": 1, "a": 1}')),
    ("nan", json.dumps(VALID).encode().replace(b'"http_port": 5631', b'"http_port": NaN')),
    ("infinity", json.dumps(VALID).encode().replace(b'"http_port": 5631', b'"http_port": Infinity')),
    ("huge-float", json.dumps(VALID).encode().replace(b'"http_port": 5631', b'"http_port": 1e400')),
    ("float-port", json.dumps(VALID).encode().replace(b'"http_port": 5631', b'"http_port": 5631.0')),
    ("bool-port", json.dumps({**VALID, "http_port": True}).encode()),
    ("string-port", json.dumps({**VALID, "http_port": "5631"}).encode()),
    ("trailing", json.dumps(VALID).encode() + b" x"),
    ("two-documents", json.dumps(VALID).encode() + json.dumps(VALID).encode()),
    ("malformed", json.dumps(VALID).encode()[:-1]),
    ("recursion", b'{"x": ' + b"[" * 20000 + b"]" * 20000 + b"}"),
    ("top-level-array", b"[]"),
    ("empty", b""),
    ("unknown-key", json.dumps({**VALID, "host": "0.0.0.0"}).encode()),
    ("secret-field", json.dumps({**VALID, "passcode": SECRET}).encode()),
    ("missing-key", json.dumps({k: v for k, v in VALID.items() if k != "tcp_port"}).encode()),
    ("schema-version", json.dumps({**VALID, "schema_version": "2"}).encode()),
    ("role", json.dumps({**VALID, "role": "watcher"}).encode()),
    ("tilde-head", json.dumps({**VALID, "head_dir": "/srv/~east"}).encode()),
    ("traversal-head", json.dumps({**VALID, "head_dir": "/srv/../east"}).encode()),
    ("relative-head", json.dumps({**VALID, "head_dir": "srv/east"}).encode()),
    ("surrogate-head", json.dumps({**VALID, "head_dir": "/srv/\ud800"}).encode()),
    ("equal-ports", json.dumps({**VALID, "tcp_port": 5631}).encode()),
    ("zero-port", json.dumps({**VALID, "http_port": 0}).encode()),
    ("bad-component", json.dumps({**VALID, "alias": "-east"}).encode()),
])
def test_t1_strict_profile_content_is_usage(pdir, label, raw):
    path = write(os.path.join(pdir, label + ".json"), raw)
    err = fail(("--node", path))
    usage(err)
    text = json.dumps(err.to_error_object()) + str(err) + repr(err)
    assert SECRET not in text and path not in text and pdir not in text


def test_t1_fifo_is_refused_before_open_without_blocking(pdir):
    fifo = os.path.join(pdir, "node.json")
    os.mkfifo(fifo, 0o600)
    box = {}
    t = threading.Thread(target=lambda: box.setdefault("err", _catch(("--node", fifo))), daemon=True)
    t.start()
    t.join(10)
    assert not t.is_alive(), "the parser blocked on a FIFO"
    expect(box["err"], "INVALID_PERMISSIONS", Category.AUTH, 4)


def _catch(argv):
    try:
        R(argv, environ={})
    except KliError as err:
        return err
    return None


def test_t1_hard_link_symlink_directory_and_modes_are_refused(pdir):
    target = profile(pdir, fname="target.json")
    hard = os.path.join(pdir, "hard.json")
    os.link(target, hard)
    expect(fail(("--node", hard)), "INVALID_PERMISSIONS", Category.AUTH, 4)
    os.unlink(hard)

    link = os.path.join(pdir, "link.json")
    os.symlink(target, link)
    expect(fail(("--node", link)), "INVALID_PERMISSIONS", Category.AUTH, 4)

    real = os.path.join(pdir, "real")
    os.mkdir(real, 0o700)
    profile(real)
    os.symlink(real, os.path.join(pdir, "alias-dir"))
    expect(fail(("--node", os.path.join(pdir, "alias-dir", "node.json"))), "INVALID_PERMISSIONS", Category.AUTH, 4)

    os.mkdir(os.path.join(pdir, "dir.json"), 0o700)
    expect(fail(("--node", os.path.join(pdir, "dir.json"))), "INVALID_PERMISSIONS", Category.AUTH, 4)

    for mode in (0o620, 0o602, 0o622):
        leaf = profile(pdir, fname=f"mode-{mode:o}.json", mode=mode)
        expect(fail(("--node", leaf)), "INVALID_PERMISSIONS", Category.AUTH, 4)
    assert R(("--node", profile(pdir, fname="readonly.json", mode=0o400)), environ={})["alias"] == "east"


@pytest.mark.parametrize("mode", [0o770, 0o707, 0o730, 0o703])
def test_t1_unsafe_ancestor_is_refused(pdir, mode):
    sub = os.path.join(pdir, "open")
    os.mkdir(sub, 0o700)
    prof = profile(sub)
    os.chmod(sub, mode)
    try:
        expect(fail(("--node", prof)), "INVALID_PERMISSIONS", Category.AUTH, 4)
    finally:
        os.chmod(sub, 0o700)


def test_t1_foreign_owner_is_refused(pdir, monkeypatch):
    prof = profile(pdir)
    real = os.geteuid()
    monkeypatch.setattr(na.os, "geteuid", lambda: real + 4242)
    expect(fail(("--node", prof)), "INVALID_PERMISSIONS", Category.AUTH, 4)


def _wrap(monkeypatch, name, after=None, before=None):
    real = getattr(os, name)
    state = {"done": False}

    def wrapper(*args, **kwargs):
        if before and not state["done"] and before(*args, **kwargs):
            state["done"] = True
        result = real(*args, **kwargs)
        if after and not state["done"]:
            state["done"] = True
            after()
        return result

    monkeypatch.setattr(os, name, wrapper)
    return state


def test_t1_replacement_during_read_is_invalid_state(pdir, monkeypatch):
    prof = profile(pdir)
    spare = profile(pdir, fname="spare.json")
    state = _wrap(monkeypatch, "read", after=lambda: os.replace(spare, prof))
    expect(fail(("--node", prof)), "INVALID_STATE", Category.CONFLICT, 5)
    assert state["done"]


def test_t1_rename_aside_during_read_is_invalid_state(pdir, monkeypatch):
    """The read inode stays linked (moved aside), so only the by-name leaf
    recheck can observe that the selected name now holds another file."""
    prof = profile(pdir)
    spare = profile(pdir, fname="spare.json")

    def aside():
        os.rename(prof, prof + ".aside")
        os.rename(spare, prof)

    state = _wrap(monkeypatch, "read", after=aside)
    expect(fail(("--node", prof)), "INVALID_STATE", Category.CONFLICT, 5)
    assert state["done"]


def test_t1_replacement_between_check_and_open_is_invalid_state(pdir, monkeypatch):
    prof = profile(pdir)
    spare = profile(pdir, fname="spare.json")

    def swap(path, flags, *args, **kwargs):
        if path == "node.json" and kwargs.get("dir_fd") is not None:
            os.replace(spare, prof)
            return True
        return False

    state = _wrap(monkeypatch, "open", before=swap)
    expect(fail(("--node", prof)), "INVALID_STATE", Category.CONFLICT, 5)
    assert state["done"]


def test_t1_symlink_swapped_in_before_open_is_refused(pdir, monkeypatch):
    prof = profile(pdir)
    spare = profile(pdir, fname="spare.json")

    def swap(path, flags, *args, **kwargs):
        if path == "node.json" and kwargs.get("dir_fd") is not None:
            os.unlink(prof)
            os.symlink(spare, prof)
            return True
        return False

    _wrap(monkeypatch, "open", before=swap)
    err = fail(("--node", prof))
    assert err.code in ("INVALID_STATE", "INVALID_PERMISSIONS") and err.exit_code in (4, 5)


def test_t1_growth_during_read_is_invalid_state(pdir, monkeypatch):
    prof = profile(pdir)

    def grow():
        with open(prof, "ab") as f:
            f.write(b"   ")

    _wrap(monkeypatch, "read", after=grow)
    expect(fail(("--node", prof)), "INVALID_STATE", Category.CONFLICT, 5)


def test_t1_ancestor_replacement_during_read_is_invalid_state(pdir, monkeypatch):
    sub = os.path.join(pdir, "a")
    os.mkdir(sub, 0o700)
    prof = profile(sub)

    def swap_dir():
        os.rename(sub, sub + "-old")
        os.mkdir(sub, 0o700)
        profile(sub)

    _wrap(monkeypatch, "read", after=swap_dir)
    expect(fail(("--node", prof)), "INVALID_STATE", Category.CONFLICT, 5)


def test_t1_one_bounded_read_closed_descriptors_and_no_head_or_run_lookup(pdir, monkeypatch):
    root = os.path.join(pdir, "node-root")
    os.makedirs(os.path.join(root, "run"), 0o700)
    profiles = os.path.join(pdir, "profiles")
    os.mkdir(profiles, 0o700)
    prof = profile(profiles, head_dir=root)
    calls = {"read": [], "names": [], "opened": [], "closed": []}
    real = {n: getattr(os, n) for n in ("read", "open", "stat", "lstat", "close")}

    def read(fd, n):
        calls["read"].append(n)
        return real["read"](fd, n)

    def open_(path, *a, **k):
        calls["names"].append(path)
        fd = real["open"](path, *a, **k)
        calls["opened"].append(fd)
        return fd

    def stat_(path, *a, **k):
        calls["names"].append(path)
        return real["stat"](path, *a, **k)

    def lstat_(path, *a, **k):
        calls["names"].append(path)
        return real["lstat"](path, *a, **k)

    def close(fd):
        calls["closed"].append(fd)
        return real["close"](fd)

    for name, fn in (("read", read), ("open", open_), ("stat", stat_), ("lstat", lstat_), ("close", close)):
        monkeypatch.setattr(os, name, fn)
    before = open_fds()
    got = R(("--node", prof), environ={})
    for name, fn in real.items():
        monkeypatch.setattr(os, name, fn)
    assert got["head_dir"] == root
    assert calls["read"] == [na.PROFILE_READ_BOUND] == [65537]
    assert sorted(calls["opened"]) == sorted(calls["closed"])
    assert open_fds() == before
    allowed = {"/"} | set(prof.strip("/").split("/"))
    assert set(map(str, calls["names"])) <= allowed, set(map(str, calls["names"])) - allowed
    assert not any("node-root" in str(n) or str(n) == "run" for n in calls["names"])


@pytest.mark.parametrize("case", ["ok", "absent", "perms", "usage", "state"])
def test_t1_descriptors_are_closed_on_every_outcome(pdir, monkeypatch, case):
    prof = profile(pdir)
    argv = ("--node", prof)
    if case == "absent":
        argv = ("--node", os.path.join(pdir, "absent.json"))
    elif case == "perms":
        os.chmod(prof, 0o622)
    elif case == "usage":
        argv = ("--node", write(os.path.join(pdir, "bad.json"), b"{"))
    elif case == "state":
        spare = profile(pdir, fname="spare.json")
        _wrap(monkeypatch, "read", after=lambda: os.replace(spare, prof))
    before = open_fds()
    _catch(argv) if case != "ok" else R(argv, environ={})
    assert open_fds() == before


def test_t1_no_input_echo_in_any_failure(pdir):
    secret_dir = os.path.join(pdir, SECRET)
    os.mkdir(secret_dir, 0o700)
    cases = [
        ("--head-dir", "/" + SECRET + "/..", "--alias", "east"),
        BASE + ("--name", SECRET + "/x"),
        BASE + ("--" + SECRET, "x"),
        ("--node", os.path.join(secret_dir, "absent.json")),
        ("--node", write(os.path.join(secret_dir, "p.json"), json.dumps({**VALID, "alias": SECRET + "!"}))),
        ("--node", profile(secret_dir, fname="m.json", mode=0o622)),
        ("--head-dir", "/v"),
    ]
    for argv in cases:
        err = fail(argv, {"KLI_NODE": "/" + SECRET})
        text = json.dumps(err.to_error_object()) + str(err) + repr(err) + repr(err.args)
        assert SECRET not in text, argv
        assert err.message in na._MESSAGES.values()


def test_t1_no_cross_invocation_state(pdir):
    names = dict(vars(na))
    snapshot = {k: id(v) for k, v in names.items()}
    prof = profile(pdir, alias="first")
    first = R(("--node", prof), environ={})
    usage(fail(("--alias", "east")))                    # nothing remembered from the profile
    second = R(BASE, environ={})
    third = R(BASE, environ={})
    assert first["alias"] == "first" and second["alias"] == "east"
    assert second == third and second is not third
    assert {k: id(v) for k, v in vars(na).items()} == snapshot


# ---------------------------------------------------------------------------
# T5/T6 · lazy schema, filesystem denial, packaged resource
# ---------------------------------------------------------------------------

class _Denied(Exception):
    pass


@contextlib.contextmanager
def denied_filesystem(monkeypatch):
    """Deny every filesystem read entry point and resource lookup for the
    duration of the with-block only, recording each attempt so the positive
    control can prove the guard fires.

    The guard is armed and lifted inside the test body, never across a pytest
    phase boundary: pytest's own capture calls os.fstat between setup and call
    (pytest 9.2.0, FDCapture.snap), so a guard left armed by a fixture would
    deny pytest itself (W-75/Q1)."""
    tripped = []

    def guard(name):
        def deny(*args, **kwargs):
            tripped.append(name)
            raise _Denied(name)
        return deny

    with monkeypatch.context() as patch:
        for name in ("open", "stat", "lstat", "fstat", "read", "listdir", "scandir", "access", "readlink"):
            patch.setattr(os, name, guard("os." + name))
        patch.setattr(builtins, "open", guard("open"))
        patch.setattr(io, "open", guard("io.open"))
        patch.setattr(importlib.resources, "files", guard("resources.files"))
        yield tripped


def _outcome(argv, environ):
    try:
        return R(argv, environ=environ), None
    except BaseException as err:                          # noqa: BLE001 - examined after the guard is lifted
        return None, err


def test_t6_no_profile_path_resolves_with_every_filesystem_read_denied(monkeypatch):
    with denied_filesystem(monkeypatch) as tripped:
        got, err = _outcome(("--alias", "east", "--base", "", "--no-tcp"), {"KLI_HEAD_DIR": "/virtual/east"})
        _, missing = _outcome(("--alias", "east"), {})
    assert os.fstat is _REAL_FSTAT                        # lifted before any assertion or report
    assert tripped == [] and err is None, (tripped, type(err))
    assert got["head_dir"] == "/virtual/east"
    assert isinstance(missing, KliError) and missing.code == "INVALID_ARGUMENT"


def test_t6_positive_control_the_denial_fires_for_a_selected_profile(monkeypatch):
    with denied_filesystem(monkeypatch) as tripped:
        got, err = _outcome(BASE + ("--node", "/virtual/profile.json"), {})
    assert os.fstat is _REAL_FSTAT
    assert tripped, "the filesystem guard never fired"
    assert got is None and isinstance(err, KliError) and err.exit_code in (1, 4)   # fail closed


def test_t6_denial_guard_never_spans_a_pytest_phase(monkeypatch):
    """Regression for W-75/Q1: the guard is not active when the test body
    starts (so pytest's setup capture ran unguarded) and is fully lifted after
    the with-block, even when the block raises."""
    assert os.fstat is _REAL_FSTAT and builtins.open is _REAL_OPEN
    with pytest.raises(RuntimeError):
        with denied_filesystem(monkeypatch):
            assert os.fstat is not _REAL_FSTAT
            raise RuntimeError("leave the block abnormally")
    assert os.fstat is _REAL_FSTAT and builtins.open is _REAL_OPEN
    assert os.fstat(sys.stdout.fileno()) is not None      # what pytest's capture does next


def test_t6_profile_reads_are_limited_to_the_profile_ancestors_and_packaged_schema(pdir):
    prof = profile(pdir, head_dir=os.path.join(pdir, "node-root"))
    opened = []

    def hook(event, args):
        if event == "open" and active[0]:
            opened.append(os.fsdecode(args[0]) if isinstance(args[0], (str, bytes)) else args[0])

    active = [False]
    sys.addaudithook(hook)
    active[0] = True
    try:
        R(("--node", prof), environ={})
    finally:
        active[0] = False
    schema = str(resources.files(na.SCHEMA_PACKAGE).joinpath(na.SCHEMA_NAME))
    allowed = {"/", schema} | set(prof.strip("/").split("/"))
    assert set(map(str, opened)) <= allowed, set(map(str, opened)) - allowed
    assert schema in opened and "node.json" in opened


def test_t5_packaged_schema_is_byte_identical_draft_2020_12_and_private():
    data = resources.files(na.SCHEMA_PACKAGE).joinpath(na.SCHEMA_NAME).read_bytes()
    assert hashlib.sha256(data).hexdigest() == na.SCHEMA_SHA256 == \
        "bce5be600a30183feb525d7789fb63b87872b07419a39830d835454b63372f4e"
    doc = json.loads(data)
    assert doc["$schema"] == "https://json-schema.org/draft/2020-12/schema" and doc["$id"] == na.SCHEMA_URN
    jsonschema.Draft202012Validator.check_schema(doc)
    validator = na._schema_validator()
    assert validator.is_valid(VALID) and not validator.is_valid({**VALID, "x": 1})
    # A non-internal reference cannot be retrieved through the empty registry.
    with pytest.raises(Exception):
        type(validator)({"$ref": "https://example.invalid/x"}, registry=validator._registry).is_valid({})
    assert dict(catalog.SCHEMA_URNS) == PUBLIC_SCHEMA_URNS
    assert na.SCHEMA_URN not in catalog.SCHEMA_URNS


@pytest.mark.parametrize("damage", ["missing", "altered", "not-json"])
def test_t5_missing_or_corrupt_packaged_schema_fails_closed_as_internal(pdir, monkeypatch, damage):
    prof = profile(pdir)
    real_files = importlib.resources.files
    good = real_files(na.SCHEMA_PACKAGE).joinpath(na.SCHEMA_NAME).read_bytes()

    class Fake:
        def __init__(self, data):
            self.data = data

        def joinpath(self, name):
            return self

        def read_bytes(self):
            if self.data is None:
                raise FileNotFoundError(errno.ENOENT, "absent")
            return self.data

    data = {"missing": None, "altered": good.replace(b"65535", b"65534"), "not-json": b"{"}[damage]
    monkeypatch.setattr(importlib.resources, "files", lambda package: Fake(data))
    expect(fail(("--node", prof)), "INTERNAL_ERROR", Category.INTERNAL, 1)


def test_t5_public_catalog_urns_flags_and_revision_are_unchanged():
    assert catalog.catalog_revision() == PARENT_CATALOG_REVISION
    assert dict(catalog.SCHEMA_URNS) == PUBLIC_SCHEMA_URNS
    caps = catalog.capabilities()
    assert "node-profile" not in json.dumps(caps)            # the profile schema stays private
    selectors = ("--node", "--head-dir", "--no-tcp", "KLI_NODE", "KLI_HEAD_DIR")
    carriers = []
    for d in caps["commands"]:
        text = json.dumps(d)
        if any(token in text for token in selectors):
            carriers.append(d["path"])
    # W-87/Q1 (#4087), W-91 (#4222): the selector flags and environment names
    # appear on the four upgraded node descriptors only. Only run and start
    # accept a profile, the environment and ports; status and stop take an
    # explicit --head-dir and nothing else for selection.
    # W-128 (W-128/Q2 ruling #5668): the five offline custody descriptors carry
    # an explicit --head-dir too (init also --no-tcp), never --node and never
    # an environment name; the catalog order interleaves them by path. W-133
    # (P8-CHO section B) adds the registrar and observer revise descriptors.
    assert carriers == sorted(NODE_LEAVES + CUSTODY_LEAVES)
    for path in CUSTODY_LEAVES:
        d = next(d for d in caps["commands"] if d["path"] == path)
        assert d["status"] == "upgraded"
        flags = {f for p in d["parameters"] for f in p["flags"]}
        assert all(p["env"] == [] for p in d["parameters"])
        selection = flags & {"--node", "--head-dir", "--no-tcp", "--http", "--tcp"}
        assert selection == ({"--head-dir", "--no-tcp", "--http", "--tcp"} if path == ["node", "init"]
                             else {"--head-dir"})
    for path in NODE_LEAVES:
        d = next(d for d in caps["commands"] if d["path"] == path)
        assert d["status"] == "upgraded"
        flags = {f for p in d["parameters"] for f in p["flags"]}
        env = {e for p in d["parameters"] for e in p["env"]}
        if path[1] in ("run", "start"):
            assert {"--node", "--head-dir", "--no-tcp", "--http", "--tcp"} <= flags
            assert env == {"KLI_NODE", "KLI_HEAD_DIR"}
        else:
            assert flags & {"--node", "--head-dir", "--no-tcp", "--http", "--tcp"} == {"--head-dir"}
            assert env == set()


def test_t5_selector_names_are_referenced_only_by_the_private_parser():
    src = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(na.__file__))))  # src/
    hits = []
    for dirpath, _, filenames in os.walk(src):
        for name in filenames:
            if name.endswith((".py", ".json")):
                path = os.path.join(dirpath, name)
                with open(path, "rb") as f:
                    data = f.read()
                if b"KLI_NODE" in data or b"KLI_HEAD_DIR" in data or b"node_addressing" in data:
                    hits.append(os.path.relpath(path, src))
    # W-87/Q1 (#4087), W-91 (#4222): the parser, the run and start descriptors
    # (the only leaves with environment selection) and the sole lazy
    # resolution caller, exactly.
    assert sorted(hits) == [os.path.join("keri", "cli", "commands", "node", "run.spec.json"),
                            os.path.join("keri", "cli", "commands", "node", "start.spec.json"),
                            os.path.join("keri", "cli", "common", "node_addressing.py"),
                            os.path.join("keri", "cli", "common", "node_options.py")]


_POISON_CHILD = r"""
import json, os, sys
poison = os.environ["W74_POISON_ROOT"]
hits = []
def hook(event, args):
    for a in args[:2]:
        if isinstance(a, (str, bytes)) and poison in os.fsdecode(a):
            hits.append(event)
sys.addaudithook(hook)
from keri.cli.kli import main
try:
    code = main(sys.argv[1:])
except SystemExit as e:
    code = e.code
import keri
tree = os.path.dirname(os.path.dirname(keri.__file__))
sys.stderr.write("\nW74-HITS " + json.dumps(hits) + " MODULE " + str("keri.cli.common.node_addressing" in sys.modules)
                 + " TREE " + tree + "\n")
sys.exit(code if isinstance(code, int) else 0)
"""


# W-104: the subprocesses import the tree under test (this checkout's src),
# never whatever an isolated interpreter would find on its own path.
_TREE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(na.__file__)))))


def _stable(stdout):
    """stdout with the per-run envelope timing (meta.duration_ms) removed."""
    out = []
    for line in stdout.splitlines():
        try:
            doc = json.loads(line)
        except ValueError:
            out.append(line)
            continue
        if isinstance(doc, dict) and isinstance(doc.get("meta"), dict):
            doc["meta"].pop("duration_ms", None)
        out.append(json.dumps(doc, sort_keys=True))
    return out


@pytest.mark.parametrize("argv", [
    ["--help"],
    ["capabilities", "--output", "json"],
    ["schema", "--output", "json"],
    ["schema", "witness", "--output", "json"],
    ["vc", "registry", "incept", "--describe", "--output", "json"],
    ["witness", "start", "--help"],
    ["init", "--help"],
])
def test_t5_help_and_discovery_never_load_a_poisoned_selector(pdir, tmp_path, argv):
    poison = os.path.join(pdir, "poison-root")
    os.mkdir(poison, 0o700)
    fifo = os.path.join(poison, "node.json")
    os.mkfifo(fifo, 0o600)

    def run(env_extra):
        env = {k: v for k, v in os.environ.items() if not k.startswith("KLI_") and k != "PYTHONPATH"}
        env.update({"NO_COLOR": "1", "W74_POISON_ROOT": poison, "PYTHONPATH": _TREE, **env_extra})
        r = subprocess.run([sys.executable, "-P", "-s", "-c", _POISON_CHILD, *argv], capture_output=True,
                           text=True, timeout=180, stdin=subprocess.DEVNULL, env=env, cwd=str(tmp_path))
        body, _, tail = r.stderr.rpartition("\nW74-HITS ")
        return r.returncode, _stable(r.stdout), body, tail.strip()

    clean = run({})
    poisoned = run({"KLI_NODE": fifo, "KLI_HEAD_DIR": poison})
    assert poisoned[:3] == clean[:3]
    assert poisoned[3] == clean[3] == "[] MODULE False TREE " + _TREE


def test_t5_execution_flags_do_not_retarget_an_existing_command(pdir, tmp_path):
    prof = profile(pdir)
    poison = os.path.join(pdir, "poison-root")
    os.mkdir(poison, 0o700)
    env = {k: v for k, v in os.environ.items() if not k.startswith("KLI_") and k != "PYTHONPATH"}
    env.update({"NO_COLOR": "1", "W74_POISON_ROOT": pdir, "PYTHONPATH": _TREE})
    r = subprocess.run([sys.executable, "-P", "-s", "-c", _POISON_CHILD, "status", "--node", prof, "--head-dir",
                        poison, "--output", "json"], capture_output=True, text=True, timeout=180,
                       stdin=subprocess.DEVNULL, env=env, cwd=str(tmp_path))
    assert r.returncode == 2
    assert json.loads(r.stdout)["error"]["category"] == "usage"
    assert r.stderr.rpartition("\nW74-HITS ")[2].strip() == "[] MODULE False TREE " + _TREE


# ---------------------------------------------------------------------------
# M · W-104 (M1 section N): the mailbox role
# ---------------------------------------------------------------------------

def test_m_witness_is_the_default_role_and_its_resolution_is_unchanged(pdir):
    for argv in (BASE, BASE + ("--no-tcp",), ("--node", profile(pdir))):
        assert R(argv, environ={}) == R(argv, environ={}, role="witness")
    assert dict(R(BASE, environ={})) == {"head_dir": "/virtual/east", "name": "witness", "base": "",
                                         "alias": "east", "http_port": 5631, "tcp_port": 5632}
    assert na.PROFILE_SCHEMAS["witness"] == ("1", na.SCHEMA_NAME, na.SCHEMA_URN, na.SCHEMA_SHA256)


@pytest.mark.parametrize("role", ["", "Mailbox", "Watcher", "Registrar", "registrar ", "Observer", "observer ",
                                  "backer", "registry", None, 1, b"mailbox", b"watcher", b"registrar",
                                  b"observer"])
def test_m_role_must_be_one_of_the_five_admitted_roles(role):
    with pytest.raises(TypeError):
        R(BASE, environ={}, role=role)


def test_m_explicit_mailbox_address_resolves_in_memory_with_tcp_null(monkeypatch):
    with denied_filesystem(monkeypatch) as tripped:
        got, err = _outcome_role(MBX, {"KLI_HEAD_DIR": "/virtual/other"}, "mailbox")
    assert os.fstat is _REAL_FSTAT
    assert tripped == [] and err is None, (tripped, type(err))
    assert type(got) is MappingProxyType and tuple(got) == na.FIELDS
    assert dict(got) == {"head_dir": "/virtual/post", "name": "post", "base": "", "alias": "box",
                         "http_port": 5641, "tcp_port": None}


def _outcome_role(argv, environ, role):
    try:
        return R(argv, environ=environ, role=role), None
    except BaseException as err:                          # noqa: BLE001 - examined after the guard is lifted
        return None, err


@pytest.mark.parametrize("missing", ["--head-dir", "--name", "--base", "--alias", "--http", "--no-tcp"])
def test_m_without_a_profile_every_field_is_explicit_and_no_default_or_environment_stands_in(missing):
    argv = list(MBX)
    i = argv.index(missing)
    del argv[i:i + (1 if missing == "--no-tcp" else 2)]
    usage(fail(argv, {"KLI_HEAD_DIR": "/virtual/post"}, role="mailbox"))
    # the same tokens still resolve for a witness, through its defaults (unchanged)
    if missing not in ("--head-dir", "--alias"):
        assert R(tuple(argv), environ={}, role="witness")


@pytest.mark.parametrize("tcp", [("--tcp", "5642"), ("--tcp=5642",)])
def test_m_explicit_tcp_is_refused_for_a_mailbox(pdir, tcp):
    argv = tuple(a for a in MBX if a != "--no-tcp") + tcp
    usage(fail(argv, role="mailbox"))
    usage(fail(("--node", profile(pdir, VALID2)) + tcp, role="mailbox"))


def test_m_matching_v2_profile_resolves_with_explicit_overrides_winning_and_tcp_null(pdir):
    prof = profile(pdir, VALID2)
    assert dict(R(("--node", prof), environ={}, role="mailbox")) == {k: VALID2[k] for k in na.FIELDS}
    over = R(("--node", prof, "--head-dir", "/virtual/x", "--name", "n2", "--base", "", "--alias", "a2",
              "--http", "7001", "--no-tcp"), environ={"KLI_HEAD_DIR": "/virtual/env"}, role="mailbox")
    assert dict(over) == {"head_dir": "/virtual/x", "name": "n2", "base": "", "alias": "a2", "http_port": 7001,
                          "tcp_port": None}
    # explicit head over KLI_HEAD_DIR over the profile head; --node over KLI_NODE
    env_head = R(("--node", prof), environ={"KLI_HEAD_DIR": "/virtual/env"}, role="mailbox")
    assert env_head["head_dir"] == "/virtual/env" and env_head["tcp_port"] is None
    other = profile(pdir, VALID2, fname="other.json", alias="other")
    assert R((), environ={"KLI_NODE": prof}, role="mailbox")["alias"] == "box"
    assert R(("--node", other), environ={"KLI_NODE": prof}, role="mailbox")["alias"] == "other"


@pytest.mark.parametrize("doc,role", [
    (VALID2, "witness"),                                         # a v2 profile cannot silently select mailbox
    ({**VALID2, "schema_version": "1"}, "witness"), ({**VALID2, "role": "witness"}, "witness"),
    (VALID, "mailbox"),                                          # a v1 profile is never overlaid into a mailbox
    ({**VALID, "schema_version": "2"}, "mailbox"), ({**VALID, "role": "mailbox"}, "mailbox"),
    ({**VALID2, "role": "witness", "schema_version": "1"}, "mailbox"),
    ({**VALID2, "tcp_port": 5632}, "mailbox"), ({**VALID2, "schema_version": 2}, "mailbox"),
    ({**VALID2, "role": ["mailbox"]}, "mailbox"), ({**VALID2, "extra": 1}, "mailbox"),
    ({k: v for k, v in VALID2.items() if k != "tcp_port"}, "mailbox"), ({**VALID2, "http_port": 5631.0}, "mailbox"),
    ({**VALID2, "http_port": True}, "mailbox"), ({**VALID2, "base": "a/b"}, "mailbox"),
    ({**VALID2, "head_dir": "/srv/../x"}, "mailbox"), ({**VALID2, "kind": "keri.node.ready"}, "mailbox")])
def test_m_role_and_version_are_checked_before_any_field_is_projected(pdir, doc, role):
    prof = write(os.path.join(pdir, "node.json"), json.dumps(doc))
    full = ("--node", prof) + tuple(a for a in MBX[:-1]) + (("--no-tcp",) if role == "mailbox" else ())
    usage(fail(("--node", prof), role=role))
    usage(fail(full, role=role))                     # even fully overridden, the wrong profile is refused


def test_m_role_check_precedes_projection(pdir, monkeypatch):
    prof = profile(pdir, VALID)
    seen = []
    real = na._validate_profile

    def spy(document, validator, role="witness"):
        seen.append((document["schema_version"], document["role"], role, validator.schema["$id"]))
        return real(document, validator, role)
    monkeypatch.setattr(na, "_validate_profile", spy)
    usage(fail(("--node", prof) + MBX[:-1], role="mailbox"))
    assert seen == [("1", "witness", "mailbox", "urn:keri:kli:node-profile:2")]


def test_m_mailbox_profile_uses_the_one_bounded_reader(pdir, monkeypatch):
    prof = profile(pdir, VALID2)
    reads = []
    real = os.read

    def read(fd, n):
        reads.append(n)
        return real(fd, n)
    monkeypatch.setattr(os, "read", read)
    before = open_fds()
    got = R(("--node", prof), environ={}, role="mailbox")
    monkeypatch.setattr(os, "read", real)
    assert reads == [na.PROFILE_READ_BOUND] and open_fds() == before
    assert type(got) is MappingProxyType and got["tcp_port"] is None
    big = json.dumps(VALID2).encode()
    over = write(os.path.join(pdir, "big.json"), big[:-1] + b" " * (na.PROFILE_LIMIT + 1 - len(big)) + b"}")
    usage(fail(("--node", over), role="mailbox"))


def test_m_packaged_v2_profile_schema_is_the_frozen_bytes_and_private():
    _, name, urn, digest = na.PROFILE_SCHEMAS["mailbox"]
    data = resources.files(na.SCHEMA_PACKAGE).joinpath(name).read_bytes()
    assert (name, urn) == ("node-profile-v2.schema.json", "urn:keri:kli:node-profile:2")
    assert (len(data), hashlib.sha256(data).hexdigest()) == \
        (1322, "9ccfd76ab0c1ffc686ecc817fafaa00739bf1d634d91112d005ab084a416c9f3") == (len(data), digest)
    doc = json.loads(data)
    jsonschema.Draft202012Validator.check_schema(doc)
    validator = na._schema_validator("mailbox")
    assert validator.is_valid(VALID2) and not validator.is_valid(VALID)
    assert not validator.is_valid({**VALID2, "tcp_port": 5632})
    assert urn not in catalog.SCHEMA_URNS and dict(catalog.SCHEMA_URNS) == PUBLIC_SCHEMA_URNS


@pytest.mark.parametrize("damage", ["missing", "altered", "not-json", "wrong-id"])
def test_m_missing_or_corrupt_v2_profile_schema_fails_closed_as_internal(pdir, monkeypatch, damage):
    prof = profile(pdir, VALID2)
    name = na.PROFILE_SCHEMAS["mailbox"][1]
    real_files = importlib.resources.files
    good = real_files(na.SCHEMA_PACKAGE).joinpath(name).read_bytes()
    data = {"missing": None, "altered": good.replace(b"65535", b"65534"), "not-json": b"{",
            "wrong-id": good.replace(b"node-profile:2", b"node-profile:1")}[damage]

    class Fake:
        def joinpath(self, joined):
            assert joined == name                       # only the mailbox schema is consulted
            return self

        def read_bytes(self):
            if data is None:
                raise FileNotFoundError(errno.ENOENT, "absent")
            return data

    monkeypatch.setattr(importlib.resources, "files", lambda package: Fake())
    expect(fail(("--node", prof), role="mailbox"), "INTERNAL_ERROR", Category.INTERNAL, 1)


def test_m_mailbox_failures_never_echo_input(pdir):
    secret_dir = os.path.join(pdir, SECRET)
    os.mkdir(secret_dir, 0o700)
    cases = [MBX[:-1], MBX + ("--tcp", SECRET), ("--node", profile(secret_dir, VALID, fname="v1.json")),
             ("--node", write(os.path.join(secret_dir, "p.json"), json.dumps({**VALID2, "alias": SECRET + "!"})))]
    for argv in cases:
        err = fail(argv, {"KLI_NODE": "/" + SECRET}, role="mailbox")
        text = json.dumps(err.to_error_object()) + str(err) + repr(err) + repr(err.args)
        assert SECRET not in text, argv
        assert err.message in na._MESSAGES.values()


# ---------------------------------------------------------------------------
# W · W-119 (W1 section N): the watcher role, on the mailbox terms with v3
# ---------------------------------------------------------------------------

def test_w_watcher_profile_schema_entry_and_the_roles():
    assert na.ROLES[:3] == ("witness", "mailbox", "watcher") and {"mailbox", "watcher"} <= na.EXPLICIT_ROLES
    assert na.PROFILE_SCHEMAS["watcher"] == (
        "3", "node-profile-v3.schema.json", "urn:keri:kli:node-profile:3",
        "744b979c2a9548cf634c4ec148e169659bea3bfa407fc2297ad545fff64c484a")


def test_w_explicit_watcher_address_resolves_in_memory_with_tcp_null(monkeypatch):
    with denied_filesystem(monkeypatch) as tripped:
        got, err = _outcome_role(WATCH, {"KLI_HEAD_DIR": "/virtual/other"}, "watcher")
    assert os.fstat is _REAL_FSTAT
    assert tripped == [] and err is None, (tripped, type(err))
    assert type(got) is MappingProxyType and tuple(got) == na.FIELDS
    assert dict(got) == {"head_dir": "/virtual/watch", "name": "watch", "base": "", "alias": "eye",
                         "http_port": 5651, "tcp_port": None}


@pytest.mark.parametrize("missing", ["--head-dir", "--name", "--base", "--alias", "--http", "--no-tcp"])
def test_w_without_a_profile_every_field_is_explicit_and_no_default_or_environment_stands_in(missing):
    argv = list(WATCH)
    i = argv.index(missing)
    del argv[i:i + (1 if missing == "--no-tcp" else 2)]
    usage(fail(argv, {"KLI_HEAD_DIR": "/virtual/watch"}, role="watcher"))
    if missing not in ("--head-dir", "--alias"):
        assert R(tuple(argv), environ={}, role="witness")         # the witness defaults are unchanged


@pytest.mark.parametrize("tcp", [("--tcp", "5642"), ("--tcp=5642",)])
def test_w_explicit_tcp_is_refused_for_a_watcher_even_after_overrides(pdir, tcp):
    argv = tuple(a for a in WATCH if a != "--no-tcp") + tcp
    usage(fail(argv, role="watcher"))
    usage(fail(("--node", profile(pdir, VALID3)) + tcp, role="watcher"))
    usage(fail(("--node", profile(pdir, VALID3, fname="b.json")) + WATCH[:-1] + tcp, role="watcher"))


def test_w_matching_v3_profile_resolves_with_explicit_overrides_winning_and_tcp_null(pdir):
    prof = profile(pdir, VALID3)
    assert dict(R(("--node", prof), environ={}, role="watcher")) == {k: VALID3[k] for k in na.FIELDS}
    over = R(("--node", prof, "--head-dir", "/virtual/x", "--name", "n2", "--base", "", "--alias", "a2",
              "--http", "7001", "--no-tcp"), environ={"KLI_HEAD_DIR": "/virtual/env"}, role="watcher")
    assert dict(over) == {"head_dir": "/virtual/x", "name": "n2", "base": "", "alias": "a2", "http_port": 7001,
                          "tcp_port": None}
    # explicit head over KLI_HEAD_DIR over the profile head; --node over KLI_NODE
    env_head = R(("--node", prof), environ={"KLI_HEAD_DIR": "/virtual/env"}, role="watcher")
    assert env_head["head_dir"] == "/virtual/env" and env_head["tcp_port"] is None
    other = profile(pdir, VALID3, fname="other.json", alias="other")
    assert R((), environ={"KLI_NODE": prof}, role="watcher")["alias"] == "eye"
    assert R(("--node", other), environ={"KLI_NODE": prof}, role="watcher")["alias"] == "other"


@pytest.mark.parametrize("doc,role", [
    (VALID3, "witness"), (VALID3, "mailbox"),                    # a v3 profile never selects another role
    (VALID2, "watcher"), (VALID, "watcher"),                     # nor is another role's profile overlaid
    ({**VALID3, "schema_version": "2"}, "watcher"), ({**VALID3, "role": "mailbox"}, "watcher"),
    ({**VALID3, "schema_version": "2", "role": "mailbox"}, "watcher"),
    ({**VALID2, "schema_version": "3"}, "watcher"), ({**VALID2, "role": "watcher"}, "watcher"),
    ({**VALID3, "tcp_port": 5633}, "watcher"), ({**VALID3, "schema_version": 3}, "watcher"),
    ({**VALID3, "role": ["watcher"]}, "watcher"), ({**VALID3, "extra": 1}, "watcher"),
    ({k: v for k, v in VALID3.items() if k != "tcp_port"}, "watcher"), ({**VALID3, "http_port": 5632.0}, "watcher"),
    ({**VALID3, "http_port": True}, "watcher"), ({**VALID3, "base": "a/b"}, "watcher"),
    ({**VALID3, "head_dir": "/srv/../x"}, "watcher"), ({**VALID3, "kind": "keri.node.ready"}, "watcher")])
def test_w_role_and_version_are_checked_before_any_field_is_projected(pdir, doc, role):
    prof = write(os.path.join(pdir, "node.json"), json.dumps(doc))
    full = ("--node", prof) + tuple(a for a in WATCH[:-1]) + (("--no-tcp",) if role != "witness" else ())
    usage(fail(("--node", prof), role=role))
    usage(fail(full, role=role))                     # even fully overridden, the wrong profile is refused


def test_w_role_check_precedes_projection(pdir, monkeypatch):
    prof = profile(pdir, VALID2)
    seen = []
    real = na._validate_profile

    def spy(document, validator, role="witness"):
        seen.append((document["schema_version"], document["role"], role, validator.schema["$id"]))
        return real(document, validator, role)
    monkeypatch.setattr(na, "_validate_profile", spy)
    usage(fail(("--node", prof) + WATCH[:-1], role="watcher"))
    assert seen == [("2", "mailbox", "watcher", "urn:keri:kli:node-profile:3")]


def test_w_watcher_profile_uses_the_one_bounded_reader(pdir, monkeypatch):
    prof = profile(pdir, VALID3)
    reads = []
    real = os.read

    def read(fd, n):
        reads.append(n)
        return real(fd, n)
    monkeypatch.setattr(os, "read", read)
    before = open_fds()
    got = R(("--node", prof), environ={}, role="watcher")
    monkeypatch.setattr(os, "read", real)
    assert reads == [na.PROFILE_READ_BOUND] and open_fds() == before
    assert type(got) is MappingProxyType and got["tcp_port"] is None
    big = json.dumps(VALID3).encode()
    over = write(os.path.join(pdir, "big.json"), big[:-1] + b" " * (na.PROFILE_LIMIT + 1 - len(big)) + b"}")
    usage(fail(("--node", over), role="watcher"))


def test_w_packaged_v3_profile_schema_is_the_frozen_bytes_and_private():
    _, name, urn, digest = na.PROFILE_SCHEMAS["watcher"]
    data = resources.files(na.SCHEMA_PACKAGE).joinpath(name).read_bytes()
    assert (name, urn) == ("node-profile-v3.schema.json", "urn:keri:kli:node-profile:3")
    assert (len(data), hashlib.sha256(data).hexdigest()) == \
        (1322, "744b979c2a9548cf634c4ec148e169659bea3bfa407fc2297ad545fff64c484a") == (len(data), digest)
    doc = json.loads(data)
    jsonschema.Draft202012Validator.check_schema(doc)
    validator = na._schema_validator("watcher")
    assert validator.is_valid(VALID3) and not validator.is_valid(VALID2) and not validator.is_valid(VALID)
    assert not validator.is_valid({**VALID3, "tcp_port": 5632})
    assert urn not in catalog.SCHEMA_URNS and dict(catalog.SCHEMA_URNS) == PUBLIC_SCHEMA_URNS


@pytest.mark.parametrize("damage", ["missing", "altered", "not-json", "wrong-id"])
def test_w_missing_or_corrupt_v3_profile_schema_fails_closed_as_internal(pdir, monkeypatch, damage):
    prof = profile(pdir, VALID3)
    name = na.PROFILE_SCHEMAS["watcher"][1]
    real_files = importlib.resources.files
    good = real_files(na.SCHEMA_PACKAGE).joinpath(name).read_bytes()
    data = {"missing": None, "altered": good.replace(b"65535", b"65534"), "not-json": b"{",
            "wrong-id": good.replace(b"node-profile:3", b"node-profile:2")}[damage]

    class Fake:
        def joinpath(self, joined):
            assert joined == name                       # only the watcher schema is consulted
            return self

        def read_bytes(self):
            if data is None:
                raise FileNotFoundError(errno.ENOENT, "absent")
            return data

    monkeypatch.setattr(importlib.resources, "files", lambda package: Fake())
    expect(fail(("--node", prof), role="watcher"), "INTERNAL_ERROR", Category.INTERNAL, 1)


def test_w_watcher_failures_never_echo_input(pdir):
    secret_dir = os.path.join(pdir, SECRET)
    os.mkdir(secret_dir, 0o700)
    cases = [WATCH[:-1], WATCH + ("--tcp", SECRET), ("--node", profile(secret_dir, VALID2, fname="v2.json")),
             ("--node", write(os.path.join(secret_dir, "p.json"), json.dumps({**VALID3, "alias": SECRET + "!"})))]
    for argv in cases:
        err = fail(argv, {"KLI_NODE": "/" + SECRET}, role="watcher")
        text = json.dumps(err.to_error_object()) + str(err) + repr(err) + repr(err.args)
        assert SECRET not in text, argv
        assert err.message in na._MESSAGES.values()


def test_w_mailbox_and_witness_resolution_are_unchanged_by_the_watcher(pdir):
    assert dict(R(MBX, environ={}, role="mailbox")) == {"head_dir": "/virtual/post", "name": "post", "base": "",
                                                        "alias": "box", "http_port": 5641, "tcp_port": None}
    assert dict(R(("--node", profile(pdir, VALID2)), environ={}, role="mailbox")) == \
        {k: VALID2[k] for k in na.FIELDS}
    assert dict(R(("--node", profile(pdir, VALID, fname="w.json")), environ={})) == \
        {k: VALID[k] for k in na.FIELDS}


# ---------------------------------------------------------------------------
# G · W-136 (P8-CHO section N): the registrar role, on the mailbox terms with v4
# ---------------------------------------------------------------------------

def test_g_registrar_profile_schema_entry_and_the_roles():
    assert na.ROLES == ("witness", "mailbox", "watcher", "registrar", "observer")
    assert na.EXPLICIT_ROLES == {"mailbox", "watcher", "registrar", "observer"}
    assert na.PROFILE_SCHEMAS["registrar"] == (
        "4", "node-profile-v4.schema.json", "urn:keri:kli:node-profile:4",
        "d5fb31b1fcace15245bfd8a982c22e08cf9e06719a203e6b09db969c262c59d6")
    assert "backer" not in na.PROFILE_SCHEMAS                    # backer stays unsupported


def test_g_explicit_registrar_address_resolves_in_memory_with_tcp_null(monkeypatch):
    with denied_filesystem(monkeypatch) as tripped:
        got, err = _outcome_role(REG, {"KLI_HEAD_DIR": "/virtual/other"}, "registrar")
    assert os.fstat is _REAL_FSTAT
    assert tripped == [] and err is None, (tripped, type(err))
    assert type(got) is MappingProxyType and tuple(got) == na.FIELDS
    assert dict(got) == {"head_dir": "/virtual/pub", "name": "pub", "base": "", "alias": "reg",
                         "http_port": 5662, "tcp_port": None}


@pytest.mark.parametrize("missing", ["--head-dir", "--name", "--base", "--alias", "--http", "--no-tcp"])
def test_g_without_a_profile_all_six_fields_are_explicit_and_nothing_stands_in(missing):
    argv = list(REG)
    i = argv.index(missing)
    del argv[i:i + (1 if missing == "--no-tcp" else 2)]
    usage(fail(argv, {"KLI_HEAD_DIR": "/virtual/pub"}, role="registrar"))
    if missing not in ("--head-dir", "--alias"):
        assert R(tuple(argv), environ={}, role="witness")         # the witness defaults are unchanged


@pytest.mark.parametrize("tcp", [("--tcp", "5642"), ("--tcp=5642",), ("--tcp", "5662")])
def test_g_tcp_injection_is_refused_for_a_registrar_even_after_overrides(pdir, tcp):
    argv = tuple(a for a in REG if a != "--no-tcp") + tcp
    usage(fail(argv, role="registrar"))
    usage(fail(REG + tcp, role="registrar"))
    usage(fail(("--node", profile(pdir, VALID4)) + tcp, role="registrar"))
    usage(fail(("--node", profile(pdir, VALID4, fname="b.json")) + REG[:-1] + tcp, role="registrar"))


def test_g_matching_v4_profile_resolves_with_explicit_overrides_winning_and_tcp_null(pdir):
    prof = profile(pdir, VALID4)
    assert dict(R(("--node", prof), environ={}, role="registrar")) == {k: VALID4[k] for k in na.FIELDS}
    over = R(("--node", prof, "--head-dir", "/virtual/x", "--name", "n2", "--base", "", "--alias", "a2",
              "--http", "7001", "--no-tcp"), environ={"KLI_HEAD_DIR": "/virtual/env"}, role="registrar")
    assert dict(over) == {"head_dir": "/virtual/x", "name": "n2", "base": "", "alias": "a2", "http_port": 7001,
                          "tcp_port": None}
    # explicit head over KLI_HEAD_DIR over the profile head; --node over KLI_NODE (current precedence)
    env_head = R(("--node", prof), environ={"KLI_HEAD_DIR": "/virtual/env"}, role="registrar")
    assert env_head["head_dir"] == "/virtual/env" and env_head["tcp_port"] is None
    other = profile(pdir, VALID4, fname="other.json", alias="other")
    assert R((), environ={"KLI_NODE": prof}, role="registrar")["alias"] == "reg"
    assert R(("--node", other), environ={"KLI_NODE": prof}, role="registrar")["alias"] == "other"


@pytest.mark.parametrize("doc,role", [
    (VALID4, "witness"), (VALID4, "mailbox"), (VALID4, "watcher"),   # a v4 profile never selects another role
    (VALID3, "registrar"), (VALID2, "registrar"), (VALID, "registrar"),   # nor is another role's profile overlaid
    ({**VALID4, "schema_version": "3"}, "registrar"), ({**VALID4, "role": "watcher"}, "registrar"),
    ({**VALID4, "schema_version": "3", "role": "watcher"}, "registrar"),
    ({**VALID3, "schema_version": "4"}, "registrar"), ({**VALID3, "role": "registrar"}, "registrar"),
    ({**VALID4, "schema_version": "5", "role": "observer"}, "registrar"),
    ({**VALID4, "role": "observer"}, "registrar"), ({**VALID4, "schema_version": "5"}, "registrar"),
    ({**VALID4, "tcp_port": 5633}, "registrar"), ({**VALID4, "schema_version": 4}, "registrar"),
    ({**VALID4, "role": ["registrar"]}, "registrar"), ({**VALID4, "extra": 1}, "registrar"),
    ({k: v for k, v in VALID4.items() if k != "tcp_port"}, "registrar"),
    ({**VALID4, "http_port": 5632.0}, "registrar"), ({**VALID4, "http_port": True}, "registrar"),
    ({**VALID4, "base": "a/b"}, "registrar"), ({**VALID4, "head_dir": "/srv/../x"}, "registrar"),
    ({**VALID4, "kind": "keri.node.ready"}, "registrar")])
def test_g_role_and_version_are_checked_before_any_field_is_projected(pdir, doc, role):
    prof = write(os.path.join(pdir, "node.json"), json.dumps(doc))
    full = ("--node", prof) + tuple(a for a in REG[:-1]) + (("--no-tcp",) if role != "witness" else ())
    usage(fail(("--node", prof), role=role))
    usage(fail(full, role=role))                     # even fully overridden, the wrong profile is refused


def test_g_role_check_precedes_projection(pdir, monkeypatch):
    prof = profile(pdir, VALID3)
    seen = []
    real = na._validate_profile

    def spy(document, validator, role="witness"):
        seen.append((document["schema_version"], document["role"], role, validator.schema["$id"]))
        return real(document, validator, role)
    monkeypatch.setattr(na, "_validate_profile", spy)
    usage(fail(("--node", prof) + REG[:-1], role="registrar"))
    assert seen == [("3", "watcher", "registrar", "urn:keri:kli:node-profile:4")]


def test_g_registrar_profile_uses_the_one_bounded_reader(pdir, monkeypatch):
    prof = profile(pdir, VALID4)
    reads = []
    real = os.read

    def read(fd, n):
        reads.append(n)
        return real(fd, n)
    monkeypatch.setattr(os, "read", read)
    before = open_fds()
    got = R(("--node", prof), environ={}, role="registrar")
    monkeypatch.setattr(os, "read", real)
    assert reads == [na.PROFILE_READ_BOUND] and open_fds() == before
    assert type(got) is MappingProxyType and got["tcp_port"] is None


def test_g_packaged_v4_profile_schema_is_the_frozen_bytes_and_private():
    _, name, urn, digest = na.PROFILE_SCHEMAS["registrar"]
    data = resources.files(na.SCHEMA_PACKAGE).joinpath(name).read_bytes()
    assert (name, urn) == ("node-profile-v4.schema.json", "urn:keri:kli:node-profile:4")
    assert (len(data), hashlib.sha256(data).hexdigest()) == \
        (1326, "d5fb31b1fcace15245bfd8a982c22e08cf9e06719a203e6b09db969c262c59d6") == (len(data), digest)
    doc = json.loads(data)
    jsonschema.Draft202012Validator.check_schema(doc)
    validator = na._schema_validator("registrar")
    assert validator.is_valid(VALID4)
    assert not any(validator.is_valid(other) for other in (VALID3, VALID2, VALID))
    assert not validator.is_valid({**VALID4, "tcp_port": 5632})
    assert urn not in catalog.SCHEMA_URNS and dict(catalog.SCHEMA_URNS) == PUBLIC_SCHEMA_URNS
    assert "node-profile" not in json.dumps(catalog.capabilities())


@pytest.mark.parametrize("damage", ["missing", "altered", "not-json", "wrong-id", "v3-bytes"])
def test_g_missing_or_corrupt_v4_profile_schema_fails_closed_as_internal(pdir, monkeypatch, damage):
    prof = profile(pdir, VALID4)
    name = na.PROFILE_SCHEMAS["registrar"][1]
    real_files = importlib.resources.files
    good = real_files(na.SCHEMA_PACKAGE).joinpath(name).read_bytes()
    v3 = real_files(na.SCHEMA_PACKAGE).joinpath("node-profile-v3.schema.json").read_bytes()
    data = {"missing": None, "altered": good.replace(b"65535", b"65534"), "not-json": b"{",
            "wrong-id": good.replace(b"node-profile:4", b"node-profile:3"), "v3-bytes": v3}[damage]

    class Fake:
        def joinpath(self, joined):
            assert joined == name                       # only the registrar schema is consulted
            return self

        def read_bytes(self):
            if data is None:
                raise FileNotFoundError(errno.ENOENT, "absent")
            return data

    monkeypatch.setattr(importlib.resources, "files", lambda package: Fake())
    expect(fail(("--node", prof), role="registrar"), "INTERNAL_ERROR", Category.INTERNAL, 1)


def test_g_registrar_failures_never_echo_input(pdir):
    secret_dir = os.path.join(pdir, SECRET)
    os.mkdir(secret_dir, 0o700)
    cases = [REG[:-1], REG + ("--tcp", SECRET), ("--node", profile(secret_dir, VALID3, fname="v3.json")),
             ("--node", write(os.path.join(secret_dir, "p.json"), json.dumps({**VALID4, "alias": SECRET + "!"})))]
    for argv in cases:
        err = fail(argv, {"KLI_NODE": "/" + SECRET}, role="registrar")
        text = json.dumps(err.to_error_object()) + str(err) + repr(err) + repr(err.args)
        assert SECRET not in text, argv
        assert err.message in na._MESSAGES.values()


def test_g_other_roles_resolution_is_unchanged_by_the_registrar(pdir):
    assert dict(R(MBX, environ={}, role="mailbox"))["tcp_port"] is None
    assert dict(R(WATCH, environ={}, role="watcher"))["alias"] == "eye"
    assert dict(R(("--node", profile(pdir, VALID3)), environ={}, role="watcher")) == \
        {k: VALID3[k] for k in na.FIELDS}
    assert dict(R(("--node", profile(pdir, VALID, fname="w.json")), environ={})) == \
        {k: VALID[k] for k in na.FIELDS}


# ---------------------------------------------------------------------------
# O · W-139 (P8-CHO section N5): the observer role, on the mailbox terms with v5
# ---------------------------------------------------------------------------

def test_o_observer_profile_schema_entry_and_the_roles():
    assert na.ROLES[-1] == "observer" and "observer" in na.EXPLICIT_ROLES
    assert tuple(na.PROFILE_SCHEMAS) == na.ROLES
    assert na.PROFILE_SCHEMAS["observer"] == (
        "5", "node-profile-v5.schema.json", "urn:keri:kli:node-profile:5",
        "f7290c499f991cefecb466ee30ee8d6af3bf82eceaa5e78fe808e12ebacb253e")
    assert [v[0] for v in na.PROFILE_SCHEMAS.values()] == ["1", "2", "3", "4", "5"]


def test_o_explicit_observer_address_resolves_in_memory_with_tcp_null(monkeypatch):
    with denied_filesystem(monkeypatch) as tripped:
        got, err = _outcome_role(OBS, {"KLI_HEAD_DIR": "/virtual/other"}, "observer")
    assert os.fstat is _REAL_FSTAT
    assert tripped == [] and err is None, (tripped, type(err))
    assert type(got) is MappingProxyType and tuple(got) == na.FIELDS
    assert dict(got) == {"head_dir": "/virtual/obs", "name": "obs", "base": "", "alias": "seer",
                         "http_port": 5672, "tcp_port": None}


@pytest.mark.parametrize("missing", ["--head-dir", "--name", "--base", "--alias", "--http", "--no-tcp"])
def test_o_without_a_profile_all_six_fields_are_explicit_and_nothing_stands_in(missing):
    argv = list(OBS)
    i = argv.index(missing)
    del argv[i:i + (1 if missing == "--no-tcp" else 2)]
    usage(fail(argv, {"KLI_HEAD_DIR": "/virtual/obs"}, role="observer"))
    if missing not in ("--head-dir", "--alias"):
        assert R(tuple(argv), environ={}, role="witness")         # the witness defaults are unchanged


@pytest.mark.parametrize("tcp", [("--tcp", "5642"), ("--tcp=5642",), ("--tcp", "5672")])
def test_o_tcp_injection_is_refused_for_an_observer_even_after_overrides(pdir, tcp):
    argv = tuple(a for a in OBS if a != "--no-tcp") + tcp
    usage(fail(argv, role="observer"))
    usage(fail(OBS + tcp, role="observer"))
    usage(fail(("--node", profile(pdir, VALID5)) + tcp, role="observer"))
    usage(fail(("--node", profile(pdir, VALID5, fname="b.json")) + OBS[:-1] + tcp, role="observer"))


def test_o_matching_v5_profile_resolves_with_explicit_overrides_winning_and_tcp_null(pdir):
    prof = profile(pdir, VALID5)
    assert dict(R(("--node", prof), environ={}, role="observer")) == {k: VALID5[k] for k in na.FIELDS}
    over = R(("--node", prof, "--head-dir", "/virtual/x", "--name", "n2", "--base", "", "--alias", "a2",
              "--http", "7001", "--no-tcp"), environ={"KLI_HEAD_DIR": "/virtual/env"}, role="observer")
    assert dict(over) == {"head_dir": "/virtual/x", "name": "n2", "base": "", "alias": "a2", "http_port": 7001,
                          "tcp_port": None}
    # explicit head over KLI_HEAD_DIR over the profile head; --node over KLI_NODE (current precedence)
    env_head = R(("--node", prof), environ={"KLI_HEAD_DIR": "/virtual/env"}, role="observer")
    assert env_head["head_dir"] == "/virtual/env" and env_head["tcp_port"] is None
    other = profile(pdir, VALID5, fname="other.json", alias="other")
    assert R((), environ={"KLI_NODE": prof}, role="observer")["alias"] == "seer"
    assert R(("--node", other), environ={"KLI_NODE": prof}, role="observer")["alias"] == "other"


@pytest.mark.parametrize("doc,role", [
    (VALID5, "witness"), (VALID5, "mailbox"), (VALID5, "watcher"), (VALID5, "registrar"),   # v5 serves only an observer
    (VALID4, "observer"), (VALID3, "observer"), (VALID2, "observer"), (VALID, "observer"),  # nor is another overlaid
    ({**VALID5, "schema_version": "4"}, "observer"), ({**VALID5, "role": "registrar"}, "observer"),
    ({**VALID5, "schema_version": "4", "role": "registrar"}, "observer"),
    ({**VALID4, "schema_version": "5"}, "observer"), ({**VALID4, "role": "observer"}, "observer"),
    ({**VALID5, "schema_version": "6"}, "observer"), ({**VALID5, "schema_version": "6", "role": "backer"}, "observer"),
    ({**VALID5, "role": "backer"}, "observer"),
    ({**VALID5, "tcp_port": 5633}, "observer"), ({**VALID5, "schema_version": 5}, "observer"),
    ({**VALID5, "role": ["observer"]}, "observer"), ({**VALID5, "extra": 1}, "observer"),
    ({k: v for k, v in VALID5.items() if k != "tcp_port"}, "observer"),
    ({**VALID5, "http_port": 5632.0}, "observer"), ({**VALID5, "http_port": True}, "observer"),
    ({**VALID5, "base": "a/b"}, "observer"), ({**VALID5, "head_dir": "/srv/../x"}, "observer"),
    ({**VALID5, "kind": "keri.node.ready"}, "observer")])
def test_o_role_and_version_are_checked_before_any_field_is_projected(pdir, doc, role):
    prof = write(os.path.join(pdir, "node.json"), json.dumps(doc))
    full = ("--node", prof) + tuple(a for a in OBS[:-1]) + (("--no-tcp",) if role != "witness" else ())
    usage(fail(("--node", prof), role=role))
    usage(fail(full, role=role))                     # even fully overridden, the wrong profile is refused


def test_o_role_check_precedes_projection(pdir, monkeypatch):
    prof = profile(pdir, VALID4)
    seen = []
    real = na._validate_profile

    def spy(document, validator, role="witness"):
        seen.append((document["schema_version"], document["role"], role, validator.schema["$id"]))
        return real(document, validator, role)
    monkeypatch.setattr(na, "_validate_profile", spy)
    usage(fail(("--node", prof) + OBS[:-1], role="observer"))
    assert seen == [("4", "registrar", "observer", "urn:keri:kli:node-profile:5")]


def test_o_observer_profile_uses_the_one_bounded_reader(pdir, monkeypatch):
    prof = profile(pdir, VALID5)
    reads = []
    real = os.read

    def read(fd, n):
        reads.append(n)
        return real(fd, n)
    monkeypatch.setattr(os, "read", read)
    before = open_fds()
    got = R(("--node", prof), environ={}, role="observer")
    monkeypatch.setattr(os, "read", real)
    assert reads == [na.PROFILE_READ_BOUND] and open_fds() == before
    assert type(got) is MappingProxyType and got["tcp_port"] is None


def test_o_packaged_v5_profile_schema_is_the_frozen_bytes_and_private():
    _, name, urn, digest = na.PROFILE_SCHEMAS["observer"]
    data = resources.files(na.SCHEMA_PACKAGE).joinpath(name).read_bytes()
    assert (name, urn) == ("node-profile-v5.schema.json", "urn:keri:kli:node-profile:5")
    assert (len(data), hashlib.sha256(data).hexdigest()) == \
        (1324, "f7290c499f991cefecb466ee30ee8d6af3bf82eceaa5e78fe808e12ebacb253e") == (len(data), digest)
    doc = json.loads(data)
    jsonschema.Draft202012Validator.check_schema(doc)
    validator = na._schema_validator("observer")
    assert validator.is_valid(VALID5)
    assert not any(validator.is_valid(other) for other in (VALID4, VALID3, VALID2, VALID))
    assert not validator.is_valid({**VALID5, "tcp_port": 5632})
    assert not na._schema_validator("registrar").is_valid(VALID5)
    # the v1-v4 profile bytes stay frozen
    for role, size in (("mailbox", None), ("watcher", 1322), ("registrar", 1326)):
        other = resources.files(na.SCHEMA_PACKAGE).joinpath(na.PROFILE_SCHEMAS[role][1]).read_bytes()
        assert hashlib.sha256(other).hexdigest() == na.PROFILE_SCHEMAS[role][3]
        assert size is None or len(other) == size
    assert urn not in catalog.SCHEMA_URNS and dict(catalog.SCHEMA_URNS) == PUBLIC_SCHEMA_URNS
    assert "node-profile" not in json.dumps(catalog.capabilities())


@pytest.mark.parametrize("damage", ["missing", "altered", "not-json", "wrong-id", "v4-bytes"])
def test_o_missing_or_corrupt_v5_profile_schema_fails_closed_as_internal(pdir, monkeypatch, damage):
    prof = profile(pdir, VALID5)
    name = na.PROFILE_SCHEMAS["observer"][1]
    real_files = importlib.resources.files
    good = real_files(na.SCHEMA_PACKAGE).joinpath(name).read_bytes()
    v4 = real_files(na.SCHEMA_PACKAGE).joinpath("node-profile-v4.schema.json").read_bytes()
    data = {"missing": None, "altered": good.replace(b"65535", b"65534"), "not-json": b"{",
            "wrong-id": good.replace(b"node-profile:5", b"node-profile:4"), "v4-bytes": v4}[damage]

    class Fake:
        def joinpath(self, joined):
            assert joined == name                       # only the observer schema is consulted
            return self

        def read_bytes(self):
            if data is None:
                raise FileNotFoundError(errno.ENOENT, "absent")
            return data

    monkeypatch.setattr(importlib.resources, "files", lambda package: Fake())
    expect(fail(("--node", prof), role="observer"), "INTERNAL_ERROR", Category.INTERNAL, 1)


def test_o_observer_failures_never_echo_input(pdir):
    secret_dir = os.path.join(pdir, SECRET)
    os.mkdir(secret_dir, 0o700)
    cases = [OBS[:-1], OBS + ("--tcp", SECRET), ("--node", profile(secret_dir, VALID4, fname="v4.json")),
             ("--node", write(os.path.join(secret_dir, "p.json"), json.dumps({**VALID5, "alias": SECRET + "!"})))]
    for argv in cases:
        err = fail(argv, {"KLI_NODE": "/" + SECRET}, role="observer")
        text = json.dumps(err.to_error_object()) + str(err) + repr(err) + repr(err.args)
        assert SECRET not in text, argv
        assert err.message in na._MESSAGES.values()


def test_o_other_roles_resolution_is_unchanged_by_the_observer(pdir):
    assert dict(R(MBX, environ={}, role="mailbox"))["tcp_port"] is None
    assert dict(R(WATCH, environ={}, role="watcher"))["alias"] == "eye"
    assert dict(R(REG, environ={}, role="registrar"))["alias"] == "reg"
    assert dict(R(("--node", profile(pdir, VALID4)), environ={}, role="registrar")) == \
        {k: VALID4[k] for k in na.FIELDS}
    assert dict(R(("--node", profile(pdir, VALID, fname="w.json")), environ={})) == \
        {k: VALID[k] for k in na.FIELDS}
