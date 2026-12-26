# -*- encoding: utf-8 -*-
"""
tests.cli.test_node_custody_contract module

P8-P Wave 3 (W-129): the live contract of the five offline custody leaves,
``kli node init``, ``kli node provision``, ``kli node client provision``,
``kli node mailbox revise`` and ``kli node mailbox deny``, joined with the
existing online ``kli node run`` and ``start``/``status``/``stop``.

Every command is the venv's console script ``kli`` in a child process with a
private HOME and TMPDIR inside the test sandbox, so the installation lock
root, the stores, the fence and the listeners are real and disposable.
Descriptors are handed to the child with ``pass_fds``. The service seam is
the installed one; only the F7 network observer is injected (a
sitecustomize on PYTHONPATH that records and refuses socket and resolver
use). Evidence comes from independent temporary remote habitats.
"""
import hashlib
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from keri.cli.common import catalog
from tests.cli.services.test_node_admission import sandbox  # noqa: F401  (fixture)
from tests.cli.services import test_node_custody as tc
from tests.cli.services.test_node_witness import templates  # noqa: F401  (fixture)
from tests.cli.services.test_node_custody import (PASS, WRONG, canonical, free_port,  # noqa: F401
                                                  mailbox_manifest, remotes, watcher_manifest)

KLI = os.path.join(os.path.dirname(sys.executable), "kli")
NAME, BASE, ALIAS = "svc", "", "node"
ROLES = ("witness", "mailbox", "watcher")
INIT, PROVISION = ("node", "init"), ("node", "provision")
CLIENT, REVISE, DENY = ("node", "client", "provision"), ("node", "mailbox", "revise"), ("node", "mailbox", "deny")
CUSTODY = (INIT, PROVISION, CLIENT, REVISE, DENY)
SCHEMAS = {"manifest": ("caca043497e4f5b7b3fbc3118a10cdbb0e6f3283877794c96b08edbcb5457c22", 5935),
           "result": ("1654e062de664c65f68a2c041944218e48af4ec4a0988e3776452c13a96ed02e", 3078)}
EXIT = {"invalid_input": 2, "missing_resource": 3, "authentication": 4, "invalid_state": 5, "busy": 6,
        "deadline": 7, "needs_input": 8, "interrupted": 130, "internal": 1}


# ---------------------------------------------------------------------------
# The child process and its private inputs
# ---------------------------------------------------------------------------

def child_env(box, extra_path=None):
    home = os.path.join(box.root, "home")
    tmp = os.path.join(home, "tmp")
    os.makedirs(tmp, mode=0o700, exist_ok=True)
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home, "TMPDIR": tmp, "NO_COLOR": "1",
           "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
    for key in ("DYLD_FALLBACK_LIBRARY_PATH", "LD_LIBRARY_PATH", "PYTHONPATH"):
        if key in os.environ:
            env[key] = os.environ[key]
    if extra_path:
        env["PYTHONPATH"] = os.pathsep.join([extra_path] + ([env["PYTHONPATH"]] if "PYTHONPATH" in env else []))
    return env


class Res:
    def __init__(self, rc, out, err):
        self.rc, self.out, self.err = rc, out, err

    @property
    def env(self):
        lines = [line for line in self.out.splitlines() if line]
        assert len(lines) == 1, (self.rc, self.out, self.err[-600:])
        return json.loads(lines[0])

    @property
    def pair(self):
        e = self.env
        return None if e["ok"] else (e["error"]["category"], e["error"]["code"])


def kli(box, *argv, fds=(), timeout=180.0, extra_path=None, popen=False):
    proc = subprocess.Popen([KLI, *argv], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=child_env(box, extra_path), cwd=box.root, pass_fds=tuple(fds))
    if popen:
        return proc
    out, err = proc.communicate(timeout=timeout)
    return Res(proc.returncode, out.decode("utf-8"), err.decode("utf-8"))


_SEQ = [0]


def private(box, data=b"", mode=0o600):
    """A fresh private file outside every head and the lock root."""
    _SEQ[0] += 1
    d = os.path.join(box.root, "inputs")
    os.makedirs(d, mode=0o700, exist_ok=True)
    path = os.path.join(d, f"in-{_SEQ[0]}")
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
    os.write(fd, data)
    os.close(fd)
    return path


def passcode(box, value=PASS):
    return ["--passcode-file", private(box, value.encode())]


def address(R, *, name=NAME, base=BASE, alias=ALIAS):
    return ["--head-dir", R, "--name", name, "--base", base, "--alias", alias]


class Init:
    """kli node init with a private empty enrollment destination."""

    def __init__(self, box, R, role, http, tcp=None, *, pc=PASS, yes=True, output="json", extra=()):
        self.path = private(box)
        fd = os.open(self.path, os.O_WRONLY)
        try:
            ports = ["--http", str(http)] + (["--tcp", str(tcp)] if tcp is not None else ["--no-tcp"])
            argv = ["node", "init", *address(R), "--role", role, *ports, "--enrollment-fd", str(fd),
                    *(["--yes"] if yes else []), *(passcode(box, pc) if pc is not None else []), "--output", output,
                    *extra]
            self.res = kli(box, *argv, fds=(fd,))
        finally:
            os.close(fd)
        with open(self.path, "rb") as f:
            self.document = f.read()


def manifest_run(box, path, R, doc, *, role=None, aid=None, pc=PASS, yes=True, raw=None, extra=()):
    data = raw if raw is not None else canonical(doc)
    mpath = private(box, data)
    fd = os.open(mpath, os.O_RDONLY)
    try:
        argv = [*path, *address(R), *(["--role", role] if role else []), "--expected-aid", aid or doc["aid"],
                "--manifest-fd", str(fd), *(["--yes"] if yes else []), *(passcode(box, pc) if pc is not None else []),
                "--output", "json", *extra]
        return kli(box, *argv, fds=(fd,))
    finally:
        os.close(fd)


def head(box, label="R"):
    path = os.path.join(box.root, label)
    os.mkdir(path, 0o700)
    return path


def ports(role):
    return free_port(), (free_port() if role == "witness" else None)


def result_errors(path, data):
    import jsonschema
    schema = catalog.describe(path)["result_schema"]
    validator = jsonschema.Draft202012Validator(schema, registry=catalog.registry())
    return sorted(e.message for e in validator.iter_errors(data))


def init_ok(box, R, role, http, tcp):
    run = Init(box, R, role, http, tcp)
    assert run.res.rc == 0 and run.res.err == "", (run.res.out, run.res.err[-800:])
    env = run.res.env
    assert env["ok"] is True and env["command"] == "kli node init" and env["meta"]["exit_code"] == 0
    data = env["data"]
    assert result_errors(INIT, data) == []
    assert data == {"schema_version": "1", "operation": "init", "role": role, "aid": data["aid"],
                    "state": "pending"}
    return data["aid"], run.document


def provision_doc(remotes, role, aid):
    if role == "witness":
        return dict(schema_version="1", operation="provision", role="witness", aid=aid)
    if role == "mailbox":
        return mailbox_manifest(remotes, aid)[0]
    return watcher_manifest(remotes, aid, ports=(free_port(), free_port()))[0]


def provision_ok(box, R, role, aid, doc):
    res = manifest_run(box, PROVISION, R, doc, role=role)
    assert res.rc == 0 and res.err == "", (res.out, res.err[-800:])
    assert res.env["data"] == {"schema_version": "1", "operation": "provision", "role": role, "aid": aid,
                               "state": "provisioned"}
    assert result_errors(PROVISION, res.env["data"]) == []
    return res


def run_argv(R, role, aid, http, tcp, *extra, **names):
    p = ["--http", str(http)] + (["--tcp", str(tcp)] if tcp is not None else ["--no-tcp"])
    return ["--role", role, *address(R, **names), *p, "--expected-aid", aid, "--yes", *extra]


def failed(res, kind):
    assert res.rc == EXIT[kind], (res.rc, res.out, res.err[-600:])
    env = res.env
    assert env["ok"] is False and env["data"] is None and env["meta"]["exit_code"] == res.rc
    return env["error"]


def clean(res, *secrets):
    blob = (res.out + res.err).encode()
    for s in secrets:
        assert s.encode() not in blob


# ---------------------------------------------------------------------------
# F0: the frozen private schemas, generated twice, offline
# ---------------------------------------------------------------------------

def generate():
    """P8-P section D, verbatim."""
    draft = "https://json-schema.org/draft/2020-12/schema"

    def obj(**p):
        return dict(type="object", properties=p, required=sorted(p), additionalProperties=False)

    def seq(item, lo, hi):
        return dict(type="array", items=item, minItems=lo, maxItems=hi, uniqueItems=True)

    def token(n):
        return dict(type="string", minLength=n, maxLength=n, pattern="^[A-Za-z0-9_-]+$")

    def const(x):
        return dict(const=x)

    def doc(stem, branches):
        return {"$schema": draft, "$id": "urn:keri:kli:node-" + stem + ":1", "anyOf": branches}
    aid = token(44)
    epoch = dict(type="string", minLength=32, maxLength=32, pattern="^[0-9a-f]+$")
    port = dict(type="integer", minimum=1, maximum=65535)
    frame = dict(type="string", minLength=2, maxLength=87382, pattern="^[A-Za-z0-9_-]+$")
    topics = dict(enum=["/challenge", "/credential", "/delegate", "/multisig", "/receipt", "/replay"])
    grant = obj(recipient=aid, end_said=aid, senders=seq(aid, 1, 16), topics=seq(topics, 1, 6))
    subject = obj(oid=aid, inception_said=aid, oobi=dict(type="string", minLength=1, maxLength=160),
                  witnesses=seq(obj(aid=aid, port=port), 1, 4))
    binding = obj(controller=aid, watcher=aid, watched=aid, port=port, grant_said=aid)

    def base(op, role):
        return dict(schema_version=const("1"), operation=const(op), role=const(role), aid=aid)

    def m(role, op="provision", **fields):
        return obj(**base(op, role), **fields)
    roles = ["witness", "mailbox", "watcher"]
    proof = seq(frame, 1, 1024)
    manifest = doc("custody-manifest", [
        m("witness"),
        m("mailbox", grants=seq(grant, 1, 32), evidence=proof),
        m("watcher", controller=aid, grant_said=aid, subjects=seq(subject, 1, 8), evidence=proof),
        m("client", "client-provision", bindings=seq(binding, 1, 32)),
        m("mailbox", "mailbox-revise", expected_epoch=epoch, clear=seq(aid, 0, 32), grants=seq(grant, 1, 32),
          evidence=seq(frame, 0, 1024)),
        m("mailbox", "mailbox-deny", expected_epoch=epoch, revoked=seq(aid, 1, 32))])

    def result(op, role, state):
        return obj(**base(op, role), state=const(state))
    output = doc("custody-result",
                 [result("init", r, "pending") for r in roles]
                 + [result("provision", r, "provisioned") for r in roles]
                 + [result("client-provision", "client", "provisioned"),
                    result("mailbox-revise", "mailbox", "revised"),
                    result("mailbox-deny", "mailbox", "denied")])
    out = {}
    for name, schema in (("manifest", manifest), ("result", output)):
        out[name] = (json.dumps(schema, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
    return out


def resource(name):
    import keri.cli.common
    path = os.path.join(os.path.dirname(keri.cli.common.__file__), "schemas", f"node-custody-{name}-v1.schema.json")
    with open(path, "rb") as f:
        return f.read()


def test_f0_the_recipe_regenerates_both_resources_byte_for_byte_twice():
    first, second = generate(), generate()
    assert first == second
    for name, (digest, size) in SCHEMAS.items():
        assert len(first[name]) == size and hashlib.sha256(first[name]).hexdigest() == digest
        assert resource(name) == first[name]


A = "B" + "A" * 43
E = "E" + "A" * 43
EPOCH = "0123456789abcdef" * 2
GRANT = dict(recipient=A, end_said=E, senders=[A], topics=["/challenge"])
MANIFESTS = [
    dict(schema_version="1", operation="provision", role="witness", aid=A),
    dict(schema_version="1", operation="provision", role="mailbox", aid=A, grants=[GRANT], evidence=["AA"]),
    dict(schema_version="1", operation="provision", role="watcher", aid=A, controller=A, grant_said=E,
         subjects=[dict(oid=A, inception_said=E, oobi="x", witnesses=[dict(aid=A, port=1)])], evidence=["AA"]),
    dict(schema_version="1", operation="client-provision", role="client", aid=A,
         bindings=[dict(controller=A, watcher=A, watched=A, port=1, grant_said=E)]),
    dict(schema_version="1", operation="mailbox-revise", role="mailbox", aid=A, expected_epoch=EPOCH, clear=[],
         grants=[GRANT], evidence=[]),
    dict(schema_version="1", operation="mailbox-deny", role="mailbox", aid=A, expected_epoch=EPOCH, revoked=[A]),
]
RESULTS = ([dict(schema_version="1", operation="init", role=r, aid=A, state="pending") for r in ROLES]
           + [dict(schema_version="1", operation="provision", role=r, aid=A, state="provisioned") for r in ROLES]
           + [dict(schema_version="1", operation="client-provision", role="client", aid=A, state="provisioned"),
              dict(schema_version="1", operation="mailbox-revise", role="mailbox", aid=A, state="revised"),
              dict(schema_version="1", operation="mailbox-deny", role="mailbox", aid=A, state="denied")])


def validator(name):
    import jsonschema
    schema = json.loads(resource(name))
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def mutations(doc):
    """Each required key dropped, each value given a wrong type, one extra
    field; each const/enum changed."""
    for key in doc:
        yield f"drop {key}", {k: v for k, v in doc.items() if k != key}
        yield f"type {key}", dict(doc, **{key: {"x": 1}})
        if isinstance(doc[key], str):
            yield f"value {key}", dict(doc, **{key: doc[key] + "Z"})
    yield "extra", dict(doc, extra=1)


@pytest.mark.parametrize("name, docs", [("manifest", MANIFESTS), ("result", RESULTS)])
def test_f0_every_alternative_validates_offline_and_every_mutation_is_refused(name, docs):
    v = validator(name)
    assert len(docs) == {"manifest": 6, "result": 9}[name]
    for doc in docs:
        assert list(v.iter_errors(doc)) == [], doc
        for label, bad in mutations(doc):
            if label.startswith("value aid") or label.startswith("value end_said"):
                continue                                  # 45 characters is still a refused token length
            assert list(v.iter_errors(bad)) != [], (label, bad)
    assert list(v.iter_errors(dict(docs[0], aid=A + "Z"))) != []


def test_f0_branch_order_is_the_frozen_one():
    order = [(b["properties"]["operation"]["const"], b["properties"]["role"]["const"])
             for b in json.loads(resource("manifest"))["anyOf"]]
    assert order == [("provision", "witness"), ("provision", "mailbox"), ("provision", "watcher"),
                     ("client-provision", "client"), ("mailbox-revise", "mailbox"), ("mailbox-deny", "mailbox")]


POISON = r"""
import sys
BLOCK = ("keri.cli.services.node_custody", "keri.cli.services.node_enrollment", "keri.app.habbing",
         "keri.app.mailboxing", "keri.app.watchserving", "keri.app.watchclient", "lmdb")
class Block:
    def find_spec(self, name, path=None, target=None):
        if name in BLOCK:
            raise ImportError("poisoned " + name)
sys.meta_path.insert(0, Block())
from keri.cli import kli
sys.exit(kli.main(sys.argv[1:]))
"""


@pytest.mark.parametrize("argv", [["capabilities", "--output", "json"]]
                         + [[*p, "--describe", "--output", "json"] for p in CUSTODY], ids=lambda a: " ".join(a[:3]))
def test_f0_discovery_imports_no_service_store_or_lmdb_code(sandbox, argv):
    box = SimpleNamespace(root=sandbox.root)
    proc = subprocess.run([sys.executable, "-c", POISON, *argv], stdin=subprocess.DEVNULL, capture_output=True,
                          env=child_env(box), cwd=box.root, timeout=120)
    assert proc.returncode == 0, proc.stderr.decode()[-600:]
    data = json.loads(proc.stdout)["data"]
    if argv[0] == "capabilities":
        paths = {tuple(c["path"]) for c in data["commands"]}
        assert set(CUSTODY) <= paths
    else:
        assert data["mutability"] in ("kel-irreversible", "local-write")


# ---------------------------------------------------------------------------
# F2: init -> export -> provision -> run, start, status, stop on every role
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("role", ROLES)
def test_f2_live_init_export_provision_then_run_and_detached_start_stop(sandbox, remotes, role):
    box = SimpleNamespace(root=sandbox.root)
    R = head(box)
    http, tcp = ports(role)
    aid, document = init_ok(box, R, role, http, tcp)
    enrollment = json.loads(document)
    assert document.endswith(b"\n") and set(enrollment) == {"schema_version", "role", "aid", "evidence"}
    assert enrollment["aid"] == aid and enrollment["role"] == role
    assert PASS.encode() not in document and R.encode() not in document
    assert stat.S_IMODE(os.stat(os.path.join(R, "run", ".custody-v1")).st_mode) == 0o600

    # Before provision: run and detached start both refuse, including a witness.
    res = kli(box, "node", "run", *run_argv(R, role, aid, http, tcp, "--duration", "1"), *passcode(box),
              "--output", "json")
    assert failed(res, "invalid_state")["code"] == "INVALID_STATE"
    res = kli(box, "node", "start", *run_argv(R, role, aid, http, tcp), *passcode(box), "--output", "json")
    assert failed(res, "invalid_state")["code"] == "INVALID_STATE"
    assert sorted(os.listdir(os.path.join(R, "run"))) == [".custody-v1", "node.lock"]

    provision_ok(box, R, role, aid, provision_doc(remotes, role, aid))
    assert sorted(os.listdir(os.path.join(R, "run"))) == ["node.lock"]

    res = kli(box, "node", "run", *run_argv(R, role, aid, http, tcp, "--duration", "1"), *passcode(box),
              "--output", "json")
    assert res.rc == 0, (res.out, res.err[-800:])
    assert res.env["data"]["kind"] == "keri.node.stopped"
    res = kli(box, "node", "start", *run_argv(R, role, aid, http, tcp), *passcode(box), "--output", "json")
    assert res.rc == 0, (res.out, res.err[-800:])
    ready = res.env["data"]
    assert ready["aid"] == aid and ready["role"] == role
    try:
        st = kli(box, "node", "status", "--head-dir", R, "--output", "json")
        assert st.rc == 0 and st.env["data"]["state"] == "ready"
    finally:
        stop = kli(box, "node", "stop", "--head-dir", R, "--yes", "--generation", ready["generation"],
                   "--output", "json")
    assert stop.rc == 0 and stop.env["data"]["state"] == "stopped", (stop.out, stop.err[-600:])
    clean(res, PASS)


def test_f2_marker_free_phase7_roots_are_untouched_by_the_fence(sandbox, templates):
    """A Phase 7 witness root (no fence ever) still runs through kli."""
    from tests.cli.services import test_node_witness as tw
    fx = tw.make(sandbox, templates)
    box = SimpleNamespace(root=sandbox.root)
    res = kli(box, "node", "run", *run_argv(fx.head, "witness", fx.aid, fx.http, fx.tcp, "--duration", "1",
                                            name=tw.NAME, base=tw.BASE, alias=tw.ALIAS),
              *passcode(box, tw.PASSCODE), "--output", "json")
    assert res.rc == 0, (res.out, res.err[-600:])
    assert ".custody-v1" not in os.listdir(os.path.join(fx.head, "run"))


def tree(R):
    out = []
    for top, dirs, files in os.walk(R):
        out += [os.path.relpath(os.path.join(top, n), R) for n in dirs + files]
    return sorted(out)


# ---------------------------------------------------------------------------
# F1: refusals before any effect; no input fragment in any output
# ---------------------------------------------------------------------------

def test_f1_without_consent_or_a_passcode_source_nothing_is_read_or_written(sandbox):
    box = SimpleNamespace(root=sandbox.root)
    R = head(box)
    no_yes = Init(box, R, "witness", 5701, 5702, yes=False)
    assert failed(no_yes.res, "needs_input")["code"] == "CONFIRMATION_REQUIRED"
    no_pc = Init(box, R, "witness", 5701, 5702, pc=None)
    assert failed(no_pc.res, "needs_input")["code"] == "INPUT_REQUIRED"
    assert no_yes.document == b"" and no_pc.document == b"" and tree(R) == []
    assert not os.path.exists(os.path.join(box.root, "home", ".keri"))


@pytest.mark.parametrize("extra", [["--dry-run"], ["--timeout", "5"], ["--lock-timeout", "1"], ["--once"]],
                         ids=lambda e: e[0])
def test_f1_runtime_controls_outside_the_contract_are_usage(sandbox, extra):
    box = SimpleNamespace(root=sandbox.root)
    R = head(box)
    run = Init(box, R, "witness", 5701, 5702, extra=extra)
    assert failed(run.res, "invalid_input")
    assert run.document == b"" and tree(R) == []


def test_f1_unsafe_descriptors_are_refused_before_any_read(sandbox):
    box = SimpleNamespace(root=sandbox.root)
    R = head(box)
    base = ["node", "init", *address(R), "--role", "mailbox", "--http", "5701", "--no-tcp", "--yes"]
    # a closed enrollment descriptor
    res = kli(box, *base, "--enrollment-fd", "57", *passcode(box), "--output", "json")
    assert failed(res, "authentication")
    # an enrollment file that is not private
    loose = private(box, mode=0o644)
    fd = os.open(loose, os.O_WRONLY)
    try:
        res = kli(box, *base, "--enrollment-fd", str(fd), *passcode(box), "--output", "json", fds=(fd,))
    finally:
        os.close(fd)
    assert failed(res, "authentication")
    # a standard stream is never a descriptor input (below the descriptor floor: usage)
    enr = private(box)
    fd = os.open(enr, os.O_WRONLY)
    try:
        res = kli(box, *base, "--enrollment-fd", str(fd), "--passcode-fd", "2", "--output", "json", fds=(fd,))
    finally:
        os.close(fd)
    assert failed(res, "invalid_input")
    # the passcode descriptor is the enrollment file again: same inode
    enr = private(box)
    wfd, rfd = os.open(enr, os.O_WRONLY), os.open(enr, os.O_RDONLY)
    try:
        res = kli(box, *base, "--enrollment-fd", str(wfd), "--passcode-fd", str(rfd), "--output", "json",
                  fds=(wfd, rfd))
    finally:
        os.close(wfd)
        os.close(rfd)
    assert failed(res, "authentication")
    # one descriptor for two inputs
    res = kli(box, *base, "--enrollment-fd", "3", "--passcode-fd", "3", "--output", "json")
    assert res.rc in (EXIT["authentication"], EXIT["invalid_input"])
    assert tree(R) == []


def test_f1_a_wrong_passcode_is_authentication_and_keeps_the_awaiting_fence(sandbox):
    box = SimpleNamespace(root=sandbox.root)
    R = head(box)
    aid, _doc = init_ok(box, R, "witness", free_port(), free_port())
    before = open(os.path.join(R, "run", ".custody-v1"), "rb").read()
    doc = dict(schema_version="1", operation="provision", role="witness", aid=aid)
    res = manifest_run(box, PROVISION, R, doc, role="witness", pc=WRONG)
    assert failed(res, "authentication")["code"] == "KEYSTORE_AUTH_FAILED"
    assert open(os.path.join(R, "run", ".custody-v1"), "rb").read() == before
    clean(res, PASS, WRONG)


def test_f1_human_output_names_only_operation_role_aid_and_state(sandbox):
    box = SimpleNamespace(root=sandbox.root)
    R = head(box)
    run = Init(box, R, "mailbox", free_port(), None, output="human")
    assert run.res.rc == 0, run.res.err[-600:]
    aid = json.loads(run.document)["aid"]
    text = run.res.out
    assert aid in text and "mailbox" in text and "pending" in text and "init" in text
    assert R not in text and PASS not in text and run.path not in text and run.res.err == ""


# ---------------------------------------------------------------------------
# F3: rank zero held by another owner
# ---------------------------------------------------------------------------

def test_f3_a_held_node_lock_is_busy_within_the_bounded_wait(sandbox):
    import fcntl
    box = SimpleNamespace(root=sandbox.root)
    R = head(box)
    aid, _doc = init_ok(box, R, "witness", free_port(), free_port())
    before = open(os.path.join(R, "run", ".custody-v1"), "rb").read()
    fd = os.open(os.path.join(R, "run", "node.lock"), os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        start = time.monotonic()
        res = manifest_run(box, PROVISION, R, dict(schema_version="1", operation="provision", role="witness",
                                                   aid=aid), role="witness")
        took = time.monotonic() - start
    finally:
        os.close(fd)
    assert failed(res, "busy")["code"] == "KEYSTORE_BUSY" and took < 15.0
    assert open(os.path.join(R, "run", ".custody-v1"), "rb").read() == before


# ---------------------------------------------------------------------------
# F4: SIGKILL at increasing points, then a restart in a new process
# ---------------------------------------------------------------------------

def killed_init(box, R, role, http, tcp, delay):
    path = private(box)
    fd = os.open(path, os.O_WRONLY)
    try:
        p = ["--http", str(http)] + (["--tcp", str(tcp)] if tcp is not None else ["--no-tcp"])
        proc = kli(box, "node", "init", *address(R), "--role", role, *p, "--enrollment-fd", str(fd), "--yes",
                   *passcode(box), "--output", "json", fds=(fd,), popen=True)
    finally:
        os.close(fd)
    time.sleep(delay)
    proc.send_signal(signal.SIGKILL)
    proc.communicate(timeout=60)
    return path


@pytest.mark.parametrize("delay", [0.3, 0.9, 1.5, 2.2, 3.0])
def test_f4_a_killed_init_leaves_only_admissible_states(sandbox, delay):
    box = SimpleNamespace(root=sandbox.root)
    R = head(box)
    http, tcp = free_port(), free_port()
    path = killed_init(box, R, "witness", http, tcp, delay)
    names = os.listdir(os.path.join(R, "run")) if os.path.isdir(os.path.join(R, "run")) else []
    doc = open(path, "rb").read()
    fence = os.path.join(R, "run", ".custody-v1")
    aid = "B" + "A" * 43
    if os.path.exists(fence):
        rec = json.loads(open(fence, "rb").read())
        assert rec["phase"] in ("creating", "awaiting") and PASS not in open(fence).read()
        if rec["phase"] == "awaiting":
            aid = rec["aid"]
            assert json.loads(doc)["aid"] == aid                # export precedes awaiting
    else:
        assert set(tree(R)) <= {"run", "run/node.lock"}       # untouched, or coordination debris only
    assert not any(n.endswith(".pid") or n.startswith("ctl-") or n == "node.json" for n in names)
    res = kli(box, "node", "run", *run_argv(R, "witness", aid, http, tcp, "--duration", "1"), *passcode(box),
              "--output", "json")
    assert res.rc in (EXIT["invalid_state"], EXIT["missing_resource"]), (res.out, res.err[-400:])
    before = tree(R)                                         # the refused run left R as the kill did
    again = Init(box, R, "witness", http, tcp)
    if before == []:                                         # killed before bootstrap: a fresh init succeeds
        assert again.res.rc == 0, (again.res.out, again.res.err[-400:])
    else:                                                    # any trace, fence or debris: manual review
        assert failed(again.res, "invalid_state") and again.document == b""


@pytest.mark.parametrize("delay", [0.3, 0.8, 1.3, 2.0, 3.0])
def test_f4_a_killed_provision_is_untouched_fenced_or_complete(sandbox, remotes, delay):
    box = SimpleNamespace(root=sandbox.root)
    R = head(box)
    http = free_port()
    aid, _doc = init_ok(box, R, "mailbox", http, None)
    doc = provision_doc(remotes, "mailbox", aid)
    mpath = private(box, canonical(doc))
    fd = os.open(mpath, os.O_RDONLY)
    try:
        proc = kli(box, *PROVISION, *address(R), "--role", "mailbox", "--expected-aid", aid, "--manifest-fd",
                   str(fd), "--yes", *passcode(box), "--output", "json", fds=(fd,), popen=True)
    finally:
        os.close(fd)
    time.sleep(delay)
    proc.send_signal(signal.SIGKILL)
    proc.communicate(timeout=60)
    fence = os.path.join(R, "run", ".custody-v1")
    tmp = os.path.join(R, "run", ".custody-v1.tmp")
    phase = json.loads(open(fence, "rb").read())["phase"] if os.path.exists(fence) else None
    res = kli(box, "node", "run", *run_argv(R, "mailbox", aid, http, None, "--duration", "1"), *passcode(box),
              "--output", "json")
    if phase is None and not os.path.exists(tmp):
        assert res.rc == 0, (res.out, res.err[-400:])            # independently verified complete state
        assert tc.m1_binding(R).aid == aid
    else:
        assert failed(res, "invalid_state")                      # fenced refusal
        retry = manifest_run(box, PROVISION, R, doc, role="mailbox")
        if phase == "awaiting" and not os.path.exists(tmp):
            assert retry.rc == 0                                 # untouched prior state
        else:
            assert failed(retry, "invalid_state")                # never a silent retry or repair


# ---------------------------------------------------------------------------
# F5: M1 maintenance through the CLI
# ---------------------------------------------------------------------------

@pytest.fixture
def live_mailbox(sandbox, remotes):
    box = SimpleNamespace(root=sandbox.root)
    R = head(box)
    http = free_port()
    aid, _doc = init_ok(box, R, "mailbox", http, None)
    doc, facts = mailbox_manifest(remotes, aid, recipients=("r1", "r2"))
    provision_ok(box, R, "mailbox", aid, doc)
    return SimpleNamespace(box=box, R=R, aid=aid, doc=doc, facts=facts, http=http)


def maintain(m, path, operation, **fields):
    doc = dict(schema_version="1", operation=operation, role="mailbox", aid=m.aid, **fields)
    return manifest_run(m.box, path, m.R, doc)


def test_f5_deny_then_revise_through_kli_and_the_node_still_runs(live_mailbox):
    m = live_mailbox
    r1, r2 = m.facts.recipients
    old = tc.m1_binding(m.R)
    stale = maintain(m, DENY, "mailbox-deny", expected_epoch="f" * 32, revoked=[r1])
    assert failed(stale, "invalid_state")
    res = maintain(m, DENY, "mailbox-deny", expected_epoch=old.epoch, revoked=[r1, r2])
    assert res.rc == 0 and res.env["data"]["state"] == "denied", (res.out, res.err[-400:])
    assert result_errors(DENY, res.env["data"]) == []
    narrow = maintain(m, DENY, "mailbox-deny", expected_epoch=old.epoch, revoked=[r1])
    assert failed(narrow, "invalid_state") and tc.m1_denied(m.R) == {r1, r2}
    tc.deliver(m.R, r1 + "/challenge", b"queued-before-revise")
    digest = tc.m1_digest(m.R)
    res = maintain(m, REVISE, "mailbox-revise", expected_epoch=old.epoch, clear=[r1], grants=m.doc["grants"],
                   evidence=[])
    assert res.rc == 0 and res.env["data"]["state"] == "revised", (res.out, res.err[-400:])
    assert result_errors(REVISE, res.env["data"]) == []
    assert tc.m1_binding(m.R).epoch != old.epoch and tc.m1_denied(m.R) == {r2} and tc.m1_digest(m.R) == digest
    run = kli(m.box, "node", "run", *run_argv(m.R, "mailbox", m.aid, m.http, None, "--duration", "1"),
              *passcode(m.box), "--output", "json")
    assert run.rc == 0, (run.out, run.err[-400:])


# ---------------------------------------------------------------------------
# F6: client provision through the CLI (G-W123)
# ---------------------------------------------------------------------------

def test_f6_client_provision_through_kli_and_a_label_only_subject_is_refused(sandbox, remotes):
    box = SimpleNamespace(root=sandbox.root)
    R, aid, doc = tc.client_root(sandbox, remotes)
    res = manifest_run(box, CLIENT, R, doc)
    assert res.rc == 0, (res.out, res.err[-400:])
    assert res.env["data"] == {"schema_version": "1", "operation": "client-provision", "role": "client",
                               "aid": aid, "state": "provisioned"}
    assert result_errors(CLIENT, res.env["data"]) == []
    assert tc.client_rows(R) is not None


@pytest.mark.parametrize("broken", [dict(label_state="failed"), dict(second_label=True), dict(receipts=1),
                                    dict(end_ok=False)], ids=lambda d: next(iter(d)))
def test_f6_client_g_w123_negatives_through_kli(sandbox, remotes, broken):
    box = SimpleNamespace(root=sandbox.root)
    R, aid, doc = tc.client_root(sandbox, remotes, **broken)
    res = manifest_run(box, CLIENT, R, doc)
    assert failed(res, "invalid_state")["code"] == "INVALID_STATE"
    assert tc.client_rows(R) is None and ".custody-v1" not in os.listdir(os.path.join(R, "run"))


# ---------------------------------------------------------------------------
# F7: malformed manifests and frames end promptly; zero network
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("raw", [b"", b"{", b'{"a":1,"a":1}\n', b"\xef\xbb\xbf{}\n", b"[]\n", b"{}",
                                 b'{"aid":1.5}\n'], ids=["empty", "truncated", "duplicate", "bom", "array",
                                                        "no-lf", "float"])
def test_f7_a_malformed_manifest_is_usage_with_no_effect(sandbox, raw):
    box = SimpleNamespace(root=sandbox.root)
    R = head(box)
    aid, _doc = init_ok(box, R, "witness", free_port(), free_port())
    before = open(os.path.join(R, "run", ".custody-v1"), "rb").read()
    doc = dict(schema_version="1", operation="provision", role="witness", aid=aid)
    res = manifest_run(box, PROVISION, R, doc, role="witness", raw=raw)
    assert failed(res, "invalid_input")
    assert open(os.path.join(R, "run", ".custody-v1"), "rb").read() == before


def _frames(remotes, aid):
    doc, _facts = mailbox_manifest(remotes, aid)
    good = doc["evidence"][0]
    import base64
    raw = base64.urlsafe_b64decode(good + "=" * (-len(good) % 4))
    enc = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()  # noqa: E731
    return doc, {"short": enc(raw[:3]), "valid-plus-garbage": enc(raw + b"garbage!!"),
                 "truncated": enc(raw[:-6]), "not-json": enc(b"-AAB" + raw[4:])}


@pytest.mark.parametrize("case", ["short", "valid-plus-garbage", "truncated", "not-json"])
def test_f7_bad_frames_refuse_promptly_and_keep_awaiting(sandbox, remotes, case):
    box = SimpleNamespace(root=sandbox.root)
    R = head(box)
    aid, _doc = init_ok(box, R, "mailbox", free_port(), None)
    before = open(os.path.join(R, "run", ".custody-v1"), "rb").read()
    doc, bad = _frames(remotes, aid)
    doc = dict(doc, evidence=[bad[case]] + doc["evidence"][1:])
    start = time.monotonic()
    res = manifest_run(box, PROVISION, R, doc, role="mailbox")
    assert time.monotonic() - start < 60.0
    assert failed(res, "invalid_state") or res.rc == EXIT["invalid_input"]
    assert open(os.path.join(R, "run", ".custody-v1"), "rb").read() == before


NETWATCH = r'''
import os, socket
_LOG = os.environ.get("W129_NETLOG")
_UNIX = os.environ.get("W129_UNIXLOG")
_REAL = {n: getattr(socket.socket, n) for n in ("connect", "connect_ex", "bind", "listen", "sendto")}
def _family(sock):
    try:
        return sock.family
    except Exception:
        return None
def _wrap(name):
    real = _REAL[name]
    def call(self, *a, **k):
        if _family(self) == socket.AF_UNIX:
            with open(_UNIX, "a") as f:
                f.write(name + " " + str(a[0] if a else "") + "\n")
            return real(self, *a, **k)
        with open(_LOG, "a") as f:
            f.write("socket." + name + "\n")
        raise OSError("network refused by the W-129 observer")
    return call
def _refuse(name):
    def call(*a, **k):
        with open(_LOG, "a") as f:
            f.write(name + "\n")
        raise OSError("resolver refused by the W-129 observer")
    return call
if _LOG and _UNIX:
    for _n in _REAL:
        setattr(socket.socket, _n, _wrap(_n))
    for _n in ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "create_connection", "getnameinfo",
               "gethostbyaddr"):
        setattr(socket, _n, _refuse(_n))
'''


def test_f7_init_and_provision_use_no_socket_dns_or_resolver(sandbox, remotes, monkeypatch):
    box = SimpleNamespace(root=sandbox.root)
    obs = os.path.join(box.root, "netwatch")
    os.mkdir(obs, 0o700)
    with open(os.path.join(obs, "sitecustomize.py"), "w") as f:
        f.write(NETWATCH)
    log, unix = os.path.join(box.root, "netlog"), os.path.join(box.root, "unixlog")
    original = child_env

    def watched(b, extra_path=None):
        env = original(b, extra_path=obs)
        env["W129_NETLOG"], env["W129_UNIXLOG"] = log, unix
        return env
    monkeypatch.setattr(sys.modules[__name__], "child_env", watched)
    R = head(box)
    http = free_port()
    aid, _doc = init_ok(box, R, "watcher", http, None)
    provision_ok(box, R, "watcher", aid, provision_doc(remotes, "watcher", aid))
    assert not os.path.exists(log)                            # zero AF_INET/AF_INET6 and zero resolver calls
    # The only local socket use is hio's import-time SysLogHandler (hio/base/multidoing.py) reaching the
    # system log socket: AF_UNIX, not network. Pin it so any other local socket fails the gate.
    local = {line.split(" ", 1)[1] for line in open(unix).read().splitlines()} if os.path.exists(unix) else set()
    assert local <= {"/var/run/syslog", "/dev/log"}, local
    # the observer is live: an online run, which must bind, is refused by it
    res = kli(box, "node", "run", *run_argv(R, "watcher", aid, http, None, "--duration", "1"),
              *passcode(box), "--output", "json")
    assert res.rc != 0 and os.path.exists(log)
