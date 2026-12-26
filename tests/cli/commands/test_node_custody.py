# -*- encoding: utf-8 -*-
"""
W-128 (P8-P at keripy-wt-arch 6b7dd218, sections A and E): the five offline
node custody leaves through the real entrypoint, with the W-127 service
seam replaced by a double (this file never imports
keri.cli.services.node_custody for real; the double is bound both in
sys.modules and on the keri.cli.services package, because the adapter's
"from ..services import node_custody" reads the package attribute first and
another test module may already have imported the real service: W-129/D2).

- Each leaf: one exact service call (CustodyRequest fields, canonical
  manifest bytes, a one-shot passcode, the installation lock-root selector,
  an export capability on init only), then one terminal record, JSON and
  human, with nothing on stderr.
- F1: S1 refusals with and without consent in a poisoned child process (no
  read, stat, descriptor, lock, mutation, socket or service import),
  descriptor and alias custody (exit 4, the passcode left unconsumed),
  timeout (7), a real SIGINT (130), a wrong passcode (4) and missing consent
  (8). stdout, stderr and the DEBUG_KLI diagnostics are scanned for input
  fragments.
- F0: discovery, help and --describe import no service, store, options
  layer or leaf module.
- Routing: never the online node branch, the legacy parser or a write
  planner. Unlisted paths and a drifted descriptor fail closed.
- Subprocess: real descriptors passed with pass_fds, stdin not a TTY.
"""
import base64
import dataclasses
import json
import os
import signal
import subprocess
import sys
import threading
import types

import pytest

from keri.cli import kli
from keri.cli.common import catalog, node_custody_options as nco, node_options
from keri.cli.services.types import Observation, ServiceFailure, ServiceOutcome

PASSCODE = "Zq7W128SecretPassXyz9"                        # 21 base64url characters, distinctive for leak scans
assert len(PASSCODE) == 21
NAME, ALIAS = "nameW128x", "aliasW128x"


def aid(tag):
    return ("B" + tag + "A" * 44)[:44]


AID = aid("SVC")
LEAK = aid("LEAKMARK")                                    # appears only inside manifests
EPOCH = "0123456789abcdef0123456789abcdef"


def frame(tag):
    return base64.urlsafe_b64encode(b"\x01signed-v2-frame-" + tag.encode()).rstrip(b"=").decode()


def manifest_for(operation, role):
    doc = {"schema_version": "1", "operation": operation, "role": role, "aid": AID}
    grant = {"recipient": LEAK, "end_said": aid("E1"), "senders": [aid("S1")], "topics": ["/challenge"]}
    if (operation, role) == ("provision", "mailbox"):
        doc.update(grants=[grant], evidence=[frame("m")])
    elif (operation, role) == ("provision", "watcher"):
        doc.update(controller=aid("C1"), grant_said=aid("G1"), evidence=[frame("w")],
                   subjects=[{"oid": LEAK, "inception_said": aid("I1"), "oobi": "label",
                              "witnesses": [{"aid": aid("W1"), "port": 5641}]}])
    elif operation == "client-provision":
        doc.update(bindings=[{"controller": aid("C1"), "watcher": aid("W1"), "watched": LEAK, "port": 5650,
                              "grant_said": aid("G1")}])
    elif operation == "mailbox-revise":
        doc.update(expected_epoch=EPOCH, clear=[], grants=[grant], evidence=[])
    elif operation == "mailbox-deny":
        doc.update(expected_epoch=EPOCH, revoked=[LEAK])
    return doc


def enrollment_for(role, aid_=AID):
    doc = {"schema_version": "1", "role": role, "aid": aid_, "evidence": [frame("a"), frame("b"), frame("c")]}
    return nco.canonical_bytes(doc)


# ---------------------------------------------------------------------------
# The service double
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True, kw_only=True)
class FakeRequest:
    operation: str
    role: str
    head_dir: str
    name: str
    base: str
    alias: str
    expected_aid: object
    http: object
    tcp: object
    manifest: object
    authorized: bool


CHANGED = Observation(local="changed", network="not-started", cleanup="complete", stage="execute", aid=None,
                      sn=None, said=None)


def succeed(request, passcode, budget, select_root, export):
    assert passcode() == PASSCODE
    with pytest.raises(RuntimeError):
        passcode()                                        # one-shot
    aid_ = AID
    if request.operation == "init":
        export(enrollment_for(request.role))
    data = {"schema_version": "1", "operation": request.operation, "role": request.role, "aid": aid_,
            "state": nco.STATES[request.operation]}
    return ServiceOutcome(value=data, failure=None, observation=CHANGED)


class Fake:
    def __init__(self, behave=succeed):
        self.behave = behave
        self.calls = []

    def execute(self, request, *, passcode, budget, select_root, export):
        self.calls.append({"request": request, "root": select_root(), "export": export, "budget": budget,
                           "passcode_type": type(passcode).__name__})
        return self.behave(request, passcode, budget, select_root, export)


SERVICE = "keri.cli.services.node_custody"


def bind_service(monkeypatch, module):
    """Bind a stand-in service module where the adapter will find it.

    "from ..services import node_custody" returns the package attribute
    keri.cli.services.node_custody whenever the package already has one, and
    then never consults sys.modules. Binding only sys.modules is bypassed once
    any earlier module has imported the real service (W-129/D2), so the
    attribute is bound too, in the same monkeypatch scope (restored, or
    removed if it was absent, at teardown)."""
    import keri.cli.services as services
    monkeypatch.setitem(sys.modules, SERVICE, module)
    monkeypatch.setattr(services, "node_custody", module, raising=False)


def install_fake(monkeypatch, double=None):
    double = Fake() if double is None else double
    module = types.ModuleType(SERVICE)
    module.CustodyRequest = FakeRequest
    module.execute = double.execute
    bind_service(monkeypatch, module)
    for name in list(os.environ):
        if name.startswith("KLI_") or name == "DEBUG_KLI":
            monkeypatch.delenv(name)
    return double


@pytest.fixture
def fake(monkeypatch):
    return install_fake(monkeypatch)


# ---------------------------------------------------------------------------
# Inputs: private files on their own descriptors
# ---------------------------------------------------------------------------

class Inputs:
    def __init__(self, tmp_path):
        self.root = tmp_path
        self.head = tmp_path / "heads" / "headW128x"
        self.head.mkdir(parents=True)
        os.chmod(self.head, 0o700)
        self.fds = []

    def private(self, name, data=b"", mode=0o600):
        path = self.root / name
        path.write_bytes(data)
        os.chmod(path, mode)
        return path

    def open(self, path, flags=os.O_RDONLY):
        fd = os.open(path, flags)
        self.fds.append(fd)
        return fd

    def manifest(self, doc=None, data=None, flags=os.O_RDONLY, mode=0o600, name="manifest.json"):
        data = nco.canonical_bytes(doc) if data is None else data
        return self.open(self.private(name, data, mode), flags)

    def enrollment(self, flags=os.O_WRONLY, data=b"", mode=0o600, name="enrollment.json"):
        self.enrollment_path = self.private(name, data, mode)
        return self.open(self.enrollment_path, flags)

    def passcode_pipe(self, data=(PASSCODE + "\n").encode(), close_writer=True):
        r, w = os.pipe()
        self.fds.append(r)
        if data:
            os.write(w, data)
        if close_writer:
            os.close(w)
        else:
            self.fds.append(w)
        return r

    def close(self):
        for fd in self.fds:
            try:
                os.close(fd)
            except OSError:
                pass


@pytest.fixture
def inputs(tmp_path):
    made = Inputs(tmp_path)
    yield made
    made.close()


def argv_for(path, head, *, fd, role=None, capture=10, **over):
    values = {"head_dir": str(head), "name": NAME, "base": "", "alias": ALIAS}
    if path == nco.INIT_PATH:
        role = role or "witness"
        values.update(role=role, http="5631")
        values.update({"tcp": "5632"} if role == "witness" else {"no_tcp": True})
        values.update(enrollment_fd=str(fd))
    elif path == nco.PROVISION_PATH:
        values.update(role=role or "witness", expected_aid=AID, manifest_fd=str(fd))
    else:
        values.update(expected_aid=AID, manifest_fd=str(fd))
    if path == nco.REGISTRAR_REVISE_PATH or (path == nco.PROVISION_PATH and role == "registrar"):
        values.update(capture_fd=str(capture))       # W-133: a registrar's provision and revise take D
    values.update(over)
    argv = list(path)
    for name, value in values.items():
        if value is None:
            continue
        argv += ["--" + name.replace("_", "-")] + ([] if value is True else [value])
    return argv


def main(capsys, argv, output="json"):
    code = kli.main(argv + (["--output", output] if output else []))
    out, err = capsys.readouterr()
    return code, out, err


def record(out):
    lines = out.splitlines()
    assert len(lines) == 1, out
    return json.loads(lines[0])


CASES = [(nco.INIT_PATH, "witness"), (nco.INIT_PATH, "mailbox"), (nco.INIT_PATH, "watcher"),
         (nco.PROVISION_PATH, "witness"), (nco.PROVISION_PATH, "mailbox"), (nco.PROVISION_PATH, "watcher"),
         (nco.CLIENT_PROVISION_PATH, "client"), (nco.MAILBOX_REVISE_PATH, "mailbox"),
         (nco.MAILBOX_DENY_PATH, "mailbox")]


def setup_case(inputs, path, role):
    if path == nco.INIT_PATH:
        fd = inputs.enrollment()
        argv = argv_for(path, inputs.head, fd=fd, role=role)
        doc = None
    else:
        doc = manifest_for(nco.OPERATIONS[path], role)
        fd = inputs.manifest(doc)
        argv = argv_for(path, inputs.head, fd=fd, role=role if path == nco.PROVISION_PATH else None)
    return argv + ["--yes", "--passcode-fd", str(inputs.passcode_pipe())], doc


# ---------------------------------------------------------------------------
# W-129/D2 regression: the double holds when the package already binds a
# node_custody attribute (as it does once the real service has been imported)
# ---------------------------------------------------------------------------

class Decoy:
    """Stands in for an already imported real service: any call is a failure."""
    def __init__(self):
        self.calls = []
        self.module = types.ModuleType(SERVICE)
        self.module.CustodyRequest = FakeRequest
        self.module.execute = self.execute

    def execute(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        raise AssertionError("the pre-bound service was called instead of the double")


def prebind(monkeypatch):
    """Simulate a prior real import: the module is both in sys.modules and an
    attribute of the keri.cli.services package, exactly as the import system
    leaves it."""
    import keri.cli.services as services
    decoy = Decoy()
    monkeypatch.setitem(sys.modules, SERVICE, decoy.module)
    monkeypatch.setattr(services, "node_custody", decoy.module, raising=False)
    return decoy


def test_d2_a_sys_modules_only_double_is_bypassed_by_a_prebound_package_attribute(monkeypatch):
    # The control: the W-128 fixture's former install, which must lose here,
    # so the next tests would fail if bind_service bound sys.modules alone.
    decoy = prebind(monkeypatch)
    module = types.ModuleType(SERVICE)
    module.CustodyRequest, module.execute = FakeRequest, Fake().execute
    monkeypatch.setitem(sys.modules, SERVICE, module)
    execute, klass = nco.load_service()
    assert execute == decoy.module.execute and execute != module.execute


def test_d2_bind_service_wins_over_a_prebound_package_attribute(monkeypatch):
    import keri.cli.services as services
    decoy = prebind(monkeypatch)
    double = install_fake(monkeypatch)
    execute, klass = nco.load_service()
    assert execute == double.execute and klass is FakeRequest
    assert sys.modules[SERVICE] is services.node_custody is not decoy.module


@pytest.mark.parametrize("path,role", CASES)
def test_d2_each_leaf_calls_the_double_not_a_prebound_service(capsys, inputs, monkeypatch, path, role):
    decoy = prebind(monkeypatch)
    double = install_fake(monkeypatch)
    argv, doc = setup_case(inputs, path, role)
    code, out, err = main(capsys, argv)
    assert code == 0 and err == "" and record(out)["ok"] is True
    assert len(double.calls) == 1 and decoy.calls == []


def test_d2_teardown_restores_the_package_attribute(monkeypatch):
    # bind_service runs in a nested monkeypatch scope; on undo the package and
    # sys.modules are exactly as before (an absent attribute stays absent).
    import keri.cli.services as services
    missing = object()
    before = (getattr(services, "node_custody", missing), sys.modules.get(SERVICE, missing))
    with monkeypatch.context() as inner:
        install_fake(inner)
        assert getattr(services, "node_custody") is sys.modules[SERVICE]
    assert (getattr(services, "node_custody", missing), sys.modules.get(SERVICE, missing)) == before


# ---------------------------------------------------------------------------
# Each leaf: one exact service call and one terminal record
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("path,role", CASES)
def test_each_leaf_makes_one_exact_service_call_and_one_json_record(capsys, fake, inputs, path, role):
    from keri.app.keeping import Keeper
    from keri.cli.common.runtime import installation_lock_root
    argv, doc = setup_case(inputs, path, role)
    code, out, err = main(capsys, argv)
    data = record(out)
    operation = nco.OPERATIONS[path]
    assert code == 0 and err == "" and data["ok"] is True and data["meta"]["exit_code"] == 0
    assert data["data"] == {"schema_version": "1", "operation": operation, "role": role, "aid": AID,
                            "state": nco.STATES[operation]}
    assert data["command"] == "kli " + " ".join(path)
    assert len(fake.calls) == 1
    call = fake.calls[0]
    request = call["request"]
    assert (request.operation, request.role, request.head_dir, request.name, request.base, request.alias) == \
           (operation, role, str(inputs.head), NAME, "", ALIAS)
    assert request.authorized is True
    assert call["root"] == installation_lock_root(Keeper) and call["passcode_type"] == "Passcode"
    assert call["budget"].deadline - call["budget"].started == pytest.approx(120.0)
    if path == nco.INIT_PATH:
        assert request.expected_aid is None and request.manifest is None and request.http == 5631
        assert request.tcp == (5632 if role == "witness" else None)
        assert callable(call["export"])
        assert inputs.enrollment_path.read_bytes() == enrollment_for(role)
    else:
        assert request.expected_aid == AID and request.http is None and request.tcp is None
        assert request.manifest == nco.canonical_bytes(doc) and call["export"] is None


@pytest.mark.parametrize("path,role", CASES)
def test_human_output_names_only_operation_role_aid_and_state(capsys, fake, inputs, path, role):
    argv, _ = setup_case(inputs, path, role)
    code, out, err = main(capsys, argv, output="human")
    operation = nco.OPERATIONS[path]
    assert code == 0 and err == ""
    assert out == f"node {operation}: role {role}, aid {AID}, state {nco.STATES[operation]}\n"


def test_ndjson_is_refused_before_any_input(capsys, fake, inputs):
    argv, _ = setup_case(inputs, nco.MAILBOX_DENY_PATH, "mailbox")
    code, out, _ = main(capsys, argv, output="ndjson")
    assert code == 2 and record(out)["error"]["code"] == "UNSUPPORTED_CAPABILITY" and fake.calls == []


@pytest.mark.parametrize("change,code_", [
    (lambda d: {**d, "aid": aid("OTHER")}, 1), (lambda d: {**d, "role": "watcher"}, 1),
    (lambda d: {**d, "state": "revised"}, 1), (lambda d: {**d, "extra": True}, 1)])
def test_a_success_that_is_not_the_requests_result_is_internal(capsys, fake, inputs, change, code_):
    def behave(request, passcode, budget, select_root, export):
        outcome = succeed(request, passcode, budget, select_root, export)
        return ServiceOutcome(value=change(dict(outcome.value)), failure=None, observation=CHANGED)
    fake.behave = behave
    argv, _ = setup_case(inputs, nco.MAILBOX_DENY_PATH, "mailbox")
    code, out, _ = main(capsys, argv)
    error = record(out)["error"]
    assert code == code_ and error["code"] == "INTERNAL_ERROR" and error["partial_state"]["local"] != "unchanged"


def test_init_success_requires_the_exported_aid(capsys, fake, inputs):
    def no_export(request, passcode, budget, select_root, export):
        passcode()
        return ServiceOutcome(value={"schema_version": "1", "operation": "init", "role": request.role, "aid": AID,
                                     "state": "pending"}, failure=None, observation=CHANGED)
    fake.behave = no_export
    argv, _ = setup_case(inputs, nco.INIT_PATH, "witness")
    code, out, _ = main(capsys, argv)
    assert code == 1 and record(out)["error"]["code"] == "INTERNAL_ERROR"


def test_a_failed_export_is_reported_with_possible_local_effects(capsys, fake, inputs, monkeypatch):
    def behave(request, passcode, budget, select_root, export):
        passcode()
        try:
            export(enrollment_for(request.role))
        except Exception:
            return ServiceOutcome(value=None, failure=ServiceFailure(kind="internal", code="INTERNAL_ERROR"),
                                  observation=Observation(local="unchanged", network="not-started",
                                                          cleanup="complete", stage="execute", aid=None, sn=None,
                                                          said=None))
        raise AssertionError("the export should have failed")
    fake.behave = behave
    argv, _ = setup_case(inputs, nco.INIT_PATH, "witness")
    real_fsync = os.fsync

    def failing_fsync(fd):
        raise OSError(5, "io")
    monkeypatch.setattr(nco.os, "fsync", failing_fsync)
    try:
        code, out, _ = main(capsys, argv)
    finally:
        monkeypatch.setattr(nco.os, "fsync", real_fsync)
    error = record(out)["error"]
    assert code == 1 and error["partial_state"]["local"] == "unknown"


@pytest.mark.parametrize("kind,code_,exit_", [
    ("authentication", "KEYSTORE_AUTH_FAILED", 4), ("invalid_state", "INVALID_STATE", 5),
    ("busy", "KEYSTORE_BUSY", 6), ("missing_resource", "KEYSTORE_NOT_FOUND", 3),
    ("deadline", "OPERATION_TIMEOUT", 7), ("interrupted", "INTERRUPTED", 130),
    ("needs_input", "CONFIRMATION_REQUIRED", 8), ("internal", "PUBLICATION_FAILED", 1)])
def test_service_failures_keep_the_fixed_public_mapping(capsys, fake, inputs, kind, code_, exit_):
    def behave(request, passcode, budget, select_root, export):
        passcode()
        return ServiceOutcome(value=None, failure=ServiceFailure(kind=kind, code=code_), observation=CHANGED)
    fake.behave = behave
    argv, _ = setup_case(inputs, nco.PROVISION_PATH, "witness")
    code, out, err = main(capsys, argv)
    data = record(out)
    assert code == exit_ and data["error"]["code"] == code_ and data["data"] is None and err == ""


# ---------------------------------------------------------------------------
# F1 · descriptor and alias custody, before any source is consumed
# ---------------------------------------------------------------------------

def _refused_before_consuming(capsys, fake, inputs, argv, passcode_fd, expected=4, argument=None):
    code, out, err = main(capsys, argv)
    error = record(out)["error"]
    assert code == expected, error
    assert fake.calls == []
    assert error["partial_state"]["local"] == "unchanged"
    if argument is not None:
        assert error["details"]["argument"] == argument
    if passcode_fd is not None:
        assert os.read(passcode_fd, 4096) == (PASSCODE + "\n").encode()     # never consumed
    assert PASSCODE not in out + err
    return error


@pytest.mark.parametrize("label", ["closed", "read-write", "write-only", "mode-0640", "two-links", "offset",
                                   "directory", "pipe", "tty", "under-head", "under-lock-root"])
def test_f1_unsafe_manifest_descriptors_are_exit_4(capsys, fake, inputs, label):
    from keri.app.keeping import Keeper
    from keri.cli.common.runtime import installation_lock_root
    doc = manifest_for("provision", "witness")
    if label == "closed":
        fd = 1000
        with pytest.raises(OSError):
            os.fstat(fd)
    elif label == "read-write":
        fd = inputs.manifest(doc, flags=os.O_RDWR)
    elif label == "write-only":
        fd = inputs.manifest(doc, flags=os.O_WRONLY)
    elif label == "mode-0640":
        fd = inputs.manifest(doc, mode=0o640)
    elif label == "two-links":
        fd = inputs.manifest(doc)
        os.link(inputs.root / "manifest.json", inputs.root / "manifest-link.json")
    elif label == "offset":
        fd = inputs.manifest(doc)
        os.lseek(fd, 1, os.SEEK_SET)
    elif label == "directory":
        fd = inputs.open(inputs.head, os.O_RDONLY)
    elif label == "pipe":
        fd = inputs.passcode_pipe(nco.canonical_bytes(doc))
    elif label == "tty":
        leader, follower = os.openpty()
        inputs.fds.extend([leader, follower])
        fd = follower
    elif label == "under-head":
        (inputs.head / "keri").mkdir()
        path = inputs.head / "keri" / "m.json"
        path.write_bytes(nco.canonical_bytes(doc))
        os.chmod(path, 0o600)
        fd = inputs.open(path)
    else:
        root = installation_lock_root(Keeper)
        os.makedirs(root, mode=0o700, exist_ok=True)
        path = os.path.join(root, "w128-m.json")
        with open(path, "wb") as f:
            f.write(nco.canonical_bytes(doc))
        os.chmod(path, 0o600)
        fd = inputs.open(path)
    passcode_fd = inputs.passcode_pipe()
    argv = argv_for(nco.PROVISION_PATH, inputs.head, fd=fd) + ["--yes", "--passcode-fd", str(passcode_fd)]
    try:
        _refused_before_consuming(capsys, fake, inputs, argv, passcode_fd, argument="--manifest-fd")
    finally:
        if label == "under-lock-root":
            os.unlink(path)


@pytest.mark.parametrize("label", ["nonempty", "append", "read-only", "read-write", "mode-0644", "two-links"])
def test_f1_unsafe_enrollment_descriptors_are_exit_4(capsys, fake, inputs, label):
    if label == "nonempty":
        fd = inputs.enrollment(data=b"x")
    elif label == "append":
        fd = inputs.enrollment(flags=os.O_WRONLY | os.O_APPEND)
    elif label == "read-only":
        fd = inputs.enrollment(flags=os.O_RDONLY)
    elif label == "read-write":
        fd = inputs.enrollment(flags=os.O_RDWR)
    elif label == "mode-0644":
        fd = inputs.enrollment(mode=0o644)
    else:
        fd = inputs.enrollment()
        os.link(inputs.enrollment_path, inputs.root / "e-link.json")
    passcode_fd = inputs.passcode_pipe()
    argv = argv_for(nco.INIT_PATH, inputs.head, fd=fd) + ["--yes", "--passcode-fd", str(passcode_fd)]
    _refused_before_consuming(capsys, fake, inputs, argv, passcode_fd, argument="--enrollment-fd")
    assert inputs.enrollment_path.read_bytes() == (b"x" if label == "nonempty" else b"")


def test_f1_shared_descriptors_and_inodes_are_exit_4(capsys, fake, inputs):
    doc = manifest_for("provision", "witness")
    fd = inputs.manifest(doc)
    argv = argv_for(nco.PROVISION_PATH, inputs.head, fd=fd) + ["--yes", "--passcode-fd", str(fd)]
    _refused_before_consuming(capsys, fake, inputs, argv, None)
    # the same file on two descriptors: the passcode source aliases the manifest
    passcode_path = inputs.private("passcode.txt", (PASSCODE + "\n").encode())
    manifest_fd = inputs.open(passcode_path)
    passcode_fd = inputs.open(passcode_path)
    argv = argv_for(nco.PROVISION_PATH, inputs.head, fd=manifest_fd) + ["--yes", "--passcode-fd", str(passcode_fd)]
    _refused_before_consuming(capsys, fake, inputs, argv, None)
    assert os.lseek(passcode_fd, 0, os.SEEK_CUR) == 0
    # a passcode file that is the manifest under another descriptor
    argv = argv_for(nco.PROVISION_PATH, inputs.head, fd=manifest_fd) + ["--yes", "--passcode-file",
                                                                       str(passcode_path)]
    _refused_before_consuming(capsys, fake, inputs, argv, None)


@pytest.mark.parametrize("label", ["symlink", "mode-0644", "missing", "directory", "under-head", "tty-fd",
                                   "write-only-fd"])
def test_f1_unsafe_passcode_sources_are_refused_before_any_read(capsys, fake, inputs, label):
    doc = manifest_for("provision", "witness")
    manifest_fd = inputs.manifest(doc)
    source = ["--passcode-file"]
    expected = 4
    if label == "symlink":
        target = inputs.private("real-pass.txt", (PASSCODE + "\n").encode())
        link = inputs.root / "pass-link.txt"
        os.symlink(target, link)
        source.append(str(link))
    elif label == "mode-0644":
        source.append(str(inputs.private("pass.txt", (PASSCODE + "\n").encode(), mode=0o644)))
    elif label == "missing":
        source.append(str(inputs.root / "absent.txt"))
        expected = 3
    elif label == "directory":
        source.append(str(inputs.head))
    elif label == "under-head":
        path = inputs.head / "pass.txt"
        path.write_bytes((PASSCODE + "\n").encode())
        os.chmod(path, 0o600)
        source.append(str(path))
    elif label == "tty-fd":
        leader, follower = os.openpty()
        inputs.fds.extend([leader, follower])
        source = ["--passcode-fd", str(follower)]
    else:
        source = ["--passcode-fd", str(inputs.open(inputs.private("p.txt", b""), os.O_WRONLY))]
    argv = argv_for(nco.PROVISION_PATH, inputs.head, fd=manifest_fd) + ["--yes"] + source
    _refused_before_consuming(capsys, fake, inputs, argv, None, expected=expected)
    assert os.lseek(manifest_fd, 0, os.SEEK_CUR) == 0                     # the manifest was not read either


SWAPPED = "SwappedW128Replacement"                       # 22 characters, never a valid passcode here


@pytest.mark.parametrize("swap", ["rename-away", "unlink", "rewrite-in-place", "undetected-rename"])
def test_f1_a_swapped_passcode_path_is_never_read(capsys, fake, inputs, monkeypatch, swap):
    """W-128/Q2 (architect #5666): the passcode file is opened once without
    following links, checked through that descriptor and read only through
    it. Replacing what the path names after the checks never reaches the
    loader; changing the held file itself is refused before the service."""
    from keri.cli.services import secrets as ssecrets
    doc = manifest_for("mailbox-deny", "mailbox")
    manifest_fd = inputs.manifest(doc)
    path = inputs.private("pass.txt", (PASSCODE + "\n").encode())
    replacement = inputs.private("replacement.txt", (SWAPPED + "\n").encode())
    read, loaded = nco.read_manifest, []
    real_load = ssecrets.load_fd

    def swap_then_read(held, *args, **kwargs):
        data = read(held, *args, **kwargs)                # after hold_inputs checked the held descriptor
        if swap == "undetected-rename":
            # Swap the path, then refresh the held snapshot as if the swap were
            # invisible to the recheck: the loader must still read the held
            # inode, proving no reopen by path.
            os.rename(path, inputs.root / "pass-original.txt")
            os.rename(replacement, path)
            fd, owned, _ = held.inputs["--passcode-file"]
            held.inputs["--passcode-file"] = (fd, owned, nco._snapshot(os.fstat(fd)))
        elif swap == "rename-away":
            os.rename(path, inputs.root / "pass-original.txt")      # the held inode keeps its single link
            os.rename(replacement, path)
        elif swap == "unlink":
            os.unlink(path)
            os.rename(replacement, path)
        else:
            with open(path, "r+b") as f:                  # the held inode itself changes
                f.write((SWAPPED + "\n").encode())
        return data

    def spy(fd, **kwargs):
        value = real_load(fd, **kwargs)
        loaded.append(value)
        return value
    monkeypatch.setattr(nco, "read_manifest", swap_then_read)
    monkeypatch.setattr(ssecrets, "load_fd", spy)
    argv = argv_for(nco.MAILBOX_DENY_PATH, inputs.head, fd=manifest_fd) + ["--yes", "--passcode-file", str(path)]
    code, out, err = main(capsys, argv)
    assert SWAPPED not in loaded and SWAPPED not in out + err
    if swap == "rewrite-in-place":                         # refused by the pre-read recheck: nothing is loaded
        assert loaded == [] and code == 4 and fake.calls == []
        assert record(out)["error"]["code"] == "INVALID_PERMISSIONS"
    elif swap == "undetected-rename":                      # read only through the held descriptor
        assert loaded == [PASSCODE] and code == 0 and len(fake.calls) == 1
    else:                                                  # the rename/unlink changed the held inode's ctime or links
        assert loaded == [] and code == 4 and fake.calls == []


def test_f1_a_manifest_changed_after_the_checks_is_refused_before_it_is_read(capsys, fake, inputs, monkeypatch):
    import keri.cli.common.node_custody_options as module
    doc = manifest_for("mailbox-deny", "mailbox")
    manifest_fd = inputs.manifest(doc)
    reads, real_read = [], module._bounded_read
    real_hold = module.hold_inputs

    def spy_read(*args, **kwargs):
        reads.append(1)
        return real_read(*args, **kwargs)

    from contextlib import contextmanager

    @contextmanager
    def hold_then_touch(request):
        with real_hold(request) as held:
            with open(inputs.root / "manifest.json", "r+b") as f:     # the held inode changes after the checks
                f.write(b" ")
            yield held
    monkeypatch.setattr(module, "_bounded_read", spy_read)
    monkeypatch.setattr(module, "hold_inputs", hold_then_touch)
    passcode_fd = inputs.passcode_pipe()
    argv = argv_for(nco.MAILBOX_DENY_PATH, inputs.head, fd=manifest_fd) + ["--yes", "--passcode-fd", str(passcode_fd)]
    _refused_before_consuming(capsys, fake, inputs, argv, passcode_fd, argument="--manifest-fd")
    assert reads == []


def test_f1_a_passcode_file_that_is_a_fifo_is_refused_without_blocking(capsys, fake, inputs):
    doc = manifest_for("mailbox-deny", "mailbox")
    manifest_fd = inputs.manifest(doc)
    fifo = inputs.root / "pass.fifo"
    os.mkfifo(fifo, 0o600)
    argv = argv_for(nco.MAILBOX_DENY_PATH, inputs.head, fd=manifest_fd) + ["--yes", "--passcode-file", str(fifo)]
    _refused_before_consuming(capsys, fake, inputs, argv, None, argument="--passcode-file")


def test_f1_an_alias_of_a_standard_stream_is_refused(tmp_path):
    """The manifest is the very file the child's stderr writes to."""
    shared = tmp_path / "stderr-and-manifest.json"
    shared.write_bytes(b"")
    os.chmod(shared, 0o600)
    with open(shared, "ab") as err_file:
        result = _child(tmp_path, "provision-manifest-is-stderr", stderr=err_file, shared=str(shared))
    assert result["rc"] == 4 and result["error"]["code"] == "INVALID_PERMISSIONS"
    assert result["calls"] == 0


@pytest.mark.parametrize("path,role", [(nco.MAILBOX_DENY_PATH, "mailbox"), (nco.INIT_PATH, "witness")])
def test_f1_the_budget_deadline_is_exit_7_before_the_service(capsys, fake, inputs, monkeypatch, path, role):
    monkeypatch.setattr(nco, "BUDGET_S", 0.0)
    argv, _ = setup_case(inputs, path, role)
    code, out, _ = main(capsys, argv)
    error = record(out)["error"]
    assert code == 7 and error["code"] == "OPERATION_TIMEOUT" and fake.calls == []
    assert error["partial_state"]["local"] == "unchanged"


def test_f1_a_real_sigint_while_waiting_for_the_passcode_is_exit_130(capsys, fake, inputs):
    doc = manifest_for("mailbox-deny", "mailbox")
    manifest_fd = inputs.manifest(doc)
    passcode_fd = inputs.passcode_pipe(data=b"", close_writer=False)       # the writer stays open: the read waits
    argv = argv_for(nco.MAILBOX_DENY_PATH, inputs.head, fd=manifest_fd) + ["--yes", "--passcode-fd",
                                                                          str(passcode_fd)]
    previous = signal.getsignal(signal.SIGINT)
    timer = threading.Timer(0.5, os.kill, (os.getpid(), signal.SIGINT))
    timer.start()
    try:
        code, out, err = main(capsys, argv)
    finally:
        timer.cancel()
    error = record(out)["error"]
    assert code == 130 and error["code"] == "INTERRUPTED" and fake.calls == []
    assert error["partial_state"]["local"] == "unchanged" and err == ""
    assert signal.getsignal(signal.SIGINT) is previous


def test_f1_a_pre_marked_cancellation_is_exit_130_without_input(capsys, fake, inputs, monkeypatch):
    real = nco.budget

    def marked(started):
        budget = real(started)
        budget.cancel.mark()
        return budget
    monkeypatch.setattr(nco, "budget", marked)
    argv, _ = setup_case(inputs, nco.MAILBOX_DENY_PATH, "mailbox")
    code, out, _ = main(capsys, argv)
    assert code == 130 and fake.calls == []


@pytest.mark.parametrize("value", ["short", PASSCODE + "x", PASSCODE[:-1] + "=", PASSCODE[:-1] + " "])
def test_f1_init_needs_exactly_21_base64url_characters_and_echoes_nothing(capsys, fake, inputs, value):
    fd = inputs.enrollment()
    passcode_fd = inputs.passcode_pipe((value + "\n").encode())
    argv = argv_for(nco.INIT_PATH, inputs.head, fd=fd) + ["--yes", "--passcode-fd", str(passcode_fd)]
    code, out, err = main(capsys, argv)
    error = record(out)["error"]
    assert code == 2 and error["code"] == "SECRET_MALFORMED" and fake.calls == []
    assert value not in out + err and "21" not in error["message"]


def test_f1_non_canonical_or_foreign_manifests_are_usage_2(capsys, fake, inputs):
    doc = manifest_for("provision", "witness")
    variants = [json.dumps(doc, indent=1).encode(), json.dumps(doc).encode(),
                nco.canonical_bytes({**doc, "aid": aid("OTHER")}),
                nco.canonical_bytes(manifest_for("provision", "mailbox")), b"{}", b"\xef\xbb\xbf{}"]
    for data in variants:
        fd = inputs.manifest(data=data, name=f"m{len(inputs.fds)}.json")
        passcode_fd = inputs.passcode_pipe()
        argv = argv_for(nco.PROVISION_PATH, inputs.head, fd=fd) + ["--yes", "--passcode-fd", str(passcode_fd)]
        error = _refused_before_consuming(capsys, fake, inputs, argv, passcode_fd, expected=2,
                                          argument="--manifest-fd")
        assert error["code"] == "MANIFEST_INVALID"
    accepted = nco.canonical_bytes(doc)[:-1]                       # the final LF is optional
    fd = inputs.manifest(data=accepted, name="m-nolf.json")
    argv = argv_for(nco.PROVISION_PATH, inputs.head, fd=fd) + ["--yes", "--passcode-fd", str(inputs.passcode_pipe())]
    assert main(capsys, argv)[0] == 0 and fake.calls[-1]["request"].manifest == nco.canonical_bytes(doc)


def test_f1_missing_consent_and_missing_passcode_are_exit_8_before_any_input(capsys, fake, inputs):
    argv, _ = setup_case(inputs, nco.MAILBOX_DENY_PATH, "mailbox")
    no_yes = [t for t in argv if t != "--yes"]
    code, out, _ = main(capsys, no_yes)
    assert code == 8 and record(out)["error"]["code"] == "CONFIRMATION_REQUIRED" and fake.calls == []
    i = argv.index("--passcode-fd")
    passcode_fd = int(argv[i + 1])
    no_source = argv[:i] + argv[i + 2:]
    code, out, _ = main(capsys, no_source)
    assert code == 8 and record(out)["error"]["code"] == "INPUT_REQUIRED" and fake.calls == []
    assert os.read(passcode_fd, 4096) == (PASSCODE + "\n").encode()


# ---------------------------------------------------------------------------
# F1 · zero leaks in stdout, stderr and DEBUG_KLI diagnostics
# ---------------------------------------------------------------------------

def _fragments(inputs):
    return [PASSCODE, LEAK, str(inputs.head), "headW128x", NAME, ALIAS, frame("a"), frame("m")]


def test_f1_an_escaping_service_exception_leaks_nothing_even_with_debug(capsys, fake, inputs, monkeypatch):
    def explode(request, passcode, budget, select_root, export):
        secret = passcode()
        raise RuntimeError(f"boom {secret} {request.head_dir} {request.manifest!r} {request.alias}")
    fake.behave = explode
    monkeypatch.setenv("DEBUG_KLI", "1")
    argv, _ = setup_case(inputs, nco.PROVISION_PATH, "mailbox")
    code, out, err = main(capsys, argv)
    assert code == 1 and record(out)["error"]["code"] == "INTERNAL_ERROR"
    for fragment in _fragments(inputs):
        assert fragment not in out and fragment not in err, fragment


def test_f1_refusals_and_successes_leak_no_input_fragment(capsys, fake, inputs, monkeypatch):
    monkeypatch.setenv("DEBUG_KLI", "1")
    texts = []
    for path, role in CASES:
        argv, _ = setup_case(inputs, path, role)
        texts.append(main(capsys, argv)[1:])
        texts.append(main(capsys, argv, output="human")[1:])
    argv, _ = setup_case(inputs, nco.PROVISION_PATH, "watcher")
    texts.append(main(capsys, argv + ["--bogus", PASSCODE])[1:])
    texts.append(main(capsys, [t for t in argv if t != "--yes"] + ["--yes=" + PASSCODE])[1:])
    assert len(texts) == 2 * len(CASES) + 2
    for out, err in texts:
        for fragment in _fragments(inputs):
            assert fragment not in out and fragment not in err, fragment


def test_f1_reprs_are_redacted(inputs):
    held = nco.Held()
    assert repr(held) == "Held(<redacted>)"
    passcode = node_options.Passcode(PASSCODE)
    assert PASSCODE not in repr(passcode) and PASSCODE not in str(passcode)
    passcode.discard()


# ---------------------------------------------------------------------------
# Routing: never the online branch, the legacy parser or a write planner
# ---------------------------------------------------------------------------

def test_custody_never_reaches_the_online_node_branch_legacy_parser_or_planner(capsys, fake, inputs, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("a custody path reached a forbidden branch")
    monkeypatch.setattr(kli, "_dispatch_node", forbidden)
    monkeypatch.setattr(kli, "_dispatch_legacy", forbidden)
    monkeypatch.setattr(kli, "_legacy_parser", forbidden)
    monkeypatch.setattr(kli, "acquire_lease", forbidden)
    monkeypatch.setattr(node_options, "admit", forbidden)
    monkeypatch.setattr(node_options, "resolve_address", forbidden)
    for path, role in CASES:
        argv, _ = setup_case(inputs, path, role)
        code, out, err = main(capsys, argv)
        assert code == 0 and err == "", (path, out)


def test_the_online_node_leaves_still_use_their_own_branch(capsys, monkeypatch):
    seen = []
    monkeypatch.setattr(kli, "_dispatch_custody", lambda *a, **k: seen.append("custody") or 99)
    code, out, _ = main(capsys, ["node", "status", "--head-dir", "/nonexistent/w128"])
    assert "custody" not in seen and code != 99


@pytest.mark.parametrize("argv,code_,error_", [
    (["node", "client"], 2, "COMMAND_REQUIRED"), (["node", "mailbox"], 2, "COMMAND_REQUIRED"),
    (["node", "client", "list"], 2, "UNKNOWN_COMMAND"), (["node", "mailbox", "provision"], 2, "UNKNOWN_COMMAND"),
    (["node", "mailbox", "clear"], 2, "UNKNOWN_COMMAND"), (["node", "witness", "provision"], 2, "UNKNOWN_COMMAND"),
    (["node", "initialize"], 2, "UNKNOWN_COMMAND"), (["node", "provision", "client"], 2, "INVALID_ARGUMENT")])
def test_unlisted_node_paths_fail_closed(capsys, fake, argv, code_, error_):
    code, out, _ = main(capsys, argv)
    assert code == code_ and record(out)["error"]["code"] == error_ and fake.calls == []


def _drifted(monkeypatch, path, change):
    tables = catalog._load()
    by_path = dict(tables.by_path)
    spec = json.loads(json.dumps(by_path[path]))
    change(spec)
    by_path[path] = spec
    monkeypatch.setattr(catalog, "_tables", dataclasses.replace(tables, by_path=by_path))


@pytest.mark.parametrize("change,code_", [
    (lambda s: s["input_schema"]["properties"]["expected_aid"].update(maxLength=256), "CATALOG_INVALID"),
    (lambda s: s["input_schema"]["required"].remove("manifest_fd"), "CATALOG_INVALID"),
    (lambda s: s.update(effects=["read", "local-write"], mutability="local-write"), "CATALOG_INVALID"),
    (lambda s: s.update(exit_codes=[0, 1, 2]), "CATALOG_INVALID"),
    (lambda s: s["result_schema"]["anyOf"].reverse(), "INTERNAL_ERROR"),               # bulk before P8-P
    (lambda s: s["result_schema"]["anyOf"][0]["anyOf"].reverse(), "INTERNAL_ERROR"),
    (lambda s: s.update(result_schema=s["result_schema"]["anyOf"][0]), "INTERNAL_ERROR"),  # P8-P alone (W-128)
    (lambda s: s["result_schema"]["anyOf"].pop(), "INTERNAL_ERROR"),
    (lambda s: s["result_schema"]["anyOf"][0]["anyOf"][3]["properties"]["state"].update(const="applied"),
     "INTERNAL_ERROR")])
def test_a_substituted_descriptor_fails_closed_before_any_input(capsys, fake, inputs, monkeypatch, change, code_):
    argv, _ = setup_case(inputs, nco.PROVISION_PATH, "witness")
    passcode_fd = int(argv[argv.index("--passcode-fd") + 1])
    _drifted(monkeypatch, nco.PROVISION_PATH, change)
    code, out, _ = main(capsys, argv)
    error = record(out)["error"]
    assert code == 1 and error["code"] == code_ and fake.calls == []
    assert os.read(passcode_fd, 4096) == (PASSCODE + "\n").encode()


# ---------------------------------------------------------------------------
# Child processes: discovery imports nothing, S1 refusals touch nothing, and
# the real descriptors of a subprocess run
# ---------------------------------------------------------------------------

SRC = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(kli.__file__))))     # .../src
assert os.path.isfile(os.path.join(SRC, "keri", "cli", "kli.py"))

_PIN = r"""
import keri as _keri
assert _keri.__file__.startswith(os.path.join(SRC, "keri") + os.sep), _keri.__file__
"""

_PRELUDE = r"""
import builtins, fcntl, io, json, os, socket, sys
sys.path.insert(0, SRC)
""" + _PIN + r"""
calls = []
BLOCK = ("keri.cli.services.node_custody", "keri.cli.services.node_", "keri.cli.common.node_addressing",
         "keri.cli.commands.node", "keri.app", "keri.db", "keri.vdr", "lmdb", "hio.base", "hio.core")
if DISCOVERY:
    BLOCK += ("keri.cli.common.node_custody_options", "keri.cli.common.node_options")
class Blocker:
    def find_spec(self, name, path=None, target=None):
        if name.startswith(BLOCK):
            calls.append("import:" + name)
            raise ImportError(name)
        return None
"""

_DISCOVERY_CHILD = _PRELUDE + r"""
from keri.cli import kli
before = set(sys.modules)
sys.meta_path.insert(0, Blocker())
results = []
argvs = [["capabilities", "--output", "json"], ["schema", "node", "--output", "json"],
         ["schema", "node", "client", "--output", "json"], ["schema", "node", "mailbox", "--output", "json"],
         ["schema", "node", "registrar", "--output", "json"], ["schema", "node", "observer", "--output", "json"]]
for leaf in (["node", "init"], ["node", "provision"], ["node", "client", "provision"],
             ["node", "mailbox", "revise"], ["node", "mailbox", "deny"], ["node", "registrar", "revise"],
             ["node", "observer", "revise"]):
    argvs += [leaf + ["--describe", "--output", "json"], leaf + ["--help"], ["schema"] + leaf + ["--output", "json"]]
out = sys.stdout
for argv in argvs:
    sys.stdout = io.StringIO()
    rc = kli.main(argv)
    text = sys.stdout.getvalue()
    sys.stdout = out
    results.append({"argv": argv, "rc": rc, "bytes": len(text)})
added = sorted(m for m in set(sys.modules) - before if m.startswith(BLOCK))
print(json.dumps({"results": results, "calls": calls, "added": added}))
"""


def _run_child(code, env_extra=None, timeout=180, **kwargs):
    env = {k: v for k, v in os.environ.items() if not k.startswith("KLI_") and k != "DEBUG_KLI"}
    env.update(env_extra or {})
    return subprocess.run([sys.executable, "-I", "-c", "SRC = " + repr(SRC) + "\nDISCOVERY = True\n" + code],
                          capture_output="stderr" not in kwargs, text=True, timeout=timeout,
                          stdin=subprocess.DEVNULL, env=env, **kwargs)


def test_f0_discovery_help_and_describe_import_no_service_options_or_leaf_module():
    r = _run_child(_DISCOVERY_CHILD)
    assert r.returncode == 0, r.stderr[-800:]
    out = json.loads(r.stdout.splitlines()[-1])
    assert out["calls"] == [] and out["added"] == []
    assert all(item["rc"] == 0 and item["bytes"] > 0 for item in out["results"]), out["results"]


_S1_CHILD = _PRELUDE + r"""
from keri.cli import kli
from keri.cli.common import catalog
catalog.catalog()
VECTORS = json.loads(sys.argv[1])
before = set(sys.modules)
sys.meta_path.insert(0, Blocker())
def _from_gettext():
    # argparse's constructor asks gettext for the stdlib locale catalogs
    # (os.stat on <prefix>/share/locale/*/messages.mo): the parser's own
    # translation lookup, never an input resource.
    frame = sys._getframe(2)
    while frame is not None:
        if frame.f_code.co_filename.endswith(os.sep + "gettext.py"):
            return True
        frame = frame.f_back
    return False
def poison(module, name):
    real = getattr(module, name)
    def wrapper(*args, **kwargs):
        if not (name == "stat" and _from_gettext()):
            calls.append(module.__name__ + "." + name)
        return real(*args, **kwargs)
    setattr(module, name, wrapper)
for module, names in ((os, ("open", "read", "write", "fstat", "lstat", "stat", "scandir", "listdir", "dup", "dup2",
                            "mkdir", "makedirs", "rename", "replace", "unlink", "remove", "rmdir", "chmod",
                            "fsync", "lseek", "pipe", "fork", "kill")),
                      (fcntl, ("fcntl", "flock", "lockf")), (builtins, ("open",)), (io, ("open",)),
                      (socket, ("socket", "getaddrinfo", "create_connection", "gethostbyname"))):
    for name in names:
        if hasattr(module, name):
            poison(module, name)
results = []
real_stdout, real_stderr = sys.stdout, sys.stderr
for vector in VECTORS:
    for key in [k for k in os.environ if k.startswith("KLI_")]:
        del os.environ[key]
    os.environ.update(vector.get("env", {}))
    calls.clear()
    sys.stdout, sys.stderr = io.StringIO(), io.StringIO()
    try:
        rc = kli.main(vector["argv"])
    finally:
        out, err = sys.stdout.getvalue(), sys.stderr.getvalue()
        sys.stdout, sys.stderr = real_stdout, real_stderr
    results.append({"rc": rc, "out": out, "err": err, "calls": list(calls)})
added = sorted(m for m in set(sys.modules) - before if m.startswith(BLOCK))
print(json.dumps({"results": results, "added": added}))
"""

SECRET_TOKEN = "S1SecretTokenW128"
HEAD = "/srv/w128/s1/headW128x"


def _base(path, consent):
    argv = argv_for(path, HEAD, fd=9)
    return argv + ["--passcode-fd", "7"] + (["--yes"] if consent else [])


S1_EXTRAS = [
    (["--dry-run"], {}), (["--confirm-token", SECRET_TOKEN], {}), (["--once"], {}), (["--timeout", "5"], {}),
    (["--lock-timeout", "1"], {}), (["--node", "/srv/" + SECRET_TOKEN], {}), (["--nopasscode"], {}),
    (["--passcode", SECRET_TOKEN], {}), (["--salt", SECRET_TOKEN], {}), (["--seed", SECRET_TOKEN], {}),
    (["--aeid", SECRET_TOKEN], {}), (["--salt-file", "/" + SECRET_TOKEN], {}), (["--seed-fd", "5"], {}),
    (["--new-file", "/" + SECRET_TOKEN], {}), (["--passcode-file", "/" + SECRET_TOKEN], {}),
    (["--name", SECRET_TOKEN], {}), (["--bogus", SECRET_TOKEN], {}), ([SECRET_TOKEN], {}),
    (["--yes=" + SECRET_TOKEN], {}), (["--preview"], {}), (["--profile", SECRET_TOKEN], {}),
    (["--startup-timeout", "5"], {}), (["--expected-aid", AID], {}), (["--role", "observer"], {}),
    ([], {"KLI_TIMEOUT": "5"}), ([], {"KLI_NODE": "/srv/" + SECRET_TOKEN}), ([], {"KLI_HEAD_DIR": "/srv/x"}),
    ([], {"KLI_KEYSTORE_PASSCODE": SECRET_TOKEN}), ([], {"KLI_SALT": SECRET_TOKEN}), ([], {"KLI_SEED": ""}),
    ([], {"KLI_KEYSTORE_NEW_PASSCODE": SECRET_TOKEN}),
]
S1_SYNTAX = [
    (nco.INIT_PATH, {"http": "0"}), (nco.INIT_PATH, {"tcp": "5631"}), (nco.INIT_PATH, {"no_tcp": True}),
    (nco.INIT_PATH, {"role": "mailbox", "tcp": "5632", "no_tcp": None}), (nco.INIT_PATH, {"role": "client"}),
    (nco.INIT_PATH, {"tcp": None, "no_tcp": None}), (nco.INIT_PATH, {"enrollment_fd": "2"}),
    (nco.INIT_PATH, {"enrollment_fd": "009"}), (nco.PROVISION_PATH, {"role": "client"}),
    (nco.PROVISION_PATH, {"expected_aid": SECRET_TOKEN}), (nco.CLIENT_PROVISION_PATH, {"head_dir": "rel/" + SECRET_TOKEN}),
    (nco.MAILBOX_REVISE_PATH, {"head_dir": "/srv/../" + SECRET_TOKEN}), (nco.MAILBOX_DENY_PATH, {"alias": None}),
    # W-133 (P8-CHO section B): --capture-fd exactly on a registrar's provision and revise; no TCP for bulk roles
    (nco.PROVISION_PATH, {"role": "registrar", "capture_fd": None}),
    (nco.PROVISION_PATH, {"role": "observer", "capture_fd": "10"}),
    (nco.PROVISION_PATH, {"capture_fd": "10"}), (nco.REGISTRAR_REVISE_PATH, {"capture_fd": None}),
    (nco.REGISTRAR_REVISE_PATH, {"capture_fd": "2"}), (nco.REGISTRAR_REVISE_PATH, {"capture_fd": "010"}),
    (nco.OBSERVER_REVISE_PATH, {"capture_fd": "10"}),
    (nco.INIT_PATH, {"role": "registrar", "tcp": "5632", "no_tcp": None}),
    (nco.INIT_PATH, {"role": "observer", "capture_fd": "10"}),
]


def test_f1_s1_refusals_touch_nothing_with_or_without_consent():
    vectors, expected = [], []
    for consent in (True, False):
        for path in nco.CUSTODY_PATHS:
            for extra, env in S1_EXTRAS:
                if extra == ["--expected-aid", AID] and path != nco.INIT_PATH:
                    continue
                argv = _base(path, consent) + extra
                if extra and extra[0] == "--yes=" + SECRET_TOKEN and consent:
                    argv = [t for t in argv if t != "--yes"] + extra
                vectors.append({"argv": argv + ["--output", "json"], "env": env})
                expected.append(2)
        for path, over in S1_SYNTAX:
            argv = argv_for(path, HEAD, fd=9, **over) + ["--passcode-fd", "7"] + (["--yes"] if consent else [])
            vectors.append({"argv": argv + ["--output", "json"]})
            expected.append(2)
        for raw in ("1", "2", "07", "x"):
            vectors.append({"argv": _base(nco.MAILBOX_DENY_PATH, consent)[:-3 if consent else -2]
                            + ["--passcode-fd", raw] + (["--yes"] if consent else []) + ["--output", "json"]})
            expected.append(2)
    # input-free consent and source checks: exit 8, still touching nothing
    for path in nco.CUSTODY_PATHS:
        vectors.append({"argv": _base(path, False) + ["--output", "json"]})
        expected.append(8)
        vectors.append({"argv": argv_for(path, HEAD, fd=9) + ["--yes", "--output", "json"]})
        expected.append(8)
    r = subprocess.run(
        [sys.executable, "-I", "-c", "SRC = " + repr(SRC) + "\nDISCOVERY = False\n" + _S1_CHILD, json.dumps(vectors)],
        capture_output=True, text=True, timeout=600, stdin=subprocess.DEVNULL,
        env={k: v for k, v in os.environ.items() if not k.startswith("KLI_") and k != "DEBUG_KLI"})
    assert r.returncode == 0, r.stderr[-1500:]
    out = json.loads(r.stdout.splitlines()[-1])
    assert out["added"] == []
    assert len(out["results"]) == len(vectors) == len(expected)
    for vector, want, got in zip(vectors, expected, out["results"]):
        assert got["rc"] == want, (vector, got)
        assert got["calls"] == [], (vector, got["calls"])
        lines = got["out"].splitlines()
        assert len(lines) == 1, (vector, got)
        error = json.loads(lines[0])["error"]
        assert error["partial_state"]["local"] == "unchanged"
        for fragment in (SECRET_TOKEN, "headW128x"):
            assert fragment not in got["out"] and fragment not in got["err"], (vector, got)
        assert got["err"] == "", (vector, got["err"])


_E2E_CHILD = r"""
import dataclasses, json, os, socket, sys, types
sys.path.insert(0, SRC)
""" + _PIN + r"""
calls = {"socket": 0, "execute": 0}
real_socket = socket.socket
class NoNetwork(socket.socket):
    # hio's logger opens a local AF_UNIX syslog datagram socket when the
    # lock-root resolver imports Keeper; only network families are refused.
    def __init__(self, family=-1, *a, **k):
        if family in (socket.AF_INET, socket.AF_INET6):
            calls["socket"] += 1
            raise OSError("no network")
        super().__init__(family, *a, **k)
def no_resolution(*a, **k):
    calls["socket"] += 1
    raise OSError("no network")
socket.socket = NoNetwork
socket.getaddrinfo = socket.create_connection = socket.gethostbyname = no_resolution
from keri.cli.services.types import Observation, ServiceOutcome
@dataclasses.dataclass(frozen=True, kw_only=True)
class CustodyRequest:
    operation: str; role: str; head_dir: str; name: str; base: str; alias: str
    expected_aid: object; http: object; tcp: object; manifest: object; authorized: bool
ENROLL = sys.argv[1].encode()
AID = sys.argv[2]
def execute(request, *, passcode, budget, select_root, export):
    calls["execute"] += 1
    secret = passcode()
    if request.operation == "init":
        export(ENROLL)
    return ServiceOutcome(value={"schema_version": "1", "operation": request.operation, "role": request.role,
                                 "aid": AID, "state": {"init": "pending"}.get(request.operation, "provisioned")},
                          failure=None, observation=Observation(local="changed", network="not-started",
                                                                cleanup="complete", stage="execute", aid=None,
                                                                sn=None, said=None))
module = types.ModuleType("keri.cli.services.node_custody")
module.CustodyRequest, module.execute = CustodyRequest, execute
sys.modules["keri.cli.services.node_custody"] = module
from keri.cli.kli import main
rc = main(sys.argv[3:])
sys.stderr.write("W128CALLS " + json.dumps(calls) + "\n")
sys.exit(rc)
"""


def _e2e(tmp_path, argv, pass_fds, stderr=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("KLI_") and k != "DEBUG_KLI"}
    return subprocess.run([sys.executable, "-I", "-c", "SRC = " + repr(SRC) + "\n" + _E2E_CHILD,
                           enrollment_for("witness").decode(), AID] + argv,
                          stdout=subprocess.PIPE, stderr=stderr if stderr is not None else subprocess.PIPE,
                          text=True, timeout=180, stdin=subprocess.DEVNULL, env=env, pass_fds=pass_fds)


def _calls(stderr):
    lines = [l for l in stderr.splitlines() if l.startswith("W128CALLS ")]
    other = [l for l in stderr.splitlines() if not l.startswith("W128CALLS ")]
    return json.loads(lines[-1][len("W128CALLS "):]), other


def test_subprocess_init_and_provision_with_real_descriptors(tmp_path):
    made = Inputs(tmp_path)
    try:
        enrollment_fd = made.enrollment()
        passcode_fd = made.passcode_pipe()
        argv = argv_for(nco.INIT_PATH, made.head, fd=enrollment_fd) + ["--yes", "--passcode-fd", str(passcode_fd),
                                                                       "--output", "json"]
        r = _e2e(tmp_path, argv, (enrollment_fd, passcode_fd))
        calls, other = _calls(r.stderr)
        assert r.returncode == 0 and other == [] and calls == {"socket": 0, "execute": 1}, r.stderr
        envelope = json.loads(r.stdout)
        assert r.stdout.count("\n") == 1 and envelope["ok"] and envelope["data"]["state"] == "pending"
        assert made.enrollment_path.read_bytes() == enrollment_for("witness")

        manifest_fd = made.manifest(manifest_for("provision", "witness"))
        passcode_path = made.private("pass.txt", (PASSCODE + "\n").encode())
        argv = argv_for(nco.PROVISION_PATH, made.head, fd=manifest_fd) + ["--yes", "--passcode-file",
                                                                          str(passcode_path)]
        r = _e2e(tmp_path, argv, (manifest_fd,))
        calls, other = _calls(r.stderr)
        assert r.returncode == 0 and other == [] and calls == {"socket": 0, "execute": 1}, r.stderr
        assert r.stdout == f"node provision: role witness, aid {AID}, state provisioned\n"
    finally:
        made.close()


def test_subprocess_unpassed_descriptor_is_exit_4_and_never_calls_the_service(tmp_path):
    made = Inputs(tmp_path)
    try:
        manifest_fd = made.manifest(manifest_for("mailbox-deny", "mailbox"))
        argv = argv_for(nco.MAILBOX_DENY_PATH, made.head, fd=manifest_fd) + ["--yes", "--passcode-fd", "250",
                                                                            "--output", "json"]
        r = _e2e(tmp_path, argv, ())                               # neither descriptor is inherited
        calls, other = _calls(r.stderr)
        assert r.returncode == 4 and other == [] and calls == {"socket": 0, "execute": 0}
        assert json.loads(r.stdout)["error"]["code"] == "INVALID_PERMISSIONS"
    finally:
        made.close()


def _child(tmp_path, label, *, stderr, shared):
    made = Inputs(tmp_path / label)
    try:
        manifest_fd = made.open(shared)
        passcode_fd = made.passcode_pipe()
        argv = argv_for(nco.PROVISION_PATH, made.head, fd=manifest_fd) + ["--yes", "--passcode-fd", str(passcode_fd),
                                                                         "--output", "json"]
        r = _e2e(tmp_path, argv, (manifest_fd, passcode_fd), stderr=stderr)
        with open(shared, "rb") as f:
            calls = json.loads([l for l in f.read().decode().splitlines() if l.startswith("W128CALLS ")][-1][10:])
        return {"rc": r.returncode, "error": json.loads(r.stdout)["error"], "calls": calls["execute"]}
    finally:
        made.close()
