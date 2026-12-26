# -*- encoding: utf-8 -*-
"""
tests.cli.test_kli_agentic_contract module

The standalone T1-T9 agentic contract suite for ``kli`` (W-61, Phase 4).

Every check drives the real entry point in a child process (``kli.main``
behind a small bootstrap), against a disposable installation: both store
heads (primary and alternate) of every store class, HOME and the lock root
live under one temporary directory, and every file the child opens is
recorded so a stray path outside it fails the test. Nothing here imports a
fixture from another test module, so the suite can be run on its own:

    pytest tests/cli/test_kli_agentic_contract.py

The matrix it covers (docs/kli-agentic-contract.md):

T1 one JSON document or NDJSON sequence on stdout, nothing else; the
   envelope validates; meta.exit_code is the process exit code; no ANSI.
T2 closed stdin never prompts: missing input is 8 before any effect, an
   unsupported capability is 2.
T3 bounded waits: --timeout ends a pending wait as 7, accepted state is
   kept and not replayed; SIGINT is 130.
T4 every --dry-run is 10, leaves every store byte-identical, and its data
   validates against the shared preview-v1 schema and the command's own.
T5 secret sentinels never reach stdout or stderr.
T6 a held keystore is 6 (retryable) within --lock-timeout, nothing changed.
T7 --describe, kli schema and kli capabilities agree; published required
   inputs agree exactly with what the parser enforces, and a missing one is
   2 before any store or input file is opened.
T8 library modules never import keri.cli; held commands stay legacy.
T9 results carry the accepted KEL: sn, SAID and keys equal the stored event.
"""
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

BOOT = r"""
import json, os, sys
root = os.environ["KLI_CONTRACT_ROOT"]
poison = os.environ.get("KLI_CONTRACT_POISON")
if poison:
    import builtins, getpass
    def _poisoned(*a, **k):
        with open(poison, "a") as f:
            f.write("prompted\n")
        raise EOFError("poisoned prompt")
    getpass.getpass = _poisoned
    builtins.input = _poisoned
from hio.base import filing
from keri.app import keeping, configing, notifying, storing
from keri.db import basing
from keri.vdr import eventing as veventing
for klas in (keeping.Keeper, basing.Baser, veventing.Reger, configing.Configer, notifying.Noter, storing.Mailboxer):
    klas.HeadDirPath = os.path.join(root, "primary")
    klas.AltHeadDirPath = os.path.join(root, "alt")
read = []
_real_root = os.path.realpath(root)
import builtins as _b
_open, _os_open = _b.open, os.open
def _note(path):
    try:
        full = os.path.realpath(os.fspath(path))
    except TypeError:
        return
    if full.startswith(_real_root + os.sep):
        read.append(full)
def _spy_open(file, *a, **k):
    _note(file)
    return _open(file, *a, **k)
def _spy_os_open(path, *a, **k):
    _note(path)
    return _os_open(path, *a, **k)
_b.open, os.open = _spy_open, _spy_os_open
opened = []
_reopen = filing.Filer.reopen
def reopen(self, *a, **k):
    try:
        return _reopen(self, *a, **k)
    finally:
        if getattr(self, "path", None):
            opened.append(self.path)
filing.Filer.reopen = reopen
from keri.cli import kli
from keri.cli.common import dispatching
invoked = []
_invoke = dispatching.invoke
def invoke(*a, **k):
    invoked.append(True)
    return _invoke(*a, **k)
dispatching.invoke = invoke
batch = os.environ.get("KLI_CONTRACT_BATCH")
try:
    if batch:
        import contextlib, io
        results = []
        with open(batch) as f:
            argvs = json.load(f)
        for argv in argvs:
            out, err = io.StringIO(), io.StringIO()
            first, files, invoked[:] = len(opened), len(read), []
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = kli.main(argv)
            # per invocation: exit code, streams, stores opened (Filer), files
            # opened under the installation (open/os.open), adapter reached
            results.append([code, out.getvalue(), err.getvalue(), opened[first:], read[files:], bool(invoked)])
        with open(batch + ".out", "w") as f:
            json.dump(results, f)
        rc = 0
    else:
        rc = kli.main(sys.argv[1:])
finally:
    with open(os.environ["KLI_CONTRACT_TRACE"], "w") as f:
        json.dump(opened, f)
sys.exit(rc)
"""

SALT = "0ACDEyMzQ1Njc4OWxtbm9aBc"                  # a public test salt, not a secret
NAME = "ks"
ALIAS = "a"
DT = "2026-01-01T00:00:00.000000+00:00"
EXIT_TABLE = {0: "success", 1: "internal", 2: "usage", 3: "not-found", 4: "auth", 5: "conflict", 6: "lock",
              7: "timeout", 8: "input-required", 9: "verification", 10: "dry-run-success", 130: "interrupted"}


def _library_path():
    import pysodium
    return os.path.dirname(os.path.realpath(pysodium.sodium._name))


class Install:
    """A disposable kli installation: <root>/primary and <root>/alt are the
    store heads, <root>/home is HOME, <root>/work the working directory."""

    def __init__(self, root):
        self.root = str(root)
        self.primary = os.path.join(self.root, "primary")
        self.alt = os.path.join(self.root, "alt")
        self.home = os.path.join(self.root, "home")
        self.work = os.path.join(self.root, "work")
        self.trace = os.path.join(os.path.dirname(self.root), os.path.basename(self.root) + ".trace")
        for d in (self.primary, self.alt, self.home, self.work, self.trace):
            os.makedirs(d, exist_ok=True)
        self.calls = 0

    def env(self, **extra):
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": self.home, "LANG": "C.UTF-8",
               "TMPDIR": os.environ.get("TMPDIR", "/tmp"), "DYLD_FALLBACK_LIBRARY_PATH": _library_path(),
               "KLI_CONTRACT_ROOT": self.root, "PYTHONDONTWRITEBYTECODE": "1"}
        env.update(extra)
        return env

    def popen(self, *argv, env=None, **kw):
        self.calls += 1
        trace = os.path.join(self.trace, f"{self.calls}.json")
        return subprocess.Popen([sys.executable, "-c", BOOT, *argv], cwd=self.work,
                                env=self.env(KLI_CONTRACT_TRACE=trace, **(env or {})),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw), trace

    def run(self, *argv, env=None, stdin=subprocess.DEVNULL, timeout=120):
        proc, trace = self.popen(*argv, env=env, stdin=stdin)
        out, err = proc.communicate(timeout=timeout)
        return Result(proc.returncode, out, err, trace, self)

    def snapshot(self):
        """Every store, configuration and HOME file and directory under both
        heads, by content hash (LMDB lock.mdb by presence). kli's own lease
        namespace (keri/locks) is not store state and is checked by leases()."""
        found = {}
        for top in (self.primary, self.alt, self.home):
            for dirpath, dirs, files in os.walk(top):
                rel = os.path.relpath(dirpath, self.root)
                if os.path.basename(rel) == "locks" and os.path.basename(os.path.dirname(rel)) == "keri":
                    dirs[:] = []
                    continue
                found[rel + "/"] = "dir"
                for f in files:
                    path = os.path.join(dirpath, f)
                    if f == "lock.mdb":
                        found[os.path.join(rel, f)] = "present"
                    else:
                        with open(path, "rb") as fh:
                            found[os.path.join(rel, f)] = hashlib.sha256(fh.read()).hexdigest()
        return found

    def leases(self):
        """The lease files: only <64 hex>.lock files, never anything else."""
        found = set()
        for top in (self.primary, self.alt):
            locks = os.path.join(top, "keri", "locks")
            if os.path.isdir(locks):
                for f in os.listdir(locks):
                    assert re.fullmatch(r"[0-9a-f]{64}\.lock", f), f"unexpected file in the lease namespace: {f}"
                    found.add(f)
        return found

    def batch(self, argvs, *, env=None):
        """Run several invocations through kli.main in one child process
        (for agreement checks, not for process-boundary properties)."""
        path = os.path.join(self.trace, f"batch-{self.calls}.json")
        with open(path, "w") as f:
            json.dump([list(a) for a in argvs], f)
        res = self.run(env=dict(KLI_CONTRACT_BATCH=path, **(env or {})))
        assert res.rc == 0, res.text
        with open(path + ".out") as f:
            return json.load(f)


class Result:
    def __init__(self, rc, out, err, trace, install):
        self.rc, self.out, self.err = rc, out, err
        self.opened = []
        if os.path.exists(trace):
            with open(trace) as f:
                self.opened = json.load(f)
        outside = [p for p in self.opened if not os.path.realpath(p).startswith(os.path.realpath(install.root))]
        assert outside == [], f"a store opened outside the disposable installation: {outside}"

    @property
    def text(self):
        return self.out.decode("utf-8") + self.err.decode("utf-8")

    def envelope(self):
        """T1: stdout is exactly one JSON document and a newline."""
        text = self.out.decode("utf-8")
        assert text.endswith("\n") and text.count("\n") == 1, f"not one JSON line: {text[:300]!r}"
        return json.loads(text)


def _validator(kind):
    """A validator for a packaged contract schema, resolved through the
    packaged registry (urn:keri:kli:<kind>:1; nothing is fetched)."""
    import jsonschema
    from keri.cli.common import catalog
    return jsonschema.Draft202012Validator({"$ref": f"urn:keri:kli:{kind}:1"}, registry=catalog.registry())


@pytest.fixture(scope="module")
def envelope_schema():
    return _validator("envelope")


@pytest.fixture(scope="module")
def preview_schema():
    return _validator("preview")


def preview_errors(validator, data):
    return sorted(e.message for e in validator.iter_errors(data))


def make_template(root):
    """init (human, fixed public salt), incept ``a``, then seed what the
    previews need: a signed contact, an escrow row and a notice. A queued
    OOBI is added only where a test needs one (queue_oobi): it makes local
    changes refuse as MODE_NOT_LOCAL."""
    ks = Install(root)
    res = ks.run("init", "--name", NAME, "--nopasscode", "--salt", SALT)
    assert res.rc == 0, res.text
    res = ks.run("--output", "json", "incept", "--name", NAME, "--alias", ALIAS, *ICP, "--yes")
    assert res.rc == 0, res.text
    seed(ks)
    return ks


ICP = ("--transferable", "--icount", "1", "--isith", "1", "--ncount", "1", "--nsith", "1", "--toad", "0")


class heads_at:
    """In-process: point every store class at an installation's heads, and
    on exit leave each class exactly as found: a value the class owned is
    put back, an inherited one is deleted so the class inherits again (a
    later patch of LMDBer or Filer must still reach Baser and the rest)."""

    ATTRS = ("HeadDirPath", "AltHeadDirPath")
    MISSING = object()

    def __init__(self, ks):
        self.ks = ks

    def __enter__(self):
        from keri.app import configing, keeping, notifying, storing
        from keri.db import basing
        from keri.vdr import eventing as veventing
        self.saved = []
        for klas in (keeping.Keeper, basing.Baser, veventing.Reger, configing.Configer, notifying.Noter,
                     storing.Mailboxer):
            self.saved.append((klas, {a: vars(klas).get(a, self.MISSING) for a in self.ATTRS}))
            klas.HeadDirPath, klas.AltHeadDirPath = self.ks.primary, self.ks.alt
        return self

    def __exit__(self, *exc):
        for klas, own in self.saved:
            for attr, value in own.items():
                if value is self.MISSING:
                    delattr(klas, attr)
                else:
                    setattr(klas, attr, value)


def test_heads_at_restores_class_attributes_exactly(tmp_path):
    """heads_at must leave every store class as it found it: a subclass
    that inherited HeadDirPath must inherit it again, so later patches of
    the base class (LMDBer, Filer) still reach it (reviewer W-61 M1)."""
    from hio.base import filing
    from keri.app import configing, keeping, notifying, storing
    from keri.db import basing, dbing
    from keri.vdr import eventing as veventing
    classes = (keeping.Keeper, basing.Baser, veventing.Reger, configing.Configer, notifying.Noter,
               storing.Mailboxer)
    owned = {k: {a: a in vars(k) for a in ("HeadDirPath", "AltHeadDirPath")} for k in classes}
    values = {k: (k.HeadDirPath, k.AltHeadDirPath) for k in classes}
    with heads_at(Install(tmp_path / "i")):
        pass
    assert {k: {a: a in vars(k) for a in ("HeadDirPath", "AltHeadDirPath")} for k in classes} == owned
    assert {k: (k.HeadDirPath, k.AltHeadDirPath) for k in classes} == values
    saved = dbing.LMDBer.HeadDirPath
    try:
        dbing.LMDBer.HeadDirPath = "/elsewhere"
        if not owned[basing.Baser]["HeadDirPath"]:
            assert basing.Baser.HeadDirPath == "/elsewhere"     # still follows its base
    finally:
        dbing.LMDBer.HeadDirPath = saved
    assert filing.Filer.HeadDirPath is not None


def seed(ks):
    from keri.app import habbing, notifying
    from keri.app.organizing import Organizer
    with heads_at(ks):
        hby = habbing.Habery(name=NAME, temp=False, free=True)
        try:
            hab = hby.habByName(ALIAS)
            friend = hby.makeHab(name="friend", transferable=True)
            Organizer(hby=hby).update(friend.pre, {"alias": "pal"})
            hby.db.ooes.add(keys=hab.pre, on=1, val=hab.kever.serder.said)
            notifier = notifying.Notifier(hby=hby)
            try:
                assert notifier.add(dict(r="/w61/contract", n=1))
            finally:
                notifier.noter.close()
            ks.aid, ks.friend = hab.pre, friend.pre
        finally:
            hby.close()


QUEUED = "http://127.0.0.1:1/oobi/queued"


def queue_oobi(ks):
    from keri.app import habbing
    from keri.recording import OobiRecord
    with heads_at(ks):
        hby = habbing.Habery(name=NAME, temp=False, free=True)
        try:
            hby.db.oobis.pin(keys=(QUEUED,), val=OobiRecord(date=DT, state="queued"))
        finally:
            hby.close()


SCHEMA_TITLE = "w61-contract"


def write_schema(ks):
    from keri.core import Saider
    from keri.core.coring import Saids
    sad = {"$id": "", "$schema": "http://json-schema.org/draft-07/schema#", "title": SCHEMA_TITLE,
           "type": "object", "properties": {"a": {"type": "string"}}}
    _, sad = Saider.saidify(sad=sad, label=Saids.dollar)
    with open(os.path.join(ks.work, "schema.json"), "w") as f:
        json.dump(sad, f)
    return sad["$id"]


@pytest.fixture(scope="module")
def template(tmp_path_factory):
    return make_template(tmp_path_factory.mktemp("contract") / "template")


@pytest.fixture
def ks(template, tmp_path):
    """A private copy of the seeded installation (LMDB files copy whole when
    no process holds them)."""
    import shutil
    dest = tmp_path / "ks"
    shutil.copytree(template.root, dest, symlinks=True)
    copy = Install(dest)
    copy.aid, copy.friend = template.aid, template.friend
    return copy






def capabilities(ks):
    res = ks.run("--output", "json", "capabilities")
    assert res.rc == 0, res.text
    return res.envelope()["data"]


def upgraded(caps):
    return {tuple(c["path"]): c for c in caps["commands"] if c["status"] == "upgraded"}


# ---------------------------------------------------------------------------
# The invocations: one per upgraded command (T1), the approval commands (T2/T4)
# ---------------------------------------------------------------------------

K = ("--name", NAME)

# path -> (argv builder, expected exit code). Reads succeed; changes preview
# (10); verify is given a well-formed but wrong signature (9).
T1_CASES = {
    ("aid",): (lambda ks: ("aid", *K, "--alias", ALIAS), 0),
    ("capabilities",): (lambda ks: ("capabilities",), 0),
    ("contacts", "delete"): (lambda ks: ("contacts", "delete", *K, "--alias", "pal", "--dry-run"), 10),
    ("contacts", "find"): (lambda ks: ("contacts", "find", *K, "--field", "alias", "--value", "pal"), 0),
    ("contacts", "get"): (lambda ks: ("contacts", "get", *K, "--alias", "pal"), 0),
    ("contacts", "list"): (lambda ks: ("contacts", "list", *K), 0),
    ("contacts", "rename"): (lambda ks: ("contacts", "rename", *K, "--old-alias", "pal", "--alias", "buddy",
                                         "--dry-run"), 10),
    ("contacts", "replace"): (lambda ks: ("contacts", "replace", *K, "--prefix", ks.friend, "--alias", "chum",
                                          "--dry-run"), 10),
    ("escrow", "clear"): (lambda ks: ("escrow", "clear", *K, "--dry-run"), 10),
    ("escrow", "list"): (lambda ks: ("escrow", "list", *K), 0),
    ("event",): (lambda ks: ("event", *K, "--alias", ALIAS), 0),
    ("incept",): (lambda ks: ("incept", *K, "--alias", "b", *ICP, "--dry-run"), 10),
    ("init",): (lambda ks: ("init", "--name", "fresh", "--nopasscode", "--dry-run"), 10),
    ("interact",): (lambda ks: ("interact", *K, "--alias", ALIAS, "--dry-run"), 10),
    ("list",): (lambda ks: ("list", *K), 0),
    # node run refuses for missing consent (no --yes) before any input or effect; the head is
    # an absent path under this run's scratch work directory
    ("node", "run"): (lambda ks: ("node", "run", "--head-dir", os.path.join(ks.work, "w88-t1-head"), "--alias",
                                  ALIAS, "--expected-aid", ks.aid), 8),
    # Wave D Join (W-92): node start refuses for missing consent before any input, process or effect;
    # status of a verified empty private run directory is the success "absent"; stop there finds no
    # running node (missing_resource/3, W-90/Q2) and creates nothing
    ("node", "start"): (lambda ks: ("node", "start", "--head-dir", os.path.join(ks.work, "w92-t1-head"), "--alias",
                                    ALIAS, "--expected-aid", ks.aid), 8),
    ("node", "status"): (lambda ks: ("node", "status", "--head-dir", empty_run(ks)), 0),
    # P8-P Wave 3 (W-129): each offline custody leaf refuses for missing consent (no --yes) before any
    # descriptor, passcode, lock or store; the head is an absent path under this run's scratch work directory
    ("node", "init"): (lambda ks: ("node", "init", *custody_address(ks, "w129-init"), "--role", "witness",
                                   "--http", "5631", "--tcp", "5632", "--enrollment-fd", "9"), 8),
    ("node", "provision"): (lambda ks: ("node", "provision", *custody_address(ks, "w129-provision"), "--role",
                                        "witness", "--expected-aid", ks.aid, "--manifest-fd", "9"), 8),
    ("node", "client", "provision"): (lambda ks: ("node", "client", "provision", *custody_address(ks, "w129-client"),
                                                  "--expected-aid", ks.aid, "--manifest-fd", "9"), 8),
    ("node", "mailbox", "revise"): (lambda ks: ("node", "mailbox", "revise", *custody_address(ks, "w129-revise"),
                                                "--expected-aid", ks.aid, "--manifest-fd", "9"), 8),
    ("node", "mailbox", "deny"): (lambda ks: ("node", "mailbox", "deny", *custody_address(ks, "w129-deny"),
                                              "--expected-aid", ks.aid, "--manifest-fd", "9"), 8),
    # P8-CHO C and B join (W-134): each bulk revise leaf refuses for missing consent the same way; the
    # registrar's names its capture directory descriptor, which no other leaf takes
    ("node", "registrar", "revise"): (lambda ks: ("node", "registrar", "revise",
                                                  *custody_address(ks, "w134-registrar"), "--expected-aid", ks.aid,
                                                  "--manifest-fd", "9", "--capture-fd", "8"), 8),
    ("node", "observer", "revise"): (lambda ks: ("node", "observer", "revise", *custody_address(ks, "w134-observer"),
                                                 "--expected-aid", ks.aid, "--manifest-fd", "9"), 8),
    ("node", "stop"): (lambda ks: ("node", "stop", "--head-dir", empty_run(ks), "--yes", "--generation",
                                   "0123456789abcdef" * 2), 3),
    ("notifications", "list"): (lambda ks: ("notifications", "list", *K, "--alias", ALIAS), 0),
    ("notifications", "mark"): (lambda ks: ("notifications", "mark", *K, "--alias", ALIAS, "--all", "--dry-run"),
                                10),
    ("notifications", "rem"): (lambda ks: ("notifications", "rem", *K, "--alias", ALIAS, "--all", "--dry-run"), 10),
    ("oobi", "clean"): (lambda ks: ("oobi", "clean", *K, "--oobi", QUEUED, "--dry-run"), 10),
    ("oobi", "generate"): (lambda ks: ("oobi", "generate", *K, "--alias", ALIAS, "--role", "controller"), 0),
    ("passcode", "generate"): (lambda ks: ("passcode", "generate", "--write-file", "pc.out"), 0),
    ("rotate",): (lambda ks: ("rotate", *K, "--alias", ALIAS, "--dry-run"), 10),
    ("salt",): (lambda ks: ("salt", "--write-file", "salt.out"), 0),
    ("schema",): (lambda ks: ("schema",), 0),
    ("sign",): (lambda ks: ("sign", *K, "--alias", ALIAS, "--text", "hello"), 0),
    ("status",): (lambda ks: ("status", *K, "--alias", ALIAS), 0),
    ("time",): (lambda ks: ("time",), 0),
    ("vc", "export"): (lambda ks: ("vc", "export", *K, "--alias", ALIAS), 0),
    ("vc", "registry", "list"): (lambda ks: ("vc", "registry", "list", *K), 0),
    ("vc", "schema", "import_"): (lambda ks: ("vc", "schema", "import_", *K, "--schema", "schema.json",
                                              "--dry-run"), 10),
    ("verify",): (lambda ks: ("verify", *K, "--prefix", ks.aid, "--text", "hello", "--signature", "AA" + "A" * 86),
                  9),
    ("version",): (lambda ks: ("version",), 0),
}

# the approval commands: argv without any control, and what a replayed token is
APPROVALS = {
    ("contacts", "delete"): (lambda ks: ("contacts", "delete", *K, "--alias", "pal"), 3, "CONTACT_NOT_FOUND"),
    ("contacts", "rename"): (lambda ks: ("contacts", "rename", *K, "--old-alias", "pal", "--alias", "buddy"), 3,
                             "CONTACT_NOT_FOUND"),
    ("contacts", "replace"): (lambda ks: ("contacts", "replace", *K, "--prefix", ks.friend, "--alias", "chum"), 5,
                              "STALE_CONFIRMATION"),
    ("escrow", "clear"): (lambda ks: ("escrow", "clear", *K), 5, "STALE_CONFIRMATION"),
    ("incept",): (lambda ks: ("incept", *K, "--alias", "b", *ICP), 5, "ALIAS_EXISTS"),
    ("init",): (lambda ks: ("init", "--name", "fresh", "--nopasscode"), 5, "STALE_CONFIRMATION"),
    ("interact",): (lambda ks: ("interact", *K, "--alias", ALIAS), 5, "STALE_CONFIRMATION"),
    ("notifications", "mark"): (lambda ks: ("notifications", "mark", *K, "--alias", ALIAS, "--all"), 5,
                                "STALE_CONFIRMATION"),
    ("notifications", "rem"): (lambda ks: ("notifications", "rem", *K, "--alias", ALIAS, "--all"), 5,
                               "STALE_CONFIRMATION"),
    ("oobi", "clean"): (lambda ks: ("oobi", "clean", *K, "--oobi", QUEUED), 5, "STALE_CONFIRMATION"),
    ("rotate",): (lambda ks: ("rotate", *K, "--alias", ALIAS), 5, "STALE_CONFIRMATION"),
    ("vc", "schema", "import_"): (lambda ks: ("vc", "schema", "import_", *K, "--schema", "schema.json"), 5,
                                  "STALE_CONFIRMATION"),
}


_PRIVATE_HEADS = []


def _private_parent():
    """The per-user temporary directory whose every ancestor is root- or
    user-owned and not group/other-writable (the node safe walk refuses a
    head below a world-writable /tmp), as the Wave C sandbox uses."""
    import stat
    candidates = []
    if sys.platform == "darwin":
        out = subprocess.run(["/usr/bin/getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True, text=True)
        candidates.append(out.stdout.strip())
    candidates.append(os.environ.get("XDG_RUNTIME_DIR", ""))
    for candidate in filter(None, candidates):
        real, current, ok = os.path.realpath(candidate), "/", True
        for part in real.strip("/").split("/"):
            current = os.path.join(current, part)
            st = os.lstat(current)
            ok = ok and stat.S_ISDIR(st.st_mode) and st.st_uid in (0, os.geteuid()) \
                and not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        if ok:
            return real
    pytest.fail("no canonical private parent outside world-writable temp ancestors is available")


@pytest.fixture(scope="module", autouse=True)
def _remove_private_heads():
    import shutil
    yield
    while _PRIVATE_HEADS:
        path = _PRIVATE_HEADS.pop()
        shutil.rmtree(path)
        assert not os.path.lexists(path)


def custody_address(ks, label):
    """W-129: an absent head under this run's scratch work directory and the
    explicit custody selection (no profile, no node selector)."""
    return ("--head-dir", os.path.join(ks.work, label), "--name", NAME, "--base", "", "--alias", ALIAS)


def empty_run(ks):
    """A private head with an empty private run directory under a canonical
    private parent: verified absence for kli node status and stop (W-92).
    Nothing under it belongs to any installation; removed with the module."""
    import tempfile
    head = getattr(ks, "w92_head", None)
    if head is None:
        head = tempfile.mkdtemp(prefix="kli-w92-t1-", dir=_private_parent())
        _PRIVATE_HEADS.append(head)
        os.mkdir(os.path.join(head, "run"), 0o700)
        ks.w92_head = head
    return head


def prepare(ks, path):
    write_schema(ks)
    if path == ("oobi", "clean"):
        queue_oobi(ks)


def published_result_errors(path, data):
    """T7: a success or preview ``data`` validates against the result_schema
    the command itself publishes (kli capabilities / --describe)."""
    import jsonschema
    from keri.cli.common import catalog
    schema = catalog.describe(path)["result_schema"]
    validator = jsonschema.Draft202012Validator(schema, registry=catalog.registry())
    return sorted(e.message for e in validator.iter_errors(data))


def ids(cases):
    return [" ".join(p) for p in cases]


COLOR_FORCED = dict(CLICOLOR_FORCE="1", FORCE_COLOR="1", TERM="xterm-256color", PY_COLORS="1")
TOKEN = re.compile(r"v1\.[0-9a-f]{64}")


# ---------------------------------------------------------------------------
# T1: stream purity and exit agreement
# ---------------------------------------------------------------------------

def test_t1_cases_cover_every_upgraded_command(template):
    """A newly upgraded command must join this suite."""
    assert set(T1_CASES) == set(upgraded(capabilities(template)))
    assert set(APPROVALS) == {p for p, c in upgraded(capabilities(template)).items()
                              if "--confirm-token" in c["features"]}


@pytest.mark.parametrize("path", list(T1_CASES), ids=ids(T1_CASES))
def test_t1_one_envelope_on_stdout_exit_agreement_no_ansi(ks, envelope_schema, preview_schema, path):
    build, expected = T1_CASES[path]
    prepare(ks, path)
    argv = build(ks)
    res = ks.run("--output", "json", *argv, env=COLOR_FORCED)
    assert res.err == b"" and b"\x1b" not in res.out, res.text
    env = res.envelope()
    assert sorted(e.message for e in envelope_schema.iter_errors(env)) == []
    assert env["schema_version"] == "1" and env["command"] == "kli " + " ".join(path)
    assert env["meta"]["exit_code"] == res.rc == expected
    assert env["meta"]["record_type"] == "result" and env["meta"]["sequence"] == 0
    assert env["meta"]["dry_run"] is ("--dry-run" in argv)
    assert env["ok"] is (res.rc in (0, 10))
    if env["ok"]:
        assert env["error"] is None and published_result_errors(path, env["data"]) == []
        if res.rc == 10:                                        # a preview: the shared shape too
            assert preview_errors(preview_schema, env["data"]) == []
    else:
        assert env["data"] is None and env["error"]["category"] == EXIT_TABLE[res.rc]


def test_t1_ndjson_is_a_sequence_ending_in_one_result_and_pages_follow_the_cursor(ks, envelope_schema):
    whole = ks.run("--output", "json", "list", *K).envelope()["data"]["identifiers"]
    seen, cursor, pages = [], None, 0
    while True:
        res = ks.run("--output", "ndjson", "list", *K, "--limit", "1", *(("--cursor", cursor) if cursor else ()),
                     env=COLOR_FORCED)
        assert res.err == b"" and b"\x1b" not in res.out and res.out.endswith(b"\n")
        records = [json.loads(line) for line in res.out.decode("utf-8").splitlines()]
        for n, rec in enumerate(records):
            assert sorted(e.message for e in envelope_schema.iter_errors(rec)) == []
            assert rec["meta"]["sequence"] == n
        *items, last = records
        assert all(r["meta"]["record_type"] == "item" and r["meta"]["exit_code"] is None for r in items)
        assert last["meta"]["record_type"] == "result" and last["meta"]["exit_code"] == res.rc == 0
        seen.extend(r["data"] for r in items)
        pages += 1
        cursor = last["meta"]["next_cursor"]
        assert last["meta"]["truncated"] is (cursor is not None)
        if cursor is None:
            break
        assert pages < 10
    assert seen == whole and pages == len(whole) + 1 or pages == len(whole)


def test_t1_human_mode_on_a_pipe_has_no_ansi(ks):
    res = ks.run("list", *K, env=COLOR_FORCED)
    assert res.rc == 0 and b"\x1b" not in res.out + res.err and b"schema_version" not in res.out


# ---------------------------------------------------------------------------
# T2 + T4: no prompt, approval required, zero-mutation previews, no replay
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("path", list(APPROVALS), ids=ids(APPROVALS))
def test_t2_t4_approval_preview_token_and_no_replay(ks, envelope_schema, preview_schema, path):
    build, replay_rc, replay_code = APPROVALS[path]
    prepare(ks, path)
    argv = build(ks)
    poison = os.path.join(ks.work, "prompted")
    env = dict(KLI_CONTRACT_POISON=poison)
    before, leases = ks.snapshot(), ks.leases()

    res = ks.run("--output", "json", *argv, env=env)            # closed stdin, no approval: 8 before any effect
    err = res.envelope()["error"]
    assert res.rc == 8 and err["code"] == "CONFIRMATION_REQUIRED" and err["category"] == "input-required"
    assert err["partial_state"]["local"] == "unchanged"
    assert ks.snapshot() == before and ks.leases() == leases     # refused before the lease

    res = ks.run("--output", "json", *argv, "--dry-run", env=env)
    preview = res.envelope()
    assert res.rc == 10 and preview["ok"] and preview["meta"]["dry_run"] is True
    assert TOKEN.fullmatch(preview["data"]["confirm_token"]) and preview["data"]["plan"]
    assert published_result_errors(path, preview["data"]) == []
    assert preview_errors(preview_schema, preview["data"]) == []
    assert ks.snapshot() == before                              # T4: byte-identical stores
    again = ks.run("--output", "json", *argv, "--dry-run", env=env).envelope()["data"]
    assert again["confirm_token"] == preview["data"]["confirm_token"]   # deterministic over the same state

    res = ks.run("--output", "json", *argv, "--confirm-token", preview["data"]["confirm_token"], env=env)
    done = res.envelope()
    assert res.rc == 0 and done["ok"] and done["meta"]["dry_run"] is False, res.text
    after = ks.snapshot()
    assert after != before

    res = ks.run("--output", "json", *argv, "--confirm-token", preview["data"]["confirm_token"], env=env)
    err = res.envelope()["error"]
    assert (res.rc, err["code"]) == (replay_rc, replay_code)    # a token is never replayed
    assert ks.snapshot() == after
    assert not os.path.exists(poison)


def test_t2_encrypted_keystore_with_closed_stdin_is_8_without_a_prompt(ks):
    pcfile = secret_file(ks, "pc", PASSCODE)
    assert ks.run("--output", "json", "init", "--name", "locked", "--passcode-file", pcfile, "--yes").rc == 0
    poison = os.path.join(ks.work, "prompted")
    before = ks.snapshot()
    for argv in (("--output", "json", "list", "--name", "locked"),
                 ("--output", "json", "rotate", "--name", "locked", "--alias", "x", "--yes"),
                 ("list", "--name", "locked")):
        res = ks.run(*argv, env=dict(KLI_CONTRACT_POISON=poison))
        assert res.rc == 8 and b"INPUT_REQUIRED" in res.out + res.err, res.text
    assert not os.path.exists(poison) and ks.snapshot() == before


@pytest.mark.parametrize("argv,code", [
    (("--output", "ndjson", "aid", *K, "--alias", ALIAS), "UNSUPPORTED_CAPABILITY"),
    (("--output", "json", "oobi", "resolve", *K, "--oobi-alias", "x", "--oobi", QUEUED), "UNSUPPORTED_CAPABILITY"),
    (("--output", "json", "vc", "export", *K, "--alias", ALIAS, "--dry-run"), "PREVIEW_UNSUPPORTED"),
    (("--output", "json", "sign", *K, "--alias", ALIAS, "--text", "hello", "--dry-run"), "PREVIEW_UNSUPPORTED"),
], ids=["ndjson-on-json-only", "json-on-legacy", "preview-on-no-preview", "preview-on-sign"])
def test_t2_unsupported_capability_is_2_before_any_effect(ks, argv, code):
    before = ks.snapshot()
    res = ks.run(*argv)
    err = res.envelope()["error"]
    assert res.rc == 2 and err["code"] == code and err["category"] == "usage"
    assert ks.snapshot() == before


# The anchor store labels the shared preview accepts (ADR-004 line 93). The
# first five are the original values; W-65 (W-63 Part 2) appended the four
# labels the upgraded services already emitted: contacts.py (contact),
# operations.py (baser-escrows, notices) and credentials.py (schema).
OLD_STORES = ("keeper", "kel", "tel", "contacts", "escrow")
ADDED_STORES = {"contact": {("contacts", "delete"), ("contacts", "rename"), ("contacts", "replace")},
                "baser-escrows": {("escrow", "clear")},
                "notices": {("notifications", "mark"), ("notifications", "rem")},
                "schema": {("vc", "schema", "import_")}}
PREVIEW_PATHS = sorted(p for p, (_, rc) in T1_CASES.items() if rc == 10)


def test_t4_every_preview_validates_against_the_shared_schema_and_uses_its_labels(ks, preview_schema):
    """All twelve upgraded previews, as emitted: their data validates against
    the packaged preview-v1 schema and each command's own result schema, and
    together they carry each added store label from the command that emits
    it. Against the parent's five-label enum the same data fails."""
    assert len(PREVIEW_PATHS) == 12
    write_schema(ks)
    local = [p for p in PREVIEW_PATHS if p != ("oobi", "clean")]
    results = ks.batch([("--output", "json", *T1_CASES[p][0](ks)) for p in local])
    queue_oobi(ks)                       # a queued OOBI refuses local changes: oobi clean last
    results += ks.batch([("--output", "json", *T1_CASES[("oobi", "clean")][0](ks))])
    previews = {}
    for path, (code, out, err, *_) in zip(local + [("oobi", "clean")], results):
        env = json.loads(out)
        assert code == 10 and err == "" and env["meta"]["dry_run"] is True, (path, out)
        assert preview_errors(preview_schema, env["data"]) == [], path
        assert published_result_errors(path, env["data"]) == [], path
        previews[path] = env["data"]
    emitted = {}
    for path, data in previews.items():
        for anchor in data["plan"]["anchors"]:
            emitted.setdefault(anchor["store"], set()).add(path)
    for label, paths in ADDED_STORES.items():
        assert emitted.get(label) == paths, (label, emitted.get(label))
    assert set(emitted) <= set(OLD_STORES) | set(ADDED_STORES)

    from importlib import resources
    import jsonschema
    raw = json.loads(resources.files("keri.cli.common.schemas").joinpath("preview-v1.schema.json").read_text())
    assert raw["$defs"]["anchor"]["properties"]["store"]["enum"] == [*OLD_STORES, *ADDED_STORES]
    parent = json.loads(json.dumps(raw))
    parent["$defs"]["anchor"]["properties"]["store"]["enum"] = list(OLD_STORES)
    parent_validator = jsonschema.Draft202012Validator(parent)
    for label, paths in ADDED_STORES.items():
        for path in paths:
            assert any(f"'{label}' is not one of" in m for m in preview_errors(parent_validator, previews[path]))

    sample = previews[("rotate",)]
    for label in (*OLD_STORES, *ADDED_STORES):                  # every value, old and added, is accepted
        data = json.loads(json.dumps(sample))
        data["plan"]["anchors"][0]["store"] = label
        assert preview_errors(preview_schema, data) == [], label
    for mutate in (lambda a: a.__setitem__("store", "bogus"), lambda a: a.__setitem__("store", "Contact"),
                   lambda a: a.__setitem__("extra", 1)):        # an unknown store or an extra anchor field fails
        data = json.loads(json.dumps(sample))
        mutate(data["plan"]["anchors"][0])
        assert preview_errors(preview_schema, data) != []


# ---------------------------------------------------------------------------
# T3 + T6: bounded waits, cancel, locking
# ---------------------------------------------------------------------------

@pytest.fixture
def black_hole():
    """An OOBI endpoint that never serves the OOBI (404 forever): a pending
    wait that only the deadline or a signal ends."""
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    srv.seen = seen
    srv.url = f"http://127.0.0.1:{srv.server_address[1]}/oobi/EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/controller"
    yield srv
    srv.shutdown()
    srv.server_close()


def pending_config(ks, name, url):
    path = os.path.join(ks.primary, "keri", "cf", name + ".json")
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    with open(path, "w") as f:
        json.dump({"dt": DT, "iurls": [url]}, f)
    os.chmod(path, 0o600)


def stores_of(ks, name):
    return {role: os.path.isdir(os.path.join(ks.primary, "keri", role, name)) for role in ("ks", "db", "reg")}


def test_t3_timeout_is_7_keeps_accepted_state_and_does_not_replay(ks, black_hole):
    pending_config(ks, "slow", black_hole.url)
    res = ks.run("--output", "json", "init", "--name", "slow", "--nopasscode")
    assert res.rc == 2 and res.envelope()["error"]["code"] == "UNSUPPORTED_CAPABILITY"   # human-only mode
    assert stores_of(ks, "slow") == {"ks": False, "db": False, "reg": False}
    start = time.monotonic()
    res = ks.run("--timeout", "2", "init", "--name", "slow", "--nopasscode")
    assert res.rc == 7 and b"OPERATION_TIMEOUT" in res.err and time.monotonic() - start < 30, res.text
    assert black_hole.seen and stores_of(ks, "slow") == {"ks": True, "db": True, "reg": True}
    created = ks.snapshot()
    res = ks.run("--timeout", "2", "init", "--name", "slow", "--nopasscode")
    assert res.rc == 7 and b"OPERATION_TIMEOUT" in res.err     # the kept goal waits again, nothing re-created
    assert {k for k in ks.snapshot() if "/slow" in k} == {k for k in created if "/slow" in k}


def test_t3_t6_held_keystore_is_6_then_sigint_is_130_and_releases(ks, black_hole):
    pending_config(ks, "held", black_hole.url)
    holder, _ = ks.popen("--timeout", "60", "init", "--name", "held", "--nopasscode", stdin=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 60
        while not black_hole.seen and time.monotonic() < deadline:
            time.sleep(0.1)
        assert black_hole.seen, "the holder never reached its network wait"
        before = ks.snapshot()
        start = time.monotonic()
        res = ks.run("--lock-timeout", "0.5", "init", "--name", "held", "--nopasscode")   # human-only mode
        assert res.rc == 6 and b"KEYSTORE_BUSY" in res.err and time.monotonic() - start < 15, res.text
        res = ks.run("--output", "json", "--lock-timeout", "0", "list", "--name", "held")
        err = res.envelope()["error"]
        assert res.rc == 6 and err["code"] == "KEYSTORE_BUSY" and err["category"] == "lock"
        assert (err["partial_state"]["local"], err["partial_state"]["network"]) == ("unchanged", "not-started")
        assert err["retryable"] is False        # ADR-001: true needs an operation-specific safe_to_repeat proof
        res = ks.run("--output", "json", "--lock-timeout", "0", "list", *K)
        assert res.rc == 0                                      # another keystore is not blocked
        assert {k: v for k, v in ks.snapshot().items() if "/held" not in k} == \
            {k: v for k, v in before.items() if "/held" not in k}
        holder.send_signal(signal.SIGINT)
        out, err = holder.communicate(timeout=60)
    finally:
        if holder.poll() is None:
            holder.kill()
            holder.communicate()
    assert holder.returncode == 130, err
    res = ks.run("--output", "json", "--lock-timeout", "2", "list", "--name", "held")
    assert res.rc == 0, res.text                                # the lease was released


# ---------------------------------------------------------------------------
# T5: secret hygiene
# ---------------------------------------------------------------------------

PASSCODE = "W61contractSentinel0xx"                 # test sentinels: never printed by kli
WRONG = "W61contractWrongPass0x"


def secret_file(ks, name, value, mode=0o600):
    path = os.path.join(ks.work, name)
    with open(path, "w") as f:
        f.write(value)
    os.chmod(path, mode)
    return path


def test_t5_passcode_sentinels_never_reach_either_stream(ks):
    pcfile = secret_file(ks, "pc", PASSCODE)
    res = ks.run("--output", "json", "init", "--name", "locked", "--passcode-file", pcfile, "--yes")
    runs = [res]
    assert res.rc == 0, res.text
    L = ("list", "--name", "locked")
    runs.append(ks.run("--output", "json", *L, env=dict(KLI_KEYSTORE_PASSCODE=PASSCODE)))
    runs.append(ks.run("--output", "json", *L, "--passcode-file", pcfile))
    runs.append(ks.run(*L, "--passcode-file", pcfile))
    rfd, wfd = os.pipe()
    os.write(wfd, PASSCODE.encode())
    os.close(wfd)
    proc, trace = ks.popen("--output", "json", *L, "--passcode-fd", str(rfd), stdin=subprocess.DEVNULL,
                           pass_fds=(rfd,))
    os.close(rfd)
    out, err = proc.communicate(timeout=120)
    runs.append(Result(proc.returncode, out, err, trace, ks))
    argv_run = ks.run("--output", "json", *L, "--passcode", PASSCODE)
    runs.append(argv_run)
    assert [r.rc for r in runs] == [0, 0, 0, 0, 0, 0], [r.text for r in runs]
    assert [w["code"] for w in argv_run.envelope()["warnings"]] == ["SECRET_ON_ARGV"]
    wrong = ks.run("--output", "json", *L, "--passcode-file", secret_file(ks, "wrong", WRONG))
    assert wrong.rc == 4 and wrong.envelope()["error"]["code"] == "KEYSTORE_AUTH_FAILED"
    loose = ks.run("--output", "json", *L, "--passcode-file", secret_file(ks, "loose", WRONG, 0o644))
    assert loose.rc == 4 and loose.envelope()["error"]["code"] == "SECRET_FILE_UNSAFE"
    wrong_human = ks.run(*L, "--passcode", WRONG)
    assert wrong_human.rc == 4
    for r in runs + [wrong, loose, wrong_human]:
        assert PASSCODE.encode() not in r.out + r.err and WRONG.encode() not in r.out + r.err


@pytest.mark.parametrize("argv", [("salt",), ("passcode", "generate")], ids=["salt", "passcode"])
def test_t5_generated_secrets_go_only_to_a_new_0600_file(ks, argv):
    for output in (("--output", "json"), ()):
        dest = os.path.join(ks.work, "secret-" + str(len(output)))
        res = ks.run(*output, *argv, "--write-file", dest)
        assert res.rc == 0, res.text
        assert os.stat(dest).st_mode & 0o777 == 0o600
        with open(dest, "rb") as f:
            secret = f.read().strip()
        assert len(secret) >= 21 and secret not in res.out + res.err
        res = ks.run("--output", "json", *argv, "--write-file", dest)
        assert res.rc != 0 and not res.envelope()["ok"]          # an existing file is never overwritten
        with open(dest, "rb") as f:
            assert f.read().strip() == secret
    res = ks.run("--output", "json", *argv)
    assert res.rc == 8 and res.envelope()["error"]["details"]["argument"] == "--write-file"


def test_t5_init_salt_is_never_echoed(ks):
    res = ks.run("init", "--name", "salted", "--nopasscode", "--salt", SALT)
    assert res.rc == 0 and SALT.encode() not in res.out + res.err


# ---------------------------------------------------------------------------
# T7: sidecar, parser and published schema agreement
# ---------------------------------------------------------------------------

def test_t7_describe_schema_and_capabilities_agree(template):
    caps = capabilities(template)
    paths = sorted(upgraded(caps))
    argvs = [("--output", "json", *p, "--describe") for p in paths] + \
            [("--output", "json", "schema", *p) for p in paths]
    results = template.batch(argvs)
    for n, path in enumerate(paths):
        for code, out, err, _, _, _ in (results[n], results[len(paths) + n]):
            env = json.loads(out)
            assert code == 0 and err == "" and env["meta"]["exit_code"] == 0
            assert env["data"] == upgraded(caps)[path], " ".join(path)
    command_schema = _validator("command")
    for path, cmd in upgraded(caps).items():
        assert sorted(e.message for e in command_schema.iter_errors(cmd)) == [], path
    assert sorted(e.message for e in _validator("capabilities").iter_errors(caps)) == []
    assert caps["exit_codes"] == {str(k): v for k, v in EXIT_TABLE.items()}
    # the revision is recomputed over the installed catalog (W-65 changed it)
    from keri.cli.common import catalog
    canonical = json.dumps({"platform": caps["platform"], "commands": caps["commands"],
                            "exit_codes": caps["exit_codes"], "contract_version": "1"},
                           sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    assert caps["catalog_revision"] == hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    assert caps["catalog_revision"] == catalog.catalog_revision()
    [(code, out, err, *_)] = template.batch([("--output", "json", "schema")])
    assert code == 0 and err == "" and json.loads(out)["data"] == caps


# Required options the parser enforces but the published input schema does
# not list: none. The nine pairs below were frozen here by W-61 (architect
# #3277, D-ADR002-SIDECAR-REQUIRED) and refused by the command's own check
# after a keystore read; W-65 (W-63 Part 2) published them, so intake now
# refuses each before any store or input file is opened.
UNPUBLISHED_REQUIRED = frozenset()
FORMERLY_UNPUBLISHED = frozenset({
    (("aid",), "alias"), (("event",), "alias"), (("incept",), "alias"), (("interact",), "alias"),
    (("rotate",), "alias"), (("contacts", "find"), "value"), (("contacts", "rename"), "alias"),
    (("contacts", "replace"), "alias"), (("contacts", "replace"), "prefix"),
})


def parser_required(path):
    """Test-only: the options the command's own parser makes unconditional,
    excluding env-backed parameters (a value may come from the environment)."""
    import importlib
    module = importlib.import_module("keri.cli.commands." + ".".join(path))
    return {a.dest for a in module.parser._actions if a.required and a.option_strings}


def test_t7_published_required_inputs_agree_with_the_parser(template):
    unpublished, overpublished = set(), set()
    for path, cmd in upgraded(capabilities(template)).items():
        env_backed = {p["name"] for p in cmd["parameters"] if p["env"]}
        enforced = parser_required(path) - env_backed
        published = set(cmd["input_schema"].get("required", []))
        unpublished |= {(path, f) for f in enforced - published}
        overpublished |= {(path, f) for f in published - enforced}
    assert overpublished == set()
    assert unpublished == UNPUBLISHED_REQUIRED == frozenset(), sorted(unpublished)


def test_t7_a_missing_required_input_is_2_before_any_effect(ks):
    """Every published requirement of every upgraded command, omitted alone
    from an otherwise valid invocation (each contacts replace field on its
    own), and every requirement of each command that has several, omitted
    together, in both modes through real dispatch: 2 INVALID_ARGUMENT from
    intake naming the canonical flag of the first missing requirement in
    schema order (W-67, architect #3427), no prompt, lease, change, or store,
    configuration or input file opened under the installation."""
    prepare(ks, ())
    caps = upgraded(capabilities(ks))

    def omit(path, flags, fields):
        argv = list(T1_CASES[path][0](ks))
        for field in fields:
            for flag in flags[field]:
                if flag in argv:
                    i = argv.index(flag)
                    del argv[i:i + 2]
            assert not set(flags[field]) & set(argv)
        return argv

    cases, several = [], []
    for path, cmd in sorted(caps.items()):
        flags = {p["name"]: p["flags"] for p in cmd["parameters"]}
        required = cmd["input_schema"].get("required", [])
        for field in sorted(required):
            cases.append((path, field, omit(path, flags, [field]), flags[field][0]))
        if len(required) > 1:
            several.append((path, "+".join(required), omit(path, flags, required), flags[required[0]][0]))
    # W-129: the five custody leaves add 7 + 7 + 6 + 6 + 6 published requirements to the 22;
    # W-134: the registrar and observer revise leaves add 7 + 6
    assert len(cases) == 22 + 32 + 13 and FORMERLY_UNPUBLISHED <= {(p, f) for p, f, *_ in cases}
    assert [(p, f, flag) for p, f, _, flag in several] == [
        (("contacts", "replace"), "alias+prefix", "--alias"),
        (("node", "client", "provision"), "head_dir+name+base+alias+expected_aid+manifest_fd", "--head-dir"),
        (("node", "init"), "head_dir+name+base+alias+role+http+enrollment_fd", "--head-dir"),
        (("node", "mailbox", "deny"), "head_dir+name+base+alias+expected_aid+manifest_fd", "--head-dir"),
        (("node", "mailbox", "revise"), "head_dir+name+base+alias+expected_aid+manifest_fd", "--head-dir"),
        (("node", "observer", "revise"), "head_dir+name+base+alias+expected_aid+manifest_fd", "--head-dir"),
        (("node", "provision"), "head_dir+name+base+alias+role+expected_aid+manifest_fd", "--head-dir"),
        (("node", "registrar", "revise"), "head_dir+name+base+alias+expected_aid+manifest_fd+capture_fd",
         "--head-dir"),
        (("node", "stop"), "head_dir+generation", "--head-dir"),
        (("sign",), "alias+text", "--alias"), (("verify",), "prefix+text+signature", "--prefix")]
    cases += several
    poison = os.path.join(ks.work, "prompted")
    before, leases = ks.snapshot(), ks.leases()
    results = ks.batch([("--output", "json", *argv) for _, _, argv, _ in cases] + [argv for _, _, argv, _ in cases],
                       env=dict(KLI_CONTRACT_POISON=poison))
    for (path, field, _, flag), (code, out, err, *_) in zip(cases, results):
        env = json.loads(out)
        assert code == 2 and err == "", (path, field, err)
        assert env["ok"] is False and env["data"] is None and env["meta"]["exit_code"] == 2, (path, field)
        assert (env["error"]["code"], env["error"]["category"]) == ("INVALID_ARGUMENT", "usage"), (path, field)
        assert env["error"]["details"]["argument"] == flag, (path, field, env["error"])
    for (path, field, _, flag), (code, out, err, *_) in zip(cases, results[len(cases):]):
        assert code == 2 and out == "" and "INVALID_ARGUMENT" in err, (path, field, err)    # human mode
        assert f"[INVALID_ARGUMENT]: an argument value is invalid ({flag})" in err, (path, field, err)
        assert "INTERNAL_ERROR" not in err
    for (path, field, *_), (code, out, err, opened, files, _) in zip(cases + cases, results):
        # intake validates the input against the sidecar: no store,
        # configuration or input file (such as --schema) is opened
        assert opened == [] and files == [], (path, field, opened, files)
    assert ks.snapshot() == before and ks.leases() == leases and not os.path.exists(poison)
    control = ("--output", "json", *T1_CASES[("vc", "schema", "import_")][0](ks))
    [(code, _, _, opened, files, _)] = ks.batch([control])
    schema_path = os.path.realpath(os.path.join(ks.work, "schema.json"))
    assert code == 10 and schema_path in files and opened             # the sentinels do see real reads


def test_t7_formerly_unpublished_commands_still_succeed_with_the_env_backed_name(ks):
    """The nine published requirements refuse only their omission: each of
    the eight commands, given its requirements and the keystore name from
    KLI_KEYSTORE_NAME instead of --name, still reaches its store and ends
    as its T1 invocation does."""
    paths = sorted({p for p, _ in FORMERLY_UNPUBLISHED})
    assert len(paths) == 8
    argvs = []
    for path in paths:
        argv = list(T1_CASES[path][0](ks))
        i = argv.index("--name")
        del argv[i:i + 2]
        argvs.append(("--output", "json", *argv))
    before = ks.snapshot()
    results = ks.batch(argvs, env=dict(KLI_KEYSTORE_NAME=NAME))
    for path, (code, out, err, opened, _, _) in zip(paths, results):
        env = json.loads(out)
        assert code == T1_CASES[path][1] and err == "" and env["ok"], (path, out)
        assert opened, path
    assert ks.snapshot() == before                              # reads and previews only


# ---------------------------------------------------------------------------
# T8: one-way imports, holds, packaging
# ---------------------------------------------------------------------------

def test_t8_library_modules_never_import_keri_cli():
    import ast
    import keri
    top = os.path.dirname(keri.__file__)
    offenders = []
    for dirpath, _, files in os.walk(top):
        rel = os.path.relpath(dirpath, top)
        if rel == "cli" or rel.startswith("cli" + os.sep):
            continue
        for f in files:
            if not f.endswith(".py"):
                continue
            path = os.path.join(dirpath, f)
            package = "keri" if rel == "." else "keri." + rel.replace(os.sep, ".")
            with open(path, encoding="utf-8") as fh:
                tree = ast.parse(fh.read(), path)
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom):
                    base = package.split(".")
                    if node.level:
                        base = base[:len(base) - node.level + 1]
                        names = [".".join(base + ([node.module] if node.module else []))]
                    else:
                        names = [node.module or ""]
                    names += [n + "." + a.name for n in names[:1] for a in node.names]
                if any(n == "keri.cli" or n.startswith("keri.cli.") for n in names):
                    offenders.append(os.path.relpath(path, top))
    assert offenders == []


def test_t8_held_commands_stay_legacy_and_the_node_commands_are_the_eleven_leaves(ks):
    caps = capabilities(ks)
    status = {tuple(c["path"]): c["status"] for c in caps["commands"]}
    for held in (("witness", "start"), ("witness", "demo"), ("multisig", "demo")):
        assert status[held] == "legacy"
    node = sorted(p for p in status if p[0] == "node")
    # Wave D Join (W-92): run, start, status, stop; P8-P Wave 3 (W-129): the five offline custody leaves;
    # P8-CHO C and B join (W-134): the registrar and observer revise leaves
    assert node == [("node", "client", "provision"), ("node", "init"), ("node", "mailbox", "deny"),
                    ("node", "mailbox", "revise"), ("node", "observer", "revise"), ("node", "provision"),
                    ("node", "registrar", "revise"), ("node", "run"), ("node", "start"), ("node", "status"),
                    ("node", "stop")]
    assert {status[p] for p in node} == {"upgraded"}
    res = ks.run("--output", "json", "--head-dir", ks.primary, "version")
    assert res.rc == 2 and res.envelope()["error"]["category"] == "usage"


def test_t8_sidecars_and_schemas_ship_as_package_data(template):
    from importlib import resources
    for path in upgraded(capabilities(template)):
        package = "keri.cli.commands." + ".".join(path[:-1]) if len(path) > 1 else "keri.cli.commands"
        assert resources.files(package).joinpath(path[-1] + ".spec.json").is_file(), path
    for name in ("envelope", "capabilities", "command", "preview"):
        assert resources.files("keri.cli.common").joinpath("schemas", f"{name}-v1.schema.json").is_file()


# ---------------------------------------------------------------------------
# T9: results carry the accepted KEL
# ---------------------------------------------------------------------------

def stored(ks, aid):
    """Readonly: the accepted key state and the stored event at its head."""
    from keri.db import basing
    with heads_at(ks):
        db = basing.Baser(name=NAME, temp=False, readonly=True, reopen=True)
        try:
            state = db.states.get(keys=aid)
            serder = db.evts.get(keys=(aid, state.d))
            return dict(sn=int(state.s, 16), said=state.d, keys=list(state.k), ilk=serder.ilk,
                        event_said=serder.said)
        finally:
            db.close()


def test_t9_rotate_interact_and_incept_results_are_the_accepted_events(ks):
    head = stored(ks, ks.aid)
    assert (head["sn"], head["ilk"]) == (0, "icp")
    preview = ks.run("--output", "json", "rotate", *K, "--alias", ALIAS, "--dry-run").envelope()["data"]
    kel = [a for a in preview["plan"]["anchors"] if a["store"] == "kel"]
    assert [(a["aid"], a["sn"], a["said"]) for a in kel] == [(ks.aid, 0, head["said"])]
    res = ks.run("--output", "json", "rotate", *K, "--alias", ALIAS, "--confirm-token", preview["confirm_token"])
    rot = res.envelope()["data"]
    now = stored(ks, ks.aid)
    assert res.rc == 0 and (rot["aid"], rot["sn"], rot["said"], rot["ilk"]) == (ks.aid, 1, now["said"], "rot")
    assert rot["public_keys"] == now["keys"] != head["keys"] and now["event_said"] == now["said"]
    shown = ks.run("--output", "json", "event", *K, "--alias", ALIAS).envelope()["data"]
    assert (shown["prefix"], shown["sn"], shown["said"], shown["ilk"]) == (ks.aid, 1, now["said"], "rot")

    res = ks.run("--output", "json", "interact", *K, "--alias", ALIAS, "--yes")
    ixn = res.envelope()["data"]
    now = stored(ks, ks.aid)
    assert res.rc == 0 and (ixn["sn"], ixn["said"], ixn["ilk"]) == (2, now["said"], "ixn") and now["sn"] == 2

    res = ks.run("--output", "json", "incept", *K, "--alias", "b", *ICP, "--yes")
    icp = res.envelope()["data"]
    new = stored(ks, icp["aid"])
    assert res.rc == 0 and (icp["sn"], icp["said"], icp["ilk"]) == (0, new["said"], "icp")
    assert icp["aid"] == icp["said"] and icp["public_keys"] == new["keys"]
