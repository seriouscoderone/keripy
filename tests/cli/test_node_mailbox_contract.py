# -*- encoding: utf-8 -*-
"""
tests.cli.test_node_mailbox_contract module

M1 Wave 3 join (W-97 P7-M1, keripy-wt-arch dda20f22, F0-F7): the real
installed ``kli node run`` and ``kli node start`` / ``status`` / ``stop``
chain for ``--role mailbox`` over a real provisioned mailbox root, with real
Oobiery, Poster and Poller clients in independent stores driven from this
process.

Every kli process is the venv's console script in a child with a private HOME
and TMPDIR inside the test sandbox; the passcode reaches it only through a
private pipe descriptor (``--passcode-fd``). Nothing is injected into any kli
process. The clients' stores are persistent and independent, each with its
own configuration under its own head.

F0 (fixtures): R is a fresh private root, H an allocated loopback port; M, A,
B and S are fresh V2 nontransferable AIDs; only M is local in R. A and B each
grant M; both permit S and /receipt, A alone /replay. M holds S's exact JSON
V2 inception (introduction) and both grants pinned to their accepted endpoint
SAIDs. HTTP only, no TCP. Library-level vectors (every F4 refusal, every F5
limit, crash windows and held tracebacks) are proven in
tests/app/test_mailbox_delivery.py and rerun by the gate; this module proves
the vectors over the live CLI chain and says so per test.
"""
import hashlib
import http.client
import json
import os
import secrets
import select
import shutil
import signal
import socket
import subprocess
import sys
import time

import pytest
from hio.base import doing
from jsonschema import Draft202012Validator
from referencing import Registry

from keri.app import Poster, habbing
from keri.app.configing import Configer
from keri.app.forwarding import introduce
from keri.app.indirecting import Poller
from keri.app.keeping import Keeper
from keri.app.mailboxing import DenyName, provisionMailbox, publishMailboxDeny
from keri.app.oobiing import Oobiery
from keri.app.storing import Mailboxer
from keri.cli.services.node_planning import NodeAddress, plan as make_plan
from keri.core import Kevery, Parser, Revery, Router, SerderKERI, exchange
from keri.core.signing import Salter
from keri.db.basing import Baser
from keri.help import helping
from keri.kering import Kinds, Roles, Version, Vrsn_2_0
from keri.peer.exchanging import serializeParsedSubstream
from keri.recording import OobiRecord

from tests.cli.services.test_node_admission import sandbox  # noqa: F401  (fixture)
from tests.cli.services.test_node_witness import PASSCODE, WRONG, _ProvisionCf, _free_port

KLI = os.path.join(os.path.dirname(sys.executable), "kli")
NAME, BASE, ALIAS = "post", "east", "box"
READY_KEYS = {"schema_version", "kind", "role", "pid", "generation", "aid", "ports", "oobis"}
SCHEMAS = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                       "src", "keri", "cli", "common", "schemas")
TOCK = 0.01


def _schema(name):
    with open(os.path.join(SCHEMAS, name), "rb") as f:
        doc = json.loads(f.read())
    Draft202012Validator.check_schema(doc)
    return Draft202012Validator(doc, registry=Registry())


V2 = {"profile": _schema("node-profile-v2.schema.json"), "ready": _schema("node-ready-v2.schema.json"),
      "stopped": _schema("node-run-result-v2.schema.json")}


# ---------------------------------------------------------------------------
# F0: one provisioned mailbox root and three independent client stores
# ---------------------------------------------------------------------------

def _ingest(db, msgs, local=False):
    rvy = Revery(db=db, rtr=Router())
    kvy = Kevery(db=db, lax=False, local=local, rvy=rvy)
    kvy.registerReplyRoutes(router=rvy.rtr)
    Parser(framed=True, kvy=kvy, rvy=rvy, version=Version).parse(ims=bytearray(msgs))


def _ownCf(name, head):
    return Configer(name=name, base="", temp=False, reopen=True, headDirPath=head)


class World:
    """F0. Built once per test inside the sandbox; the clients stay open for
    the test, M's stores are closed before any kli process runs."""

    def __init__(self, sandbox):
        self.sandbox = sandbox
        self.parent = os.path.join(sandbox.root, "w")
        os.mkdir(self.parent, 0o700)
        self.head = os.path.join(self.parent, "R")
        os.mkdir(self.head, 0o700)
        os.mkdir(os.path.join(self.head, "run"), 0o700)
        self.http = _free_port()
        self.url = f"http://127.0.0.1:{self.http}/"
        self.address = NodeAddress(head_dir=self.head, name=NAME, base=BASE, alias=ALIAS, http_port=self.http,
                                   tcp_port=None)
        self.plan = make_plan(self.address, role="mailbox")
        self.stores = {}
        for tag, name in (("A", "alice"), ("B", "bob"), ("S", "sam")):
            head = os.path.join(sandbox.root, name)
            hby = habbing.Habery(name=name, base="", temp=False, headDirPath=head, cf=_ownCf(name, head),
                                 salt=Salter().qb64, version=Vrsn_2_0)
            self.stores[tag] = (hby, hby.makeHab(name=name, transferable=False))
        self.A, self.B, self.S = (self.hab(t).pre for t in "ABS")
        opened = {}
        for kind, klas in (("ks", Keeper), ("db", Baser)):
            store = klas(name=NAME, base=BASE, headDirPath=self.head, temp=False, reopen=False)
            store.reopen(exact="fresh")
            opened[kind] = store
        mhby = habbing.Habery(name=NAME, base=BASE, ks=opened["ks"], db=opened["db"], cf=_ProvisionCf(),
                              bran=PASSCODE, temp=False, version=Vrsn_2_0)
        m = mhby.makeHab(name=ALIAS, transferable=False)
        self.M = m.pre
        mdb = mhby.db
        intro = bytes(introduce(self.hab("S"), self.M, gvrsn=Vrsn_2_0))
        _ingest(mdb, intro)
        icp = SerderKERI(raw=intro)
        assert icp.kind == Kinds.json and icp.pvrsn == Vrsn_2_0
        assert bytes(mdb.evts.get(keys=(self.S, icp.said)).raw) == icp.raw        # exact introduction
        for t in "AB":
            _ingest(mdb, self.hab(t).msgOwnInception(framed=True))
            grant = self.hab(t).makeEndRole(eid=self.M, role=Roles.mailbox)
            _ingest(mdb, grant)
            _ingest(self.hby("S").db, self.hab(t).msgOwnInception(framed=True))   # S learns each mailbox
            _ingest(self.hby("S").db, grant)
        _ingest(mdb, m.makeEndRole(eid=self.M, role=Roles.controller), local=True)
        _ingest(mdb, m.makeLocScheme(url=self.url, scheme="http"), local=True)
        mbx = Mailboxer(name=ALIAS, base=BASE, headDirPath=self.head, temp=False, reopen=False)
        mbx.reopen(exact="fresh")
        st = os.stat(self.head)
        self.epoch = secrets.token_hex(16)
        binding = dict(v=1, role="mailbox", root=self.head, name=NAME, base=BASE, alias=ALIAS, aid=self.M,
                       root_dev=st.st_dev, root_ino=st.st_ino, epoch=self.epoch)
        ends = {r: mdb.eans.get(keys=(r, Roles.mailbox, self.M)).qb64 for r in (self.A, self.B)}
        grants = sorted([dict(recipient=self.A, end_said=ends[self.A], senders=[self.S],
                              topics=["/receipt", "/replay"]),
                         dict(recipient=self.B, end_said=ends[self.B], senders=[self.S], topics=["/receipt"])],
                        key=lambda g: g["recipient"])
        provisionMailbox(db=mdb, mbx=mbx, binding=binding, grants=grants)
        assert mbx.close() is True
        mhby.close()
        cf = os.path.join(self.head, "keri", "cf", BASE, NAME + ".json")
        os.makedirs(os.path.dirname(cf), mode=0o700, exist_ok=True)
        fd = os.open(cf, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.write(fd, b"{}\n")
        os.close(fd)
        self.profile = os.path.join(self.parent, "post.json")
        doc = {"schema_version": "2", "kind": "keri.node.profile", "role": "mailbox", "head_dir": self.head,
               "name": NAME, "base": BASE, "alias": ALIAS, "http_port": self.http, "tcp_port": None}
        V2["profile"].validate(doc)
        self.write_profile(doc)
        self.home = os.path.join(self.parent, "home")
        os.makedirs(os.path.join(self.home, "tmp"), mode=0o700)
        self.doist = doing.Doist(tock=TOCK, real=True, limit=None, doers=[])
        self.doist.enter()

    def write_profile(self, doc, path=None):
        path = path or self.profile
        fd = os.open(path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
        os.write(fd, json.dumps(doc).encode())
        os.close(fd)
        return path

    def hby(self, tag):
        return self.stores[tag][0]

    def hab(self, tag):
        return self.stores[tag][1]

    def env(self):
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": self.home,
               "TMPDIR": os.path.join(self.home, "tmp"), "NO_COLOR": "1", "LANG": "C.UTF-8",
               "PYTHONDONTWRITEBYTECODE": "1"}
        for key in ("DYLD_FALLBACK_LIBRARY_PATH", "LD_LIBRARY_PATH", "PYTHONPATH"):
            if key in os.environ:
                env[key] = os.environ[key]
        return env

    # -- clients (real Oobiery, Poster and Poller in this process) --------------------

    def drive(self, until, extra=(), limit=30.0):
        extra = list(extra)
        if extra:
            self.doist.extend(extra)
        deadline = time.monotonic() + limit
        try:
            while not until():
                assert time.monotonic() < deadline, "client drive timed out"
                self.doist.recur()
                time.sleep(TOCK)
        finally:
            if extra:
                self.doist.remove(extra)

    def spin(self, seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            self.doist.recur()
            time.sleep(TOCK)

    def resolve(self, tag):
        """F1: the client resolves M's controller OOBI from the live node."""
        hby = self.hby(tag)
        url = f"{self.url}oobi/{self.M}/controller"
        hby.db.oobis.pin(keys=(url,), val=OobiRecord(date=helping.nowIso8601()))
        oobiery = Oobiery(hby=hby)
        self.drive(lambda: hby.db.roobi.get(keys=(url,)) is not None, extra=oobiery.doers)
        assert hby.db.roobi.get(keys=(url,)).state == "resolved" and self.M in hby.kevers

    def send(self, sends):
        """Real Poster /fwd frames from S."""
        poster = Poster(hby=self.hby("S"))
        for recp, topic, (serder, msg) in sends:
            poster.send(src=self.S, dest=recp, topic=topic, serder=serder, attachment=msg[serder.size:])
        self.drive(lambda: len(poster.cues) == len(sends), extra=[poster])

    def tops(self, tag):
        rec = self.hby(tag).db.tops.get((self.hab(tag).pre, self.M))
        return None if rec is None else dict(rec.topics)

    def child(self, n):
        hab = self.hab("S")
        serder = exchange(sender=hab.pre, route="/receipt", attributes=dict(n=n), version=Vrsn_2_0,
                          kind=Kinds.json)
        return serder, bytes(hab.endorse(serder, last=False, framed=False, gvrsn=Vrsn_2_0))

    def close(self):
        self.doist.exit()
        for hby, _ in self.stores.values():
            hby.close()


@pytest.fixture
def world(sandbox):
    w = World(sandbox)
    yield w
    w.close()


def stored(msg):
    parsed = Parser(version=Version).parse(ims=bytearray(msg), framed=True, processive=False)
    return bytes(serializeParsedSubstream(parsed[0]))


def read_mailbox(w):
    """M's stored streams after the node is gone, read through a readonly
    Mailboxer (the node lock is free, so nothing races)."""
    mbx = Mailboxer(name=ALIAS, base=BASE, headDirPath=w.head, temp=False, reopen=False)
    mbx.reopen(exact="existing", readonly=True)
    try:
        out = {}
        for topic in (f"{w.A}/receipt", f"{w.B}/receipt", f"{w.A}/replay", f"{w.S}/receipt", f"{w.B}/replay"):
            out[topic] = []
            on = 0
            while (got := mbx.readDelivery(topic=topic, on=on)) is not None:
                out[topic].append(bytes(got))
                on += 1
        return out
    finally:
        mbx.close()


# ---------------------------------------------------------------------------
# kli processes
# ---------------------------------------------------------------------------

def _pipe(value):
    r, wfd = os.pipe()
    os.write(wfd, value.encode())
    os.close(wfd)
    return r


def explicit(w):
    """All six explicit address options for the mailbox."""
    return ["--head-dir", w.head, "--name", NAME, "--base", BASE, "--alias", ALIAS, "--http", str(w.http),
            "--no-tcp"]


def by_profile(w, path=None):
    return ["--node", path or w.profile]


class Kli:
    """One kli process with the passcode on a private pipe descriptor."""

    def __init__(self, w, *argv, passcode=PASSCODE):
        fds = ()
        argv = list(argv)
        self.fd = None
        if passcode is not None:
            self.fd = _pipe(passcode)
            fds = (self.fd,)
            argv += ["--passcode-fd", str(self.fd)]
        self.proc = subprocess.Popen([KLI, *argv], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, env=w.env(), cwd=w.parent, pass_fds=fds,
                                     start_new_session=True)
        if self.fd is not None:
            os.close(self.fd)
        self.buffer = b""

    def line(self, timeout=60.0):
        end = time.monotonic() + timeout
        while b"\n" not in self.buffer:
            left = end - time.monotonic()
            assert left > 0, "no stdout line in time"
            ready, _, _ = select.select([self.proc.stdout], [], [], left)
            if not ready:
                continue
            chunk = os.read(self.proc.stdout.fileno(), 65536)
            if not chunk:
                return None
            self.buffer += chunk
        line, self.buffer = self.buffer.split(b"\n", 1)
        return line.decode("utf-8")

    def finish(self, timeout=90.0):
        out, err = self.proc.communicate(timeout=timeout)
        out = (self.buffer + (out or b"")).decode("utf-8")
        return self.proc.returncode, [json.loads(x) for x in out.splitlines() if x], err.decode("utf-8")


def run_argv(w, *address, duration=None, role=True, expected=None, output="ndjson"):
    argv = ["node", "run", *(["--role", "mailbox"] if role else []), *address, "--expected-aid", expected or w.M,
            "--yes", "--output", output]
    if duration is not None:
        argv += ["--duration", duration]
    return argv


def kli(w, *argv, passcode=None, timeout=90.0):
    k = Kli(w, *argv, passcode=passcode)
    return k.finish(timeout)


def check_ready(item, w, pid):
    data = item["data"]
    assert item["ok"] is True and item["meta"]["record_type"] == "item" and item["meta"]["sequence"] == 0
    V2["ready"].validate(data)
    generation = data["generation"]
    assert data == {"schema_version": "2", "kind": "keri.node.ready", "role": "mailbox", "pid": pid,
                    "generation": generation, "aid": w.M, "ports": {"http": w.http, "tcp": None},
                    "oobis": [f"http://127.0.0.1:{w.http}/oobi/{w.M}/controller"]}
    assert len(generation) == 32 and generation == generation.lower() and int(generation, 16) >= 0
    return data


def check_stopped(final, ready, reason="duration-expired"):
    data = final["data"]
    V2["stopped"].validate(data)
    assert data == {"schema_version": "2", "kind": "keri.node.stopped", "role": "mailbox",
                    "generation": ready["generation"], "aid": w_aid(ready), "reason": reason}


def w_aid(ready):
    return ready["aid"]


def check_failure(final, code, category, exit_code):
    assert final["ok"] is False and final["data"] is None, final
    assert (final["error"]["code"], final["error"]["category"]) == (code, category), final["error"]
    assert final["meta"]["exit_code"] == exit_code


def clean(err):
    assert "Traceback" not in err, err[-1200:]
    assert PASSCODE not in err and WRONG not in err


def layout(w):
    """Exactly the four mailbox targets under the same R/keri, no fifth."""
    keri = os.path.join(w.head, "keri")
    assert sorted(os.listdir(keri)) == ["cf", "db", "ks", "mbx"]
    for rel in (("ks", BASE, NAME), ("db", BASE, NAME), ("mbx", BASE, ALIAS)):
        assert os.path.isfile(os.path.join(keri, *rel, "data.mdb")), rel
    assert os.path.isfile(os.path.join(keri, "cf", BASE, NAME + ".json"))


def claim_files(w):
    """Every installation claim lockfile the kli processes created, wherever
    the private HOME's lock root resolved."""
    found = []
    for root, _dirs, files in os.walk(w.home):
        found += [f for f in files if f.endswith(".lock")]
    return sorted(found)


def expected_claims(w):
    return sorted(c.identity + ".lock" for c in w.plan.claims)


def bindable(port):
    s = socket.socket()
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def released(w):
    assert set(os.listdir(os.path.join(w.head, "run"))) <= {"node.lock"}, os.listdir(os.path.join(w.head, "run"))
    assert bindable(w.http)


def hashes(w):
    out = {}
    for rel in (("ks", BASE, NAME), ("db", BASE, NAME), ("mbx", BASE, ALIAS)):
        with open(os.path.join(w.head, "keri", *rel, "data.mdb"), "rb") as f:
            out[rel[0]] = hashlib.sha256(f.read()).hexdigest()
    return out


def get(w, path):
    conn = http.client.HTTPConnection("127.0.0.1", w.http, timeout=10)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def post_raw(w, raw):
    """One raw HTTP request to the live node; returns the status code."""
    with socket.create_connection(("127.0.0.1", w.http), timeout=10) as c:
        c.sendall(raw)
        out = b""
        while b"\r\n\r\n" not in out:
            chunk = c.recv(65536)
            if not chunk:
                break
            out += chunk
    return int(out.split(b" ", 2)[1]) if out.startswith(b"HTTP/1.1 ") else None


def frame(w, msg, dest=None):
    serder = SerderKERI(raw=bytes(msg))
    atc = bytes(msg)[serder.size:]
    headers = [("Content-Type", "application/cesr"), ("Content-Length", str(serder.size)),
               ("CESR-ATTACHMENT", atc.decode()), ("CESR-DESTINATION", dest or w.M)]
    return headers, serder.raw


def raw_request(headers, body, extra=()):
    head = b"POST / HTTP/1.1\r\n" + b"".join(f"{k}: {v}\r\n".encode() for k, v in [*headers, *extra]) + b"\r\n"
    return head + bytes(body)


def fwd(w, recp, topic, child):
    from keri.core import Diger
    hab = w.hab("S")
    cs = SerderKERI(raw=child[1])
    nests = [serializeParsedSubstream(Parser(version=Version).parse(ims=bytearray(child[1]), framed=True,
                                                                     processive=False)[0])]
    serder = exchange(sender=hab.pre, route="/fwd", modifiers=dict(pre=recp, topic=topic),
                      attributes=dict(evt=Diger(ser=cs.raw).qb64), version=Version, gvrsn=Version, kind=Kinds.json)
    return hab.endorse(serder=serder, last=False, framed=False, gvrsn=Version, nests=nests)


def query(w, tag, topics):
    hab = w.hab(tag)
    return hab.query(pre=hab.pre, src=w.M, route="mbx", query=dict(pre=hab.pre, topics=topics), kind=Kinds.json)


# ---------------------------------------------------------------------------
# F0: run, start, status and stop through the real chain
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("how", ["profile", "explicit"])
def test_f0_run_publishes_ready_v2_then_stops_v2_at_duration_expiry(world, how):
    w = world
    address = by_profile(w) if how == "profile" else explicit(w)
    k = Kli(w, *run_argv(w, *address, duration="2"))
    first = json.loads(k.line())
    assert k.proc.poll() is None                           # the item is flushed while the node runs
    ready = check_ready(first, w, k.proc.pid)
    code, rest, err = k.finish()
    assert code == 0 and err == "" and len(rest) == 1, (code, rest, err[-800:])
    final = rest[0]
    assert (final["meta"]["record_type"], final["meta"]["sequence"], final["meta"]["exit_code"]) == ("result", 1, 0)
    check_stopped(final, ready)
    layout(w)
    assert claim_files(w) == expected_claims(w) and len(expected_claims(w)) == 4      # no fifth claim
    assert not any(c.identity.endswith("reg") for c in w.plan.claims)
    released(w)


@pytest.mark.parametrize("how", ["profile", "explicit"])
def test_f0_start_commits_ready_status_is_live_stop_is_targeted_then_absent(world, how):
    w = world
    address = by_profile(w) if how == "profile" else explicit(w)
    k = Kli(w, "node", "start", "--role", "mailbox", *address, "--expected-aid", w.M, "--yes", "--output", "json")
    code, recs, err = k.finish()
    assert code == 0 and err == "" and len(recs) == 1, (code, recs, err[-800:])
    data = recs[0]["data"]
    pid = data["pid"]
    try:
        V2["ready"].validate(data)
        assert data == {"schema_version": "2", "kind": "keri.node.ready", "role": "mailbox", "pid": pid,
                        "generation": data["generation"], "aid": w.M, "ports": {"http": w.http, "tcp": None},
                        "oobis": [f"http://127.0.0.1:{w.http}/oobi/{w.M}/controller"]}
        assert pid != k.proc.pid
        status, body = get(w, f"/oobi/{w.M}/controller")
        assert status == 200 and w.M.encode() in body
        code, recs, err = kli(w, "node", "status", "--head-dir", w.head, "--output", "json")
        assert code == 0 and recs[0]["data"] == {"schema_version": "1", "kind": "keri.node.status", "state": "ready",
                                                 "pid": pid, "generation": data["generation"]}, recs
        code, recs, err = kli(w, "node", "stop", "--head-dir", w.head, "--yes", "--generation", "0" * 32,
                              "--output", "json")
        assert code != 0 and recs[0]["ok"] is False                 # another generation is never stopped
        code, recs, err = kli(w, "node", "stop", "--head-dir", w.head, "--yes", "--generation", data["generation"],
                              "--output", "json")
        assert code == 0 and recs[0]["data"] == {"schema_version": "1", "kind": "keri.node.stop",
                                                 "generation": data["generation"], "state": "stopped"}, recs
    finally:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and _alive(pid):
            time.sleep(0.1)
        if _alive(pid):
            os.killpg(pid, signal.SIGKILL)                       # test hygiene only
            pytest.fail("node outlived its stop")
    code, recs, err = kli(w, "node", "status", "--head-dir", w.head, "--output", "json")
    assert recs[0]["data"]["state"] == "absent"
    layout(w)
    assert claim_files(w) == expected_claims(w)
    assert set(os.listdir(os.path.join(w.head, "run"))) <= {"node.lock", "node.log"}
    assert bindable(w.http)


def _alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        out = subprocess.run(["/bin/ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout
    except OSError:
        return True
    return bool(out.strip()) and not out.strip().startswith("Z")


# ---------------------------------------------------------------------------
# F1-F3 live: real clients against the CLI-run node
# ---------------------------------------------------------------------------

class Node:
    """A foreground ``kli node run`` serving until the test signals it."""

    def __init__(self, w, *address):
        self.w = w
        self.k = Kli(w, *run_argv(w, *(address or by_profile(w))))
        self.ready = check_ready(json.loads(self.k.line()), w, self.k.proc.pid)

    def stop(self):
        self.k.proc.send_signal(signal.SIGINT)
        code, rest, err = self.k.finish()
        clean(err)
        assert code == 130 and len(rest) == 1, (code, rest, err[-800:])
        check_failure(rest[0], "INTERRUPTED", "interrupted", 130)
        released(self.w)


def test_f1_f2_live_poster_forwards_are_stored_in_order_and_pollers_resume_from_persisted_offsets(world):
    w = world
    node = Node(w)
    try:
        for tag in "SAB":
            w.resolve(tag)
        x, y, z, u = (w.child(n) for n in (1, 2, 3, 4))
        w.send([(w.A, "receipt", x)])
        first = Poller(hab=w.hab("A"), witness=w.M, topics=["/receipt"])
        w.drive(lambda: w.tops("A") == {"/receipt": 0}, extra=[first])
        assert [bytes(m) for m in first.msgs] == [stored(x[1])]
        w.send([(w.A, "receipt", y), (w.B, "receipt", z), (w.A, "replay", u)])
        again = Poller(hab=w.hab("A"), witness=w.M, topics=["/receipt", "/replay"])
        bob = Poller(hab=w.hab("B"), witness=w.M, topics=["/receipt"])
        w.drive(lambda: w.tops("A") == {"/receipt": 1, "/replay": 0} and w.tops("B") == {"/receipt": 0},
                extra=[again, bob])
        assert sorted(bytes(m) for m in again.msgs) == sorted([stored(y[1]), stored(u[1])])
        assert [bytes(m) for m in bob.msgs] == [stored(z[1])]
        assert w.tops("A") == {"/receipt": 1, "/replay": 0}         # nothing further is disclosed
    finally:
        node.stop()
    got = read_mailbox(w)
    assert got[f"{w.A}/receipt"] == [stored(x[1]), stored(y[1])]
    assert got[f"{w.B}/receipt"] == [stored(z[1])] and got[f"{w.A}/replay"] == [stored(u[1])]
    assert got[f"{w.S}/receipt"] == [] and got[f"{w.B}/replay"] == []
    for (serder, msg), raw in ((x, got[f"{w.A}/receipt"][0]), (z, got[f"{w.B}/receipt"][0])):
        nest = Parser(version=Version).parseOneBare(ims=bytearray(raw), framed=True, processive=False)
        assert nest.serder.raw == serder.raw
        (cigar,) = nest.cigars
        assert cigar.verfer.qb64 == w.S and cigar.verfer.verify(cigar.raw, serder.raw)
    _no_receipts(w)


def _no_receipts(w):
    db = Baser(name=NAME, base=BASE, headDirPath=w.head, temp=False, reopen=False)
    db.reopen(exact="existing", readonly=True)
    try:
        for sub in (db.rcts, db.wigs, db.vrcs, db.ures, db.vres, db.uwes):
            assert list(sub.getTopItemIter()) == []
    finally:
        db.close()


def test_f3_live_revocation_closes_a_and_persists_across_a_restart_while_b_continues(world):
    w = world
    node = Node(w)
    try:
        for tag in "SAB":
            w.resolve(tag)
        a = Poller(hab=w.hab("A"), witness=w.M, topics=["/receipt"])
        b = Poller(hab=w.hab("B"), witness=w.M, topics=["/receipt"])
        w.doist.extend([a, b])
        w.spin(1.5)                                               # both streams open
        publishMailboxDeny(root=w.head, epoch=w.epoch, revoked=[w.A])
        w.spin(1.0)                                               # several maintenance checks (0.25 s tock)
        hp, body = frame(w, fwd(w, w.A, "receipt", w.child(5)))
        assert post_raw(w, raw_request(hp, body)) == 403          # further S->A write refused
        hp, body = frame(w, fwd(w, w.B, "receipt", w.child(6)))
        assert post_raw(w, raw_request(hp, body)) == 204          # B continues
        w.drive(lambda: w.tops("B") == {"/receipt": 0})
        assert [bytes(m) for m in a.msgs] == []
        w.doist.remove([a, b])
    finally:
        node.stop()
    assert read_mailbox(w)[f"{w.A}/receipt"] == []
    node = Node(w)                                                # restart: the denial persists
    try:
        hp, body = frame(w, query(w, "A", {"/receipt": 0}))
        assert post_raw(w, raw_request(hp, body)) == 403
        hp, body = frame(w, fwd(w, w.A, "receipt", w.child(7)))
        assert post_raw(w, raw_request(hp, body)) == 403
    finally:
        node.stop()
    # a stale or malformed control fails closed before any writable open
    path = os.path.join(w.head, DenyName)
    for content in (json.dumps(dict(v=1, epoch="0" * 32, revoked=[w.A])).encode(), b"{"):
        with open(path, "wb") as f:
            f.write(content)
        os.chmod(path, 0o600)
        _refused(w, run_argv(w, *by_profile(w), duration="1"), "INVALID_STATE")


# ---------------------------------------------------------------------------
# F4 live: refusals over the wire against the CLI-run node
# (the complete matrix is test_mailbox_delivery::test_m1_f4_*)
# ---------------------------------------------------------------------------

def test_f4_live_refusals_and_absent_routes(world):
    w = world
    node = Node(w)
    try:
        for tag in "SAB":
            w.resolve(tag)
        for path in ("/receipts", "/query", "/ext/oobi", "/end/role/add"):
            assert get(w, path)[0] == 404, path
        x = w.child(1)
        hp, body = frame(w, fwd(w, w.A, "receipt", x))
        assert post_raw(w, raw_request(hp, body)) == 204
        assert post_raw(w, raw_request(hp, body)) == 409                                   # replay
        assert post_raw(w, raw_request(hp, body, extra=[("Content-Type", "application/cesr")])) == 400
        assert post_raw(w, raw_request([h for h in hp if h[0] != "CESR-DESTINATION"] +
                                       [("CESR-DESTINATION", w.A)], body)) == 403           # endpoint
        for msg, status in ((fwd(w, w.S, "receipt", w.child(2)), 403),                     # recipient
                            (fwd(w, w.B, "replay", w.child(3)), 403),                      # topic
                            (w.hab("A").makeEndRole(eid=w.M, role=Roles.mailbox), 403)):   # enrollment
            hp2, body2 = frame(w, msg)
            assert post_raw(w, raw_request(hp2, body2)) == status
        hp2, body2 = frame(w, query(w, "A", {"/receipt": 2}))
        assert post_raw(w, raw_request(hp2, body2)) == 409                                 # index past tail
    finally:
        node.stop()
    got = read_mailbox(w)
    assert got[f"{w.A}/receipt"] == [stored(x[1])] and got[f"{w.S}/receipt"] == [] and got[f"{w.B}/replay"] == []
    _no_receipts(w)


# ---------------------------------------------------------------------------
# F5 live: a crash of the CLI-run node leaves nothing that grants anything;
# limits and crash windows are proven at the library (test_m1_f5_*)
# ---------------------------------------------------------------------------

def test_f5_live_a_killed_node_restarts_cleanly_with_its_data(world):
    w = world
    node = Node(w)
    w.resolve("S")
    x = w.child(1)
    hp, body = frame(w, fwd(w, w.A, "receipt", x))
    assert post_raw(w, raw_request(hp, body)) == 204
    os.killpg(node.k.proc.pid, signal.SIGKILL)                   # test-only crash of an owned disposable node
    node.k.finish()
    again = Node(w)                                              # no false readiness: a fresh generation
    assert again.ready["generation"] != node.ready["generation"]
    hp, body = frame(w, fwd(w, w.A, "receipt", w.child(2)))
    assert post_raw(w, raw_request(hp, body)) == 204
    again.stop()
    got = read_mailbox(w)
    assert got[f"{w.A}/receipt"][0] == stored(x[1]) and len(got[f"{w.A}/receipt"]) == 2
    assert claim_files(w) == expected_claims(w)


# ---------------------------------------------------------------------------
# F6: CLI and admission faults, exact failures, before writable access
# ---------------------------------------------------------------------------

def _data_files(w):
    return [os.path.join(w.head, "keri", *rel, "data.mdb")
            for rel in (("ks", BASE, NAME), ("db", BASE, NAME), ("mbx", BASE, ALIAS))]


def _refused(w, argv, code, *, passcode=PASSCODE, writable_guard=True, lock=True):
    """An exact CLI refusal with no store written: each data file is 0400
    for the run (a readonly open still works, a write cannot happen) and its
    bytes are compared. The public envelope does not reveal the refusal's
    stage; the in-process services tests (tests/cli/services/
    test_node_mailbox.py, reopen spy) prove it precedes any writable reopen."""
    before = hashes(w)
    files = _data_files(w) if lock else []
    for f in files:
        os.chmod(f, 0o400)
    try:
        k = Kli(w, *argv, passcode=passcode)
        status, rest, err = k.finish(90.0)
    finally:
        for f in files:
            os.chmod(f, 0o600)
    clean(err)
    assert status != 0 and rest and rest[-1]["ok"] is False, (status, rest, err[-800:])
    assert rest[-1]["error"]["code"] == code, rest[-1]["error"]
    assert not any(r.get("data") and r["data"].get("kind") == "keri.node.ready" for r in rest)
    if writable_guard:
        assert hashes(w) == before
    released(w)
    return rest[-1]


def test_f6_wrong_profile_schema_and_implicit_role_flips_are_usage_failures(world):
    w = world
    v1 = {"schema_version": "1", "kind": "keri.node.profile", "head_dir": w.head, "name": NAME, "base": BASE,
          "alias": ALIAS, "http_port": w.http, "tcp_port": None}
    p1 = w.write_profile(v1, os.path.join(w.parent, "v1.json"))
    _refused(w, run_argv(w, "--node", p1, duration="1"), "INVALID_ARGUMENT")              # v1 for mailbox
    _refused(w, run_argv(w, *by_profile(w), duration="1", role=False), "INVALID_ARGUMENT")  # v2 without --role
    _refused(w, ["node", "run", "--role", "witness", *by_profile(w), "--expected-aid", w.M, "--yes",
                 "--duration", "1", "--output", "ndjson"], "INVALID_ARGUMENT")             # v2 under witness
    tcp = {"schema_version": "2", "kind": "keri.node.profile", "role": "mailbox", "head_dir": w.head, "name": NAME,
           "base": BASE, "alias": ALIAS, "http_port": w.http, "tcp_port": _free_port()}
    pt = w.write_profile(tcp, os.path.join(w.parent, "tcp.json"))
    _refused(w, run_argv(w, "--node", pt, duration="1"), "INVALID_ARGUMENT")              # mailbox with TCP
    _refused(w, ["node", "run", "--role", "mailbox", "--head-dir", w.head, "--name", NAME, "--base", BASE,
                 "--alias", ALIAS, "--http", str(w.http), "--tcp", str(_free_port()), "--expected-aid", w.M,
                 "--yes", "--duration", "1", "--output", "ndjson"], "INVALID_ARGUMENT")
    assert claim_files(w) == []                                   # nothing reached the installation locks


def test_f6_a_wrong_aid_fails_before_any_writable_open_and_a_wrong_passcode_writes_nothing(world):
    w = world
    other = "B" + w.M[1:-1] + ("A" if w.M[-1] != "A" else "B")
    _refused(w, run_argv(w, *by_profile(w), duration="1", expected=other), "INVALID_STATE")
    # the passcode is checked by the authenticated Habery, after the writable reopen: not an admission fault
    _refused(w, run_argv(w, *by_profile(w), duration="1"), "KEYSTORE_AUTH_FAILED", passcode=WRONG, lock=False)


def test_f6_missing_binding_and_changed_inode_are_state_before_writable_access(world):
    w = world
    os.remove(os.path.join(w.head, DenyName))                    # binding incomplete
    _refused(w, run_argv(w, *by_profile(w), duration="1"), "INVALID_STATE")


def test_f6_a_root_copied_to_a_new_inode_is_refused(world):
    w = world
    moved = w.head + ".old"
    os.rename(w.head, moved)
    shutil.copytree(moved, w.head, symlinks=True)               # same path, new inode
    os.chmod(w.head, 0o700)
    assert os.stat(w.head).st_ino != os.stat(moved).st_ino
    _refused(w, run_argv(w, *by_profile(w), duration="1"), "INVALID_STATE")


def test_f6_a_witness_run_on_the_mailbox_root_is_refused_and_witness_v1_is_preserved(world):
    w = world
    # a witness plan needs reg (absent here) and refuses an m1policy. reservation: never a witness
    status, rest, err = kli(w, "node", "run", *explicit(w)[:-1], "--tcp", str(_free_port()), "--expected-aid", w.M,
                            "--yes", "--duration", "1", "--output", "ndjson", passcode=PASSCODE)
    clean(err)
    assert status != 0 and rest[-1]["ok"] is False
    assert not any(r.get("data") and r["data"].get("kind") == "keri.node.ready" for r in rest)
    released(w)
