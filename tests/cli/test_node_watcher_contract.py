# -*- encoding: utf-8 -*-
"""
tests.cli.test_node_watcher_contract module

W1 Wave 3 join (P7-W1-watcher.md, F0-F10): the real installed ``kli node
run`` and ``kli node start`` / ``status`` / ``stop`` chain for ``--role
watcher`` over a real provisioned watcher root, with C's real client
(keri.app.watchclient setWatch and requestState, keri.app.watching
Adjudicator.adjudicateRound) in its own persistent store and two isolated
witness histories served by keripy's real witness query endpoint, all driven
from this process.

Every kli process is the venv's console script in a child with a private HOME
and TMPDIR inside the test sandbox; the passcode reaches it only through a
private pipe descriptor (``--passcode-fd``). Nothing is injected into any kli
process.

F0 (fixtures): R is a fresh private root and H an allocated loopback port. W
is the only local identifier in R, nontransferable. C (sole controller), X
(outsider), witnesses B1 and B2, and subjects O and O2 (transferable,
witnessed by B1 and B2 at threshold two) are real V2 identifiers in their own
persistent stores; W's database holds their KELs through normal KERI
processing, C's signed watcher grant, W's controller end and exact loopback
location, and the completed offline provisioning (w1.). C's database holds
W's KEL, end and location, C's own grant, O's witnessed KEL to D1 and the one
pinned witness OOBI label for O, and the provisioned client reservation
(w1client.). D1 and D2 are O's interactions at sn 1 and 2; D1x has D1's prior
and sn and other signed content. B1 and B2 serve independent clean histories
chosen per test. HTTP only, no TCP.

Library vectors (every F2 refusal, every F5/F7 limit, F6 crash windows, the
legacy obvs/wwas and knas/ksns read path) are proven in tests/app/
test_watch_{service,evidence,round}.py and tests/app/test_watcher_wire.py and
rerun by the gate; this module proves the vectors over the live CLI chain and
says so per test.
"""
import hashlib
import json
import os
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import time
import types

import falcon
import pytest
from hio.core import http as hiohttp
from jsonschema import Draft202012Validator
from referencing import Registry

from keri.app import habbing, indirecting, watchclient, watching, watchrotation, watchserving
from keri.app.configing import Configer
from keri.app.keeping import Keeper
from keri.cli.services.node_planning import NodeAddress, plan as make_plan
from keri.core import Kevery, Parser, Revery, Router, SerderKERI, eventing
from keri.core.signing import Salter
from keri.db.basing import Baser
from keri.kering import Kinds, Roles, Vrsn_2_0
from keri.recording import OobiRecord

from tests.cli.services.test_node_admission import sandbox  # noqa: F401  (fixture)
from tests.cli.services.test_node_witness import PASSCODE, WRONG, _ProvisionCf, _free_port

KLI = os.path.join(os.path.dirname(sys.executable), "kli")
NAME, BASE, ALIAS = "watch", "east", "eye"
READY_KEYS = {"schema_version", "kind", "role", "pid", "generation", "aid", "ports", "oobis"}
SCHEMAS = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                       "src", "keri", "cli", "common", "schemas")
EPOCH = "0123456789abcdef0123456789abcdef"
TOCK = 0.005


def _schema(name):
    with open(os.path.join(SCHEMAS, name), "rb") as f:
        doc = json.loads(f.read())
    Draft202012Validator.check_schema(doc)
    return Draft202012Validator(doc, registry=Registry())


V3 = {"profile": _schema("node-profile-v3.schema.json"), "ready": _schema("node-ready-v3.schema.json"),
      "stopped": _schema("node-run-result-v3.schema.json")}


# ---------------------------------------------------------------------------
# F0: one provisioned watcher root, C's client store and two witness histories
# ---------------------------------------------------------------------------

def _ingest(db, msgs, local=False):
    rvy = Revery(db=db, rtr=Router())
    kvy = Kevery(db=db, lax=False, local=local, rvy=rvy)
    kvy.registerReplyRoutes(router=rvy.rtr)
    Parser(framed=True, kvy=kvy, rvy=rvy, version=Vrsn_2_0).parse(ims=bytearray(msgs))


def _dom(msg):
    return Parser(version=Vrsn_2_0).parseOneBare(ims=bytearray(msg), framed=True, processive=False)


def _store(root, name):
    """A persistent V2 Habery with its own head and configuration."""
    head = os.path.join(root, name)
    cf = Configer(name=name, base="", temp=False, reopen=True, headDirPath=head)
    return habbing.Habery(name=name, base="", temp=False, headDirPath=head, cf=cf, salt=Salter().qb64,
                          version=Vrsn_2_0)


class History:
    """One witness's isolated, persistent history of O and O2, served by the
    real witness query endpoint (``GET /query?typ=kel&pre=...``) on its
    pinned loopback port. requests counts the GETs it answered."""

    def __init__(self, root, name, port, msgs):
        self.hby = _store(root, name)
        for msg in msgs:
            _ingest(self.hby.db, msg)
        self.requests = 0
        end = indirecting.QueryEnd(hab=types.SimpleNamespace(db=self.hby.db, kevers=self.hby.db.kevers),
                                   reger=None)
        history = self

        class Counted:
            def on_get(self, req, rep):
                history.requests += 1
                return end.on_get(req, rep)
        app = falcon.App()
        app.add_route("/query", Counted())
        self.server = hiohttp.Server(host="127.0.0.1", port=port, app=app)
        assert self.server.reopen(), f"cannot bind 127.0.0.1:{port}"   # hio returns False, not raises

    def tick(self):
        self.server.service()

    def close(self):
        self.server.close()
        self.hby.close()


class Root:
    """One provisioned watcher root: its head, port, address, plan, profile,
    local W and binding. Its stores are closed once provisioned."""

    def __init__(self, parent, label, port):
        self.label = label
        self.head = os.path.join(parent, label)
        os.mkdir(self.head, 0o700)
        os.mkdir(os.path.join(self.head, "run"), 0o700)
        self.http = port
        self.url = f"http://127.0.0.1:{port}/"
        self.address = NodeAddress(head_dir=self.head, name=NAME, base=BASE, alias=ALIAS, http_port=port,
                                   tcp_port=None)
        self.plan = make_plan(self.address, role="watcher")
        self.profile = os.path.join(parent, f"{label}.json")


class World:
    """F0, built once per test inside the sandbox. W's (and W2's) stores are
    closed before any kli process runs; C, the remotes and the histories stay
    open in this process for the test. W2, when asked for, is a second root
    R2 with its own W2 and port, granted by C and selected by C's client for
    O beside W (comparison tests)."""

    def __init__(self, sandbox, *, served=("D0", "D1"), c_at="D1", w2=False):
        self.sandbox = sandbox
        self.parent = os.path.join(sandbox.root, "w")
        os.mkdir(self.parent, 0o700)
        self.ports = dict(B1=_free_port(), B2=_free_port())
        self.roots = {"W": Root(self.parent, "R", _free_port())}
        if w2:
            self.roots["W2"] = Root(self.parent, "R2", _free_port())
        # remotes, each persistent and independent of R
        self.rhby = _store(self.parent, "remotes")
        self.hab = {t: self.rhby.makeHab(name=t.lower(), transferable=False) for t in ("X", "B1", "B2")}
        self.chby = _store(self.parent, "ctl")
        self.hab["C"] = self.chby.makeHab(name="c", transferable=False)
        for t in ("O", "O2"):
            self.hab[t] = self.rhby.makeHab(name=t.lower(), isith="1", icount=1,
                                            wits=[self.hab["B1"].pre, self.hab["B2"].pre], toad=2)
        self.C, self.X, self.B1, self.B2, self.O, self.O2 = (self.hab[t].pre for t in
                                                             ("C", "X", "B1", "B2", "O", "O2"))
        self.events = {"D0": self.witnessed("O"), "O2": self.witnessed("O2")}
        d0 = self.hab["O"].kever.serder
        d1, self.events["D1"] = self.ixn(sn=1, prior=d0.said, data=[dict(n=1)])
        _d2, self.events["D2"] = self.ixn(sn=2, prior=d1.said, data=[dict(n=2)])
        _d1x, self.events["D1x"] = self.ixn(sn=1, prior=d0.said, data=[dict(branch="x")])
        for root in self.roots.values():
            self.provision_w(root)
        self.provision_c(c_at)
        served = served if isinstance(served, dict) else dict(B1=served, B2=served)
        self.histories = [History(self.parent, f"hist{n}", self.ports[b],
                                  [self.events["O2"], *(self.events[e] for e in served[b])])
                          for n, b in ((1, "B1"), (2, "B2"))]
        self.home = os.path.join(self.parent, "home")
        os.makedirs(os.path.join(self.home, "tmp"), mode=0o700)
        self.owned, self.codes = [], []
        watchclient._rounds.clear()
        watchclient._issued.clear()

    # W's root under the names the single-watcher tests use
    head = property(lambda self: self.roots["W"].head)
    http = property(lambda self: self.roots["W"].http)
    url = property(lambda self: self.roots["W"].url)
    address = property(lambda self: self.roots["W"].address)
    plan = property(lambda self: self.roots["W"].plan)
    profile = property(lambda self: self.roots["W"].profile)
    W = property(lambda self: self.roots["W"].aid)
    binding = property(lambda self: self.roots["W"].binding)

    # -- KERI material --------------------------------------------------------------

    def witnessed(self, tag):
        """tag's inception with its controller signature and both witness signatures."""
        o = self.hab[tag]
        icp = bytes(o.msgOwnInception(framed=True))
        wigers = []
        for b in ("B1", "B2"):
            witness = self.hab[b]
            witness.psr.parse(ims=bytearray(icp))
            wigers.extend(_dom(witness.witness(o.kever.serder)).wigers)
        return bytes(eventing.messagize(o.kever.serder, sigers=_dom(icp).sigers, wigers=wigers))

    def ixn(self, *, sn, prior, data):
        """O's V2 interaction at sn after prior, signed by O and by B1 and B2 at
        their declared indices; nothing is ingested anywhere."""
        o = self.hab["O"]
        serder = eventing.interact(pre=self.O, dig=prior, sn=sn, data=data, kind=Kinds.json)
        sigers = o.sign(ser=serder.raw, indexed=True)
        wigers = []
        for b in ("B1", "B2"):
            idx = o.kever.wits.index(self.hab[b].pre)
            wigers.extend(self.hab[b].sign(ser=serder.raw, indexed=True, indices=[idx]))
        return serder, bytes(eventing.messagize(serder, sigers=sigers, wigers=wigers))

    def label(self, oid):
        return f"http://127.0.0.1:{self.ports['B1']}/oobi/{oid}/witness/{self.B1}"

    def subject(self, tag):
        oid = self.hab[tag].pre
        return dict(oid=oid, inception_said=self.hab[tag].kever.serder.said, oobi=self.label(oid),
                    witnesses=[dict(aid=self.B1, port=self.ports["B1"]), dict(aid=self.B2, port=self.ports["B2"])])

    def provision_w(self, root):
        """The root's offline provisioning: fresh Keeper and Baser, its W, end
        and location, the remotes' KELs, C's grant, provisionWatcher, and the
        checked empty configuration file and v3 profile."""
        opened = {}
        for kind, klas in (("ks", Keeper), ("db", Baser)):
            store = klas(name=NAME, base=BASE, headDirPath=root.head, temp=False, reopen=False)
            store.reopen(exact="fresh")
            opened[kind] = store
        whby = habbing.Habery(name=NAME, base=BASE, ks=opened["ks"], db=opened["db"], cf=_ProvisionCf(),
                              bran=PASSCODE, temp=False, version=Vrsn_2_0)
        w = whby.makeHab(name=ALIAS, transferable=False)
        root.aid = w.pre
        db = whby.db
        _ingest(db, w.makeEndRole(eid=root.aid, role=Roles.controller), local=True)
        _ingest(db, w.makeLocScheme(url=root.url, scheme="http"), local=True)
        for t in ("C", "B1", "B2"):
            _ingest(db, self.hab[t].msgOwnInception(framed=True))
        for t in ("B1", "B2"):
            _ingest(db, self.hab[t].makeLocScheme(url=f"http://127.0.0.1:{self.ports[t]}/"))
        _ingest(db, self.events["D0"])
        _ingest(db, self.events["O2"])
        root.grant = bytes(self.hab["C"].makeEndRole(eid=root.aid, role=Roles.watcher))
        _ingest(db, root.grant)
        root.kel = b"".join(bytes(m) for m in db.clonePreIter(pre=root.aid))
        root.end = bytes(w.makeEndRole(eid=root.aid, role=Roles.controller))
        root.loc = bytes(w.makeLocScheme(url=root.url, scheme="http"))
        st = os.stat(root.head)
        subjects = sorted((self.subject("O"), self.subject("O2")), key=lambda s: s["oid"])
        root.binding = dict(v=1, role="watcher", root=root.head, root_dev=st.st_dev, root_ino=st.st_ino,
                            name=NAME, base=BASE, alias=ALIAS, aid=root.aid, http_port=root.http,
                            controller=self.C, grant_said=db.eans.get(keys=(self.C, Roles.watcher, root.aid)).qb64,
                            epoch=EPOCH, subjects=subjects)
        watchserving.provisionWatcher(db=db, binding=root.binding)
        whby.close()
        cf = os.path.join(root.head, "keri", "cf", BASE, NAME + ".json")
        os.makedirs(os.path.dirname(cf), mode=0o700, exist_ok=True)
        fd = os.open(cf, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.write(fd, b"{}\n")
        os.close(fd)
        doc = {"schema_version": "3", "kind": "keri.node.profile", "role": "watcher", "head_dir": root.head,
               "name": NAME, "base": BASE, "alias": ALIAS, "http_port": root.http, "tcp_port": None}
        V3["profile"].validate(doc)
        self.write_profile(doc, root.profile)

    def provision_c(self, c_at):
        """C's client store: each W's KEL, end and location and C's own grant,
        O's witnessed KEL to c_at and O2's inception, one pinned label each
        for O and O2, and one w1client reservation selecting every W for O
        and W alone for O2."""
        db = self.chby.db
        for root in self.roots.values():
            _ingest(db, root.kel)
            _ingest(db, root.end)
            _ingest(db, root.loc)
            _ingest(db, root.grant, local=True)
        for t in ("B1", "B2"):
            _ingest(db, self.hab[t].msgOwnInception(framed=True))
        for e in {"D0": ("D0",), "D1": ("D0", "D1"), "D2": ("D0", "D1", "D2")}[c_at]:
            _ingest(db, self.events[e])
        assert db.kevers[self.O].sn == int(c_at[1:])
        _ingest(db, self.events["O2"])
        for oid in (self.O, self.O2):
            db.roobi.pin(keys=(self.label(oid),), val=OobiRecord(cid=oid, date="2026-12-25T00:00:00.000000+00:00"))
        w = self.roots["W"]
        watchclient.provisionClient(db=db, bindings=[
            *(dict(controller=self.C, watcher=root.aid, watched=self.O, port=root.http,
                   grant_said=root.binding["grant_said"]) for root in self.roots.values()),
            dict(controller=self.C, watcher=w.aid, watched=self.O2, port=w.http, grant_said=w.binding["grant_said"])])

    def write_profile(self, doc, path=None):
        path = path or self.profile
        fd = os.open(path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
        os.write(fd, json.dumps(doc).encode())
        os.close(fd)
        return path

    def env(self):
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": self.home,
               "TMPDIR": os.path.join(self.home, "tmp"), "NO_COLOR": "1", "LANG": "C.UTF-8",
               "PYTHONDONTWRITEBYTECODE": "1"}
        for key in ("DYLD_FALLBACK_LIBRARY_PATH", "LD_LIBRARY_PATH", "PYTHONPATH"):
            if key in os.environ:
                env[key] = os.environ[key]
        return env

    # -- the client, the histories and the clock -------------------------------------

    def tick(self):
        for h in self.histories:
            h.tick()

    def spin(self, seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            self.tick()
            time.sleep(TOCK)

    def run(self, doers, limit=30.0):
        deadline = time.monotonic() + limit
        while True:
            self.tick()
            if all(d.recur(0.0) for d in doers):
                return [d.result for d in doers]
            assert time.monotonic() < deadline, "client doers never finished"
            time.sleep(TOCK)

    def set(self, enabled=True, *, watched=None, tag="W"):
        """C's real setWatch to a W: the signed add (or cut) as a direct PUT /."""
        doer = watchclient.setWatch(hab=self.hab["C"], watcher=self.roots[tag].aid, watched=watched or self.O,
                                    enabled=enabled, owner=self.owned.append, diagnostic=self.codes.append)
        result = self.run([doer])[0]
        return result, bytes(doer.exchange.request) if doer.exchange is not None else None

    def ask(self, *tags, watched=None):
        """C's real requestState: one signed ksn query POSTed to each W, in one round."""
        doers = [watchclient.requestState(hab=self.hab["C"], watcher=self.roots[t].aid, watched=watched or self.O,
                                          owner=self.owned.append, diagnostic=self.codes.append)
                 for t in (tags or ("W",))]
        results = self.run(doers)
        out = [(r, (bytes(d.exchange.request) if d.exchange is not None else None)) for r, d in zip(results, doers)]
        return out if len(out) > 1 else out[0]

    def observed(self, limit=45.0, watched=None):
        """Ticks both histories until each served W, then asks until W
        answers from its evidence (a fresh request each time)."""
        deadline = time.monotonic() + limit
        while not all(h.requests for h in self.histories):
            assert time.monotonic() < deadline, "W never fetched from both witnesses"
            self.spin(0.05)
        while True:
            self.spin(0.25)
            result, request = self.ask(watched=watched)
            if result.status == "observed":
                return result, request
            assert result.status in ("unavailable", "missing"), result.status
            assert watchclient.consume(result)
            assert time.monotonic() < deadline, "W never answered from its evidence"

    def adjudicate(self, results, toad=None):
        return watching.Adjudicator(hby=self.chby, hab=self.hab["C"]).adjudicateRound(
            watched=self.O, observations=results, toad=toad)

    def close(self):
        for o in self.owned:
            o.close()
        for h in self.histories:
            h.close()
        self.chby.close()
        self.rhby.close()
        watchclient._rounds.clear()
        watchclient._issued.clear()


def make_world(sandbox, **kw):
    return World(sandbox, **kw)


@pytest.fixture
def world(sandbox):
    w = World(sandbox)
    yield w
    w.close()


# ---------------------------------------------------------------------------
# kli processes
# ---------------------------------------------------------------------------

def _pipe(value):
    r, wfd = os.pipe()
    os.write(wfd, value.encode())
    os.close(wfd)
    return r


def explicit(w):
    """All six explicit address options for the watcher."""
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
        self.argv = argv
        self.proc = subprocess.Popen([KLI, *argv], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, env=w.env(), cwd=w.parent, pass_fds=fds,
                                     start_new_session=True)
        if self.fd is not None:
            os.close(self.fd)
        self.buffer = b""

    def line(self, timeout=60.0, tick=None):
        end = time.monotonic() + timeout
        while b"\n" not in self.buffer:
            left = end - time.monotonic()
            assert left > 0, "no stdout line in time"
            ready, _, _ = select.select([self.proc.stdout], [], [], min(left, 0.05))
            if tick is not None:
                tick()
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


def run_argv(w, *address, duration=None, role="watcher", expected=None, output="ndjson"):
    argv = ["node", "run", *(["--role", role] if role else []), *address, "--expected-aid", expected or w.W,
            "--yes", "--output", output]
    if duration is not None:
        argv += ["--duration", duration]
    return argv


def kli(w, *argv, passcode=None, timeout=90.0):
    return Kli(w, *argv, passcode=passcode).finish(timeout)


def check_ready(data, w, pid, root=None):
    r = root or w.roots["W"]
    V3["ready"].validate(data)
    generation = data["generation"]
    assert data == {"schema_version": "3", "kind": "keri.node.ready", "role": "watcher", "pid": pid,
                    "generation": generation, "aid": r.aid, "ports": {"http": r.http, "tcp": None},
                    "oobis": [f"http://127.0.0.1:{r.http}/oobi/{r.aid}/controller"]}
    assert len(generation) == 32 and generation == generation.lower() and int(generation, 16) >= 0
    return data


def check_item(item, w, pid, root=None):
    assert item["ok"] is True and item["meta"]["record_type"] == "item" and item["meta"]["sequence"] == 0
    return check_ready(item["data"], w, pid, root)


def check_stopped(final, ready, reason="duration-expired"):
    data = final["data"]
    V3["stopped"].validate(data)
    assert data == {"schema_version": "3", "kind": "keri.node.stopped", "role": "watcher",
                    "generation": ready["generation"], "aid": ready["aid"], "reason": reason}


def check_failure(final, code, category, exit_code):
    assert final["ok"] is False and final["data"] is None, final
    assert (final["error"]["code"], final["error"]["category"]) == (code, category), final["error"]
    assert final["meta"]["exit_code"] == exit_code


def clean(err):
    assert "Traceback" not in err, err[-1200:]
    assert PASSCODE not in err and WRONG not in err


def layout(w):
    """Exactly the three watcher targets under R/keri: no reg, mbx, acdc or not."""
    keri = os.path.join(w.head, "keri")
    assert sorted(os.listdir(keri)) == ["cf", "db", "ks"]
    for rel in (("ks", BASE, NAME), ("db", BASE, NAME)):
        assert os.path.isfile(os.path.join(keri, *rel, "data.mdb")), rel
    assert os.path.isfile(os.path.join(keri, "cf", BASE, NAME + ".json"))


def claim_files(w):
    """Every installation claim lockfile the kli processes created, wherever
    the private HOME's lock root resolved."""
    found = []
    for _root, _dirs, files in os.walk(w.home):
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


def released(w, root=None):
    r = root or w.roots["W"]
    assert set(os.listdir(os.path.join(r.head, "run"))) <= {"node.lock"}, os.listdir(os.path.join(r.head, "run"))
    assert bindable(r.http)


def hashes(w):
    out = {}
    for rel in (("ks", BASE, NAME), ("db", BASE, NAME)):
        with open(os.path.join(w.head, "keri", *rel, "data.mdb"), "rb") as f:
            out[rel[0]] = hashlib.sha256(f.read()).hexdigest()
    return out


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


def request(w, method, path, body=b"", headers=()):
    """One raw HTTP/1.1 request to the live node; returns (status, head, body)."""
    head = f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {len(body)}\r\n".encode()
    head += b"".join(f"{k}: {v}\r\n".encode() for k, v in headers) + b"\r\n"
    return raw(w, head + bytes(body))


def raw(w, data):
    """Sends exact request bytes; returns (status, head, body) of the one response."""
    with socket.create_connection(("127.0.0.1", w.http), timeout=10) as c:
        c.sendall(data)
        out = b""
        while b"\r\n\r\n" not in out:
            chunk = c.recv(65536)
            if not chunk:
                break
            out += chunk
        head, _, body = out.partition(b"\r\n\r\n")
        length = re.search(rb"(?i)\r\ncontent-length:\s*(\d+)", head)
        chunked = re.search(rb"(?i)\r\ntransfer-encoding:\s*chunked", head)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if length is not None and len(body) >= int(length.group(1)):
                break
            if chunked is not None and body.endswith(b"0\r\n\r\n"):
                break
            if length is None and chunked is None:
                break
            chunk = c.recv(65536)
            if not chunk:
                break
            body += chunk
    status = int(out.split(b" ", 2)[1]) if out.startswith(b"HTTP/1.1 ") else None
    return status, head, body


class Node:
    """A foreground ``kli node run --role watcher`` serving until the test
    signals it; the witness histories are ticked while it starts."""

    def __init__(self, w, *address, tag="W"):
        self.w, self.root = w, w.roots[tag]
        self.k = Kli(w, *run_argv(w, *(address or by_profile(w, self.root.profile)), expected=self.root.aid))
        self.ready = check_item(json.loads(self.k.line(tick=w.tick)), w, self.k.proc.pid, self.root)

    def stop(self):
        self.k.proc.send_signal(signal.SIGINT)
        code, rest, err = self.k.finish()
        clean(err)
        assert code == 130 and len(rest) == 1, (code, rest, err[-800:])
        check_failure(rest[0], "INTERRUPTED", "interrupted", 130)
        released(self.w, self.root)


def read_w(w):
    """R's Baser after the node is gone, readonly (the node lock is free)."""
    db = Baser(name=NAME, base=BASE, headDirPath=w.head, temp=False, reopen=False)
    db.reopen(exact="existing", readonly=True)
    return db


def w_rows(w):
    db = read_w(w)
    try:
        out = {}
        with db.env.begin() as txn:
            wdb = db.env.open_db(watchserving.PolicyDb, txn=txn, create=False)
            for k, v in txn.cursor(db=wdb):
                out[bytes(k)] = bytes(v)
        receipts = {name: [k for k, _v in getattr(db, name).getTopItemIter()]
                    for name in ("rcts", "vrcs", "ures", "vres", "uwes", "knas", "ksns")}
        # witness signatures are only B1's and B2's on the subjects' events, never W's on anything
        receipts["wigs-not-subjects"] = [k for k, _v in db.wigs.getTopItemIter() if k[0] not in (w.O, w.O2)]
        return out, receipts, {o: (db.kevers.get(o).sn if db.kevers.get(o) else None) for o in (w.O, w.O2)}
    finally:
        db.close()


# ---------------------------------------------------------------------------
# F9: run, start, status and stop through the real chain
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("how", ["profile", "explicit"])
def test_f9_run_publishes_ready_v3_then_stops_v3_at_duration_expiry(world, how):
    w = world
    address = by_profile(w) if how == "profile" else explicit(w)
    k = Kli(w, *run_argv(w, *address, duration="2"))
    first = json.loads(k.line(tick=w.tick))
    assert k.proc.poll() is None                           # the item is flushed while the node runs
    ready = check_item(first, w, k.proc.pid)
    code, rest, err = k.finish()
    assert code == 0 and err == "" and len(rest) == 1, (code, rest, err[-800:])
    final = rest[0]
    assert (final["meta"]["record_type"], final["meta"]["sequence"], final["meta"]["exit_code"]) == ("result", 1, 0)
    check_stopped(final, ready)
    layout(w)
    assert claim_files(w) == expected_claims(w) and len(expected_claims(w)) == 3      # no fourth claim
    assert sorted(c.kind for c in w.plan.claims) == ["cf", "db", "ks"]
    released(w)


def test_f9_run_with_a_thirty_second_duration_serves_its_oobi_and_ends_on_a_signal(world):
    w = world
    k = Kli(w, *run_argv(w, *by_profile(w), duration="30"))
    ready = check_item(json.loads(k.line(tick=w.tick)), w, k.proc.pid)
    status, head, body = request(w, "GET", f"/oobi/{w.W}/controller")
    assert status == 200 and b"keri-aid: " + w.W.lower().encode() in head.lower() and w.W.encode() in body
    k.proc.send_signal(signal.SIGINT)
    code, rest, err = k.finish()
    clean(err)
    assert code == 130 and len(rest) == 1
    check_failure(rest[0], "INTERRUPTED", "interrupted", 130)
    assert ready["generation"] not in json.dumps(rest[0]["error"])
    released(w)


@pytest.mark.parametrize("how", ["profile", "explicit"])
def test_f9_start_commits_ready_status_is_live_stop_is_targeted_then_absent(world, how):
    w = world
    address = by_profile(w) if how == "profile" else explicit(w)
    k = Kli(w, "node", "start", "--role", "watcher", *address, "--expected-aid", w.W, "--yes", "--output", "json")
    code, recs, err = k.finish()
    assert code == 0 and err == "" and len(recs) == 1, (code, recs, err[-800:])
    data = recs[0]["data"]
    pid = data["pid"]
    try:
        check_ready(data, w, pid)
        assert pid != k.proc.pid
        status, _head, body = request(w, "GET", f"/oobi/{w.W}/controller")
        assert status == 200 and w.W.encode() in body
        code, recs, err = kli(w, "node", "status", "--head-dir", w.head, "--output", "json")
        assert code == 0 and recs[0]["data"] == {"schema_version": "1", "kind": "keri.node.status", "state": "ready",
                                                 "pid": pid, "generation": data["generation"]}, recs
        code, recs, err = kli(w, "node", "stop", "--head-dir", w.head, "--yes", "--generation", "0" * 32,
                              "--output", "json")
        assert code != 0 and recs[0]["ok"] is False                 # another generation is never stopped
        assert _alive(pid)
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


# ---------------------------------------------------------------------------
# F1 live: C's real signed add, its exact wire, replay and restart
# (the complete add/cut matrix is tests/app/test_watch_service.py)
# ---------------------------------------------------------------------------

def parse_request(data):
    """(method, path, headers dict lowercased, body) of one captured request."""
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    method, path, _ = lines[0].decode().split(" ", 2)
    headers = {}
    for line in lines[1:]:
        k, _, v = line.decode().partition(":")
        headers[k.strip().lower()] = v.strip()
    return method, path, headers, body


def watch_key(w, oid=None):
    return f"watch:{w.C}:{w.W}:{oid or w.O}".encode()


def test_f1_live_add_is_204_with_its_exact_wire_replay_is_409_and_persists_across_a_restart(world):
    w = world
    node = Node(w)
    try:
        result, put = w.set(True)
        assert result.status == "confirmed" and result.enabled is True, result
        method, path, headers, body = parse_request(put)
        assert (method, path, headers["content-type"], headers["cesr-destination"]) == \
            ("PUT", "/", "application/cesr", w.W)
        assert "cesr-attachment" not in headers and int(headers["content-length"]) == len(body)
        ims = bytearray(body)                                     # the whole signed message is the body
        sigs = Parser(version=Vrsn_2_0).parseOneBare(ims=ims, framed=True, processive=False)
        add = sigs.serder
        assert not ims and add.ilk == "rpy" and add.ked["r"] == f"/watcher/{w.W}/add"
        assert add.ked["a"] == dict(cid=w.C, oid=w.O, oobi=w.label(w.O)) and add.ked["i"] == w.C
        assert add.said == result.said
        (cigar,) = sigs.cigars
        assert cigar.verfer.qb64 == w.C and cigar.verfer.verify(cigar.raw, add.raw)    # exactly one C signature
        assert raw(w, put)[0] == 409                              # the same signed bytes again
    finally:
        node.stop()
    rows, receipts, _ = w_rows(w)
    enabled = [k for k in rows if k.startswith(b"watch:")]
    assert enabled == [watch_key(w)]                              # exactly one remote enrollment row
    assert all(v == [] for v in receipts.values()), {k: len(v) for k, v in receipts.items()}
    node = Node(w)                                                # restart: the floor persists
    try:
        assert raw(w, put)[0] == 409
        again, _ = w.set(True)                                    # a fresh signed add is a new update
        assert again.status == "confirmed"
    finally:
        node.stop()


def test_f1_local_rows_alone_or_a_dropped_put_produce_no_remote_grant(world):
    w = world
    node = Node(w)
    try:
        # C's local end and list rows alone: nothing reaches W
        _ingest(w.chby.db, bytes(w.hab["C"].makeEndRole(eid=w.W, role=Roles.watcher)), local=True)
        status, _h, _b = request(w, "GET", "/watchers")
        assert status == 404
        # a dropped PUT: the connection closes before a full body
        put = _signed_add(w)
        assert raw(w, put[:len(put) - 7])[0] in (None, 400, 408)   # never 204: no partial body is accepted
    finally:
        node.stop()
    rows, _receipts, _ = w_rows(w)
    assert not any(k.startswith(b"watch:") for k in rows)


def _signed_add(w, *, signer="C", oid=None, data=None, route=None, stamp=None):
    """A raw PUT / carrying a signed /watcher/W/add, framed as the client frames it."""
    from hio.help import Hict
    oid = oid or w.O
    data = data if data is not None else dict(cid=w.C, oid=oid, oobi=w.label(oid))
    msg = bytes(w.hab[signer].reply(route=route or f"/watcher/{w.W}/add", data=data, stamp=stamp,
                                    version=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json))
    headers = Hict([("Content-Type", "application/cesr"), ("Content-Length", len(msg)),
                    ("CESR-DESTINATION", w.W)])
    return watchclient._requestBytes(w.http, "PUT", headers, msg)


# ---------------------------------------------------------------------------
# F4 live: C's real signed ksn query, W's signed /ksn/W reply, adjudicateRound
# ---------------------------------------------------------------------------

def verify_exchange(w, result, post):
    """Independently: the POST is C's signed ksn query about O for W; the
    reply is exactly one W-signed rpy, i=W, r=/ksn/W, a.i=O."""
    method, path, headers, body = parse_request(post)
    assert (method, path, headers["content-type"], headers["cesr-destination"]) == \
        ("POST", "/", "application/cesr", w.W)
    qry = _dom(body + headers["cesr-attachment"].encode())
    assert qry.serder.ilk == "qry" and qry.serder.ked["r"] == "ksn" and qry.serder.ked["q"]["src"] == w.W
    assert qry.serder.ked["q"]["i"] == w.O and qry.serder.said == result.query_said
    (qcig,) = qry.cigars
    assert qcig.verfer.qb64 == w.C and qcig.verfer.verify(qcig.raw, qry.serder.raw)
    frame = result.frame
    ims = bytearray(frame)
    rpy = Parser(version=Vrsn_2_0).parseOneBare(ims=ims, framed=True, processive=False)
    assert not ims and rpy.serder.ilk == "rpy"
    (cig,) = rpy.cigars                                           # exactly one W signature, nothing else
    assert cig.verfer.qb64 == w.W and cig.verfer.verify(cig.raw, rpy.serder.raw)
    ked = rpy.serder.ked
    assert ked["i"] == w.W and ked["r"] == f"/ksn/{w.W}" and ked["a"]["i"] == w.O
    assert watchclient.verifyStateReply(frame, watcher=w.W, watched=w.O) is not None
    return ked["a"]


F4 = {"consistent": (("D0", "D1"), "keyStateConsistent", 1),
      "update": (("D0", "D1", "D2"), "keyStateUpdate", 2),
      "lagging": (("D0",), "keyStateLagging", 0),
      "duplicitous": (("D0", "D1x"), "keyStateDuplicitous", 1)}


@pytest.mark.parametrize("case", sorted(F4))
def test_f4_live_signed_key_state_round_adjudicates_each_history(sandbox, case):
    served, kind, sn = F4[case]
    w = make_world(sandbox, served=served, c_at="D1")
    try:
        before = [bytes(m) for m in w.chby.db.clonePreIter(pre=w.O)]
        node = Node(w)
        try:
            result, put = w.set(True)
            assert result.status == "confirmed"
            observed, post = w.observed()
            state = verify_exchange(w, observed, post)
            assert int(state["s"], 16) == sn
            if case == "duplicitous":
                assert state["d"] == SerderKERI(raw=bytearray(_dom(w.events["D1x"]).serder.raw)).said
            out = w.adjudicate([observed], toad=1)                # consumes the issued result once
            assert out["kind"] == kind, out
        finally:
            node.stop()
        assert [bytes(m) for m in w.chby.db.clonePreIter(pre=w.O)] == before    # C's KEL unchanged
        _rows, receipts, sns = w_rows(w)
        assert all(v == [] for v in receipts.values())            # no receipts, no knas/ksns
        assert sns[w.O] == sn                                     # W's own copy is at the served tip
    finally:
        w.close()


def test_f5_live_w_alone_ahead_with_w2_missing_at_threshold_two_is_insufficient(sandbox):
    """F5 live: W and W2 are both selected by C (each confirmed an add); W
    answers from D2 while W2 is gone. One of two at toad=2 is insufficient,
    never an update; with neither answering the round is missing."""
    w = make_world(sandbox, served=("D0", "D1", "D2"), c_at="D1", w2=True)
    try:
        node, node2 = Node(w), Node(w, tag="W2")
        try:
            assert w.set(True)[0].status == "confirmed"
            assert w.set(True, tag="W2")[0].status == "confirmed"
        finally:
            node2.stop()
        try:
            w.observed()                                          # W has its evidence (that result is spent)
            (r1, _p1), (r2, _p2) = w.ask("W", "W2")
            assert r1.status == "observed" and r2.status == "unavailable"
            out = w.adjudicate([r1, r2], toad=2)
            assert out["kind"] == "insufficient" and out["responding"] == (w.W,), out
            assert out["missing"] == (w.roots["W2"].aid,)
        finally:
            node.stop()
        (r1, _p1), (r2, _p2) = w.ask("W", "W2")                   # neither answers: missing, no false cue
        assert {r1.status, r2.status} == {"unavailable"}
        assert w.adjudicate([r1, r2], toad=1)["kind"] == "missing"
    finally:
        w.close()


# ---------------------------------------------------------------------------
# F2 live: refusals over the wire against the CLI-run node
# (the complete matrix is tests/app/test_watch_service.py::test_e3_*)
# ---------------------------------------------------------------------------

def _signed_query(w, *, signer="C", oid=None, dest=None):
    """A raw POST / carrying a signed ksn query, framed as the client frames it."""
    from keri.app.httping import createCESRRequest
    msg = w.hab[signer].query(pre=oid or w.O, src=w.W, route="ksn", query={}, version=Vrsn_2_0, gvrsn=Vrsn_2_0,
                              kind=Kinds.json)
    capture = watchclient._Capture()
    createCESRRequest(bytearray(msg), capture, dest=dest or w.W)
    return watchclient._requestBytes(w.http, capture.kwa["method"], capture.kwa["headers"], capture.kwa["body"])


def test_f2_live_refusals_are_403_400_409_and_404_and_write_nothing(world):
    w = world
    node = Node(w)
    try:
        other = w.hab["X"].pre
        refusals = {
            "X signs as C": (_signed_add(w, signer="X"), 403),
            "swap W": (_signed_add(w, route=f"/watcher/{other}/add"), 403),
            "swap O": (_signed_add(w, data=dict(cid=w.C, oid=other, oobi=w.label(other))), 403),
            "swap OOBI": (_signed_add(w, data=dict(cid=w.C, oid=w.O, oobi=w.label(w.O2))), 403),
        }
        for name, (data, status) in refusals.items():
            assert raw(w, data)[0] == status, name
        appended = _signed_add(w)
        head, _, body = appended.partition(b"\r\n\r\n")
        extra = bytes(w.hab["C"].makeEndRole(eid=w.W, role=Roles.watcher))
        head = re.sub(rb"(?i)content-length: *\d+", b"Content-Length: %d" % (len(body) + len(extra)), head)
        assert raw(w, head + b"\r\n\r\n" + body + extra)[0] == 400          # a frame after the update
        assert raw(w, _signed_add(w)[:40] + b"\x00\r\n\r\n")[0] == 400      # broken framing
        for path in ("/watchers", "/watchers/" + w.C, "/ksn", "/watcher/" + w.W):
            assert request(w, "GET", path)[0] == 404, path                  # no list, no membership disclosure
        older = _signed_add(w)                                              # signed now, sent after a cut
        assert w.set(True)[0].status == "confirmed"
        assert w.set(False)[0].status == "confirmed"                        # the cut
        assert raw(w, older)[0] == 409                                      # stale authorized update
        assert raw(w, _signed_query(w))[0] == 403                           # no active add
        assert raw(w, _signed_query(w, oid=w.O2))[0] == 403                 # another subject, never added
    finally:
        node.stop()
    rows, receipts, _ = w_rows(w)
    assert all(v == [] for v in receipts.values()), {k: len(v) for k, v in receipts.items()}
    assert not any(k.startswith(b"watch:") and k != watch_key(w) for k in rows)
    layout(w)


# ---------------------------------------------------------------------------
# F3 live: a cut ends reads; O2 continues; a re-add needs a fresh round
# (cut windows during fetch and validation: tests/app/test_watch_evidence.py)
# ---------------------------------------------------------------------------

def test_f3_live_cut_then_reads_are_403_o2_continues_and_a_re_add_needs_a_new_round(world):
    w = world
    node = Node(w)
    try:
        assert w.set(True)[0].status == "confirmed"
        assert w.set(True, watched=w.O2)[0].status == "confirmed"
        before, _post = w.observed()
        assert w.adjudicate([before], toad=1)["kind"] == "keyStateConsistent"
        cut, put = w.set(False)
        assert cut.status == "confirmed" and cut.enabled is False
        _method, _path, _headers, body = parse_request(put)
        assert _dom(body).serder.ked["r"] == f"/watcher/{w.W}/cut"
        assert raw(w, _signed_query(w))[0] == 403                           # further reads refused
        denied, _ = w.ask()
        assert denied.status == "denied" and watchclient.consume(denied)    # C's client agrees, sends nothing
        o2, _post = w.observed(watched=w.O2)                                # independent O2 continues
        assert int(verify_exchange_for(w, o2, w.O2)["s"], 16) == 0
        assert watchclient.consume(o2)
    finally:
        node.stop()
    node = Node(w)                                                          # after restart: still refused
    try:
        assert raw(w, _signed_query(w))[0] == 403
        again = w.set(True)[0]
        assert again.status == "confirmed" and again.said != before.add_said
        fresh, _post = w.observed()                                         # a new round under the new add
        assert fresh.add_said == again.said
        assert w.adjudicate([fresh], toad=1)["kind"] == "keyStateConsistent"
    finally:
        node.stop()


def verify_exchange_for(w, result, oid):
    frame = result.frame
    ims = bytearray(frame)
    rpy = Parser(version=Vrsn_2_0).parseOneBare(ims=ims, framed=True, processive=False)
    (cig,) = rpy.cigars
    assert not ims and cig.verfer.qb64 == w.W and cig.verfer.verify(cig.raw, rpy.serder.raw)
    assert rpy.serder.ked["r"] == f"/ksn/{w.W}" and rpy.serder.ked["a"]["i"] == oid
    return rpy.serder.ked["a"]


# ---------------------------------------------------------------------------
# F6 live: W observes both D1 and D1x; the conflict latch is durable
# (crash windows around the evidence commit: tests/app/test_watch_evidence.py)
# ---------------------------------------------------------------------------

def test_f6_live_both_branches_latch_a_conflict_that_survives_restart_cut_and_re_add(sandbox):
    w = make_world(sandbox, served=dict(B1=("D0", "D1"), B2=("D0", "D1x")), c_at="D1")
    try:
        node = Node(w)
        try:
            assert w.set(True)[0].status == "confirmed"
            deadline = time.monotonic() + 45
            while not all(h.requests for h in w.histories):
                assert time.monotonic() < deadline
                w.spin(0.05)
            while True:
                w.spin(0.25)
                result, post = w.ask()
                if result.status == "conflict":
                    break
                assert result.status in ("unavailable", "missing"), result.status
                assert watchclient.consume(result)
                assert time.monotonic() < deadline, "W never latched the conflict"
            assert result.frame in (None, b"")                              # 409: no KSN
            assert raw(w, _signed_query(w))[0] == 409
            assert w.adjudicate([result], toad=1)["kind"] == "missing"     # no vote from a refusal
        finally:
            node.stop()
        node = Node(w)
        try:
            assert raw(w, _signed_query(w))[0] == 409                       # durable after restart
            assert w.set(False)[0].status == "confirmed"
            assert w.set(True)[0].status == "confirmed"
            w.spin(1.0)
            assert raw(w, _signed_query(w))[0] == 409                       # and after cut and re-add
        finally:
            node.stop()
        _rows, receipts, sns = w_rows(w)
        assert all(v == [] for v in receipts.values()), {k: len(v) for k, v in receipts.items()}
        assert sns[w.O] == 0                                                # neither branch promoted
    finally:
        w.close()


# ---------------------------------------------------------------------------
# F8 live: no witness, mailbox, query or OOBI-resolution surface
# ---------------------------------------------------------------------------

def test_f8_live_w_is_never_a_witness_mailbox_or_query_endpoint(world):
    w = world
    node = Node(w)
    try:
        for method in ("GET", "POST", "PUT"):
            for path in ("/receipts", "/query", "/ext/oobi", "/mbx", "/end/role/add", "/oobi"):
                assert request(w, method, path)[0] in (404, 405), (method, path)
        assert request(w, "GET", f"/query?typ=kel&pre={w.O}")[0] in (400, 404)    # a query string is refused
        status, _head, body = request(w, "GET", f"/oobi/{w.O}/witness/{w.W}")
        assert status == 404 and w.O.encode() not in body                  # W serves only its own OOBI
        # O's D1 sent to W as if W were its witness: refused, never receipted
        from keri.app.httping import createCESRRequest
        capture = watchclient._Capture()
        createCESRRequest(bytearray(w.events["D1"]), capture, dest=w.W)
        put = watchclient._requestBytes(w.http, "POST", capture.kwa["headers"], capture.kwa["body"])
        assert raw(w, put)[0] in (400, 403)
    finally:
        node.stop()
    _rows, receipts, sns = w_rows(w)
    assert all(v == [] for v in receipts.values()), {k: len(v) for k, v in receipts.items()}
    assert sns[w.O] == 0                                                    # D1 never processed
    layout(w)                                                               # no reg, mbx or other store


# ---------------------------------------------------------------------------
# F9 negatives: refused before any ready, nothing written
# ---------------------------------------------------------------------------

def _data_files(w):
    return [os.path.join(w.head, "keri", *rel, "data.mdb") for rel in (("ks", BASE, NAME), ("db", BASE, NAME))]


def _refused(w, argv, code, *, passcode=PASSCODE, lock=True):
    """An exact CLI refusal with no store written: each data file is 0400
    for the run (a readonly open still works, a write cannot happen) and its
    bytes are compared. The in-process services tests (tests/cli/services/
    test_node_watcher.py) prove the stage precedes any writable reopen."""
    before = hashes(w)
    files = _data_files(w) if lock else []
    for f in files:
        os.chmod(f, 0o400)
    try:
        status, rest, err = Kli(w, *argv, passcode=passcode).finish(90.0)
    finally:
        for f in files:
            os.chmod(f, 0o600)
    clean(err)
    assert status != 0 and rest and rest[-1]["ok"] is False, (status, rest, err[-800:])
    assert rest[-1]["error"]["code"] == code, rest[-1]["error"]
    assert not any(r.get("data") and r["data"].get("kind") == "keri.node.ready" for r in rest)
    assert hashes(w) == before
    released(w)
    return rest[-1]


def _profile(w, **change):
    doc = {"schema_version": "3", "kind": "keri.node.profile", "role": "watcher", "head_dir": w.head, "name": NAME,
           "base": BASE, "alias": ALIAS, "http_port": w.http, "tcp_port": None}
    doc.update(change)
    return doc


def test_f9_wrong_schema_role_and_tcp_are_usage_failures_before_any_claim(world):
    w = world
    v2 = w.write_profile(_profile(w, schema_version="2"), os.path.join(w.parent, "v2.json"))
    _refused(w, run_argv(w, "--node", v2, duration="1"), "INVALID_ARGUMENT")              # v2 for watcher
    mbx = w.write_profile(_profile(w, role="mailbox"), os.path.join(w.parent, "mbx.json"))
    _refused(w, run_argv(w, "--node", mbx, duration="1"), "INVALID_ARGUMENT")             # role flip in the profile
    _refused(w, run_argv(w, *by_profile(w), duration="1", role="mailbox"), "INVALID_ARGUMENT")
    _refused(w, run_argv(w, *by_profile(w), duration="1", role=False), "INVALID_ARGUMENT")  # v3 without --role
    tcp = w.write_profile(_profile(w, tcp_port=_free_port()), os.path.join(w.parent, "tcp.json"))
    _refused(w, run_argv(w, "--node", tcp, duration="1"), "INVALID_ARGUMENT")             # watcher with TCP
    _refused(w, run_argv(w, *explicit(w)[:-1], "--tcp", str(_free_port()), duration="1"), "INVALID_ARGUMENT")
    assert claim_files(w) == []                                   # nothing reached the installation locks


def test_f9_wrong_aid_fails_closed_and_a_wrong_passcode_writes_nothing(world):
    w = world
    other = w.hab["X"].pre
    _refused(w, run_argv(w, *by_profile(w), duration="1", expected=other), "INVALID_STATE")
    # the passcode is checked by the authenticated Habery, after the writable reopen: not an admission fault
    _refused(w, run_argv(w, *by_profile(w), duration="1"), "KEYSTORE_AUTH_FAILED", passcode=WRONG, lock=False)


def test_f9_a_root_copied_to_a_new_inode_and_a_witness_or_mailbox_run_are_refused(world):
    w = world
    # a witness plan needs reg (absent here) and refuses a w1 binding; a mailbox needs mbx and m1policy.
    for argv in (["node", "run", *explicit(w)[:-1], "--tcp", str(_free_port())],
                 ["node", "run", "--role", "mailbox", *explicit(w)]):
        status, rest, err = kli(w, *argv, "--expected-aid", w.W, "--yes", "--duration", "1", "--output", "ndjson",
                                passcode=PASSCODE)
        clean(err)
        assert status != 0 and rest[-1]["ok"] is False, argv
        assert not any(r.get("data") and r["data"].get("kind") == "keri.node.ready" for r in rest)
        released(w)
    layout(w)                                                     # no reg or mbx was created
    moved = w.head + ".old"
    os.rename(w.head, moved)
    shutil.copytree(moved, w.head, symlinks=True)               # same path, new inode
    os.chmod(w.head, 0o700)
    assert os.stat(w.head).st_ino != os.stat(moved).st_ino
    _refused(w, run_argv(w, *by_profile(w), duration="1"), "INVALID_STATE")


def test_f9_a_second_run_on_a_live_root_is_refused_and_no_fourth_claim_appears(world):
    w = world
    node = Node(w)
    try:
        status, rest, err = kli(w, *run_argv(w, *explicit(w), duration="1"), passcode=PASSCODE)
        clean(err)
        assert status != 0 and rest[-1]["ok"] is False
        assert not any(r.get("data") and r["data"].get("kind") == "keri.node.ready" for r in rest)
        assert _alive(node.k.proc.pid)
        assert claim_files(w) == expected_claims(w)
    finally:
        node.stop()


# ---------------------------------------------------------------------------
# P8-W joined gate: subject rotation over the real kli chain. kli has no
# rotation opt-in (tests/cli/test_node_watcher_rotation.py proves its options,
# outputs and messages are the parent's), so through kli a version 1 root keeps
# the W1 pause on a rotation and a root converted offline to version 2 is
# refused before any claim, write or request. The live V0-V11 engine vectors
# under the library opt-in are tests/app/test_watch_round.py::test_j_*.
# ---------------------------------------------------------------------------

def _witnessed_rotation(w):
    """O's rotation at sn 1 after D0 (same witnesses, threshold two), signed
    by O's committed next key and receipted by B1 and B2. O's own Hab rotates
    in the remotes' store only; W and C never see that store."""
    o = w.hab["O"]
    dom = _dom(bytes(o.rotate()))
    serder = dom.serder
    wigers = [w.hab[b].sign(ser=serder.raw, indexed=True, indices=[o.kever.wits.index(w.hab[b].pre)])[0]
              for b in ("B1", "B2")]
    return serder, bytes(eventing.messagize(serder, sigers=dom.sigers, wigers=wigers))


def _binding_row(w):
    db = read_w(w)
    try:
        with db.env.begin() as txn:
            return bytes(txn.get(watchserving.BindingKey, db=db.env.open_db(watchserving.PolicyDb, txn=txn,
                                                                             create=False)))
    finally:
        db.close()


def test_j_live_a_version_1_root_under_kli_pauses_on_a_rotation_and_stays_version_1(sandbox):
    w = make_world(sandbox, served=("D0",), c_at="D0")
    try:
        r1, msg = _witnessed_rotation(w)
        assert r1.ilk == "rot" and r1.sn == 1
        for h in w.histories:
            _ingest(h.hby.db, msg)
            assert h.hby.db.kevers[w.O].sn == 1                     # both real witnesses hold R1
        binding = _binding_row(w)
        assert json.loads(binding)["v"] == 1
        before = [bytes(m) for m in w.chby.db.clonePreIter(pre=w.O)]
        node = Node(w)
        try:
            assert w.set(True)[0].status == "confirmed"
            assert w.set(True, watched=w.O2)[0].status == "confirmed"
            observed, post = w.observed(watched=w.O2)              # O2 keeps being served
            verify_exchange_for(w, observed, w.O2)
            assert watchclient.consume(observed)
            result, request = w.ask()
            assert request is not None and result.status == "unavailable" and result.frame == b""
            assert w.adjudicate([result])["kind"] == "missing"
        finally:
            node.stop()
        assert [bytes(m) for m in w.chby.db.clonePreIter(pre=w.O)] == before    # C's KEL unchanged
        rows, receipts, sns = w_rows(w)
        assert sns[w.O] == 0 and all(v == [] for v in receipts.values())
        assert not [k for k in rows if k.startswith((b"hold:", b"conflict:", b"pending:"))]
        assert _binding_row(w) == binding                         # never migrated by a run
    finally:
        w.close()


def test_j_live_kli_refuses_a_root_converted_offline_to_version_2_before_any_request(world):
    w = world
    b3 = w.rhby.makeHab(name="b3", transferable=False)
    port = _free_port()
    db = Baser(name=NAME, base=BASE, headDirPath=w.head, temp=False, reopen=False)
    db.reopen(exact="existing")
    try:
        _ingest(db, b3.msgOwnInception(framed=True))
        _ingest(db, b3.makeLocScheme(url=f"http://127.0.0.1:{port}/"))
        prior = watchserving.readWatcherPolicy(db)
        watchrotation.prepareRotation(db=db, priorBinding=prior, budget=10000,
                                      subjects={s.oid: ([dict(aid=b3.pre, port=port)] if s.oid == w.O else [])
                                                for s in prior.subjects})
    finally:
        db.close()
    binding = _binding_row(w)
    assert json.loads(binding)["v"] == 2
    _refused(w, run_argv(w, *by_profile(w), duration="1"), "INVALID_STATE")
    _refused(w, run_argv(w, *explicit(w), duration="1"), "INVALID_STATE")
    status, rest, err = kli(w, "node", "start", "--role", "watcher", *by_profile(w), "--expected-aid", w.W,
                            "--yes", "--output", "json", passcode=PASSCODE)
    clean(err)
    assert status != 0 and rest and rest[-1]["ok"] is False and rest[-1]["error"]["code"] == "INVALID_STATE"
    run = os.path.join(w.head, "run")
    assert set(os.listdir(run)) <= {"node.lock", "node.log"}      # as for any start (test_f9 above)
    if os.path.exists(os.path.join(run, "node.log")):
        with open(os.path.join(run, "node.log"), "rb") as f:
            assert PASSCODE.encode() not in f.read()
    assert bindable(w.http)
    assert all(h.requests == 0 for h in w.histories)
    assert _binding_row(w) == binding                             # no downgrade, no migration


# ---------------------------------------------------------------------------
# docs/kli-node-watcher.md, checked mechanically against the code
# ---------------------------------------------------------------------------

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GUIDE = os.path.join(ROOT, "docs", "kli-node-watcher.md")
SAMPLE_AID = "B" + "A" * 43


def _guide():
    with open(GUIDE, encoding="utf-8") as f:
        return f.read()


def _blocks(text, lang):
    return re.findall(rf"```{lang}\n(.*?)```", text, flags=re.S)


def _table(text, header):
    """The rows of the markdown table whose header row starts with header."""
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith(f"| {header} |"))
    rows = []
    for line in lines[start + 2:]:
        if not line.startswith("|"):
            break
        rows.append([c.strip() for c in line.strip("|").split("|")])
    return rows


def _paragraph(text, opening):
    (para,) = [p for p in text.split("\n\n") if p.startswith(opening)]
    return " ".join(para.split())


def test_doc_examples_validate_against_the_packaged_v3_schemas():
    text = _guide()
    profile, ready = [json.loads(b.replace("<W>", SAMPLE_AID)) for b in _blocks(text, "json")]
    V3["profile"].validate(profile)
    V3["ready"].validate(ready)
    assert profile["role"] == ready["role"] == "watcher" and profile["tcp_port"] is None
    assert ready["ports"] == {"http": profile["http_port"], "tcp": None}
    assert ready["oobis"] == [f"http://127.0.0.1:{profile['http_port']}/oobi/{SAMPLE_AID}/controller"]
    V3["stopped"].validate({"schema_version": "3", "kind": "keri.node.stopped", "role": "watcher",
                            "generation": ready["generation"], "aid": SAMPLE_AID, "reason": "duration-expired"})
    assert "(schema version 3, reason `duration-expired`)" in " ".join(text.split())


def test_doc_store_table_is_the_watcher_plan():
    text = _guide()
    rows = _table(text, "Store")
    paths = {row[1].strip("`") for row in rows}
    address = NodeAddress(head_dir="/R", name="nm", base="bs", alias="al", http_port=5641, tcp_port=None)
    planned = {os.path.relpath(c.path, "/R").replace("/bs/", "/<base>/").replace("/nm", "/<name>")
               for c in make_plan(address, role="watcher").claims}
    assert paths == planned == {"keri/ks/<base>/<name>", "keri/db/<base>/<name>", "keri/cf/<base>/<name>.json"}
    assert "exactly three" in text and "Configuration, exactly `{}`" in text


def test_doc_binding_fields_and_limits_are_the_library_constants():
    from keri.app import watchevidence as we
    text = " ".join(_guide().split())
    fields = re.search(r"The binding has exactly the fields (.*?): it names", text).group(1)
    assert tuple(re.findall(r"`([a-z_]+)`", fields)) == watchserving._BindingKeys
    assert f"up to {watchserving.MaxSubjects} subjects" in text and f"up to {watchserving.MaxWitnesses} witnesses" in text
    ws_, cl = watchserving.WatchService, watchclient
    expected = {
        "Subjects per binding": f"{watchserving.MaxSubjects}",
        "Witnesses per subject": f"{watchserving.MaxWitnesses}",
        "Request body": f"{ws_.BodyMax // 1024} KiB",
        "Signed `dt` freshness": f"within {ws_.Skew // 1_000_000} s of UTC",
        "Requests per scheduler tick": f"{ws_.RequestsPerTick}",
        "Pending state replies": f"{ws_.RepliesMax}, one per subject, each signed within {ws_.ReplyTime:g} s",
        "Active witness rounds": f"{we.RoundsMax}, each client {we.ClientTime:g} s, each round {we.RoundTime:g} s",
        "Retry after a failed round": f"{we.Backoff:g} s; a completed round is renewed after {we.Renew:g} s",
        "Usable age of a round's result": f"{we.FreshAge:g} s",
        "Events per subject, including inception": f"{we.HistoryMax}",
        "Bytes per event frame": f"{we.FrameMax // 1024} KiB",
        "Body bytes per witness response": f"{we.SourceMax // 1024} KiB",
        "Policy storage": (f"{watchserving.Quota // (1024 * 1024)} MiB, {watchserving.Reserve // 1024} KiB of it "
                           f"kept for cuts and conflict latches"),
        "Client: tuples per controller database": f"{cl.MaxTuples}",
        "Client: watchers per subject": f"{cl.MaxWatchers}",
        "Client: exchange time, reply size": f"{cl.RoundTime:g} s, {cl.ReplyMax // 1024} KiB",
    }
    assert dict(_table(_guide(), "Limit")) == expected
    assert f"more than {ws_.RequestsPerTick} requests in one scheduler tick answer 429" in text


def test_doc_passcode_is_read_after_the_writable_reopen_as_the_runtime_orders_it():
    """W-106: the guide says the passcode is read only after the stores are
    reopened for writing; node_runtime's work() calls open_writable() before
    the driver's prepare(), the only consumer of the passcode capability,
    and admission's readonly checks come first."""
    import ast
    import inspect
    from keri.cli.services import node_runtime, node_watcher
    para = _paragraph(_guide(), "The keystore passcode is checked later")
    assert para == ("The keystore passcode is checked later: the stores are reopened for writing first, and the "
                    "passcode is read when the keystore is unlocked to build the node. A wrong passcode ends the "
                    "start with `KEYSTORE_AUTH_FAILED` and writes nothing to the stores.")
    readonly = _paragraph(_guide(), "Every start checks, while every store is still read-only")
    assert "`INVALID_STATE` before any store is reopened for writing" in readonly
    work = ast.parse(inspect.getsource(node_runtime._Node.work).lstrip())
    calls = [n for n in ast.walk(work) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)]
    order = sorted((n.lineno, n.func.attr) for n in calls
                   if n.func.attr in ("check_binding", "open_writable", "prepare"))
    assert [a for _l, a in order] == ["check_binding", "open_writable", "prepare"]
    (prep,) = [n for n in calls if n.func.attr == "prepare"]
    assert any(k.arg == "passcode" for k in prep.keywords)
    assert "passcode()" in inspect.getsource(node_watcher.prepare)
    from keri.cli.common import errors
    for code in ("KEYSTORE_AUTH_FAILED", "INVALID_STATE", "INVALID_ARGUMENT"):
        assert code in errors._MESSAGES and f"`{code}`" in _guide()


def test_doc_commands_names_and_verdicts_exist():
    text = _guide()
    flags = set()
    # P8-P Wave 3 (W-129): the offline custody leaves join run and start as the documented commands
    for name in ("run", "start", "init", "provision", os.path.join("client", "provision")):
        with open(os.path.join(ROOT, "src", "keri", "cli", "commands", "node", f"{name}.spec.json")) as f:
            for param in json.load(f)["parameters"]:
                flags.update(param["flags"])
    used = set(re.findall(r"(?<![\w-])(--[a-z][a-z-]+)", text))
    assert used <= flags | {"--passcode-fd", "--output", "--generation"}, used - flags
    assert {"--node", "--head-dir", "--name", "--base", "--alias", "--http", "--no-tcp", "--role",
            "--expected-aid", "--yes", "--duration"} <= used
    custody, sh = _blocks(text, "sh")                       # W-129: the provisioning block comes first
    assert sh.split()[:4] == ["kli", "node", "run", "--role"] and "--passcode-fd 3 3<passcode.txt" in sh
    steps = [line.split()[:3] for line in custody.splitlines() if line.startswith("kli ")]
    assert steps == [["kli", "node", "init"], ["kli", "node", "provision"]]
    flat = " ".join(custody.replace("\\\n", " ").split())
    assert flat.count("--role watcher") == 2 and "--no-tcp" in flat and "--expected-aid <W>" in flat
    assert "--enrollment-fd 4 4>enroll.json" in flat and "--manifest-fd 4 4<manifest.json" in flat
    assert flat.count("--yes --passcode-fd 3 3<passcode.txt") == 2
    for module, name in ((watchserving, "provisionWatcher"), (watchclient, "provisionClient"),
                         (watchclient, "setWatch"), (watchclient, "requestState"),
                         (watchclient, "verifyStateReply")):
        assert callable(getattr(module, name)) and name in text
    assert callable(watching.Adjudicator.adjudicateRound) and "adjudicateRound(watched=O" in text
    import inspect
    src = inspect.getsource(watching.Adjudicator.adjudicateRound)
    verdicts = {"keyStateConsistent", "keyStateUpdate", "keyStateLagging", "keyStateDuplicitous", "insufficient",
                "missing"}
    assert all(f'"{v}"' in src for v in verdicts)
    listed = set(re.findall(r"`(keyState\w+|insufficient|missing)`", " ".join(text.split())))
    assert listed == verdicts
    assert f"/watcher/<W>/add" in text and "/ksn/<W>" in text and "`GET /query?typ=kel&pre=<O>`" in text
    assert "".join(watchserving.PolicyDb.decode()) in text and watchclient.ClientDb.decode() in text


def test_doc_status_codes_are_the_service_codes():
    """Every HTTP status the guide names is one the service returns."""
    import inspect
    text = " ".join(_guide().split())
    src = inspect.getsource(watchserving)
    named = {int(c) for c in re.findall(r"\b(204|200|400|403|404|405|409|429|503)\b", text)}
    assert named == {200, 204, 400, 403, 404, 405, 409, 429, 503}
    for code in named - {200, 204}:
        assert f"_Refusal({code})" in src or f"_error({code})" in src or f'"{code} ' in src, code
