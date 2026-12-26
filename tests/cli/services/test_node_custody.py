# -*- encoding: utf-8 -*-
"""
tests.cli.services.test_node_custody module

W-127 · P8-P Wave 1 (keripy-wt-arch@6b7dd218 work-packets/P8-P-offline-custody.md):
the durable pending fence R/run/.custody-v1 (§B "Pending marker protocol"),
the frozen CustodyRequest and the offline custody session. Real files below a
private sandbox with a trusted ancestor chain; HOME and TMPDIR must be scratch.
"""
import contextlib
import json
import os
import stat

import pytest

from keri.cli.services import node_custody as ncu
from tests.cli.services.test_node_coordination import _make_box, _rmtree  # noqa: F401  (scratch guard)

AID = "B" + "A" * 43
NONCE = "0123456789abcdef0123456789abcdef"
STATE = ("invalid_state", "INVALID_STATE")


@pytest.fixture
def box():
    b = _make_box()
    try:
        yield b
    finally:
        _rmtree(b.base)


def run_fd(box):
    return os.open(box.run, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)


def record(box, **over):
    st = os.stat(box.head)
    rec = dict(v=1, phase="awaiting", operation="init", role="witness", nonce=NONCE, root=box.head,
               root_dev=st.st_dev, root_ino=st.st_ino, name="witness", base="", alias="east", aid=AID,
               http=5631, tcp=5632)
    rec.update(over)
    return rec


def canonical(rec):
    return (json.dumps(rec, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


def put(box, data, name=".custody-v1", mode=0o600):
    path = os.path.join(box.run, name)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
    os.write(fd, data)
    os.close(fd)
    os.chmod(path, mode)
    return path


# ---------------------------------------------------------------------------
# presence blocks everything, whatever the content
# ---------------------------------------------------------------------------

def test_absent_fence_is_not_fenced(box):
    fd = run_fd(box)
    try:
        assert ncu.fenced(fd) is False
    finally:
        os.close(fd)


@pytest.mark.parametrize("name", [".custody-v1", ".custody-v1.tmp"])
@pytest.mark.parametrize("kind", ["empty", "garbage", "valid", "dir", "symlink", "fifo"])
def test_any_presence_of_either_name_is_fenced(box, name, kind):
    path = os.path.join(box.run, name)
    if kind == "empty":
        put(box, b"", name)
    elif kind == "garbage":
        put(box, b"\x00not json", name)
    elif kind == "valid":
        put(box, canonical(record(box)), name)
    elif kind == "dir":
        os.mkdir(path, 0o700)
    elif kind == "symlink":
        os.symlink("/nonexistent", path)
    else:
        os.mkfifo(path, 0o600)
    fd = run_fd(box)
    try:
        assert ncu.fenced(fd) is True
    finally:
        os.close(fd)


def test_an_unreadable_run_directory_fails_closed(box):
    fd = run_fd(box)
    os.close(fd)
    with pytest.raises(OSError):
        os.fstat(fd)
    assert ncu.fenced(fd) is True                   # a stat failure other than ENOENT never admits


# ---------------------------------------------------------------------------
# the strict canonical record
# ---------------------------------------------------------------------------

def test_a_canonical_awaiting_record_reads_back_exactly(box):
    rec = record(box)
    put(box, canonical(rec))
    fd = run_fd(box)
    try:
        key, got, raw = ncu.read_marker(fd)
    finally:
        os.close(fd)
    assert got == rec and raw == canonical(rec)
    st = os.stat(os.path.join(box.run, ".custody-v1"))
    assert key == (st.st_dev, st.st_ino)


@pytest.mark.parametrize("mutate", [
    lambda r, b: canonical(r)[:-1],                                       # no final LF
    lambda r, b: canonical(r) + b"\n",                                    # two LFs
    lambda r, b: json.dumps(r, sort_keys=True).encode() + b"\n",          # spaced separators
    lambda r, b: json.dumps(r, separators=(",", ":")).encode() + b"\n",   # unsorted keys
    lambda r, b: b"\xef\xbb\xbf" + canonical(r),                          # BOM
    lambda r, b: canonical(r).replace(b'{"aid"', b'{"aid":"x","aid"', 1),  # duplicate key
    lambda r, b: canonical({**r, "extra": 1}),
    lambda r, b: canonical({k: v for k, v in r.items() if k != "tcp"}),
    lambda r, b: canonical({**r, "v": True}),
    lambda r, b: canonical({**r, "v": 2}),
    lambda r, b: canonical({**r, "http": True}),
    lambda r, b: canonical({**r, "root_dev": -1}),
    lambda r, b: canonical({**r, "root_ino": 1.0}),
    lambda r, b: canonical({**r, "nonce": NONCE.upper()}),
    lambda r, b: canonical({**r, "nonce": NONCE[:-1]}),
    lambda r, b: canonical({**r, "phase": "done"}),
    lambda r, b: canonical({**r, "aid": None}),                           # null aid outside creating
    lambda r, b: canonical({**r, "aid": AID[:-1]}),
    lambda r, b: canonical({**r, "role": "client"}),                      # init is never a client
    lambda r, b: canonical({**r, "operation": "provision"}),              # awaiting is only init
    lambda r, b: canonical({**r, "role": "mailbox"}),                     # tcp only for a witness
    lambda r, b: canonical({**r, "http": 0}),
    lambda r, b: canonical({**r, "http": 5632}),                          # http equals tcp
    lambda r, b: canonical({**r, "name": "a/b"}),
    lambda r, b: canonical({**r, "root": "relative"}),
    lambda r, b: canonical({**r, "phase": "applying", "operation": "mailbox-deny", "role": "mailbox",
                            "tcp": None}),                               # maintenance carries no ports
    lambda r, b: b"x" * 32769,
])
def test_every_noncanonical_or_inconsistent_record_is_refused(box, mutate):
    put(box, mutate(record(box), box))
    fd = run_fd(box)
    try:
        with pytest.raises(ncu.FenceError) as info:
            ncu.read_marker(fd)
    finally:
        os.close(fd)
    assert info.value.pair == STATE
    assert str(info.value) == "INVALID_STATE"


@pytest.mark.parametrize("over", [
    dict(phase="creating", aid=None),
    dict(phase="awaiting"),
    dict(phase="applying", operation="provision"),
    dict(phase="applying", operation="provision", role="mailbox", tcp=None),
    dict(phase="applying", operation="provision", role="watcher", tcp=None),
    dict(phase="applying", operation="client-provision", role="client", http=None, tcp=None),
    dict(phase="applying", operation="mailbox-revise", role="mailbox", http=None, tcp=None),
    dict(phase="applying", operation="mailbox-deny", role="mailbox", http=None, tcp=None),
    dict(phase="awaiting", role="watcher", tcp=None, base="b-1"),
])
def test_each_permitted_record_shape_validates(box, over):
    put(box, canonical(record(box, **over)))
    fd = run_fd(box)
    try:
        assert ncu.read_marker(fd)[1] == record(box, **over)
    finally:
        os.close(fd)


@pytest.mark.parametrize("bad", ["mode", "link", "symlink"])
def test_an_unsafe_marker_file_is_refused(box, bad):
    path = put(box, canonical(record(box)))
    if bad == "mode":
        os.chmod(path, 0o640)
    elif bad == "link":
        os.link(path, os.path.join(box.run, "alias"))
    else:
        os.unlink(path)
        os.symlink(os.path.join(box.base, "elsewhere"), path)
    fd = run_fd(box)
    try:
        with pytest.raises(ncu.FenceError) as info:
            ncu.read_marker(fd)
    finally:
        os.close(fd)
    assert info.value.pair == STATE


# ---------------------------------------------------------------------------
# publication: exclusive create, staged replace, verified unlink
# ---------------------------------------------------------------------------

def test_publish_creating_is_exclusive_private_and_canonical(box):
    rec = record(box, phase="creating", aid=None)
    fd = run_fd(box)
    try:
        key = ncu.publish_pending(fd, rec)
        with pytest.raises(ncu.FenceError):
            ncu.publish_pending(fd, rec)          # a competing creator loses
    finally:
        os.close(fd)
    path = os.path.join(box.run, ".custody-v1")
    st = os.lstat(path)
    assert (st.st_dev, st.st_ino) == key
    assert stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1
    with open(path, "rb") as f:
        assert f.read() == canonical(rec)


def test_publish_refuses_an_invalid_record_before_any_write(box):
    fd = run_fd(box)
    try:
        with pytest.raises(ncu.FenceError):
            ncu.publish_pending(fd, record(box, phase="creating"))   # creating must carry a null aid
    finally:
        os.close(fd)
    assert os.listdir(box.run) == []


def test_replace_moves_creating_to_awaiting_with_the_same_nonce(box):
    fd = run_fd(box)
    try:
        prior = ncu.publish_pending(fd, record(box, phase="creating", aid=None))
        key = ncu.replace_pending(fd, prior, record(box, phase="creating", aid=None), record(box))
        assert ncu.read_marker(fd)[0] == key and key != prior
        assert ncu.read_marker(fd)[1] == record(box)
    finally:
        os.close(fd)
    assert sorted(os.listdir(box.run)) == [".custody-v1"]


@pytest.mark.parametrize("change", ["nonce", "root_ino", "operation_skip"])
def test_replace_refuses_a_transition_the_table_does_not_permit(box, change):
    fd = run_fd(box)
    try:
        prior_rec = record(box, phase="creating", aid=None)
        prior = ncu.publish_pending(fd, prior_rec)
        if change == "nonce":
            nxt = record(box, nonce="f" * 32)
        elif change == "root_ino":
            nxt = record(box, root_ino=record(box)["root_ino"] + 1)
        else:
            nxt = record(box, phase="applying", operation="provision")
        with pytest.raises(ncu.FenceError):
            ncu.replace_pending(fd, prior, prior_rec, nxt)
        assert ncu.read_marker(fd)[1] == prior_rec                  # untouched
    finally:
        os.close(fd)
    assert sorted(os.listdir(box.run)) == [".custody-v1"]


def test_replace_refuses_when_the_prior_marker_changed(box):
    fd = run_fd(box)
    try:
        prior_rec = record(box, phase="creating", aid=None)
        prior = ncu.publish_pending(fd, prior_rec)
        os.unlink(os.path.join(box.run, ".custody-v1"))
        put(box, canonical(prior_rec))                             # same bytes, another inode
        with pytest.raises(ncu.FenceError):
            ncu.replace_pending(fd, prior, prior_rec, record(box))
    finally:
        os.close(fd)
    assert sorted(os.listdir(box.run)) == [".custody-v1"]


def test_awaiting_to_applying_provision_keeps_nonce_and_ports(box):
    fd = run_fd(box)
    try:
        prior = ncu.publish_pending(fd, record(box, phase="creating", aid=None))
        prior = ncu.replace_pending(fd, prior, record(box, phase="creating", aid=None), record(box))
        applying = record(box, phase="applying", operation="provision")
        key = ncu.replace_pending(fd, prior, record(box), applying)
        with pytest.raises(ncu.FenceError):                       # ports must be retained
            ncu.replace_pending(fd, key, applying, record(box, phase="applying", operation="provision",
                                                          http=6000))
        ncu.finish_pending(fd, key, applying)
    finally:
        os.close(fd)
    assert os.listdir(box.run) == []


def test_finish_unlinks_only_the_verified_applying_record(box):
    fd = run_fd(box)
    try:
        prior = ncu.publish_pending(fd, record(box, phase="creating", aid=None))
        with pytest.raises(ncu.FenceError):                       # creating is never finished
            ncu.finish_pending(fd, prior, record(box, phase="creating", aid=None))
    finally:
        os.close(fd)
    assert os.listdir(box.run) == [".custody-v1"]


def test_an_existing_staging_name_blocks_replacement(box):
    fd = run_fd(box)
    try:
        prior = ncu.publish_pending(fd, record(box, phase="creating", aid=None))
        put(box, b"", ".custody-v1.tmp")
        with pytest.raises(ncu.FenceError):
            ncu.replace_pending(fd, prior, record(box, phase="creating", aid=None), record(box))
    finally:
        os.close(fd)
    assert sorted(os.listdir(box.run)) == [".custody-v1", ".custody-v1.tmp"]   # never removed


def test_fence_errors_never_carry_paths_or_values(box):
    put(box, canonical(record(box, alias="zzSecretAlias")).replace(b"zzSecretAlias", b"zz/Secret"))
    fd = run_fd(box)
    try:
        with pytest.raises(ncu.FenceError) as info:
            ncu.read_marker(fd)
    finally:
        os.close(fd)
    assert "Secret" not in repr(info.value) and box.base not in repr(info.value)


# ===========================================================================
# The offline custody session on real scratch stores (F2 core path)
# ===========================================================================

import time
from types import SimpleNamespace

from keri.app.keeping import Keeper
from keri.cli.common.runtime import installation_lock_root
from keri.cli.services.types import Cancellation, ExecutionBudget
from tests.cli.services.test_node_admission import sandbox  # noqa: F401,E402  (fixture)

PASS = "Abcdefghijklmnop12345"          # 21 base64url characters (test-only)
WRONG = "Zbcdefghijklmnop12345"


def budget(seconds=60.0):
    start = time.monotonic()
    return ExecutionBudget(started=start, deadline=start + seconds, cancel=Cancellation())


class Once:
    def __init__(self, value=PASS):
        self.value, self.calls = value, 0

    def __call__(self):
        self.calls += 1
        if self.calls != 1:
            raise RuntimeError("consumed")
        return self.value


class Sink:
    def __init__(self, fail=False):
        self.data, self.fail = [], fail

    def __call__(self, document):
        if self.fail:
            raise OSError("short write")
        self.data.append(bytes(document))


def head(sandbox, label="R"):
    path = os.path.join(sandbox.root, label)
    os.mkdir(path, 0o700)
    return path


def request(R, operation="init", role="witness", **over):
    fields = dict(operation=operation, role=role, head_dir=R, name="svc", base="", alias="node",
                  expected_aid=None, http=5701, tcp=5702 if role == "witness" else None, manifest=None,
                  authorized=True)
    if operation != "init":
        fields.update(http=None, tcp=None)
    fields.update(over)
    return ncu.CustodyRequest(**fields)


def execute(req, *, passcode=None, export=None, bud=None):
    sink = export if export is not None else (Sink() if req.operation == "init" else None)
    once = passcode if passcode is not None else Once()
    out = ncu.execute(req, passcode=once, budget=bud or budget(), select_root=lambda: installation_lock_root(Keeper),
                      export=sink)
    return SimpleNamespace(outcome=out, sink=sink, once=once)


def pair(res):
    f = res.outcome.failure
    return None if f is None else (f.kind, f.code)


def marker(R):
    with open(os.path.join(R, "run", ".custody-v1"), "rb") as f:
        return json.loads(f.read())


def init(sandbox, role="witness", label="R", **over):
    R = head(sandbox, label)
    res = execute(request(R, role=role, **over))
    assert pair(res) is None, res.outcome
    return R, res


@pytest.mark.parametrize("role", ["witness", "mailbox", "watcher"])
def test_f2_init_creates_one_pending_identity_and_exports_public_evidence(sandbox, role):
    R, res = init(sandbox, role)
    value = res.outcome.value
    assert set(value) == {"schema_version", "operation", "role", "aid", "state"}
    assert (value["schema_version"], value["operation"], value["role"], value["state"]) == ("1", "init", role,
                                                                                             "pending")
    assert len(value["aid"]) == 44 and value["aid"].startswith("B")
    assert res.once.calls == 1 and res.outcome.observation.local == "changed"
    rec = marker(R)
    assert (rec["phase"], rec["operation"], rec["role"], rec["aid"]) == ("awaiting", "init", role, value["aid"])
    assert rec["http"] == 5701 and rec["tcp"] == (5702 if role == "witness" else None)
    assert sorted(os.listdir(os.path.join(R, "run"))) == [".custody-v1", "node.lock"]
    (doc,) = res.sink.data
    enrollment = json.loads(doc)
    assert doc.endswith(b"\n") and doc == canonical(enrollment)
    assert set(enrollment) == {"schema_version", "role", "aid", "evidence"}
    assert enrollment["aid"] == value["aid"] and enrollment["role"] == role
    assert len(enrollment["evidence"]) == (4 if role == "witness" else 3)
    assert PASS.encode() not in doc and R.encode() not in doc
    kinds = {"witness": ["cf", "db", "ks", "mbx", "reg"], "mailbox": ["cf", "db", "ks", "mbx"],
             "watcher": ["cf", "db", "ks"]}[role]
    assert sorted(os.listdir(os.path.join(R, "keri"))) == kinds
    with open(os.path.join(R, "keri", "cf", "svc.json"), "rb") as f:
        assert f.read() == b"{}"


def test_f2_witness_init_then_provision_finishes_the_fence(sandbox):
    R, res = init(sandbox)
    aid = res.outcome.value["aid"]
    manifest = canonical(dict(schema_version="1", operation="provision", role="witness", aid=aid))
    out = execute(request(R, "provision", expected_aid=aid, manifest=manifest))
    assert pair(out) is None, out.outcome
    assert out.outcome.value == {"schema_version": "1", "operation": "provision", "role": "witness", "aid": aid,
                                 "state": "provisioned"}
    assert sorted(os.listdir(os.path.join(R, "run"))) == ["node.lock"]


# ---------------------------------------------------------------------------
# real independent evidence (temporary remote habitats)
# ---------------------------------------------------------------------------

from keri.app import habbing  # noqa: E402
from keri.core import eventing  # noqa: E402
from keri.core.parsing import Parser  # noqa: E402
from keri.core.signing import Salter  # noqa: E402
from keri.kering import Roles, Vrsn_2_0  # noqa: E402
from keri.cli.services import node_enrollment as ne  # noqa: E402


def _dom(msg):
    return Parser(version=Vrsn_2_0).parseOneBare(ims=bytearray(msg), framed=True, processive=False)


def witnessed(o, witnesses):
    icp = bytes(o.msgOwnInception(framed=True))
    wigers = []
    for witness in witnesses:
        witness.psr.parse(ims=bytearray(icp))
        wigers.extend(_dom(witness.witness(o.kever.serder)).wigers)
    return bytes(eventing.messagize(o.kever.serder, sigers=_dom(icp).sigers, wigers=wigers))


@pytest.fixture
def remotes():
    hby = habbing.Habery(name="w127-remotes", temp=True, salt=Salter().qb64, version=Vrsn_2_0)
    try:
        yield hby
    finally:
        hby.close(clear=True)


def mailbox_manifest(remotes, aid, *, recipients=("r1",), sender="s1", topics=("/challenge",)):
    """Recipient and sender inceptions, then each recipient's signed
    /end/role/add naming this mailbox. Returns (manifest dict, facts)."""
    snd = remotes.habByName(sender) or remotes.makeHab(name=sender, transferable=False)
    frames, grants = [], []
    for name in recipients:
        r = remotes.habByName(name) or remotes.makeHab(name=name, transferable=False)
        end = bytes(r.makeEndRole(eid=aid, role=Roles.mailbox))
        said = _dom(end).serder.said
        frames.append(bytes(r.msgOwnInception(framed=True)))
        grants.append((r.pre, dict(recipient=r.pre, end_said=said, senders=[snd.pre], topics=list(topics)), end))
    grants.sort(key=lambda g: g[0])
    evidence = frames + [bytes(snd.msgOwnInception(framed=True))] + [g[2] for g in grants]
    doc = dict(schema_version="1", operation="provision", role="mailbox", aid=aid,
               grants=[g[1] for g in grants], evidence=[ne.b64(f) for f in evidence])
    return doc, SimpleNamespace(sender=snd.pre, recipients=[g[0] for g in grants])


def watcher_manifest(remotes, aid, *, ports=(5711, 5712)):
    c = remotes.makeHab(name="c", transferable=False)
    b1 = remotes.makeHab(name="b1", transferable=False)
    b2 = remotes.makeHab(name="b2", transferable=False)
    o = remotes.makeHab(name="o", isith="1", icount=1, wits=[b1.pre, b2.pre], toad=2)
    end = bytes(c.makeEndRole(eid=aid, role=Roles.watcher))
    evidence = [bytes(r.msgOwnInception(framed=True)) for r in (c, b1, b2)]
    evidence += [bytes(b.makeLocScheme(url=f"http://127.0.0.1:{p}/")) for b, p in ((b1, ports[0]), (b2, ports[1]))]
    evidence += [witnessed(o, (b1, b2)), end]
    subject = dict(oid=o.pre, inception_said=o.kever.serder.said,
                   oobi=f"http://127.0.0.1:{ports[0]}/oobi/{o.pre}/witness/{b1.pre}",
                   witnesses=[dict(aid=b1.pre, port=ports[0]), dict(aid=b2.pre, port=ports[1])])
    doc = dict(schema_version="1", operation="provision", role="watcher", aid=aid, controller=c.pre,
               grant_said=_dom(end).serder.said, subjects=[subject], evidence=[ne.b64(f) for f in evidence])
    return doc, SimpleNamespace(c=c, b1=b1, b2=b2, o=o)


def provision(R, role, aid, doc):
    return execute(request(R, "provision", role=role, expected_aid=aid, manifest=canonical(doc)))


def test_f2_mailbox_init_then_provision_with_real_grants(sandbox, remotes):
    R, res = init(sandbox, "mailbox")
    aid = res.outcome.value["aid"]
    doc, facts = mailbox_manifest(remotes, aid, recipients=("r1", "r2"))
    out = provision(R, "mailbox", aid, doc)
    assert pair(out) is None, out.outcome
    assert out.outcome.value["state"] == "provisioned"
    assert sorted(os.listdir(os.path.join(R, "run"))) == ["node.lock"]
    assert os.path.exists(os.path.join(R, "mailbox-deny.json"))


def test_f2_watcher_init_then_provision_with_a_witnessed_subject(sandbox, remotes):
    R, res = init(sandbox, "watcher")
    aid = res.outcome.value["aid"]
    doc, _facts = watcher_manifest(remotes, aid)
    out = provision(R, "watcher", aid, doc)
    assert pair(out) is None, out.outcome
    assert out.outcome.value["state"] == "provisioned"
    assert sorted(os.listdir(os.path.join(R, "run"))) == ["node.lock"]


# ---------------------------------------------------------------------------
# F2: the fence blocks every startup until provision; then the normal node runs
# ---------------------------------------------------------------------------

import socket  # noqa: E402

from keri.cli.services import node_coordination as nc  # noqa: E402
from keri.cli.services import node_runtime as nr  # noqa: E402
from keri.cli.services.node_planning import NodeAddress  # noqa: E402


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def ported(role):
    return dict(http=free_port(), tcp=free_port() if role == "witness" else None)


def address(R, req):
    return NodeAddress(head_dir=R, name=req.name, base=req.base, alias=req.alias, http_port=req.http,
                       tcp_port=req.tcp)


def run_node(R, req, aid, role, *, duration=0.3):
    published = []
    out = nr.run_node(address(R, req), role=role, expected_aid=aid, authorized=True, budget=budget(),
                      lock_timeout_s=None, duration_s=duration, ready_name=None, passcode=Once(),
                      select_root=lambda: installation_lock_root(Keeper), publish=published.append,
                      observe=lambda: None)
    return out, published


def probe(R, req, role):
    from keri.cli.services import node_admission
    return nc.probe_existing(address(R, req), authorized=True, budget=budget(),
                             select_root=lambda: installation_lock_root(Keeper),
                             preflight=node_admission.preflight, role=role)


def provision_doc(remotes, role, aid):
    if role == "witness":
        return dict(schema_version="1", operation="provision", role="witness", aid=aid)
    if role == "mailbox":
        return mailbox_manifest(remotes, aid)[0]
    return watcher_manifest(remotes, aid, ports=(free_port(), free_port()))[0]


@pytest.mark.parametrize("role", ["witness", "mailbox", "watcher"])
def test_f2_pending_roots_refuse_probe_and_run_then_run_after_provision(sandbox, remotes, role):
    R = head(sandbox)
    req = request(R, role=role, **ported(role))
    res = execute(req)
    assert pair(res) is None, res.outcome
    aid = res.outcome.value["aid"]
    before = probe(R, req, role)
    assert (before.failure.kind, before.failure.code) == STATE
    out, published = run_node(R, req, aid, role)
    assert (out.failure.kind, out.failure.code) == STATE and published == []
    assert ".custody-v1" in os.listdir(os.path.join(R, "run")) and "node.json" not in os.listdir(os.path.join(R, "run"))
    prov = provision(R, role, aid, provision_doc(remotes, role, aid))
    assert pair(prov) is None, prov.outcome
    out, published = run_node(R, req, aid, role)
    assert out.failure is None, out
    assert len(published) == 1 and published[0]["aid"] == aid and published[0]["role"] == role
    assert probe(R, req, role).failure is None


# ---------------------------------------------------------------------------
# F2/F6: client-provision on an existing controller root (G-W123)
# ---------------------------------------------------------------------------

from keri.app.oobiing import Result  # noqa: E402
from keri.recording import OobiRecord  # noqa: E402


def _ingest(db, msgs, local=False):
    from keri.core.eventing import Kevery
    from keri.core.routing import Revery, Router
    rvy = Revery(db=db, rtr=Router())
    kvy = Kevery(db=db, lax=False, local=local, rvy=rvy)
    kvy.registerReplyRoutes(router=rvy.rtr)
    Parser(framed=True, kvy=kvy, rvy=rvy, version=Vrsn_2_0).parse(ims=bytearray(msgs))


def client_root(sandbox, remotes, *, label="C", label_url=True, label_state=Result.resolved, wits_ok=True,
                end_ok=True, loc_ok=True, b_known=True, second_label=False, receipts=2, run_dir=False):
    """An existing private controller root: local nontransferable C at
    alias, a known watcher W (accepted controller end, pinned loopback
    location), C's own signed (C, watcher, W) grant, and the subject O with
    its witnessed V2 inception, its (O, witness, B1) end authorization,
    B1's pinned location and exactly one resolved roobi label. Flags break
    one G-W123 fact each."""
    R = head(sandbox, label)
    if run_dir:
        os.mkdir(os.path.join(R, "run"), 0o700)
    stores = {}
    for kind, klas in (("ks", Keeper), ("db", __import__("keri.db.basing", fromlist=["Baser"]).Baser)):
        st = klas(name="svc", base="", headDirPath=R, temp=False, reopen=False)
        st.reopen(exact="fresh")
        stores[kind] = st
    from keri.cli.services.node_admission import _ConfigView
    hby = habbing.Habery(name="svc", base="", ks=stores["ks"], db=stores["db"], cf=_ConfigView(), bran=PASS,
                         temp=False, version=Vrsn_2_0)
    c = hby.makeHab(name="node", transferable=False)
    pw, pb1, pb2 = free_port(), free_port(), free_port()
    w = remotes.makeHab(name="w", transferable=False)
    b1 = remotes.makeHab(name="b1", transferable=False)
    b2 = remotes.makeHab(name="b2", transferable=False)
    o = remotes.makeHab(name="o", isith="1", icount=1, wits=[b1.pre, b2.pre], toad=2)
    db = hby.db
    _ingest(db, bytes(w.msgOwnInception(framed=True)))
    _ingest(db, bytes(w.makeEndRole(eid=w.pre, role=Roles.controller)))
    _ingest(db, bytes(w.makeLocScheme(url=f"http://127.0.0.1:{pw}/", scheme="http")))
    _ingest(db, bytes(c.makeEndRole(eid=w.pre, role=Roles.watcher)), local=True)
    if b_known:
        _ingest(db, bytes(b1.msgOwnInception(framed=True)))
    _ingest(db, bytes(b2.msgOwnInception(framed=True)))
    if loc_ok:
        _ingest(db, bytes(b1.makeLocScheme(url=f"http://127.0.0.1:{pb1}/", scheme="http")))
    if wits_ok:
        _ingest(db, witnessed(o, (b1, b2)[:receipts]))
    else:
        _ingest(db, bytes(o.msgOwnInception(framed=True)))
    if end_ok:
        _ingest(db, bytes(o.makeEndRole(eid=b1.pre, role=Roles.witness)))
    url = f"http://127.0.0.1:{pb1}/oobi/{o.pre}/witness/{b1.pre}"
    if not label_url:
        url = f"http://127.0.0.1:{pb1}/oobi/{o.pre}/controller"
    if label_state is not None:
        db.roobi.pin(keys=(url,), val=OobiRecord(cid=o.pre, state=label_state, date="2026-12-25T00:00:00+00:00"))
    if second_label:
        db.roobi.pin(keys=(url + "?x=1",), val=OobiRecord(cid=o.pre, state=Result.resolved,
                                                          date="2026-12-25T00:00:00+00:00"))
    grant = db.eans.get(keys=(c.pre, Roles.watcher, w.pre)).qb64
    aid = c.pre
    hby.close()
    cf = os.path.join(R, "keri", "cf", "svc.json")
    os.makedirs(os.path.dirname(cf), mode=0o700, exist_ok=True)
    fd = os.open(cf, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.write(fd, b"{}")
    os.close(fd)
    binding = dict(controller=aid, watcher=w.pre, watched=o.pre, port=pw, grant_said=grant)
    doc = dict(schema_version="1", operation="client-provision", role="client", aid=aid, bindings=[binding])
    return R, aid, doc


def client_provision(R, aid, doc, passcode=None):
    return execute(request(R, "client-provision", role="client", expected_aid=aid, manifest=canonical(doc)),
                   passcode=passcode)


def client_rows(R):
    from keri.app import watchclient
    from keri.db.basing import Baser
    db = Baser(name="svc", base="", headDirPath=R, temp=False, reopen=False)
    db.reopen(exact="existing", readonly=True)
    try:
        return watchclient.readClient(db)
    except watchclient.WatcherClientError:
        return None
    finally:
        db.close()


@pytest.mark.parametrize("run_dir", [False, True])
def test_f2_client_provision_records_the_watcher_selection_on_a_proven_subject(sandbox, remotes, run_dir):
    R, aid, doc = client_root(sandbox, remotes, run_dir=run_dir)
    out = client_provision(R, aid, doc)
    assert pair(out) is None, out.outcome
    assert out.outcome.value == {"schema_version": "1", "operation": "client-provision", "role": "client",
                                 "aid": aid, "state": "provisioned"}
    (key,) = client_rows(R)
    b = doc["bindings"][0]
    assert key == (b["controller"], b["watcher"], b["watched"])
    assert sorted(os.listdir(os.path.join(R, "run"))) == ["node.lock"]


@pytest.mark.parametrize("broken", [
    dict(label_state=None),                 # no roobi label: a manifest label is never evidence
    dict(label_state=Result.failed),        # a label alone, not a successful resolution
    dict(label_url=False),                  # resolved, but not a loopback witness OOBI
    dict(second_label=True),                # more than one label for O
    dict(wits_ok=False),                    # O's inception unreceipted: not accepted
    dict(receipts=1),                       # receipts below bt
    dict(end_ok=False),                     # no (O, witness, B) authorization
    dict(loc_ok=False),                     # B's location not pinned
    dict(b_known=False),                    # B's KEL not accepted
], ids=lambda d: next(iter(d)) + "=" + str(next(iter(d.values()))))
def test_f6_g_w123_fails_closed_before_any_secret_or_reservation(sandbox, remotes, broken):
    R, aid, doc = client_root(sandbox, remotes, **broken)
    once = Once()
    out = client_provision(R, aid, doc, passcode=once)
    assert pair(out) == STATE and once.calls == 0
    assert client_rows(R) is None
    assert ".custody-v1" not in os.listdir(os.path.join(R, "run"))


def test_f6_client_refuses_a_wrong_passcode_after_g_w123_without_a_reservation(sandbox, remotes):
    R, aid, doc = client_root(sandbox, remotes)
    out = client_provision(R, aid, doc, passcode=Once(WRONG))
    assert pair(out) == ("authentication", "KEYSTORE_AUTH_FAILED")
    assert client_rows(R) is None and os.listdir(os.path.join(R, "run")) == ["node.lock"]


def test_f6_client_refuses_a_second_provision_and_a_foreign_controller(sandbox, remotes):
    R, aid, doc = client_root(sandbox, remotes)
    assert pair(client_provision(R, aid, doc)) is None
    rows = client_rows(R)
    again = client_provision(R, aid, doc)
    assert pair(again) == STATE and client_rows(R) == rows
    other = dict(doc, bindings=[dict(doc["bindings"][0], controller=remotes.makeHab(name="x", transferable=False).pre)])
    out = client_provision(R, aid, other)
    assert pair(out) in (STATE, ("invalid_input", "INVALID_ARGUMENT"))
    assert client_rows(R) == rows


# ---------------------------------------------------------------------------
# F5: M1 maintenance (mailbox-revise, mailbox-deny)
# ---------------------------------------------------------------------------

from keri.app import mailboxing  # noqa: E402
from keri.app.storing import Mailboxer  # noqa: E402
from keri.db.basing import Baser  # noqa: E402


def _m1(R, fn):
    db = Baser(name="svc", base="", headDirPath=R, temp=False, reopen=False)
    mbx = Mailboxer(name="node", base="", headDirPath=R, temp=False, reopen=False)
    db.reopen(exact="existing", readonly=True)
    mbx.reopen(exact="existing", readonly=True)
    try:
        return fn(db, mbx)
    finally:
        mbx.close()
        db.close()


def m1_binding(R):
    return _m1(R, lambda db, mbx: mailboxing.checkMailboxProvisioned(db=db, mbx=mbx))


def m1_denied(R):
    return mailboxing.readMailboxDeny(binding=m1_binding(R))


def m1_digest(R):
    return _m1(R, lambda db, mbx: ncu._mailbox_digest(mbx))


def deliver(R, topic, msg):
    mbx = Mailboxer(name="node", base="", headDirPath=R, temp=False, reopen=False)
    mbx.reopen(exact="existing")
    try:
        mbx.storeMsg(topic=topic, msg=msg)
    finally:
        mbx.close()


@pytest.fixture
def mailbox(sandbox, remotes):
    R, res = init(sandbox, "mailbox")
    aid = res.outcome.value["aid"]
    doc, facts = mailbox_manifest(remotes, aid, recipients=("r1", "r2"))
    assert pair(provision(R, "mailbox", aid, doc)) is None
    return SimpleNamespace(R=R, aid=aid, doc=doc, facts=facts, remotes=remotes)


def maintain(m, operation, **fields):
    doc = dict(schema_version="1", operation=operation, role="mailbox", aid=m.aid, **fields)
    return execute(request(m.R, operation, role="mailbox", expected_aid=m.aid, manifest=canonical(doc)))


def test_f5_deny_publishes_the_revocation_without_touching_the_stores(mailbox):
    m = mailbox
    epoch, digest = m1_binding(m.R).epoch, m1_digest(m.R)
    r1 = m.facts.recipients[0]
    out = maintain(m, "mailbox-deny", expected_epoch=epoch, revoked=[r1])
    assert pair(out) is None, out.outcome
    assert out.outcome.value["state"] == "denied"
    assert m1_denied(m.R) == {r1}
    assert m1_binding(m.R).epoch == epoch and m1_digest(m.R) == digest
    assert sorted(os.listdir(os.path.join(m.R, "run"))) == ["node.lock"]


def test_f5_deny_refuses_a_stale_epoch_a_stranger_and_an_unrevoke(mailbox):
    m = mailbox
    epoch = m1_binding(m.R).epoch
    r1, r2 = m.facts.recipients
    stale = maintain(m, "mailbox-deny", expected_epoch="0" * 32, revoked=[r1])
    stranger = maintain(m, "mailbox-deny", expected_epoch=epoch, revoked=[m.facts.sender])
    assert pair(stale) == STATE and pair(stranger) == STATE and m1_denied(m.R) == set()
    assert pair(maintain(m, "mailbox-deny", expected_epoch=epoch, revoked=[r1])) is None
    unrevoke = maintain(m, "mailbox-deny", expected_epoch=epoch, revoked=[r2])
    assert pair(unrevoke) == STATE and m1_denied(m.R) == {r1}
    assert ".custody-v1" not in os.listdir(os.path.join(m.R, "run"))


def test_f5_revise_rotates_the_epoch_clears_and_keeps_every_delivery_byte(mailbox):
    m = mailbox
    r1, r2 = m.facts.recipients
    old = m1_binding(m.R)
    assert pair(maintain(m, "mailbox-deny", expected_epoch=old.epoch, revoked=[r1, r2])) is None
    deliver(m.R, r1 + "/challenge", b"queued-before-revise")
    digest = m1_digest(m.R)
    out = maintain(m, "mailbox-revise", expected_epoch=old.epoch, clear=[r1], grants=m.doc["grants"], evidence=[])
    assert pair(out) is None, out.outcome
    assert out.outcome.value["state"] == "revised"
    new = m1_binding(m.R)
    assert new.epoch != old.epoch and new.aid == m.aid
    assert m1_denied(m.R) == {r2}
    assert m1_digest(m.R) == digest
    stale = maintain(m, "mailbox-revise", expected_epoch=old.epoch, clear=[], grants=m.doc["grants"], evidence=[])
    assert pair(stale) == STATE and m1_binding(m.R).epoch == new.epoch


def test_f5_revise_refuses_clearing_a_recipient_that_was_never_denied(mailbox):
    m = mailbox
    r1, _r2 = m.facts.recipients
    old = m1_binding(m.R)
    out = maintain(m, "mailbox-revise", expected_epoch=old.epoch, clear=[r1], grants=m.doc["grants"], evidence=[])
    assert pair(out) == STATE
    assert m1_binding(m.R).epoch == old.epoch


def test_f5_revise_admits_a_new_recipient_only_with_its_signed_grant(mailbox):
    m = mailbox
    old = m1_binding(m.R)
    doc, facts = mailbox_manifest(m.remotes, m.aid, recipients=("r1", "r2", "r3"))
    bare = maintain(m, "mailbox-revise", expected_epoch=old.epoch, clear=[], grants=doc["grants"], evidence=[])
    assert pair(bare) == STATE and m1_binding(m.R).epoch == old.epoch
    out = maintain(m, "mailbox-revise", expected_epoch=old.epoch, clear=[], grants=doc["grants"],
                   evidence=doc["evidence"])
    assert pair(out) is None, out.outcome
    assert [g.recipient for g in m1_binding(m.R).grants] == facts.recipients


def test_f5_maintenance_refuses_a_witness_root_and_a_pending_mailbox(sandbox, remotes):
    R, res = init(sandbox, "mailbox")
    aid = res.outcome.value["aid"]
    doc = dict(schema_version="1", operation="mailbox-deny", role="mailbox", aid=aid, expected_epoch="0" * 32,
               revoked=[aid])
    once = Once()
    out = execute(request(R, "mailbox-deny", role="mailbox", expected_aid=aid, manifest=canonical(doc)),
                  passcode=once)
    assert pair(out) == STATE and once.calls == 0
    assert marker(R)["phase"] == "awaiting"


# ---------------------------------------------------------------------------
# F1: validation, consent and secret selection precede every effect
# ---------------------------------------------------------------------------

INPUT = ("invalid_input", "INVALID_ARGUMENT")


def tree(R):
    out = []
    for top, dirs, files in os.walk(R):
        out += [os.path.relpath(os.path.join(top, n), R) for n in dirs + files]
    return sorted(out)


def test_f1_the_request_is_frozen_data_with_a_redacted_repr(sandbox):
    req = request(os.path.join(sandbox.root, "R"))
    assert repr(req) == "CustodyRequest(<redacted>)" and sandbox.root not in repr(req)
    with pytest.raises(AttributeError):
        req.operation = "provision"
    assert not hasattr(req, "__dict__")


@pytest.mark.parametrize("change, expected", [
    (dict(role="client"), INPUT),                                   # init has no client
    (dict(operation="provision", role="witness", manifest=None, expected_aid="B" + "A" * 43, http=None,
          tcp=None), INPUT),
    (dict(manifest=b"{}\n"), INPUT),                                # init takes no manifest
    (dict(expected_aid="B" + "A" * 43), INPUT),                     # init takes no AID
    (dict(tcp=None, role="mailbox", http=0), INPUT),                # no port 0
    (dict(role="mailbox", tcp=5799), INPUT),                        # only a witness has TCP
    (dict(http=5702, tcp=5702), INPUT),                             # one port twice
    (dict(name="../x"), INPUT),                                     # unsafe leaf
    (dict(authorized=False), ("needs_input", "CONFIRMATION_REQUIRED")),
    (dict(authorized=1), INPUT),                                    # consent is exactly True
])
def test_f1_refusals_happen_before_any_effect_or_secret(sandbox, change, expected):
    R = head(sandbox)
    fields = dict(operation="init", role="witness", head_dir=R, name="svc", base="", alias="node",
                  expected_aid=None, http=5701, tcp=5702, manifest=None, authorized=True)
    fields.update(change)
    once, sink = Once(), Sink()
    out = ncu.execute(ncu.CustodyRequest(**fields), passcode=once, budget=budget(), select_root=lambda: 1 / 0,
                      export=sink if fields["operation"] == "init" else None)
    assert pair(SimpleNamespace(outcome=out)) == expected
    assert once.calls == 0 and sink.data == [] and tree(R) == []
    assert out.observation.local == "unchanged"


def test_f1_no_passcode_source_cancel_and_deadline_refuse_before_io(sandbox):
    R = head(sandbox)
    req = request(R)
    kw = dict(select_root=lambda: 1 / 0, export=Sink())
    out = ncu.execute(req, passcode=None, budget=budget(), **kw)
    assert (out.failure.kind, out.failure.code) == ("needs_input", "INPUT_REQUIRED")
    b = budget()
    b.cancel.mark()
    out = ncu.execute(req, passcode=Once(), budget=b, **kw)
    assert (out.failure.kind, out.failure.code) == ("interrupted", "INTERRUPTED")
    out = ncu.execute(req, passcode=Once(), budget=budget(0.0), **kw)
    assert (out.failure.kind, out.failure.code) == ("deadline", "OPERATION_TIMEOUT")
    assert tree(R) == []


def test_f1_export_is_required_exactly_for_init(sandbox):
    R = head(sandbox)
    out = ncu.execute(request(R), passcode=Once(), budget=budget(), select_root=lambda: 1 / 0, export=None)
    assert (out.failure.kind, out.failure.code) == INPUT
    man = canonical(dict(schema_version="1", operation="provision", role="witness", aid="B" + "A" * 43))
    req = request(R, "provision", expected_aid="B" + "A" * 43, manifest=man)
    out = ncu.execute(req, passcode=Once(), budget=budget(), select_root=lambda: 1 / 0, export=Sink())
    assert (out.failure.kind, out.failure.code) == INPUT and tree(R) == []


@pytest.mark.parametrize("manifest", [
    b'{"aid":"BAAA","operation":"provision","role":"witness","schema_version":"1"}',     # no final LF
    b'{"operation":"provision","aid":"B' + b"A" * 43 + b'","role":"witness","schema_version":"1"}\n',  # unsorted
    b'{"aid":"B' + b"A" * 43 + b'","operation":"provision","role":"mailbox","schema_version":"1"}\n',  # role
    b'{"aid":"B' + b"B" * 43 + b'","operation":"provision","role":"witness","schema_version":"1"}\n',  # aid
    b'{"aid":"B' + b"A" * 43 + b'","extra":1,"operation":"provision","role":"witness","schema_version":"1"}\n',
])
def test_f1_a_manifest_must_be_canonical_and_match_the_request(sandbox, manifest):
    R = head(sandbox)
    req = request(R, "provision", expected_aid="B" + "A" * 43, manifest=manifest)
    once = Once()
    out = ncu.execute(req, passcode=once, budget=budget(), select_root=lambda: 1 / 0, export=None)
    assert (out.failure.kind, out.failure.code) == INPUT and once.calls == 0 and tree(R) == []


def test_f1_init_refuses_a_nonempty_root_a_missing_root_and_a_weak_passcode(sandbox):
    R = head(sandbox)
    open(os.path.join(R, "stray"), "wb").close()
    once = Once()
    out = execute(request(R), passcode=once)
    assert pair(out) == STATE and once.calls == 0 and tree(R) == ["stray"]
    gone = os.path.join(sandbox.root, "absent")
    out = execute(request(gone))
    assert pair(out) == ("missing_resource", "KEYSTORE_NOT_FOUND") and not os.path.exists(gone)
    R2 = head(sandbox, "R2")
    weak = Once("short")
    out = execute(request(R2), passcode=weak)
    assert pair(out) == ("authentication", "KEYSTORE_AUTH_FAILED") and weak.calls == 1
    assert tree(R2) == ["run", "run/node.lock"]


def test_f1_a_failed_export_leaves_the_creating_fence_for_manual_review(sandbox):
    R = head(sandbox)
    out = execute(request(R), export=Sink(fail=True))
    assert pair(out) == ("internal", "INTERNAL_ERROR")
    rec = marker(R)
    assert rec["phase"] == "creating" and rec["aid"] is None
    again = execute(request(R))
    assert pair(again) == STATE
    assert marker(R) == rec


@pytest.mark.parametrize("role", ["mailbox", "watcher"])
def test_f6_provision_refuses_incomplete_evidence_read_only_and_keeps_awaiting(sandbox, remotes, role):
    R, res = init(sandbox, role)
    aid = res.outcome.value["aid"]
    doc = provision_doc(remotes, role, aid)
    rec = marker(R)
    cut = dict(doc, evidence=doc["evidence"][:-1])           # the grant reply is the last frame
    once = Once()
    out = execute(
        request(R, "provision", role=role, expected_aid=aid, manifest=canonical(cut)), passcode=once)
    assert pair(out) == STATE and once.calls == 0
    assert marker(R) == rec
    assert pair(provision(R, role, aid, doc)) is None


# ---------------------------------------------------------------------------
# F3: contention and drift
# ---------------------------------------------------------------------------

import fcntl  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import threading  # noqa: E402

BUSY = ("busy", "KEYSTORE_BUSY")


def test_f3_a_held_node_lock_refuses_busy_within_the_five_second_wait(sandbox):
    R, res = init(sandbox)
    aid = res.outcome.value["aid"]
    rec = marker(R)
    fd = os.open(os.path.join(R, "run", "node.lock"), os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        once = Once()
        start = time.monotonic()
        man = canonical(dict(schema_version="1", operation="provision", role="witness", aid=aid))
        out = execute(request(R, "provision", expected_aid=aid, manifest=man), passcode=once)
        took = time.monotonic() - start
    finally:
        os.close(fd)
    assert pair(out) == BUSY and once.calls == 0 and 4.5 <= took < 8.0
    assert marker(R) == rec


def test_f3_two_concurrent_inits_of_one_root_create_exactly_one_identity(sandbox):
    R = head(sandbox)
    results = [None, None]

    def run(i):
        results[i] = execute(request(R))

    threads = [threading.Thread(target=run, args=(i,)) for i in (0, 1)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    pairs = sorted(str(pair(r)) for r in results)
    winners = [r for r in results if pair(r) is None]
    assert len(winners) == 1, pairs
    loser = next(r for r in results if pair(r) is not None)
    assert pair(loser) in (STATE, BUSY) and loser.once.calls == 0 and loser.sink.data == []
    assert marker(R)["aid"] == winners[0].outcome.value["aid"]


class Tamper(Sink):
    """An export sink that also changes the root under the session."""

    def __init__(self, R, how):
        super().__init__()
        self.R, self.how = R, how

    def __call__(self, document):
        super().__call__(document)
        run = os.path.join(self.R, "run")
        if self.how == "tmp":
            fd = os.open(os.path.join(run, ".custody-v1.tmp"), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
        elif self.how == "rewrite":
            path = os.path.join(run, ".custody-v1")
            data = open(path, "rb").read().replace(b'"creating"', b'"applying"')
            os.unlink(path)
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.write(fd, data)
            os.close(fd)
        elif self.how == "unlink":
            os.unlink(os.path.join(run, ".custody-v1"))
        elif self.how == "swap-root":
            os.rename(self.R, self.R + ".old")
            os.mkdir(self.R, 0o700)


@pytest.mark.parametrize("how", ["tmp", "rewrite", "unlink", "swap-root"])
def test_f3_drift_under_the_session_refuses_and_never_publishes_awaiting(sandbox, how):
    R = head(sandbox)
    sink = Tamper(R, how)
    out = execute(request(R), export=sink)
    assert pair(out) == STATE and len(sink.data) == 1
    for root in (R, R + ".old"):
        path = os.path.join(root, "run", ".custody-v1")
        if os.path.exists(path):
            assert marker(root)["phase"] != "awaiting"


def test_f3_drift_during_provision_leaves_the_applying_fence(sandbox, remotes, monkeypatch):
    R, res = init(sandbox, "mailbox")
    aid = res.outcome.value["aid"]
    doc = provision_doc(remotes, "mailbox", aid)
    real = ne.provision_mailbox

    def drift(**kw):
        out = real(**kw)
        fd = os.open(os.path.join(R, "run", ".custody-v1.tmp"), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        return out

    monkeypatch.setattr(ne, "provision_mailbox", drift)
    out = provision(R, "mailbox", aid, doc)
    assert pair(out) == STATE
    assert marker(R)["phase"] == "applying"
    monkeypatch.setattr(ne, "provision_mailbox", real)
    assert pair(provision(R, "mailbox", aid, doc)) == STATE


# ---------------------------------------------------------------------------
# F4: crash points (a child process killed at a seam) always leave a fence
# ---------------------------------------------------------------------------

CHILD = r"""
import os, sys, json
from tests.cli.services import test_node_custody as T
from keri.cli.services import node_custody as ncu, node_enrollment as ne
from keri.db.dbing import LMDBer
from keri.app.configing import Configer
box, R, op, role, point = sys.argv[1:6]
aid = sys.argv[6] if len(sys.argv) > 6 else None
for klas in (LMDBer, Configer):
    klas.HeadDirPath, klas.AltHeadDirPath = os.path.join(box, "primary"), os.path.join(box, "alt")
LMDBer.TempHeadDir = os.path.join(box, "temp")
def die(*a, **k):
    os._exit(9)
def after(fn):
    def wrapped(*a, **k):
        fn(*a, **k)
        os._exit(9)
    return wrapped
if point == "export":
    sink = die
else:
    sink = T.Sink()
if point == "rename":
    ncu._rename = die
if point == "unlink":
    ncu._unlink = die
if point == "branch":
    ne.provision_mailbox = after(ne.provision_mailbox)
if op == "init":
    res = T.execute(T.request(R, role=role), export=sink)
else:
    doc = json.loads(sys.stdin.read())
    res = T.execute(T.request(R, "provision", role=role, expected_aid=aid, manifest=T.canonical(doc)))
sys.stderr.write("outcome %r\n" % (T.pair(res),))
sys.stderr.flush()
os._exit(0)
"""


def crash(box, R, op, role, point, aid=None, doc=None):
    args = [sys.executable, "-c", CHILD, box.root, R, op, role, point] + ([aid] if aid else [])
    proc = subprocess.run(args, input=json.dumps(doc).encode() if doc else b"", capture_output=True, timeout=120,
                          cwd=os.getcwd())
    assert proc.returncode == 9, proc.stderr.decode()[-300:]
    assert PASS.encode() not in proc.stdout + proc.stderr


def assert_fenced(R, req, aid, role):
    names = os.listdir(os.path.join(R, "run"))
    assert ".custody-v1" in names or ".custody-v1.tmp" in names
    before = probe(R, req, role)
    assert (before.failure.kind, before.failure.code) == STATE
    out, published = run_node(R, req, aid, role)
    assert (out.failure.kind, out.failure.code) == STATE and published == []
    for root, _dirs, files in os.walk(os.path.join(R, "run")):
        for name in files:
            assert PASS.encode() not in open(os.path.join(root, name), "rb").read()


@pytest.mark.parametrize("point", ["export", "rename"])
def test_f4_a_crash_during_init_leaves_a_fence_that_blocks_every_start_and_retry(sandbox, point):
    R = head(sandbox)
    req = request(R, role="witness", **ported("witness"))
    crash(sandbox, R, "init", "witness", point)
    rec = marker(R)
    assert rec["phase"] == "creating" and rec["aid"] is None
    if point == "rename":
        assert ".custody-v1.tmp" in os.listdir(os.path.join(R, "run"))
    assert_fenced(R, req, "B" + "A" * 43, "witness")       # no AID exists yet; any well-formed one
    assert pair(execute(request(R))) == STATE
    man = canonical(dict(schema_version="1", operation="provision", role="witness", aid="B" + "A" * 43))
    assert pair(execute(request(R, "provision", expected_aid="B" + "A" * 43, manifest=man))) == STATE


@pytest.mark.parametrize("point", ["rename", "branch", "unlink"])
def test_f4_a_crash_during_provision_leaves_a_fence_and_refuses_a_repeat(sandbox, remotes, point):
    R = head(sandbox)
    req = request(R, role="mailbox", **ported("mailbox"))
    res = execute(req)
    assert pair(res) is None
    aid = res.outcome.value["aid"]
    doc = provision_doc(remotes, "mailbox", aid)
    crash(sandbox, R, "provision", "mailbox", point, aid=aid, doc=doc)
    assert_fenced(R, req, aid, "mailbox")
    if point != "rename":
        assert marker(R)["phase"] == "applying"
    assert pair(provision(R, "mailbox", aid, doc)) == STATE


# ---------------------------------------------------------------------------
# F7: zero network and zero secret on disk across the whole flow
# ---------------------------------------------------------------------------

def test_f7_init_and_provision_open_no_socket_and_store_no_passcode(sandbox, remotes, monkeypatch):
    R = head(sandbox)
    req = request(R, role="watcher", **ported("watcher"))
    pre_doc_ports = (free_port(), free_port())
    calls = []

    def refuse(*a, **k):
        calls.append(a[:1])
        raise AssertionError("network")

    for name in ("connect", "connect_ex", "bind", "listen", "sendto"):
        monkeypatch.setattr(socket.socket, name, refuse)
    for name in ("getaddrinfo", "gethostbyname", "create_connection"):
        monkeypatch.setattr(socket, name, refuse)
    res = execute(req)
    assert pair(res) is None
    aid = res.outcome.value["aid"]
    doc, _facts = watcher_manifest(remotes, aid, ports=pre_doc_ports)
    out = provision(R, "watcher", aid, doc)
    assert pair(out) is None and calls == []
    monkeypatch.undo()
    blobs = [res.sink.data[0], repr(res.outcome).encode(), repr(out.outcome).encode()]
    for top, _dirs, files in os.walk(R):
        blobs += [open(os.path.join(top, n), "rb").read() for n in files]
    assert not any(PASS.encode() in b for b in blobs)


# ---------------------------------------------------------------------------
# W-130 (W-129/D1): the import boundary of the fence predicate's importers
# ---------------------------------------------------------------------------

FORBIDDEN = ("keri.db", "keri.app", "keri.core", "keri.vdr", "keri.cli.common", "keri.cli.commands",
             "keri.cli.services.node_runtime", "keri.cli.services.node_witness",
             "keri.cli.services.node_admission")


def _fresh(code):
    from keri.cli.services import node_control
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True,
                         env=node_control.trusted_env(), cwd="/", timeout=60)
    assert out.returncode == 0, out.stderr[-600:]
    return out.stdout.strip()


@pytest.mark.parametrize("modules", [
    ("keri.cli.services.node_control", "keri.cli.services.node_daemon"),
    ("keri.cli.services.node_custody",),
    ("keri.cli.services.node_coordination", "keri.cli.services.node_custody", "keri.cli.services.node_daemon"),
], ids=["control+daemon", "custody", "coordination+custody+daemon"])
def test_w130_a_fresh_import_of_the_fence_importers_loads_no_store_core_or_adapter(modules):
    code = ("import sys\n"
            + "".join(f"import {m}\n" for m in modules)
            + f"print(sorted(k for k in sys.modules if k.split('.')[0] == 'lmdb' or k.startswith({FORBIDDEN!r})"
            + " or k == 'keri.cli.services.node_enrollment'))\n")
    assert _fresh(code) == "[]"


def test_w130_the_enrollment_module_loads_on_first_custody_use_and_is_the_real_module():
    code = ("import sys\n"
            "from keri.cli.services import node_custody as c\n"
            "assert 'keri.cli.services.node_enrollment' not in sys.modules\n"
            "frame = c._ne.verify_frame\n"
            "import keri.cli.services.node_enrollment as e\n"
            "assert frame is e.verify_frame and c._ne.ManifestError is e.ManifestError\n"
            "try:\n"
            "    c._ne.no_such_name\n"
            "except AttributeError:\n"
            "    print('ok')\n")
    assert _fresh(code) == "ok"


# ===========================================================================
# W-132 · P8-CHO §B (gate B1, service level): hosted bulk registrar P and
# observer O. A module world finalizes two genuine multi-child updates of a
# real issuer into export directories D1 (height 1) and D2 (height 2) through
# keri.acdc.bulkcapture; each test inits and provisions real roots.
# ===========================================================================

from keri.acdc import bulkcapture as bc  # noqa: E402
from keri.acdc import bulkpolicy as bp  # noqa: E402
from keri.acdc import bulkreading as br  # noqa: E402
from keri.acdc import mirroring as mr  # noqa: E402
from tests.acdc import test_bulkcapture as tbc  # noqa: E402
import fcntl  # noqa: E402
import lmdb  # noqa: E402

E1, E2, E3 = "1" * 32, "2" * 32, "3" * 32
OBSERVED = "2026-12-21T00:00:00.000000+00:00"


@pytest.fixture(scope="module")
def bulk(tmp_path_factory):
    base = tmp_path_factory.mktemp("w132-bulk")
    with pytest.MonkeyPatch.context() as mp:
        tbc.redirect(mp, base)
        d1, fd1 = tbc.exportDir(base, "d1")
        try:
            with tbc.issuerWorld(base / "issuer") as w:
                u1 = tbc.build(w)
                _, _, m1 = bc.finalizeCaptured(registrar=w.reg, batch=u1, directory=fd1)
                kel1 = [ne.b64(m) for m in w.hby.db.clonePreIter(pre=w.hab.pre)]
                d2 = base / "d2"
                d2.mkdir(mode=0o700)
                for name in sorted(os.listdir(d1)):
                    (d2 / name).write_bytes((d1 / name).read_bytes())
                    os.chmod(d2 / name, 0o600)
                fd2 = os.open(d2, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    u2 = tbc.stage2(w)
                    _, _, m2 = bc.finalizeCaptured(registrar=w.reg, batch=u2, directory=fd2)
                finally:
                    os.close(fd2)
                kel2 = [ne.b64(m) for m in w.hby.db.clonePreIter(pre=w.hab.pre)]
                issuer, published = w.hab.pre, w.reg.publishedBatches(w.master)
        finally:
            os.close(fd1)

    def pin(batch, update, kel):
        last = ne.verify_frame(kel[-1])[1].serder
        return br.Checkpoint(issuer=issuer, masterRipSaid=batch.rip.said, tuid=update.tuid,
                             lastMasterSn=update.event.sn, lastUpdateSaid=update.event.said,
                             mainRoot=update.mainRoot, kelSn=last.sn, kelSaid=last.said,
                             capturedUtc="2026-12-20T00:00:00.000000+00:00")

    return SimpleNamespace(issuer=issuer, d1=d1, d2=d2, m1=m1, m2=m2, kel1=kel1, kel2=kel2,
                           pin1=pin(published[0], u1, kel1), pin2=pin(published[1], u2, kel2), published=published)


@contextlib.contextmanager
def held(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        yield fd
    finally:
        os.close(fd)


def entry(doc, port):
    """The {aid,http,end,loc,evidence} peer entry from an enrollment document."""
    e = json.loads(doc)
    saids = [ne.verify_frame(t)[1].serder.said for t in e["evidence"]]
    return dict(aid=e["aid"], http=port, end=saids[1], loc=saids[2], evidence=e["evidence"])


def remote_entry(remotes, name, port):
    h = remotes.habByName(name) or remotes.makeHab(name=name, transferable=False)
    frames = [bytes(h.msgOwnInception(framed=True)), bytes(h.makeEndRole(eid=h.pre, role=Roles.controller)),
              bytes(h.makeLocScheme(url=f"http://127.0.0.1:{port}/", scheme="http"))]
    saids = [_dom(f).serder.said for f in frames]
    return dict(aid=h.pre, http=port, end=saids[1], loc=saids[2], evidence=[ne.b64(f) for f in frames])


def reader_entry(remotes, name="reader"):
    h = remotes.habByName(name) or remotes.makeHab(name=name, transferable=False)
    return dict(aid=h.pre, evidence=[ne.b64(bytes(h.msgOwnInception(framed=True)))])


def bulk_doc(operation, role, aid, bw, *, stage=1, peers, readers=(), prior=None, epoch=E1, observation=None):
    pin, kel, digest = (bw.pin1, bw.kel1, bw.m1) if stage == 1 else (bw.pin2, bw.kel2, bw.m2)
    return dict(schema_version="1", operation=operation, role=role, aid=aid, prior=prior, epoch=epoch,
                checkpoint=json.loads(br.encodeCheckpoint(pin)),
                capture=digest if role == "registrar" else None,
                peers=sorted(peers, key=lambda p: p["aid"]), readers=sorted(readers, key=lambda r: r["aid"]),
                kel=kel, observation=(observation or [bw.issuer, pin.kelSn, pin.kelSaid, OBSERVED])
                if role == "observer" else None)


def bulk_run(R, operation, role, aid, doc, *, capture=None, passcode=None):
    req = request(R, operation, role=role, expected_aid=aid, manifest=canonical(doc))
    once = passcode if passcode is not None else Once()
    out = ncu.execute(req, passcode=once, budget=budget(), select_root=lambda: installation_lock_root(Keeper),
                      export=None, capture=capture)
    return SimpleNamespace(outcome=out, once=once)


@contextlib.contextmanager
def service_db(R):
    from keri.db.basing import Baser
    db = Baser(name="svc", base="", headDirPath=R, temp=False, reopen=False)
    db.reopen(exact="existing", readonly=True)
    try:
        yield db
    finally:
        db.close()


def publication_ok(R, pin):
    with service_db(R) as db:
        store = br._PublicationStore(name="svc", headDirPath=R).openExisting()
        try:
            return br.openPublication(baser=store, db=db, checkpoint=pin).checkpoint == pin
        finally:
            store.close()


@pytest.mark.parametrize("role", ["registrar", "observer"])
def test_b1_bulk_init_creates_one_identity_and_no_registry(sandbox, role):
    R, res = init(sandbox, role)
    value = res.outcome.value
    assert (value["operation"], value["role"], value["state"]) == ("init", role, "pending")
    enrollment = json.loads(res.sink.data[0])
    assert enrollment["role"] == role and len(enrollment["evidence"]) == 3
    assert sorted(os.listdir(os.path.join(R, "keri"))) == ["cf", "db", "ks"]
    rec = marker(R)
    assert (rec["phase"], rec["role"], rec["tcp"]) == ("awaiting", role, None)


def test_b1_bulk_init_refuses_tcp(sandbox):
    R = head(sandbox)
    assert pair(execute(request(R, role="registrar", tcp=5702))) == ("invalid_input", "INVALID_ARGUMENT")


def test_b1_registrar_and_observer_provision_then_revise(sandbox, remotes, bulk):
    P, pres = init(sandbox, "registrar", label="P")
    O1, o1res = init(sandbox, "observer", label="O1", http=5703)
    paid, o1aid = pres.outcome.value["aid"], o1res.outcome.value["aid"]
    o1 = entry(o1res.sink.data[0], 5703)
    o2 = remote_entry(remotes, "o2", 5704)
    reader = reader_entry(remotes)

    # P provision: the capture at pin 1, two observer peers
    with held(bulk.d1) as fd:
        out = bulk_run(P, "provision", "registrar", paid, bulk_doc("provision", "registrar", paid, bulk,
                                                                   peers=[o1, o2]), capture=fd)
    assert pair(out) is None, out.outcome
    assert out.outcome.value["state"] == "provisioned" and out.once.calls == 1
    assert sorted(os.listdir(os.path.join(P, "run"))) == ["node.lock"]
    assert sorted(os.listdir(os.path.join(P, "keri"))) == ["acdc", "cf", "db", "ks"]
    assert publication_ok(P, bulk.pin1)
    with service_db(P) as db:
        state = bp.readService(db, role="publication")
        assert state.policy["peers"] == sorted([o1["aid"], o2["aid"]]) and state.binding["capture"] == bulk.m1
        assert state.binding["http"] == 5701 and state.rows == ()

    # O1 provision: P as its one peer, one reader, an empty exact mirror until sync
    pentry = entry(pres.sink.data[0], 5701)
    out = bulk_run(O1, "provision", "observer", o1aid,
                   bulk_doc("provision", "observer", o1aid, bulk, peers=[pentry], readers=[reader]))
    assert pair(out) is None, out.outcome
    with service_db(O1) as db:
        store = mr._MirrorStore(name="svc", headDirPath=O1).openExisting()
        try:
            view = mr.openView(baser=store, db=db, checkpoint=bulk.pin1, observation=None)
            assert view.complete is None and view.fault == "unknown"
        finally:
            store.close()

    # P revise: a higher pin from D2 and peer O2 removed; the epoch rotates
    doc = bulk_doc("registrar-revise", "registrar", paid, bulk, stage=2, peers=[o1], prior=E1, epoch=E2)
    with held(bulk.d2) as fd:
        out = bulk_run(P, "registrar-revise", "registrar", paid, doc, capture=fd)
    assert pair(out) is None, out.outcome
    assert out.outcome.value["state"] == "revised"
    assert publication_ok(P, bulk.pin2)
    with service_db(P) as db:
        state = bp.readService(db, role="publication")
        assert state.policy["peers"] == [o1["aid"]] and state.policy["epoch"] == E2

    # a stale epoch and a pin rollback refuse before the passcode and any fence
    for prior, stage in ((E1, 2), (E2, 1)):
        doc = bulk_doc("registrar-revise", "registrar", paid, bulk, stage=stage, peers=[o1], prior=prior, epoch=E3)
        with held(bulk.d2 if stage == 2 else bulk.d1) as fd:
            out = bulk_run(P, "registrar-revise", "registrar", paid, doc, capture=fd)
        assert pair(out) == STATE and out.once.calls == 0
        assert sorted(os.listdir(os.path.join(P, "run"))) == ["node.lock"]

    # O1 revise to pin 2: the trusted pin advances, the mirror stays as it was
    out = bulk_run(O1, "observer-revise", "observer", o1aid,
                   bulk_doc("observer-revise", "observer", o1aid, bulk, stage=2, peers=[pentry],
                            readers=[reader], prior=E1, epoch=E2))
    assert pair(out) is None, out.outcome
    with service_db(O1) as db:
        assert bp.readService(db, role="observer").policy["checkpoint"] == json.loads(br.encodeCheckpoint(bulk.pin2))

    # a rogue registry table refuses revise read-only, before the passcode and any fence
    env = lmdb.open(os.path.join(P, "keri", "acdc", "reg", "svc"), max_dbs=200)
    with env.begin(write=True) as txn:
        env.open_db(b"rogue.", txn=txn)
    env.close()
    doc = bulk_doc("registrar-revise", "registrar", paid, bulk, stage=2, peers=[o1], prior=E2, epoch=E3)
    with held(bulk.d2) as fd:
        out = bulk_run(P, "registrar-revise", "registrar", paid, doc, capture=fd)
    assert pair(out) == STATE and out.once.calls == 0
    assert sorted(os.listdir(os.path.join(P, "run"))) == ["node.lock"]

    # a role never revises the other's root
    out = bulk_run(O1, "registrar-revise", "registrar", o1aid,
                   bulk_doc("registrar-revise", "registrar", o1aid, bulk, stage=2, peers=[pentry], prior=E2,
                            epoch=E3), capture=os.open(bulk.d2, os.O_RDONLY | os.O_DIRECTORY))
    assert pair(out) == STATE and out.once.calls == 0


@pytest.fixture
def pending_p(sandbox):
    P, res = init(sandbox, "registrar", label="P")
    return SimpleNamespace(R=P, aid=res.outcome.value["aid"], sandbox=sandbox)


def p_provision(p, bulk, doc, *, directory=None, capture="held"):
    if capture == "held":
        with held(directory or bulk.d1) as fd:
            return bulk_run(p.R, "provision", "registrar", p.aid, doc, capture=fd)
    return bulk_run(p.R, "provision", "registrar", p.aid, doc, capture=capture)


def assert_untouched(p, out):
    assert pair(out) is not None and out.once.calls == 0
    assert marker(p.R)["phase"] == "awaiting"
    assert sorted(os.listdir(os.path.join(p.R, "keri"))) == ["cf", "db", "ks"]


@pytest.mark.parametrize("swap", ["enrollment", "endpoint", "port", "self", "issuer", "end-said"])
def test_b1_provision_refuses_forged_peers_before_the_passcode(pending_p, remotes, bulk, swap):
    o = remote_entry(remotes, "o", 5703)
    other = remote_entry(remotes, "x", 5704)
    if swap == "enrollment":
        o = dict(o, evidence=other["evidence"])
    elif swap == "endpoint":
        o = dict(o, http=5799)                        # the signed location names 5703
    elif swap == "port":
        o = remote_entry(remotes, "p", 5701)          # P's own port
    elif swap == "self":
        o = dict(o, aid=pending_p.aid)
    elif swap == "issuer":
        o = dict(o, aid=bulk.issuer)
    else:
        o = dict(o, end=other["end"])
    out = p_provision(pending_p, bulk, bulk_doc("provision", "registrar", pending_p.aid, bulk, peers=[o]))
    assert pair(out) == STATE
    assert_untouched(pending_p, out)


@pytest.mark.parametrize("bad", ["digest", "height", "kel-short", "kel-foreign"])
def test_b1_provision_refuses_a_capture_or_kel_that_does_not_match_the_pin(pending_p, remotes, bulk, bad):
    doc = bulk_doc("provision", "registrar", pending_p.aid, bulk, peers=[remote_entry(remotes, "o", 5703)])
    directory = None
    if bad == "digest":
        doc["capture"] = bulk.m2
    elif bad == "height":
        directory = bulk.d2
    elif bad == "kel-short":
        doc["kel"] = bulk.kel1[:1]
    else:
        doc["kel"] = [reader_entry(remotes)["evidence"][0]]
    out = p_provision(pending_p, bulk, doc, directory=directory)
    assert pair(out) == STATE
    assert_untouched(pending_p, out)


@pytest.mark.parametrize("capture", ["missing", "bool", "stdin", "root", "run", "below", "mode"])
def test_b1_the_capture_descriptor_is_checked_before_any_secret(pending_p, remotes, bulk, capture):
    doc = bulk_doc("provision", "registrar", pending_p.aid, bulk, peers=[remote_entry(remotes, "o", 5703)])
    fds = []
    try:
        if capture == "missing":
            value = None
        elif capture == "bool":
            value = True
        elif capture == "stdin":
            value = 0
        elif capture in ("root", "run"):
            value = os.open(pending_p.R if capture == "root" else os.path.join(pending_p.R, "run"),
                            os.O_RDONLY | os.O_DIRECTORY)
            fds.append(value)
        elif capture == "below":
            below = os.path.join(pending_p.R, "keri", "export")
            os.mkdir(below, 0o700)
            value = os.open(below, os.O_RDONLY | os.O_DIRECTORY)
            fds.append(value)
        else:
            os.chmod(bulk.d1, 0o750)
            value = os.open(bulk.d1, os.O_RDONLY | os.O_DIRECTORY)
            fds.append(value)
        out = p_provision(pending_p, bulk, doc, capture=value)
    finally:
        os.chmod(bulk.d1, 0o700)
        for fd in fds:
            os.close(fd)
    assert pair(out) is not None and out.once.calls == 0
    assert marker(pending_p.R)["phase"] == "awaiting"
    assert "acdc" not in os.listdir(os.path.join(pending_p.R, "keri"))


@pytest.mark.parametrize("operation,role", [("init", "registrar"), ("provision", "observer"),
                                            ("provision", "mailbox"), ("init", "witness")])
def test_b1_a_capture_descriptor_on_any_other_branch_is_refused(sandbox, bulk, operation, role):
    R = head(sandbox)
    with held(bulk.d1) as fd:
        req = request(R, operation, role=role, expected_aid=None if operation == "init" else AID,
                      manifest=None if operation == "init" else b"{}\n")
        out = ncu.execute(req, passcode=Once(), budget=budget(), select_root=lambda: installation_lock_root(Keeper),
                          export=Sink() if operation == "init" else None, capture=fd)
    assert pair(SimpleNamespace(outcome=out)) == ("invalid_input", "INVALID_ARGUMENT")
    assert os.listdir(R) == []


def test_b1_a_crash_between_environments_keeps_the_applying_fence(pending_p, remotes, bulk, monkeypatch):
    doc = bulk_doc("provision", "registrar", pending_p.aid, bulk, peers=[remote_entry(remotes, "o", 5703)])

    def crash(*a, **k):
        raise bp.BulkPolicyError("service-invalid")     # after the registry import, before the Baser commit

    monkeypatch.setattr(bp, "writeService", crash)
    out = p_provision(pending_p, bulk, doc)
    assert pair(out) == STATE and out.once.calls == 1
    assert marker(pending_p.R)["phase"] == "applying"
    # a fresh detached process (custody of the failed session stays with its
    # process): the applying fence blocks provision and revise, no recovery
    for operation, prior in (("provision", None), ("registrar-revise", E1)):
        again = detached(pending_p.R, operation, pending_p.aid, dict(doc, operation=operation, prior=prior,
                                                                     epoch=E2 if prior else E1), bulk.d1)
        assert again == ["invalid_state", "INVALID_STATE", 0]
    assert marker(pending_p.R)["phase"] == "applying"


_CHILD = """
import json, os, sys
from tests.cli.services import test_node_custody as t
R, operation, aid, manifest, directory, root = sys.argv[1:7]
fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
once = t.Once()
req = t.request(R, operation, role="registrar", expected_aid=aid, manifest=open(manifest, "rb").read())
out = t.ncu.execute(req, passcode=once, budget=t.budget(), select_root=lambda: root, export=None, capture=fd)
f = out.failure
print(json.dumps(None if f is None else [f.kind, f.code, once.calls]))
"""


def detached(R, operation, aid, doc, directory):
    import subprocess
    import sys
    path = os.path.join(os.path.dirname(R), "m-" + operation + ".json")
    with open(path, "wb") as f:
        f.write(canonical(doc))
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    lock = installation_lock_root(Keeper)        # the sandbox's trusted lock root, as the parent uses it
    r = subprocess.run([sys.executable, "-c", _CHILD, R, operation, aid, path, str(directory), lock],
                       capture_output=True,
                       text=True, timeout=300, cwd=root, stdin=subprocess.DEVNULL, start_new_session=True)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


def test_b1_a_bulk_marker_blocks_witness_mailbox_and_watcher_provision(sandbox, remotes):
    from keri.db.basing import Baser
    R, res = init(sandbox, "watcher")
    aid = res.outcome.value["aid"]
    db = Baser(name="svc", base="", headDirPath=R, temp=False, reopen=False)
    db.reopen(exact="existing", readonly=False)
    with db.env.begin(write=True) as txn:
        db.env.open_db(b"bulkseen.", txn=txn, create=True)
    db.close()
    doc, _facts = watcher_manifest(remotes, aid)
    out = provision(R, "watcher", aid, doc)
    assert pair(out) == STATE and out.once.calls == 0


def test_b1_lock_contention_refuses_before_any_secret(pending_p, remotes, bulk):
    doc = bulk_doc("provision", "registrar", pending_p.aid, bulk, peers=[remote_entry(remotes, "o", 5703)])
    fd = os.open(os.path.join(pending_p.R, "run", "node.lock"), os.O_RDWR | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        out = p_provision(pending_p, bulk, doc)
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
    assert pair(out) is not None and out.once.calls == 0
    assert_untouched(pending_p, out)
