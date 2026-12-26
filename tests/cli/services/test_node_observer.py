# -*- encoding: utf-8 -*-
"""tests.cli.services.test_node_observer module

W-138 · P8-CHO §O and §N5: the hosted bulk observer O as a node role. P and
O are initialized and provisioned offline through the real custody services
(W-132) from the real issuer export, P runs (role registrar) on a background
thread, and O runs through run_node with role observer: the sync worker
mirrors P's publication over loopback while one bounded HTTP listener
answers signed lookups from the enrolled reader, behind the per-start
challenge in R/run/bulk-reader.json; ready v5 with no OOBI and no TCP.
HOME and TMPDIR must be scratch.
"""

import json
import os
import socket
import stat
import threading
import time
from types import SimpleNamespace

import pytest

from keri.acdc import bulkreading as br
from keri.acdc import mirroring as mr
from keri.app import bulkobserving as bo
from keri.app import bulkwiring as bw
from keri.cli.services import node_coordination as nc
from keri.cli.services import node_observer as nob
from keri.cli.services import node_runtime as nr
from keri.core import Noncer
from tests.cli.services.test_node_custody import (STATE, Keeper, Once, address, budget, bulk, bulk_doc,  # noqa: F401
                                                  bulk_run, entry, free_port, init, installation_lock_root,
                                                  p_provision, pair, probe, reader_entry, remotes, request,
                                                  sandbox, service_db)

READER = "bulk-reader.json"


def provisioned(sandbox, remotes, bulk):
    """P and O, each enrolled as the other's one peer; one reader on O."""
    pport, oport = free_port(), free_port()
    P, pres = init(sandbox, "registrar", label="P", http=pport)
    O, ores = init(sandbox, "observer", label="O", http=oport)
    paid, oaid = pres.outcome.value["aid"], ores.outcome.value["aid"]
    oentry, pentry = entry(ores.sink.data[0], oport), entry(pres.sink.data[0], pport)
    reader = reader_entry(remotes)
    out = p_provision(SimpleNamespace(R=P, aid=paid, sandbox=sandbox), bulk,
                      bulk_doc("provision", "registrar", paid, bulk, peers=[oentry]))
    assert pair(out) is None, out.outcome
    out = bulk_run(O, "provision", "observer", oaid,
                   bulk_doc("provision", "observer", oaid, bulk, peers=[pentry], readers=[reader]))
    assert pair(out) is None, out.outcome
    return SimpleNamespace(P=P, paid=paid, pport=pport, preq=request(P, role="registrar", http=pport, tcp=None),
                           O=O, oaid=oaid, oport=oport, oreq=request(O, role="observer", http=oport, tcp=None),
                           reader=remotes.habByName("reader"))


def failed(out):
    return None if out.failure is None else (out.failure.kind, out.failure.code)


def run(R, req, role, aid, *, duration, during=None, passcode=None):
    published = []

    def publish(ready):
        published.append(ready)
        if during is not None:
            threading.Thread(target=during, args=(ready,), daemon=True).start()
    out = nr.run_node(address(R, req), role=role, expected_aid=aid, authorized=True, budget=budget(),
                      lock_timeout_s=None, duration_s=duration, ready_name=None,
                      passcode=passcode if passcode is not None else Once(),
                      select_root=lambda: installation_lock_root(Keeper), publish=publish,
                      observe=lambda: None)
    return out, published


class Background:
    """P running for duration seconds on its own thread."""

    def __init__(self, x, duration):
        self.ready, self.result = threading.Event(), {}

        def target():
            out, published = run(x.P, x.preq, "registrar", x.paid, duration=duration,
                                 during=lambda ready: self.ready.set())
            self.result.update(out=out, published=published)
        self.thread = threading.Thread(target=target)
        self.thread.start()
        assert self.ready.wait(60), "P never became ready"

    def join(self):
        self.thread.join(120)
        assert not self.thread.is_alive()
        return self.result["out"]


def reader_file(R):
    path = os.path.join(R, "run", READER)
    st = os.stat(path, follow_symlinks=False)
    with open(path, "rb") as f:
        raw = f.read()
    return stat.S_IMODE(st.st_mode), raw, json.loads(raw)


def ask(x, challenge, registry, sn, dt=None):
    signed = bw.lookupRequest(sender=x.reader.pre, sign=lambda raw: x.reader.sign(raw, indexed=False)[0],
                              dst=x.oaid, epoch=challenge, nonce=Noncer().qb64, registry=registry, sn=sn,
                              dt=dt or time.time_ns() // 1000)
    with socket.create_connection(("127.0.0.1", x.oport), timeout=5.0) as sock:
        sock.sendall(bw.encodeRequest(signed, port=x.oport, path=bw.LOOKUP_PATH, dst=x.oaid))
        raw = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            raw += chunk
    return signed, raw


def mirror_view(x, bulk):
    with service_db(x.O) as db:
        store = mr._MirrorStore(name="svc", headDirPath=x.O).openExisting(readonly=True)
        try:
            return mr.openView(baser=store, db=db, checkpoint=bulk.pin1, observation=None)
        finally:
            store.close()


def test_n5_observer_runs_ready_v5_syncs_from_live_p_and_answers_a_signed_lookup(sandbox, remotes, bulk):
    x = provisioned(sandbox, remotes, bulk)
    p = Background(x, duration=25.0)
    seen = {}

    def during(ready):
        mode, raw, doc = reader_file(x.O)
        seen["reader"] = (mode, raw, doc)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:                         # until the startup round completed
            signed, resp = ask(x, doc["epoch"], "E" + "A" * 43, 0)
            if resp.startswith(b"HTTP/1.1 200"):
                got = bw.decodeResponse(resp, limit=bw.LOOKUP_REPLY_MAX)
                reply = bw.verifyLookupReply(got.body, got.attachment, sender=x.oaid, dst=x.reader.pre)
                assert reply.request == signed.said and reply.epoch == doc["epoch"]
                if reply.result["checkpoint"] is not None:
                    seen["result"] = reply.result
                    break
            time.sleep(0.1)
        seen["replay"] = ask(x, doc["epoch"], "E" + "A" * 43, 0, dt=None)[1][:12]
        seen["prior"] = ask(x, "0" * 64, "E" + "A" * 43, 0)[1][:12]
    try:
        out, published = run(x.O, x.oreq, "observer", x.oaid, duration=8.0, during=during)
    finally:
        pout = p.join()
    assert pout.failure is None, pout
    assert out.failure is None, out
    ready = published[0]
    assert published == [{"schema_version": "5", "kind": "keri.node.ready", "role": "observer",
                          "pid": os.getpid(), "generation": ready["generation"], "aid": x.oaid,
                          "ports": {"http": x.oport, "tcp": None}, "oobis": []}]
    assert out.value == {"schema_version": "5", "kind": "keri.node.stopped", "role": "observer",
                         "generation": ready["generation"], "aid": x.oaid, "reason": "duration-expired"}
    mode, raw, doc = seen["reader"]
    assert mode == 0o600 and set(doc) == {"aid", "epoch", "generation"}
    assert doc["aid"] == x.oaid and doc["generation"] == ready["generation"] and len(doc["epoch"]) == 64
    assert raw == (json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n").encode()
    result = seen["result"]                                         # the live view after the startup round
    assert result["checkpoint"] == json.loads(br.encodeCheckpoint(bulk.pin1))
    assert result["verifiedThrough"] == [bulk.pin1.lastMasterSn, bulk.pin1.lastUpdateSaid]
    assert result["status"] in ("absentAtCheckpoint", "stale")       # the fixture's capture is days old
    assert seen["prior"] == b"HTTP/1.1 403"                          # another start's challenge
    assert sorted(os.listdir(os.path.join(x.O, "run"))) == ["node.lock"]      # challenge invalidated at drain
    assert mirror_view(x, bulk).complete == bulk.pin1                # committed, outliving the run


def test_n5_corrupt_prefix_refuses_before_ready_with_zero_network(sandbox, remotes, bulk):
    x = provisioned(sandbox, remotes, bulk)
    start = br.startCursor(bulk.pin1)
    claimed = br.Cursor(start.masterRipSaid, start.tuid, bulk.pin1.lastMasterSn, bulk.pin1.lastUpdateSaid)
    store = mr._MirrorStore(name="svc", headDirPath=x.O).openExisting()
    try:
        with store.env.begin(write=True) as txn:          # a committed tip that claims rows it never stored
            txn.put(mr.TIP_KEY, mr._encodeCursor(claimed), db=store.handles[br.MIRROR_TABLE])
    finally:
        store.close()
    listener = socket.socket()
    listener.bind(("127.0.0.1", x.pport))                             # P's port, counting every connection
    listener.listen(4)
    listener.settimeout(0.2)
    try:
        out, published = run(x.O, x.oreq, "observer", x.oaid, duration=1.0)
        assert failed(out) == STATE and published == []
        with pytest.raises(socket.timeout):
            listener.accept()
    finally:
        listener.close()
    assert sorted(os.listdir(os.path.join(x.O, "run"))) == ["node.lock"]


def test_n5_observer_admission_refuses_port_aid_role_and_a_stale_challenge_file(sandbox, remotes, bulk):
    x = provisioned(sandbox, remotes, bulk)
    other = request(x.O, role="observer", http=free_port(), tcp=None)
    out, published = run(x.O, other, "observer", x.oaid, duration=0.3)
    assert failed(out) == STATE and published == []                  # the binding names another port
    out, published = run(x.O, x.oreq, "observer", x.paid, duration=0.3)
    assert failed(out) == STATE and published == []
    for role in ("watcher", "registrar"):
        out, published = run(x.O, x.oreq, role, x.oaid, duration=0.3)
        assert failed(out) is not None and published == []         # an observer root runs only as O
    path = os.path.join(x.O, "run", READER)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    once = Once()
    out, published = run(x.O, x.oreq, "observer", x.oaid, duration=0.3, passcode=once)
    assert failed(out) == STATE and published == []                  # stale until verified offline cleanup
    assert once.calls == 0                                            # refused under the locks, before any store
    assert os.path.exists(path)                                       # never removed by a refusing start
    os.unlink(path)
    assert probe(x.O, x.oreq, "observer").failure is None


def test_n5_the_worker_joins_before_the_lease_goes_and_leaves_no_thread(sandbox, remotes, bulk, monkeypatch):
    x = provisioned(sandbox, remotes, bulk)                           # P is down: every round is a transport stall
    order = []
    real_finish, real_release = bo.SyncWorker.finish, nc._ObservedLease.release

    def finish(worker, bound):
        ok = real_finish(worker, bound)
        order.append(("joined", ok, worker.is_alive(), threading.get_ident()))
        return ok

    def release(lease, *pa, **kw):
        order.append(("released",))
        return real_release(lease, *pa, **kw)
    monkeypatch.setattr(bo.SyncWorker, "finish", finish)
    monkeypatch.setattr(nc._ObservedLease, "release", release)
    out, published = run(x.O, x.oreq, "observer", x.oaid, duration=0.5)
    assert out.failure is None, out
    assert published and out.observation.network == "complete"
    assert order == [("joined", True, False, threading.get_ident()), ("released",)]     # quiescent before unlock
    assert [t for t in threading.enumerate() if t.name == "keri-bulk-observer"] == []


def test_n5_a_worker_that_cannot_be_joined_retains_custody(sandbox, remotes, bulk, monkeypatch):
    x = provisioned(sandbox, remotes, bulk)
    monkeypatch.setattr(bo.SyncWorker, "finish", lambda self, bound: False)
    out, published = run(x.O, x.oreq, "observer", x.oaid, duration=0.5)
    assert published and out.observation.network == "unknown"         # never a clean release
    assert out.failure is not None
    monkeypatch.undo()


@pytest.mark.parametrize("joined", [True, False])
def test_n5_a_refusal_after_the_worker_started_settles_it_and_a_failed_join_retains_custody(sandbox, remotes, bulk,
                                                                                            monkeypatch, joined):
    """W-138 review B1: prepare refuses after begin (setupObserver fails), so
    run_node never sees a graph. The settle closer still retires and joins
    the worker; a failed join holds every custody even without a graph."""
    x = provisioned(sandbox, remotes, bulk)
    seen, released = {}, []
    real_begin, real_finish, real_release = bo.SyncWorker.begin, bo.SyncWorker.finish, nc._ObservedLease.release

    def begin(worker, timeout):
        seen["reason"] = real_begin(worker, timeout)
        return seen["reason"]

    def finish(worker, bound):
        seen["real"] = real_finish(worker, bound)
        seen["alive"] = worker.is_alive()
        return joined and seen["real"]

    def broken(**kwa):
        raise ValueError("listener")

    def release(lease, *pa, **kw):
        released.append(1)
        return real_release(lease, *pa, **kw)
    monkeypatch.setattr(bo.SyncWorker, "begin", begin)
    monkeypatch.setattr(bo.SyncWorker, "finish", finish)
    monkeypatch.setattr(bo, "setupObserver", broken)
    monkeypatch.setattr(nc._ObservedLease, "release", release)
    out, published = run(x.O, x.oreq, "observer", x.oaid, duration=0.5)
    assert failed(out) == STATE and published == []
    assert seen == {"reason": None, "real": True, "alive": False}     # started, then retired and joined by settle
    if joined:
        assert released == [1] and out.observation.cleanup == "complete"
    else:
        assert released == [] and out.observation.network == "unknown"      # custody retained, never released
        assert out.observation.cleanup == "failed"


def test_the_observer_driver_surface_matches_the_other_roles():
    for name in ("prepare", "check_ready", "sidecar", "Refusal", "Graph"):
        assert hasattr(nob, name)
    assert nob.HOST == "127.0.0.1" and nob.SIDECARS == (READER,) == (nob.READER,)
    assert nr._DRIVERS["observer"] is nob and nr._RESULT_VERSION["observer"] == "5"
