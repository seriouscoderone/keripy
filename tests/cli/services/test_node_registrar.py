# -*- encoding: utf-8 -*-
"""tests.cli.services.test_node_registrar module

W-135 · P8-CHO §N4 and §H: the hosted bulk registrar P as a node role. A P
root is initialized and provisioned offline through the real custody
services (W-132) from the real issuer export, then run through run_node
with role registrar: one bounded HTTP listener, no TCP, ready v4 with no
OOBI, and a live signed /bulk/page exchange from an enrolled observer O on
loopback while the node runs. HOME and TMPDIR must be scratch.
"""

import os
import socket
import threading
import time
from types import SimpleNamespace

from keri.acdc import bulkreading as br
from keri.app import bulkwiring as bw
from keri.core import Noncer
from keri.cli.services import node_registrar as nrg
from keri.cli.services import node_runtime as nr
from tests.cli.services.test_node_custody import (E1, STATE, Once, address, budget, bulk, bulk_doc, free_port,  # noqa: F401
                                                  init, installation_lock_root, Keeper, p_provision, pair,
                                                  probe, remote_entry, remotes, request, sandbox)


def provisioned_p(sandbox, remotes, bulk):
    """P initialized on a free port and provisioned at pin 1 with one peer O."""
    port = free_port()
    R, res = init(sandbox, "registrar", label="P", http=port)
    aid = res.outcome.value["aid"]
    o = remote_entry(remotes, "o", free_port())
    p = SimpleNamespace(R=R, aid=aid, sandbox=sandbox)
    out = p_provision(p, bulk, bulk_doc("provision", "registrar", aid, bulk, peers=[o]))
    assert pair(out) is None, out.outcome
    return SimpleNamespace(R=R, aid=aid, port=port, o=remotes.habByName("o"),
                           req=request(R, role="registrar", http=port, tcp=None))


def failed(out):
    return None if out.failure is None else (out.failure.kind, out.failure.code)


def run(p, *, duration=1.0, during=None, role="registrar", aid=None):
    published = []

    def publish(ready):
        published.append(ready)
        if during is not None:
            threading.Thread(target=during, args=(ready,), daemon=True).start()
    out = nr.run_node(address(p.R, p.req), role=role, expected_aid=aid or p.aid, authorized=True, budget=budget(),
                      lock_timeout_s=None, duration_s=duration, ready_name=None, passcode=Once(),
                      select_root=lambda: installation_lock_root(Keeper), publish=publish,
                      observe=lambda: None)
    return out, published


def fetch(port, signed, dst):
    """One blocking loopback exchange; returns the raw response."""
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
        sock.sendall(bw.encodeRequest(signed, port=port, path=bw.PAGE_PATH, dst=dst))
        out = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                return out
            out += chunk


def page_request(p, bulk, cursor=None, dt=None):
    return bw.pageRequest(sender=p.o.pre, sign=lambda raw: p.o.sign(raw, indexed=False)[0], dst=p.aid,
                          epoch=E1, checkpoint=bulk.pin1,
                          cursor=cursor or br.startCursor(bulk.pin1), dt=dt or time.time_ns() // 1000,
                          nonce=Noncer().qb64)


def test_n4_registrar_runs_ready_v4_and_serves_a_signed_page_over_loopback(sandbox, remotes, bulk):
    p = provisioned_p(sandbox, remotes, bulk)
    seen = {}

    def during(ready):
        signed = page_request(p, bulk)
        raw = fetch(p.port, signed, p.aid)
        got = bw.decodeResponse(raw, limit=bw.PAGE_REPLY_MAX)
        seen["page"] = bw.verifyPageReply(got.body, got.attachment, sender=p.aid, dst=p.o.pre)
        seen["said"] = signed.said
        seen["replay"] = fetch(p.port, signed, p.aid)[:12]
    out, published = run(p, duration=3.0, during=during)
    assert out.failure is None, out
    assert published == [{"schema_version": "4", "kind": "keri.node.ready", "role": "registrar",
                          "pid": os.getpid(), "generation": published[0]["generation"], "aid": p.aid,
                          "ports": {"http": p.port, "tcp": None}, "oobis": []}]
    assert out.value == {"schema_version": "4", "kind": "keri.node.stopped", "role": "registrar",
                         "generation": published[0]["generation"], "aid": p.aid, "reason": "duration-expired"}
    page = seen["page"]
    assert page.request == seen["said"] and page.checkpoint == bulk.pin1 and page.done
    assert br.decodeRecord(page.batch).event.said == bulk.pin1.lastUpdateSaid
    assert seen["replay"] == b"HTTP/1.1 403"                         # durable replay within the run
    out, _ = run(p, duration=0.5)                                     # restart: custody released cleanly
    assert out.failure is None, out


def test_n4_registrar_admission_refuses_a_wrong_port_aid_or_role(sandbox, remotes, bulk):
    p = provisioned_p(sandbox, remotes, bulk)
    other = SimpleNamespace(**vars(p))
    other.req = request(p.R, role="registrar", http=free_port(), tcp=None)
    out, published = run(other, duration=0.3)
    assert failed(out) == STATE and published == []                  # binding names another port
    out, published = run(p, duration=0.3, aid=p.o.pre)
    assert failed(out) == STATE and published == []
    for role in ("watcher", "mailbox"):
        out, published = run(p, duration=0.3, role=role)
        assert failed(out) is not None and published == []          # a bulk root never runs another role
    assert probe(p.R, p.req, "registrar").failure is None             # stores only: probe never reads the binding


def test_the_driver_surface_matches_the_other_roles():
    for name in ("prepare", "check_ready", "Refusal", "Graph"):
        assert hasattr(nrg, name)
    assert nrg.HOST == "127.0.0.1"
