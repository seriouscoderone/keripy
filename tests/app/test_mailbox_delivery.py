# -*- encoding: utf-8 -*-
"""
tests.app.test_mailbox_delivery module

W-98 (W-97 work packet P7-M1-mailbox.md section P): shared Poller V2 JSON
mailbox query compatibility (H-22/F-64).

Mailbox topics are slash-prefixed ("/receipt", ...). A V2 mbx query that
names no kind serializes CESR-native, and the HTTP mailbox intake only
decodes a JSON body, so the witness answers 400 and the Poller receives
nothing. For an mbx query whose kind is None and whose effective protocol
version is V2, the Poller now asks for Kinds.json once, before either Hab
branch. Explicit kind, version and gvrsn, GroupHab signer selection and
MailboxDirector propagation are unchanged, and a failed serialization is
never retried as another kind or version.
"""
import os
import subprocess
import sys
import textwrap
import time
from collections import deque
from types import SimpleNamespace

import pytest
from hio.base import doing

from keri.kering import Schemes, Kinds, Ilks, Vrsn_1_0, Vrsn_2_0, KindError, VersionError
from keri.core import Salter, SerderKERI
from keri.app import openHby, setupWitness, Mailboxer, Receiptor
from keri.app import indirecting
from keri.app.habbing import GroupHab
from keri.app.indirecting import Poller, MailboxDirector

TOPICS = ["/receipt", "/replay", "/multisig"]


# ---------------------------------------------------------------------------
# Query construction: a real Hab signs; only the HTTP client is replaced so the
# outgoing request bytes can be captured. The Poller generator is driven by hand.
# ---------------------------------------------------------------------------

class QuerySpy:
    """Records the keyword arguments Poller passes besides pre/src/route/query,
    then delegates to the real Hab.query."""

    def __init__(self, hab):
        self.real = hab.query
        self.calls = []

    def __call__(self, pre, src, route=None, query=None, **kwa):
        self.calls.append(dict(kwa))
        return self.real(pre=pre, src=src, route=route, query=query, **kwa)


@pytest.fixture
def w98habs():
    with openHby(name="w98", salt=Salter(raw=b'w98-0123456789ab').qb64) as hby:
        hab = hby.makeHab(name="cal")
        wit = hby.makeHab(name="wit", transferable=False)
        yield hby, hab, wit


def _capture(monkeypatch):
    sent = []
    client = SimpleNamespace(requests=[], events=deque())
    monkeypatch.setattr(indirecting, "httpClient", lambda hab, wit: (client, object()))
    monkeypatch.setattr(indirecting, "createCESRRequest",
                        lambda msg, client, dest=None: sent.append((bytes(msg), dest)))
    return sent


def _drive(poller):
    poller.extend = lambda doers: None          # no hio scheduling in a hand-driven generator
    poller.remove = lambda doers: None
    dog = poller.eventDo(tymth=None, tock=0.0)
    next(dog)                                   # start
    next(dog)                                   # build, sign and send the query, then wait for events
    return dog


def _sentQuery(sent, wit):
    assert len(sent) == 1
    raw, dest = sent[0]
    assert dest == wit.pre
    serder = SerderKERI(raw=raw)
    assert serder.ilk == Ilks.qry
    assert serder.ked["r"] == "mbx"
    assert serder.ked["q"]["topics"] == {topic: 0 for topic in TOPICS}
    return serder


def test_w98_default_v2_poller_sends_a_json_v2_mbx_query(monkeypatch, w98habs):
    hby, hab, wit = w98habs
    sent = _capture(monkeypatch)
    spy = hab.query = QuerySpy(hab)
    _drive(Poller(hab=hab, witness=wit.pre, topics=TOPICS))
    assert spy.calls == [dict(kind=Kinds.json)]          # kind only: version and gvrsn stay unset
    serder = _sentQuery(sent, wit)
    assert serder.kind == Kinds.json
    assert serder.pvrsn == Vrsn_2_0 and serder.gvrsn == Vrsn_2_0
    assert serder.ked["i"] == hab.pre and serder.ked["q"]["i"] == hab.pre
    assert serder.ked["q"]["src"] == wit.pre


def test_w98_explicit_v2_version_without_kind_sends_json(monkeypatch, w98habs):
    hby, hab, wit = w98habs
    sent = _capture(monkeypatch)
    spy = hab.query = QuerySpy(hab)
    _drive(Poller(hab=hab, witness=wit.pre, topics=TOPICS, version=Vrsn_2_0))
    assert spy.calls == [dict(version=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json)]
    serder = _sentQuery(sent, wit)
    assert serder.kind == Kinds.json and serder.pvrsn == Vrsn_2_0


def test_w98_explicit_gvrsn_is_passed_through_with_the_json_default(monkeypatch, w98habs):
    hby, hab, wit = w98habs
    sent = _capture(monkeypatch)
    spy = hab.query = QuerySpy(hab)
    _drive(Poller(hab=hab, witness=wit.pre, topics=TOPICS, gvrsn=Vrsn_2_0))
    assert spy.calls == [dict(gvrsn=Vrsn_2_0, kind=Kinds.json)]
    serder = _sentQuery(sent, wit)
    assert serder.kind == Kinds.json and serder.gvrsn == Vrsn_2_0


@pytest.mark.parametrize("kind", [Kinds.json, Kinds.cesr])
def test_w98_explicit_kind_is_sent_unchanged(monkeypatch, w98habs, kind):
    hby, hab, wit = w98habs
    sent = _capture(monkeypatch)
    spy = hab.query = QuerySpy(hab)
    _drive(Poller(hab=hab, witness=wit.pre, topics=TOPICS, kind=kind))
    assert spy.calls == [dict(kind=kind)]
    serder = _sentQuery(sent, wit)
    assert serder.kind == kind and serder.pvrsn == Vrsn_2_0


def test_w98_explicit_v1_json_is_unchanged(monkeypatch, w98habs):
    hby, hab, wit = w98habs
    sent = _capture(monkeypatch)
    spy = hab.query = QuerySpy(hab)
    _drive(Poller(hab=hab, witness=wit.pre, topics=TOPICS, version=Vrsn_1_0, kind=Kinds.json))
    assert spy.calls == [dict(version=Vrsn_1_0, gvrsn=Vrsn_1_0, kind=Kinds.json)]
    serder = _sentQuery(sent, wit)
    assert serder.kind == Kinds.json and serder.pvrsn == Vrsn_1_0


def test_w98_v1_without_kind_gets_no_default_and_still_fails_once(monkeypatch, w98habs):
    """V1 is not V2: no kind is chosen for it, and the existing KindError
    (CESR is not a V1 kind) propagates after one attempt, nothing sent."""
    hby, hab, wit = w98habs
    sent = _capture(monkeypatch)
    spy = hab.query = QuerySpy(hab)
    with pytest.raises(KindError):
        _drive(Poller(hab=hab, witness=wit.pre, topics=TOPICS, version=Vrsn_1_0))
    assert spy.calls == [dict(version=Vrsn_1_0, gvrsn=Vrsn_1_0)]
    assert sent == []


def test_w98_a_failed_json_serialization_is_not_retried_as_another_kind_or_version(monkeypatch, w98habs):
    """V2 protocol with a V1 genus cannot serialize; the error propagates from the
    single JSON attempt with no fallback to CESR or V1, and nothing is sent."""
    hby, hab, wit = w98habs
    sent = _capture(monkeypatch)
    spy = hab.query = QuerySpy(hab)
    with pytest.raises(VersionError):
        _drive(Poller(hab=hab, witness=wit.pre, topics=TOPICS, version=Vrsn_2_0, gvrsn=Vrsn_1_0))
    assert spy.calls == [dict(version=Vrsn_2_0, gvrsn=Vrsn_1_0, kind=Kinds.json)]
    assert sent == []


def _groupHab(hby, mhab):
    """A GroupHab shell: Poller only reads pre, db and mhab from it. The group's
    own query must never be used; the member hab signs."""
    other = hby.makeHab(name="grp")
    ghab = object.__new__(GroupHab)
    ghab.pre, ghab.db, ghab.mhab = other.pre, hby.db, mhab

    def refuse(**kwa):
        raise AssertionError("GroupHab.query must not sign the mbx query")
    ghab.query = refuse
    return ghab


@pytest.mark.parametrize("kind", [None, Kinds.cesr])
def test_w98_group_hab_queries_through_its_member_hab(monkeypatch, w98habs, kind):
    hby, hab, wit = w98habs
    ghab = _groupHab(hby, hab)
    sent = _capture(monkeypatch)
    spy = hab.query = QuerySpy(hab)
    pkwa = {} if kind is None else dict(kind=kind)
    _drive(Poller(hab=ghab, witness=wit.pre, topics=TOPICS, **pkwa))
    expect = Kinds.json if kind is None else kind
    assert spy.calls == [dict(kind=expect)]
    serder = _sentQuery(sent, wit)
    assert serder.kind == expect
    assert serder.ked["i"] == hab.pre and serder.ked["q"]["i"] == ghab.pre


@pytest.mark.parametrize("dkwa, expect", [
    (dict(), dict(kind=Kinds.json)),
    (dict(version=Vrsn_2_0), dict(version=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json)),
    (dict(kind=Kinds.cesr), dict(kind=Kinds.cesr)),
    (dict(version=Vrsn_1_0, kind=Kinds.json), dict(version=Vrsn_1_0, gvrsn=Vrsn_1_0, kind=Kinds.json)),
])
def test_w98_mailbox_director_propagates_unchanged_to_its_pollers(monkeypatch, w98habs, dkwa, expect):
    hby, hab, wit = w98habs
    sent = _capture(monkeypatch)
    spy = hab.query = QuerySpy(hab)
    director = MailboxDirector(hby=hby, topics=TOPICS, **dkwa)
    director.addPoller(hab, witness=wit.pre)
    (poller,) = director.pollers
    assert (poller.version, poller.kind) == (dkwa.get("version"), dkwa.get("kind"))
    _drive(poller)
    assert spy.calls == [expect]
    assert _sentQuery(sent, wit).kind == expect["kind"]


# ---------------------------------------------------------------------------
# Round trip against a real witness on loopback: setupWitness serves HTTP on
# 127.0.0.1, Receiptor gives the witness the controller's KEL, the witness
# mailbox holds one stored message, and an unmodified Poller polls for it.
# ---------------------------------------------------------------------------

def _loopback(seeder, witnessPorter, monkeypatch, pkwa, *, until):
    clients = []
    realClient = indirecting.httpClient

    def keep(hab, wit):
        client, clientDoer = realClient(hab, wit)
        clients.append(client)
        return client, clientDoer
    monkeypatch.setattr(indirecting, "httpClient", keep)

    with openHby(name="wan", salt=Salter(raw=b'wann-the-witness').qb64) as witHby, \
            openHby(name="cal", salt=Salter(raw=b'0123456789abcdef').qb64) as calHby:
        ports, urls = witnessPorter("wan")
        mbx = Mailboxer(name="wan", temp=True)
        try:
            witDoers = setupWitness(alias="wan", hby=witHby, mbx=mbx, tcpPort=None,
                                    httpPort=ports["wan"]["http"], httpHost="127.0.0.1")
            witHab = witHby.habByName("wan")
            seeder.seedWitEnds(calHby.db, witHabs=[witHab], protocols=[Schemes.http], witnessUrls=urls)
            calHab = calHby.makeHab(name="cal", wits=[witHab.pre], toad=1)

            receiptor = Receiptor(hby=calHby)
            doist = doing.Doist(tock=0.03125, limit=20.0, doers=witDoers + [receiptor])
            doist.enter()
            try:
                receiptor.msgs.append(dict(pre=calHab.pre))
                deadline = time.monotonic() + 8.0
                while not receiptor.cues and time.monotonic() < deadline:
                    doist.recur()
                    time.sleep(doist.tock)
                assert calHab.pre in witHby.db.kevers        # the witness knows the controller

                mbx.storeMsg(topic=f"{calHab.pre}/receipt", msg=b'{"w98":"delivered"}')
                poller = Poller(hab=calHab, witness=witHab.pre, topics=TOPICS, **pkwa)
                doist.extend([poller])
                deadline = time.monotonic() + 8.0
                while not until(poller, clients) and time.monotonic() < deadline:
                    doist.recur()
                    time.sleep(doist.tock)
                tops = calHab.db.tops.get((calHab.pre, witHab.pre))
                return list(poller.msgs), (None if tops is None else dict(tops.topics)), clients
            finally:
                doist.exit()
        finally:
            mbx.close(clear=True)


@pytest.mark.parametrize("pkwa", [dict(), dict(version=Vrsn_2_0), dict(kind=Kinds.json)],
                         ids=["default", "version-v2", "explicit-json"])
def test_w98_poller_receives_a_stored_message_from_a_loopback_witness(seeder, witnessPorter, monkeypatch, pkwa):
    def delivered(poller, clients):           # the message, then the pinned topic index
        return bool(poller.msgs) and poller.hab.db.tops.get((poller.pre, poller.witness)) is not None
    msgs, tops, _ = _loopback(seeder, witnessPorter, monkeypatch, pkwa, until=delivered)
    assert msgs == [b'{"w98":"delivered"}']
    assert tops == {"/receipt": 0}


def test_w98_explicit_cesr_is_still_refused_by_a_loopback_witness(seeder, witnessPorter, monkeypatch):
    """Negative control: an explicit CESR-native query is sent as asked, the
    witness's HTTP intake refuses it with 400, and nothing is delivered."""
    def refused(poller, clients):
        return any(r.get("status") == 400 for c in clients for r in c.responses)
    msgs, tops, clients = _loopback(seeder, witnessPorter, monkeypatch, dict(kind=Kinds.cesr), until=refused)
    assert refused(None, clients)
    assert msgs == [] and tops is None


# ---------------------------------------------------------------------------
# The library path needs no CLI module: a fresh process with every keri.cli
# import refused builds and signs the default V2 query as JSON.
# ---------------------------------------------------------------------------

def test_w98_default_query_builds_with_keri_cli_poisoned(tmp_path):
    code = textwrap.dedent("""
        import importlib.abc, json, sys
        from collections import deque
        from types import SimpleNamespace
        class Block(importlib.abc.MetaPathFinder):
            def find_spec(self, name, path=None, target=None):
                if name == "keri.cli" or name.startswith("keri.cli."):
                    raise ImportError("keri.cli is poisoned in this process")
                return None
        sys.meta_path.insert(0, Block())
        from keri.core import SerderKERI
        from keri.app import openHby, indirecting
        sent = []
        client = SimpleNamespace(requests=[], events=deque())
        indirecting.httpClient = lambda hab, wit: (client, object())
        indirecting.createCESRRequest = lambda msg, client, dest=None: sent.append(bytes(msg))
        with openHby(name="w98cold") as hby:
            hab = hby.makeHab(name="cal")
            wit = hby.makeHab(name="wit", transferable=False)
            poller = indirecting.Poller(hab=hab, witness=wit.pre, topics=["/receipt"])
            poller.extend = poller.remove = lambda doers: None
            dog = poller.eventDo(tymth=None, tock=0.0)
            next(dog); next(dog)
            serder = SerderKERI(raw=sent[0])
            out = dict(kind=serder.kind, pvrsn=list(serder.pvrsn), topics=serder.ked["q"]["topics"])
        assert not [m for m in sys.modules if m == "keri.cli" or m.startswith("keri.cli.")]
        import keri
        out["keri"] = keri.__file__
        print(json.dumps(out))
    """)
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")}
    fallback = [x for x in (env.get("DYLD_FALLBACK_LIBRARY_PATH", ""), "/opt/homebrew/lib",
                            "/usr/local/lib", "/usr/lib") if x]
    import keri
    underTest = os.path.dirname(os.path.dirname(os.path.abspath(keri.__file__)))
    env.update(HOME=str(tmp_path), TMPDIR=str(tmp_path), PYTHONDONTWRITEBYTECODE="1",
               DYLD_FALLBACK_LIBRARY_PATH=":".join(fallback), PYTHONPATH=underTest)
    r = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, cwd=str(tmp_path),
                       env=env, timeout=120, stdin=subprocess.DEVNULL)
    assert r.returncode == 0, r.stderr[-800:]
    import json
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["keri"] == os.path.join(underTest, "keri", "__init__.py")
    assert out == dict(kind=Kinds.json, pvrsn=[2, 0], topics={"/receipt": 0}, keri=out["keri"])
