# -*- encoding: utf-8 -*-
"""
tests.app.test_mailbox_service module

W-102 (P7-M1-mailbox.md): the standalone M1 mailbox library.

S1: Mailboxer durable-delivery extensions (P7-M1-mailbox.md:124-138, 309-330).
One short mbx write transaction holds the payload, the exact next ordinal,
the m1seen. replay marker and the clock floor. Startup validation never
repairs. Legacy storeMsg is unchanged.
"""
import pytest

from keri.core import Diger, MtrDex
from keri.db import dbing
from keri.app import storing
from keri.app.storing import (Mailboxer, DeliveryCounts, DeliveryError, DeliveryUnprovisioned,
                              DeliveryIntegrityError, DeliveryDuplicate, DeliveryReplayFull,
                              DeliveryFull, DeliveryClockError)

T = 1_800_000_000_000_000          # UTC microseconds
SEC = 1_000_000
A, B, S = "BA" + "a" * 42, "BB" + "b" * 42, "BS" + "s" * 42   # shapes only; S1 does no crypto


def said(n):
    return "E" + format(n, "043d")


def onkey(topic, on):
    return dbing.onKey(topic, on)


@pytest.fixture
def mbx(tmp_path):
    """Persistent (non-temp) store so reopen proves durability."""
    m = Mailboxer(name="m1", headDirPath=str(tmp_path), temp=False, reopen=True)
    yield m
    m.close()


@pytest.fixture
def fast():
    """Temp store (sync off) for the capacity loops."""
    m = Mailboxer(name="m1cap", temp=True, reopen=True)
    m.initDelivery(now=T)
    yield m, m.loadDelivery(now=T)
    m.close(clear=True)


def rows(m):
    with m.env.begin() as txn:
        return ([bytes(k) for k, _ in txn.cursor(db=m.tpcs.sdb)],
                [bytes(k) for k, _ in txn.cursor(db=m.msgs.sdb)])


def append(m, counts, topic, msg, n, now=T, sender=S):
    return m.appendDelivery(topic=topic, msg=msg, sender=sender, said=said(n),
                            expiry=now + 30 * SEC, now=now, counts=counts)


# --- provisioning of the opt-in replay database -------------------------------

def test_s1_unprovisioned_store_refuses_and_writes_nothing(mbx):
    with pytest.raises(DeliveryUnprovisioned):
        mbx.loadDelivery(now=T)
    with pytest.raises(DeliveryUnprovisioned):
        mbx.appendDelivery(topic=f"{A}/receipt", msg=b"x", sender=S, said=said(1), expiry=T + 30 * SEC,
                           now=T, counts=DeliveryCounts())
    assert rows(mbx) == ([], [])
    with mbx.env.begin() as txn:                       # no m1seen. was created by the refusals
        assert txn.get(b"m1seen.") is None


def test_s1_init_creates_the_replay_db_once_with_the_floor(mbx):
    mbx.initDelivery(now=T)
    counts = mbx.loadDelivery(now=T)
    assert (counts.ordinals, counts.total, counts.size, counts.live) == ({}, 0, 0, 0)
    assert counts.floor == T
    with pytest.raises(DeliveryIntegrityError):        # never re-initialised in place
        mbx.initDelivery(now=T + SEC)


# --- append and read ----------------------------------------------------------

def test_s1_append_assigns_exact_ordinals_per_topic_and_reads_detached_copies(mbx):
    mbx.initDelivery(now=T)
    counts = mbx.loadDelivery(now=T)
    assert append(mbx, counts, f"{A}/receipt", b'{"x":1}', 1) == 0
    assert append(mbx, counts, f"{A}/receipt", b'{"y":2}', 2) == 1
    assert append(mbx, counts, f"{B}/receipt", b'{"z":3}', 3) == 0
    assert append(mbx, counts, f"{A}/replay", b'{"u":4}', 4) == 0
    assert counts.ordinals == {f"{A}/receipt": 2, f"{B}/receipt": 1, f"{A}/replay": 1}
    assert (counts.total, counts.size, counts.live) == (4, 28, 4)
    got = mbx.readDelivery(topic=f"{A}/receipt", on=1)
    assert got == b'{"y":2}' and type(got) is bytes
    assert mbx.readDelivery(topic=f"{A}/receipt", on=2) is None          # end of log
    assert mbx.readDelivery(topic=f"{A}/rec", on=0) is None              # never crosses a topic boundary


def test_s1_identical_payloads_are_counted_separately_and_share_one_body(mbx):
    mbx.initDelivery(now=T)
    counts = mbx.loadDelivery(now=T)
    assert append(mbx, counts, f"{A}/receipt", b"same", 1) == 0
    assert append(mbx, counts, f"{A}/receipt", b"same", 2) == 1
    assert (counts.total, counts.size) == (2, 8)
    tpcs, msgs = rows(mbx)
    assert len(tpcs) == 2 and len(msgs) == 1


def test_s1_duplicate_marker_is_refused_without_any_write(mbx):
    mbx.initDelivery(now=T)
    counts = mbx.loadDelivery(now=T)
    append(mbx, counts, f"{A}/receipt", b"one", 1)
    before = rows(mbx)
    with pytest.raises(DeliveryDuplicate):
        append(mbx, counts, f"{A}/receipt", b"two", 1)
    assert rows(mbx) == before and counts.total == 1 and counts.live == 1


def test_s1_query_markers_consume_without_delivery(mbx):
    mbx.initDelivery(now=T)
    counts = mbx.loadDelivery(now=T)
    mbx.consumeReplay(sender=A, ilk="qry", said=said(9), expiry=T + 30 * SEC, now=T, counts=counts)
    with pytest.raises(DeliveryDuplicate):
        mbx.consumeReplay(sender=A, ilk="qry", said=said(9), expiry=T + 30 * SEC, now=T, counts=counts)
    mbx.consumeReplay(sender=A, ilk="exn", said=said(9), expiry=T + 30 * SEC, now=T, counts=counts)
    assert counts.live == 2 and rows(mbx) == ([], [])


def test_s1_clock_rollback_below_the_floor_is_refused_and_persists(tmp_path):
    m = Mailboxer(name="m1", headDirPath=str(tmp_path), temp=False, reopen=True)
    m.initDelivery(now=T)
    counts = m.loadDelivery(now=T)
    append(m, counts, f"{A}/receipt", b"x", 1, now=T + 5 * SEC)
    assert counts.floor == T + 5 * SEC
    with pytest.raises(DeliveryClockError):
        append(m, counts, f"{A}/receipt", b"y", 2, now=T + 4 * SEC)
    m.close()
    m = Mailboxer(name="m1", headDirPath=str(tmp_path), temp=False, reopen=True)
    try:
        with pytest.raises(DeliveryClockError):             # the stored high-water time survives restart
            m.loadDelivery(now=T + 4 * SEC)
        counts = m.loadDelivery(now=T + 6 * SEC)
        assert counts.floor == T + 5 * SEC and counts.total == 1 and counts.live == 1
        assert m.readDelivery(topic=f"{A}/receipt", on=0) == b"x"
    finally:
        m.close()


def test_s1_crash_inside_the_transaction_leaves_neither_record(mbx, monkeypatch):
    mbx.initDelivery(now=T)
    counts = mbx.loadDelivery(now=T)
    append(mbx, counts, f"{A}/receipt", b"kept", 1)
    before = rows(mbx)

    class Crash(Exception):
        pass

    def boom(*a, **k):
        raise Crash()
    monkeypatch.setattr(storing, "_deliveryCommitHook", boom)     # fires after every put, before commit
    with pytest.raises(Crash):
        append(mbx, counts, f"{A}/receipt", b"lost", 2)
    monkeypatch.undo()
    assert rows(mbx) == before
    assert counts.ordinals == {f"{A}/receipt": 1} and counts.total == 1 and counts.live == 1
    assert mbx.loadDelivery(now=T).live == 1                       # the marker did not commit either
    assert append(mbx, counts, f"{A}/receipt", b"next", 2) == 1    # the same SAID is now accepted


def test_s1_a_conflicting_existing_body_is_never_overwritten(mbx):
    mbx.initDelivery(now=T)
    counts = mbx.loadDelivery(now=T)
    digb = Diger(ser=b"payload", code=MtrDex.Blake3_256).qb64b
    with mbx.env.begin(write=True) as txn:
        txn.put(digb, b"different", db=mbx.msgs.sdb)               # body under the digest of other bytes
    with pytest.raises(DeliveryIntegrityError):
        append(mbx, counts, f"{A}/receipt", b"payload", 1)
    with mbx.env.begin() as txn:
        assert bytes(txn.get(digb, db=mbx.msgs.sdb)) == b"different"
    assert rows(mbx)[0] == [] and counts.total == 0


def test_s1_legacy_store_msg_is_unchanged(mbx):
    assert mbx.storeMsg(topic=f"{A}/receipt", msg=b"legacy") is True
    assert list(mbx.cloneTopicIter(f"{A}/receipt")) == [(0, f"{A}/receipt", b"legacy")]


# --- capacity: each limit at the limit and at limit + 1 ------------------------

def test_s1_per_topic_cap_is_256(fast):
    m, counts = fast
    for n in range(256):
        assert append(m, counts, f"{A}/receipt", b"m%d" % n, n) == n
    with pytest.raises(DeliveryFull):
        append(m, counts, f"{A}/receipt", b"over", 256)
    assert counts.ordinals[f"{A}/receipt"] == 256 and counts.live == 256
    assert append(m, counts, f"{A}/replay", b"other", 257) == 0


def test_s1_total_cap_is_4096(fast):
    m, counts = fast
    n = 0
    for t in range(16):
        for _ in range(256):
            append(m, counts, f"{A}/t{t}", b"m", n)
            n += 1
    assert counts.total == 4096
    with pytest.raises(DeliveryReplayFull):                # 4096 live markers fill first
        append(m, counts, f"{B}/receipt", b"over", n)
    later = T + 31 * SEC
    assert m.pruneReplay(now=later, counts=counts) == 16   # bounded pruning
    with pytest.raises(DeliveryFull):
        append(m, counts, f"{B}/receipt", b"over", n, now=later)
    assert counts.total == 4096


def test_s1_byte_cap_is_16_mib(fast):
    m, counts = fast
    big = b"x" * 8192
    for n in range(2048):
        append(m, counts, f"{A}/t{n // 256}", big[:-len(str(n))] + str(n).encode(), n)
    assert counts.size == 16 * 1024 * 1024
    with pytest.raises(DeliveryFull):
        append(m, counts, f"{B}/receipt", b"y", 2048)


def test_s1_replay_cap_is_4096_live_markers(fast):
    m, counts = fast
    for n in range(4096):
        m.consumeReplay(sender=A, ilk="qry", said=said(n), expiry=T + 30 * SEC, now=T, counts=counts)
    with pytest.raises(DeliveryReplayFull):
        m.consumeReplay(sender=A, ilk="qry", said=said(4096), expiry=T + 30 * SEC, now=T, counts=counts)
    assert counts.live == 4096


def test_s1_pruning_is_bounded_and_keeps_live_markers(fast):
    m, counts = fast
    for n in range(20):
        m.consumeReplay(sender=A, ilk="qry", said=said(n), expiry=T + n * SEC, now=T, counts=counts)
    assert m.pruneReplay(now=T + 100 * SEC, counts=counts) == 16
    assert m.pruneReplay(now=T + 100 * SEC, counts=counts) == 4
    for n in range(5):
        m.consumeReplay(sender=A, ilk="qry", said=said(100 + n), expiry=T + 200 * SEC, now=T + 100 * SEC,
                        counts=counts)
    assert m.pruneReplay(now=T + 150 * SEC, counts=counts) == 0
    assert counts.live == 5


# --- startup validation never repairs ------------------------------------------

def corrupt(m, how):
    topic = f"{A}/receipt"
    with m.env.begin(write=True) as txn:
        if how == "gap":
            txn.put(onkey(topic, 2), Diger(ser=b"g", code=MtrDex.Blake3_256).qb64b, db=m.tpcs.sdb)
            txn.put(Diger(ser=b"g", code=MtrDex.Blake3_256).qb64b, b"g", db=m.msgs.sdb)
        elif how == "dangling":
            txn.put(onkey(topic, 1), Diger(ser=b"nobody", code=MtrDex.Blake3_256).qb64b, db=m.tpcs.sdb)
        elif how == "orphan":
            txn.put(Diger(ser=b"orphan", code=MtrDex.Blake3_256).qb64b, b"orphan", db=m.msgs.sdb)
        elif how == "digest":
            digb = Diger(ser=b"first", code=MtrDex.Blake3_256).qb64b
            txn.put(digb, b"tampered", db=m.msgs.sdb)
        elif how == "utf8":
            bad = b"\xff\xfe"
            digb = Diger(ser=bad, code=MtrDex.Blake3_256).qb64b
            txn.put(onkey(topic, 1), digb, db=m.tpcs.sdb)
            txn.put(digb, bad, db=m.msgs.sdb)
        elif how == "keyshape":
            txn.put(b"no-ordinal-here", Diger(ser=b"first", code=MtrDex.Blake3_256).qb64b, db=m.tpcs.sdb)
        elif how == "marker":
            txn.put(b"not a marker", b"\x00" * 8, db=m.env.open_db(b"m1seen.", txn=txn, create=False))


@pytest.mark.parametrize("how", ["gap", "dangling", "orphan", "digest", "utf8", "keyshape", "marker"])
def test_s1_startup_refuses_inconsistent_state_and_never_repairs(mbx, how):
    mbx.initDelivery(now=T)
    counts = mbx.loadDelivery(now=T)
    append(mbx, counts, f"{A}/receipt", b"first", 1)
    corrupt(mbx, how)
    with mbx.env.begin() as txn:
        snapshot = sorted((bytes(k), bytes(v)) for k, v in txn.cursor(db=mbx.tpcs.sdb))
        snapshot += sorted((bytes(k), bytes(v)) for k, v in txn.cursor(db=mbx.msgs.sdb))
    with pytest.raises(DeliveryIntegrityError):
        mbx.loadDelivery(now=T)
    with mbx.env.begin() as txn:
        after = sorted((bytes(k), bytes(v)) for k, v in txn.cursor(db=mbx.tpcs.sdb))
        after += sorted((bytes(k), bytes(v)) for k, v in txn.cursor(db=mbx.msgs.sdb))
    assert after == snapshot


def test_s1_startup_refuses_more_than_4096_index_entries(fast):
    m, counts = fast
    for t in range(16):
        for n in range(256):
            m.tpcs.append(keys=f"{A}/t{t}", val=Diger(ser=b"m", code=MtrDex.Blake3_256).qb64b)
    m.msgs.pin(keys=Diger(ser=b"m", code=MtrDex.Blake3_256).qb64b, val=b"m")
    assert m.loadDelivery(now=T).total == 4096
    m.tpcs.append(keys=f"{A}/t16", val=Diger(ser=b"m", code=MtrDex.Blake3_256).qb64b)
    with pytest.raises(DeliveryIntegrityError):
        m.loadDelivery(now=T)


def test_s1_errors_are_one_family():
    for klas in (DeliveryUnprovisioned, DeliveryIntegrityError, DeliveryDuplicate, DeliveryReplayFull,
                 DeliveryFull, DeliveryClockError):
        assert issubclass(klas, DeliveryError)


# =============================================================================
# S2: policy, provisioning and the live deny control (P7-M1-mailbox.md:191-276)
# =============================================================================

import json
import os
import stat
from dataclasses import FrozenInstanceError

from keri.kering import Roles
from keri.core import Salter, Kevery, Parser
from keri.core import routing
from keri.app import habbing, openHby
from keri.app.configing import Configer
from keri.app import mailboxing
from keri.app.mailboxing import (MailboxPolicyError, MailboxPartialError, Binding, Grant,
                                 decodeBinding, readMailboxPolicy, assertWitnessEligible,
                                 provisionMailbox, readMailboxDeny, publishMailboxDeny,
                                 checkMailboxProvisioned)

TOPICS6 = ["/challenge", "/credential", "/delegate", "/multisig", "/receipt", "/replay"]
EPOCH1, EPOCH2 = "0" * 31 + "1", "0" * 31 + "2"


def _ingest(db, msgs, local=False):
    rvy = routing.Revery(db=db)
    kvy = Kevery(db=db, lax=False, local=local, rvy=rvy)
    kvy.registerReplyRoutes(router=rvy.rtr)
    Parser(framed=True, kvy=kvy, rvy=rvy).parse(ims=bytearray(msgs))


class World:
    """M local in a fresh persistent root R; A, B, S remote nontransferable.
    A and B each grant M the mailbox role; M has its controller grant and an
    exact HTTP location. Everything is ingested by normal KERI processing."""

    def __init__(self, tmp, port=5631, url=None):
        self.root = os.path.join(str(tmp), "R")
        os.mkdir(self.root, 0o700)
        self.port = port
        self.hby = habbing.Habery(name="post", base="east", temp=False, headDirPath=self.root,
                                  cf=Configer(name="post", base="east", temp=False, reopen=True,
                                              headDirPath=self.root),
                                  salt=Salter(raw=b"w102-m-salt-0001").qb64)
        self.hab = self.hby.makeHab(name="box", transferable=False)
        self.M = self.hab.pre
        self.mbx = storing.Mailboxer(name="box", base="east", headDirPath=self.root, temp=False)
        self.remotes = {}
        for n, tag in enumerate(("A", "B", "S")):
            rhby = habbing.Habery(name=f"r{tag}", temp=True, salt=Salter(raw=b"w102-remotes-%03d" % n).qb64)
            self.remotes[tag] = (rhby, rhby.makeHab(name=tag, transferable=False))
        self.A, self.B, self.S = (self.remotes[t][1].pre for t in ("A", "B", "S"))
        for tag in ("A", "B", "S"):
            _ingest(self.hby.db, self.remotes[tag][1].msgOwnInception(framed=True))
        self.grantMailbox("A")
        self.grantMailbox("B")
        _ingest(self.hby.db, self.hab.makeEndRole(eid=self.M, role=Roles.controller), local=True)
        _ingest(self.hby.db, self.hab.makeLocScheme(url=url or f"http://127.0.0.1:{port}/"), local=True)

    def grantMailbox(self, tag, allow=True):
        _ingest(self.hby.db, self.remotes[tag][1].makeEndRole(eid=self.M, role=Roles.mailbox, allow=allow))

    def endSaid(self, tag):
        return self.hby.db.eans.get(keys=(getattr(self, tag), Roles.mailbox, self.M)).qb64

    def binding(self, epoch=EPOCH1):
        st = os.stat(self.root, follow_symlinks=False)
        return dict(v=1, role="mailbox", root=self.root, name="post", base="east", alias="box", aid=self.M,
                    root_dev=st.st_dev, root_ino=st.st_ino, epoch=epoch)

    def grants(self):
        return [dict(recipient=r, end_said=self.endSaid(t), senders=[self.S], topics=tp)
                for t, r, tp in sorted((("A", self.A, ["/receipt", "/replay"]), ("B", self.B, ["/receipt"])),
                                       key=lambda x: x[1])]

    def provision(self, **kw):
        return provisionMailbox(db=self.hby.db, mbx=self.mbx, binding=kw.pop("binding", self.binding()),
                                grants=kw.pop("grants", self.grants()), **kw)

    def deny(self):
        with open(os.path.join(self.root, "mailbox-deny.json"), "rb") as f:
            return f.read()

    def close(self):
        self.mbx.close()
        self.hby.close()
        for rhby, _ in self.remotes.values():
            rhby.close(clear=True)


@pytest.fixture
def world(tmp_path):
    w = World(tmp_path)
    yield w
    w.close()


def policyRaw(binding, grants):
    doc = dict(binding, grants=grants)
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


GOOD_GRANTS = [dict(recipient="B" + "a" * 43, end_said="E" + "a" * 43, senders=["B" + "s" * 43],
                    topics=["/receipt", "/replay"])]
GOOD_BINDING = dict(v=1, role="mailbox", root="/R", name="post", base="east", alias="box", aid="B" + "m" * 43,
                    root_dev=1, root_ino=2, epoch=EPOCH1)


def test_s2_binding_decodes_to_immutable_copies():
    b = decodeBinding(policyRaw(GOOD_BINDING, GOOD_GRANTS))
    assert isinstance(b, Binding) and isinstance(b.grants[0], Grant)
    assert b.grants[0].topics == ("/receipt", "/replay") and b.grants[0].senders == ("B" + "s" * 43,)
    with pytest.raises(FrozenInstanceError):
        b.epoch = EPOCH2


def _mutate(fn):
    b, g = dict(GOOD_BINDING), [dict(x) for x in GOOD_GRANTS]
    fn(b, g)
    return policyRaw(b, g)


BAD_POLICIES = {
    "bom": b"\xef\xbb\xbf" + policyRaw(GOOD_BINDING, GOOD_GRANTS),
    "trailing": policyRaw(GOOD_BINDING, GOOD_GRANTS) + b" ",
    "leading": b" " + policyRaw(GOOD_BINDING, GOOD_GRANTS),
    "float": policyRaw(GOOD_BINDING, GOOD_GRANTS).replace(b'"v":1', b'"v":1.0'),
    "nan": policyRaw(GOOD_BINDING, GOOD_GRANTS).replace(b'"root_dev":1', b'"root_dev":NaN'),
    "dupkey": policyRaw(GOOD_BINDING, GOOD_GRANTS).replace(b'"v":1', b'"v":1,"v":1'),
    "notutf8": policyRaw(GOOD_BINDING, GOOD_GRANTS).replace(b'"post"', b'"p\xffst"'),
    "oversize": policyRaw(dict(GOOD_BINDING, name="n" * 65536), GOOD_GRANTS),
    "extra": _mutate(lambda b, g: b.update(extra=1)),
    "missing": _mutate(lambda b, g: b.pop("alias")),
    "bool-int": _mutate(lambda b, g: b.update(root_dev=True)),
    "negative": _mutate(lambda b, g: b.update(root_ino=-1)),
    "v2": _mutate(lambda b, g: b.update(v=2)),
    "role": _mutate(lambda b, g: b.update(role="witness")),
    "epoch-upper": _mutate(lambda b, g: b.update(epoch="A" * 32)),
    "epoch-short": _mutate(lambda b, g: b.update(epoch="0" * 31)),
    "no-grants": _mutate(lambda b, g: g.clear()),
    "33-grants": _mutate(lambda b, g: g.extend(dict(g[0], recipient="C" + format(n, "043d"))
                                               for n in range(32))),
    "grant-extra": _mutate(lambda b, g: g[0].update(x=1)),
    "dup-recipient": _mutate(lambda b, g: g.append(dict(g[0]))),
    "unsorted-recipients": _mutate(lambda b, g: g.insert(0, dict(g[0], recipient="C" + "a" * 43))),
    "no-senders": _mutate(lambda b, g: g[0].update(senders=[])),
    "17-senders": _mutate(lambda b, g: g[0].update(senders=sorted("D" + format(n, "043d")
                                                                  for n in range(17)))),
    "unsorted-senders": _mutate(lambda b, g: g[0].update(senders=["Dz" + "a" * 42, "Da" + "a" * 42])),
    "bad-topic": _mutate(lambda b, g: g[0].update(topics=["/oobi"])),
    "bare-topic": _mutate(lambda b, g: g[0].update(topics=["receipt"])),
    "unsorted-topics": _mutate(lambda b, g: g[0].update(topics=["/replay", "/receipt"])),
    "dup-topics": _mutate(lambda b, g: g[0].update(topics=["/receipt", "/receipt"])),
    "no-topics": _mutate(lambda b, g: g[0].update(topics=[])),
    "array": b"[]",
}


@pytest.mark.parametrize("name", sorted(BAD_POLICIES))
def test_s2_binding_decoder_is_closed_and_strict(name):
    with pytest.raises(MailboxPolicyError):
        decodeBinding(BAD_POLICIES[name])


def _dbcount(env):
    with env.begin() as txn:
        return sorted(bytes(k) for k, _ in txn.cursor())


def test_s2_absent_policy_is_none_and_creates_nothing(world):
    before = _dbcount(world.hby.db.env)
    assert readMailboxPolicy(world.hby.db) is None
    assertWitnessEligible(world.hby.db)
    assert _dbcount(world.hby.db.env) == before and b"m1policy." not in before


@pytest.mark.parametrize("raw", [b"", b"{}", b"not json"])
def test_s2_present_policy_even_corrupt_forbids_witness_and_fails_closed(world, raw):
    with world.hby.db.env.begin(write=True) as txn:
        db = world.hby.db.env.open_db(b"m1policy.", txn=txn, create=True)
        if raw:
            txn.put(b"binding", raw, db=db)
    with pytest.raises(MailboxPolicyError):
        readMailboxPolicy(world.hby.db)
    with pytest.raises(MailboxPolicyError):
        assertWitnessEligible(world.hby.db)


def test_s2_first_provisioning_writes_policy_then_replay_db_then_deny(world):
    binding = world.provision()
    assert binding.aid == world.M and binding.epoch == EPOCH1
    assert readMailboxPolicy(world.hby.db) == binding
    assert world.mbx.loadDelivery(now=T).live == 0
    raw = world.deny()
    assert json.loads(raw) == dict(v=1, epoch=EPOCH1, revoked=[])
    st = os.stat(os.path.join(world.root, "mailbox-deny.json"), follow_symlinks=False)
    assert stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1 and st.st_uid == os.geteuid()
    assert checkMailboxProvisioned(db=world.hby.db, mbx=world.mbx) == binding
    with pytest.raises(MailboxPolicyError):
        assertWitnessEligible(world.hby.db)


def test_s2_interrupted_provisioning_is_quarantined_not_completed(world, monkeypatch):
    def crash(self, **kw):
        raise RuntimeError("crash after the Baser reservation")
    monkeypatch.setattr(storing.Mailboxer, "initDelivery", crash)
    with pytest.raises(RuntimeError):
        world.provision()
    monkeypatch.undo()
    assert not os.path.exists(os.path.join(world.root, "mailbox-deny.json"))
    with pytest.raises(MailboxPartialError):
        checkMailboxProvisioned(db=world.hby.db, mbx=world.mbx)
    with pytest.raises(MailboxPolicyError):                  # no auto-completion on a second run
        world.provision()
    with pytest.raises(storing.DeliveryUnprovisioned):
        world.mbx.loadDelivery(now=T)


GRANT_FAULTS = {
    "end-said": lambda w, g: g[0].update(end_said="E" + "x" * 43),
    "unknown-sender": lambda w, g: g[0].update(senders=sorted([w.S, "B" + "z" * 43])),
    "recipient-is-local": lambda w, g: g.__setitem__(0, dict(g[0], recipient=w.M)),
}


@pytest.mark.parametrize("fault", sorted(GRANT_FAULTS))
def test_s2_provisioning_refuses_bad_grant_evidence_before_any_write(world, fault):
    grants = world.grants()
    GRANT_FAULTS[fault](world, grants)
    grants.sort(key=lambda g: g["recipient"])
    before = _dbcount(world.hby.db.env)
    with pytest.raises(MailboxPolicyError):
        world.provision(grants=grants)
    assert _dbcount(world.hby.db.env) == before
    assert not os.path.exists(os.path.join(world.root, "mailbox-deny.json"))


def test_s2_a_cut_grant_is_refused(world):
    world.grantMailbox("B", allow=False)                    # B cuts M
    with pytest.raises(MailboxPolicyError):
        world.provision()


def test_s2_a_self_asserted_grant_is_refused(world):
    """M cannot grant itself the mailbox role for A: the reply must be A's."""
    grants = world.grants()
    _ingest(world.hby.db, world.hab.makeEndRole(eid=world.M, role=Roles.mailbox), local=True)
    grants.append(dict(recipient=world.M, end_said=world.hby.db.eans.get(
        keys=(world.M, Roles.mailbox, world.M)).qb64, senders=[world.S], topics=["/receipt"]))
    grants.sort(key=lambda g: g["recipient"])
    with pytest.raises(MailboxPolicyError):
        world.provision(grants=grants)


BINDING_FAULTS = {
    "aid": lambda w, b: b.update(aid=w.A),
    "alias": lambda w, b: b.update(alias="nobox"),
    "name": lambda w, b: b.update(name="other"),
    "base": lambda w, b: b.update(base="west"),
    "root": lambda w, b: b.update(root=w.root + "/../R"),
    "inode": lambda w, b: b.update(root_ino=b["root_ino"] + 1),
}


@pytest.mark.parametrize("fault", sorted(BINDING_FAULTS))
def test_s2_provisioning_refuses_a_binding_that_does_not_match_the_stores(world, fault):
    binding = world.binding()
    BINDING_FAULTS[fault](world, binding)
    with pytest.raises(MailboxPolicyError):
        world.provision(binding=binding)
    assert readMailboxPolicy(world.hby.db) is None


def test_s2_provisioning_refuses_a_transferable_or_second_local_identifier(tmp_path):
    w = World(tmp_path)
    try:
        w.hby.makeHab(name="other", transferable=False)
        with pytest.raises(MailboxPolicyError):
            w.provision()
    finally:
        w.close()


def test_s2_provisioning_refuses_witness_history_and_existing_markers(world):
    world.mbx.storeMsg(topic=f"{world.A}/receipt", msg=b"history")
    with pytest.raises(MailboxPolicyError):
        world.provision()
    assert readMailboxPolicy(world.hby.db) is None


def test_s2_revision_needs_the_exact_epoch_and_preserves_delivery_state(world):
    world.provision()
    counts = world.mbx.loadDelivery(now=T)
    world.mbx.appendDelivery(topic=f"{world.A}/receipt", msg=b"kept", sender=world.S, said=said(1),
                             expiry=T + 30 * SEC, now=T, counts=counts)
    publishMailboxDeny(root=world.root, epoch=EPOCH1, revoked=[world.B])
    with pytest.raises(MailboxPolicyError):                  # wrong expected epoch
        world.provision(binding=world.binding(EPOCH2), expected_epoch=EPOCH2)
    with pytest.raises(MailboxPolicyError):                  # epoch must be fresh
        world.provision(binding=world.binding(EPOCH1), expected_epoch=EPOCH1)
    moved = dict(world.binding(EPOCH2), alias="box2")
    with pytest.raises(MailboxPolicyError):                  # identity fields are immutable
        world.provision(binding=moved, expected_epoch=EPOCH1)
    revised = world.provision(binding=world.binding(EPOCH2), expected_epoch=EPOCH1)
    assert revised.epoch == EPOCH2 and readMailboxPolicy(world.hby.db) == revised
    assert json.loads(world.deny()) == dict(v=1, epoch=EPOCH2, revoked=[world.B])   # denials carried
    assert world.mbx.readDelivery(topic=f"{world.A}/receipt", on=0) == b"kept"
    assert world.mbx.loadDelivery(now=T).live == 1
    third = world.provision(binding=world.binding("0" * 31 + "3"), expected_epoch=EPOCH2, clear=[world.B])
    assert json.loads(world.deny())["revoked"] == [] and third.epoch.endswith("3")


# --- the live deny control -----------------------------------------------------

def denyPath(w):
    return os.path.join(w.root, "mailbox-deny.json")


def writeDeny(w, raw, mode=0o600):
    p = denyPath(w)
    if os.path.lexists(p):
        os.unlink(p)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    os.write(fd, raw)
    os.close(fd)
    os.chmod(p, mode)


def test_s2_deny_reader_returns_the_revoked_set_and_latches(world):
    binding = world.provision()
    assert readMailboxDeny(binding=binding) == frozenset()
    publishMailboxDeny(root=world.root, epoch=EPOCH1, revoked=[world.A])
    latched = readMailboxDeny(binding=binding)
    assert latched == frozenset({world.A})
    with pytest.raises(MailboxPolicyError):                  # live denials never narrow
        publishMailboxDeny(root=world.root, epoch=EPOCH1, revoked=[])
    assert readMailboxDeny(binding=binding, latched=latched) == latched


DENY_FAULTS = {
    "missing": lambda w: os.unlink(denyPath(w)),
    "mode-0644": lambda w: writeDeny(w, json.dumps(dict(v=1, epoch=EPOCH1, revoked=[])).encode(), 0o644),
    "symlink": lambda w: (os.rename(denyPath(w), denyPath(w) + ".real"), os.symlink(denyPath(w) + ".real",
                                                                                    denyPath(w))),
    "hardlink": lambda w: os.link(denyPath(w), denyPath(w) + ".second"),
    "epoch": lambda w: writeDeny(w, json.dumps(dict(v=1, epoch=EPOCH2, revoked=[])).encode()),
    "unknown-recipient": lambda w: writeDeny(w, json.dumps(dict(v=1, epoch=EPOCH1,
                                                                revoked=["B" + "z" * 43])).encode()),
    "unsorted": lambda w: writeDeny(w, json.dumps(dict(v=1, epoch=EPOCH1,
                                                       revoked=sorted([w.A, w.B], reverse=True))).encode()),
    "extra-key": lambda w: writeDeny(w, json.dumps(dict(v=1, epoch=EPOCH1, revoked=[], x=1)).encode()),
    "oversize": lambda w: writeDeny(w, b'{"epoch":"' + EPOCH1.encode() + b'","revoked":[],"v":1}' + b" " * 4096),
    "directory": lambda w: (os.unlink(denyPath(w)), os.mkdir(denyPath(w), 0o700)),
}


@pytest.mark.parametrize("fault", sorted(DENY_FAULTS))
def test_s2_deny_reader_fails_closed(world, fault):
    binding = world.provision()
    DENY_FAULTS[fault](world)
    with pytest.raises(MailboxPolicyError):
        readMailboxDeny(binding=binding)


def test_s2_deny_rollback_below_the_latched_set_fails_closed(world):
    binding = world.provision()
    publishMailboxDeny(root=world.root, epoch=EPOCH1, revoked=[world.A])
    latched = readMailboxDeny(binding=binding)
    writeDeny(world, json.dumps(dict(v=1, epoch=EPOCH1, revoked=[])).encode())   # owner restores a backup
    with pytest.raises(MailboxPolicyError):
        readMailboxDeny(binding=binding, latched=latched)


def test_s2_deny_publish_is_superset_only_and_atomic(world):
    world.provision()
    publishMailboxDeny(root=world.root, epoch=EPOCH1, revoked=[world.A])
    with pytest.raises(MailboxPolicyError):
        publishMailboxDeny(root=world.root, epoch=EPOCH1, revoked=[])
    publishMailboxDeny(root=world.root, epoch=EPOCH1, revoked=[world.A, world.B])
    assert json.loads(world.deny())["revoked"] == sorted([world.A, world.B])
    assert sorted(os.listdir(world.root)) == ["keri", "mailbox-deny.json"]     # no temporary left


def test_s2_deny_file_changed_during_the_read_fails_closed(world, monkeypatch):
    binding = world.provision()
    real = os.read

    def racing(fd, n):
        data = real(fd, n)
        os.utime(denyPath(world), ns=(1, 1))                 # timestamps move between the two fstats
        return data
    monkeypatch.setattr(mailboxing.os, "read", racing)
    with pytest.raises(MailboxPolicyError):
        readMailboxDeny(binding=binding)


# --- grant evidence tampered directly in Baser (each check on its own) ----------

from keri.recording import EndpointRecord
from keri.core import Diger as _Diger


def _tamperEnd(w, **fields):
    keys = (w.B, Roles.mailbox, w.M)
    rec = w.hby.db.ends.get(keys=keys)
    w.hby.db.ends.pin(keys=keys, val=EndpointRecord(**dict(rec.__dict__, **fields)))


EVIDENCE_TAMPERS = {
    "allowed-false": lambda w: _tamperEnd(w, allowed=False),
    "enabled-false": lambda w: _tamperEnd(w, enabled=False),
    "ean-repinned": lambda w: w.hby.db.eans.pin(keys=(w.B, Roles.mailbox, w.M),
                                                val=_Diger(ser=b"other reply", code=MtrDex.Blake3_256)),
    "signature-removed": lambda w: w.hby.db.scgs.rem(keys=(w.endSaid("B"),)),
    "signature-forged": lambda w: (
        w.hby.db.scgs.rem(keys=(w.endSaid("B"),)),
        w.hby.db.scgs.put(keys=(w.endSaid("B"),),
                          vals=[(w.remotes["B"][1].kever.verfers[0],
                                 w.remotes["B"][1].sign(ser=b"not the reply", indexed=False)[0])])),
}


@pytest.mark.parametrize("tamper", sorted(EVIDENCE_TAMPERS))
def test_s2_each_grant_evidence_check_refuses_on_its_own(world, tamper):
    grants = world.grants()                     # computed from intact evidence first
    EVIDENCE_TAMPERS[tamper](world)
    with pytest.raises(MailboxPolicyError):
        world.provision(grants=grants)
    assert readMailboxPolicy(world.hby.db) is None


def test_s2_a_tcp_location_is_refused(world):
    _ingest(world.hby.db, world.hab.makeLocScheme(url="tcp://127.0.0.1:5632/", scheme="tcp"), local=True)
    with pytest.raises(MailboxPolicyError):
        world.provision()


@pytest.mark.parametrize("url", ["http://0.0.0.0:5631/", "https://127.0.0.1:5631/", "http://127.0.0.1:0/",
                                 "http://127.0.0.1:5631/path"])
def test_s2_a_non_loopback_http_location_is_refused(tmp_path, url):
    w = World(tmp_path, url=url)
    try:
        with pytest.raises(MailboxPolicyError):
            w.provision()
    finally:
        w.close()


# =============================================================================
# S3: the request plane (authentication, freshness, forward, read, discovery)
# =============================================================================

import datetime
import time

from keri.core import SerderKERI, eventing as _eventing
from keri.kering import Kinds, Version, Vrsn_1_0
from keri.app.forwarding import introduce, serializeParsedSubstream
from keri.app.mailboxing import MailboxService, Reply

CESR = "application/cesr"


def _stamp(us):
    return datetime.datetime.fromtimestamp(us / 1e6, tz=datetime.timezone.utc).isoformat(timespec="microseconds")


class Clock:
    """Injected UTC microseconds and monotonic seconds."""

    def __init__(self):
        self.utc = time.time_ns() // 1000
        self.mono = 1000.0
        self.ticks = []          # per-tick hooks, as the transport calls them

    def tick(self):
        for hook in self.ticks:
            hook()

    def now(self):
        return self.utc

    def monotonic(self):
        return self.mono

    def advance(self, seconds):
        self.utc += int(seconds * 1e6)
        self.mono += seconds


def split(msg):
    """Body and attachments as HTTPMessenger sends them."""
    msg = bytes(msg)
    serder = SerderKERI(raw=msg)
    return serder.raw, msg[serder.size:]


def request(world, msg, *, dest=None, ctype=CESR, extra=(), drop=(), body=None, atc=None):
    raw, attach = split(msg)
    body = raw if body is None else body
    attach = attach if atc is None else atc
    headers = [("Content-Type", ctype), ("Content-Length", str(len(body))),
               ("CESR-ATTACHMENT", attach.decode()), ("CESR-DESTINATION", world.M if dest is None else dest)]
    headers = [h for h in headers if h[0] not in drop] + list(extra)
    return dict(headers=headers, body=body)


def qryMsg(world, tag, topics, *, pre=None, src=None, stamp=None, kind=Kinds.json, route="mbx", version=Version):
    hab = world.remotes[tag][1]
    q = dict(pre=pre or hab.pre, topics=topics)
    return hab.query(pre=pre or hab.pre, src=src or world.M, route=route, query=q, kind=kind, version=version,
                     stamp=stamp)


def childMsg(world, tag="S", url="http://127.0.0.1:9/"):
    return bytearray(world.remotes[tag][1].makeLocScheme(url=url))


def fwdMsg(world, tag="S", recp=None, topic="receipt", *, child=None, stamp=None, evt=None, route="/fwd",
           nests=None):
    hab = world.remotes[tag][1]
    child = childMsg(world) if child is None else child
    cs = SerderKERI(raw=bytes(child))
    if nests is None:
        parsed = Parser(version=Version).parse(ims=bytearray(child), framed=True, processive=False)
        nests = [serializeParsedSubstream(parsed[0], gvrsn=Version)]
    fwd = _eventing.exchange(sender=hab.pre, route=route, modifiers=dict(pre=recp or world.A, topic=topic),
                             attributes=dict(evt=evt or Diger(ser=cs.raw).qb64), stamp=stamp,
                             version=Version, gvrsn=Version, kind=Kinds.json)
    return hab.endorse(serder=fwd, last=False, framed=False, gvrsn=Version, nests=nests)


def expectedPayload(child):
    parsed = Parser(version=Version).parse(ims=bytearray(child), framed=True, processive=False)
    return bytes(serializeParsedSubstream(parsed[0]))


def drain(reply, clock=None, ticks=8):
    out = []
    for _ in range(ticks):
        if clock is not None:
            clock.tick()
        try:
            out.append(bytes(next(reply.body)))
        except StopIteration:
            out.append(None)
            break
        if clock is not None:
            clock.advance(0.25)
    return out


class Served:
    def __init__(self, world):
        self.world = world
        world.provision()
        self.clock = Clock()
        self.codes = []
        self.svc = MailboxService(hby=world.hby, hab=world.hab, mbx=world.mbx, diagnostic=self.codes.append,
                                  clock=self.clock.now, monotonic=self.clock.monotonic)
        self.clock.ticks.append(self.svc.beginTick)

    def post(self, msg, **kw):
        return self.svc.handle(method="POST", path="/", **request(self.world, msg, **kw))


@pytest.fixture
def served(world):
    return Served(world)


def _status(reply):
    assert isinstance(reply, Reply)
    return reply.status


def _isError(reply, status):
    assert reply.status == status
    assert reply.body == b""
    assert ("Cache-Control", "no-store") in reply.headers


def test_s3_service_requires_a_completely_provisioned_matching_root(world):
    with pytest.raises(MailboxPolicyError):
        MailboxService(hby=world.hby, hab=world.hab, mbx=world.mbx, diagnostic=lambda c: None)
    world.provision()
    other = world.hby.makeHab(name="other", transferable=False)
    with pytest.raises(MailboxPolicyError):
        MailboxService(hby=world.hby, hab=other, mbx=world.mbx, diagnostic=lambda c: None)


def test_s3_forward_is_stored_durably_then_204(served):
    w, svc = served.world, served.svc
    child = childMsg(w)
    reply = served.post(fwdMsg(w, child=child))
    assert reply.status == 204 and reply.body == b""
    assert w.mbx.readDelivery(topic=f"{w.A}/receipt", on=0) == expectedPayload(child)
    assert w.mbx.readDelivery(topic=f"{w.A}/receipt", on=1) is None
    assert svc.counts.ordinals == {f"{w.A}/receipt": 1}


def test_s3_a_replayed_forward_is_409_and_not_stored_twice(served):
    w = served.world
    msg = fwdMsg(w)
    assert served.post(bytearray(msg)).status == 204
    _isError(served.post(bytearray(msg)), 409)
    assert w.mbx.readDelivery(topic=f"{w.A}/receipt", on=1) is None


def test_s3_identical_payloads_at_different_saids_get_separate_ordinals(served):
    w = served.world
    child = childMsg(w)
    assert served.post(fwdMsg(w, child=child)).status == 204
    served.clock.advance(0.001)
    assert served.post(fwdMsg(w, child=child, stamp=_stamp(served.clock.now()))).status == 204
    assert w.mbx.readDelivery(topic=f"{w.A}/receipt", on=1) == expectedPayload(child)


def test_s3_read_streams_stored_messages_as_sse(served):
    w, clock = served.world, served.clock
    child = childMsg(w)
    assert served.post(fwdMsg(w, child=child)).status == 204
    reply = served.post(qryMsg(w, "A", {"/receipt": 0}))
    assert reply.status == 200
    assert ("Content-Type", "text/event-stream") in reply.headers
    assert ("Cache-Control", "no-store") in reply.headers
    chunks = drain(reply, clock)
    assert chunks[0] == b"retry: 5000\n\n"
    event = b"id: 0\nevent: /receipt\nretry: 5000\ndata: " + expectedPayload(child) + b"\n\n"
    assert event in chunks
    assert sum(c.count(b"id: ") for c in chunks if c) == 1


def test_s3_a_replayed_query_is_409(served):
    w = served.world
    msg = qryMsg(w, "A", {"/receipt": 0})
    assert served.post(bytearray(msg)).status == 200
    _isError(served.post(bytearray(msg)), 409)


def test_s3_stream_emits_one_event_per_tick_and_resumes_from_the_offset(served):
    w, clock = served.world, served.clock
    for n in range(3):
        clock.advance(0.001)
        assert served.post(fwdMsg(w, child=childMsg(w, url=f"http://127.0.0.1:{n + 10}/"),
                                  stamp=_stamp(clock.now()))).status == 204
    reply = served.post(qryMsg(w, "A", {"/receipt": 1, "/replay": 0}))
    chunks = drain(reply, clock, ticks=6)
    ids = [c.split(b"\n")[0] for c in chunks if c and c.startswith(b"id: ")]
    assert ids == [b"id: 1", b"id: 2"]
    assert all(c is None or c.count(b"id: ") <= 1 for c in chunks)


def test_s3_new_deliveries_reach_an_open_stream(served):
    w, clock = served.world, served.clock
    reply = served.post(qryMsg(w, "A", {"/receipt": 0}))
    assert drain(reply, clock, ticks=2) == [b"retry: 5000\n\n", b""]
    clock.advance(0.001)
    assert served.post(fwdMsg(w, stamp=_stamp(clock.now()))).status == 204
    assert next(reply.body).startswith(b"id: 0\nevent: /receipt\n")


def test_s3_stream_ends_after_its_lifetime(served):
    w, clock = served.world, served.clock
    reply = served.post(qryMsg(w, "A", {"/receipt": 0}))
    next(reply.body)
    clock.advance(25.01)
    with pytest.raises(StopIteration):
        next(reply.body)
    assert svcStreams(served) == 0


def svcStreams(served):
    return len(served.svc.streams)


def test_s3_revocation_closes_an_open_stream_without_further_data(served):
    w, clock = served.world, served.clock
    assert served.post(fwdMsg(w)).status == 204
    reply = served.post(qryMsg(w, "A", {"/receipt": 0}))
    assert next(reply.body) == b"retry: 5000\n\n"
    publishMailboxDeny(root=w.root, epoch=EPOCH1, revoked=[w.A])
    with pytest.raises(StopIteration):
        next(reply.body)
    with pytest.raises(StopIteration):
        next(reply.body)
    assert svcStreams(served) == 0


def test_s3_revoked_recipients_are_refused_for_reads_and_forwards(served):
    w = served.world
    publishMailboxDeny(root=w.root, epoch=EPOCH1, revoked=[w.A])
    _isError(served.post(qryMsg(w, "A", {"/receipt": 0})), 403)
    _isError(served.post(fwdMsg(w)), 403)
    assert w.mbx.readDelivery(topic=f"{w.A}/receipt", on=0) is None
    assert served.post(fwdMsg(w, recp=w.B)).status == 204


def test_s3_a_broken_deny_control_faults_the_service(served):
    w = served.world
    os.remove(os.path.join(w.root, "mailbox-deny.json"))
    _isError(served.post(fwdMsg(w)), 503)
    assert served.svc.fault is not None
    with pytest.raises(MailboxPolicyError):
        served.svc.check()
    assert w.mbx.readDelivery(topic=f"{w.A}/receipt", on=0) is None
    assert served.codes == ["mailbox.policy.fault"]


def test_s3_stream_caps_per_recipient_and_release(served):
    w, clock = served.world, served.clock
    streams = []
    for _ in range(2):
        clock.advance(0.001)
        reply = served.post(qryMsg(w, "A", {"/receipt": 0}, stamp=_stamp(clock.now())))
        assert reply.status == 200
        streams.append(reply)
    clock.advance(0.001)
    _isError(served.post(qryMsg(w, "A", {"/receipt": 0}, stamp=_stamp(clock.now()))), 429)
    assert served.post(qryMsg(w, "B", {"/receipt": 0})).status == 200
    streams[0].body.close()
    assert svcStreams(served) == 2
    clock.advance(0.001)
    assert served.post(qryMsg(w, "A", {"/receipt": 0}, stamp=_stamp(clock.now()))).status == 200


# --- transport and framing refusals ----------------------------------------------------

def test_s3_wrong_content_type_is_415(served):
    _isError(served.post(fwdMsg(served.world), ctype="application/json"), 415)


@pytest.mark.parametrize("case", ["no-length", "two-lengths", "bad-length", "short-length", "no-attachment",
                                  "two-attachments", "two-destinations", "two-types", "transfer-encoding",
                                  "garbage-body", "said", "leftover", "two-cigars", "v1", "native"])
def test_s3_malformed_framing_is_400(served, case):
    w = served.world
    msg = fwdMsg(w)
    raw, atc = split(msg)
    kw = {
        "no-length": dict(drop=("Content-Length",)),
        "two-lengths": dict(extra=[("Content-Length", str(len(raw)))]),
        "bad-length": dict(drop=("Content-Length",), extra=[("Content-Length", "1e3")]),
        "short-length": dict(drop=("Content-Length",), extra=[("Content-Length", str(len(raw) - 1))]),
        "no-attachment": dict(drop=("CESR-ATTACHMENT",)),
        "two-attachments": dict(extra=[("CESR-ATTACHMENT", atc.decode())]),
        "two-destinations": dict(extra=[("CESR-DESTINATION", w.M)]),
        "two-types": dict(extra=[("Content-Type", CESR)]),
        "transfer-encoding": dict(extra=[("Transfer-Encoding", "chunked")]),
        "garbage-body": dict(body=b'{"v":"nope"}'),
        "said": dict(body=raw.replace(b'"dt":"2', b'"dt":"1')),
        "leftover": dict(atc=atc + b"-"),
        "two-cigars": dict(atc=atc + atc),
    }
    if case == "v1":
        msg = qryMsg(w, "A", {"/receipt": 0}, version=Vrsn_1_0)
        kw = {}
    elif case == "native":
        msg = qryMsg(w, "A", {"/receipt": 0}, kind=Kinds.cesr)
        kw = {}
    else:
        kw = kw[case]
    _isError(served.post(msg, **kw), 400)
    assert w.mbx.readDelivery(topic=f"{w.A}/receipt", on=0) is None


def test_s3_oversize_body_or_attachment_is_413(served):
    w = served.world
    raw, atc = split(fwdMsg(w))
    _isError(served.post(fwdMsg(w), body=raw + b" " * 16384), 413)
    _isError(served.post(fwdMsg(w), atc=atc + b"A" * 24576), 413)


def test_s3_oversize_child_is_413(served):
    w = served.world
    big = childMsg(w, url="http://127.0.0.1:9/" + "a" * 8192)
    _isError(served.post(fwdMsg(w, child=big)), 413)


def test_s3_wrong_destination_is_403(served):
    _isError(served.post(fwdMsg(served.world), dest=served.world.A), 403)


# --- authentication and freshness ------------------------------------------------------

def test_s3_a_signature_by_another_key_is_403(served):
    w = served.world
    good = fwdMsg(w)
    _, batc = split(fwdMsg(w, tag="B"))         # B's valid couple, but i names S
    _isError(served.post(good, atc=batc), 403)


def test_s3_a_signature_over_other_bytes_is_403(served):
    w, clock = served.world, served.clock
    good = fwdMsg(w)
    clock.advance(0.001)
    _, satc = split(fwdMsg(w, stamp=_stamp(clock.now())))   # S's couple over a different body
    _isError(served.post(good, atc=satc), 403)
    assert served.svc.counts.total == 0


def test_s3_an_unknown_sender_is_403(served, tmp_path):
    w = served.world
    xhby = habbing.Habery(name="rX", temp=True, salt=Salter(raw=b"w102-remotes-009").qb64)
    try:
        w.remotes["X"] = (xhby, xhby.makeHab(name="X", transferable=False))
        _isError(served.post(fwdMsg(w, tag="X")), 403)
        _isError(served.post(qryMsg(w, "X", {"/receipt": 0})), 403)
    finally:
        del w.remotes["X"]
        xhby.close(clear=True)


@pytest.mark.parametrize("skew", [-31, 31])
def test_s3_stale_or_future_requests_are_403(served, skew):
    w, clock = served.world, served.clock
    stamp = _stamp(clock.now() + int(skew * 1e6))
    _isError(served.post(fwdMsg(w, stamp=stamp)), 403)
    _isError(served.post(qryMsg(w, "A", {"/receipt": 0}, stamp=stamp)), 403)


def test_s3_requests_at_the_freshness_edge_are_accepted(served):
    w, clock = served.world, served.clock
    assert served.post(fwdMsg(w, stamp=_stamp(clock.now() - 30_000_000))).status == 204
    assert served.post(qryMsg(w, "A", {"/receipt": 0}, stamp=_stamp(clock.now() + 30_000_000))).status == 200


@pytest.mark.parametrize("case", ["rpy", "qry-route", "exn-route", "enrollment"])
def test_s3_unsupported_ilks_routes_and_enrollment_are_403(served, case):
    w = served.world
    msg = {
        "rpy": lambda: w.remotes["S"][1].makeLocScheme(url="http://127.0.0.1:9/"),
        "qry-route": lambda: qryMsg(w, "A", {"/receipt": 0}, route="logs"),
        "exn-route": lambda: fwdMsg(w, route="/fwd/other"),
        "enrollment": lambda: w.remotes["A"][1].makeEndRole(eid=w.M, role=Roles.mailbox),
    }[case]()
    _isError(served.post(msg), 403)


# --- forward authorization --------------------------------------------------------------

@pytest.mark.parametrize("case", ["sender-not-granted", "recipient-not-granted", "topic-not-granted",
                                  "slash-topic", "unknown-topic", "recipient-is-mailbox"])
def test_s3_ungranted_forwards_are_403(served, case):
    w = served.world
    kw = {
        "sender-not-granted": dict(tag="B"),
        "recipient-not-granted": dict(recp=w.S),
        "topic-not-granted": dict(recp=w.B, topic="replay"),
        "slash-topic": dict(topic="/receipt"),
        "unknown-topic": dict(topic="gossip"),
        "recipient-is-mailbox": dict(recp=w.M),
    }[case]
    _isError(served.post(fwdMsg(w, **kw)), 403)
    assert served.svc.counts.total == 0


def test_s3_a_forward_whose_signed_reference_does_not_match_the_child_is_400(served):
    w = served.world
    other = childMsg(w, url="http://127.0.0.1:8/")
    _isError(served.post(fwdMsg(w, evt=Diger(ser=SerderKERI(raw=bytes(other)).raw).qb64)), 400)
    _isError(served.post(fwdMsg(w, nests=[])), 400)
    assert served.svc.counts.total == 0


# --- read authorization and offsets ----------------------------------------------------------

@pytest.mark.parametrize("case", ["not-a-recipient", "other-mailbox", "other-src", "topic-not-granted",
                                  "unknown-topic"])
def test_s3_ungranted_reads_are_403(served, case):
    w = served.world
    msg = {
        "not-a-recipient": lambda: qryMsg(w, "S", {"/receipt": 0}),
        "other-mailbox": lambda: qryMsg(w, "A", {"/receipt": 0}, pre=w.B),
        "other-src": lambda: qryMsg(w, "A", {"/receipt": 0}, src=w.B),
        "topic-not-granted": lambda: qryMsg(w, "B", {"/replay": 0}),
        "unknown-topic": lambda: qryMsg(w, "A", {"/gossip": 0}),
    }[case]()
    _isError(served.post(msg), 403)
    assert svcStreams(served) == 0


@pytest.mark.parametrize("topics, status", [({"/receipt": -1}, 400), ({"/receipt": True}, 400),
                                            ({"/receipt": "0"}, 400), ({}, 400), ({"/receipt": 1}, 409),
                                            ({"/receipt": 0, "/replay": 2}, 409)])
def test_s3_invalid_or_beyond_tail_offsets(served, topics, status):
    _isError(served.post(qryMsg(served.world, "A", topics)), status)
    assert svcStreams(served) == 0


def test_s3_authorization_is_checked_before_offsets(served):
    _isError(served.post(qryMsg(served.world, "B", {"/replay": 99})), 403)


# --- introductions ---------------------------------------------------------------------------------

def _splitIntro(world, tag):
    """The exact per-request messages HTTPMessenger would post for introduce()."""
    stream = bytearray(introduce(world.remotes[tag][1], world.M))
    msgs = []
    while stream:
        before = bytes(stream)
        Parser(version=Version).parseOneBare(ims=stream, framed=True, processive=False)
        msgs.append(bytearray(before[:len(before) - len(stream)]))
    return msgs


def test_s3_a_granted_senders_introduction_is_an_inert_204(served):
    w = served.world
    msgs = _splitIntro(w, "S")
    assert len(msgs) == 2
    before = [k for k, _ in w.hby.db.evts.getTopItemIter()]
    for msg in msgs + msgs:
        reply = served.post(msg)
        assert reply.status == 204 and reply.body == b""
    assert [k for k, _ in w.hby.db.evts.getTopItemIter()] == before
    assert served.svc.counts.total == 0 and served.svc.counts.live == 0


def test_s3_introductions_from_recipients_or_strangers_are_403(served):
    w = served.world
    _isError(served.post(_splitIntro(w, "A")[0]), 403)
    xhby = habbing.Habery(name="rX", temp=True, salt=Salter(raw=b"w102-remotes-009").qb64)
    try:
        x = xhby.makeHab(name="X", transferable=False)
        _isError(served.post(bytearray(x.msgOwnInception(framed=True))), 403)
    finally:
        xhby.close(clear=True)


def test_s3_an_introduction_with_a_foreign_signature_is_403(served):
    w = served.world
    msg = _splitIntro(w, "S")[0]
    raw, atc = split(msg)
    other = bytes(_splitIntro(w, "A")[0])
    _, oatc = split(other)
    _isError(served.post(msg, atc=oatc), 403)


# --- discovery and routing ---------------------------------------------------------------------------

def test_s3_controller_oobi_serves_signed_discovery_for_m_only(served):
    w, svc = served.world, served.svc
    reply = svc.handle(method="GET", path=f"/oobi/{w.M}/controller", headers=[], body=b"")
    assert reply.status == 200
    assert ("Content-Type", CESR) in reply.headers and ("KERI-AID", w.M) in reply.headers
    rhby = habbing.Habery(name="rD", temp=True, salt=Salter(raw=b"w102-remotes-008").qb64)
    try:
        _ingest(rhby.db, reply.body)
        assert w.M in rhby.kevers
        assert rhby.db.ends.get(keys=(w.M, Roles.controller, w.M)).allowed is True
    finally:
        rhby.close(clear=True)
    for path in (f"/oobi/{w.A}/controller", f"/oobi/{w.M}/mailbox", f"/oobi/{w.M}", "/oobi", "/receipts",
                 f"/oobi/{w.M}/controller/{w.M}"):
        _isError(svc.handle(method="GET", path=path, headers=[], body=b""), 404)


@pytest.mark.parametrize("method, path", [("GET", "/"), ("PUT", "/"), ("OPTIONS", "/"), ("HEAD", "/"),
                                          ("POST", "/oobi/{M}/controller"), ("HEAD", "/oobi/{M}/controller")])
def test_s3_other_methods_are_405(served, method, path):
    w = served.world
    _isError(served.svc.handle(method=method, path=path.format(M=w.M), headers=[], body=b""), 405)


def test_s3_unknown_post_paths_are_404(served):
    w = served.world
    _isError(served.svc.handle(method="POST", path="/fwd", **request(w, fwdMsg(w))), 404)


# --- S3 guards, each isolated -------------------------------------------------------------

def _signedQry(world, tag, q, stamp=None):
    hab = world.remotes[tag][1]
    serder = _eventing.query(pre=hab.pre, route="mbx", query=q, stamp=stamp, version=Version, kind=Kinds.json)
    return hab.endorse(serder, last=True, framed=False, gvrsn=Version)


def test_s3_an_extra_attachment_group_is_400(served):
    w = served.world
    hab = w.remotes["A"][1]
    serder = SerderKERI(raw=split(qryMsg(w, "A", {"/receipt": 0}))[0])
    msg = _eventing.messagize(serder, sigers=hab.sign(ser=serder.raw, indexed=True),
                              cigars=hab.sign(ser=serder.raw, indexed=False), gvrsn=Version)
    _isError(served.post(msg), 400)
    assert svcStreams(served) == 0


def test_s3_a_valid_signature_by_a_key_other_than_i_is_403(served):
    w = served.world
    serder = SerderKERI(raw=split(fwdMsg(w))[0])                   # i names S
    forged = w.remotes["B"][1].sign(ser=serder.raw, indexed=False)  # B signs S's exact body
    dom = Parser(version=Version).parseOneBare(ims=bytearray(fwdMsg(w)), framed=True, processive=False)
    msg = _eventing.messagize(serder, cigars=forged, nests=[serializeParsedSubstream(dom.nests[0])],
                              gvrsn=Version)
    assert forged[0].verfer.verify(forged[0].raw, serder.raw)
    _isError(served.post(msg), 403)
    assert served.svc.counts.total == 0


@pytest.mark.parametrize("q", ["i", "pre"])
def test_s3_query_i_and_pre_must_each_name_the_sender(served, q):
    w = served.world
    fields = dict(pre=w.A, topics={"/receipt": 0}, i=w.A, src=w.M)
    fields[q] = w.B
    _isError(served.post(_signedQry(w, "A", fields)), 403)
    assert served.post(_signedQry(w, "A", dict(fields, **{q: w.A}))).status == 200


def test_s3_a_cut_grant_refuses_the_recipient_at_admission(served):
    w = served.world
    w.grantMailbox("A", allow=False)                    # signed cut, ingested by normal processing
    _isError(served.post(qryMsg(w, "A", {"/receipt": 0})), 403)
    _isError(served.post(fwdMsg(w)), 403)
    assert served.post(fwdMsg(w, recp=w.B)).status == 204
    assert served.svc.fault is None


def test_s3_policy_is_rechecked_immediately_before_the_durable_append(served, monkeypatch):
    w, svc = served.world, served.svc
    real = svc.forwards.verify

    def revokeThenVerify(*pa, **kw):
        publishMailboxDeny(root=w.root, epoch=EPOCH1, revoked=[w.A])
        return real(*pa, **kw)

    monkeypatch.setattr(svc.forwards, "verify", revokeThenVerify)
    _isError(served.post(fwdMsg(w)), 403)
    assert w.mbx.readDelivery(topic=f"{w.A}/receipt", on=0) is None
    assert svc.counts.live == 0


def test_s3_streams_rotate_topics_fairly(served):
    w, clock = served.world, served.clock
    for n, topic in enumerate(["receipt", "receipt", "replay", "replay"]):
        clock.advance(0.001)
        assert served.post(fwdMsg(w, topic=topic, child=childMsg(w, url=f"http://127.0.0.1:{n + 20}/"),
                                  stamp=_stamp(clock.now()))).status == 204
    reply = served.post(qryMsg(w, "A", {"/receipt": 0, "/replay": 0}))
    events = [c.split(b"\n")[1] for c in drain(reply, clock, ticks=6) if c and c.startswith(b"id: ")]
    assert events == [b"event: /receipt", b"event: /replay", b"event: /receipt", b"event: /replay"]


@pytest.mark.parametrize("payload", [b"ab\ncd", b"ab\rcd", b"ab\x00cd", b"\xff\xfe"])
def test_s3_payloads_that_are_not_sse_safe_utf8_are_refused(served, monkeypatch, payload):
    from keri.app import mailboxing
    monkeypatch.setattr(mailboxing, "serializeParsedSubstream", lambda nest: bytearray(payload))
    _isError(served.post(fwdMsg(served.world)), 400)
    assert served.svc.counts.total == 0


def test_s3_a_recipient_that_is_also_a_granted_sender_may_replay_its_inception(world):
    world.provision(grants=[dict(g, senders=sorted([world.A, world.S])) if g["recipient"] == world.B else g
                            for g in world.grants()])
    svc = MailboxService(hby=world.hby, hab=world.hab, mbx=world.mbx, diagnostic=lambda c: None)
    for msg in _splitIntro(world, "A"):
        reply = svc.handle(method="POST", path="/", **request(world, msg))
        assert reply.status == 204


# =============================================================================
# S4: bounded transport, _ownedHttp and setupMailbox
# =============================================================================

import socket

from hio.base import doing
from keri.app import indirecting
from keri.app.indirecting import setupMailbox, _m1Gate
from keri.app.mailboxing import MailboxMaintenanceDoer


def freePort():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _head(lines, line=b"POST / HTTP/1.1"):
    return line + b"\r\n" + b"".join(h + b"\r\n" for h in lines) + b"\r\n"


GOOD_HEADERS = [b"Host: 127.0.0.1", b"Content-Type: application/cesr", b"Content-Length: 4",
                b"CESR-ATTACHMENT: -AAA", b"CESR-DESTINATION: BXX"]


@pytest.mark.parametrize("buf, verdict", [
    (b"POST / HT", ("more",)),
    (_head(GOOD_HEADERS)[:-2], ("more",)),
    (_head(GOOD_HEADERS), ("more",)),
    (_head(GOOD_HEADERS) + b"abcd", ("ready", len(_head(GOOD_HEADERS)) + 4)),
    (_head(GOOD_HEADERS) + b"abcdGET", ("ready", len(_head(GOOD_HEADERS)) + 4)),
    (_head([b"Host: x"], line=b"GET /oobi/x/controller HTTP/1.1"), ("ready", len(_head([b"Host: x"], line=b"GET /oobi/x/controller HTTP/1.1")))),
    (b"POST /" + b"a" * 1024 + b" HTTP/1.1\r\n", ("refuse", 414)),
    (b"GET /" + b"a" * 1100, ("refuse", 414)),
    (_head([b"X-%d: y" % n for n in range(33)]), ("refuse", 431)),
    (_head([b"X-Big: " + b"y" * 32768]), ("refuse", 431)),
    (b"GET / HTTP/1.1\r\n" + b"X: " + b"y" * 32800, ("refuse", 431)),
    (_head(GOOD_HEADERS + [b"Content-Length: 4"]), ("refuse", 400)),
    (_head(GOOD_HEADERS + [b"content-type: application/cesr"]), ("refuse", 400)),
    (_head(GOOD_HEADERS + [b"Transfer-Encoding: chunked"]), ("refuse", 400)),
    (_head([b"Content-Length: +4"]), ("refuse", 400)),
    (_head([b"Content-Length: 16385"]), ("refuse", 413)),
    (_head([b"Content-Length: 4", b"CESR-ATTACHMENT: " + b"A" * 24577]), ("refuse", 413)),
    (_head([b"Host: x"]), ("refuse", 400)),                      # POST without a length
    (b"POST / HTTP/1.1\nHost: x\n\n", ("refuse", 400)),            # bare LF
    (_head([b" folded: x"]), ("refuse", 400)),
    (_head([b"No-Colon"]), ("refuse", 400)),
    (_head([], line=b"POST /  HTTP/1.1"), ("refuse", 400)),
    (_head([], line=b"POST / HTTP/2.0"), ("refuse", 400)),
    (_head([], line=b"POST http://x/ HTTP/1.1"), ("refuse", 400)),
])
def test_s4_gate_verdicts(buf, verdict):
    assert _m1Gate(bytes(buf)) == verdict


class Wire:
    """setupMailbox on 127.0.0.1 driven by a Doist; raw socket clients."""

    def __init__(self, tmp, **kw):
        self.port = freePort()
        self.world = World(tmp, port=self.port)
        self.world.provision()
        self.owned = []
        self.codes = []
        self.mono = [1000.0]
        self.doers = setupMailbox(hby=self.world.hby, hab=self.world.hab, mbx=self.world.mbx,
                                  httpHost="127.0.0.1", httpPort=self.port, owner=self.owned.append,
                                  diagnostic=self.codes.append, **kw)
        self.servant = self.owned[0]
        self.servant.monotonic = lambda: self.mono[0]
        self.doist = doing.Doist(tock=0.03125, limit=60.0, doers=list(self.doers))
        self.doist.enter()

    def tick(self, n=1):
        for _ in range(n):
            self.doist.recur()
            time.sleep(0.002)

    def connect(self):
        c = socket.create_connection(("127.0.0.1", self.port))
        c.setblocking(False)
        self.tick(2)
        return c

    def read(self, c, ticks=40, until=None):
        out = bytearray()
        for _ in range(ticks):
            self.tick()
            try:
                data = c.recv(65536)
                if not data:
                    out.extend(b"<EOF>")
                    break
                out.extend(data)
            except BlockingIOError:
                pass
            if until is not None and until in out:
                break
        return bytes(out)

    def close(self):
        self.doist.exit()
        self.world.close()


@pytest.fixture
def wire(tmp_path):
    w = Wire(tmp_path)
    yield w
    w.close()


def rawRequest(world, msg, path=b"/", extra=b""):
    body, atc = split(msg)
    return (b"POST " + path + b" HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/cesr\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\nCESR-ATTACHMENT: " + atc +
            b"\r\nCESR-DESTINATION: " + world.M.encode() + b"\r\n" + extra + b"\r\n" + body)


def _status(resp):
    return int(resp.split(b" ", 2)[1]) if resp.startswith(b"HTTP/1.1 ") else None


def test_s4_setup_mailbox_admission(tmp_path):
    port = freePort()
    w = World(tmp_path, port=port)
    try:
        kw = dict(hby=w.hby, hab=w.hab, mbx=w.mbx, httpHost="127.0.0.1", httpPort=port,
                  owner=lambda r: None, diagnostic=lambda c: None)
        with pytest.raises(MailboxPolicyError):
            setupMailbox(**kw)                               # not provisioned
        w.provision()
        for bad, exc in [(dict(httpHost="0.0.0.0"), ValueError), (dict(httpHost="localhost"), ValueError),
                         (dict(httpPort=True), TypeError), (dict(httpPort=0), ValueError),
                         (dict(httpPort=65536), ValueError), (dict(httpPort=str(port)), TypeError),
                         (dict(httpPort=freePort()), ValueError),      # not the bound location
                         (dict(owner=None), TypeError), (dict(diagnostic=None), TypeError),
                         (dict(hab=w.remotes["A"][1]), MailboxPolicyError)]:
            with pytest.raises(exc):
                setupMailbox(**dict(kw, **bad))
        owned = []
        doers = setupMailbox(**dict(kw, owner=owned.append))
        assert len(doers) == 2 and isinstance(doers[1], MailboxMaintenanceDoer)
        assert isinstance(doers[0], indirecting._ContainedServerDoer)
        assert [type(o).__name__ for o in owned] == ["_M1Servant", "Server"]
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()   # nothing bound yet
    finally:
        w.close()


def test_s4_forward_and_read_over_the_wire(wire):
    w = wire.world
    child = childMsg(w)
    c = wire.connect()
    c.sendall(rawRequest(w, fwdMsg(w, child=child)))
    resp = wire.read(c, until=b"\r\n\r\n")
    assert _status(resp) == 204
    assert w.mbx.readDelivery(topic=f"{w.A}/receipt", on=0) == expectedPayload(child)
    r = wire.connect()
    r.sendall(rawRequest(w, qryMsg(w, "A", {"/receipt": 0})))
    resp = wire.read(r, until=b"data: ")
    resp += wire.read(r, ticks=10, until=b"\n\n")
    assert _status(resp) == 200 and b"text/event-stream" in resp.lower() and b"no-store" in resp
    assert b"retry: 5000\n\n" in resp and b"id: 0\nevent: /receipt\nretry: 5000\ndata: " in resp


def test_s4_controller_oobi_and_routing_over_the_wire(wire):
    w = wire.world
    c = wire.connect()
    c.sendall(b"GET /oobi/" + w.M.encode() + b"/controller HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    resp = wire.read(c, until=b"<EOF>")
    assert _status(resp) == 200 and b"keri-aid: " + w.M.encode().lower() in resp.lower()
    for req, status in [(b"GET /receipts HTTP/1.1\r\nHost: x\r\n\r\n", 404),
                        (b"OPTIONS / HTTP/1.1\r\nHost: x\r\n\r\n", 405),
                        (b"HEAD / HTTP/1.1\r\nHost: x\r\n\r\n", 405)]:
        c = wire.connect()
        c.sendall(req)
        assert _status(wire.read(c, until=b"\r\n\r\n")) == status


@pytest.mark.parametrize("req, status", [
    (b"POST /" + b"a" * 1100 + b" HTTP/1.1\r\n", 414),
    (_head([b"X-%d: y" % n for n in range(33)]), 431),
    (_head([b"Content-Length: 4", b"Content-Length: 4"]), 400),
    (_head([b"Transfer-Encoding: chunked"]), 400),
    (_head([b"Content-Length: 16385"]), 413),
])
def test_s4_refusals_before_the_parser_close_the_connection(wire, req, status):
    c = wire.connect()
    c.sendall(req)
    resp = wire.read(c, until=b"<EOF>")
    assert _status(resp) == status and resp.endswith(b"<EOF>")
    assert wire.world.mbx.readDelivery(topic=f"{wire.world.A}/receipt", on=0) is None


def test_s4_a_fragmented_request_is_assembled(wire):
    w = wire.world
    c = wire.connect()
    data = rawRequest(w, fwdMsg(w))
    for i in range(0, len(data), 97):
        c.sendall(data[i:i + 97])
        wire.tick()
    assert _status(wire.read(c, until=b"\r\n\r\n")) == 204


def test_s4_reads_are_bounded_per_client_per_tick(wire):
    w = wire.world
    c = wire.connect()
    body = b"x" * 16000
    c.sendall(_head([b"Content-Type: application/cesr", b"Content-Length: 16000", b"CESR-ATTACHMENT: -AAA",
                     b"CESR-DESTINATION: " + w.M.encode()]) + body)
    time.sleep(0.05)
    seen = []
    for _ in range(4):
        wire.doist.recur()
        seen.append(max([len(s.stage) + s.released for s in wire.servant.conns.values()] or [0]))
    assert seen[0] <= 8192 and all(b - a <= 8192 for a, b in zip(seen, seen[1:]))


def test_s4_slow_input_times_out_408(wire):
    c = wire.connect()
    c.sendall(b"POST / HTTP/1.1\r\nHost: x\r\n")
    wire.tick(3)
    wire.mono[0] += 5.01
    resp = wire.read(c, until=b"<EOF>")
    assert _status(resp) == 408


def test_s4_accepts_are_bounded(wire):
    clients = [socket.create_connection(("127.0.0.1", wire.port)) for _ in range(40)]
    try:
        time.sleep(0.05)
        wire.doist.recur()
        assert len(wire.servant.ixes) <= 4
        wire.tick(20)
        assert len(wire.servant.ixes) == 32
    finally:
        for c in clients:
            c.close()


def test_s4_complete_requests_are_released_at_most_four_per_tick(wire):
    w, clock = wire.world, None
    clients = [wire.connect() for _ in range(6)]
    for n, c in enumerate(clients):
        c.sendall(b"GET /oobi/" + w.M.encode() + b"/controller HTTP/1.1\r\nHost: x\r\n\r\n")
    time.sleep(0.05)
    wire.doist.recur()
    assert wire.servant.releasedLastTick <= 4
    wire.tick(10)
    assert all(_status(wire.read(c, until=b"\r\n\r\n")) == 200 for c in clients)


def test_s4_no_keep_alive_after_a_stream(wire):
    w = wire.world
    r = wire.connect()
    r.sendall(rawRequest(w, qryMsg(w, "A", {"/receipt": 0})))
    assert _status(wire.read(r, until=b"retry: 5000")) == 200
    wire.mono[0] += 25.1
    w_svc = wire.doers[1].service
    for s in list(w_svc.streams):
        s.start -= 25.1
    resp = wire.read(r, ticks=80, until=b"<EOF>")
    assert resp.endswith(b"<EOF>")


def test_s4_maintenance_ends_the_graph_on_a_broken_deny_control(wire):
    os.remove(os.path.join(wire.world.root, "mailbox-deny.json"))
    with pytest.raises(MailboxPolicyError):
        for _ in range(20):
            wire.doist.recur()
            time.sleep(0.02)
    assert "mailbox.policy.fault" in wire.codes


def test_s4_maintenance_reaps_streams_past_their_lifetime(served):
    w, clock = served.world, served.clock
    reply = served.post(qryMsg(w, "A", {"/receipt": 0}))
    assert svcStreams(served) == 1
    clock.advance(25.01)
    served.svc.check()
    assert svcStreams(served) == 0


@pytest.mark.parametrize("buf", [b"GET / HTTP/1.1\r\nHost: x\nX: y\r\n\r\n",
                                 b"GET / HTTP/1.1\r\nHost: x\rX: y\r\n\r\n",
                                 _head([b"Host: x"], line=b"GET http://x/ HTTP/1.1"),
                                 _head([b"Host: x"], line=b"GET * HTTP/1.1")])
def test_s4_gate_refuses_bare_line_ends_and_non_origin_targets(buf):
    assert _m1Gate(buf) == ("refuse", 400)


def test_s4_reads_pause_while_a_request_is_pending(wire):
    w = wire.world
    r = wire.connect()
    r.sendall(rawRequest(w, qryMsg(w, "A", {"/receipt": 0})))
    assert _status(wire.read(r, until=b"retry: 5000")) == 200
    conn = next(iter(wire.servant.conns.values()))
    before = conn.received
    r.sendall(b"GET /oobi/" + w.M.encode() + b"/controller HTTP/1.1\r\nHost: x\r\n\r\n")
    wire.tick(10)
    assert conn.received == before and not conn.stage


def test_s4_a_connection_receives_at_most_49152_bytes(wire):
    w = wire.world
    c = wire.connect()
    pad = b"X-Pad: " + b"p" * 15000
    get = b"GET /oobi/" + w.M.encode() + b"/controller HTTP/1.1\r\nHost: x\r\n" + pad + b"\r\n\r\n"
    for _ in range(3):
        c.sendall(get)
        assert _status(wire.read(c, until=w.M.encode())) == 200
        wire.tick(4)
    c.sendall(get)
    resp = wire.read(c, until=b"<EOF>")
    assert _status(resp) == 413 and resp.endswith(b"<EOF>")


# --- R4: a failing stream read latches, once, without reaching HIO's logger ----------------

def test_r4_a_failing_stream_read_ends_that_stream_once(served, monkeypatch):
    w, clock = served.world, served.clock
    assert served.post(fwdMsg(w)).status == 204
    reply = served.post(qryMsg(w, "A", {"/receipt": 0}))
    other = served.post(qryMsg(w, "B", {"/receipt": 0}))
    assert next(reply.body) == b"retry: 5000\n\n" and next(other.body) == b"retry: 5000\n\n"
    calls = []

    def broken(*, topic, on):
        calls.append(topic)
        raise RuntimeError("w102 injected read failure")

    real = w.mbx.readDelivery
    monkeypatch.setattr(w.mbx, "readDelivery", broken)
    with pytest.raises(StopIteration):
        next(reply.body)
    with pytest.raises(StopIteration):
        next(reply.body)
    assert len(calls) == 1 and served.codes == ["mailbox.stream.failed"]
    assert served.svc.fault is None and svcStreams(served) == 1
    monkeypatch.setattr(w.mbx, "readDelivery", real)
    assert next(other.body) == b""


def test_r4_an_integrity_failure_in_a_stream_faults_the_service(served, monkeypatch):
    w = served.world
    reply = served.post(qryMsg(w, "A", {"/receipt": 0}))
    next(reply.body)

    def broken(*, topic, on):
        raise storing.DeliveryIntegrityError("dangling delivery index")

    monkeypatch.setattr(w.mbx, "readDelivery", broken)
    with pytest.raises(StopIteration):
        next(reply.body)
    assert served.svc.fault is not None and served.codes == ["mailbox.policy.fault"]
    with pytest.raises(MailboxPolicyError):
        served.svc.check()


def test_r4_process_control_from_a_stream_read_is_never_contained(served, monkeypatch):
    w = served.world
    reply = served.post(qryMsg(w, "A", {"/receipt": 0}))
    next(reply.body)

    def interrupted(*, topic, on):
        raise KeyboardInterrupt

    monkeypatch.setattr(w.mbx, "readDelivery", interrupted)
    with pytest.raises(KeyboardInterrupt):
        next(reply.body)



# --- SSE: at most 4 events per tick across all streams, rotated fairly ------------------------

def test_sse_emits_at_most_four_events_per_tick_and_rotates_streams(served):
    w, clock, svc = served.world, served.clock, served.svc
    svc.StreamsPerRecipient = 8                       # room for more streams than the tick budget
    for n in range(8):
        clock.advance(0.001)
        assert served.post(fwdMsg(w, child=childMsg(w, url=f"http://127.0.0.1:{n + 30}/"),
                                  stamp=_stamp(clock.now()))).status == 204
    streams = []
    for _ in range(6):
        clock.advance(0.001)
        reply = served.post(qryMsg(w, "A", {"/receipt": 0}, stamp=_stamp(clock.now())))
        assert reply.status == 200
        streams.append(reply.body)
    clock.tick()
    assert [next(s) for s in streams] == [b"retry: 5000\n\n"] * 6    # opening frames are not events
    got = [0] * 6
    for _ in range(3):
        clock.tick()
        emitted = [bool(next(s)) for s in streams]
        assert sum(emitted) <= 4
        got = [g + e for g, e in zip(got, emitted)]
    assert sum(got) == 12 and all(g >= 1 for g in got)           # every stream is served within 3 ticks


def test_the_transport_drives_the_service_tick(wire):
    servant, svc = wire.servant, wire.doers[1].service
    assert servant.onTick == svc.beginTick
    calls = []
    servant.onTick = lambda: calls.append(1)
    for _ in range(3):
        wire.doist.recur()
    assert len(calls) == 3


def test_sse_budget_holds_however_often_one_stream_is_polled_in_a_tick(served):
    w, clock, svc = served.world, served.clock, served.svc
    for n in range(8):
        clock.advance(0.001)
        assert served.post(fwdMsg(w, child=childMsg(w, url=f"http://127.0.0.1:{n + 40}/"),
                                  stamp=_stamp(clock.now()))).status == 204
    clock.advance(0.001)
    reply = served.post(qryMsg(w, "A", {"/receipt": 0}, stamp=_stamp(clock.now())))
    clock.tick()
    assert next(reply.body) == b"retry: 5000\n\n"
    clock.tick()
    assert sum(bool(next(reply.body)) for _ in range(8)) == 4      # one tick, eight polls
    clock.tick()
    assert sum(bool(next(reply.body)) for _ in range(8)) == 4
