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
