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
