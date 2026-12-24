# -*- encoding: utf-8 -*-
"""
keri.app.storing module
"""

import heapq
import re
import time
from dataclasses import dataclass, field

import lmdb
from hio.base import doing
from hio.help import decking, ogler
from ordered_set import OrderedSet as oset

from .forwarding import Poster

from ..core import SerderKERI, MtrDex, Diger, Prefixer
from ..db import LMDBer, OnSuber, Suber, dbing

logger = ogler.getLogger()


class DeliveryError(Exception):
    """Base of the M1 durable-delivery failures. Messages carry no peer data."""


class DeliveryUnprovisioned(DeliveryError):
    """The opt-in m1seen. database was never provisioned in this store."""


class DeliveryIntegrityError(DeliveryError):
    """Stored delivery state is inconsistent. It is never repaired."""


class DeliveryDeadline(DeliveryError):
    """The startup scan did not finish before its deadline."""


class DeliveryDuplicate(DeliveryError):
    """The replay marker for this sender, ilk and SAID is already held."""


class DeliveryReplayFull(DeliveryError):
    """All replay marker slots are held."""


class DeliveryFull(DeliveryError):
    """The next append would exceed a delivery cap or the LMDB map."""


class DeliveryClockError(DeliveryError):
    """The clock is below the stored high-water time."""


def _deliveryCommitHook():
    """Runs inside every M1 write transaction after its puts and before its
    commit. A no-op; tests replace it to prove crash atomicity."""


@dataclass
class DeliveryCounts:
    """In-memory delivery accounting, rebuilt by Mailboxer.loadDelivery and
    updated only after a commit. Held under the service's exclusive lease.

    Attributes:
        ordinals (dict[str, int]): next free ordinal per topic
        total (int): delivered entries, repeated payloads counted
        size (int): logical payload bytes, repeated payloads counted
        live (int): replay markers held in m1seen.
        floor (int): last accepted UTC microseconds
        heap (list): (expiry, marker key) min-heap of held markers
    """
    ordinals: dict = field(default_factory=dict)
    total: int = 0
    size: int = 0
    live: int = 0
    floor: int = 0
    heap: list = field(default_factory=list)


class Mailboxer(LMDBer):
    """
    Mailboxer stores exn messages in order and provider iterator access at an index."""
    TailDirPath = "keri/mbx"
    AltTailDirPath = ".keri/mbx"
    TempPrefix = "keri_mbx_"

    def __init__(self, name="mbx", headDirPath=None, reopen=True, **kwa):
        """

        Parameters:
            headDirPath:
            perm:
            reopen:
            kwa:

        Mailboxer uses two dbs for mailbox messages these are .tpcs and .msgs.
        The message index is in .tpcs (topics).
        Each .tpcs index key consists of topic.on where topic is bytes
        identifier or prefix/topic for message and on is serialized
        ordinal number to orders the appearance of a topic message.
        Each .tpcs val is the digest of the message.
        The message itself is stored in .msgs where the key is the msg digest
        and the value is the serialized messag itself.
        Multiple messages can share the same topic but with a different ordinal."""
        self.tpcs = None
        self.msgs = None

        super(Mailboxer, self).__init__(name=name, headDirPath=headDirPath, reopen=reopen, **kwa)

    def reopen(self, **kwa):
        """

        :param kwa:
        :return:"""
        super(Mailboxer, self).reopen(**kwa)
        self.tpcs = OnSuber(db=self, subkey='tpcs.')
        self.msgs = Suber(db=self, subkey='msgs.')  # key states

        return self.env

    def delTopic(self, key, on=0):
        """Removes topic index from .tpcs without deleting message from .msgs

        Returns:
            result (boo): True if full key consisting of key and serialized on
                exists in database so removed. False otherwise (not removed)."""
        return self.tpcs.rem(keys=key, on=on)

    def appendToTopic(self, topic, val):
        """Appends val to end of db entries with same topic but with on
        incremented by 1 relative to last preexisting entry at topic.

        Returns:
            on (int): order number int, on, of appended entry.
                Computes on as next on after last entry.

        Parameters:
            topic (bytes):  topic identifier for message
            val (bytes): msg digest"""
        return self.tpcs.append(key=topic, val=val)


    def getTopicMsgs(self, topic, fn=0):
        """
        Returns:
            msgs (Iterable[bytes]): belonging to topic indices with same topic but all
                on >= fn i.e. all topic.on beginning with fn

            Parameters:
                topic (Option(bytes|str)): key prefix combined with serialized on
                    to form full actual key.  When key is empty then retrieves
                    whole database.
            fn (int): starting index ordinal number used with onKey(pre,on)
                to form key at at which to initiate retrieval"""
        msgs = []
        for keys, on, dig in self.tpcs.getAllItemIter(keys=topic, on=fn):
            if msg := self.msgs.get(keys=dig):
                msgs.append(msg.encode())  # want bytes not str
        return msgs


    def storeMsg(self, topic, msg):
        """
        Add exn event to mailbox topic and on that is 1 greater than last msg
        at topic.

        Returns:
            result (bool): True if msg successfully stored and indexed at topic
                False otherwise

        Parameters:
            topic (str | bytes):  topic (Option(bytes|str)): key prefix combined
                with serialized on to form full actual key.
            msg (bytes): serialized message"""
        if hasattr(msg, "encode"):
            msg = msg.encode("utf-8")

        digb = Diger(ser=msg, code=MtrDex.Blake3_256).qb64b
        on = self.tpcs.append(keys=topic, val=digb)
        return self.msgs.pin(keys=digb, val=msg)


    def cloneTopicIter(self, topic, fn=0):
        """
        Returns:
            triple (Iterator[(on, topic, msg)]): iterator of messages at topic
            beginning with ordinal fn.

        topic (Option(bytes|str)): key prefix combined with serialized on
            to form full actual key. When key is empty then retrieves
            whole database.
        fn (int): starting index ordinal number used with onKey(pre,on)
            to form key at at which to initiate retrieval



        ToDo looks like misuse of IoSet this should not be IoSet but simply
        Ordinal Numbered db.  since should not be using hidden ion has not
        hidden."""
        for keys, on, dig in self.tpcs.getAllItemIter(keys=topic, on=fn):
            if msg := self.msgs.get(keys=dig):
                yield (on, topic, msg.encode("utf-8"))



    # ------------------------------------------------------------------
    # M1 durable delivery (P7-M1-mailbox.md). storeMsg above is unchanged.
    # ------------------------------------------------------------------

    DeliveryPerTopic = 256
    DeliveryTotal = 4096
    DeliveryBytes = 16 * 1024 * 1024
    DeliveryBodyMax = 49152        # one connection's receive bound; nothing larger was ever admitted
    ReplayMax = 4096
    PrunePerTick = 16
    ReplayDb = b"m1seen."
    ReplayFloor = b"floor"
    ReplayIlks = ("qry", "exn")
    _Topic = re.compile(rb"\A[A-Za-z0-9_-]{1,64}/[A-Za-z0-9_-]{1,32}\Z")
    _Ident = re.compile(r"\A[A-Za-z0-9_-]{1,64}\Z")

    def _replayDb(self, txn):
        try:
            return self.env.open_db(self.ReplayDb, txn=txn, create=False)
        except lmdb.NotFoundError:
            raise DeliveryUnprovisioned("m1seen. is not provisioned") from None

    @classmethod
    def _marker(cls, sender, ilk, said):
        if (not isinstance(sender, str) or not isinstance(said, str) or ilk not in cls.ReplayIlks
                or not cls._Ident.match(sender) or not cls._Ident.match(said)):
            raise ValueError("invalid replay marker components")
        return f"{sender}:{ilk}:{said}".encode("ascii")

    @staticmethod
    def _micros(name, val):
        if type(val) is not int or val < 0 or val >= 1 << 64:
            raise ValueError(f"{name} must be an int of UTC microseconds")
        return val

    @classmethod
    def _checkTopic(cls, topic):
        if not isinstance(topic, str) or not cls._Topic.match(topic.encode("ascii", "replace")):
            raise ValueError("invalid delivery topic")
        return topic.encode("ascii")

    def initDelivery(self, *, now):
        """Creates the opt-in m1seen. replay database with its clock floor.
        Offline provisioning only, on an empty mailbox. Refuses when m1seen.
        already exists or any delivery data is present; never re-initialises."""
        now = self._micros("now", now)
        with self.env.begin(write=True) as txn:
            try:
                self.env.open_db(self.ReplayDb, txn=txn, create=False)
            except lmdb.NotFoundError:
                pass
            else:
                raise DeliveryIntegrityError("m1seen. already provisioned")
            if txn.cursor(db=self.tpcs.sdb).first() or txn.cursor(db=self.msgs.sdb).first():
                raise DeliveryIntegrityError("mailbox is not empty")
            db = self.env.open_db(self.ReplayDb, txn=txn, create=True)
            txn.put(self.ReplayFloor, now.to_bytes(8, "big"), db=db)

    def loadDelivery(self, *, now, deadline=None):
        """Validates the delivery state and rebuilds its in-memory accounting.

        Never repairs. Bounded: at most ReplayMax markers plus floor, and
        DeliveryTotal index and body entries, each probing one extra.

        Parameters:
            now (int): UTC microseconds; below the stored floor is refused
            deadline (float | None): time.monotonic() limit for the scan

        Returns:
            counts (DeliveryCounts): rebuilt accounting"""
        now = self._micros("now", now)

        def tick():
            if deadline is not None and time.monotonic() > deadline:
                raise DeliveryDeadline("startup scan deadline")

        counts = DeliveryCounts()
        with self.env.begin() as txn:
            seen = self._replayDb(txn)
            floor = txn.get(self.ReplayFloor, db=seen)
            if floor is None or len(floor) != 8:
                raise DeliveryIntegrityError("m1seen. floor missing or malformed")
            counts.floor = int.from_bytes(floor, "big")
            if now < counts.floor:
                raise DeliveryClockError("clock below stored floor")

            for n, (key, val) in enumerate(txn.cursor(db=seen)):
                tick()
                if n > self.ReplayMax:
                    raise DeliveryIntegrityError("too many replay markers")
                key, val = bytes(key), bytes(val)
                if key == self.ReplayFloor:
                    continue
                parts = key.split(b":")
                if (len(parts) != 3 or len(val) != 8 or parts[1].decode("ascii", "replace") not in self.ReplayIlks
                        or not all(self._Ident.match(p.decode("ascii", "replace")) for p in (parts[0], parts[2]))):
                    raise DeliveryIntegrityError("malformed replay marker")
                counts.heap.append((int.from_bytes(val, "big"), key))
            counts.live = len(counts.heap)
            heapq.heapify(counts.heap)

            referenced = {}
            for n, (key, val) in enumerate(txn.cursor(db=self.tpcs.sdb)):
                tick()
                if n >= self.DeliveryTotal:
                    raise DeliveryIntegrityError("too many delivery entries")
                key, digb = bytes(key), bytes(val)
                topic, sep, tail = key.rpartition(b".")
                if (not sep or not self._Topic.match(topic) or len(tail) != 32
                        or not re.fullmatch(rb"[0-9a-f]{32}", tail)):
                    raise DeliveryIntegrityError("malformed delivery index key")
                topic, on = topic.decode("ascii"), int(tail, 16)
                if on != counts.ordinals.get(topic, 0):
                    raise DeliveryIntegrityError("delivery ordinals not consecutive")
                body = referenced.get(digb)
                if body is None:
                    raw = txn.get(digb, db=self.msgs.sdb)
                    if raw is None:
                        raise DeliveryIntegrityError("dangling delivery index")
                    body = bytes(raw)
                    try:
                        ok = Diger(qb64b=digb).verify(ser=body)
                    except Exception:
                        ok = False
                    if not ok or len(body) > self.DeliveryBodyMax:
                        raise DeliveryIntegrityError("delivery body does not match its digest")
                    try:
                        if body.decode("utf-8").encode("utf-8") != body:
                            raise ValueError
                    except ValueError:
                        raise DeliveryIntegrityError("delivery body is not UTF-8") from None
                    referenced[digb] = body
                counts.ordinals[topic] = on + 1
                counts.total += 1
                counts.size += len(body)
                if counts.ordinals[topic] > self.DeliveryPerTopic or counts.size > self.DeliveryBytes:
                    raise DeliveryIntegrityError("stored delivery exceeds its caps")

            for n, (key, _) in enumerate(txn.cursor(db=self.msgs.sdb)):
                tick()
                if n >= self.DeliveryTotal:
                    raise DeliveryIntegrityError("too many delivery bodies")
                if bytes(key) not in referenced:
                    raise DeliveryIntegrityError("orphan delivery body")
        return counts

    def _holdMarker(self, txn, seen, marker, expiry, now, counts):
        stored = txn.get(self.ReplayFloor, db=seen)
        if stored is None or int.from_bytes(stored, "big") != counts.floor:
            raise DeliveryIntegrityError("m1seen. floor changed outside this service")
        if not txn.put(marker, expiry.to_bytes(8, "big"), db=seen, overwrite=False):
            raise DeliveryDuplicate("replay marker held")
        txn.put(self.ReplayFloor, max(now, counts.floor).to_bytes(8, "big"), db=seen)

    def _admitMarker(self, *, sender, ilk, said, expiry, now, counts):
        marker = self._marker(sender, ilk, said)
        expiry = self._micros("expiry", expiry)
        now = self._micros("now", now)
        if now < counts.floor:
            raise DeliveryClockError("clock below stored floor")
        return marker, expiry, now

    def _committed(self, counts, marker, expiry, now):
        heapq.heappush(counts.heap, (expiry, marker))
        counts.live += 1
        counts.floor = max(now, counts.floor)

    def consumeReplay(self, *, sender, ilk, said, expiry, now, counts):
        """Holds a replay marker without a delivery (queries consume theirs
        before any response header). Raises DeliveryDuplicate when held,
        DeliveryReplayFull when every slot is held."""
        marker, expiry, now = self._admitMarker(sender=sender, ilk=ilk, said=said, expiry=expiry,
                                                now=now, counts=counts)
        try:
            with self.env.begin(write=True) as txn:
                seen = self._replayDb(txn)
                if txn.get(marker, db=seen) is not None:
                    raise DeliveryDuplicate("replay marker held")
                if counts.live >= self.ReplayMax:
                    raise DeliveryReplayFull("replay markers full")
                self._holdMarker(txn, seen, marker, expiry, now, counts)
                _deliveryCommitHook()
        except lmdb.MapFullError:
            raise DeliveryFull("mailbox map full") from None
        self._committed(counts, marker, expiry, now)

    def appendDelivery(self, *, topic, msg, sender, said, expiry, now, counts):
        """Durably delivers msg at the exact next ordinal of topic.

        One mbx write transaction holds the payload, the index entry, the
        exn replay marker and the clock floor: a crash before commit leaves
        none of them, after commit all of them. counts changes only after
        the commit.

        Parameters:
            topic (str): recipient + "/" + bare topic
            msg (bytes): UTF-8 payload
            sender (str), said (str): replay marker identity (ilk exn)
            expiry (int), now (int): UTC microseconds
            counts (DeliveryCounts): accounting from loadDelivery

        Returns:
            on (int): ordinal of the delivered entry"""
        topicb = self._checkTopic(topic)
        if not isinstance(msg, bytes):
            raise ValueError("msg must be bytes")
        try:
            if msg.decode("utf-8").encode("utf-8") != msg:
                raise ValueError
        except ValueError:
            raise ValueError("msg must be UTF-8") from None
        marker, expiry, now = self._admitMarker(sender=sender, ilk="exn", said=said, expiry=expiry,
                                                now=now, counts=counts)
        on = counts.ordinals.get(topic, 0)
        digb = Diger(ser=msg, code=MtrDex.Blake3_256).qb64b
        try:
            with self.env.begin(write=True) as txn:
                seen = self._replayDb(txn)
                if txn.get(marker, db=seen) is not None:
                    raise DeliveryDuplicate("replay marker held")
                if counts.live >= self.ReplayMax:
                    raise DeliveryReplayFull("replay markers full")
                if (on >= self.DeliveryPerTopic or counts.total >= self.DeliveryTotal
                        or counts.size + len(msg) > self.DeliveryBytes):
                    raise DeliveryFull("delivery cap reached")
                if (txn.get(dbing.onKey(topicb, on), db=self.tpcs.sdb) is not None
                        or (on and txn.get(dbing.onKey(topicb, on - 1), db=self.tpcs.sdb) is None)):
                    raise DeliveryIntegrityError("delivery index changed outside this service")
                existing = txn.get(digb, db=self.msgs.sdb)
                if existing is None:
                    txn.put(digb, msg, db=self.msgs.sdb, overwrite=False)
                elif bytes(existing) != msg:
                    raise DeliveryIntegrityError("conflicting delivery body")
                txn.put(dbing.onKey(topicb, on), digb, db=self.tpcs.sdb, overwrite=False)
                self._holdMarker(txn, seen, marker, expiry, now, counts)
                _deliveryCommitHook()
        except lmdb.MapFullError:
            raise DeliveryFull("mailbox map full") from None
        counts.ordinals[topic] = on + 1
        counts.total += 1
        counts.size += len(msg)
        self._committed(counts, marker, expiry, now)
        return on

    def readDelivery(self, *, topic, on):
        """Returns a detached bytes copy of the entry at exactly topic and on,
        or None at end of log. Never crosses a topic boundary; no transaction
        outlives the call."""
        topicb = self._checkTopic(topic)
        if type(on) is not int or on < 0:
            raise ValueError("on must be a nonnegative int")
        with self.env.begin() as txn:
            digb = txn.get(dbing.onKey(topicb, on), db=self.tpcs.sdb)
            if digb is None:
                return None
            body = txn.get(bytes(digb), db=self.msgs.sdb)
            if body is None:
                raise DeliveryIntegrityError("dangling delivery index")
            return bytes(body)

    def pruneReplay(self, *, now, counts, limit=None):
        """Removes at most limit (PrunePerTick) markers whose expiry is past.
        Live markers stay. Returns the number removed."""
        now = self._micros("now", now)
        limit = self.PrunePerTick if limit is None else limit
        due = []
        while counts.heap and len(due) < limit and counts.heap[0][0] < now:
            due.append(heapq.heappop(counts.heap))
        if not due:
            return 0
        try:
            with self.env.begin(write=True) as txn:
                seen = self._replayDb(txn)
                for expiry, marker in due:
                    val = txn.get(marker, db=seen)
                    if val is None or int.from_bytes(bytes(val), "big") != expiry:
                        raise DeliveryIntegrityError("replay marker changed outside this service")
                    txn.delete(marker, db=seen)
                _deliveryCommitHook()
        except BaseException:
            for item in due:
                heapq.heappush(counts.heap, item)
            raise
        counts.live -= len(due)
        return len(due)


class Respondant(doing.DoDoer):
    """
    Respondant processes buffer of response messages from inbound 'exn' messages and
    routes them to the appropriate mailbox.  If destination has witnesses, send response to
    one of the (randomly selected) witnesses.  Otherwise store the response in the recipients
    mailbox locally."""

    def __init__(self, hby, reps=None, cues=None, mbx=None, aids=None, **kwa):
        """
        Creates Respondant that uses local environment to find the destination KEL and stores
        peer to peer messages in mbx, the mailboxer

        Parameters:
            hab (Habitat):  local environment
            mbx (Mailboxer): storage for local messages"""
        self.reps = reps if reps is not None else decking.Deck()
        self.cues = cues if cues is not None else decking.Deck()

        self.hby = hby
        self.aids = aids
        self.mbx = mbx if mbx is not None else Mailboxer(name=self.hby.name)
        self.postman = Poster(hby=self.hby, mbx=self.mbx)

        doers = [self.postman, doing.doify(self.responseDo), doing.doify(self.cueDo)]
        super(Respondant, self).__init__(doers=doers, **kwa)

    def responseDo(self, tymth=None, tock=0.0, **kwa):
        """
        Doifiable Doist compatibile generator method to process response messages from `exn` handlers.
        If dest is not in local environment, ignore the response (for now).  If dest has witnesses,
        pick one at random and send the response to that witness for storage in the recipients mailbox
        on that witness.  Otherwise this is a peer to peer HTTP message and should be stored in a mailbox
        locally for the recipient.

        Usage:
            add result of doify on this method to doers list"""

        # enter context
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        while True:
            while self.reps:
                rep = self.reps.popleft()
                sender = rep["src"]
                recipient = rep["dest"]
                exn = rep["rep"]
                topic = rep["topic"]

                if recipient not in self.hby.kevers:
                    logger.error("unable to reply, dest {} not found".format(recipient))
                    continue

                senderHab = self.hby.habs[sender]
                if senderHab.mhab:
                    forwardHab = senderHab.mhab
                else:
                    forwardHab = senderHab

                # sign the exn to get the signature
                eattach = senderHab.endorse(exn, last=False, framed=True)
                del eattach[:exn.size]
                logger.info("Sending exn on %s from %s to %s", topic, sender, recipient)
                logger.debug("xn body=\n%s\n", exn.pretty())
                self.postman.send(recipient, topic=topic, serder=exn, hab=forwardHab, attachment=eattach)

                yield self.tock  # throttle just do one cue at a time

            yield self.tock

    def cueDo(self, tymth=None, tock=0.0, **kwa):
        """
         Returns doifiable Doist compatibile generator method (doer dog) to process
            Kevery and Tevery cues deque

        Usage:
            add result of doify on this method to doers list"""
        # enter context
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        while True:
            while not self.cues:
                yield self.tock

            cue = self.cues.pull() # self.cues.popleft()
            cueKin = cue["kin"]  # type or kind of cue
            if cueKin in ("receipt",):  # cue to receipt a received event from other pre
                serder = cue["serder"]  # Serder of received event for other pre
                cuedKed = serder.ked
                cuedPrefixer = Prefixer(qb64=cuedKed["i"])

                # If respondant configured with list of acceptable AIDs to witness for, check them here
                if self.aids is not None and cuedPrefixer.qb64 not in self.aids:
                    continue

                if cuedPrefixer.qb64 in self.hby.kevers:
                    kever = self.hby.kevers[cuedPrefixer.qb64]
                    owits = oset(kever.wits)
                    if match := owits.intersection(self.hby.prefixes):
                        pre = match.pop()
                        hab = self.hby.habByPre(pre)
                        if hab is None:
                            continue

                        raw = hab.receipt(serder, framed=True,
                                          version=serder.pvrsn,
                                          kind=serder.kind,
                                          gvrsn=serder.pvrsn)
                        rserder = SerderKERI(raw=raw)
                        del raw[:rserder.size]
                        self.postman.send(serder.pre, topic="receipt", serder=rserder, hab=hab, attachment=raw)

            elif cueKin in ("replay",):
                src = cue["src"]
                dest = cue["dest"]
                msgs = cue["msgs"]

                hab = self.hby.habByPre(src)
                if hab is None:
                    continue

                if dest not in self.hby.kevers:
                    continue

                for msg in msgs:
                    raw = bytearray(msg)
                    serder = SerderKERI(raw=raw)
                    del raw[:serder.size]
                    self.postman.send(dest, topic="replay", serder=serder, hab=hab, attachment=raw)

            elif cueKin in ("reply",):
                src = cue["src"]
                serder = cue["serder"]

                dest = cue["dest"]

                if dest not in self.hby.kevers:
                    continue

                hab = self.hby.habByPre(src)
                if hab is None:
                    continue

                atc = hab.endorse(serder, framed=False, gvrsn=serder.pvrsn)
                del atc[:serder.size]
                self.postman.send(hab=hab, dest=dest, topic="reply", serder=serder, attachment=atc)

            else:
                self.cues.push(cue)

            yield self.tock
