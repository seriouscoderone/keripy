# -*- encoding: utf-8 -*-
"""W-82 R7/R8: dynamic owners traced through real loopback sockets.

ADR-011 Step (c) Wave A (P6-ADR011-step-c-and-daemon.md, R7/R8). Test only: no
production edit, legacy ``sendDirect`` unchanged. Every socket the code under
test creates is recorded by object identity, through a ``socket.socket.__init__``
wrapper that monkeypatch restores, and checked closed (``fileno() == -1``) or
open. The test's own loopback peers are excluded by identity, and they observe
the remote end (EOF) independently. Dynamic deeds are read from the public
``.doers``/``.deeds``/``.clients`` of each owner.

Covered: Clienter.request construction (DNS, no socket), extend (socket at
enter), publication, prune, no-response exit, closeClients, a failed enter and
an interruption between extend and publication (httping.py:263-364);
Respondant.postman (storing.py:165); Poster.sendDirect and forward
(forwarding.py:179-236), removal and a raising messenger exit; and the
receiptDo extension of TCPMessenger and TCPStreamMessenger (agenting.py), on
success and on every failure path.

W-82 proved two findings (W-82 evidence). F1 stays a characterization, never
fixed here; F2 is fixed by Wave A2 (W-84 packet, W-85) and pinned as a
regression:

- **F1:** ``closeClients`` while the Clienter is still scheduled is not
  terminal. The still-scheduled ClientDoer reopens and connects a fresh socket
  on its next service, because hio ``tcp.Client.accept`` reopens when ``cs``
  is None. That socket is unpublished and only the DoDoer exit chain closes it.
- **F2:** a failed second enter in ``receiptDo`` of either TCP messenger drops
  the entered first ClientDoer from ``.doers`` and ``.deeds`` while its socket
  is open. Before A2 the socket stayed open for as long as the failure's
  traceback was retained and closed only through CPython refcount
  finalization, never through an owner walk. A2 guards the extension and
  closes the client directly before the failure leaves ``receiptDo``. The
  regression holds the traceback with cyclic GC disabled and requires the
  socket closed at once, for ordinary, interrupting and terminating failures,
  GeneratorExit at the generator boundary and a failing close. A failed first
  enter is already closed by the ClientDoer's own exit; A2's close repeats it
  harmlessly. Socket releases are counted by real descriptor closes, not by calls."""

import contextlib
import gc
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace

import pytest
from hio.base import doing
from hio.core import http
from hio.core.tcp import clienting as tclienting

from keri.app import agenting, configing, forwarding, habbing, httping, keeping, notifying, storing
from keri.core import Salter
from keri.db import basing, dbing
from keri.vdr import eventing as veventing

TOCK = 0.03125


# ---- isolation -------------------------------------------------------------------------

def _private_parent():
    """A canonical private per-user parent whose ancestors are root/euid owned, no g/o write."""
    if sys.platform == "darwin":
        out = subprocess.run(["/usr/bin/getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True,
                             text=True, check=True).stdout.strip()
        parent = os.path.realpath(out)
    else:
        parent = os.path.realpath(os.environ.get("XDG_RUNTIME_DIR", ""))
    assert parent and os.path.isabs(parent), "no private per-user parent: isolation cannot be shown"
    path = parent
    while True:
        st = os.lstat(path)
        assert stat.S_ISDIR(st.st_mode) and st.st_uid in (0, os.geteuid()), path
        if path != parent:
            assert not st.st_mode & 0o022, f"unsafe ancestor {path}"
        if path == "/":
            break
        path = os.path.dirname(path)
    assert os.lstat(parent).st_uid == os.geteuid() and not os.lstat(parent).st_mode & 0o077
    return parent


STORE_CLASSES = (dbing.LMDBer, keeping.Keeper, basing.Baser, veventing.Reger, configing.Configer,
                 notifying.Noter, storing.Mailboxer)


@pytest.fixture
def box(monkeypatch):
    root = tempfile.mkdtemp(prefix="kli-w82-", dir=_private_parent())
    os.chmod(root, 0o700)
    for sub in ("primary", "alt", "temp", "home"):
        os.mkdir(os.path.join(root, sub), 0o700)
    for klas in STORE_CLASSES:
        monkeypatch.setattr(klas, "TempHeadDir", os.path.join(root, "temp"), raising=False)
        monkeypatch.setattr(klas, "HeadDirPath", os.path.join(root, "primary"), raising=False)
        monkeypatch.setattr(klas, "AltHeadDirPath", os.path.join(root, "alt"), raising=False)
    monkeypatch.setenv("HOME", os.path.join(root, "home"))
    try:
        with contextlib.ExitStack() as stack:
            yield SimpleNamespace(root=root, stack=stack)
    finally:
        shutil.rmtree(root)
        assert not os.path.lexists(root)


def _hab(box, name="w82dyn"):
    hby = box.stack.enter_context(habbing.openHby(name=name, temp=True,
                                                  salt=Salter(raw=b"w82-dynamic-salt").qb64))
    hab = hby.makeHab(name="own", transferable=False)
    other = hby.makeHab(name="peer", transferable=False)
    for path in (hby.db.path, hby.ks.path):
        assert os.path.realpath(path).startswith(box.root + os.sep), "store outside the sandbox"
    return hby, hab, other


# ---- socket tracing --------------------------------------------------------------------

class Tracker:
    """Every socket constructed while armed, by identity; the test's own peers are excluded."""

    def __init__(self, monkeypatch):
        self.made, self.mine = [], []
        init = socket.socket.__init__
        made = self.made

        def traced(this, *pa, **kwa):
            init(this, *pa, **kwa)
            made.append(this)
        monkeypatch.setattr(socket.socket, "__init__", traced)

    def own(self, sock):
        self.mine.append(sock)
        return sock

    def theirs(self):
        return [s for s in self.made if not any(s is m for m in self.mine)]

    def opened(self):
        return [s for s in self.theirs() if s.fileno() != -1]


@pytest.fixture
def tracker(monkeypatch):
    t = Tracker(monkeypatch)
    yield t
    for s in t.made:                    # test cleanup only, after every assertion has run
        with contextlib.suppress(OSError):
            s.close()


class Peer:
    """A loopback listener that accepts, reads and optionally answers each HTTP request."""

    Reply = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"

    def __init__(self, tracker, respond=True):
        self.respond, self.tracker = respond, tracker
        self.lst = tracker.own(socket.socket())
        self.lst.bind(("127.0.0.1", 0))
        self.lst.listen(8)
        self.lst.setblocking(False)
        self.port = self.lst.getsockname()[1]
        self.conns = []

    def url(self, scheme="http"):
        return f"{scheme}://127.0.0.1:{self.port}"

    def service(self):
        while True:
            try:
                c, _ = self.lst.accept()
            except BlockingIOError:
                break
            self.tracker.own(c).setblocking(False)
            self.conns.append(SimpleNamespace(sock=c, buf=bytearray(), eof=False, answered=0))
        for conn in self.conns:
            while not conn.eof:
                try:
                    data = conn.sock.recv(65536)
                except BlockingIOError:
                    break
                except ConnectionResetError:
                    data = b""
                if not data:
                    conn.eof = True
                    break
                conn.buf.extend(data)
            if self.respond and not conn.eof and self._requests(conn.buf) > conn.answered:
                conn.sock.sendall(self.Reply)
                conn.answered += 1

    @staticmethod
    def _requests(buf):
        count, data = 0, bytes(buf)
        while (end := data.find(b"\r\n\r\n")) != -1:
            head = data[:end].decode("latin-1").lower()
            length = 0
            for line in head.split("\r\n"):
                if line.startswith("content-length:"):
                    length = int(line.split(":", 1)[1])
            if len(data) < end + 4 + length:
                break
            count += 1
            data = data[end + 4 + length:]
        return count

    def eofs(self):
        return [c.eof for c in self.conns]

    def close(self):
        for c in self.conns:
            c.sock.close()
        self.lst.close()


@pytest.fixture
def peers(tracker):
    made = []

    def make(respond=True):
        p = Peer(tracker, respond=respond)
        made.append(p)
        return p
    yield make
    for p in made:
        p.close()


def _pump(doist, peers, until=lambda: False, limit=400, gen=None):
    for _ in range(limit):
        if doist is not None:
            doist.recur()
        for p in peers:
            p.service()
        if gen is not None:
            try:
                gen.send(None)
            except StopIteration:
                return True
        if until():
            return True
    return False


def _deed_doers(dodoer):
    return [doer for dog, _, doer in dodoer.deeds if dog is not None]


def _client_doers(clienter):
    return [d for d in clienter.doers if isinstance(d, http.clienting.ClientDoer)]


# ---- R7: Clienter ---------------------------------------------------------------------

def test_r7_request_constructs_without_a_socket_then_extend_opens_one_then_publishes(box, tracker, peers,
                                                                                     monkeypatch):
    peer = peers()
    events = []
    clienter = httping.Clienter()
    doist = doing.Doist(tock=TOCK, real=True, doers=[clienter])
    doist.enter()
    try:
        getaddrinfo = socket.getaddrinfo
        monkeypatch.setattr(socket, "getaddrinfo",
                            lambda host, *pa, **kwa: events.append(("dns", host)) or getaddrinfo(host, *pa, **kwa))
        cinit = http.clienting.Client.__init__

        def construct(this, *pa, **kwa):
            events.append(("construct", len(tracker.theirs())))
            cinit(this, *pa, **kwa)
            events.append(("constructed", len(tracker.theirs())))
        monkeypatch.setattr(http.clienting.Client, "__init__", construct)
        enter = http.clienting.ClientDoer.enter

        def entered(this, **kwa):
            events.append(("enter", len(tracker.theirs())))
            enter(this, **kwa)
            events.append(("entered", len(tracker.theirs())))
        monkeypatch.setattr(http.clienting.ClientDoer, "enter", entered)

        class Published(list):
            def append(self, item):
                events.append(("publish", len(tracker.theirs())))
                super().append(item)
        clienter.clients = Published()

        client = clienter.request("GET", peer.url() + "/w82?x=1")
        at = [i for i, e in enumerate(events) if e[0] == "dns"]
        assert at and {events[i] for i in at} == {("dns", "127.0.0.1")}   # resolution happens, even on loopback
        assert at == list(range(1, 1 + len(at)))                          # and only inside construction
        assert [e for e in events if e[0] != "dns"] == [("construct", 0), ("constructed", 0),
                                                         ("enter", 0), ("entered", 1), ("publish", 1)]
        (sock,) = tracker.theirs()
        assert client.connector.cs is sock and sock.fileno() != -1
        (doer,) = _client_doers(clienter)
        assert doer.client is client and doer in _deed_doers(clienter)
        assert [c for c, d, _ in clienter.clients] == [client] and clienter.clients[0][1] is doer
    finally:
        doist.exit()
    assert tracker.opened() == []


def test_r7_a_responded_client_is_pruned_removed_and_its_socket_closed(box, tracker, peers):
    peer = peers()
    clienter = httping.Clienter()
    clienter.TimeoutClient = 0                       # prune as soon as a response is in
    doist = doing.Doist(tock=TOCK, real=True, doers=[clienter])
    doist.enter()
    try:
        client = clienter.request("GET", peer.url() + "/w82")
        (sock,) = tracker.theirs()
        assert _pump(doist, [peer], lambda: bool(client.responses) or not clienter.clients)
        assert _pump(doist, [peer], lambda: not clienter.clients)
        assert _client_doers(clienter) == [] and _deed_doers(clienter) == [clienter.doers[0]]
        assert sock.fileno() == -1 and client.connector.cs is None
        assert _pump(doist, [peer], lambda: peer.eofs() == [True])        # the remote end saw the close
        for _ in range(20):
            doist.recur()
        assert tracker.opened() == [] and len(tracker.theirs()) == 1       # nothing reopened
    finally:
        doist.exit()


def test_r7_a_no_response_client_is_never_pruned_and_closes_only_at_exit(box, tracker, peers):
    peer = peers(respond=False)
    clienter = httping.Clienter()
    clienter.TimeoutClient = 0
    doist = doing.Doist(tock=TOCK, real=True, doers=[clienter])
    doist.enter()
    client = clienter.request("POST", peer.url() + "/w82", body="{}")
    (sock,) = tracker.theirs()
    try:
        assert _pump(doist, [peer], lambda: bool(peer.conns) and len(peer.conns[0].buf) > 0)
        for _ in range(60):
            doist.recur()
            peer.service()
        assert not client.responses and [c for c, _, _ in clienter.clients] == [client]
        assert len(_client_doers(clienter)) == 1 and _client_doers(clienter)[0] in _deed_doers(clienter)
        assert sock.fileno() != -1 and peer.eofs() == [False]
    finally:
        doist.exit()
    assert sock.fileno() == -1 and tracker.opened() == []
    assert [c for c, _, _ in clienter.clients] == [client]          # still published: exit never depublishes
    assert _pump(None, [peer], lambda: peer.eofs() == [True])        # the remote end saw the close


def test_r7_close_clients_after_scheduling_stops_closes_every_published_socket(box, tracker, peers):
    answered, silent = peers(), peers(respond=False)
    clienter = httping.Clienter()
    doist = doing.Doist(tock=TOCK, real=True, doers=[clienter])
    doist.enter()
    a = clienter.request("GET", answered.url() + "/a")
    b = clienter.request("GET", silent.url() + "/b")
    assert _pump(doist, [answered, silent], lambda: bool(a.responses))
    socks = tracker.theirs()
    assert len(socks) == 2 and tracker.opened() == socks
    # scheduling has stopped: no recur from here on
    clienter.closeClients()
    assert tracker.opened() == [] and clienter.clients == []
    assert len(_client_doers(clienter)) == 2                        # doers are neither removed nor rescheduled
    assert len(_deed_doers(clienter)) == 3
    doist.exit()                                                    # exit after close reopens nothing
    assert tracker.opened() == [] and len(tracker.theirs()) == 2
    for p in (answered, silent):
        assert _pump(None, [p], lambda: p.eofs() == [True])


def test_r7_f1_close_clients_while_still_scheduled_reopens_an_unpublished_socket(box, tracker, peers):
    """F1 (proved, returned for a scoped decision): closeClients is terminal only once scheduling stopped."""
    peer = peers(respond=False)
    clienter = httping.Clienter()
    doist = doing.Doist(tock=TOCK, real=True, doers=[clienter])
    doist.enter()
    client = clienter.request("GET", peer.url() + "/w82")
    try:
        assert _pump(doist, [peer], lambda: len(peer.conns) == 1)
        (first,) = tracker.theirs()
        clienter.closeClients()
        assert first.fileno() == -1 and clienter.clients == [] and tracker.opened() == []
        assert _pump(doist, [peer], lambda: len(tracker.opened()) == 1, limit=60)
        (second,) = tracker.opened()
        assert second is not first and client.connector.cs is second           # hio reopened on service
        assert _pump(doist, [peer], lambda: len(peer.conns) == 2)                # and connected it
        assert clienter.clients == []                                           # unpublished: closeClients misses it
        clienter.closeClients()
        assert second.fileno() != -1
    finally:
        doist.exit()                                                            # only the exit chain closes it
    assert tracker.opened() == []


def test_r7_failed_enter_inside_extend_closes_that_client_and_publishes_nothing(box, tracker, peers,
                                                                              monkeypatch):
    peer = peers()
    clienter = httping.Clienter()
    doist = doing.Doist(tock=TOCK, real=True, doers=[clienter])
    doist.enter()
    try:
        opener = tclienting.Client.open

        def failing(this):
            opener(this)                     # the socket exists, then the enter fails
            raise OSError("w82 enter")
        monkeypatch.setattr(tclienting.Client, "open", failing)
        with pytest.raises(OSError, match="w82 enter"):
            clienter.request("GET", peer.url() + "/w82")
        (sock,) = tracker.theirs()
        assert sock.fileno() == -1                                   # the failing doer's own exit closed it
        assert clienter.clients == [] and _client_doers(clienter) == [] and len(clienter.deeds) == 1
    finally:
        doist.exit()
    assert tracker.opened() == []


def test_r7_interruption_between_extend_and_publication_is_reached_only_by_exit(box, tracker, peers,
                                                                              monkeypatch):
    peer = peers()
    clienter = httping.Clienter()
    doist = doing.Doist(tock=TOCK, real=True, doers=[clienter])
    doist.enter()
    try:
        def interrupted():
            raise KeyboardInterrupt
        monkeypatch.setattr(httping, "nowUTC", interrupted)    # evaluated after extend, before append
        with pytest.raises(KeyboardInterrupt):
            clienter.request("GET", peer.url() + "/w82")
        monkeypatch.undo()
        (sock,) = tracker.theirs()
        (doer,) = _client_doers(clienter)
        assert sock.fileno() != -1 and doer in _deed_doers(clienter) and clienter.clients == []
        clienter.closeClients()                                 # outside closeClients' reach
        assert sock.fileno() != -1
    finally:
        doist.exit()                                            # the DoDoer exit chain reaches the deed
    assert sock.fileno() == -1 and tracker.opened() == []


# ---- R8: Poster, Respondant and messengers ---------------------------------------------

def _send_direct(poster, hab, ctrl, url):
    gen = poster.sendDirect(hab, ends={ctrl: {"http": url}}, serder=hab.kever.serder, atc=None)
    next(gen)
    return gen


def _messengers(poster):
    return [d for d in poster.doers if isinstance(d, (agenting.HTTPMessenger, agenting.TCPMessenger))]


def test_r8_send_direct_traces_construction_extend_idle_and_removal(box, tracker, peers, monkeypatch):
    hby, hab, other = _hab(box)
    peer = peers()
    poster = forwarding.Poster(hby=hby)
    doist = doing.Doist(tock=TOCK, real=True, doers=[poster])
    doist.enter()
    events = []
    minit = agenting.HTTPMessenger.__init__

    def construct(this, *pa, **kwa):
        minit(this, *pa, **kwa)
        events.append(("constructed", len(tracker.theirs())))
    monkeypatch.setattr(agenting.HTTPMessenger, "__init__", construct)
    try:
        gen = _send_direct(poster, hab, other.pre, peer.url())
        (witer,) = _messengers(poster)
        assert events == [("constructed", 0)]                        # construction opens no socket
        (sock,) = tracker.theirs()
        assert witer.client.connector.cs is sock and witer in _deed_doers(poster)
        assert _pump(doist, [peer], gen=gen)                          # idle, then removed
        assert witer.idle and _messengers(poster) == [] and witer not in _deed_doers(poster)
        assert sock.fileno() == -1
        assert _pump(doist, [peer], lambda: peer.eofs() == [True])
        assert peer.conns[0].answered == 1 and len(witer.sent) == 1
    finally:
        doist.exit()
    assert tracker.opened() == [] and len(tracker.theirs()) == 1


def test_r8_send_direct_closed_while_waiting_keeps_its_messenger_until_poster_exit(box, tracker, peers):
    hby, hab, other = _hab(box)
    peer = peers(respond=False)
    poster = forwarding.Poster(hby=hby)
    doist = doing.Doist(tock=TOCK, real=True, doers=[poster])
    doist.enter()
    try:
        gen = _send_direct(poster, hab, other.pre, peer.url())
        assert _pump(doist, [peer], lambda: bool(peer.conns) and len(peer.conns[0].buf) > 0, gen=gen) is True
        (witer,) = _messengers(poster)
        gen.close()                                                  # GeneratorExit: no try/finally here
        (sock,) = tracker.theirs()
        assert _messengers(poster) == [witer] and witer in _deed_doers(poster)
        assert sock.fileno() != -1
        for _ in range(10):
            doist.recur()
        assert sock.fileno() != -1                                   # stays scheduled and open
    finally:
        doist.exit()                                                 # Poster.exit closes it in a normal chain
    assert tracker.opened() == []
    assert _pump(None, [peer], lambda: peer.eofs() == [True])


def test_r8_forward_closed_while_waiting_removes_its_messenger_in_finally(box, tracker, peers):
    hby, hab, other = _hab(box)
    peer = peers(respond=False)
    poster = forwarding.Poster(hby=hby)
    doist = doing.Doist(tock=TOCK, real=True, doers=[poster])
    doist.enter()
    try:
        serder = hab.kever.serder                                    # a genuine signed inception (W-95/Q1 C):
        signed = hab.endorse(serder)                                 # upstream V2 /fwd parses its payload
        assert signed.startswith(serder.raw)
        atc = signed[len(serder.raw):]                               # createForward prepends serder.raw itself
        assert atc
        gen = poster.forward(hab, ends={other.pre: {"http": peer.url()}}, recp=other.pre,
                             serder=serder, atc=atc, topic="w82")
        next(gen)
        (witer,) = _messengers(poster)
        (sock,) = tracker.theirs()
        assert _pump(doist, [peer], lambda: bool(peer.conns) and len(peer.conns[0].buf) > 0, gen=gen) is True
        assert sock.fileno() != -1
        gen.close()
        assert _messengers(poster) == [] and witer not in _deed_doers(poster)
        assert sock.fileno() == -1                                   # removed and closed immediately
    finally:
        doist.exit()
    assert tracker.opened() == []


def test_r8_raising_messenger_exit_aborts_poster_exit_and_a_retry_closes_the_rest(box, tracker, peers):
    hby, hab, other = _hab(box)
    first, second = peers(respond=False), peers(respond=False)
    poster = forwarding.Poster(hby=hby)
    doist = doing.Doist(tock=TOCK, real=True, doers=[poster])
    doist.enter()
    g1 = _send_direct(poster, hab, other.pre, first.url())
    g2 = _send_direct(poster, hab, other.pre, second.url())
    w1, w2 = _messengers(poster)
    s1, s2 = tracker.theirs()
    assert w1.client.connector.cs is s1 and w2.client.connector.cs is s2
    exit2 = w2.exit

    def raising(deeds=None):
        exit2(deeds)                                                 # really closes, then fails
        raise RuntimeError("w82 messenger exit")
    w2.exit = raising
    with pytest.raises(RuntimeError, match="w82 messenger exit"):
        doist.exit()                                                 # aborts the pop-and-close loop
    assert s2.fileno() == -1 and s1.fileno() != -1
    assert w1 in _deed_doers(poster) and w2 not in _deed_doers(poster)  # the rest stays reachable
    poster.exit()                                                    # the R9 retry reaches it
    assert s1.fileno() == -1 and tracker.opened() == [] and _deed_doers(poster) == []
    g1.close()
    g2.close()


def test_r8_respondant_owns_its_postman_and_postman_messengers_close_with_it(box, tracker, peers):
    hby, hab, other = _hab(box)
    mbx = storing.Mailboxer(name="w82", temp=True)
    box.stack.callback(mbx.close, clear=True)
    peer = peers(respond=False)
    rep = storing.Respondant(hby=hby, mbx=mbx)
    assert isinstance(rep.postman, forwarding.Poster) and rep.doers[0] is rep.postman
    assert rep.postman.mbx is mbx and rep.postman.hby is hby
    doist = doing.Doist(tock=TOCK, real=True, doers=[rep])
    doist.enter()
    try:
        gen = _send_direct(rep.postman, hab, other.pre, peer.url())
        (witer,) = _messengers(rep.postman)
        assert witer in _deed_doers(rep.postman) and rep.postman in _deed_doers(rep)
        (sock,) = tracker.theirs()
        assert _pump(doist, [peer], lambda: bool(peer.conns), gen=gen) is True
        gen.close()
        assert sock.fileno() != -1
    finally:
        doist.exit()                                                 # Respondant -> Poster -> messenger
    assert sock.fileno() == -1 and tracker.opened() == []


TCP_CLASSES = (agenting.TCPMessenger, agenting.TCPStreamMessenger)
tcp_classes = pytest.mark.parametrize("klas", TCP_CLASSES, ids=lambda k: k.__name__)


def _tcp_messenger(klas, hab, other, peer):
    return klas(hab=hab, wit=other.pre, url=peer.url("tcp"))


class Clients:
    """Every hio TCP Client built while armed, every Client.close call and every real release.

    ``calls`` records, per Client.close call, whether the client held a socket
    (``cs``) at the call. hio's idempotent ``Client.reopen`` begins with its own
    close while ``cs`` is still None, so that call is recorded as False. A
    release is a ``socket.close`` on a socket that was open at the call, so a
    guarded repeated close is a call but not a release, and refcount
    finalization (which never calls ``socket.close``) is not counted. ``fail``
    is raised once, after the real close of a live client."""

    def __init__(self, monkeypatch):
        self.made, self.calls, self.releases, self.fail = [], [], [], None
        init, close, sclose = tclienting.Client.__init__, tclienting.Client.close, socket.socket.close

        def made(this, *pa, **kwa):
            init(this, *pa, **kwa)
            self.made.append(this)

        def closing(this):
            live = this.cs is not None
            self.calls.append(live)
            result = close(this)
            if live and self.fail is not None:                         # one shot, after the real close
                fail, self.fail = self.fail, None
                raise fail
            return result

        def released(this):
            if this.fileno() != -1:
                self.releases.append(this)
            return sclose(this)
        monkeypatch.setattr(tclienting.Client, "__init__", made)
        monkeypatch.setattr(tclienting.Client, "close", closing)
        monkeypatch.setattr(socket.socket, "close", released)

    def released(self, sock):
        return sum(1 for s in self.releases if s is sock)


def _fail_second_enter(messenger, tracker, raised, seen):
    """Replace msgDo: at its first advance record the open tracked sockets, then raise before yielding."""
    def failing(tymth=None, tock=0.0, **opts):
        seen.append([s for s in tracker.theirs() if s.fileno() != -1])
        raise raised.pop()
        yield
    messenger.msgDo = failing


def _assert_closed_now(client, sock, tracker, clients):
    """Immediate closure, checked while the failure and its traceback are still held."""
    assert sock.fileno() == -1, f"entered client socket still open after the failure: fd {sock.fileno()}"
    assert client.cs is None
    assert tracker.opened() == [] and clients.released(sock) == 1


@tcp_classes
def test_r8_tcp_messenger_extend_enters_both_deeds_and_exit_closes_the_socket(box, tracker, peers, monkeypatch,
                                                                              klas):
    hby, hab, other = _hab(box)
    peer = peers(respond=False)
    clients = Clients(monkeypatch)
    messenger = _tcp_messenger(klas, hab, other, peer)
    doist = doing.Doist(tock=TOCK, real=True, doers=[messenger])
    doist.enter()
    try:
        assert tracker.theirs() == []
        doist.recur()                                                # receiptDo resumes and extends
        (sock,) = tracker.theirs()
        (client,) = clients.made
        assert client.cs is sock and True not in clients.calls       # success never takes the error branch
        kinds = [type(d).__name__ for d in messenger.doers]
        assert kinds == ["method", "ClientDoer", "method"] and len(_deed_doers(messenger)) == 3
        msg = bytearray(hab.replay())
        messenger.msgs.append(msg)
        assert _pump(doist, [peer], lambda: len(messenger.sent) == 1 and len(peer.conns) == 1
                     and len(peer.conns[0].buf) >= len(msg))
        assert list(messenger.sent) == [msg] and bytes(peer.conns[0].buf) == bytes(msg)   # real loopback delivery
        assert sock.fileno() != -1 and True not in clients.calls and clients.released(sock) == 0
    finally:
        doist.exit()
    assert sock.fileno() == -1 and tracker.opened() == [] and clients.released(sock) == 1


@tcp_classes
@pytest.mark.parametrize("retain", ["exception", "traceback"])
def test_r8_f2_failed_second_enter_closes_the_entered_client_before_the_failure_leaves(box, tracker, peers,
                                                                                      monkeypatch, klas, retain):
    """F2 regression (A2): no finalization, owner walk or exit is needed to close the entered client."""
    hby, hab, other = _hab(box)
    peer = peers(respond=False)
    clients = Clients(monkeypatch)
    messenger = _tcp_messenger(klas, hab, other, peer)
    injected = RuntimeError("w85 second enter")
    seen = []
    _fail_second_enter(messenger, tracker, [injected], seen)
    doist = doing.Doist(tock=TOCK, real=True, doers=[messenger])
    doist.enter()
    enabled = gc.isenabled()
    gc.disable()                                                     # refcount only, no cycle collection
    try:
        held = tb = None
        try:
            doist.recur()
        except RuntimeError as ex:
            held, tb = ex, ex.__traceback__                          # an owner keeping its primary failure
        assert held is injected and tb is not None
        del injected
        if retain == "traceback":
            del held                                                 # only the traceback is retained
        (client,) = clients.made
        assert len(seen) == 1 and len(seen[0]) == 1                  # exactly one socket open at the msgDo advance
        (sock,) = seen[0]
        assert tracker.theirs() == [sock]
        assert [type(d).__name__ for d in messenger.doers] == ["method"]
        assert _deed_doers(messenger) == []                          # never published: no owner walk reaches it
        _assert_closed_now(client, sock, tracker, clients)
        assert tb is not None
    finally:
        if enabled:
            gc.enable()
        doist.exit()
    assert tracker.opened() == [] and clients.released(sock) == 1


class Halt(BaseException):
    """A direct BaseException subclass, neither Exception nor an interpreter signal."""


@tcp_classes
@pytest.mark.parametrize("kind", [Halt, KeyboardInterrupt, SystemExit], ids=lambda k: k.__name__)
def test_r8_a2_interruption_and_termination_propagate_unchanged_after_the_close(box, tracker, peers,
                                                                                monkeypatch, klas, kind):
    hby, hab, other = _hab(box)
    peer = peers(respond=False)
    clients = Clients(monkeypatch)
    messenger = _tcp_messenger(klas, hab, other, peer)
    injected = kind("w85 interrupted")
    seen = []
    _fail_second_enter(messenger, tracker, [injected], seen)
    doist = doing.Doist(tock=TOCK, real=True, doers=[messenger])
    doist.enter()
    enabled = gc.isenabled()
    gc.disable()
    try:
        with pytest.raises(kind) as info:
            doist.recur()
        assert info.value is injected and info.value.__traceback__ is not None
        (client,) = clients.made
        (sock,) = seen[0]
        _assert_closed_now(client, sock, tracker, clients)
    finally:
        if enabled:
            gc.enable()
        doist.exit()
    assert tracker.opened() == []


@tcp_classes
def test_r8_a2_generator_exit_at_the_receiptdo_boundary_propagates_after_the_close(box, tracker, peers,
                                                                                   monkeypatch, klas):
    """Drive receiptDo's own generator: the DoDoer's GeneratorExit handling cannot mask it here."""
    hby, hab, other = _hab(box)
    peer = peers(respond=False)
    clients = Clients(monkeypatch)
    messenger = _tcp_messenger(klas, hab, other, peer)
    injected = GeneratorExit("w85 generator exit")
    seen = []
    _fail_second_enter(messenger, tracker, [injected], seen)
    doist = doing.Doist(tock=TOCK, real=True, doers=[messenger])
    doist.enter()
    enabled = gc.isenabled()
    gc.disable()
    try:
        (dog,) = [dog for dog, _, doer in messenger.deeds if doer is messenger.doers[0]]
        assert messenger.doers[0].__name__ == "receiptDo"           # doify's copy of receiptDo
        with pytest.raises(GeneratorExit) as info:
            dog.send(doist.tyme)
        assert info.value is injected
        (client,) = clients.made
        (sock,) = seen[0]
        _assert_closed_now(client, sock, tracker, clients)
    finally:
        if enabled:
            gc.enable()
        doist.exit()
    assert tracker.opened() == []


@tcp_classes
def test_r8_a2_a_failing_close_propagates_with_the_original_failure_chained(box, tracker, peers, monkeypatch,
                                                                            klas):
    hby, hab, other = _hab(box)
    peer = peers(respond=False)
    clients = Clients(monkeypatch)
    messenger = _tcp_messenger(klas, hab, other, peer)
    injected, closeFailed = RuntimeError("w85 second enter"), OSError("w85 close failed")
    clients.fail = closeFailed
    seen = []
    _fail_second_enter(messenger, tracker, [injected], seen)
    doist = doing.Doist(tock=TOCK, real=True, doers=[messenger])
    doist.enter()
    enabled = gc.isenabled()
    gc.disable()
    try:
        with pytest.raises(OSError) as info:
            doist.recur()
        assert info.value is closeFailed and info.value.__context__ is injected       # both observable
        (client,) = clients.made
        (sock,) = seen[0]
        assert clients.calls.count(True) == 1
        _assert_closed_now(client, sock, tracker, clients)            # the real close ran before the failure
    finally:
        if enabled:
            gc.enable()
        doist.exit()
    assert tracker.opened() == []


@tcp_classes
def test_r8_a2_failed_first_enter_is_closed_by_its_own_exit_and_the_a2_close_is_a_harmless_repeat(
        box, tracker, peers, monkeypatch, klas):
    """hio Doer.do runs exit in finally, so ClientDoer closes its own client when its enter fails."""
    hby, hab, other = _hab(box)
    peer = peers(respond=False)
    clients = Clients(monkeypatch)
    messenger = _tcp_messenger(klas, hab, other, peer)
    injected, advanced = RuntimeError("w85 first enter"), []
    enter = tclienting.ClientDoer.enter

    def failingEnter(this, **kwa):
        enter(this, **kwa)                                           # the socket is open
        raise injected
    monkeypatch.setattr(tclienting.ClientDoer, "enter", failingEnter)
    msgDo = messenger.msgDo

    def recording(tymth=None, tock=0.0, **opts):
        advanced.append(True)
        yield from msgDo(tymth=tymth, tock=tock, **opts)
    messenger.msgDo = recording
    doist = doing.Doist(tock=TOCK, real=True, doers=[messenger])
    doist.enter()
    enabled = gc.isenabled()
    gc.disable()
    try:
        with pytest.raises(RuntimeError) as info:
            doist.recur()
        assert info.value is injected and advanced == []             # the second doer never entered
        (client,) = clients.made
        (sock,) = tracker.theirs()
        # reopen's own close (no socket yet), ClientDoer's exit (the release), A2's guarded repeat (a no-op)
        assert clients.calls == [False, True, False]
        _assert_closed_now(client, sock, tracker, clients)            # one real release, not two
        assert [type(d).__name__ for d in messenger.doers] == ["method"] and _deed_doers(messenger) == []
    finally:
        if enabled:
            gc.enable()
        doist.exit()
    assert tracker.opened() == [] and clients.released(sock) == 1
