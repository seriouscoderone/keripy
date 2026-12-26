# -*- encoding: utf-8 -*-
"""
keri.cli.services.node_observer module

The hosted bulk observer driver O of the foreground node (W-138, P8-CHO
Section O and Section N5), with the same driver surface as the other roles.
node_runtime owns claims, clock, phases, cancellation, cleanup and output.
Admission has already checked, readonly under both locks:
- the local identity;
- O's complete observer service for exactly this head, name, base, alias,
  HTTP port and expected AID;
- the floor;
- the committed mirror prefix, through the readonly mirror probe.
This module builds one owned observer graph over the writable Keeper and
Baser node_runtime opened and the mirror opener admission handed over, and
checks the ready predicate on it.

prepare consumes the passcode once and injects the stores and the admitted
empty configuration into one authenticated Habery. It verifies the
exact-alias accepted nontransferable habitat O and its own HTTP location,
then rereads the service policy and binding and freezes them into
bulkobserving.Policy: P, its port, the pin, the readers and the independent
observation. It constructs the ObserverService. Main keeps the Keeper and
signs with Manager.sign(verfers=[O], indexed=False) behind the worker's
capacity-one rendezvous.

prepare then registers the worker's settle closer before the worker starts,
hands the Baser and the mirror opener to the one registered non-daemon
SyncWorker, and waits for its generation-tagged acknowledgment. From then on
main never reads the Baser. Last it calls bulkobserving.setupObserver with
the literal loopback host and the address port. The graph has one bounded
HTTP listener answering POST /bulk/lookup and one observer doer, and no TCP
listener, OOBI route, HaberyDoer (whose exit would close the worker's Baser
on main), mailbox, witness client or discovery.

check_ready reads only main's own evidence: the post-entry listener socket,
the exact sink, the service, its challenge and published view, the worker's
acknowledgment and liveness, and the doers bound to them. It returns the
ready-v5 object, which carries no OOBI, or raises Refusal. sidecar names
R/run/bulk-reader.json and its canonical {aid, generation, epoch} document,
the per-start 64-hex lookup challenge, which node_runtime publishes before
ready and retires first at drain. retire and quiescent are node_runtime's
drain hooks: retire invalidates the challenge and halts the worker first, and
quiescent is False until the worker's cooperative join succeeded. A failed
join therefore retains every custody.

Private internal module.
"""
import json
import os
import re
import secrets

from hio.core import http

from ...acdc import bulkpolicy as bp
from ...acdc import bulkreading as br
from ...acdc import mirroring as mr
from ...app import bulkobserving as bo
from ...app import bulkserving, habbing, indirecting
from ...core.coring import Verfer
from ...kering import AuthError, ConfigurationError

HOST = "127.0.0.1"
READER = "bulk-reader.json"
SIDECARS = (READER,)
_STATE = ("invalid_state", "INVALID_STATE")
_AUTH = ("authentication", "KEYSTORE_AUTH_FAILED")
_HEX64 = re.compile(r"[0-9a-f]{64}")


class Refusal(Exception):
    """A typed refusal: a fixed (kind, code) pair and nothing else."""

    def __init__(self, pair):
        super().__init__()
        self.pair = pair


class Graph:
    """Owned observer graph evidence: the accepted habitat, ordered doers,
    the listener, its app, the service and its worker, and every owned
    resource."""

    __slots__ = ("hby", "hab", "aid", "doers", "owned", "http", "tcp", "app", "service", "worker", "joined")

    def __init__(self):
        self.hby = self.hab = self.aid = None
        self.doers = []
        self.owned = []          # (resource, closer) in construction order
        self.http = self.app = self.service = self.worker = None
        self.tcp = None          # an observer never runs a TCP listener
        self.joined = None       # the worker's cooperative join: None until settled

    def dynamic(self):
        """O holds no dynamic client on main: the worker's one owned page
        socket is its own and closed before it ends."""
        return []

    def retire(self):
        """Drain, first: retire the challenge, refuse every request and the
        rendezvous, stop the schedule and interrupt the worker. Never waits."""
        if self.service is not None:
            self.service.stop()
        if self.worker is not None:
            self.worker.halt()

    def quiescent(self):
        """True only once the worker joined cleanly (or never started)."""
        return self.worker is None or self.joined is True


def _pin(policy):
    return br.decodeCheckpoint(json.dumps(policy["checkpoint"], separators=(",", ":"),
                                          ensure_ascii=False).encode("utf-8"))


def _frozen(hby, aid, port):
    """The startup policy, read on main before the transfer. Returns
    bulkobserving.Policy or raises Refusal."""
    state = bp.readService(hby.db, role="observer")
    p, b = state.policy, state.binding
    if p["aid"] != aid or b["aid"] != aid or b["http"] != port or len(b["peers"]) != 1:
        raise Refusal(_STATE)
    peer = b["peers"][0]
    issuer, sn, said, utc = b["observation"]
    return bo.Policy(aid=aid, epoch=p["epoch"], peer=peer["aid"], peerHttp=peer["http"], pin=_pin(p),
                     readers=tuple(b["readers"]),
                     observation=mr.KelObservation(issuer=issuer, sn=sn, said=said, observedUtc=utc))


def _located(hby, aid, port):
    """The own HTTP location and no other scheme, read on main before the
    transfer."""
    def url(record):
        if record is None:
            return None
        if type(record.url) is not str:
            raise Refusal(_STATE)
        return record.url
    if url(hby.db.locs.get(keys=(aid, "http"))) != f"http://{HOST}:{port}/":
        raise Refusal(_STATE)
    for keys, record in hby.db.locs.getTopItemIter(keys=(aid, "")):
        if len(keys) != 2 or keys[0] != aid or (keys[1] != "http" and url(record)):
            raise Refusal(_STATE)


def prepare(address, *, expected_aid, stores, config, passcode, register, diagnostic):
    """Build the owned observer graph. Returns Graph; raises Refusal for a
    failed authentication or an unacceptable habitat, service, prefix or
    worker start."""
    graph = Graph()

    def owner(resource):
        closer = resource.close

        def close():
            closer()
            return None
        register(close)
        graph.owned.append((resource, close))

    if set(stores) != {"ks", "db", "acdc"} or not callable(stores["acdc"]):
        raise Refusal(_STATE)
    bran = passcode()
    try:
        hby = habbing.Habery(name=address.name, base=address.base, headDirPath=address.head_dir,
                             temp=False, clear=False, free=False, ks=stores["ks"], db=stores["db"],
                             cf=config, bran=bran)
    except (AuthError, ValueError):
        raise Refusal(_AUTH) from None
    except ConfigurationError:
        raise Refusal(_STATE) from None
    finally:
        bran = None
    if not hby.inited:
        raise Refusal(_STATE)
    hab = hby.habByName(name=address.alias)
    if hab is None or hab.pre != expected_aid or not hab.accepted or hab.kever.transferable:
        raise Refusal(_STATE)
    graph.hby, graph.hab, graph.aid = hby, hab, hab.pre
    failed = False
    try:
        _located(hby, hab.pre, address.http_port)
        policy = _frozen(hby, hab.pre, address.http_port)
        mgr, verfers = hby.mgr, [Verfer(qb64=hab.pre)]

        def sign(raw):
            return mgr.sign(ser=raw, verfers=verfers, indexed=False)[0]
        service = bo.ObserverService(policy=policy, sign=sign, generation=secrets.token_hex(16),
                                     diagnostic=diagnostic)
        worker = bo.SyncWorker(service=service, db=hby.db, mirror=stores["acdc"])
    except (bp.BulkPolicyError, br.BulkReadError, mr.MirrorError, bo.ObserverError, ValueError, TypeError,
            KeyError):
        failed = True
    if failed:
        raise Refusal(_STATE)
    graph.service, graph.worker = service, worker

    def settle():
        graph.retire()
        graph.joined = worker.finish(bo.JOIN_SECONDS)
        if not graph.joined:
            raise RuntimeError("observer worker not joined")     # custody is retained
    register(settle)                     # registered before the start: drain always settles the worker
    reason = worker.begin(bo.STARTUP_SECONDS)                     # the transfer: main never reads the Baser again
    if reason is not None:
        raise Refusal(_STATE)
    try:
        doers = bo.setupObserver(service=service, worker=worker, httpHost=HOST, httpPort=address.http_port,
                                 owner=owner, diagnostic=diagnostic)
    except (bo.ObserverError, ValueError, TypeError):
        failed = True
    if failed:
        raise Refusal(_STATE)
    graph.doers = list(doers)
    servers = [r for r, _close in graph.owned if isinstance(r, http.Server)]
    servants = [r for r, _close in graph.owned if isinstance(r, indirecting._M1Servant)]
    if (len(doers) != 2 or len(graph.owned) != 2 or len(servers) != 1 or len(servants) != 1
            or servers[0].servant is not servants[0]
            or type(doers[0]) is not bo.ObserverDoer or doers[0].service is not service or doers[0].worker is not worker
            or getattr(doers[1], "server", None) is not servers[0]):
        raise Refusal(_STATE)
    graph.http = servers[0]
    graph.app = graph.http.app
    return graph


def _bound(server):
    """The actual bound (host, port) of a listener, or None."""
    sock = getattr(server, "ss", None)
    if sock is None or sock.fileno() == -1:
        return None
    try:
        name = sock.getsockname()
    except OSError:
        return None
    return name[0], name[1]


def _handlers_ok(app, service, aid):
    """Exactly one catch-all RegistrarSink bound to this service, no route."""
    sinks = list(getattr(app, "_sinks", ()))
    if len(sinks) != 1:
        return False
    pattern, sink = sinks[0][0], sinks[0][1]
    if type(sink) is not bulkserving.RegistrarSink or sink.service is not service or pattern.pattern != "/":
        return False
    for path in ("/", "/bulk/page", "/bulk/lookup", f"/oobi/{aid}/controller", "/oobi"):
        if app._router.find(path) is not None:
            return False
    return True


def check_ready(graph, *, address, generation):
    """The ready predicate on the entered observer graph, from main's own
    evidence only (never the Baser, which the worker owns). Returns ready-v5
    or raises Refusal(invalid_state)."""
    if address.tcp_port is not None or graph.tcp is not None:
        raise Refusal(_STATE)
    bound = _bound(graph.http.servant)
    if bound is None or bound != (HOST, address.http_port):
        raise Refusal(_STATE)
    aid, service, worker = graph.aid, graph.service, graph.worker
    challenge = service.challenge
    if (aid != service.policy.aid or service.stopped or service.fault is not None
            or type(challenge) is not str or not _HEX64.fullmatch(challenge)
            or type(service.slot.current()) is not mr.MirrorView
            or not worker.acked.is_set() or worker.ack != (worker.generation, None)
            or worker.done.is_set() or not worker.is_alive() or worker.daemon
            or not _handlers_ok(graph.app, service, aid)):
        raise Refusal(_STATE)
    doers = graph.doers
    if (len(doers) != 2 or type(doers[0]) is not bo.ObserverDoer or doers[0].service is not service
            or doers[0].worker is not worker or getattr(doers[1], "server", None) is not graph.http):
        raise Refusal(_STATE)
    return {
        "schema_version": "5",
        "kind": "keri.node.ready",
        "role": "observer",
        "pid": os.getpid(),
        "generation": generation,
        "aid": aid,
        "ports": {"http": bound[1], "tcp": None},
        "oobis": [],
    }


def sidecar(graph, *, generation):
    """The reader challenge file of this start: (name, document)."""
    challenge = graph.service.challenge
    if type(challenge) is not str or not _HEX64.fullmatch(challenge) or graph.service.stopped:
        raise Refusal(_STATE)
    return READER, {"aid": graph.aid, "generation": generation, "epoch": challenge}
