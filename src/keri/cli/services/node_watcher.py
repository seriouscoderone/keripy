# -*- encoding: utf-8 -*-
"""
keri.cli.services.node_watcher module

The watcher driver of the foreground node (W-118, P7-W1 Section N item 4),
with the same driver surface as node_witness and node_mailbox. node_runtime
owns claims, clock, phases, cancellation, cleanup and output; admission has
already checked, readonly under both locks, the local identity and a complete
w1. watcher binding for exactly this head, name, base, alias, HTTP port and
expected AID, with no m1policy. reservation. This module only builds one owned
watcher graph over the writable Keeper and Baser node_runtime opened and the
admitted configuration snapshot, and checks the ready predicate on it.

prepare consumes the passcode once, injects the writable Keeper and Baser and
the admitted snapshot (whose path is the plan's own CF target, which the
watcher library compares with the binding) into one authenticated Habery,
verifies the exact-alias accepted nontransferable habitat W, and calls
watching.setupWatcher with the literal loopback host, the address port, an
owner adapter and the diagnostic sink. The owner adapter hands each
constructed resource's closer to the runtime's private closer stack, so
partial graphs are released. The graph has one HTTP listener, the evidence
and reply doers of one WatchService, and no TCP listener, registry, mailbox,
receipt or OOBI resolution component.

check_ready reads the actual post-entry listener socket, the exact handler
set, the controller endpoint record, the exact own HTTP location, the policy
reservation (unchanged from the service's binding), C's grant against
accepted evidence, the loaded conflict index, the witness client scheduler
and the doers bound to the service, and returns the ready-v3 object or raises
Refusal. It holds with no enrolled watch: readiness asserts the ability to
observe, never freshness or the absence of a remote fork. It never repairs,
rewrites or probes anything else.

Private internal module.
"""
import os

from hio.core import http

from ...app import habbing, indirecting, watching, watchserving
from ...app.watchevidence import EvidenceEngine, RoundsMax
from ...kering import AuthError, ConfigurationError

HOST = "127.0.0.1"
_STATE = ("invalid_state", "INVALID_STATE")
_AUTH = ("authentication", "KEYSTORE_AUTH_FAILED")


class Refusal(Exception):
    """A typed refusal: a fixed (kind, code) pair and nothing else."""

    def __init__(self, pair):
        super().__init__()
        self.pair = pair


class Graph:
    """Owned watcher graph evidence: the accepted habitat, ordered doers, the
    listener, its app and service, and every owned resource."""

    __slots__ = ("hby", "hab", "aid", "doers", "owned", "http", "tcp", "app", "service")

    def __init__(self):
        self.hby = self.hab = self.aid = None
        self.doers = []
        self.owned = []          # (resource, closer) in construction order
        self.http = self.app = self.service = None
        self.tcp = None          # a watcher never runs a TCP listener

    def dynamic(self):
        """Every reachable dynamic owner now: the active witness fetches of the
        service's evidence engine, each holding its client."""
        engine = None if self.service is None else getattr(self.service, "evidence", None)
        if engine is None:
            return []
        return [rnd.fetch for rnd in list(engine.active) if getattr(rnd, "fetch", None) is not None]


def prepare(address, *, expected_aid, stores, config, passcode, register, diagnostic):
    """Build the owned watcher graph. Returns Graph; raises Refusal for a
    failed authentication or an unacceptable habitat or binding."""
    graph = Graph()

    def owner(resource):
        closer = resource.close

        def close():
            closer()
            return None
        register(close)
        graph.owned.append((resource, close))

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
        doers = watching.setupWatcher(hby=hby, hab=hab, httpHost=HOST, httpPort=address.http_port,
                                      owner=owner, diagnostic=diagnostic)
    except (watchserving.WatcherPolicyError, ValueError, TypeError):
        failed = True
    if failed:
        raise Refusal(_STATE)
    graph.doers = [habbing.HaberyDoer(habery=hby), *doers]
    servers = [r for r, _close in graph.owned if isinstance(r, http.Server)]
    servants = [r for r, _close in graph.owned if isinstance(r, indirecting._M1Servant)]
    if (len(doers) != 3 or len(graph.owned) != 2 or len(servers) != 1 or len(servants) != 1
            or servers[0].servant is not servants[0] or getattr(doers[0], "server", None) is not servers[0]
            or not isinstance(doers[1], watchserving.EvidenceDoer)
            or not isinstance(doers[2], watchserving.ReplyDoer)
            or doers[1].service is not doers[2].service):
        raise Refusal(_STATE)
    graph.http = servers[0]
    graph.app = graph.http.app
    graph.service = doers[1].service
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
    """Exactly one catch-all WatchSink bound to this service, no route."""
    sinks = list(getattr(app, "_sinks", ()))
    if len(sinks) != 1:
        return False
    pattern, sink = sinks[0][0], sinks[0][1]
    if not isinstance(sink, watchserving.WatchSink) or sink.service is not service or pattern.pattern != "/":
        return False
    for path in ("/", "/receipts", "/query", "/ext/oobi", f"/oobi/{aid}/controller"):
        if app._router.find(path) is not None:
            return False
    return True


def _url(record):
    if record is None:
        return None
    if type(record.url) is not str:
        raise Refusal(_STATE)
    return record.url


def _scheduler_ok(graph, service):
    """The service's own evidence engine with its conflict index loaded, one
    scheduled unit per bound subject, at most RoundsMax active rounds, and the
    graph's evidence and reply doers bound to this service."""
    engine = getattr(service, "evidence", None)
    if type(engine) is not EvidenceEngine or engine.service is not service:
        return False
    oids = {s.oid for s in service.binding.subjects}
    if type(engine.conflicts) is not dict or not set(engine.conflicts) <= oids:
        return False
    if type(engine.subjects) is not dict or set(engine.subjects) != oids or len(engine.active) > RoundsMax:
        return False
    if type(service.replies) is not list or len(service.replies) > service.RepliesMax:
        return False
    doers = graph.doers
    return (len(doers) == 4 and isinstance(doers[2], watchserving.EvidenceDoer)
            and isinstance(doers[3], watchserving.ReplyDoer)
            and doers[2].service is service and doers[3].service is service)


def check_ready(graph, *, address, generation):
    """The ready predicate on the entered watcher graph. Returns ready-v3 or
    raises Refusal(invalid_state)."""
    if address.tcp_port is not None or graph.tcp is not None:
        raise Refusal(_STATE)
    bound = _bound(graph.http.servant)
    if bound is None or bound != (HOST, address.http_port):
        raise Refusal(_STATE)
    aid, hby, service = graph.aid, graph.hby, graph.service
    if aid not in hby.habs or aid not in hby.kevers or hby.kevers[aid].transferable:
        raise Refusal(_STATE)
    if (service.hab is not graph.hab or service.binding.aid != aid or service.binding.http_port != bound[1]
            or not _handlers_ok(graph.app, service, aid)):
        raise Refusal(_STATE)
    end = hby.db.ends.get(keys=(aid, "controller", aid))
    if end is None or end.allowed is not True or end.enabled is False:
        raise Refusal(_STATE)
    if _url(hby.db.locs.get(keys=(aid, "http"))) != f"http://{HOST}:{bound[1]}/":
        raise Refusal(_STATE)
    for keys, record in hby.db.locs.getTopItemIter(keys=(aid, "")):
        if len(keys) != 2 or keys[0] != aid or (keys[1] != "http" and _url(record)):
            raise Refusal(_STATE)
    if service.fault is not None:
        raise Refusal(_STATE)
    failed = False
    try:
        if watchserving.readWatcherPolicy(hby.db) != service.binding:
            failed = True
        else:
            watchserving.checkGrant(hby.db, service.binding)
    except watchserving.WatcherPolicyError:
        failed = True
    if failed or not _scheduler_ok(graph, service):
        raise Refusal(_STATE)
    return {
        "schema_version": "3",
        "kind": "keri.node.ready",
        "role": "watcher",
        "pid": os.getpid(),
        "generation": generation,
        "aid": aid,
        "ports": {"http": bound[1], "tcp": None},
        "oobis": [f"http://{HOST}:{bound[1]}/oobi/{aid}/controller"],
    }
