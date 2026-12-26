# -*- encoding: utf-8 -*-
"""
keri.cli.services.node_registrar module

The hosted bulk registrar driver P of the foreground node (W-135, P8-CHO
Section N4 and Section H), with the same driver surface as node_witness,
node_mailbox and node_watcher. node_runtime owns claims, clock, phases,
cancellation, cleanup and output; admission has already checked, readonly
under both locks, the local identity, P's complete publication service for
exactly this head, name, base, alias, HTTP port and expected AID, the replay
floor and the readonly publication against its pin and grant. This module
only builds one owned registrar graph over the writable Keeper and Baser and
the readonly publication RegBaser node_runtime opened, and checks the ready
predicate on it.

prepare consumes the passcode once, injects the stores and the admitted
empty configuration into one authenticated Habery, verifies the exact-alias
accepted nontransferable habitat P, rereads the service policy, opens the
verified publication at its pin (registered with the owner), constructs the
RegistrarService (durable replay admission and the private live grant
authority) and calls bulkserving.setupRegistrar with the literal loopback
host, the address port, an owner adapter and the diagnostic sink. The graph
has one bounded HTTP listener serving POST /bulk/page, one maintenance doer,
and no TCP listener, OOBI route, mailbox, witness client or discovery.

check_ready reads the actual post-entry listener socket, the exact sink, the
own HTTP location, the service binding and pin (unchanged), the publication,
the replay floor against the clock and the doers bound to the service, and
returns the ready-v4 object, which carries no OOBI, or raises Refusal. It
never repairs, rewrites or probes anything else.

Private internal module.
"""
import json
import os

from hio.core import http

from ...acdc import bulkpolicy as bp
from ...acdc import bulkreading as br
from ...app import bulkserving, habbing, indirecting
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
    """Owned registrar graph evidence: the accepted habitat, ordered doers,
    the listener, its app and service, the publication and every owned
    resource."""

    __slots__ = ("hby", "hab", "aid", "doers", "owned", "http", "tcp", "app", "service", "publication")

    def __init__(self):
        self.hby = self.hab = self.aid = None
        self.doers = []
        self.owned = []          # (resource, closer) in construction order
        self.http = self.app = self.service = self.publication = None
        self.tcp = None          # a registrar never runs a TCP listener

    def dynamic(self):
        """P holds no dynamic client: nothing reachable beyond owned."""
        return []


def _pin(policy):
    return br.decodeCheckpoint(json.dumps(policy["checkpoint"], separators=(",", ":"),
                                          ensure_ascii=False).encode("utf-8"))


def prepare(address, *, expected_aid, stores, config, passcode, register, diagnostic):
    """Build the owned registrar graph. Returns Graph; raises Refusal for a
    failed authentication or an unacceptable habitat, service or
    publication."""
    graph = Graph()

    def owner(resource):
        closer = resource.close

        def close():
            closer()
            return None
        register(close)
        graph.owned.append((resource, close))

    if set(stores) != {"ks", "db", "acdc"}:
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
        state = bp.readService(hby.db, role="publication")
        if state.policy["aid"] != hab.pre or state.binding["http"] != address.http_port:
            raise Refusal(_STATE)
        publication = br.openPublication(baser=stores["acdc"], db=hby.db, checkpoint=_pin(state.policy))
        owner(publication)
        graph.publication = publication
        service = bulkserving.RegistrarService(hby=hby, hab=hab, publication=publication, diagnostic=diagnostic)
        doers = bulkserving.setupRegistrar(service=service, httpHost=HOST, httpPort=address.http_port,
                                           owner=owner, diagnostic=diagnostic)
    except (bp.BulkPolicyError, br.BulkReadError, bulkserving.RegistrarError, ValueError, TypeError):
        failed = True
    if failed:
        raise Refusal(_STATE)
    graph.doers = [habbing.HaberyDoer(habery=hby), *doers]
    servers = [r for r, _close in graph.owned if isinstance(r, http.Server)]
    servants = [r for r, _close in graph.owned if isinstance(r, indirecting._M1Servant)]
    if (len(doers) != 2 or len(graph.owned) != 3 or graph.owned[0][0] is not publication
            or len(servers) != 1 or len(servants) != 1 or servers[0].servant is not servants[0]
            or getattr(doers[0], "server", None) is not servers[0]
            or type(doers[1]) is not bulkserving.RegistrarDoer or doers[1].service is not service):
        raise Refusal(_STATE)
    graph.http = servers[0]
    graph.app = graph.http.app
    graph.service = service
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


def _url(record):
    if record is None:
        return None
    if type(record.url) is not str:
        raise Refusal(_STATE)
    return record.url


def check_ready(graph, *, address, generation):
    """The ready predicate on the entered registrar graph. Returns ready-v4
    or raises Refusal(invalid_state)."""
    if address.tcp_port is not None or graph.tcp is not None:
        raise Refusal(_STATE)
    bound = _bound(graph.http.servant)
    if bound is None or bound != (HOST, address.http_port):
        raise Refusal(_STATE)
    aid, hby, service, publication = graph.aid, graph.hby, graph.service, graph.publication
    if aid not in hby.habs or aid not in hby.kevers or hby.kevers[aid].transferable:
        raise Refusal(_STATE)
    if (service.hab is not graph.hab or service.aid != aid or service.publication is not publication
            or publication.closed or service.fault is not None or service.stopped
            or not _handlers_ok(graph.app, service, aid)):
        raise Refusal(_STATE)
    if _url(hby.db.locs.get(keys=(aid, "http"))) != f"http://{HOST}:{bound[1]}/":
        raise Refusal(_STATE)
    for keys, record in hby.db.locs.getTopItemIter(keys=(aid, "")):
        if len(keys) != 2 or keys[0] != aid or (keys[1] != "http" and _url(record)):
            raise Refusal(_STATE)
    failed = False
    try:
        state = bp.readService(hby.db, role="publication")
        if (state.policy["aid"] != aid or state.binding["aid"] != aid or state.binding["http"] != bound[1]
                or state.policy["epoch"] != service.epoch or _pin(state.policy) != publication.checkpoint
                or tuple(state.policy["peers"]) != service.peers):
            failed = True
        else:
            service.check()                      # the replay floor against the clock, no latched fault
    except (bp.BulkPolicyError, br.BulkReadError, bulkserving.RegistrarError):
        failed = True
    doers = graph.doers
    if (failed or len(doers) != 3 or type(doers[2]) is not bulkserving.RegistrarDoer
            or doers[2].service is not service or getattr(doers[1], "server", None) is not graph.http):
        raise Refusal(_STATE)
    return {
        "schema_version": "4",
        "kind": "keri.node.ready",
        "role": "registrar",
        "pid": os.getpid(),
        "generation": generation,
        "aid": aid,
        "ports": {"http": bound[1], "tcp": None},
        "oobis": [],
    }
