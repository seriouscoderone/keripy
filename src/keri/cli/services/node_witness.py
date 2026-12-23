# -*- encoding: utf-8 -*-
"""
keri.cli.services.node_witness module

The witness driver of the foreground node (ADR-011 Wave C,
P6-ADR011-step-c-and-daemon.md at 22ba121a, "Frozen C seam and registry").
node_runtime owns claims, clock, phases, cancellation, cleanup and output;
this module only builds one owned witness graph over stores node_runtime
opened, and checks the ADR-011 Decision 4 ready predicate on it.

prepare consumes the passcode once, injects the writable Keeper and Baser and
the empty configuration view into one Habery (setup runs in its constructor),
verifies the accepted non-transferable habitat, and calls setupWitness with
explicit loopback hosts, ports, the borrowed Reger and Mailboxer, an owner
adapter and the diagnostic sink. The owner adapter hands each constructed
resource's closer (closeClients for the Clienter, close for each server) to
the runtime's private closer stack; it never receives the coordinator's
register.

check_ready reads the actual post-entry listener sockets, the routes, the
independent controller endpoint record and the exact own locations, and
returns the ready-v1 object or raises Refusal. It never repairs, rewrites or
probes anything.

Private internal module.
"""
import os

from hio.core import http

from ...app import habbing, indirecting
from ...app.directing import Directant
from ...app.httping import Clienter
from ...app.storing import Respondant
from ...end import ending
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
    """Owned witness graph evidence: the accepted habitat, ordered doers,
    listener references, route evidence and every owned resource."""

    __slots__ = ("hby", "hab", "aid", "doers", "owned", "http", "tcp", "app", "postman", "clienter",
                 "directant")

    def __init__(self):
        self.hby = self.hab = self.aid = None
        self.doers = []
        self.owned = []          # (resource, closer) in construction order
        self.http = self.tcp = self.app = None
        self.postman = self.clienter = self.directant = None

    def dynamic(self):
        """Every reachable dynamic owner now: the Clienter, the Respondant's
        Poster and its messengers, the Directant and its Reactants."""
        found = []
        if self.clienter is not None:
            found.append(self.clienter)
        if self.postman is not None:
            found.append(self.postman)
            found.extend(self.postman.doers)
        if self.directant is not None:
            found.append(self.directant)
            found.extend(self.directant.rants.values())
        return found


def _closer_for(resource):
    if isinstance(resource, Clienter):
        return resource.closeClients
    return resource.close


def prepare(address, *, expected_aid, stores, config, passcode, register, diagnostic):
    """Build the owned witness graph. Returns Graph; raises Refusal for a
    failed authentication or an unacceptable habitat."""
    graph = Graph()

    def owner(resource):
        closer = _closer_for(resource)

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
    doers = indirecting.setupWitness(hby=hby, alias=address.alias, mbx=stores["mbx"], reger=stores["reg"],
                                     owner=owner, diagnostic=diagnostic, httpHost=HOST, tcpHost=HOST,
                                     httpPort=address.http_port, tcpPort=address.tcp_port)
    graph.doers = [habbing.HaberyDoer(habery=hby), *doers]
    for doer in doers:
        if isinstance(doer, Respondant):
            graph.postman = doer.postman
        elif isinstance(doer, Directant):
            graph.directant = doer
    owned = [resource for resource, _close in graph.owned]
    clienters = [r for r in owned if isinstance(r, Clienter)]
    servers = [r for r in owned if isinstance(r, http.Server)]
    if len(clienters) != 1 or len(servers) != 1:
        raise Refusal(_STATE)
    graph.clienter, graph.http = clienters[0], servers[0]
    graph.app = graph.http.app
    tcps = [r for r in owned if isinstance(r, indirecting._TrackingServer) and r is not graph.http.servant]
    if len(tcps) != (0 if address.tcp_port is None else 1) or graph.http.servant not in owned:
        raise Refusal(_STATE)
    graph.tcp = tcps[0] if tcps else None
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


def _matches(url, scheme, port):
    base = f"{scheme}://{HOST}:{port}"
    return url == base or url == base + "/"


def check_ready(graph, *, address, generation):
    """The Decision 4 predicate on the entered graph. Returns ready-v1 or
    raises Refusal(invalid_state)."""
    http = _bound(graph.http.servant)
    if http is None or http != (HOST, address.http_port):
        raise Refusal(_STATE)
    if address.tcp_port is None:
        tcp = None
    else:
        tcp = _bound(graph.tcp)
        if tcp is None or tcp != (HOST, address.tcp_port):
            raise Refusal(_STATE)
    aid = graph.aid
    hby = graph.hby
    if aid not in hby.habs or aid not in hby.kevers or hby.kevers[aid].transferable:
        raise Refusal(_STATE)
    for path in ("/", "/receipts", "/query", f"/oobi/{aid}/controller"):
        if graph.app._router.find(path) is None:
            raise Refusal(_STATE)
    if not isinstance(graph.app._router.find(f"/oobi/{aid}/controller")[0], ending.OOBIEnd):
        raise Refusal(_STATE)
    end = hby.db.ends.get(keys=(aid, "controller", aid))
    if end is None or end.allowed is not True or end.enabled is False:
        raise Refusal(_STATE)
    _check_locations(hby.db, aid, http[1], None if tcp is None else tcp[1])
    return {
        "schema_version": "1",
        "kind": "keri.node.ready",
        "role": "witness",
        "pid": os.getpid(),
        "generation": generation,
        "aid": aid,
        "ports": {"http": http[1], "tcp": None if tcp is None else tcp[1]},
        "oobis": [f"http://{HOST}:{http[1]}/oobi/{aid}/controller"],
    }


def _url(record):
    """None for a missing record, '' for a nullified one, the original string
    otherwise; a non-string stored URL is invalid state."""
    if record is None:
        return None
    if type(record.url) is not str:
        raise Refusal(_STATE)
    return record.url


def _check_locations(db, aid, http_port, tcp_port):
    url = _url(db.locs.get(keys=(aid, "http")))
    if not url or not _matches(url, "http", http_port):
        raise Refusal(_STATE)
    url = _url(db.locs.get(keys=(aid, "tcp")))
    if url:
        if tcp_port is None or not _matches(url, "tcp", tcp_port):
            raise Refusal(_STATE)
    for keys, record in db.locs.getTopItemIter(keys=(aid, "")):
        if len(keys) != 2 or keys[0] != aid:
            raise Refusal(_STATE)
        if keys[1] in ("http", "tcp"):
            continue
        if _url(record):
            raise Refusal(_STATE)
