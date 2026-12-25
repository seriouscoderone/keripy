# -*- encoding: utf-8 -*-
"""
keri.cli.services.node_mailbox module

The mailbox driver of the foreground node (W-97 P7-M1 Section S, item 4),
with the same driver surface as node_witness. node_runtime owns claims,
clock, phases, cancellation, cleanup and output; admission has already
checked the binding, the local identity and the deny control readonly under
both locks. This module only builds one owned mailbox graph over the
writable Keeper, Baser and Mailboxer node_runtime opened, and checks the
ready predicate on it.

prepare consumes the passcode once, injects the writable Keeper and Baser and
the empty configuration view into one authenticated Habery (setup runs in its
constructor), verifies the exact-alias accepted nontransferable habitat, and
calls indirecting.setupMailbox with the literal loopback host, the address
port, the borrowed Mailboxer, an owner adapter and the diagnostic sink. The
owner adapter hands each constructed resource's closer to the runtime's
private closer stack, so partial graphs are released. The graph has one HTTP
listener and no TCP listener, client, forwarding or registry component.

check_ready reads the actual post-entry listener socket, the exact handler
set, the controller endpoint record, the exact own HTTP location, the live
authorization (no service fault and a deny control that still reads for this
binding) and the open Mailboxer, and returns the ready-v2 object or raises
Refusal. It never repairs, rewrites or probes anything else.

Private internal module.
"""
import os

from hio.core import http

from ...app import habbing, indirecting, mailboxing
from ...app.storing import DeliveryError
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
    """Owned mailbox graph evidence: the accepted habitat, ordered doers, the
    listener, its app and service, and every owned resource."""

    __slots__ = ("hby", "hab", "aid", "doers", "owned", "http", "tcp", "app", "service")

    def __init__(self):
        self.hby = self.hab = self.aid = None
        self.doers = []
        self.owned = []          # (resource, closer) in construction order
        self.http = self.app = self.service = None
        self.tcp = None          # a mailbox never runs a TCP listener

    def dynamic(self):
        """Every reachable dynamic owner now: a mailbox graph creates none
        (no clients, postman or reactants); its streams belong to the owned
        listener."""
        return []


def prepare(address, *, expected_aid, stores, config, passcode, register, diagnostic):
    """Build the owned mailbox graph. Returns Graph; raises Refusal for a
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
        doers = indirecting.setupMailbox(hby=hby, hab=hab, mbx=stores["mbx"], httpHost=HOST,
                                         httpPort=address.http_port, owner=owner, diagnostic=diagnostic)
    except (mailboxing.MailboxPolicyError, DeliveryError, ValueError, TypeError):
        failed = True
    if failed:
        raise Refusal(_STATE)
    graph.doers = [habbing.HaberyDoer(habery=hby), *doers]
    servers = [r for r, _close in graph.owned if isinstance(r, http.Server)]
    servants = [r for r, _close in graph.owned if isinstance(r, indirecting._M1Servant)]
    if (len(doers) != 2 or len(graph.owned) != 2 or len(servers) != 1 or len(servants) != 1
            or servers[0].servant is not servants[0]
            or not isinstance(doers[1], mailboxing.MailboxMaintenanceDoer)):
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
    """Exactly one catch-all MailboxSink bound to this service, no route."""
    sinks = list(getattr(app, "_sinks", ()))
    if len(sinks) != 1:
        return False
    pattern, sink = sinks[0][0], sinks[0][1]
    if not isinstance(sink, mailboxing.MailboxSink) or sink.service is not service or pattern.pattern != "/":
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


def check_ready(graph, *, address, generation):
    """The ready predicate on the entered mailbox graph. Returns ready-v2 or
    raises Refusal(invalid_state)."""
    if address.tcp_port is not None or graph.tcp is not None:
        raise Refusal(_STATE)
    bound = _bound(graph.http.servant)
    if bound is None or bound != (HOST, address.http_port):
        raise Refusal(_STATE)
    aid, hby, service = graph.aid, graph.hby, graph.service
    if aid not in hby.habs or aid not in hby.kevers or hby.kevers[aid].transferable:
        raise Refusal(_STATE)
    if service.hab is not graph.hab or service.binding.aid != aid or not _handlers_ok(graph.app, service, aid):
        raise Refusal(_STATE)
    end = hby.db.ends.get(keys=(aid, "controller", aid))
    if end is None or end.allowed is not True or end.enabled is False:
        raise Refusal(_STATE)
    if _url(hby.db.locs.get(keys=(aid, "http"))) != f"http://{HOST}:{bound[1]}/":
        raise Refusal(_STATE)
    for keys, record in hby.db.locs.getTopItemIter(keys=(aid, "")):
        if len(keys) != 2 or keys[0] != aid or (keys[1] != "http" and _url(record)):
            raise Refusal(_STATE)
    mbx = service.mbx
    if service.fault is not None or not mbx.opened or mbx.env is None:
        raise Refusal(_STATE)
    failed = False
    try:
        mailboxing.readMailboxDeny(binding=service.binding, latched=service.latched)
    except mailboxing.MailboxPolicyError:
        failed = True
    if failed:
        raise Refusal(_STATE)
    return {
        "schema_version": "2",
        "kind": "keri.node.ready",
        "role": "mailbox",
        "pid": os.getpid(),
        "generation": generation,
        "aid": aid,
        "ports": {"http": bound[1], "tcp": None},
        "oobis": [f"http://{HOST}:{bound[1]}/oobi/{aid}/controller"],
    }
