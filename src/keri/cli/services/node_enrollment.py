# -*- encoding: utf-8 -*-
"""
keri.cli.services.node_enrollment module

W-127 · P8-P Wave 1 (work-packets/P8-P-offline-custody.md at 6b7dd218 §C):
library-facing enrollment for offline custody. This module owns the strict
manifest reader (M input), the evidence frame boundary, the fresh service
identity (init), the evidence import and the per-branch provisioning calls,
and the independent read-only verification on reopen.

Imports stay one-way: keri.app/core/db are used, never changed, and nothing
here imports the CLI adapter, argparse or discovery. Every refusal carries a
fixed code; no message contains an input value, path, frame or exception
text. Frames are proven complete by one direct groupParsator step (the W-116
fixed-buffer discipline) before anything dispatches them, and dispatch uses
Parser.parseOne on the proven bytes, never an unbounded parse loop.
"""
import base64
import json
import re

from ...core.parsing import Parser
from ...core.serdering import SerderKERI
from ...kering import Kinds, Vrsn_2_0

MANIFEST_MAX = 8 * 1024 * 1024
FRAME_MAX = 65536
REPLY_MAX = 32768                 # watchclient.ReplyMax: one reply body at most
EVIDENCE_MAX = 6 * 1024 * 1024
_DEPTH_MAX = 12
_VALUES_MAX = 65536
_INT_MAX = 2 ** 63 - 1

_B64 = re.compile(r"[A-Za-z0-9_-]+")
_AID = re.compile(r"[A-Za-z0-9_-]{44}")
_EPOCH = re.compile(r"[0-9a-f]{32}")
TOPICS = ("/challenge", "/credential", "/delegate", "/multisig", "/receipt", "/replay")


class ManifestError(Exception):
    """A manifest that is not one strict, canonical, structurally valid
    document for its branch. Fixed message, usage refusal (exit 2)."""

    def __init__(self):
        super().__init__("INVALID_ARGUMENT")
        self.pair = ("invalid_input", "INVALID_ARGUMENT")


class EvidenceError(Exception):
    """Evidence that does not prove exactly what the branch requires.
    Fixed message, invalid_state (exit 5)."""

    def __init__(self):
        super().__init__("INVALID_STATE")
        self.pair = ("invalid_state", "INVALID_STATE")


# ---------------------------------------------------------------------------
# the strict manifest reader
# ---------------------------------------------------------------------------

def _pairs(items):
    out = {}
    for key, value in items:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def _bad_constant(_text):
    raise ValueError("constant")


def _bad_float(_text):
    raise ValueError("float")


def _int(text):
    value = int(text)
    if not 0 <= value <= _INT_MAX:
        raise ValueError("integer range")
    return value


def _scan(doc):
    """Depth, value count and lone surrogates, iteratively."""
    count = 0
    stack = [(doc, 1)]
    while stack:
        value, depth = stack.pop()
        count += 1
        if count > _VALUES_MAX or depth > _DEPTH_MAX:
            raise ManifestError()
        if type(value) is dict:
            for key, item in value.items():
                _text(key)
                stack.append((item, depth + 1))
        elif type(value) is list:
            stack.extend((item, depth + 1) for item in value)
        elif type(value) is str:
            _text(value)


def _text(value):
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
        raise ManifestError()


def _token(value):
    return type(value) is str and _AID.fullmatch(value) is not None


def _port(value):
    return type(value) is int and 1 <= value <= 65535


def _seq(value, lo, hi, item):
    if type(value) is not list or not lo <= len(value) <= hi or not all(item(v) for v in value):
        raise ManifestError()
    return value


def _sorted_unique(keys):
    if keys != sorted(set(keys)) or len(set(keys)) != len(keys):
        raise ManifestError()


def _frame(value):
    return type(value) is str and 2 <= len(value) <= 87382 and _B64.fullmatch(value) is not None


def _closed(value, keys):
    if type(value) is not dict or set(value) != set(keys):
        raise ManifestError()
    return value


def _grant(value):
    _closed(value, ("recipient", "end_said", "senders", "topics"))
    if not (_token(value["recipient"]) and _token(value["end_said"])):
        raise ManifestError()
    _sorted_unique(_seq(value["senders"], 1, 16, _token))
    topics = _seq(value["topics"], 1, 6, lambda t: type(t) is str and t in TOPICS)
    _sorted_unique(topics)
    return True


def _subject(value):
    _closed(value, ("oid", "inception_said", "oobi", "witnesses"))
    oobi = value["oobi"]
    if not (_token(value["oid"]) and _token(value["inception_said"])
            and type(oobi) is str and 1 <= len(oobi) <= 160):
        raise ManifestError()
    wits = _seq(value["witnesses"], 1, 4, lambda w: (_closed(w, ("aid", "port")) is not None
                                                     and _token(w["aid"]) and _port(w["port"])))
    if len({w["aid"] for w in wits}) != len(wits):
        raise ManifestError()                    # uniqueItems; witness order is preserved, not sorted
    return True


def _binding(value):
    _closed(value, ("controller", "watcher", "watched", "port", "grant_said"))
    return (all(_token(value[k]) for k in ("controller", "watcher", "watched", "grant_said"))
            and _port(value["port"]))


def _epoch(value):
    return type(value) is str and _EPOCH.fullmatch(value) is not None


# (operation, role) -> {field: check} beyond schema_version, operation, role, aid
_BRANCHES = {
    ("provision", "witness"): {},
    ("provision", "mailbox"): {"grants": lambda v: _grants(v, 1), "evidence": lambda v: _evidence(v, 1)},
    ("provision", "watcher"): {"controller": _token, "grant_said": _token,
                               "subjects": lambda v: _subjects(v), "evidence": lambda v: _evidence(v, 1)},
    ("client-provision", "client"): {"bindings": lambda v: _bindings(v)},
    ("mailbox-revise", "mailbox"): {"expected_epoch": _epoch, "clear": lambda v: _aids(v, 0),
                                    "grants": lambda v: _grants(v, 1), "evidence": lambda v: _evidence(v, 0)},
    ("mailbox-deny", "mailbox"): {"expected_epoch": _epoch, "revoked": lambda v: _aids(v, 1)},
}


def _grants(value, lo):
    _seq(value, lo, 32, _grant)
    _sorted_unique([g["recipient"] for g in value])
    return True


def _evidence(value, lo):
    _seq(value, lo, 1024, _frame)
    return True


def _subjects(value):
    _seq(value, 1, 8, _subject)
    _sorted_unique([s["oid"] for s in value])
    return True


def _bindings(value):
    _seq(value, 1, 32, _binding)
    _sorted_unique([(b["controller"], b["watcher"], b["watched"]) for b in value])
    return True


def _aids(value, lo):
    _seq(value, lo, 32, _token)
    _sorted_unique(value)
    return True


def canonical_bytes(doc):
    """The one boundary form: sorted keys, compact separators, UTF-8 with
    ensure_ascii=False, one final LF."""
    return (json.dumps(doc, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


def parse_manifest(data):
    """The manifest document for exactly canonical, strict bytes whose
    structure matches one closed branch (the frozen D manifest alternatives
    plus the semantic order rules of §C). ManifestError otherwise. Structure
    alone never proves authority: evidence and store checks follow."""
    if type(data) is not bytes or not 2 <= len(data) <= MANIFEST_MAX + 1 or data.startswith(b"\xef\xbb\xbf"):
        raise ManifestError()
    try:
        doc = json.loads(data.decode("utf-8", errors="strict"), object_pairs_hook=_pairs,
                         parse_constant=_bad_constant, parse_float=_bad_float, parse_int=_int)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ManifestError() from None
    _scan(doc)
    if type(doc) is not dict:
        raise ManifestError()
    branch = _BRANCHES.get((doc.get("operation"), doc.get("role")))
    if branch is None:
        raise ManifestError()
    _closed(doc, ("schema_version", "operation", "role", "aid", *branch))
    if type(doc["schema_version"]) is not str or doc["schema_version"] != "1" or not _token(doc["aid"]):
        raise ManifestError()
    for field, check in branch.items():
        if not check(doc[field]):
            raise ManifestError()
    try:
        if canonical_bytes(doc) != data:
            raise ManifestError()
    except (TypeError, ValueError):
        raise ManifestError() from None
    return doc


# ---------------------------------------------------------------------------
# the evidence frame boundary
# ---------------------------------------------------------------------------

def _decode(text):
    if type(text) is not str or not 2 <= len(text) <= 87382 or not _B64.fullmatch(text) or len(text) % 4 == 1:
        raise EvidenceError()
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError:
        raise EvidenceError() from None
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != text:
        raise EvidenceError()
    if not 1 <= len(raw) <= FRAME_MAX:
        raise EvidenceError()
    return raw


def _prove(raw):
    """One direct groupParsator step over a private copy (W-116,
    acdc/bulkreading.py:690-725): it must stop at once with exactly one
    parsed message and an empty buffer. A yield means it waited for bytes
    that never come. The generator is always closed."""
    buf = bytearray(raw)
    parsator = Parser(version=Vrsn_2_0).groupParsator(ims=buf, version=Vrsn_2_0, framed=False,
                                                       processive=False)
    try:
        next(parsator)
    except StopIteration as ex:
        parsed = ex.value
    except Exception:  # noqa: BLE001 - any parse failure is refused evidence
        raise EvidenceError() from None
    else:
        raise EvidenceError()
    finally:
        parsator.close()
    if type(parsed) is not list or len(parsed) != 1 or buf:
        raise EvidenceError()
    return parsed[0]


def verify_frame(text):
    """(raw bytes, parsed message) for one canonical unpadded base64url
    frame holding exactly one signed V2 JSON KERI message with its counted
    V2 attachments and nothing else: no generic group, nesting, pipelining
    or trailing material; replies at most REPLY_MAX body bytes."""
    raw = _decode(text)
    if raw[:1] != b"{":
        raise EvidenceError()                    # a message first: no counter, group or genus prefix
    dom = _prove(raw)
    serder = getattr(dom, "serder", None)
    if (type(serder) is not SerderKERI or serder.pvrsn != Vrsn_2_0 or serder.kind != Kinds.json
            or getattr(dom, "nests", None) or serder.size > len(raw)):
        raise EvidenceError()
    if serder.ilk == "rpy" and serder.size > REPLY_MAX:
        raise EvidenceError()
    return raw, dom


def b64(raw):
    """Canonical unpadded base64url text of bytes."""
    return base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode("ascii")


# ---------------------------------------------------------------------------
# init: one fresh nontransferable service identity on injected stores
# ---------------------------------------------------------------------------

class IdentityError(Exception):
    """Init could not create or verify the identity. .pair is fixed."""

    def __init__(self, pair=("invalid_state", "INVALID_STATE")):
        super().__init__(pair[1])
        self.pair = pair


_ENROLL_MAX = 360448
_CF_BYTES = b"{}"


def store_closer(store):
    """A zero-argument closer that proves its store closed (clear=False)."""
    def close():
        result = store.close(clear=False)
        if result is not True or getattr(store, "env", None) is not None or store.opened:
            raise IdentityError(("internal", "CLEANUP_FAILED"))
        return None
    return close


def open_fresh(klas, *, register, **kwa):
    """A new exact-fresh writable store, registered before the open."""
    store = klas(temp=False, reopen=False, **kwa)
    register(store_closer(store))
    store.reopen(exact="fresh", readonly=False)
    if not (store.opened and store.env is not None and store.exact == "fresh"):
        raise IdentityError()
    return store


def loopback(scheme, port):
    return f"{scheme}://127.0.0.1:{port}/"


def create_identity(*, hby, alias, http, tcp):
    """On a fresh persistent Habery over injected exact-fresh stores: exactly
    one visible nontransferable single-key habitat under alias (V2, no next
    keys, witnesses, delegation or group), its self controller end and the
    exact loopback location(s), each reply processed locally through the
    normal parser one proven message at a time. Returns (aid, frames): the
    inception, end and location frames in enrollment order."""
    hab = hby.makeHab(name=alias, transferable=False, icount=1, isith="1", toad=0, wits=[],
                      version=Vrsn_2_0)
    if hab is None or hab.kever is None or hab.kever.transferable or not hab.accepted:
        raise IdentityError()
    from ...kering import Roles, Schemes
    replies = [hab.makeEndRole(eid=hab.pre, role=Roles.controller),
               hab.makeLocScheme(url=loopback("http", http), scheme=Schemes.http)]
    if tcp is not None:
        replies.append(hab.makeLocScheme(url=loopback("tcp", tcp), scheme=Schemes.tcp))
    frames = [bytes(hab.replay(pre=hab.pre))] + [bytes(r) for r in replies]
    for raw in frames:
        verify_frame(b64(raw))                  # each one complete V2 message, nothing more
    for raw in frames[1:]:
        hby.psr.parseOne(ims=bytearray(raw), framed=False, local=True)
    return hab.pre, frames


def enrollment_document(*, role, aid, frames):
    """The canonical E object: exactly schema_version, role, aid, evidence."""
    data = canonical_bytes(dict(schema_version="1", role=role, aid=aid, evidence=[b64(f) for f in frames]))
    if len(data) > _ENROLL_MAX:
        raise IdentityError(("internal", "INTERNAL_ERROR"))
    return data


# ---------------------------------------------------------------------------
# read-only verification of a service identity (init reopen, provision admission)
# ---------------------------------------------------------------------------

_GLOBALS = ("aeid", "pidx", "algo", "salt", "tier")
SIGNER = "__signatory__"


def _material(ks, pre):
    if ks.prms.get(keys=pre) is None:
        return False
    sit = ks.sits.get(keys=pre)
    if sit is None or not sit.new.pubs:
        return False
    return all(ks.getVal(ks.pris.sdb, pub.encode("utf-8")) is not None for pub in sit.new.pubs)


def service_profile(ks, db, *, aid, alias):
    """True only for the init profile: protected Keeper globals, the hidden
    signator with stored material, exactly one visible habitat under alias
    whose nontransferable single key equals aid."""
    from ...core.coring import Prefixer
    if any(ks.gbls.get(key) in (None, "") for key in _GLOBALS):
        return False
    spre = db.hbys.get(SIGNER)
    if not spre or db.states.get(keys=spre) is None or not _material(ks, spre):
        return False
    if db.names.get(keys=("", alias)) != aid:
        return False
    records = list(db.habs.getTopItemIter())
    if [(keys, rec.hid) for keys, rec in records] != [((aid,), aid)]:
        return False
    rec = records[0][1]
    if rec.mid is not None or rec.sid is not None or rec.name != alias:
        return False
    state = db.states.get(keys=aid)
    if state is None or state.i != aid or state.n or state.k != [aid]:
        return False
    try:
        if Prefixer(qb64=aid).transferable:
            return False
    except Exception:  # noqa: BLE001 - not an identifier
        return False
    return _material(ks, aid)


def endpoints_exact(db, *, aid, http, tcp):
    """The self controller end allowed and enabled and exactly the selected
    loopback locations (no TCP location when tcp is None)."""
    from ...kering import Roles
    end = db.ends.get(keys=(aid, Roles.controller, aid))
    if end is None or end.allowed is not True or end.enabled is False:
        return False
    loc = db.locs.get(keys=(aid, "http"))
    if loc is None or loc.url != loopback("http", http):
        return False
    loc = db.locs.get(keys=(aid, "tcp"))
    if tcp is None:
        return loc is None
    return loc is not None and loc.url == loopback("tcp", tcp)


def history_only(db, prefixes):
    """No KEL beyond the listed prefixes (imported history refuses)."""
    return set(pre for pre, _ in _kevers(db)) <= set(prefixes)


def _kevers(db):
    for keys, state in db.states.getTopItemIter():
        yield keys[0] if isinstance(keys, tuple) else keys, state


ESCROWS = ("pses", "pwes", "pdes", "ooes", "qnfs", "ldes", "ures", "vres", "rpes")


def escrows_empty(db):
    """Every KEL and reply escrow of the Baser is empty."""
    with db.env.begin() as txn:
        for name in ESCROWS:
            sub = getattr(db, name, None)
            sdb = getattr(sub, "sdb", None)
            if sdb is None or txn.stat(sdb)["entries"]:
                return False
    return True


# ---------------------------------------------------------------------------
# evidence import: strict, remote, one proven message per dispatch
# ---------------------------------------------------------------------------

def remote_parser(db):
    """A strict remote-origin parser over db: Kevery and Revery with
    lax=False and local=False, the normal reply routes. No Habery, no
    network part, no key material."""
    from ...core.eventing import Kevery
    from ...core.routing import Revery, Router
    rtr = Router()
    rvy = Revery(db=db, rtr=rtr, lax=False, local=False)
    kvy = Kevery(db=db, rvy=rvy, lax=False, local=False)
    kvy.registerReplyRoutes(router=rtr)
    return Parser(kvy=kvy, rvy=rvy, local=False, version=Vrsn_2_0), kvy, rvy


def _single_key_nontransferable(serder):
    ked = serder.ked
    return (serder.ilk == "icp" and serder.sn == 0 and ked.get("k") == [serder.pre] and ked.get("kt") == "1"
            and not ked.get("n") and ked.get("nt") in ("0", 0) and not ked.get("b") and not ked.get("c")
            and not ked.get("a") and not ked.get("di"))


def _sole_cigar(dom, signer):
    return (len(dom.cigars) == 1 and dom.cigars[0].verfer.qb64 == signer and not dom.sigers and not dom.wigers
            and not dom.tsgs and not dom.lsgs)


def _accepted_event(db, serder):
    kever = db.kevers.get(serder.pre)
    stored = db.evts.get(keys=(serder.pre, serder.said))
    return kever is not None and stored is not None and stored.said == serder.said


def _accepted_reply(db, serder, signer):
    stored = db.rpys.get(keys=(serder.said,))
    sigs = [(v, c) for v, c in db.scgs.get(keys=(serder.said,)) if v.qb64 == signer]
    return (stored is not None and stored.said == serder.said and len(sigs) == 1
            and sigs[0][0].verify(sigs[0][1].raw, stored.raw))


def precheck_evidence(texts, *, allow):
    """Read-only: validate every frame (encoding, single complete message,
    ilk, route, parties, signature shape via allow(serder, dom)) and bound
    the total. allow returns the expected signer for a reply, True for an
    event, or False to refuse. Returns [(raw, serder, verdict)] in order."""
    proven, total = [], 0
    for text in texts:
        raw, dom = verify_frame(text)
        total += len(raw)
        if total > EVIDENCE_MAX:
            raise EvidenceError()
        verdict = allow(dom.serder, dom)
        if verdict is False or verdict is None:
            raise EvidenceError()
        proven.append((raw, dom.serder, verdict))
    return proven


def import_evidence(db, texts, *, allow):
    """precheck_evidence, then dispatch each proven message once with
    Parser.parseOne and require it accepted (exact SAID and signature) with
    every escrow empty. Returns the list of accepted serders in order."""
    proven = precheck_evidence(texts, allow=allow)
    psr, _kvy, _rvy = remote_parser(db)
    accepted = []
    for raw, serder, verdict in proven:
        try:
            psr.parseOne(ims=bytearray(raw), framed=False, local=False)
        except Exception:  # noqa: BLE001 - any refusal is bad evidence
            raise EvidenceError() from None
        if serder.ilk == "rpy":
            ok = _accepted_reply(db, serder, verdict)
        else:
            ok = _accepted_event(db, serder)
        if not ok or not escrows_empty(db):
            raise EvidenceError()
        accepted.append(serder)
    return accepted


# ---------------------------------------------------------------------------
# branches
# ---------------------------------------------------------------------------

class BranchError(Exception):
    """A library or semantic refusal inside a branch: invalid_state."""

    def __init__(self):
        super().__init__("INVALID_STATE")
        self.pair = ("invalid_state", "INVALID_STATE")


def _mailbox_allow(doc, aid):
    from ...kering import Roles
    grants = {g["recipient"]: g for g in doc["grants"]}
    parties = set(grants) | {s for g in doc["grants"] for s in g["senders"]}

    def allow(serder, dom):
        if serder.ilk == "icp":
            if serder.pre == aid or serder.pre not in parties or not _single_key_nontransferable(serder):
                return False
            return len(dom.sigers) == 1 and not dom.cigars and not dom.wigers and True
        if serder.ilk == "rpy" and serder.ked.get("r") == "/end/role/add":
            a = serder.ked.get("a")
            grant = grants.get(a.get("cid")) if isinstance(a, dict) else None
            if (grant is None or a != dict(cid=grant["recipient"], role=Roles.mailbox, eid=aid)
                    or serder.said != grant["end_said"] or not _sole_cigar(dom, grant["recipient"])):
                return False
            return grant["recipient"]
        return False
    return allow


def _known_event(db, proven, pre):
    return db.kevers.get(pre) is not None or any(s.ilk == "icp" and s.pre == pre for _r, s, _v in proven)


def _known_reply(db, proven, said):
    return (db.rpys.get(keys=(said,)) is not None
            or any(s.ilk == "rpy" and s.said == said for _r, s, _v in proven))


def mailbox_precheck(*, db, doc, aid, old=None):
    """Read-only refusals decidable before any fence (P8-P §B.4): every
    frame proven, every grant's signed end reply and every party's KEL
    either already accepted or carried here; for revise (old given) the
    expected epoch and clear within the denied, retained recipients."""
    from ...app import mailboxing
    proven = precheck_evidence(doc.get("evidence", []), allow=_mailbox_allow(doc, aid))
    for g in doc["grants"]:
        if (not _known_reply(db, proven, g["end_said"])
                or not all(_known_event(db, proven, p) for p in (g["recipient"], *g["senders"]))):
            raise BranchError()
    if old is not None:
        if old.epoch != doc["expected_epoch"]:
            raise BranchError()
        try:
            denied = mailboxing.readMailboxDeny(binding=old)
        except mailboxing.MailboxPolicyError:
            raise BranchError() from None
        if not set(doc["clear"]) <= (denied & {g["recipient"] for g in doc["grants"]}):
            raise BranchError()


def deny_precheck(*, doc, old):
    """Read-only: the expected epoch, no unrevoke, only granted recipients."""
    from ...app import mailboxing
    if old.epoch != doc["expected_epoch"]:
        raise BranchError()
    revoked = set(doc["revoked"])
    try:
        denied = mailboxing.readMailboxDeny(binding=old)
    except mailboxing.MailboxPolicyError:
        raise BranchError() from None
    if not denied <= revoked or not revoked <= {g.recipient for g in old.grants}:
        raise BranchError()
    return revoked


def _binding_fields(ctx, epoch):
    return dict(v=1, role=ctx["role"], root=ctx["root"], root_dev=ctx["root_dev"], root_ino=ctx["root_ino"],
                name=ctx["name"], base=ctx["base"], alias=ctx["alias"], aid=ctx["aid"], epoch=epoch)


def _grant_dicts(doc):
    return [dict(recipient=g["recipient"], end_said=g["end_said"], senders=list(g["senders"]),
                 topics=list(g["topics"])) for g in doc["grants"]]


def provision_mailbox(*, db, mbx, doc, ctx, epoch):
    from ...app import mailboxing
    import_evidence(db, doc["evidence"], allow=_mailbox_allow(doc, ctx["aid"]))
    try:
        return mailboxing.provisionMailbox(db=db, mbx=mbx, binding=_binding_fields(ctx, epoch),
                                           grants=_grant_dicts(doc))
    except mailboxing.MailboxPolicyError:
        raise BranchError() from None


def revise_mailbox(*, db, mbx, doc, ctx, epoch, old):
    """old: the verified current Binding. clear must name only previously
    denied recipients retained by the new grants."""
    from ...app import mailboxing
    if old.epoch != doc["expected_epoch"] or epoch == old.epoch:
        raise BranchError()
    try:
        denied = mailboxing.readMailboxDeny(binding=old)
    except mailboxing.MailboxPolicyError:
        raise BranchError() from None
    recipients = {g["recipient"] for g in doc["grants"]}
    clear = set(doc["clear"])
    if not clear <= (denied & recipients):
        raise BranchError()
    if doc["evidence"]:
        import_evidence(db, doc["evidence"], allow=_mailbox_allow(doc, ctx["aid"]))
    try:
        new = mailboxing.provisionMailbox(db=db, mbx=mbx, binding=_binding_fields(ctx, epoch),
                                          grants=_grant_dicts(doc), expected_epoch=doc["expected_epoch"],
                                          clear=sorted(clear))
        carried = mailboxing.readMailboxDeny(binding=new)
    except mailboxing.MailboxPolicyError:
        raise BranchError() from None
    if carried != ((denied & recipients) - clear):
        raise BranchError()
    return new


def deny_mailbox(*, root, doc, old):
    from ...app import mailboxing
    revoked = deny_precheck(doc=doc, old=old)
    try:
        mailboxing.publishMailboxDeny(root=root, epoch=old.epoch, revoked=sorted(revoked))
        if mailboxing.readMailboxDeny(binding=old) != revoked:
            raise BranchError()
    except mailboxing.MailboxPolicyError:
        raise BranchError() from None


def _watcher_allow(doc, aid):
    from ...kering import Roles
    controller = doc["controller"]
    witnesses = {w["aid"]: w["port"] for s in doc["subjects"] for w in s["witnesses"]}
    subjects = {s["oid"]: s for s in doc["subjects"]}

    def allow(serder, dom):
        if serder.ilk == "icp":
            if serder.pre == aid:
                return False
            if serder.pre == controller or serder.pre in witnesses:
                return (_single_key_nontransferable(serder) and len(dom.sigers) == 1
                        and not dom.wigers and not dom.cigars)
            subject = subjects.get(serder.pre)
            if subject is None or serder.said != subject["inception_said"]:
                return False
            return (serder.ked.get("b") == [w["aid"] for w in subject["witnesses"]] and len(dom.sigers) == 1
                    and len(dom.wigers) >= 1 and not dom.cigars)
        if serder.ilk == "rpy":
            route, a = serder.ked.get("r"), serder.ked.get("a")
            if not isinstance(a, dict):
                return False
            if route == "/loc/scheme":
                eid = a.get("eid")
                if (eid not in witnesses or a != dict(eid=eid, scheme="http", url=loopback("http", witnesses[eid]))
                        or not _sole_cigar(dom, eid)):
                    return False
                return eid
            if route == "/end/role/add":
                if (a != dict(cid=controller, role=Roles.watcher, eid=aid) or serder.said != doc["grant_said"]
                        or not _sole_cigar(dom, controller)):
                    return False
                return controller
        return False
    return allow


def watcher_precheck(*, db, doc, aid):
    """Read-only: every frame proven, and the controller, each witness and
    each subject KEL, the grant reply and each witness location either
    accepted already or carried here."""
    proven = precheck_evidence(doc["evidence"], allow=_watcher_allow(doc, aid))
    pres = {doc["controller"]} | {s["oid"] for s in doc["subjects"]}
    pres |= {w["aid"] for s in doc["subjects"] for w in s["witnesses"]}
    if not all(_known_event(db, proven, p) for p in pres) or not _known_reply(db, proven, doc["grant_said"]):
        raise BranchError()
    for s in doc["subjects"]:
        for w in s["witnesses"]:
            loc = db.locs.get(keys=(w["aid"], "http"))
            if not ((loc is not None and loc.url == loopback("http", w["port"]))
                    or any(x.ilk == "rpy" and x.ked.get("r") == "/loc/scheme" and x.ked["a"].get("eid") == w["aid"]
                           for _r, x, _v in proven)):
                raise BranchError()


def provision_watcher(*, db, doc, ctx, epoch):
    from ...app import watchserving
    import_evidence(db, doc["evidence"], allow=_watcher_allow(doc, ctx["aid"]))
    binding = dict(_binding_fields(ctx, epoch), http_port=ctx["http"], controller=doc["controller"],
                   grant_said=doc["grant_said"],
                   subjects=[dict(oid=s["oid"], inception_said=s["inception_said"], oobi=s["oobi"],
                                  witnesses=[dict(aid=w["aid"], port=w["port"]) for w in s["witnesses"]])
                             for s in doc["subjects"]])
    try:
        return watchserving.provisionWatcher(db=db, binding=binding)
    except watchserving.WatcherPolicyError:
        raise BranchError() from None


_ROOBI = re.compile(r"http://127\.0\.0\.1:([0-9]{1,5})/oobi/([A-Za-z0-9_-]{44})/witness/([A-Za-z0-9_-]{44})")


def watched_proof(db, oid):
    """G-W123 (advisor-keri W-123/Q1, W-127/Q1): O accepted with a V2
    inception whose indexed witness receipts verify and meet bt, exactly one
    roobi label for O, from a successful prior resolution (state resolved),
    naming a witness B of that inception whose KEL is accepted, whose
    endpoint O authorized by a stored reply, and whose exact loopback
    location is pinned. Neither the label nor the resolved flag alone
    proves anything. Raises BranchError."""
    from ...app.oobiing import Result
    from ...core.signing import Verfer
    from ...kering import Roles
    kever = db.kevers.get(oid)
    if kever is None:
        raise BranchError()
    first = None
    for _sn, dig in _first_event(db, oid):
        first = db.evts.get(keys=(oid, dig))
    if first is None or first.ilk != "icp" or first.sn != 0 or first.pvrsn != Vrsn_2_0 or first.pre != oid:
        raise BranchError()
    wits = list(first.ked.get("b", []))
    toad = int(first.ked.get("bt", "0"), 16)
    if not wits or toad < 1:
        raise BranchError()
    seen = set()
    for wiger in db.wigs.get(keys=(oid, first.said)):
        if not 0 <= wiger.index < len(wits) or not Verfer(qb64=wits[wiger.index]).verify(wiger.raw, first.raw):
            raise BranchError()
        seen.add(wiger.index)
    if len(seen) < toad:
        raise BranchError()
    labels = [(url, obr) for (url,), obr in db.roobi.getTopItemIter() if obr.cid == oid]
    if len(labels) != 1:
        raise BranchError()
    url, obr = labels[0]
    m = _ROOBI.fullmatch(url)
    if obr.state != Result.resolved or m is None or m.group(2) != oid or m.group(3) not in wits:
        raise BranchError()
    witness, port = m.group(3), int(m.group(1))
    if db.kevers.get(witness) is None:
        raise BranchError()
    end = db.ends.get(keys=(oid, Roles.witness, witness))
    ean = db.eans.get(keys=(oid, Roles.witness, witness))
    if end is None or end.allowed is not True or end.enabled is False or ean is None:
        raise BranchError()
    rpy = db.rpys.get(keys=(ean.qb64,))
    if rpy is None or rpy.said != ean.qb64:
        raise BranchError()
    loc = db.locs.get(keys=(witness, "http"))
    if loc is None or loc.url != loopback("http", port):
        raise BranchError()


def _first_event(db, pre):
    """[(0, digest)] for exactly one accepted sn 0 event of pre, else []."""
    vals = list(db.kels.get(keys=pre, on=0) or [])
    if len(vals) != 1:
        return []
    dig = vals[0]
    return [(0, dig.decode() if isinstance(dig, (bytes, memoryview)) else dig)]


def provision_client(*, db, doc, aid):
    from ...app import watchclient
    for binding in doc["bindings"]:
        if binding["controller"] != aid:
            raise BranchError()
        watched_proof(db, binding["watched"])
    try:
        return watchclient.provisionClient(db=db, bindings=[dict(b) for b in doc["bindings"]])
    except watchclient.WatcherClientError:
        raise BranchError() from None
