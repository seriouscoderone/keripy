# -*- encoding: utf-8 -*-
"""
W-45 / P3-T2-multisig S1 and W-53 / S2 (Option B): ``kli multisig update``,
``notice``, ``incept``, ``interact`` and ``rotate`` stay legacy leaves (no
sidecars, no typed operation) with in-place safety fixes, driven through
kli.main on real scratch keystores: three members and an accepted
three-of-three group built with tests.app.openMultiSig (persistent, under
the scratch heads). The other members sign in their own keystores and the
member keystore receives their signed events, as the /multisig handler
would. Network clients (the witness messenger, the WitnessInquisitor query
and the Poster) are replaced at the leaf's own names, so no socket is
opened.
"""
import dataclasses
import hashlib
import os
import sys

import pytest

from tests.cli.services.test_identifiers_read import cli, scratch   # noqa: F401

UPDATE = ("multisig", "update")
NOTICE = ("multisig", "notice")
PREFIX = "ms"
MEMBER = f"{PREFIX}_1"                 # the keystore name and member alias
GROUP = f"{PREFIX}_group1"             # the group alias in that keystore
WITNESS_URL = "http://127.0.0.1:5642/"


@pytest.fixture
def no_input(monkeypatch):
    import builtins
    import getpass

    def poisoned(*a, **k):
        raise AssertionError("prompted")
    monkeypatch.setattr(builtins, "input", poisoned)
    monkeypatch.setattr(getpass, "getpass", poisoned)


class Group:
    pre = member = others = icp = None


def a_witness():
    from keri.core import Signer
    return Signer(transferable=False).verfer.qb64


def build_group(*, version=None, witness=None, reachable=True):
    """The member keystore MEMBER holding the accepted group GROUP; the
    other two members' keystores exist beside it. ``witness`` gets an HTTP
    location; ``reachable`` gives both other members a controller endpoint."""
    from keri.kering import Roles
    from keri.recording import EndpointRecord, LocationRecord
    from tests.app import openMultiSig
    kwa = {} if version is None else {"version": version}
    out = Group()
    with openMultiSig(prefix=PREFIX, temp=False, **kwa) as ((hby1, g1), (hby2, g2), (hby3, g3)):
        out.pre, out.member, out.others = g1.pre, g1.mhab.pre, [g2.mhab.pre, g3.mhab.pre]
        out.icp = g1.kever.serder.said
        if witness is not None:
            hby1.db.locs.pin(keys=(witness, "http"), val=LocationRecord(url=WITNESS_URL))
        if reachable:
            for other in out.others:
                hby1.db.ends.pin(keys=(other, Roles.controller, other), val=EndpointRecord(allowed=True))
                hby1.db.locs.pin(keys=(other, "http"), val=LocationRecord(url=WITNESS_URL))
    return out


def stores(scratch, name=MEMBER):
    out = {}
    root = os.path.join(scratch.primary, "keri")
    for kind in ("ks", "db", "reg", "not", "cf"):
        for dirpath, _, filenames in os.walk(os.path.join(root, kind, name)):
            for fn in filenames:
                path = os.path.join(dirpath, fn)
                digest = None
                if fn == "data.mdb":
                    with open(path, "rb") as f:
                        digest = hashlib.sha256(f.read()).hexdigest()
                out[os.path.relpath(path, root)] = digest
    return out


def reopenable(name=MEMBER):
    from keri.app.keeping import Keeper
    from keri.db.basing import Baser
    for klas in (Keeper, Baser):
        klas(name=name, temp=False, reopen=True).close()
    return True


def err_code(err):
    import re
    found = re.search(r"\[([A-Z_]+)\]", err)
    return found.group(1) if found else None


def poison_writable(monkeypatch, module):
    def poisoned(*a, **k):
        raise AssertionError("writable setup before the readonly checks")
    monkeypatch.setattr(module, "setupHby", poisoned)


def db_read(fn, name=MEMBER):
    from keri.db.basing import Baser
    db = Baser(name=name, temp=False, reopen=True)
    try:
        return fn(db)
    finally:
        db.close()


# ---------------------------------------------------------------------------
# multisig update

def update_argv(group, wit, sn, said, *more):
    return (*UPDATE, "--name", MEMBER, "--alias", GROUP, "--witness", wit, "--sn", str(sn), "--said", said, *more)


@pytest.mark.parametrize("field,value", [("sn", "a"), ("sn", "-1"), ("sn", "0x1"), ("sn", ""),
                                         ("said", "not-a-said"), ("witness", "nope")])
def test_update_invalid_arguments_refuse_before_any_store(cli, scratch, no_input, field, value):
    """--sn is a non-negative decimal (advisor W-45/C2; legacy compared a
    string with an int and so ignored it); --said and --witness must be
    qualified; all checked before any store opens."""
    wit = a_witness()
    group = build_group(witness=wit)
    before = stores(scratch)
    args = {"sn": "0", "said": group.icp, "witness": wit, field: value}
    rc, out, err = cli(*update_argv(group, args["witness"], args["sn"], args["said"]))
    assert (rc, err_code(err), out) == (2, "INVALID_ARGUMENT", ""), err
    assert stores(scratch) == before


@pytest.mark.parametrize("case,rc_,code_", [("alias", 3, "ALIAS_NOT_FOUND"), ("member", 2, "NOT_A_GROUP"),
                                            ("endpoint", 5, "NO_ENDPOINT")])
def test_update_readonly_checks_refuse_before_writable_setup(cli, scratch, monkeypatch, no_input, case, rc_, code_):
    """Legacy opened the keystore writable first and raised (leaving it
    open) for a non-group alias, and failed only after removing the
    key-state rows for a witness without a URL."""
    from keri.cli.commands.multisig import update as _  # noqa: F401
    module = sys.modules["keri.cli.commands.multisig.update"]
    wit = a_witness()
    group = build_group(witness=None if case == "endpoint" else wit)
    before = stores(scratch)
    poison_writable(monkeypatch, module)
    alias = {"alias": "nobody", "member": MEMBER}.get(case, GROUP)
    rc, out, err = cli(*UPDATE, "--name", MEMBER, "--alias", alias, "--witness", wit, "--sn", "0",
                       "--said", group.icp)
    assert (rc, err_code(err), out) == (rc_, code_, ""), err
    assert stores(scratch) == before


class FakeWitness:
    """Stands in for the HTTP messenger to the witness: a doer whose sent
    query is answered by ``answer`` (or never)."""

    def __init__(self, answer):
        from hio.base import doing
        outer = self

        class Doer(doing.Doer):
            def __init__(self):
                super().__init__()
                self.msgs = []

            @property
            def idle(self):
                return not self.msgs

            def recur(self, tyme):
                if self.msgs:
                    self.msgs.clear()
                    if outer.answer is not None:
                        outer.answer()
                return False
        self.answer = answer
        self.Doer = Doer


def ksn_reply(hby_db_getter, group, wit, *, sn, said):
    """Pin what an accepted key-state reply from ``wit`` leaves: the shared
    ksns row keyed by the event SAID and this witness's knas pointer."""
    from keri.core import Diger

    def answer():
        db = hby_db_getter()
        ksr = dataclasses.replace(db.states.get(keys=group.pre), s=f"{sn:x}", d=said)
        db.ksns.pin(keys=(said,), val=ksr)
        db.knas.pin(keys=(group.pre, wit), val=Diger(qb64=said))
    return answer


@pytest.fixture
def wire(monkeypatch):
    """Patch the update leaf's network clients; returns a recorder."""
    import importlib
    module = importlib.import_module("keri.cli.commands.multisig.update")
    from keri.app import agenting
    rec = {"queries": [], "doer": None}

    def install(answer_for):
        def messenger(hab, pre, auth=None):
            fake = FakeWitness(answer_for(lambda: hab.db))
            rec["doer"] = fake.Doer()
            return rec["doer"]
        monkeypatch.setattr(module, "messenger", messenger)
    monkeypatch.setattr(agenting.WitnessInquisitor, "query", lambda self, **kw: rec["queries"].append(kw))
    rec["install"] = install
    rec["module"] = module
    return rec


def test_update_success_queries_that_witness_and_accepts_on_the_kel_row(cli, scratch, wire, no_input):
    wit = a_witness()
    group = build_group(witness=wit)
    wire["install"](lambda dbget: ksn_reply(dbget, group, wit, sn=0, said=group.icp))
    rc, out, err = cli(*update_argv(group, wit, 0, group.icp))
    assert rc == 0, err
    assert f"Querying witness {wit}" in out and "Witness at requested state, updating now..." in out
    assert group.pre in out                                         # printIdentifier
    assert len(wire["queries"]) == 1 and wire["queries"][0]["wits"] == [wit]   # legacy: a random endpoint
    assert wire["queries"][0]["r"] == "logs"
    assert reopenable()


@pytest.mark.parametrize("reported,requested,code_", [
    ((0, "other"), (0, "icp"), "WITNESS_STATE_MISMATCH"),
    ((0, "icp"), (3, "icp"), "WITNESS_STATE_MISMATCH"),    # legacy ignored --sn and exited 0
    ((1, "icp"), (0, "icp"), "WITNESS_AHEAD"),
])
def test_update_witness_state_must_match_sn_and_said(cli, scratch, wire, no_input, reported, requested, code_):
    from keri.core import Diger
    wit = a_witness()
    group = build_group(witness=wit)
    other = Diger(ser=b"w45-other").qb64
    said = {"icp": group.icp, "other": other}
    wire["install"](lambda dbget: ksn_reply(dbget, group, wit, sn=reported[0], said=said[reported[1]]))
    rc, out, err = cli(*update_argv(group, wit, requested[0], said[requested[1]]))
    assert (rc, err_code(err)) == (5, code_), err             # legacy printed the mismatch and exited 0
    assert wire["queries"] == []                              # no KEL query after a mismatch


def test_update_kel_conflict_at_the_requested_sn(cli, scratch, wire, no_input):
    """The witness reports the requested pair, but the local KEL already
    holds another event at that sn: a conflict, not an endless wait."""
    from keri.core import Diger
    wit = a_witness()
    group = build_group(witness=wit)
    other = Diger(ser=b"w45-conflict").qb64
    wire["install"](lambda dbget: ksn_reply(dbget, group, wit, sn=0, said=other))
    rc, out, err = cli(*update_argv(group, wit, 0, other))
    assert (rc, err_code(err)) == (5, "KEL_CONFLICT"), err


def test_update_unaccepted_event_times_out_within_the_budget(cli, scratch, wire, no_input):
    """Legacy waited for ever for the KEL head; now the budget bounds it."""
    from keri.core import Diger
    wit = a_witness()
    group = build_group(witness=wit)
    later = Diger(ser=b"w45-later").qb64
    wire["install"](lambda dbget: ksn_reply(dbget, group, wit, sn=1, said=later))
    rc, out, err = cli("--timeout", "2", *update_argv(group, wit, 1, later))
    assert (rc, err_code(err)) == (7, "OPERATION_TIMEOUT"), err
    assert reopenable()


def test_update_removes_only_this_witness_pointer(cli, scratch, wire, monkeypatch, no_input):
    """F-47: witnesses reporting the same event share one ksns row. Legacy
    removed it (and left kdts), dangling the other witness's pointer; now
    only knas[(group, witness)] is removed. No reply is OPERATION_TIMEOUT,
    not a printed 'no response' and exit 0."""
    from keri.core import Diger
    wit, other_wit = a_witness(), a_witness()
    group = build_group(witness=wit)

    def seed(db):
        ksr = db.states.get(keys=group.pre)
        db.ksns.pin(keys=(group.icp,), val=ksr)
        for w in (wit, other_wit):
            db.knas.pin(keys=(group.pre, w), val=Diger(qb64=group.icp))
    from keri.db.basing import Baser
    db = Baser(name=MEMBER, temp=False, reopen=True)
    seed(db)
    db.close()
    monkeypatch.setattr(wire["module"], "KSN_WINDOW", 0.5, raising=False)
    wire["install"](lambda dbget: None)                        # the witness never answers
    rc, out, err = cli("--timeout", "3", *update_argv(group, wit, 0, group.icp))
    assert (rc, err_code(err)) == (7, "OPERATION_TIMEOUT"), err
    assert "No response received" not in out

    def check(db):
        return (db.knas.get(keys=(group.pre, wit)), db.knas.get(keys=(group.pre, other_wit)),
                db.ksns.get(keys=(group.icp,)))
    mine, theirs, shared = db_read(check)
    assert mine is None and theirs is not None and theirs.qb64 == group.icp and shared is not None


def test_update_constructor_failure_closes_the_keystore(cli, scratch, monkeypatch, no_input):
    import importlib
    module = importlib.import_module("keri.cli.commands.multisig.update")
    wit = a_witness()
    group = build_group(witness=wit)

    def boom(*a, **k):
        raise RuntimeError("late constructor")
    monkeypatch.setattr(module, "MailboxDirector", boom)
    rc, out, err = cli(*update_argv(group, wit, 0, group.icp))
    assert rc == 1 and err_code(err) == "INTERNAL_ERROR"
    assert reopenable()


# ---------------------------------------------------------------------------
# multisig notice

class FakePoster:
    """Stands in for the Poster: records sends and, when ``answer``, cues
    each one as the real Poster does after an HTTP response."""

    def __init__(self, answer=True):
        self.answer = answer
        self.sent = []

    def __call__(self, hby, **kwa):
        from hio.base import doing
        outer = self

        class Doer(doing.DoDoer):
            def __init__(self):
                from hio.help import decking
                self.cues = decking.Deck()
                super().__init__(doers=[])

            def send(self, **kw):
                outer.sent.append(kw)
                if outer.answer:
                    self.cues.append(dict(dest=kw["dest"], topic=kw["topic"], said=kw["serder"].said))
        return Doer()


@pytest.fixture
def poster(monkeypatch):
    import importlib
    module = importlib.import_module("keri.cli.commands.multisig.notice")
    fake = FakePoster()
    monkeypatch.setattr(module, "Poster", fake)
    return fake


@pytest.mark.parametrize("version", [None, "1.0"])
def test_notice_sends_the_accepted_event_to_every_other_member(cli, scratch, poster, no_input, version):
    """Legacy called GroupHab.members(), which does not exist, so it failed
    for every group. The accepted event body goes to each other member with
    a KERI 1.0 /multisig wrapper, for a KERI 2.0 (default) and a 1.0 group."""
    from keri.kering import Vrsn_1_0
    group = build_group(version=Vrsn_1_0 if version else None)
    stored = db_read(lambda db: db.evts.get(keys=(group.pre, group.icp)).raw)
    rc, out, err = cli(*NOTICE, "--name", MEMBER, "--alias", GROUP)
    assert rc == 0, err
    assert "Sending icp event to 2 participants." in out and "Notice for event #0 (icp) sent." in out
    assert "delivery and acceptance by the members are not confirmed" in out
    assert sorted({s["dest"] for s in poster.sent}) == sorted(group.others) and len(poster.sent) == 4
    events = [s for s in poster.sent if s["serder"].said == group.icp]
    assert len(events) == 2 and all(bytes(s["serder"].raw) == bytes(stored) for s in events)
    wrappers = [s["serder"] for s in poster.sent if s["serder"].said != group.icp]
    assert all(w.pvrsn == Vrsn_1_0 and w.ked["r"] == "/multisig/icp" for w in wrappers)
    assert reopenable()


@pytest.mark.parametrize("case,rc_,code_", [("alias", 3, "ALIAS_NOT_FOUND"), ("member", 2, "NOT_A_GROUP")])
def test_notice_readonly_checks_refuse_before_writable_setup(cli, scratch, monkeypatch, poster, no_input,
                                                             case, rc_, code_):
    """A non-group alias did nothing and exited 0 in legacy; a missing one
    crashed after the writable open."""
    import importlib
    module = importlib.import_module("keri.cli.commands.multisig.notice")
    build_group()
    before = stores(scratch)
    poison_writable(monkeypatch, module)
    rc, out, err = cli(*NOTICE, "--name", MEMBER, "--alias", {"alias": "nobody", "member": MEMBER}[case])
    assert (rc, err_code(err), out) == (rc_, code_, ""), err
    assert stores(scratch) == before and poster.sent == []


def test_notice_unsupported_latest_event_is_refused_before_writable_setup(cli, scratch, monkeypatch, poster,
                                                                          no_input):
    import importlib
    module = importlib.import_module("keri.cli.commands.multisig.notice")
    build_group()
    poison_writable(monkeypatch, module)
    monkeypatch.setattr(module, "NOTICE_ILKS", ("rot", "ixn"))      # the latest event (icp) stands for a drt
    rc, out, err = cli(*NOTICE, "--name", MEMBER, "--alias", GROUP)
    assert (rc, err_code(err)) == (2, "EVENT_UNSUPPORTED"), err
    assert poster.sent == []


def test_notice_unreachable_members_send_nothing(cli, scratch, poster, no_input):
    """The Poster skips a member it has no endpoint for and never cues it,
    so the legacy wait never ended; now nothing is sent and it is 5."""
    build_group(reachable=False)
    rc, out, err = cli(*NOTICE, "--name", MEMBER, "--alias", GROUP)
    assert (rc, err_code(err)) == (5, "NO_ENDPOINT"), err
    assert poster.sent == [] and "sent." not in out
    assert reopenable()


def test_notice_unanswered_endpoints_time_out_within_the_budget(cli, scratch, poster, no_input):
    """A cue means an endpoint answered; without answers the wait is bounded
    by the budget (legacy waited for ever) and what was handed off stays."""
    poster.answer = False
    build_group()
    rc, out, err = cli("--timeout", "2", *NOTICE, "--name", MEMBER, "--alias", GROUP)
    assert (rc, err_code(err)) == (7, "OPERATION_TIMEOUT"), err
    assert "0 of 2 members' endpoints answered" in err and len(poster.sent) == 4
    assert "Notice for event" not in out


def test_notice_constructor_failure_closes_the_keystore(cli, scratch, monkeypatch, no_input):
    import importlib
    module = importlib.import_module("keri.cli.commands.multisig.notice")
    build_group()

    def boom(*a, **k):
        raise RuntimeError("late constructor")
    monkeypatch.setattr(module, "Poster", boom)
    rc, out, err = cli(*NOTICE, "--name", MEMBER, "--alias", GROUP)
    assert rc == 1 and err_code(err) == "INTERNAL_ERROR"
    assert reopenable()


# ---------------------------------------------------------------------------
# demo hold, catalog and sources

def test_demo_stays_held_and_is_not_imported(cli, scratch, monkeypatch, no_input):
    sys.modules.pop("keri.cli.commands.multisig.demo", None)
    rc, out, err = cli("multisig", "demo")
    assert (rc, err_code(err)) == (2, "UNSUPPORTED_CAPABILITY") and "demo-command" in err
    assert "keri.cli.commands.multisig.demo" not in sys.modules


def test_s1_leaves_stay_legacy_without_sidecars():
    from keri.cli.common import catalog
    root = os.path.join(os.path.dirname(catalog.__file__), "..", "commands", "multisig")
    for leaf in ("update", "notice", "continue_", "demo"):
        assert catalog.describe(("multisig", leaf))["status"] == "legacy", leaf
        assert not os.path.exists(os.path.join(root, f"{leaf}.spec.json")), leaf


def test_s1_sources_have_no_print_and_return_or_members_call():
    import importlib
    import inspect
    import re
    for leaf in ("update", "notice"):
        source = inspect.getsource(importlib.import_module(f"keri.cli.commands.multisig.{leaf}")).split('"""', 2)[2]
        assert not re.search(r"print\([^)]*\)\s*\n\s*(self\.remove\([^)]*\)\s*\n\s*)?return\b", source), leaf
        assert ".members()" not in source and "input(" not in source, leaf


# ---------------------------------------------------------------------------
# W-53 / S2: multisig interact

INTERACT = ("multisig", "interact")
ANCHOR = ('{"i": "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao", "s": "0", '
          '"d": "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao"}')


def others_sign(data, *, kind="ixn"):
    """The other two members sign the same group event (deterministic: same
    prior state and data) in their own keystores; their signed messages are
    returned for the member keystore to receive."""
    from keri.app import habbing
    msgs = []
    for i in (2, 3):
        hby = habbing.Habery(name=f"{PREFIX}_{i}", temp=False)
        try:
            ghab = hby.habByName(f"{PREFIX}_group{i}")
            msgs.append(bytes(ghab.interact(data=data, framed=True)))
        finally:
            hby.close()
    return msgs


def receive(msgs, name=MEMBER):
    """The member keystore receives the other members' signed events (as
    the /multisig handler would), escrowed until its own signature."""
    from keri.core import eventing, parsing
    from keri.db.basing import Baser
    db = Baser(name=name, temp=False, reopen=True)
    try:
        kvy = eventing.Kevery(db=db, lax=False, local=False)
        for msg in msgs:
            parsing.Parser().parse(ims=bytearray(msg), kvy=kvy)
    finally:
        db.close()


@pytest.fixture
def ipost(monkeypatch):
    import importlib
    module = importlib.import_module("keri.cli.commands.multisig.interact")
    fake = FakePoster()
    monkeypatch.setattr(module, "Poster", fake)
    return fake


def noter_reopenable(name=MEMBER):
    from keri.app.notifying import Noter
    Noter(name=name, temp=False, reopen=True).close()
    return True


def test_interact_success_requires_digest_and_accepted_kel(cli, scratch, ipost, no_input):
    import json
    group = build_group()
    receive(others_sign(json.loads(f"[{ANCHOR}]")))
    rc, out, err = cli(*INTERACT, "--name", MEMBER, "--alias", GROUP, "--data", ANCHOR)
    assert rc == 0, err
    said = db_read(lambda db: db.kels.getLast(keys=group.pre, on=1))
    from keri.core import Number
    digest = db_read(lambda db: db.cgms.get(keys=(group.pre, Number(sn=1).qb64)))
    assert said is not None and digest.qb64 == said
    assert sorted({s["dest"] for s in ipost.sent}) == sorted(group.others)
    assert all(s["serder"].ked["r"] == "/multisig/ixn" for s in ipost.sent)
    assert reopenable() and noter_reopenable()


@pytest.mark.parametrize("case,rc_,code_", [("alias", 3, "ALIAS_NOT_FOUND"), ("member", 2, "NOT_A_GROUP"),
                                            ("aids", 2, "INVALID_ARGUMENT"), ("json", 2, "CONFIG_INVALID"),
                                            ("seal", 2, "INVALID_ARGUMENT")])
def test_interact_readonly_checks_refuse_before_writable_setup(cli, scratch, monkeypatch, ipost, no_input,
                                                               case, rc_, code_):
    """Legacy signed and stored an interaction in a single-sig identifier's
    KEL for a non-group alias and only then failed (advisor W-53/X1). A
    malformed seal is refused by the dry-built event, as GroupHab.interact
    would refuse it, but before any store opens."""
    import importlib
    module = importlib.import_module("keri.cli.commands.multisig.interact")
    build_group()
    before = stores(scratch)
    poison_writable(monkeypatch, module)
    alias = {"alias": "nobody", "member": MEMBER}.get(case, GROUP)
    more = ("--aids", "nope") if case == "aids" else ()
    data = {"json": "{not json", "seal": '{"i": "Eshort", "s": "0", "d": "Eshort"}'}.get(case, ANCHOR)
    rc, out, err = cli(*INTERACT, "--name", MEMBER, "--alias", alias, "--data", data, *more)
    assert (rc, err_code(err), out) == (rc_, code_, ""), err
    assert stores(scratch) == before and ipost.sent == []


def test_interact_non_signing_member_is_refused_before_writable_setup(cli, scratch, monkeypatch, ipost, no_input):
    import importlib
    module = importlib.import_module("keri.cli.commands.multisig.interact")
    build_group()
    poison_writable(monkeypatch, module)

    class Nobody:
        def fetchLatestContribTo(self, verfers, sn=None):
            return None
    from keri.cli.services import identifiers
    real = identifiers.current_kever
    monkeypatch.setattr(identifiers, "current_kever",
                        lambda db, pre: Nobody() if pre != db.names.get(keys=("", GROUP)) else real(db, pre))
    rc, out, err = cli(*INTERACT, "--name", MEMBER, "--alias", GROUP, "--data", ANCHOR)
    assert (rc, err_code(err)) == (2, "NOT_A_SIGNING_MEMBER"), err
    assert ipost.sent == []


def test_interact_unsigned_by_others_times_out_and_reports_what_is_stored(cli, scratch, ipost, no_input):
    group = build_group()
    rc, out, err = cli("--timeout", "3", *INTERACT, "--name", MEMBER, "--alias", GROUP, "--data", ANCHOR)
    assert (rc, err_code(err)) == (7, "OPERATION_TIMEOUT"), err
    assert "stored locally but the group key event log has not accepted it" in err
    assert "signs a new interaction event" in err and "continue" not in err
    assert db_read(lambda db: db.kels.getLast(keys=group.pre, on=1)) is None
    assert reopenable() and noter_reopenable()


def test_interact_constructor_failure_closes_every_store(cli, scratch, monkeypatch, no_input):
    import importlib
    module = importlib.import_module("keri.cli.commands.multisig.interact")
    build_group()

    def boom(*a, **k):
        raise RuntimeError("late constructor")
    monkeypatch.setattr(module, "Counselor", boom)
    rc, out, err = cli(*INTERACT, "--name", MEMBER, "--alias", GROUP, "--data", ANCHOR)
    assert rc == 1 and err_code(err) == "INTERNAL_ERROR"
    assert reopenable() and noter_reopenable()


# ---------------------------------------------------------------------------
# W-53 / S2: multisig rotate

ROTATE = ("multisig", "rotate")


def open_store(i):
    from keri.app import habbing
    return habbing.Habery(name=f"{PREFIX}_{i}", temp=False)


def deliver(msgs, to):
    """Each keystore in ``to`` receives the signed events in ``msgs``."""
    for i in to:
        receive(msgs, name=f"{PREFIX}_{i}")


def member_event(i, how):
    """Member ``i`` signs one event of its own identifier in its keystore
    (``how(hab)``), and the other keystores receive it."""
    hby = open_store(i)
    try:
        msg = bytes(how(hby.habByName(f"{PREFIX}_{i}")))
    finally:
        hby.close()
    deliver([msg], [j for j in (1, 2, 3) if j != i])
    return msg


def rotate_members():
    for i in (1, 2, 3):
        member_event(i, lambda hab: hab.rotate(framed=True))


def others_rotate(group):
    """The other members sign the group rotation the command will build
    (stored members, latest keys, default thresholds)."""
    msgs = []
    for i in (2, 3):
        hby = open_store(i)
        try:
            ghab = hby.habByName(f"{PREFIX}_group{i}")
            merfers = [hby.kevers[m].verfers[0] for m in ghab.smids]
            migers = [hby.kevers[m].ndigers[0] for m in ghab.smids]
            msgs.append(bytes(ghab.rotate(verfers=merfers, digers=migers, framed=True)))
        finally:
            hby.close()
    return msgs


@pytest.fixture
def rpost(monkeypatch):
    import importlib
    module = importlib.import_module("keri.cli.commands.multisig.rotate")
    fake = FakePoster()
    monkeypatch.setattr(module, "Poster", fake)
    return fake


def keeper_rows(name=MEMBER):
    """Every row of every sub-database of the member's Keeper."""
    from keri.app.keeping import Keeper
    ks = Keeper(name=name, temp=False, reopen=True)
    try:
        out = {}
        with ks.env.begin() as txn:
            for attr, sub in vars(ks).items():
                if hasattr(sub, "sdb"):
                    out[attr] = sorted(txn.cursor(sub.sdb).iternext())
        assert out.get("pris") is not None
        return out
    finally:
        ks.close()


def test_rotate_success_needs_digest_and_kel_and_leaves_the_keeper(cli, scratch, rpost, no_input):
    group = build_group()
    rotate_members()
    receive(others_rotate(group))
    keeper = keeper_rows()
    rc, out, err = cli(*ROTATE, "--name", MEMBER, "--alias", GROUP)
    assert rc == 0, err
    assert "warning" not in err
    from keri.core import Number
    said = db_read(lambda db: db.kels.getLast(keys=group.pre, on=1))
    digest = db_read(lambda db: db.cgms.get(keys=(group.pre, Number(sn=1).qb64)))
    assert said is not None and digest.qb64 == said
    assert sorted({s["dest"] for s in rpost.sent}) == sorted(group.others)
    assert all(s["serder"].ked["r"] == "/multisig/rot" for s in rpost.sent)
    assert keeper_rows() == keeper                   # group rotation never changes the Keeper (advisor D4)
    assert reopenable() and noter_reopenable()


@pytest.mark.parametrize("more", [("--smids", "nope"), ("--smids", "{m}:x"), ("--smids", "{m}:-1"),
                                  ("--rmids", "{m}:1:2"), ("--witnesses", "nope"),
                                  ("--witnesses", "{w}", "--witness-cut", "{w}")])
def test_rotate_invalid_arguments_refuse_before_any_store(cli, scratch, rpost, no_input, more):
    group = build_group()
    before = stores(scratch)
    wit = a_witness()
    more = [m.format(m=group.member, w=wit) for m in more]
    rc, out, err = cli(*ROTATE, "--name", MEMBER, "--alias", GROUP, *more)
    assert (rc, err_code(err), out) == (2, "INVALID_ARGUMENT", ""), err
    assert stores(scratch) == before and rpost.sent == []


@pytest.mark.parametrize("case,rc_,code_", [
    ("unknown", 3, "MEMBER_NOT_FOUND"), ("no-event", 3, "EVENT_NOT_FOUND"),
    ("local-excluded", 2, "NOT_A_SIGNING_MEMBER"), ("not-rotated", 5, "PRIOR_NEXT_UNSATISFIED"),
    ("non-group", 2, "NOT_A_GROUP"), ("ixn", 2, "NOT_ESTABLISHMENT"), ("abandoned", 2, "MEMBER_ABANDONED"),
    ("multi-key", 2, "UNSUPPORTED_MEMBER"), ("stale", 5, "STALE_MEMBERSHIP")])
def test_rotate_readonly_resolution_refuses_before_writable_setup(cli, scratch, monkeypatch, rpost, no_input,
                                                                  case, rc_, code_):
    """Legacy raised these inside the doer after the writable open (or, for
    an unrotated member set, after setup); a multi-key member was silently
    truncated to its first key."""
    import importlib
    module = importlib.import_module("keri.cli.commands.multisig.rotate")
    group = build_group()
    m1, (m2, m3) = group.member, group.others
    alias, more = GROUP, ()
    if case != "not-rotated":
        if case == "ixn":
            member_event(2, lambda hab: hab.interact(framed=True))
        if case == "abandoned":
            member_event(2, lambda hab: hab.rotate(ncount=0, nsith="0", framed=True))
        else:
            rotate_members()
    if case == "unknown":
        more = ("--smids", m1, "--smids", a_witness())
    elif case == "no-event":
        more = ("--smids", m1, "--smids", f"{m2}:9", "--smids", m3)
    elif case == "local-excluded":
        more = ("--smids", m2, "--smids", m3)
    elif case == "non-group":
        alias = MEMBER
    elif case == "ixn":
        more = ("--smids", m1, "--smids", f"{m2}:1", "--smids", m3)
    elif case == "abandoned":
        more = ("--smids", m1, "--smids", m2, "--smids", m3, "--rmids", m1, "--rmids", m2)
    elif case == "multi-key":
        hby = open_store(1)
        try:
            multi = hby.makeHab(name="multi", icount=2, isith="2", ncount=2, nsith="2", transferable=True).pre
        finally:
            hby.close()
        more = ("--smids", m1, "--smids", multi)
    elif case == "stale":
        import dataclasses as dc
        hby = open_store(1)
        try:
            habord = hby.db.habs.get(keys=group.pre)
            hby.db.habs.pin(keys=group.pre, val=dc.replace(habord, smids=[m1, m2]))
        finally:
            hby.close()
    before = stores(scratch)
    poison_writable(monkeypatch, module)
    rc, out, err = cli(*ROTATE, "--name", MEMBER, "--alias", alias, *more)
    assert (rc, err_code(err), out) == (rc_, code_, ""), err
    assert stores(scratch) == before and rpost.sent == []


def test_rotate_membership_change_warns_and_times_out_with_what_is_stored(cli, scratch, rpost, no_input):
    group = build_group()
    rotate_members()
    m1, (m2, m3) = group.member, group.others
    rc, out, err = cli("--timeout", "3", *ROTATE, "--name", MEMBER, "--alias", GROUP,
                       "--smids", m2, "--smids", m1, "--smids", m3)
    from keri.cli.commands.multisig.rotate import MEMBERSHIP_WARNING
    assert MEMBERSHIP_WARNING in err
    assert (rc, err_code(err)) == (7, "OPERATION_TIMEOUT"), err
    assert "rotation event" in err and "signs a new rotation event" in err and "continue" not in err
    assert db_read(lambda db: db.kels.getLast(keys=group.pre, on=1)) is None
    assert reopenable() and noter_reopenable()


def test_rotate_state_changed_after_the_check_signs_nothing(cli, scratch, monkeypatch, rpost, no_input):
    import importlib
    module = importlib.import_module("keri.cli.commands.multisig.rotate")
    group = build_group()
    rotate_members()
    real, calls = module.resolve, []

    def drifting(db, pre, kever, request):
        plan = real(db, pre, kever, request)
        calls.append(plan)
        if len(calls) == 2:
            plan.said = "Echanged"
        return plan
    monkeypatch.setattr(module, "resolve", drifting)
    before = db_read(lambda db: len(list(db.evts.getTopItemIter())))
    rc, out, err = cli(*ROTATE, "--name", MEMBER, "--alias", GROUP)
    assert (rc, err_code(err)) == (5, "STATE_CHANGED"), err
    assert db_read(lambda db: len(list(db.evts.getTopItemIter()))) == before and rpost.sent == []
    assert reopenable() and noter_reopenable()


def test_rotate_constructor_failure_closes_every_store(cli, scratch, monkeypatch, no_input):
    import importlib
    module = importlib.import_module("keri.cli.commands.multisig.rotate")
    build_group()
    rotate_members()

    def boom(*a, **k):
        raise RuntimeError("late constructor")
    monkeypatch.setattr(module, "Counselor", boom)
    rc, out, err = cli(*ROTATE, "--name", MEMBER, "--alias", GROUP)
    assert rc == 1 and err_code(err) == "INTERNAL_ERROR"
    assert reopenable() and noter_reopenable()


# ---------------------------------------------------------------------------
# W-53 / S2: multisig incept

INCEPT = ("multisig", "incept")
NEW_GROUP = "fresh"


def build_members():
    """Three member keystores (ms_1..3) that know each other's identifiers
    and hold no group. Returns the member prefixes in order."""
    from keri.app import habbing
    from keri.core import eventing, parsing
    with (habbing.openHab(name=f"{PREFIX}_1", salt=b'0123456789abcdef', transferable=True, temp=False) as (h1, a1),
          habbing.openHab(name=f"{PREFIX}_2", salt=b'0123456789abcdef', transferable=True, temp=False) as (h2, a2),
          habbing.openHab(name=f"{PREFIX}_3", salt=b'0123456789abcdef', transferable=True, temp=False) as (h3, a3)):
        habs = [a1, a2, a3]
        for src in habs:
            icp = src.msgOwnEvent(sn=0, framed=True)
            for dst in habs:
                if dst is not src:
                    parsing.Parser().parse(ims=bytearray(icp), kvy=eventing.Kevery(db=dst.db, lax=True, local=False))
        return [a.pre for a in habs]


def options(mids, **more):
    return dict(aids=list(mids), isith="3", nsith="3", toad=0, wits=[], **more)


def write_options(scratch, opts, name="opts.json"):
    import json
    path = os.path.join(scratch.primary, name)
    with open(path, "w") as f:
        f.write(opts if isinstance(opts, str) else json.dumps(opts))
    return path


def others_incept(mids, opts):
    """The other members make the same group (deterministic prefix) in their
    keystores; their signed inception events are returned."""
    msgs = []
    for i in (2, 3):
        hby = open_store(i)
        try:
            hab = hby.habByName(f"{PREFIX}_{i}")
            inits = {k: v for k, v in opts.items() if k not in ("aids", "rmids")}
            ghab = hby.makeGroupHab(group=f"{PREFIX}_group{i}", mhab=hab, smids=list(mids), **inits)
            msgs.append(bytes(ghab.msgOwnInception(allowPartiallySigned=True, framed=True)))
        finally:
            hby.close()
    return msgs


@pytest.fixture
def cpost(monkeypatch):
    import importlib
    module = importlib.import_module("keri.cli.commands.multisig.incept")
    fake = FakePoster()
    monkeypatch.setattr(module, "Poster", fake)
    return fake


def incept_argv(path, group=NEW_GROUP, *more, alias=MEMBER):
    return (*INCEPT, "--name", MEMBER, "--alias", alias, "--group", group, "--file", path, *more)


def group_pre(group=NEW_GROUP, ns=""):
    return db_read(lambda db: db.names.get(keys=(ns, group)))


@pytest.mark.parametrize("explicit", [{}, {"code": "E", "transferable": True, "ns": None}])
def test_incept_new_group_completes_on_digest_and_kel(cli, scratch, cpost, no_input, explicit):
    """Explicit default options keep working (architect W-53/Q6)."""
    mids = build_members()
    opts = options(mids, **explicit)
    receive(others_incept(mids, options(mids)))
    rc, out, err = cli(*incept_argv(write_options(scratch, opts)))
    assert rc == 0, err
    pre = group_pre()
    from keri.core import Number
    assert db_read(lambda db: db.kels.getLast(keys=pre, on=0)) == pre
    assert db_read(lambda db: db.cgms.get(keys=(pre, Number(sn=0).qb64))).qb64 == pre
    assert sorted({s["dest"] for s in cpost.sent}) == sorted(mids[1:])
    assert all(s["serder"].ked["r"] == "/multisig/icp" for s in cpost.sent)
    assert "warning" not in err
    assert reopenable() and noter_reopenable()


@pytest.mark.parametrize("content,rc_,code_", [
    (None, 3, "CONFIG_NOT_FOUND"), ("{not json", 2, "CONFIG_INVALID"), ("[1, 2]", 2, "CONFIG_INVALID"),
    ('{"version": [3, 0]}', 2, "CONFIG_INVALID"), ('{"version": [1]}', 2, "CONFIG_INVALID")])
def test_incept_file_is_refused_before_any_store(cli, scratch, cpost, no_input, content, rc_, code_):
    """Legacy printed and called sys.exit(-1) for a missing or invalid file."""
    build_members()
    before = stores(scratch)
    path = os.path.join(scratch.primary, "missing.json") if content is None else write_options(scratch, content)
    rc, out, err = cli(*incept_argv(path))
    assert (rc, err_code(err), out) == (rc_, code_, ""), err
    assert stores(scratch) == before and cpost.sent == []


@pytest.mark.parametrize("case,rc_,code_", [
    ("unknown-field", 2, "INVALID_ARGUMENT"), ("merfers", 2, "INVALID_ARGUMENT"), ("no-aids", 2, "INVALID_ARGUMENT"),
    ("repeat", 2, "INVALID_ARGUMENT"), ("local-missing", 2, "NOT_A_SIGNING_MEMBER"),
    ("unknown-member", 3, "MEMBER_NOT_FOUND"), ("threshold", 2, "INVALID_ARGUMENT"),
    ("non-transferable", 2, "INVALID_ARGUMENT"), ("prefix-code", 2, "UNSUPPORTED_OPTION"),
    ("delegator-unknown", 3, "DELEGATOR_NOT_FOUND"),
    ("delegator-malformed", 2, "INVALID_ARGUMENT"), ("not-single", 2, "NOT_A_SINGLE_SIG"),
    ("same-group", 5, "GROUP_EXISTS"), ("alias", 3, "ALIAS_NOT_FOUND")])
def test_incept_new_group_refusals_before_writable_setup(cli, scratch, monkeypatch, cpost, no_input,
                                                         case, rc_, code_):
    """Legacy raised these after the writable open; a local member missing
    from aids failed after the group was stored, and the same members and
    options under a new alias stored the group a second time (advisor
    W-53/D1, D6)."""
    import importlib
    module = importlib.import_module("keri.cli.commands.multisig.incept")
    if case in ("not-single", "same-group"):
        group = build_group()
        mids = [group.member, *group.others]
    else:
        mids = build_members()
    opts, alias = options(mids), MEMBER
    if case == "unknown-field":
        opts["colour"] = "blue"
    elif case == "merfers":
        opts["merfers"] = []
    elif case == "no-aids":
        del opts["aids"]
    elif case == "repeat":
        opts["aids"] = [mids[0], mids[0], mids[1]]
    elif case == "local-missing":
        opts["aids"], opts["rmids"] = mids[1:], mids
        opts["isith"] = opts["nsith"] = "2"
    elif case == "unknown-member":
        opts["aids"] = [mids[0], mids[1], a_witness()]
    elif case == "threshold":
        opts["isith"] = "9"
    elif case == "non-transferable":
        opts["transferable"] = False
    elif case == "prefix-code":
        from keri.core.coring import MtrDex
        opts["code"] = MtrDex.Blake2b_256
    elif case == "delegator-unknown":
        from keri.core import Diger
        opts["delpre"] = Diger(ser=b"nobody").qb64
    elif case == "delegator-malformed":
        opts["delpre"] = "nope"
    elif case == "not-single":
        alias = GROUP
    elif case == "alias":
        alias = "nobody"
    before = stores(scratch)
    poison_writable(monkeypatch, module)
    rc, out, err = cli(*incept_argv(write_options(scratch, opts), alias=alias))
    assert (rc, err_code(err), out) == (rc_, code_, ""), err
    assert stores(scratch) == before and cpost.sent == []


def test_incept_documents_the_default_thresholds_it_builds():
    """D-W53-ISITH-DOC-MINOR (W-61): help and module docs state the default
    signing threshold, and the dry-built group inception uses exactly that:
    ceil(n/2) of the members' signing keys (at least 1), so two members are
    1-of-2; nsith follows an explicit isith, else ceil(n/2) of the next
    digests."""
    import importlib
    from keri.core import Diger, Salter
    module = importlib.import_module("keri.cli.commands.multisig.incept")
    doc = " ".join(module.__doc__.split())
    assert ("the signing threshold isith defaults to ceil(n/2) of the members' signing keys (at least 1), "
            "so two members sign 1-of-2 and three sign 2-of-3") in doc
    assert "nsith defaults to isith when that is given, otherwise to ceil(n/2) of the next digests" in doc
    help_ = " ".join(module.parser.format_help().split())
    assert "isith defaults to ceil(n/2) of the members' signing keys (at least 1)" in help_
    signers = Salter(raw=b"w61-isith-salt00").signers(count=3, transferable=True, temp=True)
    for n, kt in ((1, "1"), (2, "1"), (3, "2")):
        merfers = [s.verfer for s in signers[:n]]
        migers = [Diger(ser=s.verfer.qb64b) for s in signers[:n]]
        ked = module._dry_inception({}, merfers, migers, None).ked
        assert (ked["kt"], ked["nt"]) == (kt, kt), n
    ked = module._dry_inception({"isith": "2"}, [s.verfer for s in signers], [Diger(ser=s.verfer.qb64b)
                                                                             for s in signers], None).ked
    assert (ked["kt"], ked["nt"]) == ("2", "2")


@pytest.mark.parametrize("wait", [None, "10"])
def test_incept_existing_complete_group_waits_on_what_is_stored(cli, scratch, cpost, no_input, wait):
    """The existing-group branch keeps legacy behaviour: the file's fields
    are not used ({} is fine). --wait is still unused; when given, even as
    the old default, a fixed warning says so."""
    from keri.core import Diger, Number
    from keri.cli.commands.multisig.incept import WAIT_WARNING
    group = build_group()
    hby = open_store(1)
    try:
        hby.db.cgms.put(keys=(group.pre, Number(sn=0).qb64), val=Diger(qb64=group.pre))
    finally:
        hby.close()
    more = () if wait is None else ("--wait", wait)
    rc, out, err = cli(*incept_argv(write_options(scratch, {}), GROUP, *more))
    assert rc == 0, err
    assert (WAIT_WARNING in err) == (wait is not None)
    assert group.pre in out and cpost.sent == []


def test_incept_existing_group_in_progress_resumes_from_its_escrow(cli, scratch, cpost, no_input):
    """An escrowed sn 0 inception for exactly this prefix and digest is a
    progress path: the Counselor's escrow pass completes it; nothing is
    signed or sent again."""
    from keri.core import Diger, Number
    group = build_group()
    hby = open_store(1)
    try:
        hby.db.gpse.add(keys=(group.pre,), val=(Number(sn=0), Diger(qb64=group.pre)))
        before = len(list(hby.db.evts.getTopItemIter()))
    finally:
        hby.close()
    rc, out, err = cli(*incept_argv(write_options(scratch, {}), GROUP))
    assert rc == 0, err
    assert db_read(lambda db: db.cgms.get(keys=(group.pre, Number(sn=0).qb64))).qb64 == group.pre
    assert db_read(lambda db: len(list(db.evts.getTopItemIter()))) == before and cpost.sent == []
    assert reopenable() and noter_reopenable()


@pytest.mark.parametrize("case,rc_,code_", [("no-progress", 5, "NOT_RESUMABLE"), ("other-digest", 5, "KEL_CONFLICT"),
                                            ("not-a-group", 2, "NOT_A_GROUP"), ("stalled", 5, "STALLED"),
                                            ("unrelated-row", 5, "NOT_RESUMABLE")])
def test_incept_existing_group_refusals_before_writable_setup(cli, scratch, monkeypatch, cpost, no_input,
                                                              case, rc_, code_):
    """Legacy waited for ever on an existing group with no way to progress."""
    import importlib
    from keri.core import Diger, Number
    module = importlib.import_module("keri.cli.commands.multisig.incept")
    group = build_group()
    hby = open_store(1)
    try:
        if case == "other-digest":
            hby.db.cgms.put(keys=(group.pre, Number(sn=0).qb64), val=Diger(ser=b"other"))
        elif case == "stalled":
            hby.db.gpwe.add(keys=(group.pre,), val=(Number(sn=0), Diger(qb64=group.pre)))
            monkeypatch.setattr(module, "_elected_stall", lambda db, pre, habord: True)
        elif case == "unrelated-row":
            hby.db.gpse.add(keys=(group.pre,), val=(Number(sn=1), Diger(ser=b"other")))
    finally:
        hby.close()
    before = stores(scratch)
    poison_writable(monkeypatch, module)
    target = MEMBER if case == "not-a-group" else GROUP
    rc, out, err = cli(*incept_argv(write_options(scratch, {}), target))
    assert (rc, err_code(err), out) == (rc_, code_, ""), err
    assert stores(scratch) == before and cpost.sent == []


def test_incept_namespaced_group_rerun_finds_it_in_its_namespace(cli, scratch, cpost, no_input):
    """Legacy looked the group up without its namespace on a rerun and so
    incepted it again; the lookup now uses the file's ns."""
    mids = build_members()
    opts = options(mids, ns="team")
    receive(others_incept(mids, options(mids)))
    path = write_options(scratch, opts)
    rc, out, err = cli(*incept_argv(path))
    assert rc == 0, err
    pre = group_pre(ns="team")
    rows = db_read(lambda db: (len(list(db.habs.getTopItemIter())), len(list(db.names.getTopItemIter()))))
    rc, out, err = cli(*incept_argv(path))
    assert rc == 0, err
    assert pre in out and len(cpost.sent) == 2           # the rerun sent nothing
    assert db_read(lambda db: (len(list(db.habs.getTopItemIter())), len(list(db.names.getTopItemIter())))) == rows


def test_incept_unsigned_by_others_times_out_and_reports_what_is_stored(cli, scratch, cpost, no_input):
    mids = build_members()
    rc, out, err = cli("--timeout", "3", *incept_argv(write_options(scratch, options(mids))))
    assert (rc, err_code(err)) == (7, "OPERATION_TIMEOUT"), err
    assert "stored locally but the group key event log has not accepted it" in err
    assert "does not send the proposal to the other members again" in err and "continue" not in err
    assert reopenable() and noter_reopenable()


def test_incept_constructor_failure_closes_every_store(cli, scratch, monkeypatch, no_input):
    import importlib
    module = importlib.import_module("keri.cli.commands.multisig.incept")
    mids = build_members()

    def boom(*a, **k):
        raise RuntimeError("late constructor")
    monkeypatch.setattr(module, "Counselor", boom)
    rc, out, err = cli(*incept_argv(write_options(scratch, options(mids))))
    assert rc == 1 and err_code(err) == "INTERNAL_ERROR"
    assert reopenable() and noter_reopenable()


# ---------------------------------------------------------------------------
# W-53 / S2: catalog and sources

def test_s2_leaves_stay_legacy_without_sidecars():
    from keri.cli.common import catalog
    root = os.path.join(os.path.dirname(catalog.__file__), "..", "commands", "multisig")
    for leaf in ("incept", "interact", "rotate"):
        assert catalog.describe(("multisig", leaf))["status"] == "legacy", leaf
        assert not os.path.exists(os.path.join(root, f"{leaf}.spec.json")), leaf


def test_s2_sources_have_no_print_and_return_exit_or_prompt():
    import importlib
    import inspect
    import re
    for leaf in ("incept", "interact", "rotate"):
        source = inspect.getsource(importlib.import_module(f"keri.cli.commands.multisig.{leaf}")).split('"""', 2)[2]
        assert not re.search(r"print\([^)]*\)\s*\n\s*(self\.remove\([^)]*\)\s*\n\s*)?return\b", source), leaf
        assert "sys.exit" not in source and "input(" not in source, leaf
        assert "ConfigurationError" not in source, leaf


# ---------------------------------------------------------------------------
# W-55 / S4: multisig shell (human editor only)

class ShellHby:
    """The keystore view MultiSigShell reads: local habs by prefix."""

    def __init__(self, local):
        self.habs = {local: type("Hab", (), {"pre": local, "name": "me"})()}


def shell_ready(local, other, wit):
    from keri.cli.commands.multisig.shell import MultiSigShell
    sh = MultiSigShell(ShellHby(local), [], static=True)
    sh.participants, sh.wits = [local, other], [wit]
    return sh


def a_prefix(seed):
    from keri.core import Diger
    return Diger(ser=seed).qb64


def test_shell_save_writes_a_new_file_only(tmp_path, capsys):
    import json
    sh = shell_ready(a_prefix(b"a"), a_prefix(b"b"), a_witness())
    path = tmp_path / "group.json"
    sh.onecmd(f"save {path}")
    assert json.loads(path.read_text()) == sh.incept
    path.write_text("keep")
    sh.onecmd(f"save {path}")
    assert path.read_text() == "keep" and "exists, will not overwrite." in capsys.readouterr().out


def test_shell_save_never_follows_or_clobbers_a_file_that_appears_after_the_check(tmp_path, monkeypatch, capsys):
    """The legacy exists-then-write could overwrite a file, or write through a
    link, created between its check and its open; creation is now exclusive."""
    sh = shell_ready(a_prefix(b"a"), a_prefix(b"b"), a_witness())
    target, link, late = tmp_path / "target", tmp_path / "link.json", tmp_path / "late.json"
    link.symlink_to(target)                                # a dangling link planted at the name
    late.write_text("someone else's")
    for check in ("os.path.lexists", "os.path.exists"):       # the race: the first check saw nothing
        monkeypatch.setattr(check, lambda p: False)
    sh.onecmd(f"save {link}")
    sh.onecmd(f"save {late}")
    assert not target.exists() and late.read_text() == "someone else's"
    assert capsys.readouterr().out.count("exists, will not overwrite.") == 2


def test_shell_save_failures_leave_no_partial_file_and_keep_the_shell(tmp_path, monkeypatch, capsys):
    import os as _os
    sh = shell_ready(a_prefix(b"a"), a_prefix(b"b"), a_witness())
    assert sh.onecmd(f"save {tmp_path / 'missing' / 'x.json'}") is None
    assert "could not be created" in capsys.readouterr().out

    class Broken:
        def __init__(self, fd, *a, **k):
            _os.close(fd)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def write(self, text):
            raise OSError(28, "No space left on device")
    monkeypatch.setattr("os.fdopen", Broken)
    path = tmp_path / "full.json"
    assert sh.onecmd(f"save {path}") is None
    assert not path.exists() and "could not be written: No space left on device" in capsys.readouterr().out


def test_shell_save_refusals_create_nothing(tmp_path, capsys):
    sh = shell_ready(a_prefix(b"a"), a_prefix(b"b"), a_witness())
    sh.onecmd("save")
    sh.wits = []
    sh.onecmd(f"save {tmp_path / 'bad.json'}")
    out = capsys.readouterr().out
    assert "file name is required" in out and "Invalid configuration: You need at least 1 witness" in out
    assert list(tmp_path.iterdir()) == []


def test_shell_machine_mode_is_unsupported_and_non_tty_closes_the_keystore(cli, scratch, no_input):
    import json
    build_group()
    before = stores(scratch)
    rc, out, err = cli("--output", "json", "multisig", "shell", "--name", MEMBER)
    assert rc == 2 and json.loads(out)["ok"] is False
    assert stores(scratch) == before
    rc, out, err = cli("multisig", "shell", "--name", MEMBER)      # human mode, stdin is not a terminal
    assert (rc, err_code(err)) == (8, "INPUT_REQUIRED"), err
    assert reopenable()


def test_s4_shell_stays_legacy_without_sidecar():
    from keri.cli.common import catalog
    root = os.path.join(os.path.dirname(catalog.__file__), "..", "commands", "multisig")
    assert catalog.describe(("multisig", "shell"))["status"] == "legacy"
    assert catalog.describe(("multisig", "shell"))["formats"] == ["human"]
    assert not os.path.exists(os.path.join(root, "shell.spec.json"))


# ---------------------------------------------------------------------------
# W-56 / S1b: multisig continue (human #2826: narrowed mailbox topics plus a
# handler-less Exchanger; advisor W-45/C8-C12)

CONTINUE = ("multisig", "continue_")
DELEGATOR = "dlg"


def a_mailbox():
    """The deterministic prefix of the group's mailbox (any non-transferable
    identifier: the poll is answered by FakeMailbox)."""
    from keri.core import Signer
    return Signer(raw=b"m" * 32, transferable=False).verfer.qb64


MAILBOX = a_mailbox()


class DelegatedGroup:
    pre = delegator = None
    members = ()


def build_delegated_group(version=None):
    """ms_1..3 hold the accepted delegated three-of-three group (no
    witnesses), its inception waiting for the delegator's approval exactly
    as the Counselor leaves it after the signatures: ms_1 is elected (its
    Anchorer stages are in memory only), ms_2 and ms_3 follow. The delegator
    keystore DELEGATOR has not approved it. Every keystore uses ``version``
    (the library default, 2.0, when None)."""
    from keri.app import grouping, habbing
    from keri.core import Diger, Number, eventing, parsing
    from keri.kering import Vrsn_2_0
    out = DelegatedGroup()
    salt = b'0123456789abcdef'
    kwa = {} if version is None else {"version": version}
    version = version or Vrsn_2_0
    with (habbing.openHab(name=DELEGATOR, salt=b'abcdef0123456789', transferable=True, temp=False, **kwa) as (_, dhab),
          habbing.openHab(name=f"{PREFIX}_1", salt=salt, transferable=True, temp=False, **kwa) as (h1, a1),
          habbing.openHab(name=f"{PREFIX}_2", salt=salt, transferable=True, temp=False, **kwa) as (h2, a2),
          habbing.openHab(name=f"{PREFIX}_3", salt=salt, transferable=True, temp=False, **kwa) as (h3, a3)):
        hbys, habs = [h1, h2, h3], [a1, a2, a3]
        for src in habs + [dhab]:
            icp = src.msgOwnEvent(sn=0, framed=True)
            for dst in habs:
                if dst is not src:
                    parsing.Parser().parse(ims=bytearray(icp), kvy=eventing.Kevery(db=dst.db, lax=True, local=False))
        smids = [a.pre for a in habs]
        ghabs = [hby.makeGroupHab(group=f"{PREFIX}_group{i}", mhab=hab, smids=smids, toad=0, wits=[], isith='3',
                                  nsith='3', delpre=dhab.pre, **kwa)
                 for i, (hby, hab) in enumerate(zip(hbys, habs), 1)]
        pre = ghabs[0].pre
        key = (pre.encode(), pre.encode())
        sigers = [siger for hab in habs for siger in hab.db.sigs.get(keys=key)]
        evt = eventing.messagize(a1.db.evts.get(keys=key), sigers=sigers, framed=True)
        for hab in habs:
            parsing.Parser().parse(ims=bytearray(evt), kvy=eventing.Kevery(db=hab.db, lax=True, local=False),
                                   local=True)
        for hby, ghab in zip(hbys, ghabs):
            counselor = grouping.Counselor(hby=hby, version=version)
            counselor.start(ghab=ghab, prefixer=ghab.kever.prefixer, number=Number(sn=0), diger=Diger(qb64=pre))
            counselor.processPartialSignedEscrow()
            assert [d.qb64 for _, d in hby.db.gdee.get(keys=(pre,))] == [pre]
        out.pre, out.delegator, out.members, out.version = pre, dhab.pre, smids, version
        out.stray = stray_exn(ghabs[2], smids, version)
    return out


def stray_exn(ghab, smids, version):
    """A signed /multisig/icp exchange message from member 3."""
    from keri.app.grouping import multisigInceptExn
    from keri.kering import Kinds
    icp = ghab.msgOwnEvent(sn=0, allowPartiallySigned=True, framed=True)
    exn, ims = multisigInceptExn(ghab.mhab, smids=smids, rmids=smids, icp=bytes(icp), version=version,
                                 kind=Kinds.json)
    return exn.said, bytes(exn.raw + ims)


def approve(group):
    """The delegator anchors the group inception; returns its signed
    anchoring interaction event."""
    from keri.app import habbing
    hby = habbing.Habery(name=DELEGATOR, temp=False)
    try:
        hab = hby.habByName(DELEGATOR)
        return bytes(hab.interact(data=[dict(i=group.pre, s="0", d=group.pre)], framed=True,
                                  version=group.version, gvrsn=group.version))
    finally:
        hby.close()


def with_db(name, fn):
    from keri.db.basing import Baser
    db = Baser(name=name, temp=False, reopen=True)
    try:
        return fn(db)
    finally:
        db.close()


class FakeMailbox:
    """A compliant mailbox: it answers each poll with the queued events of
    the topics the poll asked for, nothing else. ``polls`` records the
    requested topic cursors."""

    def __init__(self, events):
        self.events, self.polls = events, []

    def install(self, monkeypatch):
        from hio.base import doing
        from keri.app import indirecting
        from keri.core import serdering

        class Client:
            def __init__(self):
                from collections import deque
                self.requests, self.events = deque(), deque()

        def client(hab, witness):
            return Client(), doing.Doer()

        def request(msg, client, dest):
            topics = serdering.SerderKERI(raw=bytes(msg)).ked["q"]["topics"]
            self.polls.append(dict(topics))
            for evt in [e for e in self.events if e["name"] in topics]:
                self.events.remove(evt)
                client.events.append(evt)
        monkeypatch.setattr(indirecting, "httpClient", client)
        monkeypatch.setattr(indirecting, "createCESRRequest", request)


def give_mailbox(name, pre, cursors):
    from keri.kering import Roles
    from keri.recording import EndpointRecord, TopicsRecord

    def fn(db):
        db.ends.pin(keys=(pre, Roles.mailbox, MAILBOX), val=EndpointRecord(allowed=True))
        db.tops.pin(keys=(pre, MAILBOX), val=TopicsRecord(topics=dict(cursors)))
    with_db(name, fn)


def record_queries(monkeypatch):
    """Every WitnessInquisitor query, as its keyword arguments."""
    from keri.app import agenting
    calls, real = [], agenting.WitnessInquisitor.query

    def query(self, **kwa):
        calls.append(kwa)
        return real(self, **kwa)
    monkeypatch.setattr(agenting.WitnessInquisitor, "query", query)
    return calls


Vrsn_1_0 = __import__("keri.kering", fromlist=["Vrsn_1_0"]).Vrsn_1_0


@pytest.mark.parametrize("flag", ["1.0", "2.0"])
def test_continue_follower_completes_from_the_mailbox_with_narrowed_topics(cli, scratch, monkeypatch, no_input,
                                                                           flag):
    """The follower's pending inception completes on the delegator's
    approval arriving on /replay: the poll asks for /receipt and /replay
    only, the cursors of every other topic are untouched, and a signed
    exchange message arriving on a kept topic is saved without a notice.
    Each --version is paired with keystores (and so a mailbox) of that
    version (advisor W-56/Q2 Addendum A)."""
    from keri.cli.common import parseVersion
    vrsn = parseVersion(flag)
    g = build_delegated_group(version=vrsn)
    give_mailbox(f"{PREFIX}_2", g.pre, {"/multisig": 5, "/receipt": 2})
    said, stray = g.stray
    mailbox = FakeMailbox([dict(id="0", name="/replay", data=approve(g).decode()),
                           dict(id="3", name="/receipt", data=stray.decode()),
                           dict(id="6", name="/multisig", data=stray.decode())])
    mailbox.install(monkeypatch)
    queries = record_queries(monkeypatch)
    rc, out, err = cli("--timeout", "30", *CONTINUE, "--name", f"{PREFIX}_2", "--alias", f"{PREFIX}_group2",
                       "--version", flag)
    assert rc == 0, err
    assert "Checking mailboxes" in out and g.pre in out
    assert queries == [dict(src=g.members[1], pre=g.delegator, anchor=dict(i=g.pre, s="0", d=g.pre),
                            version=vrsn, gvrsn=vrsn, kind="JSON")]      # one, for the frozen event
    assert mailbox.polls[0] == {"/receipt": 3, "/replay": 0}
    assert all(set(poll) == {"/receipt", "/replay"} for poll in mailbox.polls)

    def state(db):
        from keri.core import Number
        tops = db.tops.get(keys=(g.pre, MAILBOX)).topics
        return (tops, db.cgms.get(keys=(g.pre, Number(sn=0).qb64)).qb64, db.gdee.get(keys=(g.pre,)),
                db.aess.get(keys=(g.pre, g.pre)) is not None, db.exns.get(keys=(said,)) is not None)
    assert with_db(f"{PREFIX}_2", state) == ({"/multisig": 5, "/receipt": 3, "/replay": 0}, g.pre, [], True, True)
    assert not os.path.exists(os.path.join(scratch.primary, "keri", "not", f"{PREFIX}_2"))   # no notice store
    assert reopenable(f"{PREFIX}_2")


def test_continue_elected_member_completes_only_on_a_recorded_delegation(cli, scratch, monkeypatch, no_input):
    """The elected member completes through a delegation its earlier
    process recorded; without one it is STALLED (5) before any effect."""
    import importlib
    from keri.core import Diger, Number
    module = importlib.import_module("keri.cli.commands.multisig.continue_")
    g = build_delegated_group()
    before = stores(scratch)
    with monkeypatch.context() as m:
        poison_writable(m, module)
        rc, out, err = cli(*CONTINUE, "--name", MEMBER, "--alias", GROUP)
    assert (rc, err_code(err)) == (5, "STALLED"), err
    assert "its delegation is waiting for witness receipts" in err
    assert stores(scratch) == before

    def recorded(db):                 # as the earlier process's Anchorer leaves it once published
        db.dpwe.rem(keys=(g.pre, g.pre))
        db.cdel.put(keys=g.pre, on=0, val=Diger(qb64=g.pre))
    with_db(MEMBER, recorded)
    queries = record_queries(monkeypatch)
    rc, out, err = cli("--timeout", "30", *CONTINUE, "--name", MEMBER, "--alias", GROUP)
    assert rc == 0, err
    assert queries == []                 # the elected member needs no anchor query
    assert with_db(MEMBER, lambda db: (db.cgms.get(keys=(g.pre, Number(sn=0).qb64)).qb64,
                                       db.gdee.get(keys=(g.pre,)))) == (g.pre, [])
    assert reopenable()


def mutate(name, how):
    from keri.core import Diger, Number
    other = Diger(ser=b"another event").qb64

    def fn(db, pre):
        if how == "second":
            db.gdee.add(keys=(pre,), val=(Number(sn=1), Diger(qb64=other)))
        elif how == "kel":
            db.gdee.rem(keys=(pre,))
            db.gdee.add(keys=(pre,), val=(Number(sn=0), Diger(qb64=other)))
        elif how == "cgms":
            db.cgms.put(keys=(pre, Number(sn=0).qb64), val=Diger(qb64=other))
        elif how == "delegator":
            db.states.rem(keys=db.kevers[pre].delpre)
        elif how == "cdel":
            db.cdel.put(keys=pre, on=0, val=Diger(qb64=other))
        elif how == "none":
            db.gdee.rem(keys=(pre,))
    return fn


@pytest.mark.parametrize("name, alias, how, rc, code", [
    (f"{PREFIX}_2", "nope", None, 3, "ALIAS_NOT_FOUND"),
    (f"{PREFIX}_2", f"{PREFIX}_2", None, 2, "NOT_A_GROUP"),
    (f"{PREFIX}_2", f"{PREFIX}_group2", "none", 3, "NO_PENDING_EVENT"),
    (f"{PREFIX}_2", f"{PREFIX}_group2", "second", 5, "MULTIPLE_PENDING_EVENTS"),
    (f"{PREFIX}_2", f"{PREFIX}_group2", "kel", 5, "KEL_CONFLICT"),
    (f"{PREFIX}_2", f"{PREFIX}_group2", "cgms", 5, "COMPLETION_MISMATCH"),
    (f"{PREFIX}_2", f"{PREFIX}_group2", "delegator", 3, "DELEGATOR_NOT_FOUND"),
    (MEMBER, GROUP, "cdel", 5, "COMPLETION_MISMATCH"),
])
def test_continue_refuses_before_any_writable_open(cli, scratch, monkeypatch, no_input, name, alias, how, rc, code):
    import importlib
    module = importlib.import_module("keri.cli.commands.multisig.continue_")
    g = build_delegated_group()
    if how is not None:
        with_db(name, lambda db: mutate(name, how)(db, g.pre))
    before = stores(scratch, name)
    poison_writable(monkeypatch, module)
    got, out, err = cli(*CONTINUE, "--name", name, "--alias", alias)
    assert (got, err_code(err)) == (rc, code), err
    assert stores(scratch, name) == before


def test_continue_refuses_a_single_sig_keystore_and_a_group_without_delegation(cli, scratch, monkeypatch, no_input):
    import importlib
    module = importlib.import_module("keri.cli.commands.multisig.continue_")
    build_group()
    poison_writable(monkeypatch, module)
    rc, out, err = cli(*CONTINUE, "--name", MEMBER, "--alias", MEMBER)
    assert (rc, err_code(err)) == (2, "NOT_A_GROUP"), err
    rc, out, err = cli(*CONTINUE, "--name", MEMBER, "--alias", GROUP)
    assert (rc, err_code(err)) == (3, "NO_PENDING_EVENT"), err
    rc, out, err = cli(*CONTINUE, "--name", "absent", "--alias", GROUP)
    assert (rc, err_code(err)) == (3, "KEYSTORE_NOT_FOUND"), err


def test_continue_times_out_reporting_what_is_observed(cli, scratch, monkeypatch, no_input):
    import json
    g = build_delegated_group()
    give_mailbox(f"{PREFIX}_2", g.pre, {})
    FakeMailbox([]).install(monkeypatch)
    rc, out, err = cli("--timeout", "3", *CONTINUE, "--name", f"{PREFIX}_2", "--alias", f"{PREFIX}_group2",
                       "--version", "2.0")
    assert (rc, err_code(err)) == (7, "OPERATION_TIMEOUT"), err
    assert "the delegator's anchoring event was not observed after one query for it" in " ".join(err.split())
    assert with_db(f"{PREFIX}_2", lambda db: [d.qb64 for _, d in db.gdee.get(keys=(g.pre,))]) == [g.pre]
    assert reopenable(f"{PREFIX}_2")


def test_continue_reports_a_recorded_completion_without_starting_anything(cli, scratch, monkeypatch, no_input):
    import importlib
    from keri.core import Diger, Number
    module = importlib.import_module("keri.cli.commands.multisig.continue_")
    g = build_delegated_group()
    give_mailbox(f"{PREFIX}_2", g.pre, {})            # no --version is needed when nothing runs
    with_db(f"{PREFIX}_2", lambda db: db.cgms.put(keys=(g.pre, Number(sn=0).qb64), val=Diger(qb64=g.pre)))
    started = []
    monkeypatch.setattr(module.ContinueDoer, "extend", lambda self, doers: started.append(doers))
    queries = record_queries(monkeypatch)
    rc, out, err = cli(*CONTINUE, "--name", f"{PREFIX}_2", "--alias", f"{PREFIX}_group2")
    assert rc == 0 and g.pre in out, err
    assert started == [] and queries == []
    assert with_db(f"{PREFIX}_2", lambda db: [d.qb64 for _, d in db.gdee.get(keys=(g.pre,))]) == [g.pre]


def test_continue_refuses_a_group_whose_key_state_moved_past_the_pending_event(cli, scratch, monkeypatch,
                                                                              no_input):
    """The group signed a later interaction event while its inception was
    pending: STATE_INVALID (5) before any writable open (advisor W-56/Q1 E2)."""
    import importlib
    module = importlib.import_module("keri.cli.commands.multisig.continue_")
    from keri.core import eventing
    build_delegated_group()
    hby = open_store(1)
    try:
        hby.habByName(GROUP).interact(data=[])
    finally:
        hby.close()
    receive(others_sign([]))
    with_db(MEMBER, lambda db: eventing.Kevery(db=db, lax=False, local=False).processEscrows())
    poison_writable(monkeypatch, module)
    rc, out, err = cli(*CONTINUE, "--name", MEMBER, "--alias", GROUP)
    assert (rc, err_code(err)) == (5, "STATE_INVALID"), err


@pytest.mark.parametrize("whose", ["group", "unrelated"])
def test_continue_without_version_refuses_when_a_mailbox_would_be_polled(cli, scratch, monkeypatch, no_input,
                                                                         whose):
    """Without --version the poll cannot be built (F-64): refused (2) before
    any effect when some accepted local identifier, the group or any other,
    has an allowed mailbox endpoint (architect #3011/#3012)."""
    import importlib
    module = importlib.import_module("keri.cli.commands.multisig.continue_")
    g = build_delegated_group()
    give_mailbox(f"{PREFIX}_2", g.pre if whose == "group" else g.members[1], {})
    before = stores(scratch, f"{PREFIX}_2")
    queries = record_queries(monkeypatch)
    poison_writable(monkeypatch, module)
    rc, out, err = cli(*CONTINUE, "--name", f"{PREFIX}_2", "--alias", f"{PREFIX}_group2")
    assert (rc, err_code(err)) == (2, "UNSUPPORTED_OPTION"), err
    assert "--version matching your witness or mailbox protocol (1.0 or 2.0)" in err
    assert stores(scratch, f"{PREFIX}_2") == before and queries == []


def test_continue_interrupted_while_waiting_closes_the_keystore(cli, scratch, monkeypatch, no_input):
    import importlib
    from keri.cli.common import errors
    update = importlib.import_module("keri.cli.commands.multisig.update")
    build_delegated_group()

    def cancelled(self):
        raise errors.interrupted_error()
    monkeypatch.setattr(update.Waiter, "expired", cancelled)
    rc, out, err = cli(*CONTINUE, "--name", f"{PREFIX}_2", "--alias", f"{PREFIX}_group2")
    assert rc == 130, err
    assert reopenable(f"{PREFIX}_2")


def test_continue_rechecks_the_pending_event_after_the_writable_open(cli, scratch, monkeypatch, no_input):
    """A pending event that changed between the readonly check and the
    writable open is STATE_CHANGED (5) before any processing starts."""
    import importlib
    module = importlib.import_module("keri.cli.commands.multisig.continue_")
    g = build_delegated_group()
    real = module.precheck

    def stale(**kwa):
        plan = real(**kwa)
        plan.member = g.members[2]
        return plan
    monkeypatch.setattr(module, "precheck", stale)
    started = []
    monkeypatch.setattr(module.ContinueDoer, "extend", lambda self, doers: started.append(doers))
    rc, out, err = cli(*CONTINUE, "--name", f"{PREFIX}_2", "--alias", f"{PREFIX}_group2")
    assert (rc, err_code(err)) == (5, "STATE_CHANGED"), err
    assert started == [] and reopenable(f"{PREFIX}_2")


def test_continue_timeout_message_names_the_observed_stage():
    from types import SimpleNamespace
    from keri.cli.commands.multisig import continue_ as module
    from keri.core import Diger, Number
    pre = Diger(ser=b"group").qb64
    plan = module.Plan(pre=pre, member="m", delpre="d", sn=0, said=pre)
    entry = [(Number(sn=0), Diger(qb64=pre))]

    def doer(gdee, gpwe, wigs):
        db = SimpleNamespace(gdee=SimpleNamespace(get=lambda keys: gdee), gpwe=SimpleNamespace(get=lambda keys: gpwe),
                             wigs=SimpleNamespace(get=lambda keys: wigs))
        hab = SimpleNamespace(kever=SimpleNamespace(wits=["w1", "w2", "w3"]))
        fake = module.ContinueDoer.__new__(module.ContinueDoer)
        fake.hby = SimpleNamespace(db=db, habs={pre: hab})
        return fake
    number = Number(sn=0)
    assert "anchoring event was not observed after one query" in doer(entry, [], [])._observed(plan, number)
    assert "approval was observed and 2 of 3 witness receipts" in doer([], entry, ["a", "b"])._observed(plan, number)
    assert "no longer pending here" in doer([], [], [])._observed(plan, number)


def test_s1b_continue_stays_legacy_without_sidecar():
    from keri.cli.common import catalog
    from keri.cli.commands.multisig import continue_ as module
    root = os.path.dirname(module.__file__)
    assert catalog.describe(("multisig", "continue_"))["status"] == "legacy"
    assert not os.path.exists(os.path.join(root, "continue_.spec.json"))
    assert module.TOPICS == ("/receipt", "/replay")
    doc = " ".join(module.__doc__.split())
    for disclosed in ("cannot be recovered here (no cursor rewind)", "no notice is written for it",
                      "every stored partially signed exchange message", "sends one query for the delegator's",
                      "nothing is retried or re-sent", "a mismatch is not detected and ends in a timeout"):
        assert disclosed in doc


# ===========================================================================
# W-54 / P3-T2-multisig S3 (Option B): kli multisig join stays a legacy leaf
# (no sidecar) with in-place safety fixes under human #2963 (J-D1-A..J-D4-A).
# Proposals are real /multisig exn messages built by another member's
# keystore and delivered to the member's notices as the /multisig handler
# does (Exchanger + Multiplexor + Notifier).
# ===========================================================================

JOIN = ("multisig", "join")


def join_module():
    import importlib
    return importlib.import_module("keri.cli.commands.multisig.join")


class JoinPoster(FakePoster):
    """FakePoster with the Poster's ``sent(said)`` check over its cues."""

    def __call__(self, hby, **kwa):
        doer = super().__call__(hby, **kwa)

        def sent(said):
            return any(cue.get("said") == said for cue in doer.cues)
        doer.sent = sent
        return doer


@pytest.fixture
def jpost(monkeypatch):
    fake = JoinPoster()
    monkeypatch.setattr(join_module(), "Poster", fake)
    return fake


def deliver_proposal(msg, name=MEMBER):
    """The member keystore receives a signed /multisig exn as its mailbox
    handler would: verified by the Exchanger, routed by the Multiplexor, and
    noted for the controller. Returns the notes' routes and exn SAIDs."""
    from keri.app import habbing
    from keri.app.grouping import loadHandlers
    from keri.app.notifying import Notifier
    from keri.app import Multiplexor
    from keri.core import parsing, serdering
    from keri.peer import exchanging
    version = serdering.SerderKERI(raw=bytes(msg)).pvrsn       # the exn's attachments use its genus
    hby = habbing.Habery(name=name, temp=False)
    notifier = Notifier(hby=hby)
    try:
        mux = Multiplexor(hby=hby, notifier=notifier)
        exc = exchanging.Exchanger(hby=hby, handlers=[])
        loadHandlers(exc=exc, mux=mux)
        parsing.Parser(version=version).parse(ims=bytearray(msg), exc=exc, kvy=hby.kvy)
        return [(n.attrs["r"], n.attrs["d"]) for _, n in notifier.noter.notes.getTopItemIter()]
    finally:
        notifier.noter.close()
        hby.close()


def notes(name=MEMBER):
    from keri.app.notifying import Noter
    noter = Noter(name=name, temp=False, reopen=True)
    try:
        return [(n.attrs["r"], n.attrs["d"]) for _, n in noter.notes.getTopItemIter()]
    finally:
        noter.close()


def propose_interact(data, *, by=2, signed=None):
    """Member ``by`` proposes the group interaction ``data``: its own signed
    ixn (``signed`` overrides it) embedded in a /multisig/ixn exn it signs."""
    from keri.app.grouping import multisigInteractExn
    from keri.kering import Vrsn_1_0
    hby = open_store(by)
    try:
        ghab = hby.habByName(f"{PREFIX}_group{by}")
        ixn = signed if signed is not None else bytes(ghab.interact(data=data, framed=True))
        exn, ims = multisigInteractExn(ghab, aids=ghab.smids, ixn=ixn, version=Vrsn_1_0)
        return bytes(exn.raw) + bytes(ims), exn.said
    finally:
        hby.close()


def join_argv(*more, name=MEMBER):
    return (*JOIN, "--name", name, *more)


def join_stores_reopenable(name=MEMBER):
    from keri.app.notifying import Noter
    from keri.vdr.eventing import Reger
    reopenable(name)
    Noter(name=name, temp=False, reopen=True).close()
    Reger(name=name, temp=False, reopen=True).close()
    return True


def group_kel(name=MEMBER):
    def read(db):
        pre = db.names.get(keys=("", GROUP))
        return [dig for _, _, dig in db.kels.getAllItemIter(keys=pre)] if hasattr(db.kels, "getAllItemIter") else None
    return db_read(read, name)


def test_join_interaction_auto_signs_the_exact_proposal_and_completes(cli, scratch, jpost, no_input):
    """--auto joins an existing group's interaction from a current member:
    the event signed is the proposal (same SAID), completion is the
    group's digest plus the KEL row, and the notice is removed."""
    build_group()
    data = [{"i": "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao", "s": "0",
             "d": "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao"}]
    signed = others_sign(data)
    msg, exn_said = propose_interact(data, signed=signed[0])
    assert deliver_proposal(msg) == [("/multisig/ixn", exn_said)]
    receive(signed)
    rc, out, err = cli("--timeout", "20", *join_argv("--auto"))
    assert rc == 0, err
    assert "Group Multisig Interaction" in out
    assert notes() == []
    assert join_stores_reopenable()


IXN_DATA = [{"i": "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao", "s": "0",
             "d": "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao"}]


def outsider(name="ms_x"):
    """An identifier that is not a group member, whose KEL the member
    keystore knows (so its exn messages authenticate)."""
    from keri.app import habbing
    with habbing.openHab(name=name, salt=b'abcdef0123456789', transferable=True, temp=False) as (hby, hab):
        icp = bytes(hab.msgOwnEvent(sn=0, framed=True))
    receive([icp])
    return name


def propose_as(name, alias, gid, smids, ixn):
    """``alias`` in keystore ``name`` sends a /multisig/ixn proposal for
    group ``gid`` (a sender the Multiplexor accepts: it checks only that the
    group is local)."""
    import types
    from keri.app import habbing
    from keri.app.grouping import multisigInteractExn
    from keri.kering import Vrsn_1_0
    hby = habbing.Habery(name=name, temp=False)
    try:
        fake = types.SimpleNamespace(pre=gid, mhab=hby.habByName(alias))
        exn, ims = multisigInteractExn(fake, aids=smids, ixn=ixn, version=Vrsn_1_0)
        return bytes(exn.raw) + bytes(ims), exn.said
    finally:
        hby.close()


def interaction_ready(signed=None, *, receive_others=True):
    """The group, member 2's proposal of IXN_DATA delivered, and (by
    default) the other members' signatures received."""
    group = build_group()
    signed = signed or others_sign(IXN_DATA)
    msg, said = propose_interact(IXN_DATA, signed=signed[0])
    deliver_proposal(msg)
    if receive_others:
        receive(signed)
    return group, signed, said


def mutated(name=MEMBER):
    """What the member keystore holds that join could change: Baser rows
    other than the notices' own effects."""
    def read(db):
        return {"kels": sorted((bytes(k), bytes(v)) for k, v in db.getTopItemIter(db=db.kels.sdb)),
                "sigs": sorted((bytes(k), bytes(v)) for k, v in db.getTopItemIter(db=db.sigs.sdb)),
                "habs": sorted(bytes(k) for k, _ in db.getTopItemIter(db=db.habs.sdb)),
                "names": sorted(bytes(k) for k, _ in db.getTopItemIter(db=db.names.sdb)),
                "cgms": sorted(bytes(k) for k, _ in db.getTopItemIter(db=db.cgms.sdb))}
    return db_read(read, name)


def test_join_without_auto_and_no_terminal_is_refused_before_any_store(cli, scratch, jpost, monkeypatch, no_input):
    """J-D1-A: every proposal needs approval; with no terminal the command
    refuses (8) before any store opens (legacy crashed on EOF in input())."""
    interaction_ready()
    before = stores(scratch)
    poison_writable(monkeypatch, join_module())
    rc, out, err = cli("--timeout", "10", *join_argv())
    assert rc == 8 and err_code(err) == "INPUT_REQUIRED" and stores(scratch) == before


def test_join_waits_for_an_eligible_notice_within_the_budget(cli, scratch, jpost, no_input):
    """No multisig proposal within the budget is a timeout (7). A notice
    that is not a proposal neither counts nor is removed (legacy exited 0
    after an empty pass, or waited for ever)."""
    from keri.app import habbing
    from keri.app.notifying import Notifier
    build_group()
    hby = habbing.Habery(name=MEMBER, temp=False)
    notifier = Notifier(hby=hby)
    try:
        notifier.add(attrs=dict(r="/other", d="x"))
    finally:
        notifier.noter.close()
        hby.close()
    kept = notes()
    rc, out, err = cli("--timeout", "3", *join_argv("--auto"))
    assert rc == 7 and err_code(err) == "OPERATION_TIMEOUT" and "proposal" in err
    assert notes() == kept and join_stores_reopenable()


@pytest.mark.parametrize("case,rc_,code_", [
    ("outsider", 5, "SENDER_NOT_AUTHORIZED"),
    ("wrong-signature", 9, "INVALID_SIGNATURE"),
    ("conflict", 5, "PROPOSAL_CONFLICT"),
    ("not-a-group", 3, "GROUP_NOT_FOUND"),
])
def test_join_interaction_refusals_sign_nothing_and_keep_the_notice(cli, scratch, jpost, no_input, case, rc_, code_):
    """F-56 / J-D4-A: a sender outside the group (the Multiplexor only
    checks the group is local), a proposal whose attached signature is not
    its sender's, another pending event at the same sn, or an unknown group:
    refused before any signature, the notice kept."""
    group = build_group()
    signed = others_sign(IXN_DATA)
    if case == "outsider":
        name = outsider()
        msg, said = propose_as(name, name, group.pre, [group.member, *group.others], signed[0])
    elif case == "wrong-signature":
        msg, said = propose_interact(IXN_DATA, signed=signed[1])       # member 3's signature, member 2's exn
    elif case == "conflict":
        msg, said = propose_interact(IXN_DATA, signed=signed[0])
        receive(others_sign([{"i": group.pre, "s": "0", "d": group.pre}]))   # another ixn pending at sn 1
    else:
        msg, said = propose_interact(IXN_DATA, signed=signed[0])
    deliver_proposal(msg)
    if case == "not-a-group":
        def drop(db):
            db.habs.rem(keys=group.pre)
        db_read(drop)
    before = mutated()
    rc, out, err = cli("--timeout", "10", *join_argv("--auto"))
    assert rc == rc_ and err_code(err) == code_, err
    assert mutated() == before and ("/multisig/ixn", said) in notes() and join_stores_reopenable()


def test_join_interaction_second_notice_and_stale_proposal_sign_nothing_new(cli, scratch, jpost, no_input):
    """J11: legacy built a new interaction at sn + 1 from local state for
    every notice. Now a second member's notice for an event joined in the
    same pass is complete (removed, nothing more signed), and a proposal on
    an older state is PROPOSAL_STALE (5)."""
    group, signed, said = interaction_ready()
    msg, second = propose_interact(IXN_DATA, by=3, signed=signed[1])   # the same event, from member 3
    deliver_proposal(msg)
    assert len(notes()) == 2
    rc, out, err = cli("--timeout", "20", *join_argv("--auto"))
    assert rc == 0, err
    assert notes() == [] and "already complete" in out
    assert db_read(lambda db: db.kels.getLast(keys=group.pre, on=2)) is None
    before = mutated()
    other = [{"i": group.pre, "s": "1", "d": group.pre}]
    msg, stale = propose_interact(other)                     # member 2 is still at sn 0
    deliver_proposal(msg)
    rc, out, err = cli("--timeout", "10", *join_argv("--auto"))
    assert rc == 5 and err_code(err) == "PROPOSAL_STALE" and mutated() == before
    assert notes() == [("/multisig/ixn", stale)]


def test_join_pass_isolates_pre_effect_refusals_and_completes_the_rest(cli, scratch, jpost, no_input):
    """J-D2-A: a notice refused before any effect keeps its notice and the
    pass goes on to the next; the exit is that refusal's (here 5)."""
    group = build_group()
    signed = others_sign(IXN_DATA)
    name = outsider()
    bad, bad_said = propose_as(name, name, group.pre, [group.member, *group.others], signed[0])
    deliver_proposal(bad)
    good, good_said = propose_interact(IXN_DATA, signed=signed[0])
    deliver_proposal(good)
    receive(signed)
    rc, out, err = cli("--timeout", "20", *join_argv("--auto"))
    assert rc == 5 and err_code(err) == "SENDER_NOT_AUTHORIZED"
    assert notes() == [("/multisig/ixn", bad_said)]
    assert db_read(lambda db: db.kels.getLast(keys=group.pre, on=1)) is not None


def test_join_unsigned_by_others_times_out_and_stops_the_pass(cli, scratch, jpost, no_input):
    """A wait after an effect (the local signature) is bounded: 7, the notice
    kept, the stores closed."""
    group, signed, said = interaction_ready(receive_others=False)
    rc, out, err = cli("--timeout", "4", *join_argv("--auto"))
    assert rc == 7 and err_code(err) == "OPERATION_TIMEOUT"
    assert notes() == [("/multisig/ixn", said)] and join_stores_reopenable()


def test_join_interactive_approval_and_decline(cli, scratch, jpost, monkeypatch, no_input):
    """At a terminal the proposal is approved through the bounded reader; a
    decline is APPROVAL_DECLINED (8) and the notice is kept unless the
    person deletes it."""
    module = join_module()
    group, signed, said = interaction_ready()
    answers = iter(["n", "n"])
    monkeypatch.setattr(module, "interactive", lambda: True)
    monkeypatch.setattr(module, "ask", lambda prompt: next(answers))
    before = mutated()
    rc, out, err = cli("--timeout", "10", *join_argv())
    assert rc == 8 and err_code(err) == "APPROVAL_DECLINED" and mutated() == before
    assert notes() == [("/multisig/ixn", said)]
    answers = iter(["y"])
    rc, out, err = cli("--timeout", "20", *join_argv())
    assert rc == 0 and notes() == []


@pytest.mark.parametrize("site", ["Regery", "owned_noter", "Verifier", "Counselor", "MailboxDirector", "DoDoer"])
def test_join_constructor_failure_closes_every_store(cli, scratch, jpost, monkeypatch, no_input, site):
    """J1: the Habery, the Reger and the Noter close independently on a
    constructor failure (legacy closed none)."""
    from hio.base import doing
    from keri.cli.commands.vc import create
    module = join_module()
    build_group()

    def boom(*a, **k):
        raise RuntimeError("late constructor")
    if site == "DoDoer":
        def init(self, *a, **k):
            if type(self) is module.JoinDoer:
                return boom()
            return original(self, *a, **k)
        original = doing.DoDoer.__init__
        monkeypatch.setattr(doing.DoDoer, "__init__", init)
    elif site == "owned_noter":
        real = create.owned_noter

        def late(owned, *a, **k):
            real(owned, *a, **k)
            raise RuntimeError("late constructor")
        monkeypatch.setattr(create, "owned_noter", late)
    else:
        monkeypatch.setattr(module, site, boom)
    rc, out, err = cli("--timeout", "5", *join_argv("--auto"))
    assert rc == 1 and "late constructor" not in err
    assert join_stores_reopenable()


def propose_rotate(*, by=2, signed):
    from keri.app.grouping import multisigRotateExn
    from keri.kering import Vrsn_1_0
    hby = open_store(by)
    try:
        ghab = hby.habByName(f"{PREFIX}_group{by}")
        exn, ims = multisigRotateExn(ghab, smids=ghab.smids, rmids=ghab.rmids, rot=signed, version=Vrsn_1_0)
        return bytes(exn.raw) + bytes(ims), exn.said
    finally:
        hby.close()


def resign_rotation(signed, *, by=2, index, ondex):
    """Member ``by``'s signature on the same rotation body, at the given
    index and ondex (to test the exact-position rule)."""
    from keri.core import eventing, serdering
    serder = serdering.SerderKERI(raw=bytes(signed))
    hby = open_store(by)
    try:
        hab = hby.habByName(f"{PREFIX}_{by}")
        sigers = hby.mgr.sign(ser=serder.raw, pubs=[hab.kever.verfers[0].qb64], indexed=True, indices=[index],
                              ondices=[ondex])
        return bytes(eventing.messagize(serder=serder, sigers=sigers, framed=True))
    finally:
        hby.close()


def rotation_ready():
    group = build_group()
    rotate_members()
    signed = others_rotate(group)
    return group, signed


def test_join_rotation_auto_signs_the_exact_proposal_and_completes(cli, scratch, jpost, no_input):
    group, signed = rotation_ready()
    msg, said = propose_rotate(signed=signed[0])
    deliver_proposal(msg)
    receive(signed)
    rc, out, err = cli("--timeout", "20", *join_argv("--auto"))
    assert rc == 0, err
    assert "Group Multisig Rotation" in out and notes() == []
    from keri.core import serdering
    rot = serdering.SerderKERI(raw=signed[0])
    assert db_read(lambda db: db.kels.getLast(keys=group.pre, on=1)) == rot.said


@pytest.mark.parametrize("case,rc_,code_", [
    ("ondex-missing", 5, "SENDER_NOT_AUTHORIZED"),
    ("ondex-wrong", 5, "SENDER_NOT_AUTHORIZED"),
    ("index-other", 9, "INVALID_SIGNATURE"),
    ("unsigned-by-sender", 9, "INVALID_SIGNATURE"),
])
def test_join_rotation_sender_must_hold_the_exact_prior_next_position(cli, scratch, jpost, no_input, case, rc_,
                                                                     code_):
    """Architect #2943: the sender's signature on the exact rotation must be
    at its contributed index AND its own ondex must expose the matching
    prior next commitment; a match elsewhere is not enough."""
    group, signed = rotation_ready()
    if case == "ondex-missing":
        evidence = resign_rotation(signed[0], index=1, ondex=None)
    elif case == "ondex-wrong":
        evidence = resign_rotation(signed[0], index=1, ondex=0)
    elif case == "index-other":
        evidence = resign_rotation(signed[0], index=2, ondex=2)
    else:
        evidence = signed[1]                                     # member 3's signature only
    msg, said = propose_rotate(signed=evidence)
    deliver_proposal(msg)
    before = mutated()
    rc, out, err = cli("--timeout", "10", *join_argv("--auto"))
    assert rc == rc_ and err_code(err) == code_, err
    assert mutated() == before and notes() == [("/multisig/rot", said)]


def test_join_rotation_into_a_group_not_held_needs_explicit_approval(cli, scratch, jpost, no_input):
    """J-D4-A: a rotation into a group this keystore does not hold (a new
    membership) is not joined under --auto (8); no group record is written
    (legacy wrote it before the rotation could fail, F-52/J12)."""
    group, signed = rotation_ready()
    msg, said = propose_rotate(signed=signed[0])
    deliver_proposal(msg)
    db_read(lambda db: db.habs.rem(keys=group.pre))
    before = mutated()
    rc, out, err = cli("--timeout", "10", *join_argv("--auto"))
    assert rc == 8 and err_code(err) == "APPROVAL_REQUIRED", err
    assert mutated() == before and notes() == [("/multisig/rot", said)]


def test_join_rotation_unknown_group_kel_is_not_found(cli, scratch, jpost, no_input):
    group, signed = rotation_ready()
    msg, said = propose_rotate(signed=signed[0])
    deliver_proposal(msg)

    def forget(db):
        db.habs.rem(keys=group.pre)
        db.states.rem(keys=group.pre)
        db.kels.rem(keys=group.pre, on=0)
        db.pses.rem(keys=group.pre, on=0)              # its inception would be accepted again from escrow
    db_read(forget)
    rc, out, err = cli("--timeout", "10", *join_argv("--auto"))
    assert rc == 3 and err_code(err) == "GROUP_NOT_FOUND", err
    assert notes() == [("/multisig/rot", said)]


# ---------------------------------------------------------------------------
# /multisig/icp

def inception_ready():
    mids = build_members()
    opts = options(mids)
    signed = others_incept(mids, opts)
    from keri.app.grouping import multisigInceptExn
    from keri.kering import Vrsn_1_0
    hby = open_store(2)
    try:
        ghab = hby.habByName(f"{PREFIX}_group2")
        exn, ims = multisigInceptExn(ghab.mhab, smids=ghab.smids, rmids=ghab.rmids, icp=signed[0], version=Vrsn_1_0)
        msg, said, pre = bytes(exn.raw) + bytes(ims), exn.said, ghab.pre
    finally:
        hby.close()
    deliver_proposal(msg)
    return mids, signed, said, pre


def test_join_inception_auto_needs_explicit_approval_and_writes_nothing(cli, scratch, jpost, no_input):
    """J-D4-A: an inception has no group KEL to prove the sender's authority,
    so --auto does not join it (8); legacy auto-joined proposals from any
    sender. No group record, no signature."""
    mids, signed, said, pre = inception_ready()
    before = mutated()
    rc, out, err = cli("--timeout", "10", *join_argv("--auto"))
    assert rc == 8 and err_code(err) == "APPROVAL_REQUIRED", err
    assert mutated() == before and notes() == [("/multisig/icp", said)]


def test_join_inception_interactive_joins_the_exact_group(cli, scratch, jpost, monkeypatch, no_input):
    """At a terminal the inception is shown with sender, group and local
    signer, approved, named (a taken name is asked again), and completed."""
    module = join_module()
    mids, signed, said, pre = inception_ready()
    receive(signed)
    answers = iter(["y", MEMBER, "fresh"])                  # the member's own alias is taken
    monkeypatch.setattr(module, "interactive", lambda: True)
    monkeypatch.setattr(module, "ask", lambda prompt: next(answers))
    rc, out, err = cli("--timeout", "20", *join_argv())
    assert rc == 0, err
    assert f"Group: {pre}" in out and "already in use" in out
    assert group_pre("fresh") == pre and notes() == []


def test_join_inception_with_different_member_state_is_a_mismatch(cli, scratch, jpost, monkeypatch, no_input):
    """J9: legacy signed an inception built from its own view of the members'
    keys (another prefix) and reported success. Now the dry-built event must
    be the proposal: PROPOSAL_MISMATCH (5), nothing written."""
    module = join_module()
    mids, signed, said, pre = inception_ready()
    member_event(3, lambda hab: hab.rotate(framed=True))         # member 3's keys moved on since the proposal
    monkeypatch.setattr(module, "interactive", lambda: True)
    monkeypatch.setattr(module, "ask", lambda prompt: "n")
    before = mutated()
    rc, out, err = cli("--timeout", "10", *join_argv())
    assert rc == 5 and err_code(err) == "PROPOSAL_MISMATCH", err
    assert mutated() == before and notes() == [("/multisig/icp", said)]


def test_join_inception_taken_alias_and_existing_group_are_conflicts(cli, scratch, jpost, monkeypatch, no_input):
    """J6/J7: the group is never written under a taken alias (F-52), nor a
    second time (F-53). A second member's notice for a group joined and
    completed in the same pass is complete; a group joined but not complete
    is GROUP_EXISTS (5), not joined again."""
    from keri.app.grouping import multisigInceptExn
    from keri.kering import Vrsn_1_0
    module = join_module()
    mids, signed, said, pre = inception_ready()
    monkeypatch.setattr(module.JoinDoer, "explicit_approval", lambda self, what: None)
    before = mutated()
    rc, out, err = cli("--timeout", "10", *join_argv("--auto", "--group", MEMBER))
    assert rc == 5 and err_code(err) == "ALIAS_TAKEN" and mutated() == before

    rc, out, err = cli("--timeout", "4", *join_argv("--auto", "--group", "fresh"))
    assert rc == 7 and group_pre("fresh") == pre                # joined; the others have not signed yet
    rc, out, err = cli("--timeout", "10", *join_argv("--auto", "--group", "again"))
    assert rc == 5 and err_code(err) == "GROUP_EXISTS" and group_pre("again") is None
    assert notes() == [("/multisig/icp", said)]


def test_join_inception_second_notice_for_a_group_completed_in_the_pass(cli, scratch, jpost, monkeypatch, no_input):
    """Two members' notices for one inception: the first is joined and
    completed, the second is complete (removed) and joins nothing again."""
    from keri.app.grouping import multisigInceptExn
    from keri.kering import Vrsn_1_0
    module = join_module()
    mids, signed, said, pre = inception_ready()
    hby = open_store(3)
    try:
        ghab = hby.habByName(f"{PREFIX}_group3")
        exn, ims = multisigInceptExn(ghab.mhab, smids=ghab.smids, rmids=ghab.rmids, icp=signed[1], version=Vrsn_1_0)
    finally:
        hby.close()
    assert len(deliver_proposal(bytes(exn.raw) + bytes(ims))) == 2
    receive(signed)
    monkeypatch.setattr(module.JoinDoer, "explicit_approval", lambda self, what: None)
    rc, out, err = cli("--timeout", "20", *join_argv("--auto", "--group", "fresh"))
    assert rc == 0, err
    assert "already complete" in out and notes() == [] and group_pre("fresh") == pre


def test_join_local_signer_must_be_unique():
    """J-D3-A: two local identifiers contributing to the proposed group is
    refused rather than letting the remote member order pick the signer."""
    import types
    module = join_module()
    doer = object.__new__(module.JoinDoer)

    def hab(pre, contributes=True):
        kever = types.SimpleNamespace(fetchLatestContribTo=lambda verfers: (0, 0, None) if contributes else None)
        return types.SimpleNamespace(pre=pre, kever=kever)
    doer.hby = types.SimpleNamespace(habs={"A": hab("A"), "B": hab("B"), "C": hab("C", contributes=False)})
    with pytest.raises(module.Refusal) as caught:
        doer.local_signer(["A", "B"], keys=[])
    assert caught.value.error.code == "MULTIPLE_LOCAL_MEMBERS"
    assert doer.local_signer(["A", "C"], keys=[]).pre == "A"
    with pytest.raises(module.Refusal) as caught:
        doer.local_signer(["C", "X"], keys=[])
    assert caught.value.error.code == "NOT_A_MEMBER"


# ---------------------------------------------------------------------------
# /multisig/vcp, /multisig/iss, /multisig/rev: the group's TEL, KERI 1.0
# anchors (a registry inception cannot follow a 2.0 event, H-8). Each stage
# is joined by the member keystore through the command itself; the group's
# accepted anchor is then given to the other members so they can propose the
# next one.

class Tel:
    group = schema = vcp = creder = iss = None


def members_anchor(seal):
    """Members 2 and 3 sign the group's next interaction sealing ``seal``."""
    from keri.kering import Vrsn_1_0
    msgs = []
    for i in (2, 3):
        hby = open_store(i)
        try:
            ghab = hby.habByName(f"{PREFIX}_group{i}")
            msgs.append(bytes(ghab.interact(data=[seal], framed=True, version=Vrsn_1_0)))
        finally:
            hby.close()
    return msgs


def share_accepted(group, sn):
    """The member keystore's accepted, fully signed group event at ``sn`` is
    given to the other members (their own copy is escrowed partially
    signed)."""
    from keri.app import habbing
    hby = habbing.Habery(name=MEMBER, temp=False)
    try:
        msg = bytes(hby.habByName(GROUP).msgOwnEvent(sn=sn, framed=True))
    finally:
        hby.close()
    from keri.core import eventing, parsing
    from keri.db.basing import Baser
    for i in (2, 3):
        db = Baser(name=f"{PREFIX}_{i}", temp=False, reopen=True)
        try:
            kvy = eventing.Kevery(db=db, lax=False, local=False)
            parsing.Parser().parse(ims=bytearray(msg), kvy=kvy)
            kvy.processEscrows()                    # merges with the member's own escrowed signature
            assert db.kels.getLast(keys=group.pre, on=sn) is not None
        finally:
            db.close()


def tel_group():
    from keri.core import Schemer
    from keri.kering import Vrsn_1_0
    from tests.cli.commands.test_tier2_credentials import credential_schema
    out = Tel()
    out.group = build_group(version=Vrsn_1_0)
    raw, out.schema = credential_schema()
    for name in (MEMBER, f"{PREFIX}_2", f"{PREFIX}_3"):
        db_read(lambda db: db.schema.pin(keys=(out.schema,), val=Schemer(raw=raw)), name)
    return out


def propose_registry(tel, *, by=2, anchor=None):
    """Member ``by`` proposes the group registry: the vcp and its own signed
    anchoring interaction (``anchor`` overrides it)."""
    from keri.app.grouping import multisigRegistryInceptExn
    from keri.core import Salter
    from keri.kering import Kinds, TraitDex, Vrsn_1_0
    from keri.vdr import eventing as tel_eventing
    if tel.vcp is None:
        tel.vcp = tel_eventing.incept(tel.group.pre, baks=[], cnfg=[TraitDex.NoBackers],
                                      nonce=Salter(raw=b"w54registry00000").qb64, version=Vrsn_1_0, kind=Kinds.json)
        tel.signed = members_anchor(dict(i=tel.vcp.pre, s="0", d=tel.vcp.said))
    hby = open_store(by)
    try:
        ghab = hby.habByName(f"{PREFIX}_group{by}")
        exn, atc = multisigRegistryInceptExn(ghab=ghab, vcp=tel.vcp.raw, anc=anchor or tel.signed[by - 2],
                                             usage="w54 registry", version=Vrsn_1_0)
        return bytes(exn.raw) + bytes(atc), exn.said
    finally:
        hby.close()


def propose_issue(tel, *, by=2):
    from keri.app.grouping import multisigIssueExn
    from keri.core import Saider
    from keri.core.coring import MtrDex, Saids
    from keri.kering import Kinds, Vrsn_1_0
    from keri.vc import credential as acdc
    from keri.vdr import eventing as tel_eventing
    if tel.creder is None:
        subject = dict(d="", dt="2026-12-21T00:00:00.000000+00:00", n="w54")
        _, subject = Saider.saidify(sad=subject, code=MtrDex.Blake3_256, label=Saids.d)
        tel.creder = acdc(issuer=tel.group.pre, schema=tel.schema, data=subject, status=tel.vcp.pre,
                          version=Vrsn_1_0, kind=Kinds.json)
        tel.iss = tel_eventing.issue(vcdig=tel.creder.said, regk=tel.vcp.pre, version=Vrsn_1_0,
                                     dt="2026-12-21T00:00:00.000000+00:00")
        tel.signed = members_anchor(dict(i=tel.iss.pre, s=tel.iss.snh, d=tel.iss.said))
    hby = open_store(by)
    try:
        ghab = hby.habByName(f"{PREFIX}_group{by}")
        exn, atc = multisigIssueExn(ghab=ghab, acdc=bytes(tel.creder.raw), iss=tel.iss.raw,
                                    anc=tel.signed[by - 2], version=Vrsn_1_0)
        return bytes(exn.raw) + bytes(atc), exn.said
    finally:
        hby.close()


def propose_revoke(tel, *, by=2):
    from keri.app.grouping import multisigRevokeExn
    from keri.kering import Vrsn_1_0
    from keri.vdr import eventing as tel_eventing
    rev = tel_eventing.revoke(vcdig=tel.creder.said, regk=tel.vcp.pre, dig=tel.iss.said, version=Vrsn_1_0,
                              dt="2026-12-21T00:00:01.000000+00:00")
    tel.signed = members_anchor(dict(i=rev.pre, s=rev.snh, d=rev.said))
    hby = open_store(by)
    try:
        ghab = hby.habByName(f"{PREFIX}_group{by}")
        exn, atc = multisigRevokeExn(ghab=ghab, said=tel.creder.said, rev=rev.raw, anc=tel.signed[by - 2],
                                     version=Vrsn_1_0)
        return bytes(exn.raw) + bytes(atc), exn.said, rev
    finally:
        hby.close()


def at_terminal(monkeypatch, *answers):
    module = join_module()
    queue = iter(answers)
    monkeypatch.setattr(module, "interactive", lambda: True)
    monkeypatch.setattr(module, "ask", lambda prompt: next(queue, None))


def anchor_said(tel):
    from keri.core import serdering
    return serdering.SerderKERI(raw=tel.signed[0]).said


def anchor_sigs(tel):
    """Indices of the signatures the member keystore holds on the anchor."""
    from keri.core import serdering
    from keri.db.dbing import dgKey
    anchor = serdering.SerderKERI(raw=tel.signed[0])
    return db_read(lambda db: {s.index for s in db.sigs.get(keys=dgKey(anchor.preb, anchor.saidb))})


def tel_state(fn):
    from keri.vdr.eventing import Reger
    reger = Reger(name=MEMBER, temp=False, reopen=True)
    try:
        return fn(reger)
    finally:
        reger.close()


def join_tel(cli, monkeypatch, msg, answers, *more, timeout="6"):
    """The member joins a delivered TEL proposal at a terminal."""
    deliver_proposal(msg)
    at_terminal(monkeypatch, *answers)
    return cli("--timeout", timeout, *join_argv(*more))


def spy_credentialer(monkeypatch):
    """Record each Credentialer.complete(said) answer."""
    from keri.vdr import credentialing
    calls, original = [], credentialing.Credentialer.complete

    def complete(self, said):
        result = original(self, said=said)
        calls.append((said, result))
        return result
    monkeypatch.setattr(credentialing.Credentialer, "complete", complete)
    return calls


def registry_precondition(cli, monkeypatch, tel, *more):
    """The group registry is created through normal group processing (0),
    and the accepted anchor is given to the other members."""
    msg, said = propose_registry(tel)
    receive(tel.signed)
    rc, out, err = join_tel(cli, monkeypatch, msg, ("y", "reg"), *more, timeout="10")
    assert rc == 0, err
    assert group_tel_state(tel, tel.vcp)["tels"] == [(0, tel.vcp.said)] and notes() == []
    share_accepted(tel.group, 1)


def issuance_precondition(cli, monkeypatch, tel, *more):
    """The credential is issued through normal group processing (0), and the
    accepted anchor is given to the other members."""
    msg, said = propose_issue(tel)
    receive(tel.signed)
    rc, out, err = join_tel(cli, monkeypatch, msg, ("y",), *more, timeout="10")
    assert rc == 0, err
    assert group_tel_state(tel, tel.iss)["tels"] == [(0, tel.iss.said)] and notes() == []
    share_accepted(tel.group, 2)


def test_join_registry_under_auto_needs_a_name_and_writes_nothing(cli, scratch, jpost, no_input):
    """J-D1-A: a group registry needs a name that --auto cannot supply: 8
    before any write (legacy prompted with input() inside --auto)."""
    tel = tel_group()
    msg, said = propose_registry(tel)
    deliver_proposal(msg)
    receive(tel.signed)
    before = mutated()
    rc, out, err = cli("--timeout", "10", *join_argv("--auto"))
    assert rc == 8 and err_code(err) == "REGISTRY_NAME_REQUIRED", err
    assert mutated() == before and notes() == [("/multisig/vcp", said)]
    assert tel_state(lambda reger: reger.regs.get(keys=("reg",))) is None


def test_join_registry_signs_the_exact_anchor_and_reports_the_deadline(cli, scratch, jpost, monkeypatch, no_input):
    """At a terminal the vcp proposal is approved and named; the member's
    own signature on the anchor is stored with the others' it holds (legacy
    parsed it as a remote source, and the Kevery dropped it). Member 3's
    signature is withheld, so the 3-of-3 anchor stays partially signed and
    the registry cannot complete: the deadline is 7 with what is stored, the
    vcp kept pending in the library escrow, and the notice kept."""
    tel = tel_group()
    msg, said = propose_registry(tel)
    receive(tel.signed[:1])                                      # member 3's signature withheld
    rc, out, err = join_tel(cli, monkeypatch, msg, ("y", "reg"))
    assert rc == 7 and err_code(err) == "OPERATION_TIMEOUT" and "registry" in err, err
    assert anchor_sigs(tel) == {0, 1}
    assert db_read(lambda db: db.kels.getLast(keys=tel.group.pre, on=1)) is None
    assert group_tel_state(tel, tel.vcp) == dict(ancs=None, tels=[], ctel=None, pending=[tel.vcp.said])
    assert tel_state(lambda reger: reger.regs.get(keys=("reg",))) is not None
    assert notes() == [("/multisig/vcp", said)] and join_stores_reopenable()


def spy_registrar(monkeypatch):
    """Record each Registrar.complete(pre, sn) answer with the Registrar's
    own publication cue (witPub.sent) at that moment."""
    from keri.vdr import credentialing
    calls, original = [], credentialing.Registrar.complete

    def complete(self, pre, sn=0):
        result = original(self, pre, sn=sn)
        calls.append((pre, sn, result, bool(self.witPub.sent(said=pre))))
        return result
    monkeypatch.setattr(credentialing.Registrar, "complete", complete)
    return calls


def group_tel_state(tel, serder):
    """Accepted TEL state for ``serder`` in the member keystore."""
    from keri.core import Seqner
    from keri.db.dbing import dgKey

    def read(reger):
        couple = reger.ancs.get(keys=dgKey(serder.pre, serder.said))
        ctel = reger.ctel.get(keys=(serder.pre, Seqner(sn=serder.sn).qb64))
        return dict(ancs=None if couple is None else (couple[0].num, couple[1].qb64),
                    tels=[(on, v) for (_,), on, v in reger.tels.getAllItemIter(keys=serder.pre)],
                    ctel=None if ctel is None else ctel.qb64,
                    pending=[v for (pre,), _, v in reger.taes.getAllItemIter() if pre == serder.pre]
                    + [v for (pre,), _, v in reger.oots.getAllItemIter() if pre == serder.pre])
    return tel_state(read)


def group_anchor_completed(tel, sn):
    """The group's anchor at ``sn`` is the member's accepted KEL event and its
    completion digest (cgms) is recorded, as for any joined group event."""
    from keri.core import Number
    said = anchor_said(tel)
    assert db_read(lambda db: db.kels.getLast(keys=tel.group.pre, on=sn)) == said
    assert db_read(lambda db: db.cgms.get(keys=(tel.group.pre, Number(sn=sn).qb64))).qb64 == said
    return said


def test_join_registry_completes_once_the_library_escrow_keeps_the_vcp(cli, scratch, jpost, monkeypatch, no_input):
    """W-59 (H-23): the vcp waits in the library's anchorless escrow until
    the Registrar records the group's anchor after the Counselor completes;
    normal group processing then accepts it and the registry completes: 0."""
    tel = tel_group()
    msg, said = propose_registry(tel)
    receive(tel.signed)
    calls = spy_registrar(monkeypatch)
    rc, out, err = join_tel(cli, monkeypatch, msg, ("y", "reg"), timeout="10")
    assert rc == 0, err
    assert out.splitlines()[-1] == f"Registry {tel.vcp.pre} created." and out.count("created") == 1
    assert calls and calls[-1] == (tel.vcp.pre, 0, True, True)
    assert anchor_sigs(tel) == {0, 1, 2}                              # three members' signatures
    anchor = group_anchor_completed(tel, 1)
    state = group_tel_state(tel, tel.vcp)
    assert state == dict(ancs=(1, anchor), tels=[(0, tel.vcp.said)], ctel=anchor, pending=[])
    assert tel_state(lambda reger: reger.regs.get(keys=("reg",)).registryKey) == tel.vcp.pre
    assert notes() == [] and join_stores_reopenable()


@pytest.mark.parametrize("case,rc_,code_", [
    ("outsider-anchor", 5, "SENDER_NOT_AUTHORIZED"),
    ("anchor-without-seal", 5, "PROPOSAL_MISMATCH"),
    ("unsigned-anchor", 9, "INVALID_SIGNATURE"),
])
def test_join_registry_anchor_must_seal_the_vcp_and_be_signed_by_its_sender(cli, scratch, jpost, monkeypatch,
                                                                          no_input, case, rc_, code_):
    """K7/G2: the anchoring event must be the group's next interaction,
    sealing exactly the proposed vcp, signed by the exn's sender."""
    tel = tel_group()
    propose_registry(tel)                                        # makes the vcp and the members' anchors
    if case == "outsider-anchor":
        import types
        from keri.app import habbing
        from keri.app.grouping import multisigRegistryInceptExn
        from keri.kering import Vrsn_1_0
        name = outsider()
        hby = habbing.Habery(name=name, temp=False)
        try:
            fake = types.SimpleNamespace(pre=tel.group.pre, mhab=hby.habByName(name))
            exn, atc = multisigRegistryInceptExn(ghab=fake, vcp=tel.vcp.raw, anc=tel.signed[0], usage="x",
                                                 version=Vrsn_1_0)
            msg, said = bytes(exn.raw) + bytes(atc), exn.said
        finally:
            hby.close()
    elif case == "anchor-without-seal":
        other = members_anchor(dict(i=tel.group.pre, s="0", d=tel.group.pre))   # sn 1 anchors something else
        msg, said = propose_registry(tel, anchor=other[0])
    else:
        msg, said = propose_registry(tel, anchor=tel.signed[1])             # member 3's signature only
    deliver_proposal(msg)
    at_terminal(monkeypatch, "n")                                # refused before approval; keep the notice
    before = mutated()
    rc, out, err = cli("--timeout", "10", *join_argv())
    assert rc == rc_ and err_code(err) == code_, err
    assert mutated() == before and ("/multisig/vcp", said) in notes()
    assert tel_state(lambda reger: reger.regs.get(keys=("reg",))) is None


@pytest.mark.parametrize("version", [None, "1.0"])
def test_join_issuance_ingests_the_anchor_signatures(cli, scratch, jpost, monkeypatch, no_input, version):
    """#2960: the iss proposal's pathed anchor signatures (v2-genus under a
    v1 body, F-58) are ingested with the member's own, under the default and
    under an explicit --version 1.0, the group's anchor is accepted, and the
    issuance completes through normal group processing (W-59): 0."""
    more = () if version is None else ("--version", version)
    tel = tel_group()
    registry_precondition(cli, monkeypatch, tel, *more)
    msg, said = propose_issue(tel)
    receive(tel.signed)
    calls = spy_credentialer(monkeypatch)
    rc, out, err = join_tel(cli, monkeypatch, msg, ("y",), *more, timeout="10")
    assert rc == 0, err
    assert out.splitlines()[-1] == f"Credential {tel.creder.said} complete."
    assert calls and calls[-1] == (tel.creder.said, True)
    assert anchor_sigs(tel) == {0, 1, 2}
    anchor = group_anchor_completed(tel, 2)
    assert group_tel_state(tel, tel.iss) == dict(ancs=(2, anchor), tels=[(0, tel.iss.said)], ctel=anchor, pending=[])

    def saved(reger):
        said_ = tel.creder.said
        return (reger.creds.get(keys=(said_,)).said, reger.saved.get(keys=(said_,)).qb64,
                reger.ccrd.get(keys=(said_,)).said)
    assert tel_state(saved) == (tel.creder.said,) * 3
    assert notes() == [] and join_stores_reopenable()


@pytest.mark.parametrize("version", [None, "1.0"])
def test_join_revocation_ingests_the_anchor_signatures(cli, scratch, jpost, monkeypatch, no_input, version):
    """The rev proposal's anchor signatures are ingested with the member's
    own; the revocation completes through normal group processing: 0."""
    more = () if version is None else ("--version", version)
    tel = tel_group()
    registry_precondition(cli, monkeypatch, tel, *more)
    issuance_precondition(cli, monkeypatch, tel, *more)
    msg, said, rev = propose_revoke(tel)
    receive(tel.signed)
    calls = spy_registrar(monkeypatch)
    rc, out, err = join_tel(cli, monkeypatch, msg, ("y",), *more, timeout="10")
    assert rc == 0, err
    assert f"Credential {tel.creder.said} revoked." in out.splitlines()
    assert calls and calls[-1] == (tel.creder.said, 1, True, True)
    assert anchor_sigs(tel) == {0, 1, 2}
    anchor = group_anchor_completed(tel, 3)
    assert group_tel_state(tel, rev) == dict(ancs=(3, anchor), tels=[(0, tel.iss.said), (1, rev.said)],
                                             ctel=anchor, pending=[])
    assert notes() == [] and join_stores_reopenable()


@pytest.mark.parametrize("route", ["iss", "rev"])
def test_join_credential_event_reports_the_deadline_while_a_signature_is_withheld(cli, scratch, jpost, monkeypatch,
                                                                               no_input, route):
    """Member 3's signature on the anchor is withheld, so the 3-of-3 anchor
    stays partially signed: 7, the member's and member 2's signatures
    stored, the TEL event kept pending in the library escrow, nothing
    accepted or completed, and the notice kept."""
    tel = tel_group()
    registry_precondition(cli, monkeypatch, tel)
    if route == "iss":
        msg, said = propose_issue(tel)
        serder, sn, phrase = tel.iss, 2, "credential issuance"
    else:
        issuance_precondition(cli, monkeypatch, tel)
        msg, said, serder = propose_revoke(tel)
        sn, phrase = 3, "revocation"
    receive(tel.signed[:1])                                      # member 3's signature withheld
    rc, out, err = join_tel(cli, monkeypatch, msg, ("y",))
    assert rc == 7 and err_code(err) == "OPERATION_TIMEOUT" and phrase in err, err
    assert anchor_sigs(tel) == {0, 1}
    assert db_read(lambda db: db.kels.getLast(keys=tel.group.pre, on=sn)) is None
    state = group_tel_state(tel, serder)
    assert state["ancs"] is None and state["ctel"] is None and state["pending"] == [serder.said]
    assert serder.said not in [v for _, v in state["tels"]]
    if route == "iss":
        assert tel_state(lambda reger: reger.ccrd.get(keys=(tel.creder.said,))) is None
    assert (f"/multisig/{route}", said) in notes() and join_stores_reopenable()


def test_join_issuance_unknown_schema_signs_nothing(cli, scratch, jpost, monkeypatch, no_input):
    tel = tel_group()
    registry_precondition(cli, monkeypatch, tel)
    msg, said = propose_issue(tel)
    db_read(lambda db: db.schema.rem(keys=(tel.schema,)))
    before = mutated()
    rc, out, err = join_tel(cli, monkeypatch, msg, ("n",), timeout="10")
    assert rc == 3 and err_code(err) == "SCHEMA_NOT_FOUND" and mutated() == before
    assert ("/multisig/iss", said) in notes()


def test_join_revocation_of_an_unknown_credential_signs_nothing(cli, scratch, jpost, monkeypatch, no_input):
    tel = tel_group()
    registry_precondition(cli, monkeypatch, tel)
    propose_issue(tel)                                           # the credential exists only at member 2
    msg, said, rev = propose_revoke(tel)
    before = mutated()
    rc, out, err = join_tel(cli, monkeypatch, msg, ("n",), timeout="10")
    assert rc == 3 and err_code(err) == "CREDENTIAL_NOT_FOUND" and mutated() == before
    assert ("/multisig/rev", said) in notes()


# ---------------------------------------------------------------------------
# /multisig/rpy: an endpoint role authorization for the group

ROLE_EID = "BBilc4-L3tFUnfM_wJr4S4OJanAv_VmF_dJNN6vkf2Ha"


def members_reply(group, *, route="/end/role/add", cid=None, role="mailbox"):
    """Members 2 and 3 sign the same group reply (same, current stamp: an
    escrowed reply older than the escrow timeout is dropped as stale)."""
    from keri.help import helping
    stamp = helping.nowIso8601()
    msgs = []
    for i in (2, 3):
        hby = open_store(i)
        try:
            ghab = hby.habByName(f"{PREFIX}_group{i}")
            msgs.append(bytes(ghab.reply(route=route, data=dict(cid=cid or group.pre, role=role, eid=ROLE_EID),
                                         stamp=stamp)))
        finally:
            hby.close()
    return msgs


def propose_reply(group, signed, *, by=2):
    from keri.app.grouping import multisigRpyExn
    from keri.kering import Kinds, Vrsn_1_0
    hby = open_store(by)
    try:
        ghab = hby.habByName(f"{PREFIX}_group{by}")
        exn, atc = multisigRpyExn(ghab=ghab, rpy=signed[by - 2], version=Vrsn_1_0, kind=Kinds.json)
        return bytes(exn.raw) + bytes(atc), exn.said
    finally:
        hby.close()


def receive_replies(msgs, name=MEMBER):
    from keri.core import eventing, parsing, routing
    from keri.db.basing import Baser
    db = Baser(name=name, temp=False, reopen=True)
    try:
        rvy = routing.Revery(db=db, lax=True)
        kvy = eventing.Kevery(db=db, lax=False, local=False, rvy=rvy)
        kvy.registerReplyRoutes(router=rvy.rtr)
        for msg in msgs:
            parsing.Parser().parse(ims=bytearray(msg), kvy=kvy, rvy=rvy)
    finally:
        db.close()


def role_state(group, name=MEMBER):
    from keri.kering import Roles  # noqa: F401
    def read(db):
        end = db.ends.get(keys=(group.pre, "mailbox", ROLE_EID))
        ean = db.eans.get(keys=(group.pre, "mailbox", ROLE_EID))
        return (end.allowed if end else None), (ean.qb64 if ean else None)
    return db_read(read, name)


def test_join_reply_auto_signs_and_completes_the_role(cli, scratch, jpost, no_input):
    group = build_group()
    signed = members_reply(group)
    msg, said = propose_reply(group, signed)
    assert deliver_proposal(msg) == [("/multisig/rpy", said)]
    receive_replies(signed)
    rc, out, err = cli("--timeout", "20", *join_argv("--auto"))
    assert rc == 0, err
    assert "End role authorization added for role mailbox" in out and notes() == []
    allowed, ean = role_state(group)
    assert allowed is True and ean is not None


@pytest.mark.parametrize("case,rc_,code_", [
    ("other-route", 2, "UNSUPPORTED_REPLY"),
    ("other-controller", 5, "PROPOSAL_MISMATCH"),
    ("outsider", 5, "SENDER_NOT_AUTHORIZED"),
])
def test_join_reply_refusals_sign_nothing(cli, scratch, jpost, no_input, case, rc_, code_):
    """Only an /end/role/add for this group, sent by a current signer, is
    joined (legacy signed any reply route for any cid)."""
    group = build_group()
    if case == "other-route":
        signed = members_reply(group, route="/end/role/cut")
        msg, said = propose_reply(group, signed)
    elif case == "other-controller":
        signed = members_reply(group, cid=group.others[0])
        msg, said = propose_reply(group, signed)
    else:
        import types
        from keri.app import habbing
        from keri.app.grouping import multisigRpyExn
        from keri.kering import Kinds, Vrsn_1_0
        signed = members_reply(group)
        name = outsider()
        hby = habbing.Habery(name=name, temp=False)
        try:
            fake = types.SimpleNamespace(pre=group.pre, mhab=hby.habByName(name))
            exn, atc = multisigRpyExn(ghab=fake, rpy=signed[0], version=Vrsn_1_0, kind=Kinds.json)
            msg, said = bytes(exn.raw) + bytes(atc), exn.said
        finally:
            hby.close()
    deliver_proposal(msg)
    before = mutated()
    rc, out, err = cli("--timeout", "10", *join_argv("--auto"))
    assert rc == rc_ and err_code(err) == code_, err
    assert mutated() == before and notes() == [("/multisig/rpy", said)]
    assert role_state(group) == (None, None)


def test_join_interrupted_while_waiting_closes_every_store(cli, scratch, jpost, monkeypatch, no_input):
    """J-D2-A: cancellation stops the pass (130) with the notice kept and
    the Habery, Reger and Noter closed."""
    import importlib
    from keri.cli.common import errors
    update = importlib.import_module("keri.cli.commands.multisig.update")
    group, signed, said = interaction_ready(receive_others=False)

    def cancelled(self):
        raise errors.interrupted_error()
    monkeypatch.setattr(update.Waiter, "expired", cancelled)
    rc, out, err = cli("--timeout", "10", *join_argv("--auto"))
    assert rc == 130, err
    assert notes() == [("/multisig/ixn", said)] and join_stores_reopenable()


def test_s3_join_stays_legacy_without_sidecar_and_discloses_its_limits():
    from keri.cli.common import catalog
    module = join_module()
    root = os.path.dirname(module.__file__)
    assert catalog.describe(JOIN)["status"] == "legacy"
    assert not os.path.exists(os.path.join(root, "join.spec.json"))
    assert set(module.ROUTES) == {"/multisig/icp", "/multisig/ixn", "/multisig/rot", "/multisig/rpy",
                                  "/multisig/vcp", "/multisig/iss", "/multisig/rev"}
    doc = " ".join(module.__doc__.split())
    for disclosed in ("--auto never prompts", "refused under --auto (8)", "with no terminal the command refuses (8)",
                      "the Multiplexor never checks that a proposal's sender belongs to the group",
                      "what is signed is what is shown", "the pass goes on", "a deadline is 7 and cancellation 130",
                      "ingested as a local source", "join does not replay the escrow.",
                      "waits in the library's anchorless escrow until the group's anchor is recorded"):
        assert disclosed in doc, disclosed


def test_s3_join_source_has_no_unbounded_prompt_or_exit():
    import inspect
    import re
    source = inspect.getsource(join_module()).split('"""', 2)[2]
    assert "input(" not in source and "getpass(" not in source and "sys.exit" not in source
    assert not re.search(r"print\([^)]*\)\s*\n\s*(self\.remove\([^)]*\)\s*\n\s*)?return\s+(-1|False)\b", source)
    assert "while True:\n            yield" not in source


def test_join_reply_signed_under_the_previous_group_keys_is_stale(cli, scratch, jpost, no_input):
    """#2960: the reply's group signature must name the group's current
    establishment event (sn and digest); a reply signed before a group
    rotation is PROPOSAL_STALE (5), nothing signed."""
    group = build_group()
    signed = members_reply(group)                                # under the inception's keys
    rotate_members()
    rot = others_rotate(group)
    msg, _ = propose_rotate(signed=rot[0])
    deliver_proposal(msg)
    receive(rot)
    rc, out, err = cli("--timeout", "20", *join_argv("--auto"))
    assert rc == 0, err
    msg, said = propose_reply(group, signed)
    deliver_proposal(msg)
    before = mutated()
    rc, out, err = cli("--timeout", "10", *join_argv("--auto"))
    assert rc == 5 and err_code(err) == "PROPOSAL_STALE", err
    assert mutated() == before and notes() == [("/multisig/rpy", said)]
