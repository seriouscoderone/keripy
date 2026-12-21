# -*- encoding: utf-8 -*-
"""
W-45 / P3-T2-multisig S1 (Option B): ``kli multisig update`` and ``kli
multisig notice`` stay legacy leaves (no sidecars, no typed operation) with
in-place safety fixes, driven through kli.main on real scratch keystores:
three members and an accepted three-of-three group built with
tests.app.openMultiSig (persistent, under the scratch heads). Network
clients (the witness messenger, the WitnessInquisitor query and the Poster)
are replaced at the leaf's own names, so no socket is opened.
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
