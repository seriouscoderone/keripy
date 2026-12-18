# -*- encoding: utf-8 -*-
"""
tests.cli.services.test_identifiers_read module

W-23 (packet P2-T1-reads @ 16d4a755; architect W-25/A1-A9): the typed
readonly identifier service behind kli status/list/aid/event/version/time.

Every persistent store and the installation lock root are forced under the
test's scratch directory for both the primary and the alternate head, and a
guard rejects any store opened elsewhere. Fixture stores are built with the
library (writable) before the service runs; the service itself must open
them readonly and leave every byte of the keystore and database unchanged.
"""
import hashlib
import json
import os
import pickle
import subprocess
import sys
from types import MappingProxyType

import pytest
from hio.base import filing

from keri.app import configing, habbing, keeping, notifying, storing
from keri.cli.services import identifiers as ids
from keri.cli.services import runtime
from keri.cli.services.types import AccessMode, RunPolicy
from keri.db import basing
from keri.recording import HabitatRecord
from keri.vdr import eventing as veventing

STORE_CLASSES = (keeping.Keeper, basing.Baser, veventing.Reger, configing.Configer, notifying.Noter,
                 storing.Mailboxer)
SALT = "0ACDEyMzQ1Njc4OWFiY2RlZg"
PASSCODE = "DoB26Fj4x9LboAFWJra17O"     # throwaway test value
FAKE_GROUP = "E" + "G" * 43              # a group prefix with no accepted state (pending)


# ---------------------------------------------------------------------------
# Scratch isolation
# ---------------------------------------------------------------------------

class Scratch:
    def __init__(self, root):
        self.root = str(root)
        self.primary = os.path.join(self.root, "primary")
        self.alt = os.path.join(self.root, "alt")
        self.opened = []

    @property
    def lock_root(self):
        from keri.cli.common.runtime import installation_lock_root
        return installation_lock_root(keeping.Keeper)

    def store_dirs(self, name, base=""):
        tails = [("keri", "ks"), ("keri", "db")]
        return [os.path.join(self.primary, *t, *((base,) if base else ()), name) for t in tails]

    def snapshot(self, name, base=""):
        """Every file under the keystore and database directories, with the
        sha256 of each data.mdb. lock.mdb is LMDB's reader table, which any
        reader (readonly included) updates, so only its presence is kept."""
        out = {}
        for top in self.store_dirs(name, base):
            for dirpath, _, filenames in os.walk(top):
                for fn in filenames:
                    path = os.path.join(dirpath, fn)
                    digest = None
                    if fn == "data.mdb":
                        with open(path, "rb") as f:
                            digest = hashlib.sha256(f.read()).hexdigest()
                    out[os.path.relpath(path, self.root)] = digest
        assert sum(1 for k, v in out.items() if k.endswith("data.mdb") and v) == 2, out
        return out


@pytest.fixture
def scratch(tmp_path, monkeypatch):
    for key in ("KLI_KEYSTORE_NAME", "KLI_KEYSTORE_BASE", "KLI_KEYSTORE_PASSCODE"):
        monkeypatch.delenv(key, raising=False)
    s = Scratch(tmp_path)
    for klas in STORE_CLASSES:
        monkeypatch.setattr(klas, "HeadDirPath", s.primary)
        monkeypatch.setattr(klas, "AltHeadDirPath", s.alt)
    original = filing.Filer.reopen

    def recording_reopen(self, *args, **kwargs):
        result = original(self, *args, **kwargs)
        s.opened.append(self.path)
        return result
    monkeypatch.setattr(filing.Filer, "reopen", recording_reopen)
    yield s
    for path in s.opened:
        assert os.path.realpath(path).startswith(os.path.realpath(s.root) + os.sep), path


def build(name, *, bran=None, aliases=("a1",), group=False, rotate=0, interact=0, base="", version=None):
    """A persistent fixture keystore under scratch; returns {alias: prefix}."""
    kwa = {} if version is None else {"version": version}
    hby = habbing.Habery(name=name, base=base, temp=False, bran=bran, salt=SALT, free=True, **kwa)
    try:
        out = {}
        for alias in aliases:
            hab = hby.makeHab(name=alias, transferable=True, **kwa)
            out[alias] = hab.pre
        if aliases:
            hab = hby.habByName(aliases[0])
            for _ in range(rotate):
                hab.rotate()
            for _ in range(interact):
                hab.interact()
        if group:
            member = out[aliases[0]]
            hby.db.habs.put(keys=FAKE_GROUP, val=HabitatRecord(hid=FAKE_GROUP, name="grp", mid=member,
                                                               smids=[member], rmids=[member]))
            hby.db.names.put(keys=("", "grp"), val=FAKE_GROUP)
            out["grp"] = FAKE_GROUP
        return out
    finally:
        hby.close()


def writable_db(name, base=""):
    return basing.Baser(name=name, base=base, temp=False, reopen=True)


def execute(operation):
    return runtime.execute(operation, policy=RunPolicy(timeout_s=30.0))


def sel(name="t", base=""):
    return ids.KeystoreSelector(name=name, base=base)


def thaw(value):
    """Plain JSON-shaped copy of a frozen service value."""
    if isinstance(value, (dict, MappingProxyType)):
        return {k: thaw(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [thaw(v) for v in value]
    return value


def ok(outcome):
    assert outcome.failure is None, outcome.failure
    return thaw(outcome.value)


def failed(outcome, code, kind):
    assert outcome.value is None
    assert outcome.failure is not None and outcome.failure.code == code and outcome.failure.kind == kind, \
        outcome.failure
    assert outcome.observation.local == "unchanged"
    return outcome.failure, thaw(outcome.failure.public_details)


# ---------------------------------------------------------------------------
# Requests, credentials, purity
# ---------------------------------------------------------------------------

def test_credential_is_redacted_and_unserializable():
    c = ids.Credential(PASSCODE)
    assert PASSCODE not in repr(c) and PASSCODE not in str(c)
    with pytest.raises(TypeError):
        pickle.dumps(c)
    with pytest.raises(ValueError):
        ids.Credential("")
    assert c.reveal() == PASSCODE


@pytest.mark.parametrize("name,base", [("a/b", ""), ("..", ""), ("", ""), ("ok", "x/y"), ("x\x00y", ""),
                                       ("ok", "b\nc"), ("t\x7f", "")])
def test_keystore_selector_rejects_non_component_names(name, base):
    with pytest.raises(ValueError):
        ids.KeystoreSelector(name=name, base=base)


def test_list_request_bounds_and_projection():
    with pytest.raises(ValueError):
        ids.ListRequest(keystore=sel(), limit=0)
    with pytest.raises(ValueError):
        ids.ListRequest(keystore=sel(), limit=True)
    with pytest.raises(ValueError):
        ids.ListRequest(keystore=sel(), fields=("alias", "secret"))
    with pytest.raises(ValueError):
        ids.ListRequest(keystore=sel(), fields=("alias", "alias"))
    req = ids.ListRequest(keystore=sel(), fields=("kind", "alias"))
    assert req.fields == ("alias", "prefix", "kind")        # canonical order, identity retained


def test_service_module_adds_no_imports_beyond_its_accepted_dependencies():
    """Importing the service loads nothing its accepted shared-service
    dependencies (storage, locking, types) and keri.kering do not already
    load, and never the CLI adapters or command modules."""
    code = ("import sys;import keri.kering, keri.cli.services.storage, keri.cli.services.locking, "
            "keri.cli.services.types;before=set(sys.modules);import keri.cli.services.identifiers;"
            "print(sorted(set(sys.modules)-before), any(n.startswith(('keri.cli.common','keri.cli.commands')) "
            "for n in sys.modules))")
    env = dict(os.environ, DYLD_FALLBACK_LIBRARY_PATH="/opt/homebrew/lib")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True, env=env)
    assert out.stdout.strip() == "['keri.cli.services.identifiers'] False"


# ---------------------------------------------------------------------------
# Access declaration (architect W-25/A4)
# ---------------------------------------------------------------------------

def test_read_access_claims_shared_ks_and_db_under_the_supplied_root(scratch):
    build("t")
    root = scratch.lock_root
    access = ids.read_access(sel("t"), root)
    assert access.lock_root == root
    assert {(c.kind, c.mode) for c in access.claims} == {("ks", AccessMode.READ), ("db", AccessMode.READ)}
    assert {c.path for c in access.claims} == {os.path.realpath(p) for p in scratch.store_dirs("t")}
    for op in (ids.time_operation(), ids.version_operation(ids.VersionRequest())):
        assert op.access.claims == ()


def test_missing_store_is_not_found_and_creates_nothing(scratch):
    before = sorted(os.walk(scratch.root))
    for op in (ids.list_operation(ids.ListRequest(keystore=sel("ghost")), lock_root=scratch.lock_root),
               ids.status_operation(ids.StatusRequest(keystore=sel("ghost")), lock_root=scratch.lock_root)):
        failed(execute(op), "KEYSTORE_NOT_FOUND", "missing_resource")
    created = [d for d, _, _ in os.walk(scratch.root) if "ghost" in d]
    assert created == []
    assert not os.path.exists(os.path.join(scratch.primary, "keri", "ks"))
    assert before is not None


# ---------------------------------------------------------------------------
# list (A6 bounds/cursor/projection, A7 current event)
# ---------------------------------------------------------------------------

def _list(scratch, **kw):
    return execute(ids.list_operation(ids.ListRequest(keystore=sel("t"), **kw), lock_root=scratch.lock_root))


def test_list_is_record_key_ordered_and_marks_pending_groups(scratch):
    pres = build("t", aliases=("a1", "a2"), group=True)
    data = ok(_list(scratch))
    items = data["identifiers"]
    assert [i["prefix"] for i in items] == sorted(pres.values())
    by_alias = {i["alias"]: i for i in items}
    assert by_alias["grp"] == {"alias": "grp", "prefix": FAKE_GROUP, "kind": "group", "namespace": "",
                               "accepted": False}
    assert by_alias["a1"]["kind"] == "single" and by_alias["a1"]["accepted"] is True
    assert data["truncated"] is False and data["next_cursor"] is None


def test_list_verbose_is_the_current_accepted_event_not_history(scratch):
    pres = build("t", aliases=("a1",), group=True, rotate=1, interact=1)
    items = {i["alias"]: i for i in ok(_list(scratch, verbose=True))["identifiers"]}
    current = items["a1"]["current_event"]
    assert current["i"] == pres["a1"] and current["s"] == "2" and current["t"] == "ixn"
    assert items["grp"]["current_event"] is None and items["grp"]["accepted"] is False


def test_list_pages_walk_the_whole_inventory_exactly_once(scratch):
    pres = build("t", aliases=("a1", "a2", "a3"), group=True)
    seen, cursor, pages = [], None, 0
    while True:
        data = ok(_list(scratch, limit=2, cursor=cursor))
        pages += 1
        seen += [i["prefix"] for i in data["identifiers"]]
        assert data["truncated"] is (data["next_cursor"] is not None)
        if not data["truncated"]:
            break
        cursor = data["next_cursor"]
    assert seen == sorted(pres.values()) and pages == 2


def test_list_exact_final_page_and_empty_page_are_complete(scratch):
    build("t", aliases=("a1", "a2"))
    data = ok(_list(scratch, limit=2))
    assert len(data["identifiers"]) == 2 and data["truncated"] is False and data["next_cursor"] is None
    first = ok(_list(scratch, limit=1))
    last = ok(_list(scratch, limit=5, cursor=first["next_cursor"]))
    assert len(last["identifiers"]) == 1 and last["next_cursor"] is None


def test_list_cursor_is_opaque_and_survives_a_deleted_row(scratch):
    pres = build("t", aliases=("a1", "a2", "a3"))
    order = sorted(pres.values())
    page = ok(_list(scratch, limit=1))
    token = page["next_cursor"]
    assert order[0] not in token                      # opaque: not the raw prefix
    assert ids.decode_cursor(token) == order[0]
    db = writable_db("t")
    try:
        db.habs.rem(keys=order[0])                    # the cursor's own row disappears between pages
    finally:
        db.close()
    rest = ok(_list(scratch, cursor=token))
    assert [i["prefix"] for i in rest["identifiers"]] == order[1:]


@pytest.mark.parametrize("token", ["bogus", "c1.", "c1.!!!", "c2.eyJ2IjoxLCJhZnRlciI6IkUifQ",
                                   ids.encode_cursor("E")[:-2] + "@@",
                                   "c1." + "eyJ2IjoyLCJhZnRlciI6IkUifQ",           # v=2
                                   "c1." + "eyJ2IjoxLCJhZnRlciI6MX0",             # after not a string
                                   "c1." + "eyJ2IjoxLCJhZnRlciI6IkUiLCJ4IjoxfQ"])  # extra key
def test_list_malformed_cursor_is_invalid_input(scratch, token):
    build("t")
    _, details = failed(_list(scratch, cursor=token), "INVALID_CURSOR", "invalid_input")
    assert details == {"argument": "--cursor"}


def test_list_projection_keeps_identity_and_selects_the_event(scratch):
    build("t", aliases=("a1",), group=True)
    items = ok(_list(scratch, fields=("alias",)))["identifiers"]
    assert all(set(i) == {"alias", "prefix"} for i in items)
    items = ok(_list(scratch, verbose=True, fields=("kind",)))["identifiers"]
    assert all(set(i) == {"prefix", "kind"} for i in items)       # verbose event projected out
    items = ok(_list(scratch, fields=("current_event",)))["identifiers"]
    assert all(set(i) == {"prefix", "current_event"} for i in items)


# ---------------------------------------------------------------------------
# aid / event / version / time
# ---------------------------------------------------------------------------

def test_aid_resolves_the_default_namespace_alias(scratch):
    pres = build("t", aliases=("a1", "a2"))
    op = ids.aid_operation(ids.AidRequest(keystore=sel("t"), alias="a2"), lock_root=scratch.lock_root)
    out = execute(op)
    assert ok(out) == {"alias": "a2", "prefix": pres["a2"], "kind": "single"}
    assert out.observation.aid == pres["a2"]


def test_aid_and_event_missing_alias_is_typed_not_found(scratch):
    build("t")
    for builder, klas in ((ids.aid_operation, ids.AidRequest), (ids.event_operation, ids.EventRequest)):
        out = execute(builder(klas(keystore=sel("t"), alias="nope"), lock_root=scratch.lock_root))
        _, details = failed(out, "ALIAS_NOT_FOUND", "missing_resource")
        assert details == {"argument": "--alias", "resource_type": "alias"}
        assert "nope" not in json.dumps(details)


def test_event_reports_the_current_accepted_event(scratch):
    pres = build("t", aliases=("a1",), rotate=1)
    data = ok(execute(ids.event_operation(ids.EventRequest(keystore=sel("t"), alias="a1"),
                                          lock_root=scratch.lock_root)))
    assert data["prefix"] == pres["a1"] and data["sn"] == 1 and data["snh"] == "1" and data["ilk"] == "rot"
    assert data["version"] == "{}.{}".format(*_vrsn(data["raw"])) and data["event"]["d"] == data["said"]
    assert data["seal"] == {"i": pres["a1"], "s": "1", "d": data["said"]}
    assert json.loads(data["raw"]) == data["event"]


def _vrsn(raw):
    from keri.core.serdering import SerderKERI
    pvrsn = SerderKERI(raw=raw.encode("utf-8")).pvrsn
    return pvrsn.major, pvrsn.minor


def test_event_on_a_pending_group_is_invalid_state(scratch):
    build("t", group=True)
    out = execute(ids.event_operation(ids.EventRequest(keystore=sel("t"), alias="grp"),
                                      lock_root=scratch.lock_root))
    failed(out, "STATE_INVALID", "invalid_state")


def test_version_package_only_and_with_keystore(scratch):
    from keri import __version__
    assert ok(execute(ids.version_operation(ids.VersionRequest()))) == {"library": __version__, "database": None}
    build("t")
    data = ok(execute(ids.version_operation(ids.VersionRequest(keystore=sel("t")), lock_root=scratch.lock_root)))
    assert data == {"library": __version__, "database": __version__}


def test_time_is_iso8601_utc():
    data = ok(execute(ids.time_operation()))
    assert data["time"].endswith("+00:00") and "T" in data["time"]


# ---------------------------------------------------------------------------
# status (A1 selection, history fail-closed)
# ---------------------------------------------------------------------------

def _status(scratch, alias=None, verbose=False):
    return execute(ids.status_operation(ids.StatusRequest(keystore=sel("t"), alias=alias, verbose=verbose),
                                        lock_root=scratch.lock_root))


def test_status_selects_the_only_identifier(scratch):
    pres = build("t", aliases=("only",))
    data = ok(_status(scratch))
    assert data["alias"] == "only" and data["prefix"] == pres["only"] and data["sn"] == 0
    assert len(data["public_keys"]) == 1 and data["witnesses"] == [] and data["delegated"] is False
    assert "history" not in data


def test_status_many_requires_alias_and_none_is_not_found(scratch):
    build("t", aliases=("a1", "a2"))
    _, details = failed(_status(scratch), "ALIAS_REQUIRED", "needs_input")
    assert details["argument"] == "--alias"
    build("empty", aliases=())
    out = execute(ids.status_operation(ids.StatusRequest(keystore=sel("empty")), lock_root=scratch.lock_root))
    failed(out, "NO_IDENTIFIERS", "missing_resource")
    failed(_status(scratch, alias="zz"), "ALIAS_NOT_FOUND", "missing_resource")


def test_status_pending_group_view(scratch):
    pres = build("t", aliases=("a1",), group=True)
    data = ok(_status(scratch, alias="grp"))
    assert data["accepted"] is False and data["sn"] == 0 and data["said"] is None
    assert data["group"] == {"member": pres["a1"], "fully_signed": False}


def test_status_group_with_missing_member_is_unsupported(scratch):
    build("t", aliases=("a1",))
    db = writable_db("t")
    try:
        missing = "E" + "M" * 43
        db.habs.put(keys=FAKE_GROUP, val=HabitatRecord(hid=FAKE_GROUP, name="grp", mid=missing))
        db.names.put(keys=("", "grp"), val=FAKE_GROUP)
    finally:
        db.close()
    failed(_status(scratch, alias="grp"), "UNSUPPORTED_RECORD", "invalid_state")


def test_status_verbose_history_matches_the_first_seen_log(scratch):
    pres = build("t", aliases=("a1",), rotate=2, interact=1)
    data = ok(_status(scratch, alias="a1", verbose=True))
    assert [e["t"] for e in data["history"]] == ["icp", "rot", "rot", "ixn"]
    db = writable_db("t")
    try:
        expected = [json.loads(_body(m)) for m in db.clonePreIter(pre=pres["a1"])]
    finally:
        db.close()
    assert data["history"] == expected


def _body(msg):
    from keri.core.serdering import SerderKERI
    return json.dumps(SerderKERI(raw=bytes(msg)).sad)


def test_status_history_gap_fails_closed(scratch):
    pres = build("t", aliases=("a1",), rotate=1, interact=1)
    db = writable_db("t")
    try:
        rows = list(db.fels.getAllItemIter(keys=pres["a1"], on=0))
        db.fels.rem(keys=pres["a1"], on=rows[1][1])
    finally:
        db.close()
    failed(_status(scratch, alias="a1", verbose=True), "HISTORY_INCOMPLETE", "invalid_state")
    assert ok(_status(scratch, alias="a1"))["sn"] == 2     # non-history view is unaffected


def test_status_history_extra_tail_fails_closed(scratch):
    pres = build("t", aliases=("a1",), interact=1)
    db = writable_db("t")
    try:
        rows = list(db.fels.getAllItemIter(keys=pres["a1"], on=0))
        db.fels.put(keys=pres["a1"], on=len(rows), val=rows[-1][2])   # FN beyond the stored state
    finally:
        db.close()
    failed(_status(scratch, alias="a1", verbose=True), "HISTORY_INCOMPLETE", "invalid_state")


# ---------------------------------------------------------------------------
# Passcode admission (advisor W-23/Q1, architect W-25/A9)
# ---------------------------------------------------------------------------

def _aid(scratch, credential, name="e"):
    cred = ids.Credential(credential) if credential is not None else None
    return execute(ids.aid_operation(ids.AidRequest(keystore=sel(name), alias="a1"), credential=cred,
                                     lock_root=scratch.lock_root))


def test_encrypted_store_admission(scratch):
    pres = build("e", bran=PASSCODE)
    assert ok(_aid(scratch, PASSCODE))["prefix"] == pres["a1"]
    hyphenated = PASSCODE[:4] + "-" + PASSCODE[4:9] + "-" + PASSCODE[9:]
    assert ok(_aid(scratch, hyphenated))["prefix"] == pres["a1"]       # legacy display hyphens
    assert ok(_aid(scratch, PASSCODE + "trailing"))["prefix"] == pres["a1"]  # first 21 characters only
    failed(_aid(scratch, None), "INPUT_REQUIRED", "needs_input")
    failed(_aid(scratch, "X" + PASSCODE[1:]), "KEYSTORE_AUTH_FAILED", "authentication")
    failed(_aid(scratch, "short"), "KEYSTORE_AUTH_FAILED", "authentication")
    failed(_aid(scratch, PASSCODE[:5] + "$" + PASSCODE[6:]), "KEYSTORE_AUTH_FAILED", "authentication")


def test_unencrypted_store_refuses_a_passcode(scratch):
    build("u")
    assert ok(_aid(scratch, None, name="u"))["alias"] == "a1"
    _, details = failed(_aid(scratch, PASSCODE, name="u"), "PASSPHRASE_NOT_APPLICABLE", "invalid_input")
    assert PASSCODE not in json.dumps(details)


def test_undecodable_stored_marker_is_invalid_state(scratch):
    build("e", bran=PASSCODE)
    ks = keeping.Keeper(name="e", temp=False, reopen=True)
    try:
        ks.gbls.pin("aeid", "not-a-key")
    finally:
        ks.close()
    failed(_aid(scratch, PASSCODE), "STATE_INVALID", "invalid_state")


def test_programming_error_is_internal_not_invalid_state(scratch, monkeypatch):
    build("t")

    def broken(habord):
        raise TypeError("defect")
    monkeypatch.setattr(ids, "record_kind", broken)
    out = execute(ids.aid_operation(ids.AidRequest(keystore=sel("t"), alias="a1"), lock_root=scratch.lock_root))
    assert out.failure is not None and out.failure.kind == "internal"


def test_corrupt_habitat_row_is_invalid_state(scratch):
    build("t", aliases=("a1", "a2"))
    db = writable_db("t")
    try:
        key = sorted(k for k, _ in db.habs.getTopItemIter())[0]
        db.setVal(db.habs.sdb, db.habs._tokey(key), b"{not json")
    finally:
        db.close()
    # a corrupt record is neither skipped nor an empty inventory
    out = _list(scratch)
    assert out.failure is not None and out.failure.kind == "invalid_state"


# ---------------------------------------------------------------------------
# Readonly guarantee
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("bran", [None, PASSCODE])
def test_every_operation_leaves_the_store_bytes_unchanged(scratch, bran):
    build("t", bran=bran, aliases=("a1", "a2"), group=True, rotate=1, interact=1)
    before = scratch.snapshot("t")
    cred = ids.Credential(bran) if bran else None
    root = scratch.lock_root
    ops = [
        ids.list_operation(ids.ListRequest(keystore=sel("t"), verbose=True), credential=cred, lock_root=root),
        ids.list_operation(ids.ListRequest(keystore=sel("t"), limit=1), credential=cred, lock_root=root),
        ids.aid_operation(ids.AidRequest(keystore=sel("t"), alias="a1"), credential=cred, lock_root=root),
        ids.event_operation(ids.EventRequest(keystore=sel("t"), alias="a1"), credential=cred, lock_root=root),
        ids.status_operation(ids.StatusRequest(keystore=sel("t"), alias="a1", verbose=True), credential=cred,
                             lock_root=root),
        ids.status_operation(ids.StatusRequest(keystore=sel("t"), alias="grp"), credential=cred, lock_root=root),
        ids.status_operation(ids.StatusRequest(keystore=sel("t")), credential=cred, lock_root=root),
        ids.version_operation(ids.VersionRequest(keystore=sel("t")), credential=cred, lock_root=root),
    ]
    for op in ops:
        outcome = execute(op)
        assert outcome.observation.cleanup in ("complete", "unknown")
    if bran:
        execute(ids.aid_operation(ids.AidRequest(keystore=sel("t"), alias="a1"),
                                  credential=ids.Credential("X" + bran[1:]), lock_root=root))
    assert scratch.snapshot("t") == before



# ---------------------------------------------------------------------------
# Purity, poisoned constructors, refusal without repair, leases (C1, C3, C7, T9)
# ---------------------------------------------------------------------------

def test_operations_write_nothing_to_either_stream(scratch, capfd):
    build("t", aliases=("a1",), group=True)
    capfd.readouterr()
    root = scratch.lock_root
    for op in (ids.status_operation(ids.StatusRequest(keystore=sel("t"), alias="a1", verbose=True), lock_root=root),
               ids.status_operation(ids.StatusRequest(keystore=sel("t"), alias="zz"), lock_root=root),
               ids.list_operation(ids.ListRequest(keystore=sel("t"), verbose=True), lock_root=root),
               ids.list_operation(ids.ListRequest(keystore=sel("ghost")), lock_root=root),
               ids.event_operation(ids.EventRequest(keystore=sel("t"), alias="grp"), lock_root=root),
               ids.time_operation()):
        execute(op)
    assert capfd.readouterr() == ("", "")


def test_reads_run_with_habery_and_network_constructors_poisoned(scratch, monkeypatch):
    pres = build("t", aliases=("a1",), rotate=1)
    from keri.app import indirecting, keeping as _keeping

    def poisoned(*args, **kwargs):
        raise AssertionError("constructed a forbidden object")
    monkeypatch.setattr(habbing.Habery, "__init__", poisoned)
    monkeypatch.setattr(indirecting.MailboxDirector, "__init__", poisoned)
    monkeypatch.setattr(_keeping.Manager, "__init__", poisoned)
    root = scratch.lock_root
    assert ok(execute(ids.status_operation(ids.StatusRequest(keystore=sel("t"), verbose=True),
                                           lock_root=root)))["prefix"] == pres["a1"]
    assert ok(execute(ids.event_operation(ids.EventRequest(keystore=sel("t"), alias="a1"),
                                          lock_root=root)))["sn"] == 1


def test_orphan_record_is_refused_readonly_without_repair(scratch):
    build("t", aliases=("a1",))
    db = writable_db("t")
    try:
        orphan = "E" + "O" * 43            # a single (non-group) record with no key state
        db.habs.put(keys=orphan, val=HabitatRecord(hid=orphan, name="orphan"))
        db.names.put(keys=("", "orphan"), val=orphan)
    finally:
        db.close()
    before = scratch.snapshot("t")
    out = _list(scratch)
    failed(out, "KEYSTORE_UNREADABLE", "invalid_state")
    assert scratch.snapshot("t") == before           # nothing removed, nothing rewritten


def test_a_writer_lease_makes_readers_busy_and_readers_share(scratch):
    from keri.cli.services.locking import Lease
    from keri.cli.services.types import ResourceClaim
    build("t")
    root = scratch.lock_root
    access = ids.read_access(sel("t"), root)
    writer = Lease(root, tuple(ResourceClaim(kind=c.kind, path=c.path, mode=AccessMode.WRITE, identity=c.identity)
                               for c in access.claims))
    reader = Lease(root, access.claims)
    import time as _t
    op = lambda: ids.aid_operation(ids.AidRequest(keystore=sel("t"), alias="a1"), lock_root=root)
    reader.acquire(deadline=_t.monotonic() + 5)
    try:
        ok(runtime.execute(op(), policy=RunPolicy(timeout_s=5.0, lock_timeout_s=0.0)))   # shared with a reader
    finally:
        reader.release()
    writer.acquire(deadline=_t.monotonic() + 5)
    try:
        out = runtime.execute(op(), policy=RunPolicy(timeout_s=5.0, lock_timeout_s=0.0))
        assert out.failure is not None and out.failure.kind == "busy" and out.failure.code == "KEYSTORE_BUSY"
    finally:
        writer.release()


def test_symlinked_head_resolves_to_the_same_lock_identity(scratch, tmp_path, monkeypatch):
    build("t")
    canonical = ids.read_access(sel("t"), scratch.lock_root)
    link = tmp_path / "linked-primary"
    os.symlink(scratch.primary, link)
    for klas in STORE_CLASSES:
        monkeypatch.setattr(klas, "HeadDirPath", str(link))
    aliased = ids.read_access(sel("t"), scratch.lock_root)
    assert [c.identity for c in aliased.claims] == [c.identity for c in canonical.claims]


def test_keri_1_0_events_report_version_1_0(scratch):
    from keri.kering import Vrsn_1_0
    build("v1", aliases=("a1",), version=Vrsn_1_0)
    data = ok(execute(ids.event_operation(ids.EventRequest(keystore=sel("v1"), alias="a1"),
                                          lock_root=scratch.lock_root)))
    assert data["version"] == "1.0" and data["event"]["v"].startswith("KERI10")
    assert data["raw"].encode("utf-8") and json.loads(data["raw"]) == data["event"]


# ---------------------------------------------------------------------------
# Shared CLI helpers for tests/cli/commands/test_{status,list,aid,event,version,time}.py
# ---------------------------------------------------------------------------

@pytest.fixture
def cli(scratch, monkeypatch, capsys):
    """kli.main in-process under scratch heads, non-TTY stdin, no colour."""
    for key in ("KLI_OUTPUT", "DEBUG_KLI", "CLICOLOR_FORCE", "CLICOLOR"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)

    def run(*argv):
        from keri.cli import kli
        capsys.readouterr()
        rc = kli.main(list(argv))
        out, err = capsys.readouterr()
        return rc, out, err
    return run


def envelope(out, path):
    """The single terminal JSON record, validated against the frozen
    envelope schema and, on success, the leaf's declared result schema."""
    from jsonschema import Draft202012Validator
    from keri.cli.common import catalog
    lines = out.splitlines()
    assert len(lines) == 1, out
    rec = json.loads(lines[0])
    catalog.validate_against("urn:keri:kli:envelope:1", rec)
    if rec["ok"]:
        Draft202012Validator(catalog.describe(path)["result_schema"], registry=catalog.registry()).validate(rec["data"])
    return rec


def secret_file(tmp_path, value, name="pc"):
    path = tmp_path / name
    path.write_text(value + "\n")
    os.chmod(path, 0o600)
    return str(path)


# ---------------------------------------------------------------------------
# W-24/D2: the public readonly seam (architect #1608/#1611/#1612/#1625).
# Behaviour-preserving extraction: the W-23 tests above are unchanged.
# ---------------------------------------------------------------------------

def _seam(selector, credential, body):
    """Run ``body(scope)`` once inside a real operation scope under W-23 read claims."""
    from keri.cli.services.types import Operation

    def factory(scope):
        from hio.base import doing

        class Body(doing.Doer):
            def recur(self, tyme):
                try:
                    value = body(scope)
                    outcome = ids._success(value)
                except ids.IdentifierRefusal as refusal:
                    outcome = ids.failure(refusal.code, cleanup=refusal.cleanup, **refusal.details)
                scope.record(outcome)
                return True
        return [Body()]

    from keri.app.keeping import Keeper
    from keri.cli.common.runtime import installation_lock_root
    op = Operation(request=ids.TimeRequest(), access=ids.read_access(selector, installation_lock_root(Keeper)),
                   factory=factory, finish=lambda scope: None)
    return execute(op)


def test_seam_open_returns_borrowed_readonly_handles(scratch):
    pres = build("e", bran=PASSCODE, aliases=("a1", "a2"))
    before = scratch.snapshot("e")

    def body(scope):
        view = ids.open_readonly_keystore(scope, sel("e"), ids.Credential(PASSCODE))
        assert view.ks.readonly and view.db.readonly
        assert "<borrowed>" in repr(view) and PASSCODE not in repr(view)
        with pytest.raises(TypeError):
            import pickle
            pickle.dumps(view)
        habord = ids.select_habitat(view.db, "a2")
        kever = ids.current_kever(view.db, habord.hid)
        assert ids.current_kever(view.db, "E" + "A" * 43) is None
        return {"pre": habord.hid, "sn": kever.sn}

    assert ok(_seam(sel("e"), None, body)) == {"pre": pres["a2"], "sn": 0}
    assert scratch.snapshot("e") == before


@pytest.mark.parametrize("name,bran,credential,code", [
    ("absent", None, None, "KEYSTORE_NOT_FOUND"),
    ("e", PASSCODE, None, "INPUT_REQUIRED"),
    ("e", PASSCODE, "X" + PASSCODE[1:], "KEYSTORE_AUTH_FAILED"),
    ("u", None, PASSCODE, "PASSPHRASE_NOT_APPLICABLE"),
])
def test_seam_refusals_equal_the_w23_opener(scratch, name, bran, credential, code):
    if name != "absent":
        build(name, bran=bran)
    cred = ids.Credential(credential) if credential else None
    seen = {}

    def body(scope):
        try:
            ids.open_readonly_keystore(scope, sel(name), cred)
        except ids.IdentifierRefusal as refusal:
            seen["seam"] = (refusal.code, refusal.kind)
            raise
    _seam(sel(name), cred, body)

    def legacy(scope):
        try:
            ids._open_keystore(scope, sel(name), cred)
        except ids._Refused as refusal:
            seen["w23"] = (refusal.code, refusal.kind)
            raise
    _seam(sel(name), cred, legacy)
    assert seen["seam"] == seen["w23"] == (code, ids.FAILURE_KINDS[code])


def test_seam_selection_and_damaged_state_refuse(scratch):
    build("m", aliases=("a1", "a2"))
    for alias, code in ((None, "ALIAS_REQUIRED"), ("zz", "ALIAS_NOT_FOUND")):
        out = _seam(sel("m"), None,
                    lambda scope, alias=alias: ids.select_habitat(ids.open_readonly_keystore(scope, sel("m"), None).db,
                                                                   alias))
        failed(out, code, ids.FAILURE_KINDS[code])


def test_seam_decrypter_matches_the_keystore_secret(scratch):
    pres = build("e", bran=PASSCODE)
    build("u")

    def encrypted(scope):
        view = ids.open_readonly_keystore(scope, sel("e"), ids.Credential(PASSCODE))
        decrypter = ids.keystore_decrypter(view.ks, ids.Credential(PASSCODE))
        kever = ids.current_kever(view.db, pres["a1"])
        signer = view.ks.pris.get(kever.verfers[0].qb64, decrypter=decrypter)
        return {"match": signer.verfer.qb64 == kever.verfers[0].qb64}

    def unencrypted(scope):
        view = ids.open_readonly_keystore(scope, sel("u"), None)
        return {"none": ids.keystore_decrypter(view.ks, None) is None}

    assert ok(_seam(sel("e"), None, encrypted)) == {"match": True}
    assert ok(_seam(sel("u"), None, unencrypted)) == {"none": True}


def test_seam_names_are_public_and_w23_aliases_are_kept():
    assert ids._Refused is ids.IdentifierRefusal
    for name in ("open_readonly_keystore", "current_kever", "select_habitat", "keystore_decrypter",
                 "IdentifierRefusal", "ReadonlyKeystore", "verify_passcode", "read_access"):
        assert not name.startswith("_") and hasattr(ids, name)
