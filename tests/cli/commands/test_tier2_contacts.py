# -*- encoding: utf-8 -*-
"""
W-46 / P3-T2-ops Part B: CLI tests for the six local ``kli contacts``
leaves through kli.main (in process, non-TTY stdin, every store under
scratch). Network add and query stay legacy (D-CONTACTS-NET-ADD/QUERY).
"""
import builtins
import importlib
import json
import os

import pytest

from tests.cli.services.test_contacts import BOB, JOE, NAME, SAL, make, standard, stored, tamper
from tests.cli.services.test_identifiers_read import cli, envelope, scratch, secret_file   # noqa: F401

GET = ("contacts", "get")
LIST = ("contacts", "list")
FIND = ("contacts", "find")
DELETE = ("contacts", "delete")
RENAME = ("contacts", "rename")
REPLACE = ("contacts", "replace")
ALL = (GET, LIST, FIND, DELETE, RENAME, REPLACE)
LEGACY = ("add", "query")      # split out of W-46 (#2613): untouched legacy, no sidecar
K = ("--name", NAME)


@pytest.fixture
def no_input(monkeypatch):
    import getpass

    def poisoned(*a, **k):
        raise AssertionError("unguarded input")
    monkeypatch.setattr(builtins, "input", poisoned)
    monkeypatch.setattr(getpass, "getpass", poisoned)


def code(out, path):
    return envelope(out, path)["error"]["code"]


# ---------------------------------------------------------------------------
# get / list / find (typed readonly)
# ---------------------------------------------------------------------------

def test_get_json_by_aid_and_exact_alias(cli, no_input):
    standard(challenge=True, wellknown=True)
    rc, out, err = cli("--output", "json", *GET, *K, "--aid", JOE)
    contact = envelope(out, GET)["data"]["contact"]
    assert rc == 0 and err == "" and contact["id"] == JOE and contact["alias"] == "joe"
    assert sorted(contact["challenges"][0]["words"]) == ["able", "baker"] and len(contact["wellKnowns"]) == 1
    rc, out, _ = cli("--output", "json", *GET, *K, "--alias", "bob")
    assert rc == 0 and envelope(out, GET)["data"]["contact"]["id"] == BOB


def test_get_human_keeps_the_legacy_json_layout(cli):
    standard()
    rc, out, _ = cli(*GET, *K, "--alias", "sally")
    assert rc == 0 and json.loads(out) == {"alias": "sally", "id": SAL, "challenges": [], "wellKnowns": []}
    assert out.startswith("{\n  ")


@pytest.mark.parametrize("argv,rc_,code_", [
    ((), 2, "MISSING_ARGUMENT"),                                  # legacy printed a hint and exited 0
    (("--aid", JOE, "--alias", "joe"), 2, "INVALID_ARGUMENT"),
    (("--alias", "Joe"), 3, "CONTACT_NOT_FOUND"),                 # exact and case-sensitive
    (("--alias", "jo"), 3, "CONTACT_NOT_FOUND"),
    (("--aid", "E" + "Q" * 43), 3, "CONTACT_NOT_FOUND"),
])
def test_get_selection_errors(cli, argv, rc_, code_):
    standard()
    rc, out, _ = cli("--output", "json", *GET, *K, *argv)
    assert rc == rc_ and code(out, GET) == code_


def test_get_ambiguous_alias_and_tampered_record(cli):
    make(contacts={JOE: dict(alias="twin"), BOB: dict(alias="twin")})
    rc, out, _ = cli("--output", "json", *GET, *K, "--alias", "twin")
    assert rc == 2 and code(out, GET) == "CONTACT_ALIAS_AMBIGUOUS"
    tamper(JOE, nick="forged")
    rc, out, err = cli("--output", "json", *GET, *K, "--aid", JOE)
    assert rc == 9 and code(out, GET) == "CONTACT_INVALID" and "forged" not in out + err


def test_get_unreadable_challenge_is_an_explicit_failure(cli):
    from tests.cli.services.test_contacts import MISSING
    standard(damaged_exn="corrupt")
    rc, out, err = cli("--output", "json", *GET, *K, "--aid", JOE)
    rec = envelope(out, GET)
    assert rc != 0 and rec["error"]["code"] == "CHALLENGE_UNREADABLE"
    assert MISSING in json.dumps(rec) and "KERI10JSON0000" not in out + err


def test_missing_keystore_is_not_found_never_silent(cli):
    for path, argv in ((GET, ("--aid", JOE)), (LIST, ()), (FIND, ("--value", "x"))):
        rc, out, err = cli(*path, "--name", "absent", *argv)
        assert rc == 3 and out == "" and "[KEYSTORE_NOT_FOUND]" in err


def test_list_json_and_human(cli, no_input):
    standard()
    tamper(BOB, first="Robert")
    rc, out, _ = cli("--output", "json", *LIST, *K)
    rec = envelope(out, LIST)
    by_id = {c["id"]: c for c in rec["data"]["contacts"]}
    assert rc == 0 and by_id[BOB] == {"id": BOB, "verified": False} and by_id[JOE]["verified"] is True
    assert "Robert" not in out and [w["code"] for w in rec["warnings"]] == ["CONTACT_UNVERIFIED"]
    rc, out, err = cli(*LIST, *K)
    assert rc == 0 and "CONTACT_UNVERIFIED" in err and "Robert" not in out
    assert '"verified": true' not in out and '"verified": false' in out and '"alias": "joe"' in out


def test_list_empty_is_success(cli):
    make()
    rc, out, _ = cli("--output", "json", *LIST, *K)
    assert rc == 0 and envelope(out, LIST)["data"] == {"contacts": []}
    assert cli(*LIST, *K)[:2] == (0, "")


def test_find_regex_field_and_not_found_line(cli):
    standard()
    rc, out, _ = cli("--output", "json", *FIND, *K, "--value", "^J")       # case-insensitive, as before
    assert rc == 0 and [c["id"] for c in envelope(out, FIND)["data"]["contacts"]] == [JOE]
    rc, out, _ = cli(*FIND, *K, "--field", "first", "--value", "b")
    assert rc == 0 and [c["id"] for c in json.loads(out)] == [BOB]
    rc, out, _ = cli(*FIND, *K, "--value", "zzz")
    assert rc == 0 and out == "No contacts found matching alias='zzz'\n"
    rc, out, _ = cli("--output", "json", *FIND, *K, "--value", "(")
    assert rc == 2 and code(out, FIND) == "PATTERN_INVALID"


def test_find_decides_on_the_signed_value(cli):
    standard()
    tamper(JOE, alias="mallory")                     # index still says joe; the record no longer verifies
    rc, out, _ = cli("--output", "json", *FIND, *K, "--value", "joe")
    assert rc == 0 and envelope(out, FIND)["data"]["contacts"] == [{"id": JOE, "verified": False}]


def test_reads_are_readonly(cli, scratch):
    standard(challenge=True)
    before = scratch.snapshot(NAME)
    for path, argv in ((GET, ("--aid", JOE)), (LIST, ()), (FIND, ("--value", "o"))):
        assert cli("--output", "json", *path, *K, *argv)[0] == 0
    assert scratch.snapshot(NAME) == before


def test_encrypted_keystore_takes_the_passcode_from_a_file(cli, tmp_path):
    from keri.app import habbing
    from keri.app.organizing import Organizer
    bran = "0123456789abcdefghijk"
    hby = habbing.Habery(name="enc", temp=False, bran=bran, free=True)
    hby.makeHab(name="a")
    Organizer(hby=hby).update(JOE, dict(alias="joe"))
    hby.close()
    rc, out, _ = cli("--output", "json", *GET, "--name", "enc", "--aid", JOE)
    assert rc == 8 and code(out, GET) == "INPUT_REQUIRED"
    rc, out, err = cli("--output", "json", *GET, "--name", "enc", "--aid", JOE,
                       "--passcode-file", secret_file(tmp_path, bran))
    assert rc == 0 and envelope(out, GET)["data"]["contact"]["alias"] == "joe" and bran not in out + err


def test_keystore_environment_selects_the_keystore(cli, monkeypatch):
    standard()
    monkeypatch.setenv("KLI_KEYSTORE_NAME", NAME)
    rc, out, _ = cli("--output", "json", *GET, "--aid", JOE)
    assert rc == 0 and envelope(out, GET)["data"]["contact"]["id"] == JOE


# ---------------------------------------------------------------------------
# delete
# ---------------------------------------------------------------------------

def test_delete_machine_needs_approval_then_yes_deletes(cli, no_input):
    standard(image=True)
    rc, out, _ = cli("--output", "json", *DELETE, *K, "--aid", JOE)
    assert rc == 8 and code(out, DELETE) == "CONFIRMATION_REQUIRED" and stored(JOE)[0] is not None
    rc, out, _ = cli("--output", "json", *DELETE, *K, "--alias", "joe", "--yes")
    rec = envelope(out, DELETE)
    assert rc == 0 and rec["data"] == {"action": "delete", "aid": JOE, "alias": "joe", "images": "kept"}
    assert [w["code"] for w in rec["warnings"]] == ["CONTACT_IMAGE_KEPT"]
    assert stored(JOE) == (None, None, {}) and stored(BOB)[0] is not None


def test_delete_preview_token_and_stale(cli, scratch, no_input):
    standard()
    before = scratch.snapshot(NAME)
    rc, out, _ = cli("--output", "json", *DELETE, *K, "--aid", BOB, "--dry-run")
    preview = envelope(out, DELETE)["data"]
    assert rc == 10 and scratch.snapshot(NAME) == before and "Bob" not in out
    rc, out, _ = cli(*DELETE, *K, "--aid", BOB, "--dry-run")
    assert rc == 10 and preview["confirm_token"] in out
    tamper(BOB)                                                 # unchanged content: still verifies
    from keri.app.habbing import Habery
    hby = Habery(name=NAME, temp=False, free=True)
    try:
        from keri.app.organizing import Organizer
        Organizer(hby=hby).update(BOB, dict(first="Robert"))     # a signed change after the preview
    finally:
        hby.close()
    rc, out, _ = cli("--output", "json", *DELETE, *K, "--aid", BOB, "--confirm-token", preview["confirm_token"])
    assert rc == 5 and code(out, DELETE) == "STALE_CONFIRMATION" and stored(BOB)[0] is not None
    rc, out, _ = cli("--output", "json", *DELETE, *K, "--aid", BOB, "--dry-run")
    token = envelope(out, DELETE)["data"]["confirm_token"]
    rc, out, _ = cli(*DELETE, *K, "--aid", BOB, "--confirm-token", token)
    assert rc == 0 and out == f"Deleted contact 'bob' ({BOB})\n" and stored(BOB)[0] is None


@pytest.mark.parametrize("answer,rc_", [("y", 0), ("n", 8)])
def test_delete_human_terminal_question(cli, monkeypatch, no_input, answer, rc_):
    from keri.cli.common import existing
    standard()
    asked = []

    def choose(*, prompt, options, budget):
        asked.append(prompt)
        return answer
    monkeypatch.setattr(existing, "prompt_choice", choose)
    rc, out, err = cli(*DELETE, *K, "--alias", "sally")
    assert rc == rc_ and asked == [f"Delete contact 'sally' ({SAL})? [y/N]: "]
    assert (stored(SAL)[0] is None) == (rc_ == 0)
    if rc_ == 0:
        assert out == f"Deleted contact 'sally' ({SAL})\n"
    else:
        assert "CONFIRMATION_DECLINED" in err


def test_delete_question_does_not_depend_on_readable_challenges(cli, monkeypatch, no_input):
    from keri.cli.common import existing
    standard(damaged_exn="missing")
    asked = []
    monkeypatch.setattr(existing, "prompt_choice",
                        lambda *, prompt, options, budget: asked.append(prompt) or "y")
    rc, out, _ = cli(*DELETE, *K, "--aid", JOE)
    assert rc == 0 and asked == [f"Delete contact '{JOE}' ({JOE})? [y/N]: "] and stored(JOE)[0] is None


def test_delete_without_a_terminal_needs_confirmation(cli, no_input):
    standard()
    assert cli(*DELETE, *K, "--aid", JOE)[0] == 8
    assert cli("--non-interactive", *DELETE, *K, "--aid", JOE)[0] == 8
    assert stored(JOE)[0] is not None
    rc, out, _ = cli(*DELETE, *K, "--aid", JOE, "-y")                 # the legacy short flag still approves
    assert rc == 0 and stored(JOE)[0] is None


def test_delete_tampered_contact_is_refused_and_kept(cli, no_input):
    standard()
    tamper(JOE, nick="j")
    raw = stored(JOE)
    rc, out, _ = cli("--output", "json", *DELETE, *K, "--aid", JOE, "--yes")
    assert rc == 9 and code(out, DELETE) == "CONTACT_INVALID" and stored(JOE) == raw


@pytest.mark.parametrize("argv", [("--aid", JOE, "--yes", "--dry-run"), ("--aid", JOE, "--yes", "--confirm-token", "t"),
                                  ("--yes",)])
def test_delete_control_usage_errors(cli, argv):
    standard()
    rc, out, _ = cli("--output", "json", *DELETE, *K, *argv)
    assert rc == 2 and stored(JOE)[0] is not None


# ---------------------------------------------------------------------------
# rename / replace
# ---------------------------------------------------------------------------

def test_rename_human_immediate_and_keeps_fields(cli, no_input):
    standard()
    rc, out, _ = cli(*RENAME, *K, "--old-alias", "joe", "--alias", "joseph")
    assert rc == 0 and out == f"Renamed contact {JOE} from 'joe' to 'joseph'\n"
    assert json.loads(stored(JOE)[0]) == {"alias": "joseph", "first": "Joe", "id": JOE} or \
        json.loads(stored(JOE)[0])["first"] == "Joe"


def test_rename_machine_approval_preview_and_tamper(cli, scratch, no_input):
    standard()
    rc, out, _ = cli("--output", "json", *RENAME, *K, "--aid", BOB, "--alias", "rob")
    assert rc == 8 and code(out, RENAME) == "CONFIRMATION_REQUIRED"
    before = scratch.snapshot(NAME)
    rc, out, _ = cli("--output", "json", *RENAME, *K, "--aid", BOB, "--alias", "rob", "--dry-run")
    token = envelope(out, RENAME)["data"]["confirm_token"]
    assert rc == 10 and scratch.snapshot(NAME) == before
    rc, out, _ = cli("--output", "json", *RENAME, *K, "--aid", BOB, "--alias", "rob", "--confirm-token", token)
    assert rc == 0 and envelope(out, RENAME)["data"] == {"action": "rename", "aid": BOB, "old_alias": "bob",
                                                          "alias": "rob"}
    tamper(SAL, nick="s")
    rc, out, _ = cli("--output", "json", *RENAME, *K, "--aid", SAL, "--alias", "x", "--yes")
    assert rc == 9 and code(out, RENAME) == "CONTACT_INVALID"


def test_rename_requires_the_new_alias(cli):
    standard()
    rc, out, _ = cli("--output", "json", *RENAME, *K, "--aid", JOE)
    assert rc == 2


def test_replace_drops_fields_and_prints_nothing(cli, no_input):
    me, friend = standard()
    rc, out, _ = cli(*REPLACE, *K, "--prefix", friend, "--alias", "pal")      # absent record: created
    assert rc == 0 and out == "" and json.loads(stored(friend)[0])["alias"] == "pal"
    rc, out, _ = cli(*REPLACE, *K, "--prefix", friend, "--alias", "buddy")
    assert rc == 0 and stored(friend)[2] == {"alias": "buddy"}
    rc, out, _ = cli("--output", "json", *REPLACE, *K, "--prefix", "E" + "Q" * 43, "--alias", "x", "--yes")
    assert rc == 3 and code(out, REPLACE) == "AID_NOT_FOUND"


def test_replace_merge_contrast(cli, no_input):
    from keri.app.habbing import Habery
    from keri.app.organizing import Organizer
    me, friend = make()
    hby = Habery(name=NAME, temp=False, free=True)
    try:
        Organizer(hby=hby).update(friend, dict(alias="f", first="Fred", last="F"))
    finally:
        hby.close()
    assert cli(*RENAME, *K, "--aid", friend, "--alias", "g")[0] == 0
    fields = lambda: {k: v for k, v in stored(friend)[2].items() if k != "id"}
    assert fields() == {"alias": "g", "first": "Fred", "last": "F"}                 # rename merges
    assert cli(*REPLACE, *K, "--prefix", friend, "--alias", "h")[0] == 0
    assert fields() == {"alias": "h"}                                               # replace replaces


# ---------------------------------------------------------------------------
# parsers, sidecars and legacy entries
# ---------------------------------------------------------------------------

def test_add_and_query_stay_legacy_without_sidecars():
    from keri.cli.common import catalog
    for leaf in LEGACY:
        assert catalog.describe(("contacts", leaf))["status"] == "legacy"
        assert not os.path.exists(os.path.join(os.path.dirname(catalog.__file__), "..", "commands", "contacts",
                                               f"{leaf}.spec.json"))


def test_sidecars_match_the_legacy_parsers():
    from keri.cli.common import catalog
    for path in ALL:
        mod = importlib.import_module("keri.cli.commands." + ".".join(path))
        flags = {opt for a in mod.parser._actions for opt in a.option_strings if opt not in ("-h", "--help")}
        declared = {f for p in catalog.describe(path)["parameters"] for f in p["flags"]}
        assert declared == flags, path
        assert catalog.describe(path)["status"] == "upgraded"


def test_parsers_use_the_shared_keystore_options():
    for path in ALL:
        mod = importlib.import_module("keri.cli.commands." + ".".join(path))
        opts = {opt: a.dest for a in mod.parser._actions for opt in a.option_strings}
        assert {k: opts[k] for k in ("--name", "-n", "--base", "-b", "--passcode", "-p")} == {
            "--name": "name", "-n": "name", "--base": "base", "-b": "base", "--passcode": "bran", "-p": "bran"}


def test_no_input_calls_remain():
    import inspect
    for path in ALL:
        mod = importlib.import_module("keri.cli.commands." + ".".join(path))
        assert "input(" not in inspect.getsource(mod)


def _drive(doers):
    from hio.base import doing
    doing.Doist(limit=10.0, tock=0.03125, real=False).do(doers=doers)


def test_legacy_entries_use_the_typed_paths_without_prompting(scratch, capsys, no_input):
    from keri.cli.common import errors
    standard()
    mods = {leaf: importlib.import_module(f"keri.cli.commands.contacts.{leaf}")
            for leaf in ("get", "list", "find", "delete", "rename", "replace")}
    parse = lambda leaf, *argv: mods[leaf].parser.parse_args(["--name", NAME, *argv])
    _drive(mods["get"].handler(parse("get", "--aid", JOE)))
    assert json.loads(capsys.readouterr().out)["alias"] == "joe"
    _drive(mods["list"].handler(parse("list")))
    assert capsys.readouterr().out.count('"id"') == 3
    _drive(mods["find"].handler(parse("find", "--value", "sal")))
    assert [c["id"] for c in json.loads(capsys.readouterr().out)] == [SAL]
    with pytest.raises(errors.KliError) as info:
        _drive(mods["delete"].handler(parse("delete", "--aid", JOE)))
    assert info.value.code == "CONFIRMATION_REQUIRED" and stored(JOE)[0] is not None
    _drive(mods["rename"].handler(parse("rename", "--aid", JOE, "--alias", "jo")))
    _drive(mods["delete"].handler(parse("delete", "--aid", BOB, "--yes")))
    out = capsys.readouterr().out
    assert out == f"Renamed contact {JOE} from 'joe' to 'jo'\nDeleted contact 'bob' ({BOB})\n"
    assert stored(BOB)[0] is None and json.loads(stored(JOE)[0])["alias"] == "jo"


