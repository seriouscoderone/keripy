# -*- encoding: utf-8 -*-
"""
W-42 / P3-T2-ops: CLI tests for ``kli notifications list|mark|rem`` through
kli.main (in process, non-TTY stdin, every store under scratch).
"""
import builtins
import os

import pytest

from keri.app import notifying
from tests.cli.services.test_identifiers_read import cli, envelope, scratch   # noqa: F401
from tests.cli.services.test_operations import NAME, make, noter, rids, tamper

LIST = ("notifications", "list")
MARK = ("notifications", "mark")
REM = ("notifications", "rem")
K = ("--name", NAME)
NAMESPACE = "NOTIFICATION_NAMESPACE_CHANGED"


@pytest.fixture
def no_input(monkeypatch):
    import getpass

    def poisoned(*a, **k):
        raise AssertionError("unguarded input")
    monkeypatch.setattr(builtins, "input", poisoned)
    monkeypatch.setattr(getpass, "getpass", poisoned)


def read_flags(name=NAME, base=""):
    n = noter(name, base)
    try:
        return {note.rid: note.read for note, _ in n.getNotes(start=0, end=-1)}
    finally:
        n.close()


# ---------------------------------------------------------------------------
# list
# ---------------------------------------------------------------------------

def test_list_json_returns_every_verified_notice(cli, no_input):
    make(notices=30)
    rc, out, err = cli("--output", "json", *LIST, *K)
    rec = envelope(out, LIST)
    assert rc == 0 and err == "" and len(rec["data"]["notices"]) == 30 and rec["data"]["unverified"] == []
    assert rec["warnings"] == []


def test_list_human_keeps_the_legacy_layout(cli):
    make(notices=2)
    rc, out, _ = cli(*LIST, *K)
    lines = out.splitlines()
    assert rc == 0 and len(lines) == 2 and "Waiting for notifications" not in out
    dt, rid = lines[0].split(") ")[0].strip("(").replace("'", "").split(", ")
    assert lines[0] == f"('{dt}', '{rid}') /w42/0" and rid in rids()
    rc, out, _ = cli(*LIST, *K, "--verbose")
    first = out.split("\n", 1)
    assert first[0] == f"('{dt}', '{rid}')"
    assert '"i": "' + rid + '"' in out and '"a": {' in out and '"r": false' in out


def test_list_empty_store_is_an_immediate_success(cli, scratch):
    make()
    rc, out, _ = cli("--output", "json", "--timeout", "2", *LIST, *K)
    rec = envelope(out, LIST)
    assert rc == 0 and rec["data"] == {"notices": [], "unverified": [], "store": "absent"}
    rc, out, _ = cli(*LIST, *K)
    assert rc == 0 and out == ""
    assert not os.path.exists(os.path.join(scratch.primary, "keri", "not"))


def test_based_list_reports_the_namespace_change_before_reading(cli, monkeypatch, capsys):
    import sys
    make(base="b", notices=1)
    seen = []
    real_open = notifying.Noter.reopen

    def watching(self, *a, **k):          # the warning is already on stderr when the notice store opens
        seen.append(NAMESPACE in capsys.readouterr().err)
        return real_open(self, *a, **k)
    monkeypatch.setattr(notifying.Noter, "reopen", watching)
    rc, out, err = cli(*LIST, *K, "--base", "b")
    assert rc == 0 and seen == [True]
    monkeypatch.setattr(notifying.Noter, "reopen", real_open)
    rc, out, err = cli(*LIST, *K, "--base", "b")
    assert rc == 0 and err.startswith(f"{NAMESPACE}: Notification storage now follows --base.")
    assert err.count(NAMESPACE) == 1                                   # reported once, not duplicated
    rc, out, _ = cli("--output", "json", *LIST, *K, "--base", "b")
    assert [w["code"] for w in envelope(out, LIST)["warnings"]] == [NAMESPACE]
    make(notices=1)
    rc, out, err = cli(*LIST, *K)
    assert rc == 0 and NAMESPACE not in err


def test_alias_is_accepted_with_a_fixed_warning_and_selects_nothing(cli):
    make(notices=3)
    rc, out, _ = cli("--output", "json", *LIST, *K, "--alias", "a1")
    rec = envelope(out, LIST)
    assert [w["code"] for w in rec["warnings"]] == ["OPTION_UNUSED"] and len(rec["data"]["notices"]) == 3


def test_list_reports_a_tampered_notice_by_record_id(cli):
    make(notices=3)
    bad = rids()[0]
    tamper(bad)
    rc, out, _ = cli("--output", "json", *LIST, *K, "--verbose")
    rec = envelope(out, LIST)
    assert rc == 0 and rec["data"]["unverified"] == [bad] and "forged" not in out
    assert [w["code"] for w in rec["warnings"]] == ["NOTICE_UNVERIFIED"]


def test_list_is_readonly(cli, scratch):
    make(notices=2)
    before = scratch.snapshot(NAME), read_flags()
    assert cli("--output", "json", *LIST, *K)[0] == 0
    assert (scratch.snapshot(NAME), read_flags()) == before


# ---------------------------------------------------------------------------
# rem
# ---------------------------------------------------------------------------

def test_rem_rid_in_human_mode_removes_immediately(cli, no_input):
    make(notices=2)
    rid = rids()[0]
    rc, out, _ = cli(*REM, *K, "--rid", rid)
    assert rc == 0 and out == f"removing {rid}\n" and rid not in rids() and len(rids()) == 1


def test_rem_machine_needs_approval_before_any_effect(cli, no_input):
    make(notices=2)
    for sel in (("--all",), ("--rid", rids()[0])):
        rc, out, _ = cli("--output", "json", *REM, *K, *sel)
        assert rc == 8 and envelope(out, REM)["error"]["code"] == "CONFIRMATION_REQUIRED"
    assert len(rids()) == 2


def test_rem_all_preview_token_and_stale(cli, no_input):
    make(notices=26)
    rc, out, _ = cli("--output", "json", *REM, *K, "--all", "--dry-run")
    rec = envelope(out, REM)
    assert rc == 10 and rec["data"]["plan"]["parameters"]["count"] == 26 and len(rids()) == 26
    token = rec["data"]["confirm_token"]
    gone = rids()[0]
    n = noter()
    try:
        n.rem(gone)
    finally:
        n.close()
    rc, out, _ = cli("--output", "json", *REM, *K, "--all", "--confirm-token", token)
    assert rc == 5 and envelope(out, REM)["error"]["code"] == "STALE_CONFIRMATION" and len(rids()) == 25
    rc, out, _ = cli("--output", "json", *REM, *K, "--all", "--dry-run")
    rc, out, _ = cli("--output", "json", *REM, *K, "--all", "--confirm-token",
                     envelope(out, REM)["data"]["confirm_token"])
    assert rc == 0 and envelope(out, REM)["data"]["count"] == 25 and rids() == []


@pytest.mark.parametrize("answer,code", [("y", 0), ("n", 8)])
def test_rem_all_human_terminal_question(cli, monkeypatch, no_input, answer, code):
    from keri.cli.common import existing
    make(notices=3)
    monkeypatch.setattr(existing, "prompt_choice", lambda *, prompt, options, budget: answer)
    rc, out, err = cli(*REM, *K, "--all")
    assert rc == code and "This command will remove all notifications" in out
    assert (rids() == []) == (code == 0)
    if code == 0:
        assert out.count("removing ") == 3
    else:
        assert "CONFIRMATION_DECLINED" in err and len(rids()) == 3


def test_rem_all_without_a_terminal_needs_confirmation(cli, no_input):
    make(notices=2)
    rc, _, _ = cli(*REM, *K, "--all")
    assert rc == 8 and len(rids()) == 2
    rc, _, _ = cli("--non-interactive", *REM, *K, "--all")
    assert rc == 8 and len(rids()) == 2


def test_rem_tampered_notice_is_verification_failure_and_kept(cli, no_input):
    make(notices=2)
    bad = rids()[1]
    raw = tamper(bad)
    rc, out, _ = cli("--output", "json", *REM, *K, "--rid", bad, "--yes")
    rec = envelope(out, REM)
    assert rc == 9 and rec["error"]["code"] == "NOTICE_INVALID" and bad in rids()
    n = noter()
    try:
        assert n.get(bad)[0].raw == raw
    finally:
        n.close()


@pytest.mark.parametrize("argv,code", [((), "MISSING_ARGUMENT"), (("--rid", "x", "--all"), "INVALID_ARGUMENT"),
                                       (("--all", "--yes", "--dry-run"), "INVALID_ARGUMENT"),
                                       (("--all", "--confirm-token", ""), None)])
def test_rem_selection_and_control_usage_errors(cli, argv, code):
    make(notices=1)
    rc, out, _ = cli("--output", "json", *REM, *K, *argv)
    rec = envelope(out, REM)
    assert rc == 2 and (code is None or rec["error"]["code"] == code) and len(rids()) == 1


def test_rem_missing_rid_is_not_found(cli):
    make(notices=1)
    rc, out, _ = cli("--output", "json", *REM, *K, "--rid", "0A" + "z" * 22, "--yes")
    assert rc == 3 and envelope(out, REM)["error"]["code"] == "NOTICE_NOT_FOUND"


def test_based_rem_warns_before_access(cli):
    make(base="b", notices=1)
    rid = rids(base="b")[0]
    rc, out, err = cli(*REM, *K, "--base", "b", "--rid", rid)
    assert rc == 0 and err.startswith(NAMESPACE) and err.count(NAMESPACE) == 1 and out == f"removing {rid}\n"
    make(name="w42m", base="b", notices=1)
    rc, out, _ = cli("--output", "json", *MARK, "--name", "w42m", "--base", "b", "--all", "--yes")
    assert rc == 0 and [w["code"] for w in envelope(out, MARK)["warnings"]] == [NAMESPACE]


# ---------------------------------------------------------------------------
# mark
# ---------------------------------------------------------------------------

def test_mark_rid_human_and_all_json(cli, no_input):
    make(notices=27)
    first = rids()[0]
    rc, out, _ = cli(*MARK, *K, "--rid", first)
    assert rc == 0 and out == f"marking {first} as read\n" and read_flags()[first] is True
    rc, out, _ = cli("--output", "json", *MARK, *K, "--all", "--yes")
    rec = envelope(out, MARK)
    assert rc == 0 and rec["data"]["count"] == 26 and rec["data"]["already_read"] == [first]
    assert all(read_flags().values())
    rc, out, _ = cli("--output", "json", *MARK, *K, "--rid", first, "--yes")
    assert rc == 0 and envelope(out, MARK)["data"] == {"action": "mark", "marked": [], "already_read": [first],
                                                     "count": 0}


def test_mark_preview_is_readonly(cli, scratch, no_input):
    make(notices=2)
    before = scratch.snapshot(NAME), read_flags()
    rc, out, _ = cli("--output", "json", *MARK, *K, "--all", "--dry-run")
    assert rc == 10 and envelope(out, MARK)["data"]["plan"]["parameters"]["action"] == "mark"
    assert (scratch.snapshot(NAME), read_flags()) == before


def test_mark_tampered_notice_is_refused(cli, no_input):
    make(notices=2)
    tamper(rids()[0], foreign=True)
    rc, out, _ = cli("--output", "json", *MARK, *K, "--all", "--yes")
    assert rc == 9 and envelope(out, MARK)["error"]["code"] == "NOTICE_INVALID"
    assert not any(read_flags().values())


# ---------------------------------------------------------------------------
# legacy entries and catalog agreement
# ---------------------------------------------------------------------------

def _drive(doers):
    from hio.base import doing
    doing.Doist(limit=10.0, tock=0.03125, real=False).do(doers=doers)


def test_legacy_doers_use_the_typed_paths_without_prompting(scratch, capsys, no_input):
    import importlib
    from keri.cli.common import errors
    make(notices=3)
    lst = importlib.import_module("keri.cli.commands.notifications.list")
    rem = importlib.import_module("keri.cli.commands.notifications.rem")
    mark = importlib.import_module("keri.cli.commands.notifications.mark")
    _drive(lst.handler(lst.parser.parse_args(["--name", NAME])))
    assert capsys.readouterr().out.count("/w42/") == 3
    with pytest.raises(errors.KliError) as info:
        _drive(rem.handler(rem.parser.parse_args(["--name", NAME, "--all"])))
    assert info.value.code == "CONFIRMATION_REQUIRED" and len(rids()) == 3
    first = rids()[0]
    _drive(mark.handler(mark.parser.parse_args(["--name", NAME, "--rid", first])))
    _drive(rem.handler(rem.parser.parse_args(["--name", NAME, "--rid", first])))
    out = capsys.readouterr().out
    assert out == f"marking {first} as read\nremoving {first}\n" and first not in rids()


def test_sidecars_match_the_legacy_parsers():
    import importlib
    from keri.cli.common import catalog
    for path in (LIST, MARK, REM):
        mod = importlib.import_module("keri.cli.commands." + ".".join(path))
        flags = {opt for a in mod.parser._actions for opt in a.option_strings if opt not in ("-h", "--help")}
        declared = {f for p in catalog.describe(path)["parameters"] for f in p["flags"]}
        assert declared == flags
