# -*- encoding: utf-8 -*-
"""
W-42 / P3-T2-ops: CLI tests for ``kli escrow list`` and ``kli escrow clear``
through kli.main (in process, non-TTY stdin, every store under scratch).
"""
import builtins
import json
import os

import pytest

from keri.cli.services import operations as ops
from keri.db import basing
from tests.cli.services.test_identifiers_read import cli, envelope, scratch, secret_file   # noqa: F401
from tests.cli.services.test_operations import MISSING_DIGEST, NAME, make

LIST = ("escrow", "list")
CLEAR = ("escrow", "clear")
K = ("--name", NAME)


@pytest.fixture
def no_input(monkeypatch):
    """Any unguarded input()/getpass() fails the test."""
    import getpass

    def poisoned(*a, **k):
        raise AssertionError("unguarded input")
    monkeypatch.setattr(builtins, "input", poisoned)
    monkeypatch.setattr(getpass, "getpass", poisoned)


def counts():
    db = basing.Baser(name=NAME, temp=False, reopen=True)
    try:
        return {n: getattr(db, n).cntAll() for n in ops.CLEAR_COLLECTIONS}
    finally:
        db.close()


# ---------------------------------------------------------------------------
# escrow list
# ---------------------------------------------------------------------------

def test_list_json_is_one_valid_envelope_with_the_escrowed_events(cli, no_input):
    pre = make(escrows=True)
    rc, out, err = cli("--output", "json", *LIST, *K)
    assert rc == 0 and err == ""
    rec = envelope(out, LIST)
    assert [e["ked"]["i"] for e in rec["data"]["escrows"]["out-of-order-events"]] == [pre]
    assert rec["data"]["unreadable"] == {"partially-witnessed-events": 1}
    assert [w["code"] for w in rec["warnings"]] == ["ESCROW_ENTRY_UNREADABLE"]


def test_list_human_prints_the_legacy_json_and_warns_on_stderr(cli):
    pre = make(escrows=True)
    rc, out, err = cli(*LIST, *K, "--escrow", "partially-witnessed-events")
    assert rc == 0
    assert [e["ked"]["i"] for e in json.loads(out)["partially-witnessed-events"]] == [pre]
    assert "[ESCROW_ENTRY_UNREADABLE]" in err and out.startswith("{\n  ")


def test_list_unknown_selector_and_missing_keystore(cli):
    make()
    rc, out, _ = cli("--output", "json", *LIST, *K, "--escrow", "nope")
    assert rc == 2 and envelope(out, LIST)["error"]["code"] in ("INVALID_ARGUMENT", "SCHEMA_VALIDATION_FAILED")
    rc, out, _ = cli("--output", "json", *LIST, "--name", "absent")
    assert rc == 3 and envelope(out, LIST)["error"]["code"] == "KEYSTORE_NOT_FOUND"
    rc, out, err = cli(*LIST, "--name", "absent")
    assert rc == 3 and out == "" and "[KEYSTORE_NOT_FOUND]" in err          # never a silent exit 0


def test_list_encrypted_keystore_takes_the_passcode_from_a_file(cli, tmp_path):
    from keri.app import habbing
    bran = "0123456789abcdefghijk"
    hby = habbing.Habery(name="enc", temp=False, bran=bran, free=True)
    hby.makeHab(name="a")
    hby.close()
    rc, out, _ = cli("--output", "json", *LIST, "--name", "enc")
    assert rc == 8 and envelope(out, LIST)["error"]["code"] == "INPUT_REQUIRED"
    rc, out, err = cli("--output", "json", *LIST, "--name", "enc", "--passcode-file", secret_file(tmp_path, bran))
    assert rc == 0 and bran not in out + err


def test_list_is_readonly(cli, scratch):
    make(escrows=True)
    before = scratch.snapshot(NAME)
    assert cli("--output", "json", *LIST, *K)[0] == 0
    assert scratch.snapshot(NAME) == before


def test_legacy_generator_unpacks_ordinal_escrows_and_types_a_missing_keystore(scratch, capsys):
    from keri.cli.commands.escrow import list as list_mod
    from keri.cli.common import errors
    pre = make(escrows=True, missing=False)     # the legacy generator still raises on a missing body
    args = list_mod.parser.parse_args(["--name", NAME])
    for _ in list_mod.escrows(None, args=args):
        pass
    payload = json.loads(capsys.readouterr().out)
    for selector in ("out-of-order-events", "partially-signed-events", "partially-delegated-events"):
        assert [e["ked"]["i"] for e in payload[selector]] == [pre]
    args = list_mod.parser.parse_args(["--name", "absent"])
    with pytest.raises(errors.KliError) as info:
        for _ in list_mod.escrows(None, args=args):
            pass
    assert info.value.code == "KEYSTORE_NOT_FOUND"


# ---------------------------------------------------------------------------
# escrow clear
# ---------------------------------------------------------------------------

def test_clear_machine_without_approval_needs_confirmation_before_any_effect(cli, scratch, no_input):
    make(escrows=True)
    before = scratch.snapshot(NAME)
    rc, out, _ = cli("--output", "json", *CLEAR, *K)
    assert rc == 8 and envelope(out, CLEAR)["error"]["code"] == "CONFIRMATION_REQUIRED"
    rc, _, err = cli("--non-interactive", *CLEAR, *K)
    assert rc == 8 and "CONFIRMATION_REQUIRED" in err
    assert scratch.snapshot(NAME) == before


def test_clear_preview_then_token_clears_the_baser_escrows(cli, scratch, no_input):
    make(escrows=True)
    before = scratch.snapshot(NAME)
    rc, out, _ = cli("--output", "json", *CLEAR, *K, "--dry-run")
    rec = envelope(out, CLEAR)
    assert rc == 10 and rec["meta"]["dry_run"] is True and scratch.snapshot(NAME) == before
    assert rec["data"]["plan"]["parameters"]["collections"] == list(ops.CLEAR_COLLECTIONS)
    assert "ESCROW_CLEAR_TEL_PENDING_RISK" in [w["code"] for w in rec["warnings"]]
    rc, out, _ = cli("--output", "json", *CLEAR, *K, "--confirm-token", rec["data"]["confirm_token"])
    done = envelope(out, CLEAR)
    assert rc == 0 and done["data"]["total"] == 6 and set(counts().values()) == {0}


def test_clear_stale_token_is_conflict_and_clears_nothing(cli, no_input):
    pre = make(escrows=True)
    rc, out, _ = cli("--output", "json", *CLEAR, *K, "--dry-run")
    token = envelope(out, CLEAR)["data"]["confirm_token"]
    db = basing.Baser(name=NAME, temp=False, reopen=True)
    try:
        db.ooes.add(keys=pre, on=8, val=MISSING_DIGEST)
    finally:
        db.close()
    rc, out, _ = cli("--output", "json", *CLEAR, *K, "--confirm-token", token)
    assert rc == 5 and envelope(out, CLEAR)["error"]["code"] == "STALE_CONFIRMATION"
    assert counts()["ooes"] == 2


def test_clear_human_force_clears_and_warns(cli, no_input):
    make(escrows=True)
    rc, out, err = cli(*CLEAR, *K, "--force")
    assert rc == 0 and out == "" and "[ESCROW_CLEAR_TEL_PENDING_RISK]" in err
    assert set(counts().values()) == {0}


@pytest.mark.parametrize("answer,code", [("y", 0), ("Y", 0), ("n", 8), ("N", 8)])
def test_clear_human_terminal_question(cli, monkeypatch, no_input, answer, code):
    from keri.cli.common import existing
    make(escrows=True)
    asked = []
    monkeypatch.setattr(existing, "prompt_choice",
                        lambda *, prompt, options, budget: asked.append((prompt, options)) or answer)
    rc, out, err = cli(*CLEAR, *K)
    assert rc == code and asked == [("Are you sure you want to continue? [y|N]: ", ("y", "Y", "n", "N"))]
    assert "This command will clear all escrows and is not reversible." in out and '"confirm_token"' in out
    assert (set(counts().values()) == {0}) == (code == 0)
    if code:
        assert "CONFIRMATION_DECLINED" in err


def test_clear_without_a_terminal_needs_confirmation(cli, no_input):
    make(escrows=True)
    rc, _, err = cli(*CLEAR, *K)               # human, but stdin is not a terminal: the bounded prompt refuses
    assert rc == 8 and counts()["ooes"] == 1


@pytest.mark.parametrize("extra", [("--force", "--dry-run"), ("--force", "--yes"), ("--yes", "--dry-run"),
                                   ("--confirm-token", "")])
def test_clear_conflicting_or_empty_controls_are_usage_errors(cli, extra):
    make(escrows=True)
    rc, out, _ = cli("--output", "json", *CLEAR, *K, *extra)
    assert rc == 2 and not envelope(out, CLEAR)["ok"] and counts()["ooes"] == 1


def test_clear_waits_for_a_held_lease_and_reports_busy(cli, scratch):
    from keri.cli.services import identifiers, locking
    make(escrows=True)
    op = ops.escrow_clear_operation(ops.EscrowClearRequest(keystore=identifiers.KeystoreSelector(name=NAME)),
                                    lock_root=scratch.lock_root)
    with locking.Lease(op.access.lock_root, op.access.claims):
        rc, out, _ = cli("--output", "json", "--lock-timeout", "0", *CLEAR, *K, "--yes")
    assert rc == 6 and envelope(out, CLEAR)["error"]["code"] == "KEYSTORE_BUSY" and counts()["ooes"] == 1


def test_legacy_clear_never_prompts(scratch, no_input):
    import importlib
    from hio.base import doing
    from keri.cli.common import errors
    clear_mod = importlib.import_module("keri.cli.commands.escrow.clear")
    make(escrows=True)
    with pytest.raises(errors.KliError) as info:
        doing.Doist(limit=5.0, tock=0.03125, real=False).do(
            doers=clear_mod.handler(clear_mod.parser.parse_args(["--name", NAME])))
    assert info.value.code == "CONFIRMATION_REQUIRED" and counts()["ooes"] == 1
    doing.Doist(limit=5.0, tock=0.03125, real=False).do(
        doers=clear_mod.handler(clear_mod.parser.parse_args(["--name", NAME, "--force"])))
    assert set(counts().values()) == {0}


def test_sidecars_match_the_legacy_parsers():
    import importlib
    from keri.cli.common import catalog
    for path in (LIST, CLEAR):
        mod = importlib.import_module("keri.cli.commands." + ".".join(path))
        flags = {opt for a in mod.parser._actions for opt in a.option_strings if opt not in ("-h", "--help")}
        declared = {f for p in catalog.describe(path)["parameters"] for f in p["flags"]}
        assert declared == flags
