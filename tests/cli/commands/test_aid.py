# -*- encoding: utf-8 -*-
"""
tests.cli.commands.test_aid module

W-23 (P2-T1-reads @ 16d4a755; architect W-25/A1-A9): ``kli aid`` through
the upgraded adapter, against scratch stores with both heads isolated.
Covers the printed AID, a typed not-found for a missing alias (it used to
print and then crash), and admission on an encrypted store.
"""
import json
import os

import pytest

from tests.cli.services.test_identifiers_read import (PASSCODE, FAKE_GROUP, build, cli, envelope,  # noqa: F401
                                                      scratch, secret_file)




def test_prints_the_aid(cli):
    pres = build("t", aliases=("a1", "a2"))
    rc, out, err = cli("aid", "--name", "t", "--alias", "a2")
    assert (rc, out, err) == (0, pres["a2"] + "\n", "")
    rec = envelope(cli("aid", "--name", "t", "--alias", "a2", "--output", "json")[1], ("aid",))
    assert rec["data"] == {"alias": "a2", "prefix": pres["a2"], "kind": "single"}


def test_missing_alias_is_typed_not_found(cli):
    build("t")
    rc, out, err = cli("aid", "--name", "t", "--alias", "nope")
    assert rc == 3 and out == "" and "[ALIAS_NOT_FOUND]" in err and "nope" not in err
    rec = envelope(cli("aid", "--name", "t", "--alias", "nope", "--output", "json")[1], ("aid",))
    assert rec["error"]["details"]["argument"] == "--alias"


def test_alias_is_required(cli):
    build("t")
    assert cli("aid", "--name", "t")[0] == 2


def test_encrypted_store_with_environment_passcode(cli, monkeypatch):
    pres = build("e", bran=PASSCODE)
    assert cli("aid", "--name", "e", "--alias", "a1")[0] == 8
    monkeypatch.setenv("KLI_KEYSTORE_PASSCODE", PASSCODE)
    rc, out, err = cli("aid", "--name", "e", "--alias", "a1")
    assert (rc, out) == (0, pres["a1"] + "\n") and PASSCODE not in err


def test_passcode_on_an_unencrypted_store_is_refused(cli, tmp_path):
    build("u")
    rc, _, err = cli("aid", "--name", "u", "--alias", "a1", "--passcode-file", secret_file(tmp_path, PASSCODE))
    assert rc == 2 and "[PASSPHRASE_NOT_APPLICABLE]" in err and PASSCODE not in err
