# -*- encoding: utf-8 -*-
"""
tests.cli.commands.test_event module

W-23 (P2-T1-reads @ 16d4a755; architect W-25/A1-A9): ``kli event`` through
the upgraded adapter, against scratch stores with both heads isolated.
Covers the legacy selection order, B6 (a missing alias is a typed
not-found instead of a crash) and B8 (no failure ends in a silent 0).
"""
import json
import os

import pytest

from tests.cli.services.test_identifiers_read import (PASSCODE, FAKE_GROUP, build, cli, envelope,  # noqa: F401
                                                      scratch, secret_file)




def test_selected_parts_in_the_legacy_order(cli):
    pres = build("t", aliases=("a1",), rotate=1)
    rc, out, err = cli("event", "--name", "t", "--alias", "a1", "--seal", "--sn", "--said", "--snh", "--json", "--raw")
    assert rc == 0 and err == ""
    rec = envelope(cli("event", "--name", "t", "--alias", "a1", "--output", "json")[1], ("event",))
    d = rec["data"]
    seal = json.dumps({"i": pres["a1"], "s": "1", "d": d["said"]})
    assert out == (f"{d['said']}\n1\n1\n{d['raw']}\n" + json.dumps(d["event"], indent=1) + f"\n{seal}\n")
    assert d["ilk"] == "rot" and d["sn"] == 1 and d["seal"] == {"i": pres["a1"], "s": "1", "d": d["said"]}


def test_no_selector_prints_nothing(cli):
    build("t")
    assert cli("event", "--name", "t", "--alias", "a1") == (0, "", "")


def test_b6_missing_alias_is_typed_not_found(cli):
    build("t")
    rc, out, err = cli("event", "--name", "t", "--alias", "nope", "--said")
    assert rc == 3 and out == "" and "[ALIAS_NOT_FOUND]" in err and "Traceback" not in err


def test_b8_failures_never_exit_zero(cli):
    rc, _, err = cli("event", "--name", "ghost", "--alias", "a1", "--said")
    assert rc == 3 and "[KEYSTORE_NOT_FOUND]" in err
    build("t", group=True)
    rc, _, err = cli("event", "--name", "t", "--alias", "grp", "--said")
    assert rc == 5 and "[STATE_INVALID]" in err


def test_b6_b8_legacy_entry_raises(scratch):
    from keri.cli.common.errors import KliError
    build("t")
    mod = _module("event")
    args = mod.parser.parse_args(["--name", "t", "--alias", "nope", "--said"])
    with pytest.raises(KliError) as info:
        _drive(mod.handler(args)[0])
    assert info.value.code == "ALIAS_NOT_FOUND" and info.value.exit_code == 3


def _module(leaf):
    import importlib
    return importlib.import_module(f"keri.cli.commands.{leaf}")


def _drive(doer):
    from hio.base import doing
    doing.Doist(tock=0.01, real=False, limit=1.0).do(doers=[doer])
