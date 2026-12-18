# -*- encoding: utf-8 -*-
"""
tests.cli.commands.test_list module

W-23 (P2-T1-reads @ 16d4a755; architect W-25/A1-A9): ``kli list`` through
the upgraded adapter, against scratch stores with both heads isolated.
Covers the legacy line layout, B7 (--verbose shows each current event),
bounded pages with opaque cursors, projection and NDJSON framing.
"""
import json
import os

import pytest

from tests.cli.services.test_identifiers_read import (PASSCODE, FAKE_GROUP, build, cli, envelope,  # noqa: F401
                                                      scratch, secret_file)




def test_human_lines_match_the_legacy_order(cli):
    pres = build("t", aliases=("a1", "a2", "a3"))
    rc, out, err = cli("list", "--name", "t")
    by_pre = {v: k for k, v in pres.items()}
    assert rc == 0 and err == ""
    assert out == "".join(f"{by_pre[p]} ({p})\n" for p in sorted(pres.values()))


def test_b7_verbose_prints_each_current_event(cli):
    pres = build("t", aliases=("a1",), group=True, interact=1)
    rc, out, _ = cli("list", "--name", "t", "--verbose")
    assert rc == 0
    assert f"a1 ({pres['a1']})\n" in out and f"grp ({FAKE_GROUP})\n\tno accepted event\n" in out
    body = out.split(f"a1 ({pres['a1']})\n", 1)[1].split("\n}\n", 1)[0] + "\n}"
    event = json.loads(body)
    assert event["i"] == pres["a1"] and event["t"] == "ixn" and event["s"] == "1"
    rec = envelope(cli("list", "--name", "t", "-V", "--output", "json")[1], ("list",))
    items = {i["alias"]: i for i in rec["data"]["identifiers"]}
    assert items["a1"]["current_event"]["d"] == event["d"]
    assert items["grp"]["current_event"] is None and items["grp"]["accepted"] is False


def test_json_pages_with_an_opaque_cursor(cli):
    pres = build("t", aliases=("a1", "a2", "a3"))
    rec = envelope(cli("list", "--name", "t", "--limit", "2", "--output", "json")[1], ("list",))
    assert len(rec["data"]["identifiers"]) == 2 and rec["meta"]["truncated"] is True
    cursor = rec["meta"]["next_cursor"]
    assert not any(p in cursor for p in pres.values())
    rec = envelope(cli("list", "--name", "t", "--limit", "2", "--cursor", cursor, "--output", "json")[1], ("list",))
    assert len(rec["data"]["identifiers"]) == 1
    assert rec["meta"]["truncated"] is False and rec["meta"]["next_cursor"] is None


def test_ndjson_items_then_one_summary(cli):
    build("t", aliases=("a1", "a2", "a3"))
    from keri.cli.common import catalog
    rc, out, _ = cli("list", "--name", "t", "--limit", "2", "--fields", "alias", "--output", "ndjson")
    lines = [json.loads(l) for l in out.splitlines()]
    assert rc == 0 and [l["meta"]["record_type"] for l in lines] == ["item", "item", "result"]
    for l in lines:
        catalog.validate_against("urn:keri:kli:envelope:1", l)
    for item in lines[:2]:
        assert set(item["data"]) == {"alias", "prefix"}
        assert item["meta"]["truncated"] is False and item["meta"]["next_cursor"] is None
    assert lines[2]["meta"]["truncated"] is True and lines[2]["meta"]["next_cursor"]
    assert [l["meta"]["sequence"] for l in lines] == [0, 1, 2]


@pytest.mark.parametrize("argv", [["--limit", "0"], ["--limit", "-1"], ["--limit", "x"],
                                  ["--fields", "alias,secret"], ["--fields", ""], ["--cursor", "bogus"]])
def test_invalid_bounds_projection_or_cursor_are_usage_errors(cli, argv):
    build("t")
    rc, out, _ = cli("list", "--name", "t", *argv, "--output", "json")
    rec = envelope(out, ("list",))
    assert rc == 2 and rec["error"]["category"] == "usage"


def test_unbounded_human_default_is_the_complete_listing(cli):
    pres = build("t", aliases=tuple(f"a{i}" for i in range(7)))
    rc, out, err = cli("list", "--name", "t")
    assert rc == 0 and len(out.splitlines()) == len(pres) and err == ""


def test_legacy_entry_honours_verbose(scratch, capsys):
    pres = build("t", aliases=("a1",))
    mod = _module("list")
    args = mod.parser.parse_args(["--name", "t", "--verbose"])
    capsys.readouterr()
    _drive(mod.list_identifiers(args)[0])
    out = capsys.readouterr().out
    assert out.startswith(f"a1 ({pres['a1']})\n{{") and json.loads(out.split("\n", 1)[1])["i"] == pres["a1"]


def _module(leaf):
    import importlib
    return importlib.import_module(f"keri.cli.commands.{leaf}")


def _drive(doer):
    from hio.base import doing
    doing.Doist(tock=0.01, real=False, limit=1.0).do(doers=[doer])


def test_legacy_parser_matches_the_descriptor_and_pages(scratch, capsys):
    """The legacy multicommand parser declares the same flags as the sidecar
    and its entry honours the bounds (one contract on both routes)."""
    from keri.cli.common import catalog
    pres = build("t", aliases=("a1", "a2", "a3"))
    mod = _module("list")
    flags = {f for a in mod.parser._actions for f in a.option_strings} - {"-h", "--help"}
    assert flags == set(catalog.public_flags(("list",)))
    args = mod.parser.parse_args(["--name", "t", "--limit", "2", "--fields", "alias"])
    capsys.readouterr()
    _drive(mod.list_identifiers(args)[0])
    out, err = capsys.readouterr()
    order = sorted(pres.values())
    by_pre = {v: k for k, v in pres.items()}
    assert out == "".join(f"{by_pre[p]} ({p})\n" for p in order[:2])
    assert "--cursor c1." in err
