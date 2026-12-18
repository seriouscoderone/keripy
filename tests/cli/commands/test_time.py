# -*- encoding: utf-8 -*-
"""
tests.cli.commands.test_time module

W-23 (P2-T1-reads @ 16d4a755; architect W-25/A1-A9): ``kli time`` through
the upgraded adapter, against scratch stores with both heads isolated.
No keystore, secret or lease is involved.
"""
import json
import os

import pytest

from tests.cli.services.test_identifiers_read import (PASSCODE, FAKE_GROUP, build, cli, envelope,  # noqa: F401
                                                      scratch, secret_file)




def test_prints_an_iso8601_utc_time(cli, scratch):
    from datetime import datetime
    rc, out, err = cli("time")
    assert rc == 0 and err == "" and datetime.fromisoformat(out.strip()).utcoffset().total_seconds() == 0
    rec = envelope(cli("time", "--output", "json")[1], ("time",))
    assert datetime.fromisoformat(rec["data"]["time"]).tzinfo is not None
    assert scratch.opened == []


def test_unknown_flag_is_a_usage_error(cli):
    assert cli("time", "--name", "x", "--output", "json")[0] == 2
