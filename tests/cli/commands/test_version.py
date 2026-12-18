# -*- encoding: utf-8 -*-
"""
tests.cli.commands.test_version module

W-23 (P2-T1-reads @ 16d4a755; architect W-25/A1-A9): ``kli version`` through
the upgraded adapter, against scratch stores with both heads isolated.
Covers the package-only report (opens nothing), the selected-keystore
report in the legacy line order, and machine success only after every
requested observation.
"""
import json
import os

import pytest

from tests.cli.services.test_identifiers_read import (PASSCODE, FAKE_GROUP, build, cli, envelope,  # noqa: F401
                                                      scratch, secret_file)




def test_package_only_opens_nothing(cli, scratch):
    from keri import __version__
    assert cli("version") == (0, f"Library version: {__version__}\n", "")
    rec = envelope(cli("version", "--output", "json")[1], ("version",))
    assert rec["data"] == {"library": __version__, "database": None}
    assert scratch.opened == [] and not os.path.exists(scratch.primary)


def test_selected_keystore_reports_its_database_version(cli):
    from keri import __version__
    build("t")
    assert cli("version", "--name", "t") == (0, f"Library version: {__version__}\nDatabase version: {__version__}\n", "")


def test_missing_keystore_keeps_the_legacy_first_line_then_fails(cli):
    from keri import __version__
    rc, out, err = cli("version", "--name", "ghost")
    assert rc == 3 and out == f"Library version: {__version__}\n" and "[KEYSTORE_NOT_FOUND]" in err
    rec = envelope(cli("version", "--name", "ghost", "--output", "json")[1], ("version",))
    assert rec["ok"] is False and rec["data"] is None


def test_environment_name_selects_the_keystore(cli, monkeypatch):
    build("t")
    monkeypatch.setenv("KLI_KEYSTORE_NAME", "t")
    assert cli("version")[1].count("\n") == 2


def test_passcode_without_keystore_is_a_usage_error(cli, tmp_path):
    rc, _, err = cli("version", "--passcode-file", secret_file(tmp_path, PASSCODE))
    assert rc == 2 and PASSCODE not in err
