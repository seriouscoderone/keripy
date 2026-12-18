# -*- encoding: utf-8 -*-
"""Task 7 (W-6, B10): keri.cli.common.config closes every handle it opens,
raises typed errors and never prints."""
import gc
import json
import os
import warnings
from dataclasses import dataclass

import pytest

from keri.cli.common import config, errors


@dataclass
class Opts:
    alias: str = ""
    count: int = 1


def test_load_file_options_closes_handle_and_returns_options(tmp_path, capsys):
    f = tmp_path / "o.json"
    f.write_text(json.dumps({"alias": "a", "count": 3}))
    with warnings.catch_warnings():
        warnings.simplefilter("error", ResourceWarning)
        opts = config.loadFileOptions(str(f), Opts)
        gc.collect()
    assert opts == Opts(alias="a", count=3)
    assert capsys.readouterr() == ("", "")


def test_load_file_options_missing_is_config_not_found_without_path_in_message(tmp_path, capsys):
    with pytest.raises(errors.KliError) as info:
        config.loadFileOptions(str(tmp_path / "absent.json"), Opts)
    err = info.value
    assert err.code == "CONFIG_NOT_FOUND" and err.exit_code == 3 and err.resource_type == "file"
    assert str(tmp_path) not in json.dumps(err.to_error_object())
    assert capsys.readouterr() == ("", "")


def test_load_file_options_invalid_json_and_unknown_field_are_config_invalid(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(errors.KliError) as info:
        config.loadFileOptions(str(bad), Opts)
    assert info.value.code == "CONFIG_INVALID" and info.value.exit_code == 2
    extra = tmp_path / "extra.json"
    extra.write_text(json.dumps({"alias": "a", "bogus": 1}))
    with pytest.raises(errors.KliError) as info:
        config.loadFileOptions(str(extra), Opts)
    assert info.value.code == "CONFIG_INVALID"
    assert capsys.readouterr() == ("", "")


def test_load_config_closes_handle_and_empty_path_is_none(tmp_path):
    f = tmp_path / "c.json"
    f.write_text(json.dumps({"name": "n", "witnesses": ["w"]}))
    with warnings.catch_warnings():
        warnings.simplefilter("error", ResourceWarning)
        cfg = config.loadConfig(str(f))
        gc.collect()
    assert cfg.name == "n" and cfg.witnesses == ["w"]
    assert config.loadConfig("") is None
    with pytest.raises(errors.KliError) as info:
        config.loadConfig(str(tmp_path / "absent"))
    assert info.value.code == "CONFIG_NOT_FOUND"


def test_parse_data_inline_and_file_and_errors(tmp_path, capsys):
    assert config.parseData('{"a": 1}') == [{"a": 1}]
    assert config.parseData('[{"a": 1}, {"b": 2}]') == [{"a": 1}, {"b": 2}]
    f = tmp_path / "d.json"
    f.write_text('{"x": 2}')
    with warnings.catch_warnings():
        warnings.simplefilter("error", ResourceWarning)
        assert config.parseData("@" + str(f)) == [{"x": 2}]
        gc.collect()
    with pytest.raises(errors.KliError) as info:
        config.parseData("not json")
    assert info.value.code == "CONFIG_INVALID" and info.value.argument == "--data"
    with pytest.raises(errors.KliError) as info:
        config.parseData("@" + str(tmp_path / "absent"))
    assert info.value.code == "CONFIG_NOT_FOUND"
    assert capsys.readouterr() == ("", "")


def test_check_required_args_is_typed_and_silent(capsys):
    import argparse
    ns = argparse.Namespace(alias=None, name="x")
    with pytest.raises(errors.KliError) as info:
        config.checkRequiredArgs(ns, ["name", "alias"])
    assert info.value.code == "MISSING_ARGUMENT" and info.value.argument == "alias" and info.value.exit_code == 2
    assert isinstance(info.value, ValueError)   # legacy callers catching ValueError keep working
    with pytest.raises(errors.KliError) as info:
        config.checkRequiredArgs(ns, ["missing_attr"])
    assert info.value.code == "MISSING_ARGUMENT" and info.value.argument == "missing_attr"
    config.checkRequiredArgs(ns, ["name"])
    assert capsys.readouterr() == ("", "")


# ---- W-17 G15 / ADR-003:70-72: secret-valued configuration is refused as such ----

@pytest.mark.parametrize("field", ["bran", "passcode", "salt", "seed", "passcode-file", "salt_fd", "seedFile"])
def test_secret_valued_config_field_is_secret_config_forbidden_not_generic(tmp_path, capsys, field):
    @dataclass
    class Opts:
        alias: str = ""
    path = tmp_path / "opts.json"
    path.write_text(json.dumps({"alias": "a", field: "0ABCDEFGHIJKLMNOPQRSTUVW"}))
    with pytest.raises(errors.KliError) as info:
        config.loadFileOptions(str(path), Opts)
    assert info.value.code == "SECRET_CONFIG_FORBIDDEN" and info.value.exit_code == 2
    assert "0ABCDEFGHIJKLMNOPQRSTUVW" not in str(info.value) and "0ABCDEFGHIJKLMNOPQRSTUVW" not in capsys.readouterr().err
    with pytest.raises(errors.KliError) as info:
        config.loadConfig(str(path))
    assert info.value.code == "SECRET_CONFIG_FORBIDDEN"


def test_unknown_non_secret_field_stays_config_invalid(tmp_path):
    @dataclass
    class Opts:
        alias: str = ""
    path = tmp_path / "opts.json"
    path.write_text(json.dumps({"alias": "a", "colour": "blue"}))
    with pytest.raises(errors.KliError) as info:
        config.loadFileOptions(str(path), Opts)
    assert info.value.code == "CONFIG_INVALID"
