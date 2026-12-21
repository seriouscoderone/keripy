# -*- encoding: utf-8 -*-
"""
W-43 / P3-T2-credentials S1, #2366 explicit legacy exception: ``kli ipex
agree``, ``apply`` and ``offer`` perform no IPEX exchange. They stay legacy
(no sidecar, no typed credit) and fail with UNSUPPORTED_CAPABILITY (2) in
human and machine output before any salt, randomness or doer is created.
"""
import importlib
import os

import pytest

from tests.cli.services.test_identifiers_read import cli, envelope, scratch   # noqa: F401

STUBS = ("agree", "apply", "offer")


@pytest.fixture
def no_rng(monkeypatch):
    """Every randomness source the legacy stubs reached is poisoned."""
    import pysodium
    from hio.base import doing
    from keri import core
    from keri.core import signing

    def poisoned(*a, **k):
        raise AssertionError("randomness, a salt or a doer was created")
    monkeypatch.setattr(os, "urandom", poisoned)
    monkeypatch.setattr(pysodium, "randombytes", poisoned)
    monkeypatch.setattr(signing.Salter, "__init__", poisoned)
    monkeypatch.setattr(core.Salter, "__init__", poisoned, raising=False)
    monkeypatch.setattr(doing, "doify", poisoned)


@pytest.mark.parametrize("leaf", STUBS)
def test_human_is_unsupported_before_any_randomness(cli, no_rng, leaf):
    rc, out, err = cli("ipex", leaf)
    assert rc == 2 and out == ""
    assert f"[UNSUPPORTED_CAPABILITY]: kli ipex {leaf} is not implemented" in err
    assert "kli ipex grant, admit or spurn" in err


@pytest.mark.parametrize("leaf", STUBS)
def test_machine_is_unsupported_before_any_randomness(cli, no_rng, leaf):
    rc, out, err = cli("--output", "json", "ipex", leaf)
    rec = envelope(out, ("ipex", leaf))
    assert rc == 2 and rec["ok"] is False and rec["error"]["code"] == "UNSUPPORTED_CAPABILITY"


@pytest.mark.parametrize("leaf", STUBS)
def test_handler_raises_typed_before_any_doer(no_rng, leaf):
    from keri.cli.common import errors
    mod = importlib.import_module(f"keri.cli.commands.ipex.{leaf}")
    with pytest.raises(errors.KliError) as info:
        mod.handler(mod.parser.parse_args([]))
    assert info.value.code == "UNSUPPORTED_CAPABILITY" and info.value.category == errors.Category.USAGE


@pytest.mark.parametrize("leaf", STUBS)
def test_help_still_works(cli, leaf):
    rc, out, _ = cli("ipex", leaf, "--help")
    assert rc == 0 and "usage:" in out


@pytest.mark.parametrize("leaf", STUBS)
def test_stubs_stay_legacy_without_sidecars(leaf):
    from keri.cli.common import catalog
    assert catalog.describe(("ipex", leaf))["status"] == "legacy"
    assert not os.path.exists(os.path.join(os.path.dirname(catalog.__file__), "..", "commands", "ipex",
                                           f"{leaf}.spec.json"))


@pytest.mark.parametrize("leaf", STUBS)
def test_stub_sources_make_no_salt_or_doer(leaf):
    import inspect
    source = inspect.getsource(importlib.import_module(f"keri.cli.commands.ipex.{leaf}"))
    for banned in ("Salter", "doify", "doing", "randombytes", "urandom"):
        assert banned not in source, (leaf, banned)
