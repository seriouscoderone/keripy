# -*- encoding: utf-8 -*-
"""
tests.cli.common.test_outputting module

W-5 / W-3-P1: terminal policy and B9 (section T), output selection (S),
envelope shape (E) and renderers (R).
"""
import io
import sys

import pytest

from keri.cli.common import terming


# ---------------------------------------------------------------------------
# Section T: terminal policy (NO_COLOR / CLICOLOR / TERM / TTY / machine mode)
# ---------------------------------------------------------------------------

class _Tty(io.StringIO):
    def isatty(self):
        return True


@pytest.fixture
def plain_env(monkeypatch):
    for var in ("NO_COLOR", "CLICOLOR", "CLICOLOR_FORCE", "TERM"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(terming, "_MACHINE_MODE", False)
    yield


def test_colors_emit_escapes_on_tty_without_overrides(plain_env, monkeypatch):
    monkeypatch.setattr(sys, "stdout", _Tty())
    assert terming.color_enabled() is True
    assert terming.Colors.OKGREEN == "\033[92m"
    assert terming.Colors.ENDC == "\033[0m"


def test_colors_are_empty_when_stdout_is_not_a_tty(plain_env, monkeypatch):
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    assert terming.color_enabled() is False
    assert terming.Colors.OKGREEN == ""
    assert terming.Colors.FAIL == ""
    assert terming.Colors.ENDC == ""


@pytest.mark.parametrize("var,value", [("NO_COLOR", "1"), ("CLICOLOR", "0"), ("TERM", "dumb")])
def test_colors_honor_standard_disable_variables_on_tty(plain_env, monkeypatch, var, value):
    monkeypatch.setattr(sys, "stdout", _Tty())
    monkeypatch.setenv(var, value)
    assert terming.Colors.OKGREEN == ""


def test_clicolor_force_enables_color_on_non_tty_but_no_color_wins(plain_env, monkeypatch):
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    monkeypatch.setenv("CLICOLOR_FORCE", "1")
    assert terming.Colors.OKGREEN == "\033[92m"
    monkeypatch.setenv("NO_COLOR", "1")
    assert terming.Colors.OKGREEN == ""


def test_machine_mode_disables_color_even_on_tty(plain_env, monkeypatch):
    monkeypatch.setattr(sys, "stdout", _Tty())
    terming.set_machine_mode(True)
    assert terming.color_enabled() is False
    assert terming.Colors.WARNING == ""
    terming.set_machine_mode(False)
    assert terming.Colors.WARNING == "\033[93m"


def test_colors_unknown_attribute_raises_and_symbols_unchanged():
    with pytest.raises(AttributeError):
        terming.Colors.NOPE  # noqa: B018
    assert terming.Symbols.CHECKMARK == "\u2714"
    assert terming.Symbols.FAILED == "\u2718"


# B9: displaying.printIdentifier label typo and unconditional ANSI

class _FakeDb:
    class _Table:
        def __init__(self, value):
            self._value = value

        def get(self, keys):
            return self._value

    def __init__(self):
        self.wigs = self._Table([])
        self.aess = self._Table(None)


class _FakeKever:
    def __init__(self):
        self.serder = type("S", (), {"preb": b"E", "d": "E"})()
        self.lastEst = type("L", (), {"d": "E"})()
        self.sner = type("N", (), {"num": 0})()
        self.delegated = False
        self.wits = []
        self.toader = type("T", (), {"num": 0})()
        self.verfers = []


def _fake_hby(group_cls, accepted=True):
    hab = group_cls()
    hab.name = "grp"
    hab.pre = "EGROUP"
    hab.accepted = accepted
    hab.db = _FakeDb()
    hab.kever = _FakeKever()
    hab.mhab = type("M", (), {"pre": "ELOCAL"})()
    return type("H", (), {"habs": {"EGROUP": hab}})()


def test_b9_group_identifier_label_is_spelled_correctly(plain_env, monkeypatch, capsys):
    from keri.cli.common import displaying

    class FakeGroupHab:
        pass

    monkeypatch.setattr(displaying, "GroupHab", FakeGroupHab)
    monkeypatch.setattr(sys, "stdout", io.StringIO())  # non-TTY: no ANSI
    hby = _fake_hby(FakeGroupHab)
    displaying.printIdentifier(hby, "EGROUP")
    out = sys.stdout.getvalue()
    assert "Local Identifier:  ELOCAL" in out
    assert "Indentifier" not in out
    assert "\033[" not in out
    assert "\u2714 Fully Signed" in out
