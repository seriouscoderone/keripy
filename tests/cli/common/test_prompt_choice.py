# -*- encoding: utf-8 -*-
"""
W-30 / W-24-D3 core seam (architect #1630/#1631/#1633/#1635/#1642, dev-core
#1634/#1644): public ``keri.cli.common.existing.prompt_choice(*, prompt,
options, budget) -> str``, a bounded, echo-on, one-attempt selection among
caller-offered public keys.

A real pseudo-terminal is the facade's input. Two channels are distinguished
(#1642): the terminal itself may echo what was typed (echo stays ON, invalid
input included), while application error text, JSON envelopes and logs never
carry the raw input.
"""
import json
import logging
import os
import pty
import select
import signal
import termios
import threading
import time

import pytest

from keri.cli.common import errors, existing, outputting
from keri.cli.services import runtime
from keri.cli.services.types import Cancellation, RunPolicy

OPTIONS = ("1", "2", "3", "alpha", "beta-key")
PROMPT = "Select an OOBI: "
RAW_MARKER = "ZZ-raw-input-marker-W30"      # typed invalid input that must never reach error channels
INVALID_TEXT = "the selection must be exactly one of the offered choices"


def _budget(seconds=5.0, cancel=None):
    return runtime.begin_budget(RunPolicy(timeout_s=seconds), cancel=cancel)


@pytest.fixture
def tty(monkeypatch):
    """A real pseudo-terminal as the reader's fd (both facades share the transport)."""
    master, slave = pty.openpty()
    monkeypatch.setattr(existing, "_stdin_is_tty", lambda: True)
    real = existing._read_line_bytes
    monkeypatch.setattr(existing, "_read_line_bytes",
                        lambda prompt, deadline, fd=0, now=None, **kw: real(prompt, deadline, fd=slave, now=now, **kw))
    yield {"master": master, "slave": slave}
    for fd in (master, slave):
        try:
            os.close(fd)
        except OSError:
            pass


@pytest.fixture
def raw_tty(tty):
    """Canonical editing and CR translation off, so the exact typed bytes reach the
    reader (byte-bound and framing cases exercise the facade, not MAX_CANON)."""
    slave = tty["slave"]
    attrs = termios.tcgetattr(slave)
    attrs[0] &= ~(termios.ICRNL | termios.IGNCR | termios.INLCR)
    attrs[3] &= ~termios.ICANON
    attrs[6][termios.VMIN] = 1
    attrs[6][termios.VTIME] = 0
    termios.tcsetattr(slave, termios.TCSANOW, attrs)
    return tty


def _type_later(master, data, delay=0.05):
    if isinstance(data, str):
        data = data.encode("utf-8")
    threading.Timer(delay, lambda: os.write(master, data)).start()


def _type_then_close(master, data, delay=0.05):
    def run():
        os.write(master, data)
        time.sleep(0.05)
        os.close(master)
    threading.Timer(delay, run).start()


def _drain(master, timeout=0.3):
    out = b""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        ready, _, _ = select.select([master], [], [], 0.05)
        if ready:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
    return out


def _call(**kw):
    kw.setdefault("prompt", PROMPT)
    kw.setdefault("options", OPTIONS)
    return existing.prompt_choice(**kw)


def _invalid(info):
    err = info.value
    assert err.exit_code == 2 and err.code == "INVALID_ARGUMENT", (err.code, err.exit_code)
    assert err.message == INVALID_TEXT and err.argument is None and err.did_you_mean == ()
    return err


def _channels(err):
    """Every application channel an error can reach: the exception, its envelope."""
    env = outputting.error_envelope(command="kli oobi clean", error=err, duration_ms=0)
    return str(err) + repr(vars(err)) + json.dumps(env)


# ---------------------------------------------------------------------------
# Section C: contract shape
# ---------------------------------------------------------------------------

def test_c_arguments_are_keyword_only_and_budget_is_required():
    with pytest.raises(TypeError):
        existing.prompt_choice(PROMPT, OPTIONS, _budget())
    with pytest.raises(TypeError):
        existing.prompt_choice(prompt=PROMPT, options=OPTIONS)
    with pytest.raises(TypeError):
        _call(budget=None)
    with pytest.raises(TypeError):
        _call(budget=object())


@pytest.mark.parametrize("prompt", [b"bytes", None, 3])
def test_c_prompt_must_be_text(prompt):
    with pytest.raises(TypeError):
        _call(budget=_budget(), prompt=prompt)


@pytest.mark.parametrize("options,exc", [
    ((), ValueError), (("a", "a"), ValueError), (("a", 2), TypeError), ("abc", TypeError),
    (None, TypeError), (("",), ValueError), (("a\nb",), ValueError), (("a\rb",), ValueError),
    (("a\x00b",), ValueError), (("k" * 64,), ValueError),
])
def test_c_options_must_be_a_nonempty_unique_sequence_of_selectable_keys(options, exc):
    with pytest.raises(exc):
        _call(budget=_budget(), options=options)


def test_c_returns_the_offered_key_and_writes_only_the_fixed_prompt(tty, capsys):
    _type_later(tty["master"], "alpha\n")
    value = _call(budget=_budget())
    assert value == "alpha" and value in OPTIONS
    out, err = capsys.readouterr()
    assert out == "" and err == PROMPT      # echo on: the terminal shows the newline itself


def test_c_options_may_be_any_sequence_and_are_frozen_at_entry(tty):
    offered = ["x1", "x2"]
    _type_later(tty["master"], "x2\n")
    assert _call(budget=_budget(), options=offered) == "x2"


def test_c_crlf_terminator_is_accepted(raw_tty):
    _type_later(raw_tty["master"], "beta-key\r\n")
    assert _call(budget=_budget()) == "beta-key"


# ---------------------------------------------------------------------------
# Section T: terminal channel (echo on, exact restoration)
# ---------------------------------------------------------------------------

def test_t_echo_stays_on_and_the_terminal_shows_the_selection(tty):
    slave, master = tty["slave"], tty["master"]
    before = termios.tcgetattr(slave)
    assert before[3] & termios.ECHO
    seen = {}

    def snapshot_then_type():
        seen["echo"] = bool(termios.tcgetattr(slave)[3] & termios.ECHO)
        os.write(master, b"2\n")
    threading.Timer(0.1, snapshot_then_type).start()
    assert _call(budget=_budget()) == "2"
    assert seen["echo"] is True
    assert termios.tcgetattr(slave) == before
    assert b"2" in _drain(master)


def test_t_echo_is_forced_on_during_the_read_and_the_prior_state_restored(tty):
    slave, master = tty["slave"], tty["master"]
    attrs = termios.tcgetattr(slave)
    attrs[3] &= ~termios.ECHO
    termios.tcsetattr(slave, termios.TCSANOW, attrs)
    before = termios.tcgetattr(slave)
    seen = {}
    drained = {}

    def snapshot_then_type():
        seen["echo"] = bool(termios.tcgetattr(slave)[3] & termios.ECHO)
        os.write(master, b"3\n")
        drained["out"] = _drain(master, timeout=0.5)     # keeps the output queue flowing
    helper = threading.Timer(0.1, snapshot_then_type)
    helper.start()
    assert _call(budget=_budget()) == "3"
    helper.join(5)                      # the drain must finish before the fixture closes the pty
    assert seen["echo"] is True and b"3" in drained["out"]
    assert termios.tcgetattr(slave) == before


def test_t_typed_invalid_input_is_echoed_but_absent_from_every_error_channel(tty, caplog):
    master = tty["master"]
    caplog.set_level(logging.DEBUG)
    _type_later(master, RAW_MARKER + "\n")
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget())
    err = _invalid(info)
    assert RAW_MARKER.encode() in _drain(master)                 # terminal channel: echo on
    assert RAW_MARKER not in _channels(err)                      # application channels: redacted
    assert RAW_MARKER not in caplog.text


def test_t_signal_and_terminal_state_restored_after_timeout_and_cancel(tty):
    before_sig = signal.getsignal(signal.SIGINT)
    before_attrs = termios.tcgetattr(tty["slave"])
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget(0.3))
    assert info.value.exit_code == 7 and info.value.code == "OPERATION_TIMEOUT"
    cancel = Cancellation()

    def mark():
        cancel.mark()
    threading.Timer(0.1, mark).start()
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget(5.0, cancel=cancel))
    assert info.value.exit_code == 130 and info.value.code == "INTERRUPTED"
    assert signal.getsignal(signal.SIGINT) is before_sig
    assert termios.tcgetattr(tty["slave"]) == before_attrs
    assert not runtime.observer_active()


# ---------------------------------------------------------------------------
# Section F: bound, framing and exact matching
# ---------------------------------------------------------------------------

def test_f_sixty_four_bytes_including_lf_is_accepted(raw_tty):
    key = "k" * 63
    _type_later(raw_tty["master"], key + "\n")
    assert _call(budget=_budget(), options=(key, "other")) == key


def test_f_sixty_four_bytes_including_crlf_is_accepted(raw_tty):
    key = "k" * 62
    _type_later(raw_tty["master"], key + "\r\n")
    assert _call(budget=_budget(), options=(key, "other")) == key


def test_f_sixty_five_bytes_is_invalid_without_the_input(raw_tty):
    long = "k" * 64
    _type_later(raw_tty["master"], long + "\n")
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget(), options=("k" * 63, "other"))
    assert long not in _channels(_invalid(info))


def test_f_overflow_without_terminator_is_invalid(raw_tty):
    _type_later(raw_tty["master"], "x" * 200)
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget())
    _invalid(info)


def test_f_multibyte_keys_are_bounded_by_encoded_bytes(raw_tty):
    key = "\u00e9" * 31 + "a"          # 63 encoded bytes
    _type_later(raw_tty["master"], key + "\n")
    assert _call(budget=_budget(), options=(key,)) == key


@pytest.mark.parametrize("raw", [
    b"\xff\xfe\n", b"4\n", b" 1\n", b"1 \n", b"alph\n", b"ALPHA\n", b"alpha \n", b"1\t\n",
    b"has\x00nul\n", b"has\rcr\n", b"1\r\r\n",
])
def test_f_invalid_unoffered_or_inexact_input_is_usage_2_with_fixed_text(raw_tty, raw):
    _type_later(raw_tty["master"], raw)
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget())
    _invalid(info)


def test_f_one_attempt_only(raw_tty):
    _type_later(raw_tty["master"], "nope\n1\n")
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget())
    _invalid(info)


# ---------------------------------------------------------------------------
# Section E: EOF
# ---------------------------------------------------------------------------

def test_e_eof_with_nothing_is_input_required(tty):
    threading.Timer(0.05, lambda: os.close(tty["master"])).start()
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget())
    assert info.value.exit_code == 8 and info.value.code == "INPUT_REQUIRED"


@pytest.mark.parametrize("line", [b"\n", b"\r\n"])
def test_e_empty_line_is_input_required(raw_tty, line):
    _type_later(raw_tty["master"], line)
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget())
    assert info.value.exit_code == 8 and info.value.code == "INPUT_REQUIRED"


def test_e_nonempty_eof_line_is_still_matched(raw_tty):
    _type_then_close(raw_tty["master"], b"3")
    assert _call(budget=_budget()) == "3"


@pytest.mark.parametrize("raw", [b"9", b"\xff"])
def test_e_nonempty_eof_line_is_still_framed_and_matched(raw_tty, raw):
    _type_then_close(raw_tty["master"], raw)
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget())
    _invalid(info)


# ---------------------------------------------------------------------------
# Section B / U: budget and availability
# ---------------------------------------------------------------------------

def test_b_expired_budget_is_7_without_prompting(tty, capsys):
    b = _budget(0.05)
    time.sleep(0.1)
    with pytest.raises(errors.KliError) as info:
        _call(budget=b)
    assert info.value.exit_code == 7
    assert capsys.readouterr().err == ""


def test_b_cancelled_budget_is_130_without_prompting(tty, capsys):
    cancel = Cancellation()
    cancel.mark()
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget(5.0, cancel=cancel))
    assert info.value.exit_code == 130
    assert capsys.readouterr().err == ""


def test_b_the_callers_deadline_is_used_not_a_default(tty):
    start = time.monotonic()
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget(0.4))
    assert info.value.exit_code == 7 and time.monotonic() - start < 3.0


def test_u_no_terminal_is_input_required_without_prompting(monkeypatch, capsys):
    monkeypatch.setattr(existing, "_stdin_is_tty", lambda: False)
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget())
    assert info.value.exit_code == 8 and info.value.code == "INPUT_REQUIRED"
    assert capsys.readouterr().err == ""


def test_u_worker_thread_is_input_required(monkeypatch):
    monkeypatch.setattr(existing, "_stdin_is_tty", lambda: True)
    result = {}

    def worker():
        try:
            _call(budget=_budget())
        except errors.KliError as e:
            result["code"] = (e.code, e.exit_code)
    t = threading.Thread(target=worker)
    t.start()
    t.join(5)
    assert result["code"] == ("INPUT_REQUIRED", 8)


# ---------------------------------------------------------------------------
# Section I: interrupt and the dispatch bridge observer
# ---------------------------------------------------------------------------

def test_i_sigint_during_the_read_is_interrupted_130(tty):
    before = signal.getsignal(signal.SIGINT)
    threading.Timer(0.1, lambda: os.kill(os.getpid(), signal.SIGINT)).start()
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget())
    assert info.value.exit_code == 130 and info.value.code == "INTERRUPTED"
    assert signal.getsignal(signal.SIGINT) is before


def test_i_inside_the_bridge_observer_sigint_marks_the_token_and_restores(tty):
    """kli's _dispatch_upgraded installs services.runtime.sigint_observer (flag only)
    around the adapter; the facade nests inside it and restores it exactly."""
    cancel = Cancellation()
    outer = signal.getsignal(signal.SIGINT)
    with runtime.sigint_observer(cancel):
        inside = signal.getsignal(signal.SIGINT)
        threading.Timer(0.1, lambda: os.kill(os.getpid(), signal.SIGINT)).start()
        with pytest.raises(errors.KliError) as info:
            _call(budget=_budget(5.0, cancel=cancel))
        assert info.value.exit_code == 130 and cancel.requested
        assert signal.getsignal(signal.SIGINT) is inside and runtime.observer_active()
    assert signal.getsignal(signal.SIGINT) is outer and not runtime.observer_active()


def test_i_success_inside_the_bridge_observer_restores_its_handler(tty):
    cancel = Cancellation()
    with runtime.sigint_observer(cancel):
        inside = signal.getsignal(signal.SIGINT)
        _type_later(tty["master"], "1\n")
        assert _call(budget=_budget(5.0, cancel=cancel)) == "1"
        assert signal.getsignal(signal.SIGINT) is inside and not cancel.requested


# ---------------------------------------------------------------------------
# Section L: the secret path and the legacy prompt are unchanged
# ---------------------------------------------------------------------------

def test_l_prompt_passcode_still_reads_with_echo_off(tty, capsys):
    slave, master = tty["slave"], tty["master"]
    seen = {}

    def snapshot_then_type():
        seen["echo"] = bool(termios.tcgetattr(slave)[3] & termios.ECHO)
        os.write(master, b"pw-W30-test\n")
    threading.Timer(0.1, snapshot_then_type).start()
    assert existing.prompt_passcode(budget=_budget()) == "pw-W30-test"
    assert seen["echo"] is False
    assert capsys.readouterr().err == "Passcode: \n"


def test_l_legacy_prompt_and_reader_keep_their_contract(tty):
    _type_later(tty["master"], "legacy-W30\n")
    assert existing._prompt("Passcode: ", _budget()) == "legacy-W30"
    _type_later(tty["master"], b"\xff legacy\r\r\n")
    assert existing._read_secret("Passcode: ", time.monotonic() + 5) == "\ufffd legacy"


def test_l_no_store_class_is_needed(monkeypatch, tty):
    for name in ("Habery", "Keeper", "Configer", "Baser"):
        monkeypatch.setattr(existing, name, None)
    _type_later(tty["master"], "1\n")
    assert _call(budget=_budget()) == "1"
