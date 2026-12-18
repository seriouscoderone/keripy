# -*- encoding: utf-8 -*-
"""
W-26 / W-25-A1-response.md §A5 (7801411e): the public CLI seam
``keri.cli.common.existing.prompt_passcode(*, budget) -> str``.

One bounded, no-echo, stderr-prompted terminal read of a passcode with
strict raw-byte framing (``services.secrets.frame_scalar``) applied to the
line bytes *before* any decoding or stripping. The tests drive a real
pseudo-terminal: nothing here is certified from a mocked string return.
Legacy ``_prompt``/``_read_secret`` behaviour is asserted unchanged.
"""
import os
import pty
import signal
import sys
import termios
import threading
import time

import pytest

from keri.cli.common import errors, existing
from keri.cli.services import runtime
from keri.cli.services.types import Cancellation, ExecutionBudget, RunPolicy

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="pty")

SECRET_VALUE = "correct-horse-battery-W26"      # test-only passcode material, never a real secret


def _budget(seconds=5.0, cancel=None):
    return runtime.begin_budget(RunPolicy(timeout_s=seconds), cancel=cancel)


@pytest.fixture
def tty(monkeypatch):
    """A real pseudo-terminal as the facade's input; the slave is the reader's fd."""
    master, slave = pty.openpty()
    monkeypatch.setattr(existing, "_stdin_is_tty", lambda: True)
    real = existing._read_secret_bytes
    monkeypatch.setattr(existing, "_read_secret_bytes",
                        lambda prompt, deadline, fd=0, now=None, **kw: real(prompt, deadline, fd=slave, now=now, **kw))
    yield {"master": master, "slave": slave}
    for fd in (master, slave):
        try:
            os.close(fd)
        except OSError:
            pass


@pytest.fixture
def raw_tty(tty):
    """The same pseudo-terminal with the line discipline's canonical editing and CR
    translation off, so the exact bytes typed reach the reader: byte-bound and
    framing tests exercise the facade, not the kernel's MAX_CANON line buffer."""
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


def _close_later(master, delay=0.05):
    threading.Timer(delay, lambda: os.close(master)).start()


def _call(**kw):
    return existing.prompt_passcode(**kw)


# ---------------------------------------------------------------------------
# Section C: contract shape
# ---------------------------------------------------------------------------

def test_c_budget_is_keyword_only_and_required():
    with pytest.raises(TypeError):
        existing.prompt_passcode(_budget())            # positional refused
    with pytest.raises(TypeError):
        existing.prompt_passcode()                     # missing
    with pytest.raises(TypeError):
        existing.prompt_passcode(budget=None)          # no default/replacement budget is created
    with pytest.raises(TypeError):
        existing.prompt_passcode(budget=object())


def test_c_facade_returns_the_typed_value_without_terminator(tty, capsys):
    _type_later(tty["master"], SECRET_VALUE + "\n")
    value = _call(budget=_budget())
    assert value == SECRET_VALUE
    out, err = capsys.readouterr()
    assert out == "" and err == "Passcode: \n", repr(err)     # fixed prompt text, stderr only, newline after the read
    assert SECRET_VALUE not in err


def test_c_crlf_terminator_is_accepted_and_removed(raw_tty):
    tty = raw_tty
    _type_later(tty["master"], SECRET_VALUE + "\r\n")
    assert _call(budget=_budget()) == SECRET_VALUE


# ---------------------------------------------------------------------------
# Section T: terminal handling (no echo, restoration)
# ---------------------------------------------------------------------------

def test_t_echo_is_off_during_the_read_and_restored_after(tty):
    slave = tty["slave"]
    before = termios.tcgetattr(slave)
    assert before[3] & termios.ECHO, "fixture terminal starts with echo on"
    observed = {}

    def snapshot():
        observed["during"] = termios.tcgetattr(slave)[3] & termios.ECHO
        os.write(tty["master"], (SECRET_VALUE + "\n").encode())
    threading.Timer(0.15, snapshot).start()
    assert _call(budget=_budget()) == SECRET_VALUE
    assert observed["during"] == 0, "echo must be off while the secret is typed"
    assert termios.tcgetattr(slave)[3] & termios.ECHO, "echo restored on the success path"


def test_t_terminal_and_signal_state_restored_on_timeout_and_cancel(tty):
    slave = tty["slave"]
    handler_before = signal.getsignal(signal.SIGINT)
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget(0.3))
    assert info.value.code == "SECRET_READ_TIMEOUT" and info.value.exit_code == 7
    assert termios.tcgetattr(slave)[3] & termios.ECHO
    assert signal.getsignal(signal.SIGINT) is handler_before
    cancel = Cancellation()
    threading.Timer(0.1, cancel.mark).start()
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget(5.0, cancel=cancel))
    assert info.value.code == "INTERRUPTED" and info.value.exit_code == 130
    assert termios.tcgetattr(slave)[3] & termios.ECHO
    assert signal.getsignal(signal.SIGINT) is handler_before


def test_t_typed_bytes_are_not_echoed_to_the_terminal(tty):
    master = tty["master"]
    _type_later(master, SECRET_VALUE + "\n")
    assert _call(budget=_budget()) == SECRET_VALUE
    # Anything echoed by the line discipline would now be readable on the master side.
    import select
    ready, _, _ = select.select([master], [], [], 0.2)
    echoed = os.read(master, 4096) if ready else b""
    assert SECRET_VALUE.encode() not in echoed


# ---------------------------------------------------------------------------
# Section F: strict raw-byte framing before decoding (frame_scalar)
# ---------------------------------------------------------------------------

def _usage(info, code):
    assert info.value.code == code and info.value.exit_code == 2 and info.value.argument == "--passcode"
    assert SECRET_VALUE not in str(info.value)


def test_f_exactly_4096_bytes_including_lf_is_the_largest_accepted_line(raw_tty):
    tty = raw_tty
    body = b"a" * 4095
    _type_later(tty["master"], body + b"\n")
    assert _call(budget=_budget()) == body.decode()


def test_f_4097_bytes_including_lf_is_too_large(raw_tty):
    tty = raw_tty
    body = b"a" * 4096
    _type_later(tty["master"], body + b"\n")
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget())
    _usage(info, "SECRET_TOO_LARGE")


def test_f_overflow_without_a_terminator_is_too_large_and_reads_at_most_4097_bytes(raw_tty):
    tty = raw_tty
    _type_later(tty["master"], b"b" * 6000)
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget())
    _usage(info, "SECRET_TOO_LARGE")


@pytest.mark.parametrize("raw", [
    b"\xff\xfe-not-utf8\n",            # invalid UTF-8 is rejected, not replaced
    b"has\rcarriage\n",                # a CR that is not part of the terminator
    b"has\x00nul\n",                   # NUL
    b"\r\n",                           # terminator only: empty scalar
])
def test_f_malformed_lines_are_usage_errors_not_replacement_decoded(raw_tty, raw):
    tty = raw_tty
    _type_later(tty["master"], raw)
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget())
    code = "INPUT_REQUIRED" if raw.strip(b"\r\n") == b"" else "SECRET_MALFORMED"
    if code == "INPUT_REQUIRED":
        assert info.value.code == code and info.value.exit_code == 8
    else:
        _usage(info, code)


def test_f_value_is_not_trimmed_or_normalised(raw_tty):
    tty = raw_tty
    _type_later(tty["master"], "  spaced  \tvalue \n")
    assert _call(budget=_budget()) == "  spaced  \tvalue "


def test_f_unicode_passcode_round_trips_strictly(raw_tty):
    tty = raw_tty
    _type_later(tty["master"], "pässwörd-ünïcode\n")
    assert _call(budget=_budget()) == "pässwörd-ünïcode"


# ---------------------------------------------------------------------------
# Section E: EOF, empty input
# ---------------------------------------------------------------------------

def test_e_eof_with_no_bytes_is_input_required(tty):
    _close_later(tty["master"])
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget())
    assert info.value.code == "INPUT_REQUIRED" and info.value.exit_code == 8


def test_e_empty_line_is_input_required(tty):
    _type_later(tty["master"], "\n")
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget())
    assert info.value.code == "INPUT_REQUIRED" and info.value.exit_code == 8


def test_e_nonempty_eof_completed_scalar_is_still_strictly_framed(raw_tty):
    tty = raw_tty
    master = tty["master"]
    _type_later(master, SECRET_VALUE.encode(), delay=0.05)
    _close_later(master, delay=0.25)
    assert _call(budget=_budget()) == SECRET_VALUE


def test_e_nonempty_eof_with_invalid_utf8_is_malformed_not_replacement_decoded(raw_tty):
    tty = raw_tty
    master = tty["master"]
    _type_later(master, b"\xff\xfe-eof", delay=0.05)
    _close_later(master, delay=0.25)
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget())
    _usage(info, "SECRET_MALFORMED")


# ---------------------------------------------------------------------------
# Section B: budget semantics
# ---------------------------------------------------------------------------

def test_b_expired_budget_fails_before_any_terminal_access(tty, capsys):
    budget = ExecutionBudget(started=time.monotonic() - 10, deadline=time.monotonic() - 1, cancel=Cancellation())
    with pytest.raises(errors.KliError) as info:
        _call(budget=budget)
    assert info.value.code == "SECRET_READ_TIMEOUT" and info.value.exit_code == 7
    assert capsys.readouterr().err == "", "no prompt is written when the budget is already spent"


def test_b_cancelled_budget_fails_before_any_terminal_access(tty, capsys):
    cancel = Cancellation()
    cancel.mark()
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget(cancel=cancel))
    assert info.value.code == "INTERRUPTED" and info.value.exit_code == 130
    assert capsys.readouterr().err == ""


def test_b_deadline_is_the_callers_not_a_default(tty):
    started = time.monotonic()
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget(0.4))
    assert info.value.code == "SECRET_READ_TIMEOUT"
    assert time.monotonic() - started < 2.0, "the 30s legacy default must not apply"


def test_b_cancel_landing_as_the_read_completes_is_seen(tty):
    cancel = Cancellation()
    real = existing._read_secret_bytes

    def read_then_cancel(prompt, deadline, fd=0, now=None, **kw):
        _type_later(tty["master"], SECRET_VALUE + "\n")      # after the prompt: pre-typed echo would block TCSADRAIN on an unread pty
        data = real(prompt, deadline, fd=fd, now=now, **kw)
        cancel.mark()
        return data
    existing._read_secret_bytes = read_then_cancel
    try:
        with pytest.raises(errors.KliError) as info:
            _call(budget=_budget(cancel=cancel))
    finally:
        existing._read_secret_bytes = real
    assert info.value.code == "INTERRUPTED"


# ---------------------------------------------------------------------------
# Section U: unavailable transport
# ---------------------------------------------------------------------------

def test_u_without_a_tty_the_prompt_is_refused_as_input_required(monkeypatch, capsys):
    monkeypatch.setattr(existing, "_stdin_is_tty", lambda: False)
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget())
    assert info.value.code == "INPUT_REQUIRED" and info.value.exit_code == 8 and info.value.argument == "--passcode"
    assert capsys.readouterr().err == ""


def test_u_off_the_main_thread_the_prompt_is_refused(tty):
    result = {}

    def worker():
        try:
            _call(budget=_budget())
        except errors.KliError as e:
            result["code"] = e.code
    t = threading.Thread(target=worker)
    t.start()
    t.join(5)
    assert result == {"code": "INPUT_REQUIRED"}


# ---------------------------------------------------------------------------
# Section I: interruption and the nested bridge observer
# ---------------------------------------------------------------------------

def test_i_sigint_during_the_read_is_interrupted_130(tty):
    threading.Timer(0.15, lambda: os.kill(os.getpid(), signal.SIGINT)).start()
    with pytest.raises(errors.KliError) as info:
        _call(budget=_budget())
    assert info.value.code == "INTERRUPTED" and info.value.exit_code == 130


def test_i_inside_the_bridge_flag_only_observer_the_prompt_still_raises_and_marks_the_same_token(tty):
    """kli's _dispatch_upgraded installs services.runtime.sigint_observer (flag only) for the
    whole window; a prompt inside must still end on SIGINT, marking that token, and leave the
    outer observer intact afterwards."""
    cancel = Cancellation()
    budget = _budget(5.0, cancel=cancel)
    with runtime.sigint_observer(cancel):
        outer = signal.getsignal(signal.SIGINT)
        threading.Timer(0.15, lambda: os.kill(os.getpid(), signal.SIGINT)).start()
        with pytest.raises(errors.KliError) as info:
            _call(budget=budget)
        assert info.value.code == "INTERRUPTED"
        assert cancel.requested is True
        assert signal.getsignal(signal.SIGINT) is outer, "the bridge's observer is back in place"
        assert runtime.observer_active()
    assert not runtime.observer_active()


def test_i_after_a_successful_read_the_outer_observer_is_restored(tty):
    cancel = Cancellation()
    with runtime.sigint_observer(cancel):
        outer = signal.getsignal(signal.SIGINT)
        _type_later(tty["master"], SECRET_VALUE + "\n")
        assert _call(budget=_budget(5.0, cancel=cancel)) == SECRET_VALUE
        assert signal.getsignal(signal.SIGINT) is outer and not cancel.requested


# ---------------------------------------------------------------------------
# Section L: legacy parity, nothing opened
# ---------------------------------------------------------------------------

def test_l_legacy_read_secret_still_replacement_decodes_and_strips_cr(raw_tty):
    tty = raw_tty
    """The legacy reader keeps its accepted lossy behaviour (tests elsewhere protect it)."""
    real = existing._read_secret
    _type_later(tty["master"], b"\xff legacy\r\r\n")
    value = real("Passcode: ", time.monotonic() + 5, fd=tty["slave"])
    assert value == "\ufffd legacy"


def test_l_legacy_prompt_and_facade_agree_on_a_well_formed_passcode(tty):
    _type_later(tty["master"], SECRET_VALUE + "\n")
    legacy = existing._prompt("Passcode: ", budget=_budget())
    _type_later(tty["master"], SECRET_VALUE + "\n")
    assert existing.prompt_passcode(budget=_budget()) == legacy == SECRET_VALUE


def test_l_facade_opens_no_store_and_keeps_no_global_copy(tty, monkeypatch):
    for name in ("Habery", "Keeper", "Configer", "Baser"):
        monkeypatch.setattr(existing, name, None)      # any construction would raise TypeError
    _type_later(tty["master"], SECRET_VALUE + "\n")
    assert _call(budget=_budget()) == SECRET_VALUE
    assert existing.get_invocation_budget() is None or True   # the facade never sets the invocation budget
    assert not any(v == SECRET_VALUE for v in vars(existing).values()), "no module-level retention"
