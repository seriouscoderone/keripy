# -*- encoding: utf-8 -*-
"""
tests.cli.commands.test_status module

W-23 (P2-T1-reads @ 16d4a755; architect W-25/A1-A9): ``kli status`` through
the upgraded adapter, against scratch stores with both heads isolated.
Human output must equal the legacy printIdentifier layout (and the legacy
--verbose history) for the same store; machine output is one validated
envelope; selection, admission and failures are typed (B8).
"""
import json
import os

import pytest

from tests.cli.services.test_identifiers_read import (PASSCODE, FAKE_GROUP, build, cli, envelope,  # noqa: F401
                                                      scratch, secret_file)


def legacy_status(capsys, name, alias, verbose=False, bran=None):
    """The legacy rendering: printIdentifier plus the --verbose block of the
    pre-W-23 handler, run on a writable Habery after the CLI read."""
    from keri.app import habbing
    from keri.cli.common.displaying import printIdentifier
    from keri.core.serdering import SerderKERI
    capsys.readouterr()
    hby = habbing.Habery(name=name, temp=False, bran=bran, free=True)
    try:
        hab = hby.habByName(alias)
        printIdentifier(hby, hab.pre)
        if verbose:
            print("\nWitnesses:\t")
            for idx, wit in enumerate(hab.kever.wits):
                print(f"\t{idx+1}. {wit}")
            print()
            for msg in hab.db.clonePreIter(pre=hab.pre, fn=0):
                print(SerderKERI(raw=msg).pretty(size=10000))
                print()
    finally:
        hby.close()
    return capsys.readouterr().out


@pytest.mark.parametrize("verbose", [False, True])
def test_human_output_equals_the_legacy_layout(cli, capsys, verbose):
    build("t", aliases=("a1", "a2"), rotate=1, interact=1)
    argv = ["status", "--name", "t", "--alias", "a1"] + (["--verbose"] if verbose else [])
    rc, out, err = cli(*argv)
    assert rc == 0 and err == ""
    assert out == legacy_status(capsys, "t", "a1", verbose=verbose)


def test_the_only_identifier_is_selected_without_alias(cli, capsys):
    pres = build("t", aliases=("only",))
    rc, out, _ = cli("status", "--name", "t")
    assert rc == 0 and out == legacy_status(capsys, "t", "only")
    rec = envelope(cli("status", "--name", "t", "--output", "json")[1], ("status",))
    assert rec["data"]["prefix"] == pres["only"] and rec["meta"]["keystore"] == "t"


def test_json_carries_the_verbose_history(cli):
    build("t", aliases=("a1",), rotate=1)
    rec = envelope(cli("status", "--name", "t", "--alias", "a1", "-V", "--output", "json")[1], ("status",))
    assert [e["t"] for e in rec["data"]["history"]] == ["icp", "rot"]


def test_pending_group_human_view(cli):
    pres = build("t", aliases=("a1",), group=True)
    rc, out, _ = cli("status", "--name", "t", "--alias", "grp")
    assert rc == 0
    assert out == (f"Identifier: {FAKE_GROUP}\nSeq No:\t0\nGroup Identifier\n"
                   f"    Local Identifier:  {pres['a1']} \u2718 Not Anchored\n\n")


@pytest.mark.parametrize("argv,code,exit_code", [
    (["--alias", "zz"], "ALIAS_NOT_FOUND", 3),
    ([], "ALIAS_REQUIRED", 8),
])
def test_selection_failures_are_typed(cli, argv, code, exit_code):
    build("t", aliases=("a1", "a2"))
    rc, out, err = cli("status", "--name", "t", *argv)
    assert rc == exit_code and out == "" and f"[{code}]" in err and "zz" not in err
    rec = envelope(cli("status", "--name", "t", *argv, "--output", "json")[1], ("status",))
    assert rec["error"]["code"] == code and rec["meta"]["exit_code"] == exit_code


def test_empty_keystore_is_no_identifiers(cli):
    build("t", aliases=())
    rc, _, err = cli("status", "--name", "t")
    assert rc == 3 and "[NO_IDENTIFIERS]" in err


def test_missing_keystore_is_not_found_and_creates_nothing(cli, scratch):
    rc, out, err = cli("status", "--name", "ghost")
    assert rc == 3 and out == "" and "[KEYSTORE_NOT_FOUND]" in err
    assert not any("ghost" in d for d, _, _ in os.walk(scratch.root))


def test_encrypted_store_admission(cli, tmp_path):
    build("e", bran=PASSCODE)
    assert cli("status", "--name", "e")[0] == 8
    assert cli("status", "--name", "e", "--passcode-file", secret_file(tmp_path, PASSCODE))[0] == 0
    rc, _, err = cli("status", "--name", "e", "--passcode-file", secret_file(tmp_path, "X" + PASSCODE[1:], "bad"))
    assert rc == 4 and "[KEYSTORE_AUTH_FAILED]" in err and PASSCODE[1:] not in err


def test_environment_selects_the_keystore_by_presence(cli, monkeypatch):
    build("t", aliases=("only",))
    monkeypatch.setenv("KLI_KEYSTORE_NAME", "t")
    assert cli("status")[0] == 0
    monkeypatch.setenv("KLI_KEYSTORE_NAME", "")
    assert cli("status")[0] == 2                    # present but empty: invalid, never silently ignored
    assert cli("status", "--name", "t")[0] == 0     # explicit value wins


def test_legacy_handler_raises_the_typed_error(scratch):
    """Direct callers of the legacy entry get the failure, not a printed line
    and a silent success (B8)."""
    import importlib
    mod = importlib.import_module("keri.cli.commands.status")
    from keri.cli.common.errors import KliError
    build("t", aliases=("a1",))
    args = mod.parser.parse_args(["--name", "t", "--alias", "zz"])
    with pytest.raises(KliError) as info:
        _drive(mod.handler(args)[0])
    assert info.value.code == "ALIAS_NOT_FOUND"


def _drive(doer):
    from hio.base import doing
    doist = doing.Doist(tock=0.01, real=False, limit=1.0)
    doist.do(doers=[doer])


def test_describe_imports_no_handler_store_or_scheduler(tmp_path):
    import subprocess
    import sys
    code = ("import sys; from keri.cli import kli; rc = kli.main(['status', '--describe']);"
            "bad = [m for m in ('keri.cli.commands.status', 'keri.cli.services.identifiers', 'keri.db.basing',"
            " 'keri.app.habbing', 'hio.base.doing') if m in sys.modules]; print('RC', rc, bad, file=sys.stderr)")
    env = {k: v for k, v in os.environ.items() if not k.startswith("KLI_")}
    env["DYLD_FALLBACK_LIBRARY_PATH"] = "/opt/homebrew/lib"
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=tmp_path, env=env,
                       stdin=subprocess.DEVNULL, timeout=60)
    assert "RC 0 []" in r.stderr, r.stderr
    assert json.loads(r.stdout)["path"] == ["status"]


def test_machine_output_has_no_ansi_even_when_colour_is_forced(cli, monkeypatch):
    build("t", aliases=("a1",), group=True)
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("CLICOLOR_FORCE", "1")
    for argv in (["--alias", "grp"], ["--alias", "zz"]):
        rc, out, err = cli("status", "--name", "t", *argv, "--output", "json")
        assert "\x1b[" not in out and "\x1b[" not in err
        envelope(out, ("status",))


def test_dry_run_and_invalid_names_are_usage_errors(cli):
    build("t")
    assert cli("status", "--name", "t", "--dry-run", "--output", "json")[0] == 2
    for bad in ("a/b", "..", "x\x00y"):
        rc, out, _ = cli("status", "--name", bad, "--output", "json")
        assert rc == 2 and envelope(out, ("status",))["error"]["category"] == "usage"


def test_passcode_from_a_file_descriptor(cli):
    build("e", bran=PASSCODE)
    r, w = os.pipe()
    os.write(w, (PASSCODE + "\n").encode())
    os.close(w)
    try:
        rc, out, err = cli("status", "--name", "e", "--passcode-fd", str(r), "--output", "json")
    finally:
        try:
            os.close(r)
        except OSError:
            pass
    assert rc == 0 and PASSCODE not in out and PASSCODE not in err
    assert envelope(out, ("status",))["data"]["alias"] == "a1"


# ---------------------------------------------------------------------------
# Interactive passcode (W-25/A5 through the public W-26 prompt_passcode)
# ---------------------------------------------------------------------------

class ScriptedPrompt:
    """Stands in for the approved facade to test adapter policy: records each
    call and its budget, returns the scripted answers or raises their error."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.budgets = []

    def __call__(self, *, budget):
        self.budgets.append(budget)
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer


@pytest.fixture
def scripted(monkeypatch):
    from keri.cli.common import existing

    def install(*answers):
        prompt = ScriptedPrompt(*answers)
        monkeypatch.setattr(existing, "prompt_passcode", prompt)
        return prompt
    return install


WRONG = "X" + PASSCODE[1:]


@pytest.mark.parametrize("leaf,argv", [("status", []), ("list", []), ("aid", ["--alias", "a1"]),
                                       ("event", ["--alias", "a1", "--said"]), ("version", [])])
def test_encrypted_human_read_prompts_once_on_the_invocation_budget(cli, scripted, leaf, argv):
    build("e", bran=PASSCODE)
    prompt = scripted(PASSCODE)
    rc, out, err = cli(leaf, "--name", "e", *argv)
    assert rc == 0 and len(prompt.budgets) == 1 and PASSCODE not in out + err


def test_three_attempts_in_total_then_auth_failure(cli, scripted):
    build("e", bran=PASSCODE)
    prompt = scripted(WRONG, WRONG, WRONG, PASSCODE)
    rc, out, err = cli("status", "--name", "e")
    assert rc == 4 and "[KEYSTORE_AUTH_FAILED]" in err and len(prompt.budgets) == 3
    assert len({id(b) for b in prompt.budgets}) == 1              # one budget across every attempt
    assert WRONG not in out + err


def test_a_later_correct_attempt_succeeds(cli, scripted, capsys):
    build("e", bran=PASSCODE, aliases=("only",))
    prompt = scripted(WRONG, PASSCODE)
    rc, out, _ = cli("status", "--name", "e")
    assert rc == 0 and len(prompt.budgets) == 2
    assert out == legacy_status(capsys, "e", "only", bran=PASSCODE)


@pytest.mark.parametrize("extra", [["--non-interactive"], ["--output", "json"]])
def test_no_prompt_when_non_interactive_or_machine(cli, scripted, extra):
    build("e", bran=PASSCODE)
    prompt = scripted(PASSCODE)
    rc, _, _ = cli("status", "--name", "e", *extra)
    assert rc == 8 and prompt.budgets == []


def test_a_selected_source_that_fails_is_never_replaced_by_a_prompt(cli, scripted, monkeypatch, tmp_path):
    build("e", bran=PASSCODE)
    prompt = scripted(PASSCODE)
    monkeypatch.setenv("KLI_KEYSTORE_PASSCODE", WRONG)
    assert cli("status", "--name", "e")[0] == 4
    monkeypatch.delenv("KLI_KEYSTORE_PASSCODE")
    assert cli("status", "--name", "e", "--passcode-file", secret_file(tmp_path, WRONG))[0] == 4
    assert prompt.budgets == []


def test_unencrypted_store_never_prompts(cli, scripted):
    build("u")
    prompt = scripted(PASSCODE)
    assert cli("status", "--name", "u")[0] == 0 and prompt.budgets == []


def test_prompt_errors_keep_their_category(cli, scripted):
    from keri.cli.common import errors
    build("e", bran=PASSCODE)
    scripted(errors.timeout_error("SECRET_READ_TIMEOUT"))
    assert cli("status", "--name", "e")[0] == 7
    scripted(errors.interrupted_error())
    assert cli("status", "--name", "e")[0] == 130


@pytest.fixture
def tty(monkeypatch):
    """The approved facade on a real pseudo-terminal (as tests/cli/common/test_prompt_passcode.py)."""
    import pty
    from keri.cli.common import existing
    master, slave = pty.openpty()
    monkeypatch.setattr(existing, "_stdin_is_tty", lambda: True)
    real = existing._read_secret_bytes
    monkeypatch.setattr(existing, "_read_secret_bytes",
                        lambda prompt, deadline, fd=0, now=None, **kw: real(prompt, deadline, fd=slave, now=now, **kw))
    yield master
    for fd in (master, slave):
        try:
            os.close(fd)
        except OSError:
            pass


def test_real_terminal_prompt_reads_the_passcode(cli, tty):
    import threading
    build("e", bran=PASSCODE, aliases=("only",))
    threading.Timer(0.1, lambda: os.write(tty, (PASSCODE + "\n").encode())).start()
    rc, out, err = cli("status", "--name", "e")
    assert rc == 0 and out.startswith("Alias: \tonly\n") and PASSCODE not in out + err


def test_real_terminal_eof_is_input_required(cli, tty):
    import threading
    build("e", bran=PASSCODE)
    threading.Timer(0.1, lambda: os.write(tty, b"\x04")).start()       # ^D on an empty line
    rc, _, err = cli("status", "--name", "e")
    assert rc == 8 and "[INPUT_REQUIRED]" in err
