# -*- encoding: utf-8 -*-
"""
W-24 / P2-T1-mutations: CLI tests for the Tier-1 lifecycle leaves.

Every store, lock root and output destination is under pytest's tmp_path
(the shared ``scratch``/``cli`` fixtures patch every head before first
construction). Generated secrets are test-local and read back from their
private file; they are never printed by the tests.
"""
import json
import os
import stat
import subprocess
import sys

import pytest

from keri.cli.services import lifecycle
from tests.cli.services.test_identifiers_read import cli, envelope, scratch   # noqa: F401  (fixtures)

GENERATORS = [(("salt",), "salt"), (("passcode", "generate"), "passcode")]


@pytest.fixture
def no_rng(monkeypatch):
    """Fail the test if any secret is generated."""
    monkeypatch.setattr(lifecycle, "generate_secret",
                        lambda kind: (_ for _ in ()).throw(AssertionError("secret generated")))


def _private_dir(tmp_path, name="out"):
    d = tmp_path / name
    d.mkdir(mode=0o700)
    return d


# ---------------------------------------------------------------------------
# salt / passcode generate (ADR-003 §4, H-3 #211, architect #1596/#1597)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("path,kind", GENERATORS)
@pytest.mark.parametrize("extra", [["--output", "json"], [], ["--non-interactive"]])
def test_no_destination_needs_input_before_any_secret(cli, no_rng, path, kind, extra):
    rc, out, err = cli(*extra, *path)
    assert rc == 8
    if extra[:1] == ["--output"]:
        rec = envelope(out, path)
        assert rec["error"]["code"] == "INPUT_REQUIRED" and rec["error"]["details"]["argument"] == "--write-file"
    else:
        assert out == "" and "[INPUT_REQUIRED]" in err and "--write-file" in err


@pytest.mark.parametrize("path,kind", GENERATORS)
def test_json_publishes_and_returns_metadata_only(cli, tmp_path, path, kind):
    dest = _private_dir(tmp_path) / "secret"
    rc, out, err = cli("--output", "json", *path, "--write-file", str(dest))
    assert rc == 0, err
    rec = envelope(out, path)
    assert rec["data"] == {"kind": kind, "path": str(dest), "mode": "0600", "written": True}
    assert stat.S_IMODE(os.stat(dest).st_mode) == 0o600
    secret = dest.read_text().strip()
    assert secret and secret not in out + err


@pytest.mark.parametrize("path,kind", GENERATORS)
def test_human_publishes_without_showing_the_secret(cli, tmp_path, path, kind):
    dest = _private_dir(tmp_path) / "secret"
    rc, out, err = cli(*path, "--write-file", str(dest))
    assert rc == 0 and out == f"wrote {dest} (mode 0600)\n"
    assert dest.read_text().strip() not in out + err


@pytest.mark.parametrize("path,kind", GENERATORS)
def test_publication_failures_keep_publisher_categories(cli, tmp_path, path, kind):
    taken = tmp_path / "taken"
    taken.write_text("keep\n")
    rc, out, _ = cli("--output", "json", *path, "--write-file", str(taken))
    assert rc == 5 and envelope(out, path)["error"]["code"] == "DESTINATION_EXISTS"
    assert taken.read_text() == "keep\n"
    shared = tmp_path / "shared"
    shared.mkdir()
    os.chmod(shared, 0o777)
    rc, out, _ = cli("--output", "json", *path, "--write-file", str(shared / "f"))
    assert rc == 4 and envelope(out, path)["error"]["code"] == "DESTINATION_DIR_UNSAFE"
    assert os.listdir(shared) == []
    rc, out, _ = cli("--output", "json", *path, "--write-file", str(tmp_path / "absent" / "f"))
    assert rc == 3 and envelope(out, path)["error"]["code"] == "DESTINATION_DIR_NOT_FOUND"
    rc, out, _ = cli("--output", "json", *path, "--write-file", str(tmp_path) + "/")
    assert rc == 2


def test_incomplete_publication_is_internal_and_keeps_the_file(cli, tmp_path, monkeypatch):
    from keri.cli.services import secrets
    real = os.fsync
    monkeypatch.setattr(secrets.os, "fsync",
                        lambda fd: (_ for _ in ()).throw(OSError("x")) if stat.S_ISDIR(os.fstat(fd).st_mode)
                        else real(fd))
    dest = _private_dir(tmp_path) / "secret"
    rc, out, _ = cli("--output", "json", "salt", "--write-file", str(dest))
    rec = envelope(out, ("salt",))
    assert rc == 1 and rec["error"]["code"] == "PUBLICATION_INCOMPLETE" and rec["error"]["retryable"] is False
    assert rec["error"]["partial_state"]["local"] == "changed"
    assert rec["error"]["partial_state"]["cleanup"] == "failed"
    assert dest.exists() and dest.read_text().strip() not in out


@pytest.mark.parametrize("path,kind", GENERATORS)
def test_legacy_route_publishes_or_prints(scratch, tmp_path, capsys, path, kind):
    import importlib
    from hio.base import doing
    mod = importlib.import_module("keri.cli.commands." + ".".join(path))
    dest = _private_dir(tmp_path) / "secret"
    args = mod.parser.parse_args(["--write-file", str(dest)])
    doing.Doist(limit=1.0, tock=0.03125, real=False).do(doers=mod.handler(args))
    assert capsys.readouterr().out == "" and stat.S_IMODE(os.stat(dest).st_mode) == 0o600
    doing.Doist(limit=1.0, tock=0.03125, real=False).do(doers=mod.handler(mod.parser.parse_args([])))
    line = capsys.readouterr().out
    assert line.endswith("\n") and len(line.strip()) == (24 if kind == "salt" else 21)


@pytest.mark.skipif(sys.platform == "win32", reason="pty")
@pytest.mark.parametrize("path,kind", GENERATORS)
def test_real_terminal_shows_the_legacy_line(tmp_path, path, kind):
    """stdin and stdout are one pseudo-terminal: the raw legacy line, plus the
    fixed stderr recommendation; nothing is written to disk."""
    import pty
    master, slave = pty.openpty()
    env = {k: v for k, v in os.environ.items() if not k.startswith("KLI_")}
    import pysodium
    # HOME is scratch; keep the already-loaded libsodium findable for the child
    # (macOS find_library falls back to ~/lib when DYLD_* was stripped by SIP)
    env.update(HOME=str(tmp_path), NO_COLOR="1",
               DYLD_FALLBACK_LIBRARY_PATH=os.path.dirname(os.path.realpath(pysodium.sodium._name)))
    proc = subprocess.Popen([sys.executable, "-m", "keri.cli.kli", *path], stdin=slave, stdout=slave,
                            stderr=subprocess.PIPE, env=env, cwd=str(tmp_path))
    os.close(slave)
    chunks = []
    while True:
        try:
            data = os.read(master, 1024)
        except OSError:
            break
        if not data:
            break
        chunks.append(data)
    os.close(master)
    _, err = proc.communicate(timeout=60)
    assert proc.returncode == 0, err
    line = b"".join(chunks).decode().strip()
    if kind == "salt":
        from keri.core import Salter
        assert len(line) == 24 and Salter(qb64=line).qb64 == line
    else:
        assert len(line) == 21 and set(line) <= set(lifecycle.PASSCODE_CHARS)
    assert b"prefer --write-file" in err
    assert not (tmp_path / ".keri").exists() and not (tmp_path / "keri").exists()


def test_generators_describe_their_contract(cli):
    for path, kind in GENERATORS:
        rc, out, _ = cli("--output", "json", *path, "--describe")
        assert rc == 0
        doc = json.loads(out)["data"]
        assert doc["mutability"] == "local-write" and doc["effects"] == ["read", "local-write"]
        assert doc["features"] == ["--write-file"]
        assert doc["parameters"][0]["flags"] == ["--write-file"]


# ---------------------------------------------------------------------------
# oobi generate (readonly; HTTPS wins when both rows exist, F-25)
# ---------------------------------------------------------------------------

from tests.cli.services.test_lifecycle import build_endpoints, nontrans   # noqa: E402
from tests.cli.services.test_identifiers_read import PASSCODE, secret_file   # noqa: E402

OG = ("oobi", "generate")


def test_oobi_generate_json_and_human_witness_lines(cli, scratch):
    pres = build_endpoints("e", wit_locs={"w1": [("http", "http://w1/"), ("https", "https://w1")],
                                          "w2": [("http", "http://w2")]})
    before = scratch.snapshot("e")
    rc, out, _ = cli("--output", "json", *OG, "--name", "e", "--alias", "w", "--role", "witness")
    data = envelope(out, OG)["data"]
    assert rc == 0 and [o["url"] for o in data["oobis"]] == [f"https://w1/oobi/{pres['w']}/witness",
                                                             f"http://w2/oobi/{pres['w']}/witness"]
    rc, out, err = cli(*OG, "--name", "e", "--alias", "w", "--role", "witness")
    assert rc == 0 and out == (f"https://w1/oobi/{pres['w']}/witness\n"
                               f"http://w2/oobi/{pres['w']}/witness\n")
    assert scratch.snapshot("e") == before


def test_oobi_generate_controller_missing_keeps_the_legacy_message(cli, scratch):
    pres = build_endpoints("e")
    rc, out, _ = cli(*OG, "--name", "e", "--alias", "m", "--role", "controller")
    assert rc == 0 and out == f"m identifier {pres['m']} does not have any controller endpoints\n"
    rc, out, _ = cli("--output", "json", *OG, "--name", "e", "--alias", "m", "--role", "controller")
    rec = envelope(out, OG)
    assert rc == 0 and rec["data"]["complete"] is False and rec["warnings"][0]["code"] == "ENDPOINT_MISSING"


def test_oobi_generate_mailbox_lines(cli, scratch):
    a, nourl = sorted(nontrans(f"mb-{i}") for i in range(2))
    pres = build_endpoints("e", mailboxes=[(a, True, None, [("https", "https://a")]), (nourl, True, True, [])])
    rc, out, _ = cli(*OG, "--name", "e", "--alias", "w", "--role", "mailbox")
    assert rc == 0 and out == (f"https://a/oobi/{pres['w']}/mailbox/{a}\n"
                               f"w identifier {pres['w']} does not have any mailbox endpoints\n")


@pytest.mark.parametrize("argv,code,exit_code", [
    (["--alias", "m", "--role", "witness"], "NO_WITNESSES", 3),
    (["--role", "witness"], "ALIAS_REQUIRED", 8),
    (["--alias", "w", "--role", "watcher"], "INVALID_ARGUMENT", 2),
])
def test_oobi_generate_typed_failures(cli, scratch, argv, code, exit_code):
    build_endpoints("e")
    rc, out, _ = cli("--output", "json", *OG, "--name", "e", *argv)
    assert rc == exit_code and envelope(out, OG)["error"]["code"] == code


def test_oobi_generate_encrypted_admission(cli, scratch, tmp_path):
    pres = build_endpoints("e", bran=PASSCODE, ctrl_locs=[("http", "http://c")])
    assert cli("--output", "json", *OG, "--name", "e", "--alias", "w", "--role", "controller")[0] == 8
    rc, out, _ = cli(*OG, "--name", "e", "--alias", "w", "--role", "controller",
                     "--passcode-file", secret_file(tmp_path, PASSCODE))
    assert rc == 0 and out == f"http://c/oobi/{pres['w']}/controller\n"


def test_oobi_generate_legacy_route_raises_typed_errors(scratch, capsys):
    import importlib
    from hio.base import doing
    from keri.cli.common.errors import KliError
    pres = build_endpoints("e", ctrl_locs=[("http", "http://c")])
    mod = importlib.import_module("keri.cli.commands.oobi.generate")
    run = lambda argv: doing.Doist(limit=1.0, tock=0.03125, real=False).do(doers=mod.handler(mod.parser.parse_args(argv)))
    run(["--name", "e", "--alias", "w", "--role", "controller"])
    assert capsys.readouterr().out == f"http://c/oobi/{pres['w']}/controller\n"
    with pytest.raises(KliError) as raised:
        run(["--name", "e", "--alias", "m", "--role", "witness"])
    assert raised.value.code == "NO_WITNESSES"


# ---------------------------------------------------------------------------
# sign (readonly Keeper path; no KEL event; H-10 preview refused)
# ---------------------------------------------------------------------------

from tests.cli.services.test_lifecycle import build_signers, legacy_signatures   # noqa: E402


def test_sign_json_and_human_match_legacy(cli, scratch, tmp_path):
    pres = build_signers("s")
    before = scratch.snapshot("s")
    rc, out, err = cli("--output", "json", "sign", "--name", "s", "--alias", "a1", "--text", "hello")
    data = envelope(out, ("sign",))["data"]
    assert rc == 0 and data["prefix"] == pres["a1"] and "hello" not in out + err
    rc, out, _ = cli("sign", "--name", "s", "--alias", "a1", "--text", "hello")
    assert scratch.snapshot("s") == before
    expected = legacy_signatures("s", "a1", b"hello")
    assert data["signatures"] == expected
    assert out == "".join(f"{i + 1}. {s}\n" for i, s in enumerate(expected))


def test_sign_file_payload_uses_legacy_text_mode_bytes(cli, scratch, tmp_path):
    build_signers("s")
    f = tmp_path / "data.txt"
    f.write_bytes(b"line one\r\nline two\n")
    rc, out, _ = cli("--output", "json", "sign", "--name", "s", "--alias", "a1", "--text", "@" + str(f))
    assert rc == 0
    assert envelope(out, ("sign",))["data"]["signatures"] == legacy_signatures("s", "a1", b"line one\nline two\n")


@pytest.mark.parametrize("argv,code,exit_code", [
    (["--alias", "a1", "--text", "@/nonexistent/file"], "INPUT_FILE_NOT_FOUND", 3),
    (["--alias", "zz", "--text", "x"], "ALIAS_NOT_FOUND", 3),
    (["--alias", "a1", "--text", "x", "--dry-run"], "PREVIEW_UNSUPPORTED", 2),
    (["--text", "x"], "MISSING_ARGUMENT", 2),
])
def test_sign_typed_failures(cli, scratch, argv, code, exit_code):
    build_signers("s")
    rc, out, _ = cli("--output", "json", "sign", "--name", "s", *argv)
    rec = envelope(out, ("sign",))
    assert rc == exit_code and rec["error"]["code"] in (code, "INVALID_ARGUMENT" if code == "MISSING_ARGUMENT" else code)


def test_sign_dry_run_is_refused_before_anything_is_read(cli, scratch, monkeypatch):
    import importlib
    shared = importlib.import_module("keri.cli.commands.verify")
    monkeypatch.setattr(shared, "read_payload", lambda *a, **k: (_ for _ in ()).throw(AssertionError("read")))
    monkeypatch.setattr(shared, "keystore_inputs", lambda *a, **k: (_ for _ in ()).throw(AssertionError("open")))
    assert cli("--output", "json", "sign", "--name", "absent", "--alias", "a", "--text", "@/x", "--dry-run")[0] == 2


def test_sign_group_is_unsupported(cli, scratch):
    from tests.cli.services.test_identifiers_read import build
    build("g", aliases=("a1",), group=True)
    rc, out, _ = cli("--output", "json", "sign", "--name", "g", "--alias", "grp", "--text", "x")
    assert rc == 2 and envelope(out, ("sign",))["error"]["code"] == "SIGNING_UNSUPPORTED"


def test_sign_encrypted_store_with_passcode_file(cli, scratch, tmp_path):
    build_signers("e", bran=PASSCODE)
    assert cli("--output", "json", "sign", "--name", "e", "--alias", "a1", "--text", "x")[0] == 8
    rc, out, _ = cli("sign", "--name", "e", "--alias", "a1", "--text", "x",
                     "--passcode-file", secret_file(tmp_path, PASSCODE))
    assert rc == 0 and out.startswith("1. ") and PASSCODE not in out


def test_sign_legacy_route(scratch, capsys):
    import importlib
    from hio.base import doing
    from keri.cli.common.errors import KliError
    build_signers("s")
    mod = importlib.import_module("keri.cli.commands.sign")
    run = lambda argv: doing.Doist(limit=1.0, tock=0.03125, real=False).do(doers=mod.handler(mod.parser.parse_args(argv)))
    run(["--name", "s", "--alias", "a1", "--text", "hi"])
    assert capsys.readouterr().out == "".join(f"{i + 1}. {s}\n" for i, s in
                                              enumerate(legacy_signatures("s", "a1", b"hi")))
    with pytest.raises(KliError) as raised:
        run(["--name", "s", "--alias", "a1", "--text", "hi", "--dry-run"])
    assert raised.value.code == "PREVIEW_UNSUPPORTED"


# ---------------------------------------------------------------------------
# verify (current keys, each signature on its own; repeated -s needs W-32's
# one-token-per-occurrence append for array-valued arity-1 parameters)
# ---------------------------------------------------------------------------

def _two_key_signer(name):
    """A single-controller identifier with two current keys, for two indexed signatures."""
    from keri.app import habbing
    from tests.cli.services.test_identifiers_read import SALT
    hby = habbing.Habery(name=name, temp=False, salt=SALT, free=True)
    try:
        hab = hby.makeHab(name="k2", transferable=True, icount=2, isith="1", ncount=2, nsith="1")
        sigs = [s.qb64 for s in hab.sign(ser=b"msg", verfers=hab.kever.verfers, indexed=True)]
        return hab.pre, sigs
    finally:
        hby.close()


def test_verify_w32_json_and_human_with_repeated_signatures(cli, scratch):
    pre, sigs = _two_key_signer("v")
    before = scratch.snapshot("v")
    rc, out, _ = cli("--output", "json", "verify", "--name", "v", "--prefix", pre, "--text", "msg",
                     "-s", sigs[0], "-s", sigs[1])
    data = envelope(out, ("verify",))["data"]
    assert rc == 0 and data["signatures"] == [{"index": 0, "valid": True}, {"index": 1, "valid": True}]
    rc, out, _ = cli("verify", "--name", "v", "--prefix", pre, "--text", "msg", "-s", sigs[0], "-s", sigs[1])
    assert rc == 0 and out == "Signature 1 is valid.\nSignature 2 is valid.\n"
    assert scratch.snapshot("v") == before


def test_verify_w32_one_token_per_occurrence(cli, scratch):
    """An unflagged second signature is not consumed by -s (architect #1663/#1664)."""
    pre, sigs = _two_key_signer("v")
    rc, _, _ = cli("--output", "json", "verify", "--name", "v", "--prefix", pre, "--text", "msg", "-s", sigs[0],
                   sigs[1])
    assert rc == 2


@pytest.mark.parametrize("payload,exit_code,code", [("other", 9, "SIGNATURE_INVALID"),
                                                    ("@/nonexistent", 3, "INPUT_FILE_NOT_FOUND")])
def test_verify_w32_failures(cli, scratch, payload, exit_code, code):
    pre, sigs = _two_key_signer("v")
    rc, out, _ = cli("--output", "json", "verify", "--name", "v", "--prefix", pre, "--text", payload, "-s", sigs[0])
    rec = envelope(out, ("verify",))
    assert rc == exit_code and rec["error"]["code"] == code and rec["data"] is None


def test_verify_legacy_route_appends_and_raises(scratch, capsys):
    import importlib
    from hio.base import doing
    from keri.cli.common.errors import KliError
    pre, sigs = _two_key_signer("v")
    mod = importlib.import_module("keri.cli.commands.verify")
    run = lambda argv: doing.Doist(limit=1.0, tock=0.03125, real=False).do(doers=mod.handler(mod.parser.parse_args(argv)))
    run(["--name", "v", "--prefix", pre, "--text", "msg", "-s", sigs[0], "-s", sigs[1]])
    assert capsys.readouterr().out == "Signature 1 is valid.\nSignature 2 is valid.\n"
    with pytest.raises(KliError) as raised:
        run(["--name", "v", "--prefix", pre, "--text", "changed", "-s", sigs[0]])
    assert raised.value.code == "SIGNATURE_INVALID" and raised.value.exit_code == 9


# ---------------------------------------------------------------------------
# oobi clean (pending OOBI resolution queue; ADR-004 approval)
# ---------------------------------------------------------------------------

from tests.cli.services.test_lifecycle import Q1, Q2, build_queue, logical   # noqa: E402

OC = ("oobi", "clean")


@pytest.fixture
def choices(monkeypatch):
    """Scripted answers for the W-30 bounded choice prompt (the adapter
    never calls raw input())."""
    from keri.cli.common import existing
    asked, answers = [], []

    def prompt_choice(*, prompt, options, budget):
        assert budget is not None
        asked.append((prompt, tuple(options)))
        return answers.pop(0)

    monkeypatch.setattr(existing, "prompt_choice", prompt_choice, raising=False)
    monkeypatch.setattr("builtins.input", lambda *a: (_ for _ in ()).throw(AssertionError("raw input")))
    return asked, answers


def _pending(name):
    return [k.decode() for k, _ in logical(name)[b"oobis."]]


def test_oobi_clean_dry_run_then_token_removes_one_row(cli, scratch):
    build_queue("q")
    before = scratch.snapshot("q")
    rc, out, _ = cli("--output", "json", *OC, "--name", "q", "--oobi", Q1, "--dry-run")
    rec = envelope(out, OC)
    assert rc == 10 and rec["meta"]["dry_run"] is True and scratch.snapshot("q") == before
    token = rec["data"]["confirm_token"]
    assert rec["data"]["plan"]["anchors"][0]["store"] == "escrow"
    rc, out, _ = cli("--output", "json", *OC, "--name", "q", "--oobi", Q1, "--confirm-token", token)
    assert rc == 0 and envelope(out, OC)["data"] == {"oobi": Q1, "deleted": True}
    assert _pending("q") == [Q2]
    rc, out, _ = cli("--output", "json", *OC, "--name", "q", "--oobi", Q1, "--confirm-token", token)
    assert rc == 5 and envelope(out, OC)["error"]["code"] == "STALE_CONFIRMATION"


def test_oobi_clean_yes_and_human_lines(cli, scratch):
    build_queue("q")
    rc, out, _ = cli(*OC, "--name", "q", "--oobi", Q2, "--yes")
    assert rc == 0 and out == "OOBI deleted\n" and _pending("q") == [Q1]


@pytest.mark.parametrize("argv,exit_code,code", [
    (["--oobi", Q1], 8, "CONFIRMATION_REQUIRED"),
    ([], 8, "INPUT_REQUIRED"),
    (["--oobi", Q1, "--yes", "--dry-run"], 2, "INVALID_ARGUMENT"),
    (["--oobi", "http://absent/oobi", "--yes"], 3, "OOBI_NOT_FOUND"),
    (["--oobi", Q1, "--confirm-token", "v1.bad"], 5, "STALE_CONFIRMATION"),
])
def test_oobi_clean_machine_refusals_change_nothing(cli, scratch, argv, exit_code, code):
    build_queue("q")
    before = scratch.snapshot("q")
    rc, out, _ = cli("--output", "json", *OC, "--name", "q", *argv)
    assert rc == exit_code and envelope(out, OC)["error"]["code"] == code
    assert scratch.snapshot("q") == before


def test_oobi_clean_non_interactive_human_needs_flags(cli, scratch, choices):
    build_queue("q")
    assert cli("--non-interactive", *OC, "--name", "q")[0] == 8
    assert cli("--non-interactive", *OC, "--name", "q", "--oobi", Q1)[0] == 8
    assert choices[0] == [] and _pending("q") == sorted([Q1, Q2])


def test_oobi_clean_human_w30_choose_then_confirm(cli, scratch, choices):
    asked, answers = choices
    build_queue("q")
    urls = sorted([Q1, Q2])
    answers += ["2", "yes"]
    rc, out, _ = cli(*OC, "--name", "q")
    assert rc == 0, out
    assert out.startswith("The following OOBIs are pending resolution (enter number to delete):\n"
                          f"\t1: {urls[0]}\n\t2: {urls[1]}\n")
    assert out.endswith("OOBI deleted\n") and '"confirm_token"' in out
    assert [a[1] for a in asked] == [("1", "2"), ("yes", "no")]
    assert _pending("q") == [urls[0]]


def test_oobi_clean_human_w30_decline_deletes_nothing(cli, scratch, choices):
    asked, answers = choices
    build_queue("q")
    before = scratch.snapshot("q")
    answers += ["no"]
    rc, _, err = cli(*OC, "--name", "q", "--oobi", Q1)
    assert rc == 8 and "CONFIRMATION_DECLINED" in err and scratch.snapshot("q") == before


def test_oobi_clean_human_empty_queue_keeps_the_legacy_line(cli, scratch, choices):
    build_queue("q", urls=())
    rc, out, _ = cli(*OC, "--name", "q")
    assert rc == 0 and out == "No OOBIs waiting resolution\n" and choices[0] == []


def test_oobi_clean_legacy_route(scratch, capsys):
    import importlib
    from hio.base import doing
    from keri.cli.common.errors import KliError
    build_queue("q")
    mod = importlib.import_module("keri.cli.commands.oobi.clean")
    run = lambda argv: doing.Doist(limit=1.0, tock=0.03125, real=False).do(doers=mod.parser.parse_args(argv).handler(
        mod.parser.parse_args(argv)))
    with pytest.raises(KliError) as raised:
        run(["--name", "q"])
    assert raised.value.code == "INPUT_REQUIRED"
    assert capsys.readouterr().out.startswith("The following OOBIs are pending resolution")
    with pytest.raises(KliError) as raised:
        run(["--name", "q", "--oobi", Q1])
    assert raised.value.code == "CONFIRMATION_REQUIRED"
    run(["--name", "q", "--oobi", Q1, "--yes"])
    assert capsys.readouterr().out == "OOBI deleted\n" and _pending("q") == [Q2]
