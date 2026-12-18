# -*- encoding: utf-8 -*-
"""
tests.cli.common.test_secrets module

W-6 (P2): bounded secret loading, framing, redacted bundle and atomic
publication (ADR-003 §2-4, §6). Test secrets are throwaway constants.
"""
import fcntl
import json
import os
import stat
import threading
import time

import pytest

from keri.cli.services import secrets

TOKEN = "AbCdEfGhIjKlMnOpQrStU"  # throwaway 21-char test value, not a real passcode


def _deadline(seconds=5.0):
    return time.monotonic() + seconds


# ---------------------------------------------------------------------------
# framing
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("raw, expected", [
    (b"abc", "abc"),
    (b"abc\n", "abc"),
    (b"abc\r\n", "abc"),
    (b"  a b  ", "  a b  "),          # spaces preserved
    ("héllo".encode("utf-8"), "héllo"),
])
def test_frame_scalar_accepts(raw, expected):
    assert secrets.frame_scalar(raw) == expected


@pytest.mark.parametrize("raw", [
    b"", b"\n", b"\r\n", b"a\nb", b"a\rb", b"a\n\n", b"a\x00b", b"\xff\xfe", b"abc\r",
])
def test_frame_scalar_rejects(raw):
    with pytest.raises(secrets.SecretSourceError) as info:
        secrets.frame_scalar(raw)
    assert info.value.kind == "invalid_input"
    assert info.value.code == "SECRET_MALFORMED"


def test_frame_scalar_byte_bound_is_exactly_4096():
    assert len(secrets.frame_scalar(b"x" * 4095 + b"\n")) == 4095
    assert len(secrets.frame_scalar(b"x" * 4096)) == 4096
    with pytest.raises(secrets.SecretSourceError) as info:
        secrets.frame_scalar(b"x" * 4097)
    assert info.value.code == "SECRET_TOO_LARGE"


def test_load_literal_applies_same_framing():
    assert secrets.load_literal("abc\n") == "abc"
    with pytest.raises(secrets.SecretSourceError):
        secrets.load_literal("")


# ---------------------------------------------------------------------------
# SecretBundle
# ---------------------------------------------------------------------------

def test_secret_bundle_is_redacted_everywhere():
    bundle = secrets.SecretBundle(passcode=TOKEN)
    assert bundle.get("passcode") == TOKEN
    assert bundle.get("salt") is None
    assert bundle.slots() == ("passcode",)
    assert repr(bundle) == "SecretBundle(<redacted>)"
    assert str(bundle) == "SecretBundle(<redacted>)"
    assert TOKEN not in repr(vars(bundle)) if hasattr(bundle, "__dict__") else True
    assert not hasattr(bundle, "__dict__")
    with pytest.raises(TypeError):
        json.dumps(bundle)
    other = secrets.SecretBundle(passcode=TOKEN)
    assert bundle != other            # identity comparison, never value comparison
    bundle.clear()
    assert bundle.get("passcode") is None


# ---------------------------------------------------------------------------
# files
# ---------------------------------------------------------------------------

@pytest.fixture
def secret_file(tmp_path):
    def make(content=TOKEN + "\n", mode=0o600, name="pc"):
        path = tmp_path / name
        path.write_bytes(content.encode("utf-8") if isinstance(content, str) else content)
        os.chmod(path, mode)
        return str(path)
    return make


def test_load_file_reads_safe_regular_file(secret_file):
    assert secrets.load_file(secret_file(), deadline=_deadline()) == TOKEN


def test_load_file_missing_is_missing_resource(tmp_path):
    with pytest.raises(secrets.SecretSourceError) as info:
        secrets.load_file(str(tmp_path / "absent"), deadline=_deadline())
    assert info.value.kind == "missing_resource"
    assert info.value.code == "SECRET_FILE_NOT_FOUND"


@pytest.mark.parametrize("mode", [0o640, 0o400, 0o700, 0o4600])
def test_load_file_rejects_wrong_mode(secret_file, mode):
    with pytest.raises(secrets.SecretSourceError) as info:
        secrets.load_file(secret_file(mode=mode), deadline=_deadline())
    assert info.value.kind == "authentication"
    assert info.value.code == "SECRET_FILE_UNSAFE"


def test_load_file_rejects_final_symlink(secret_file, tmp_path):
    target = secret_file()
    link = tmp_path / "link"
    os.symlink(target, link)
    with pytest.raises(secrets.SecretSourceError) as info:
        secrets.load_file(str(link), deadline=_deadline())
    assert info.value.code == "SECRET_FILE_UNSAFE"


def test_load_file_rejects_symlinked_directory_component(secret_file, tmp_path):
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    inner = real_dir / "pc"
    inner.write_text(TOKEN + "\n")
    os.chmod(inner, 0o600)
    os.symlink(real_dir, tmp_path / "alias")
    with pytest.raises(secrets.SecretSourceError) as info:
        secrets.load_file(str(tmp_path / "alias" / "pc"), deadline=_deadline())
    assert info.value.code == "SECRET_FILE_UNSAFE"


def test_load_file_rejects_fifo_and_directory(tmp_path):
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo, 0o600)
    with pytest.raises(secrets.SecretSourceError) as info:
        secrets.load_file(str(fifo), deadline=_deadline())
    assert info.value.code == "SECRET_FILE_UNSAFE"
    d = tmp_path / "dir"
    d.mkdir(mode=0o700)
    with pytest.raises(secrets.SecretSourceError) as info:
        secrets.load_file(str(d), deadline=_deadline())
    assert info.value.code == "SECRET_FILE_UNSAFE"


def test_load_file_too_large_and_malformed(secret_file):
    with pytest.raises(secrets.SecretSourceError) as info:
        secrets.load_file(secret_file(content="x" * 4097), deadline=_deadline())
    assert info.value.code == "SECRET_TOO_LARGE"
    with pytest.raises(secrets.SecretSourceError) as info:
        secrets.load_file(secret_file(content=b"a\x00b"), deadline=_deadline())
    assert info.value.code == "SECRET_MALFORMED"


def test_load_file_error_messages_carry_no_path_or_oserror_text(tmp_path):
    with pytest.raises(secrets.SecretSourceError) as info:
        secrets.load_file(str(tmp_path / "nope-secret-name"), deadline=_deadline())
    text = str(info.value) + repr(info.value) + repr(info.value.args)
    assert "nope-secret-name" not in text
    assert "No such file" not in text


# ---------------------------------------------------------------------------
# descriptors
# ---------------------------------------------------------------------------

def test_load_fd_regular_file_preserves_caller_descriptor(secret_file):
    path = secret_file()
    fd = os.open(path, os.O_RDONLY)
    try:
        flags_before = fcntl.fcntl(fd, fcntl.F_GETFL)
        assert secrets.load_fd(fd, deadline=_deadline()) == TOKEN
        assert fcntl.fcntl(fd, fcntl.F_GETFL) == flags_before
        os.fstat(fd)                                   # still open
        assert os.lseek(fd, 0, os.SEEK_CUR) == len(TOKEN) + 1   # consumed, documented
    finally:
        os.close(fd)


def test_load_fd_pipe_reads_to_eof():
    r, w = os.pipe()
    os.write(w, (TOKEN + "\n").encode())
    os.close(w)
    try:
        assert secrets.load_fd(r, deadline=_deadline()) == TOKEN
    finally:
        os.close(r)


def test_load_fd_open_pipe_times_out_on_deadline():
    r, w = os.pipe()
    os.write(w, b"partial")
    try:
        start = time.monotonic()
        with pytest.raises(secrets.SecretSourceError) as info:
            secrets.load_fd(r, deadline=time.monotonic() + 0.3)
        assert info.value.kind == "deadline"
        assert info.value.code == "SECRET_READ_TIMEOUT"
        assert time.monotonic() - start < 2.0
    finally:
        os.close(w)
        os.close(r)


def test_load_fd_refuses_stdout_stderr_negative_and_tty():
    for fd in (1, 2, -1):
        with pytest.raises(secrets.SecretSourceError) as info:
            secrets.load_fd(fd, deadline=_deadline())
        assert info.value.kind in ("invalid_input", "authentication")
    if os.isatty(0):
        pytest.skip("stdin is a tty in this run")
    master, slave = os.openpty()
    try:
        with pytest.raises(secrets.SecretSourceError) as info:
            secrets.load_fd(slave, deadline=_deadline())
        assert info.value.code == "SECRET_FD_UNSAFE"
    finally:
        os.close(master)
        os.close(slave)


def test_load_fd_regular_file_wrong_mode_rejected(secret_file):
    fd = os.open(secret_file(mode=0o644), os.O_RDONLY)
    try:
        with pytest.raises(secrets.SecretSourceError) as info:
            secrets.load_fd(fd, deadline=_deadline())
        assert info.value.code == "SECRET_FD_UNSAFE"
    finally:
        os.close(fd)


def test_load_fd_pipe_over_4096_rejected():
    r, w = os.pipe()

    def writer():
        os.write(w, b"x" * 4097)
        os.close(w)
    t = threading.Thread(target=writer)
    t.start()
    try:
        with pytest.raises(secrets.SecretSourceError) as info:
            secrets.load_fd(r, deadline=_deadline())
        assert info.value.code == "SECRET_TOO_LARGE"
    finally:
        t.join()
        os.close(r)


# ---------------------------------------------------------------------------
# witness code map
# ---------------------------------------------------------------------------

AID1 = "BBilc4-L3tFUnfM_wJr4S4OJanAv_VmF_dJNN6vkf2Ha"
AID2 = "BLskRTInXnMxWaGqcpSyMgo0nYbalW99cGZESrz3zapM"


def test_load_code_map_accepts_object_with_valid_aids():
    text = json.dumps({AID1: "code-one", AID2: "code-two"})
    codes = secrets.load_code_map(text)
    assert dict(codes) == {AID1: "code-one", AID2: "code-two"}
    with pytest.raises(TypeError):
        codes["x"] = "y"


@pytest.mark.parametrize("text", [
    "[]", '"s"', "{}", '{"not-an-aid": "c"}', json.dumps({AID1: ""}), json.dumps({AID1: 1}),
    json.dumps({AID1: {"nested": "c"}}), '{"%s": "a", "%s": "b"}' % (AID1, AID1),
])
def test_load_code_map_rejects(text):
    with pytest.raises(secrets.SecretSourceError) as info:
        secrets.load_code_map(text)
    assert info.value.kind == "invalid_input"


# ---------------------------------------------------------------------------
# publication
# ---------------------------------------------------------------------------

def test_publish_secret_file_atomic_no_clobber(tmp_path):
    dest = tmp_path / "out" / "salt.txt"
    dest.parent.mkdir(mode=0o700)
    result = secrets.publish_secret_file(str(dest), TOKEN)
    assert dict(result) == {"path": str(dest), "mode": "0600", "written": True,
                            "staging_removed": True, "synced": True, "dir_closed": True}
    assert dest.read_bytes() == (TOKEN + "\n").encode()
    assert stat.S_IMODE(dest.stat().st_mode) == 0o600
    assert sorted(os.listdir(dest.parent)) == ["salt.txt"]     # no staging left
    with pytest.raises(secrets.SecretSourceError) as info:
        secrets.publish_secret_file(str(dest), "other")
    assert info.value.kind == "invalid_state"
    assert info.value.code == "DESTINATION_EXISTS"
    assert dest.read_bytes() == (TOKEN + "\n").encode()


def test_publish_secret_file_rejects_symlink_destination_and_unsafe_dir(tmp_path):
    d = tmp_path / "d"
    d.mkdir(mode=0o700)
    real = d / "real"
    real.write_text("keep\n")
    os.symlink(real, d / "link")
    with pytest.raises(secrets.SecretSourceError) as info:
        secrets.publish_secret_file(str(d / "link"), TOKEN)
    assert info.value.code == "DESTINATION_EXISTS"
    assert real.read_text() == "keep\n"
    loose = tmp_path / "loose"
    loose.mkdir(mode=0o777)
    os.chmod(loose, 0o777)
    with pytest.raises(secrets.SecretSourceError) as info:
        secrets.publish_secret_file(str(loose / "x"), TOKEN)
    assert info.value.code == "DESTINATION_DIR_UNSAFE"


def test_publish_secret_file_cleans_staging_on_injected_link_failure(tmp_path, monkeypatch):
    d = tmp_path / "d"
    d.mkdir(mode=0o700)
    real_link = os.link

    def boom(*args, **kwargs):
        raise OSError(5, "injected")
    monkeypatch.setattr(secrets.os, "link", boom)
    with pytest.raises(secrets.SecretSourceError) as info:
        secrets.publish_secret_file(str(d / "x"), TOKEN)
    assert info.value.code == "PUBLICATION_FAILED"
    assert "injected" not in str(info.value) + repr(info.value.args)
    assert os.listdir(d) == []
    monkeypatch.setattr(secrets.os, "link", real_link)


def test_publish_secret_file_reports_post_link_cleanup_failures_without_hiding_publication(tmp_path, monkeypatch):
    d = tmp_path / "d"
    d.mkdir(mode=0o700)
    real_unlink, real_fsync = os.unlink, os.fsync

    def no_unlink(*args, **kwargs):
        raise OSError(5, "injected")
    monkeypatch.setattr(secrets.os, "unlink", no_unlink)
    result = secrets.publish_secret_file(str(d / "x"), TOKEN)
    assert dict(result)["written"] is True and dict(result)["staging_removed"] is False
    assert (d / "x").read_bytes() == (TOKEN + "\n").encode()
    assert len(os.listdir(d)) == 2            # the staging name is reported, not silently retried
    monkeypatch.setattr(secrets.os, "unlink", real_unlink)

    def no_fsync(fd):
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode):
            raise OSError(5, "injected")
        return real_fsync(fd)
    monkeypatch.setattr(secrets.os, "fsync", no_fsync)
    result = secrets.publish_secret_file(str(d / "y"), TOKEN)
    assert dict(result)["written"] is True and dict(result)["synced"] is False
    assert dict(result)["staging_removed"] is True
    assert (d / "y").read_bytes() == (TOKEN + "\n").encode()
    monkeypatch.setattr(secrets.os, "fsync", real_fsync)


# ===========================================================================
# Adapter section (Task 6): keri.cli.common.secrets, Parsery, existing.py
# ===========================================================================

import argparse
import hashlib
import signal
import time as _time

from hio.base import filing

from keri.app import configing, habbing, keeping, notifying, storing
from keri.cli.common import errors
from keri.cli.common import secrets as csecrets
from keri.cli.common import existing, parsing
from keri.cli.services import runtime as sruntime
from keri.cli.services.types import RunPolicy
from keri.core import Salter
from keri.db import basing
from keri.vdr import eventing as veventing

ENV_PC = "KLI_KEYSTORE_PASSCODE"
PASSCODE = "DoB26Fj4x9LboAFWJra17O"      # 22 chars, throwaway test value (hyphen-free)
SALT_QB64 = Salter(raw=b"0123456789abcdef").qb64


def budget(seconds=5.0):
    return sruntime.begin_budget(RunPolicy(timeout_s=seconds))


@pytest.fixture
def roots(tmp_path, monkeypatch):
    for key in (ENV_PC, "KLI_KEYSTORE_NAME", "KLI_KEYSTORE_BASE"):
        monkeypatch.delenv(key, raising=False)
    primary, alt = tmp_path / "primary", tmp_path / "alt"
    for klas in (keeping.Keeper, basing.Baser, veventing.Reger, configing.Configer, notifying.Noter,
                 storing.Mailboxer):
        monkeypatch.setattr(klas, "HeadDirPath", str(primary))
        monkeypatch.setattr(klas, "AltHeadDirPath", str(alt))
    opened = []
    original = filing.Filer.reopen

    def recording(self, *a, **k):
        r = original(self, *a, **k)
        opened.append(self.path)
        return r
    monkeypatch.setattr(filing.Filer, "reopen", recording)
    yield str(primary)
    for p in opened:
        assert os.path.realpath(p).startswith(os.path.realpath(str(tmp_path)) + os.sep), p


# ---------------------------------------------------------------------------
# Parsery
# ---------------------------------------------------------------------------

def test_parsery_keystore_never_captures_env_passcode(monkeypatch):
    monkeypatch.setenv(ENV_PC, PASSCODE)
    parser = argparse.ArgumentParser(parents=[parsing.Parsery.keystore()])
    args = parser.parse_args(["--name", "x"])
    assert args.bran is None
    # the file/fd slots are runtime flags owned by the entrypoint bridge, not by the leaf parser
    assert not hasattr(args, "bran_file") and not hasattr(args, "bran_fd")
    values = csecrets.runtime_slot_values({"passcode-file": "/p", "passcode-fd": "7"})
    assert values == {"bran_file": "/p", "bran_fd": 7}
    with pytest.raises(errors.KliError) as info:
        csecrets.runtime_slot_values({"passcode-fd": "abc"})
    assert info.value.code == "INVALID_ARGUMENT" and info.value.argument == "--passcode-fd"


def test_parsery_keystore_keeps_name_base_env_defaults(monkeypatch):
    monkeypatch.setenv("KLI_KEYSTORE_NAME", "envname")
    monkeypatch.setenv("KLI_KEYSTORE_BASE", "envbase")
    parser = argparse.ArgumentParser(parents=[parsing.Parsery.keystore()])
    args = parser.parse_args([])
    assert args.name == "envname" and args.base == "envbase"


# ---------------------------------------------------------------------------
# slot resolution
# ---------------------------------------------------------------------------

def ns(**kwa):
    base = dict(bran=None, bran_file=None, bran_fd=None)
    base.update(kwa)
    return argparse.Namespace(**base)


def test_resolve_passcode_explicit_beats_env_and_warns_on_argv(monkeypatch):
    env = {ENV_PC: "envvalue-not-used-123"}
    value, warnings = csecrets.resolve_passcode(ns(bran=PASSCODE), env=env, budget=budget(), interactive=False)
    assert value == PASSCODE
    assert [w["code"] for w in warnings] == ["SECRET_ON_ARGV"]
    text = json.dumps(warnings)
    assert PASSCODE not in text and "envvalue" not in text and "--passcode-file" in text


def test_resolve_passcode_env_fallback_without_warning():
    value, warnings = csecrets.resolve_passcode(ns(), env={ENV_PC: PASSCODE}, budget=budget(), interactive=False)
    assert value == PASSCODE and warnings == ()


def test_resolve_passcode_empty_env_is_selected_and_fails_without_fallback():
    with pytest.raises(errors.KliError) as info:
        csecrets.resolve_passcode(ns(), env={ENV_PC: ""}, budget=budget(), interactive=False)
    assert info.value.code == "SECRET_MALFORMED" and info.value.exit_code == 2
    assert info.value.argument == "--passcode"


def test_resolve_passcode_conflicting_sources_is_usage_error():
    with pytest.raises(errors.KliError) as info:
        csecrets.resolve_passcode(ns(bran=PASSCODE, bran_file="/x"), env={}, budget=budget(), interactive=False)
    assert info.value.code == "SECRET_SOURCE_CONFLICT" and info.value.exit_code == 2
    assert PASSCODE not in str(info.value.to_error_object())


def test_resolve_passcode_file_and_dash_means_stdin(tmp_path, monkeypatch):
    f = tmp_path / "pc"
    f.write_text(PASSCODE + "\n")
    os.chmod(f, 0o600)
    value, warnings = csecrets.resolve_passcode(ns(bran_file=str(f)), env={ENV_PC: "ignored"}, budget=budget(),
                                                interactive=False)
    assert value == PASSCODE and warnings == ()
    r, w = os.pipe()
    os.write(w, (PASSCODE + "\n").encode())
    os.close(w)
    monkeypatch.setattr(csecrets, "_STDIN_FD", r)
    try:
        value, _ = csecrets.resolve_passcode(ns(bran_file="-"), env={}, budget=budget(), interactive=False)
    finally:
        os.close(r)
    assert value == PASSCODE


def test_resolve_passcode_file_errors_map_to_typed_errors(tmp_path):
    with pytest.raises(errors.KliError) as info:
        csecrets.resolve_passcode(ns(bran_file=str(tmp_path / "absent")), env={}, budget=budget(), interactive=False)
    assert info.value.code == "SECRET_FILE_NOT_FOUND" and info.value.exit_code == 3
    assert info.value.argument == "--passcode-file" and info.value.resource_type == "file"
    f = tmp_path / "loose"
    f.write_text(PASSCODE)
    os.chmod(f, 0o644)
    with pytest.raises(errors.KliError) as info:
        csecrets.resolve_passcode(ns(bran_file=str(f)), env={}, budget=budget(), interactive=False)
    assert info.value.code == "SECRET_FILE_UNSAFE" and info.value.exit_code == 4
    assert str(tmp_path) not in json.dumps(info.value.to_error_object())


def test_resolve_passcode_fd_timeout_uses_shared_budget():
    r, w = os.pipe()
    try:
        start = _time.monotonic()
        with pytest.raises(errors.KliError) as info:
            csecrets.resolve_passcode(ns(bran_fd=r), env={}, budget=budget(0.3), interactive=False)
        assert info.value.code == "SECRET_READ_TIMEOUT" and info.value.exit_code == 7
        assert _time.monotonic() - start < 2.0
    finally:
        os.close(w)
        os.close(r)


def test_resolve_passcode_absent_everywhere_returns_none():
    value, warnings = csecrets.resolve_passcode(ns(), env={}, budget=budget(), interactive=False)
    assert value is None and warnings == ()


# ---------------------------------------------------------------------------
# H-12 guard and setupHby compatibility
# ---------------------------------------------------------------------------

def make_store(name, bran=None, roots=None):
    hby = habbing.Habery(name=name, base="", temp=False, salt=SALT_QB64, bran=bran, free=True)
    hby.makeHab(name="a")
    hby.close()


def ks_digest(primary, name):
    with open(os.path.join(primary, "keri", "ks", name, "data.mdb"), "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def poison_habery(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("Habery must not be constructed")
    monkeypatch.setattr(habbing, "Habery", boom)
    monkeypatch.setattr(existing, "Habery", boom)


def test_guard_unencrypted_store_with_selected_passcode_is_not_applicable(roots, monkeypatch):
    make_store("plain")
    before = ks_digest(roots, "plain")
    poison_habery(monkeypatch)
    with pytest.raises(errors.KliError) as info:
        csecrets.guard_passcode_applicability("plain", "", passcode_selected=True)
    assert info.value.code == "PASSPHRASE_NOT_APPLICABLE" and info.value.exit_code == 2
    assert ks_digest(roots, "plain") == before


def test_guard_encrypted_store_without_passcode_is_input_required(roots, monkeypatch):
    make_store("enc", bran=PASSCODE)
    poison_habery(monkeypatch)
    with pytest.raises(errors.KliError) as info:
        csecrets.guard_passcode_applicability("enc", "", passcode_selected=False)
    assert info.value.code == "INPUT_REQUIRED" and info.value.exit_code == 8
    csecrets.guard_passcode_applicability("enc", "", passcode_selected=True)   # ok


def test_guard_missing_store_is_not_found_unless_creating(roots, monkeypatch):
    poison_habery(monkeypatch)
    with pytest.raises(errors.KliError) as info:
        csecrets.guard_passcode_applicability("absent", "", passcode_selected=False)
    assert info.value.code == "KEYSTORE_NOT_FOUND" and info.value.exit_code == 3
    assert info.value.resource_type == "keystore"
    csecrets.guard_passcode_applicability("absent", "", passcode_selected=True, creating=True)  # init of a new store


def test_guard_creating_on_existing_unencrypted_store_still_refuses_passcode(roots, monkeypatch):
    make_store("plain2")
    poison_habery(monkeypatch)
    with pytest.raises(errors.KliError) as info:
        csecrets.guard_passcode_applicability("plain2", "", passcode_selected=True, creating=True)
    assert info.value.code == "PASSPHRASE_NOT_APPLICABLE"


def test_setup_hby_uses_readonly_guard_and_never_prints_or_exits(roots, monkeypatch, capsys):
    make_store("enc2", bran=PASSCODE)
    with pytest.raises(errors.KliError) as info:
        existing.setupHby("enc2", bran="wrong-passcode-value-xx", noPrompt=True)
    assert info.value.code == "KEYSTORE_AUTH_FAILED" and info.value.exit_code == 4
    out = capsys.readouterr()
    assert out.out == "" and "wrong-passcode" not in out.err
    with pytest.raises(errors.KliError) as info:
        existing.setupHby("absent2", bran=None, noPrompt=True)
    assert info.value.code == "KEYSTORE_NOT_FOUND"
    hby = existing.setupHby("enc2", bran=PASSCODE, noPrompt=True)
    try:
        assert hby.habByName("a") is not None
    finally:
        hby.close()







# --- architect #832/#833/#836 follow-ups ---------------------------------------






# ---------------------------------------------------------------------------
# Prompt and store-ownership behaviour of the legacy adapter (W-15 E1/E4/E5, review M3/M4)
# ---------------------------------------------------------------------------

import pty
import threading


@pytest.fixture
def terminal(monkeypatch):
    """A real pseudo-terminal as the prompt's input: the bounded reader runs for real."""
    master, slave = pty.openpty()
    monkeypatch.setattr(existing, "_stdin_is_tty", lambda: True)
    real = existing._read_secret
    monkeypatch.setattr(existing, "_read_secret", lambda prompt, deadline, fd=0, now=None, **kw:
                        real(prompt, deadline, fd=slave, now=now, **kw))
    yield master
    for fd in (master, slave):
        try:
            os.close(fd)
        except OSError:
            pass


def type_later(master, text, delay):
    threading.Timer(delay, lambda: os.write(master, text.encode())).start()


def test_read_secret_returns_line_without_echo_and_strips_crlf(terminal, capsys):
    type_later(terminal, PASSCODE + "\r\n", 0.1)
    assert existing._read_secret("Passcode: ", _time.monotonic() + 5, fd=os.openpty()[1] if False else None) \
        if False else True
    value = existing._read_secret("Passcode: ", _time.monotonic() + 5)
    assert value == PASSCODE
    assert capsys.readouterr().err.startswith("Passcode: ")


def test_read_secret_times_out_without_any_signal(terminal):
    before = signal.getsignal(signal.SIGINT)
    start = _time.monotonic()
    with pytest.raises(TimeoutError):
        existing._read_secret("Passcode: ", _time.monotonic() + 0.3)
    assert _time.monotonic() - start < 2.0
    assert signal.getsignal(signal.SIGINT) is before


def test_read_secret_eof_is_none(terminal):
    os.close(terminal)
    assert existing._read_secret("Passcode: ", _time.monotonic() + 2) is None


def test_setup_hby_prompt_reads_the_terminal_once_and_not_when_noprompt(roots, terminal):
    make_store("enc3", bran=PASSCODE)
    type_later(terminal, PASSCODE + "\n", 0.1)
    hby = existing.setupHby("enc3", bran=None, noPrompt=False, budget=budget())
    hby.close()
    with pytest.raises(errors.KliError) as info:
        existing.setupHby("enc3", bran=None, noPrompt=True, budget=budget())
    assert info.value.code == "INPUT_REQUIRED"


def test_prompt_idle_terminal_times_out_on_the_invocation_budget_via_existing_hby(roots, terminal):
    """The legacy adapter path (existingHby -> setupHby without a budget argument) honours the
    invocation budget the entrypoint registered; nothing is typed, so the deadline ends the read."""
    make_store("enc6", bran=PASSCODE)
    existing.set_invocation_budget(sruntime.begin_budget(RunPolicy(timeout_s=0.3)))
    try:
        start = _time.monotonic()
        with pytest.raises(errors.KliError) as info:
            with existing.existingHby("enc6"):
                pass
        assert _time.monotonic() - start < 3.0
    finally:
        existing.set_invocation_budget(None)
    assert info.value.code == "SECRET_READ_TIMEOUT" and info.value.exit_code == 7


def test_prompt_without_any_budget_is_still_bounded(roots, terminal, monkeypatch):
    make_store("enc12", bran=PASSCODE)
    monkeypatch.setattr(existing, "DEFAULT_PROMPT_SECONDS", 0.3)
    existing.set_invocation_budget(None)
    start = _time.monotonic()
    with pytest.raises(errors.KliError) as info:
        existing.setupHby("enc12", bran=None, noPrompt=False)
    assert _time.monotonic() - start < 3.0 and info.value.code == "SECRET_READ_TIMEOUT"


def test_prompt_expired_or_cancelled_budget_never_reads(roots, terminal, monkeypatch):
    make_store("enc4", bran=PASSCODE)
    reads = []
    monkeypatch.setattr(existing, "_read_secret", lambda *a, **k: reads.append(1) or PASSCODE)
    expired = sruntime.begin_budget(RunPolicy(timeout_s=0.001))
    _time.sleep(0.01)
    with pytest.raises(errors.KliError) as info:
        existing.setupHby("enc4", bran=None, noPrompt=False, budget=expired)
    assert info.value.code == "SECRET_READ_TIMEOUT" and reads == []
    cancelled = budget()
    cancelled.cancel.mark()
    with pytest.raises(errors.KliError) as info:
        existing.setupHby("enc4", bran=None, noPrompt=False, budget=cancelled)
    assert info.value.code == "INTERRUPTED" and reads == []


def test_prompt_eof_is_input_required_and_sigint_is_interrupted(roots, terminal):
    make_store("enc7", bran=PASSCODE)
    os.close(terminal)
    with pytest.raises(errors.KliError) as info:
        existing.setupHby("enc7", bran=None, noPrompt=False, budget=budget())
    assert info.value.code == "INPUT_REQUIRED" and info.value.exit_code == 8


def test_prompt_sigint_during_the_wait_is_interrupted_and_handler_restored(roots, terminal):
    make_store("enc7b", bran=PASSCODE)
    before = signal.getsignal(signal.SIGINT)
    threading.Timer(0.2, lambda: os.kill(os.getpid(), signal.SIGINT)).start()
    with pytest.raises(errors.KliError) as info:
        existing.setupHby("enc7b", bran=None, noPrompt=False, budget=budget())
    assert info.value.code == "INTERRUPTED" and info.value.exit_code == 130
    assert signal.getsignal(signal.SIGINT) is before


def test_prompt_in_worker_thread_or_without_terminal_is_input_required(roots, monkeypatch):
    make_store("enc11", bran=PASSCODE)
    monkeypatch.setattr(existing, "_read_secret", lambda *a, **k: (_ for _ in ()).throw(AssertionError("blocked")))
    monkeypatch.setattr(existing, "_stdin_is_tty", lambda: False)
    with pytest.raises(errors.KliError) as info:
        existing.setupHby("enc11", bran=None, noPrompt=False, budget=budget())
    assert info.value.code == "INPUT_REQUIRED"
    monkeypatch.setattr(existing, "_stdin_is_tty", lambda: True)
    result = {}

    def work():
        try:
            existing.setupHby("enc11", bran=None, noPrompt=False, budget=budget())
        except errors.KliError as err:
            result["code"] = err.code
    t = threading.Thread(target=work)
    t.start()
    t.join(5)
    assert result["code"] == "INPUT_REQUIRED"


_WRITABLE = []   # the objects themselves: ids are reused after collection


@pytest.fixture(autouse=True)
def track_writable_opens(monkeypatch):
    """Record which Keeper/Baser instances were opened writable, so close hooks can target them
    even after close() resets the instance flags."""
    _WRITABLE.clear()
    for klas in (existing.Keeper, existing.Baser):
        real = klas.reopen

        def hooked(self, *a, _real=real, **k):
            r = _real(self, *a, **k)
            if not getattr(self, "readonly", False):
                _WRITABLE.append(self)
            return r
        monkeypatch.setattr(klas, "reopen", hooked)
    yield


def writable(store):
    return any(s is store for s in _WRITABLE)


def test_setup_hby_store_open_failure_after_keeper_opened_closes_the_keeper(roots, monkeypatch):
    """Stores are owned before they open: a Baser that fails inside reopen() (after the Keeper
    environment opened) leaves no writable LMDB environment behind."""
    make_store("enc8", bran=PASSCODE)
    opened = []
    real_reopen = existing.Keeper.reopen

    def record(self, *a, **k):
        r = real_reopen(self, *a, **k)
        if writable(self):
            opened.append(self)
        return r
    monkeypatch.setattr(existing.Keeper, "reopen", record)
    real_baser_reopen = existing.Baser.reopen

    def boom(self, *a, **k):
        if not k.get("readonly", False):
            raise OSError("injected after keeper opened")
        return real_baser_reopen(self, *a, **k)
    monkeypatch.setattr(existing.Baser, "reopen", boom)
    with pytest.raises(OSError):
        existing.setupHby("enc8", bran=PASSCODE, noPrompt=True)
    assert len(opened) == 1 and opened[0].opened is False


def test_setup_hby_cleanup_failure_after_auth_failure_is_reported_and_not_retried(roots, terminal, monkeypatch):
    make_store("enc9", bran=PASSCODE)
    reads = []
    monkeypatch.setattr(existing, "_read_secret", lambda *a, **k: reads.append(1) or PASSCODE)
    real_close = existing.Keeper.close

    def bad_close(self, clear=False):
        real_close(self, clear=clear)
        if writable(self):
            raise OSError("injected close failure")
    monkeypatch.setattr(existing.Keeper, "close", bad_close)
    with pytest.raises(errors.KliError) as info:
        existing.setupHby("enc9", bran="wrong-passcode-value-xx", noPrompt=False, budget=budget())
    assert info.value.code == "KEYSTORE_AUTH_FAILED"
    assert info.value.observation.cleanup == "failed" and info.value.retryable is False
    assert reads == []            # no retry prompt while an environment may still be open
    assert "injected" not in json.dumps(info.value.to_error_object())


def test_setup_hby_cleanup_failure_after_other_error_is_noted_without_replacing_it(roots, monkeypatch):
    make_store("enc10", bran=PASSCODE)
    real_baser_reopen = existing.Baser.reopen

    def boom(self, *a, **k):
        if not k.get("readonly", False):
            raise OSError("primary")
        return real_baser_reopen(self, *a, **k)
    monkeypatch.setattr(existing.Baser, "reopen", boom)
    real_close = existing.Keeper.close

    def bad_close(self, clear=False):
        real_close(self, clear=clear)
        if writable(self):
            raise RuntimeError("close")
    monkeypatch.setattr(existing.Keeper, "close", bad_close)
    with pytest.raises(OSError) as info:
        existing.setupHby("enc10", bran=PASSCODE, noPrompt=True)
    assert str(info.value) == "primary" and any("cleanup" in n for n in getattr(info.value, "__notes__", []))


def test_setup_hby_owns_the_default_configer(roots, monkeypatch):
    make_store("enc14", bran=PASSCODE)
    closed = []
    real_close = existing.Configer.close
    monkeypatch.setattr(existing.Configer, "close", lambda self, clear=False: closed.append(self) or real_close(self, clear=clear))
    with pytest.raises(errors.KliError):
        existing.setupHby("enc14", bran="wrong-passcode-value-xx", noPrompt=True)
    assert len(set(map(id, closed))) == 1 and closed[0].opened is False


def test_existing_hby_close_failure_does_not_mask_the_body_error(roots, monkeypatch):
    make_store("enc15")
    real_close = existing.Keeper.close

    def bad_close(self, clear=False):
        real_close(self, clear=clear)
        if writable(self):
            raise RuntimeError("close")
    monkeypatch.setattr(existing.Keeper, "close", bad_close)
    with pytest.raises(ValueError) as info:
        with existing.existingHby("enc15"):
            raise ValueError("body")
    assert any("cleanup" in n for n in getattr(info.value, "__notes__", []))
    with pytest.raises(errors.KliError) as info:   # no body error: normalized to CLEANUP_FAILED / 1
        with existing.existingHby("enc15"):
            pass
    assert info.value.code == "CLEANUP_FAILED" and info.value.exit_code == 1
    assert info.value.observation.cleanup == "failed" and info.value.retryable is False


def test_prompt_idle_terminal_observes_a_caller_cancellation_without_any_signal(terminal):
    """Architect #996: the terminal reader polls the caller's token on every wakeup, so an idle
    secret read ends with INTERRUPTED when the caller cancels, with no signal and before the deadline."""
    budget = sruntime.begin_budget(RunPolicy(timeout_s=10))
    threading.Timer(0.3, budget.cancel.mark).start()
    start = _time.monotonic()
    with pytest.raises(errors.KliError) as info:
        existing._prompt("Passcode: ", budget)
    assert info.value.code == "INTERRUPTED" and info.value.exit_code == 130
    assert _time.monotonic() - start < 3.0


def test_prompt_cancel_that_lands_as_the_secret_read_completes_is_seen_before_it_is_returned(terminal, monkeypatch):
    """Architect #996: the same cancel/deadline check runs after the read as before it."""
    budget = sruntime.begin_budget(RunPolicy(timeout_s=10))
    real = existing._read_secret

    def read_then_cancel(prompt, deadline, **kw):
        value = real(prompt, deadline, **kw)
        budget.cancel.mark()
        return value
    monkeypatch.setattr(existing, "_read_secret", read_then_cancel)
    type_later(terminal, PASSCODE + "\n", 0.1)
    with pytest.raises(errors.KliError) as info:
        existing._prompt("Passcode: ", budget)
    assert info.value.code == "INTERRUPTED" and PASSCODE not in str(info.value)


def test_invocation_budget_is_thread_local_and_unset_on_other_threads():
    """Architect #993: one invocation's budget is never visible to another thread's caller."""
    budget = sruntime.begin_budget(RunPolicy(timeout_s=10))
    seen = []
    existing.set_invocation_budget(budget)
    try:
        assert existing.get_invocation_budget() is budget
        worker = threading.Thread(target=lambda: seen.append(existing.get_invocation_budget()))
        worker.start()
        worker.join()
    finally:
        existing.set_invocation_budget(None)
    assert seen == [None] and existing.get_invocation_budget() is None


from keri.cli.services import secrets as ssecrets


# ---- attempt 9 (architect #1103): explicit secret sources observe the caller's cancellation ----

def test_resolve_passcode_fd_refuses_to_read_when_cancel_is_already_set():
    r, w = os.pipe()
    try:
        b = budget()
        b.cancel.mark()
        with pytest.raises(errors.KliError) as info:
            csecrets.resolve_passcode(ns(bran_fd=r), env={}, budget=b, interactive=False)
        assert info.value.code == "INTERRUPTED" and info.value.exit_code == 130
    finally:
        os.close(w)
        os.close(r)


def test_resolve_passcode_fd_idle_pipe_observes_a_cancel_during_the_read():
    r, w = os.pipe()
    try:
        b = budget(10)
        threading.Timer(0.3, b.cancel.mark).start()
        start = _time.monotonic()
        with pytest.raises(errors.KliError) as info:
            csecrets.resolve_passcode(ns(bran_fd=r), env={}, budget=b, interactive=False)
        assert info.value.code == "INTERRUPTED" and _time.monotonic() - start < 3.0
    finally:
        os.close(w)
        os.close(r)


def test_resolve_passcode_fd_cancel_that_lands_as_the_read_completes_is_seen_after_it(monkeypatch):
    r, w = os.pipe()
    os.write(w, PASSCODE.encode())
    os.close(w)
    b = budget(10)
    real = ssecrets.read_bounded

    def read_then_cancel(fd, **kw):
        data = real(fd, **kw)
        b.cancel.mark()
        return data
    monkeypatch.setattr(ssecrets, "read_bounded", read_then_cancel)
    try:
        with pytest.raises(errors.KliError) as info:
            csecrets.resolve_passcode(ns(bran_fd=r), env={}, budget=b, interactive=False)
        assert info.value.code == "INTERRUPTED" and PASSCODE not in str(info.value)
    finally:
        os.close(r)


def test_read_bounded_overflow_consumes_at_most_4097_bytes():
    """W-17 G17: overflow detection reads limit+1 bytes and no more."""
    r, w = os.pipe()
    total = 20000

    def writer():
        try:
            os.write(w, b"x" * total)
        except BrokenPipeError:
            pass
        finally:
            os.close(w)
    t = threading.Thread(target=writer)
    t.start()
    try:
        with pytest.raises(ssecrets.SecretSourceError) as info:
            ssecrets.read_bounded(r, deadline=_time.monotonic() + 5)
        assert info.value.code == "SECRET_TOO_LARGE"
        import select as _select
        left = 0
        while _select.select([r], [], [], 1.0)[0]:
            chunk = os.read(r, 65536)
            if not chunk:
                break
            left += len(chunk)
        assert total - left == 4097
    finally:
        t.join()
        os.close(r)


def test_existing_hby_body_failure_with_a_failing_close_is_marked_not_replaced(roots, monkeypatch):
    """W-17 G06: the adapter keeps the body's error and carries the close failure as evidence."""
    from keri.cli.services import storage as sstorage
    make_store("mk1")
    monkeypatch.setattr(existing, "_close_habery", lambda hby: [RuntimeError("close failed")])
    with pytest.raises(errors.KliError) as info:
        with existing.existingHby("mk1"):
            raise errors.KliError("INVALID_STATE", errors.Category.CONFLICT, "body failed")
    assert info.value.code == "INVALID_STATE" and sstorage.cleanup_failed(info.value) is True


# ---- W-17 G18: publication traversal and combined-failure evidence ----

def test_publish_secret_file_refuses_a_symlinked_ancestor_and_creates_nothing(tmp_path):
    """ADR-003 §3: open through directory descriptors without following symlinks, path components
    included. A symlinked ancestor is refused before any staging inode exists."""
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    (real / "sub").mkdir(mode=0o700)
    (tmp_path / "link").symlink_to(real)
    assert dict(secrets.publish_secret_file(str(real / "sub" / "ok"), TOKEN))["written"] is True
    with pytest.raises(secrets.SecretSourceError) as info:
        secrets.publish_secret_file(str(tmp_path / "link" / "sub" / "x"), TOKEN)   # the symlink is an ancestor
    assert info.value.code == "DESTINATION_DIR_UNSAFE"
    assert os.listdir(real / "sub") == ["ok"] and sorted(os.listdir(tmp_path)) == ["link", "real"]


def test_publish_secret_file_write_failure_with_failing_staging_unlink_is_marked_cleanup_failed(tmp_path, monkeypatch):
    from keri.cli.services import storage
    d = tmp_path / "d"
    d.mkdir(mode=0o700)
    real_write, real_unlink = os.write, os.unlink

    def no_write(fd, data):
        raise OSError(5, "injected-write")
    def no_unlink(*args, **kwargs):
        raise OSError(5, "injected-unlink")
    monkeypatch.setattr(secrets.os, "write", no_write)
    monkeypatch.setattr(secrets.os, "unlink", no_unlink)
    with pytest.raises(secrets.SecretSourceError) as info:
        secrets.publish_secret_file(str(d / "x"), TOKEN)
    monkeypatch.setattr(secrets.os, "write", real_write)
    monkeypatch.setattr(secrets.os, "unlink", real_unlink)
    assert info.value.code == "PUBLICATION_FAILED" and storage.cleanup_failed(info.value)
    assert "injected" not in str(info.value) + repr(info.value.args) + repr(vars(info.value))
    assert not (d / "x").exists() and len(os.listdir(d)) == 1      # the staging inode we could not remove


def test_publish_secret_file_post_link_directory_close_failure_keeps_the_written_result(tmp_path, monkeypatch):
    d = tmp_path / "d"
    d.mkdir(mode=0o700)
    real_close = os.close

    def bad_close(fd):
        try:
            is_dir = stat.S_ISDIR(os.fstat(fd).st_mode)
        except OSError:
            is_dir = False
        real_close(fd)
        if is_dir:
            raise OSError(5, "injected-close")
    monkeypatch.setattr(secrets.os, "close", bad_close)
    result = secrets.publish_secret_file(str(d / "x"), TOKEN)
    monkeypatch.setattr(secrets.os, "close", real_close)
    assert dict(result)["written"] is True and dict(result)["dir_closed"] is False
    assert (d / "x").read_bytes() == (TOKEN + "\n").encode() and os.listdir(d) == ["x"]
