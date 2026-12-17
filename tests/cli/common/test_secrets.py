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
                            "staging_removed": True, "synced": True}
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


def test_setup_hby_prompt_is_bounded_and_not_called_when_noprompt(roots, monkeypatch):
    make_store("enc3", bran=PASSCODE)
    calls = []

    def fake_getpass(prompt=""):
        calls.append(prompt)
        return PASSCODE
    monkeypatch.setattr(existing.getpass, "getpass", fake_getpass)
    hby = existing.setupHby("enc3", bran="wrong-passcode-value-xx", noPrompt=False)
    try:
        assert calls == ["Passcode: "]
    finally:
        hby.close()


def test_setup_hby_prompt_shares_the_invocation_budget(roots, monkeypatch):
    make_store("enc4", bran=PASSCODE)
    calls = []
    monkeypatch.setattr(existing.getpass, "getpass", lambda prompt="": calls.append(prompt) or PASSCODE)
    expired = sruntime.begin_budget(RunPolicy(timeout_s=0.001))
    _time.sleep(0.01)
    with pytest.raises(errors.KliError) as info:
        existing.setupHby("enc4", bran=None, noPrompt=False, budget=expired)
    assert info.value.code == "SECRET_READ_TIMEOUT" and info.value.exit_code == 7 and calls == []
    cancelled = budget()
    cancelled.cancel.mark()
    with pytest.raises(errors.KliError) as info:
        existing.setupHby("enc4", bran=None, noPrompt=False, budget=cancelled)
    assert info.value.code == "INTERRUPTED" and calls == []
    monkeypatch.setattr(existing.getpass, "getpass", lambda prompt="": (_ for _ in ()).throw(KeyboardInterrupt()))
    with pytest.raises(errors.KliError) as info:
        existing.setupHby("enc4", bran=None, noPrompt=False, budget=budget())
    assert info.value.code == "INTERRUPTED"


def test_setup_hby_baser_open_failure_closes_the_keeper(roots, monkeypatch):
    make_store("enc5", bran=PASSCODE)
    opened = []
    real_keeper_init = existing.Keeper.__init__

    def recording(self, *a, **k):
        real_keeper_init(self, *a, **k)
        opened.append(self)
    monkeypatch.setattr(existing.Keeper, "__init__", recording)

    def boom(*a, **k):
        raise OSError("injected")
    monkeypatch.setattr(existing, "Baser", boom)
    with pytest.raises(OSError):
        existing.setupHby("enc5", bran=PASSCODE, noPrompt=True)
    # the readonly guard's Keeper and the writable Keeper were both opened; neither may be left open
    assert len(opened) == 2 and all(k.opened is False for k in opened)


def test_existing_hby_prompt_idle_terminal_times_out_on_the_invocation_budget(roots, monkeypatch):
    make_store("enc6", bran=PASSCODE)
    monkeypatch.setattr(existing.getpass, "getpass", lambda prompt="": _time.sleep(5) or PASSCODE)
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


def test_prompt_eof_is_input_required_and_sigint_is_interrupted(roots, monkeypatch):
    make_store("enc7", bran=PASSCODE)
    monkeypatch.setattr(existing.getpass, "getpass", lambda prompt="": (_ for _ in ()).throw(EOFError()))
    with pytest.raises(errors.KliError) as info:
        existing.setupHby("enc7", bran=None, noPrompt=False, budget=budget())
    assert info.value.code == "INPUT_REQUIRED" and info.value.exit_code == 8

    def sigint(prompt=""):
        os.kill(os.getpid(), signal.SIGINT)
        _time.sleep(1)
        return PASSCODE
    monkeypatch.setattr(existing.getpass, "getpass", sigint)
    with pytest.raises(errors.KliError) as info:
        existing.setupHby("enc7", bran=None, noPrompt=False, budget=budget())
    assert info.value.code == "INTERRUPTED" and info.value.exit_code == 130
