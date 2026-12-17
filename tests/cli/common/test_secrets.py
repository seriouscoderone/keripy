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
