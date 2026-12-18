# -*- encoding: utf-8 -*-
"""
keri.cli.services.secrets module

Bounded secret byte I/O (ADR-003 §2-4, §6). Pure service: accepts explicit
source handles, a monotonic deadline and byte bounds; never inspects argv or
the environment, never prompts, renders or imports keri.cli.common.

Errors are typed (SecretSourceError.kind/code) and carry no path, no
underlying OSError text and no secret material. Memory hygiene is best
effort: buffers are scoped to the call and overwritten in finally.
"""
import errno
import json
import os
import secrets as _stdlib_secrets
import select
import stat

MAX_SECRET_BYTES = 4096
_CHUNK = 512
_SAFE_MODE = 0o600
_FLAGS_NOFOLLOW = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

for _needed in ("O_NOFOLLOW", "O_CLOEXEC", "O_DIRECTORY", "O_NONBLOCK", "O_EXCL"):
    if not hasattr(os, _needed):  # pragma: no cover - platform guard
        raise ImportError(f"keri.cli.services.secrets requires os.{_needed}")


class SecretSourceError(Exception):
    """Typed loader failure. ``kind`` is an ADR-006 failure kind; ``code`` a
    stable public code. The message is the code itself: never a path or
    the text of an underlying OSError."""

    def __init__(self, kind, code):
        super().__init__(code)
        self.kind = kind
        self.code = code


def _invalid(code="SECRET_MALFORMED"):
    return SecretSourceError("invalid_input", code)


def _unsafe(code):
    return SecretSourceError("authentication", code)


class SecretBundle:
    """Holder of resolved secret slots. Its representations are constant
    redacted text, it compares by identity only, has no __dict__ and is not
    JSON serializable."""

    __slots__ = ("_slots",)

    def __init__(self, **slots):
        self._slots = {name: value for name, value in slots.items() if value is not None}

    def get(self, slot):
        return self._slots.get(slot)

    def slots(self):
        return tuple(self._slots)

    def clear(self):
        self._slots.clear()

    def __repr__(self):
        return "SecretBundle(<redacted>)"

    __str__ = __repr__

    def __eq__(self, other):
        return self is other

    def __hash__(self):
        return id(self)

    def __reduce__(self):
        raise TypeError("SecretBundle cannot be serialized")


# ---------------------------------------------------------------------------
# framing
# ---------------------------------------------------------------------------

def frame_scalar(data):
    """Strict UTF-8 scalar framing: at most 4096 bytes including one terminal
    LF or CRLF, which is removed; empty, NUL, CR or LF anywhere else, and
    invalid UTF-8 are rejected. Nothing is trimmed, normalized or truncated."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("frame_scalar expects bytes")
    data = bytes(data)
    if len(data) > MAX_SECRET_BYTES:
        raise _invalid("SECRET_TOO_LARGE")
    if data.endswith(b"\r\n"):
        data = data[:-2]
    elif data.endswith(b"\n"):
        data = data[:-1]
    if not data:
        raise _invalid()
    if b"\x00" in data or b"\r" in data or b"\n" in data:
        raise _invalid()
    try:
        return data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise _invalid() from None


def load_literal(text):
    """Argv/environment sources use the same framing as files."""
    if not isinstance(text, str):
        raise TypeError("load_literal expects str")
    try:
        return frame_scalar(text.encode("utf-8", errors="surrogateescape"))
    except UnicodeEncodeError:
        raise _invalid() from None


# ---------------------------------------------------------------------------
# bounded reads
# ---------------------------------------------------------------------------

_CANCEL_POLL = 0.25


def read_bounded(fd, *, deadline, now=None, limit=MAX_SECRET_BYTES, cancel=None):
    """Read fd to EOF in bounded chunks, waiting for readiness no longer than
    the remaining deadline and polling the caller's cancellation token
    (``cancel``, anything with ``.requested``) on every wakeup: a marked
    token ends the read with SecretSourceError("interrupted", "INTERRUPTED")
    (architect #1103; H2 never waives input cancellation). Reads at most
    limit+1 bytes to detect overflow. Returns the raw bytes (caller frames
    them)."""
    import time
    clock = time.monotonic if now is None else now
    buf = bytearray()
    try:
        while True:
            if cancel is not None and cancel.requested:
                raise SecretSourceError("interrupted", "INTERRUPTED")
            remaining = deadline - clock()
            if remaining <= 0:
                raise SecretSourceError("deadline", "SECRET_READ_TIMEOUT")
            try:
                ready, _, _ = select.select([fd], [], [], remaining if cancel is None else min(remaining, _CANCEL_POLL))
            except (OSError, ValueError):
                raise _unsafe("SECRET_FD_UNSAFE") from None
            if not ready:
                continue
            try:
                # W-17 G17: never consume more than limit+1 bytes from the source.
                chunk = os.read(fd, min(_CHUNK, limit + 1 - len(buf)))
            except BlockingIOError:
                continue
            except OSError:
                raise _unsafe("SECRET_FD_UNSAFE") from None
            if not chunk:
                return bytes(buf)
            buf += chunk
            if len(buf) > limit:
                raise _invalid("SECRET_TOO_LARGE")
    finally:
        for i in range(len(buf)):
            buf[i] = 0


def _check_regular_private(st, code):
    if not stat.S_ISREG(st.st_mode):
        raise _unsafe(code)
    if st.st_uid != os.geteuid():
        raise _unsafe(code)
    if stat.S_IMODE(st.st_mode) != _SAFE_MODE:
        raise _unsafe(code)
    if st.st_size > MAX_SECRET_BYTES:
        raise _invalid("SECRET_TOO_LARGE")


def _open_nofollow_path(path):
    """Walk path components through directory descriptors with O_NOFOLLOW so
    no symlink (component or final) is followed. Returns the final fd."""
    if not isinstance(path, str) or not path:
        raise _invalid("SECRET_FILE_NOT_FOUND")
    parts = [p for p in path.split(os.sep) if p and p != "."]
    if os.path.isabs(path):
        start = os.sep
    else:
        start = "."
    try:
        dirfd = os.open(start, _DIR_FLAGS)
    except OSError:
        raise _unsafe("SECRET_FILE_UNSAFE") from None
    try:
        for comp in parts[:-1]:
            try:
                nxt = os.open(comp, _DIR_FLAGS, dir_fd=dirfd)
            except OSError as ex:
                if ex.errno in (errno.ENOENT,):
                    raise SecretSourceError("missing_resource", "SECRET_FILE_NOT_FOUND") from None
                raise _unsafe("SECRET_FILE_UNSAFE") from None
            os.close(dirfd)
            dirfd = nxt
        if not parts:
            raise _unsafe("SECRET_FILE_UNSAFE")
        try:
            return os.open(parts[-1], _FLAGS_NOFOLLOW, dir_fd=dirfd)
        except OSError as ex:
            if ex.errno == errno.ENOENT:
                raise SecretSourceError("missing_resource", "SECRET_FILE_NOT_FOUND") from None
            raise _unsafe("SECRET_FILE_UNSAFE") from None
    finally:
        os.close(dirfd)


def load_file(path, *, deadline, now=None, cancel=None):
    """Open a native secret file safely (no symlink following at any
    component), fstat it (regular, owned by the effective uid, mode exactly
    0600, size bound), then read it bounded and frame it."""
    fd = _open_nofollow_path(path)
    try:
        try:
            st = os.fstat(fd)
        except OSError:
            raise _unsafe("SECRET_FILE_UNSAFE") from None
        _check_regular_private(st, "SECRET_FILE_UNSAFE")
        return frame_scalar(read_bounded(fd, deadline=deadline, now=now, cancel=cancel))
    finally:
        os.close(fd)


def load_fd(fd, *, deadline, now=None, cancel=None):
    """Read a caller-owned descriptor: refuse 1, 2, negatives and TTYs; accept
    a private regular file (same checks as a path) or a pipe/FIFO. The caller
    keeps the descriptor and its flags; only a dup is used and closed. Data
    consumption and the shared offset are documented effects."""
    if isinstance(fd, bool) or not isinstance(fd, int) or fd < 0:
        raise _invalid("SECRET_FD_INVALID")
    if fd in (1, 2):
        raise _invalid("SECRET_FD_INVALID")
    try:
        if os.isatty(fd):
            raise _unsafe("SECRET_FD_UNSAFE")
        st = os.fstat(fd)
    except OSError:
        raise _unsafe("SECRET_FD_UNSAFE") from None
    if stat.S_ISREG(st.st_mode):
        _check_regular_private(st, "SECRET_FD_UNSAFE")
    elif not stat.S_ISFIFO(st.st_mode):
        raise _unsafe("SECRET_FD_UNSAFE")
    try:
        dup = os.dup(fd)
    except OSError:
        raise _unsafe("SECRET_FD_UNSAFE") from None
    try:
        os.set_inheritable(dup, False)
        # Do not change the caller's blocking flags: a dup shares the open
        # file description, so readiness is awaited with select instead.
        return frame_scalar(read_bounded(dup, deadline=deadline, now=now, cancel=cancel))
    finally:
        os.close(dup)


# ---------------------------------------------------------------------------
# witness code map
# ---------------------------------------------------------------------------

def _reject_duplicate_keys(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise _invalid("SECRET_CODE_MAP_INVALID")
        out[key] = value
    return out


def load_code_map(text):
    """One bounded UTF-8 JSON object mapping full witness AID strings to
    nonempty scalar codes. Duplicate keys, invalid AIDs, nested or non-string
    values and extra structure are rejected. Returns an immutable mapping."""
    from types import MappingProxyType
    if isinstance(text, (bytes, bytearray)):
        if len(text) > MAX_SECRET_BYTES:
            raise _invalid("SECRET_TOO_LARGE")
        try:
            text = bytes(text).decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise _invalid("SECRET_CODE_MAP_INVALID") from None
    if not isinstance(text, str):
        raise TypeError("load_code_map expects str or bytes")
    if len(text.encode("utf-8")) > MAX_SECRET_BYTES:
        raise _invalid("SECRET_TOO_LARGE")
    try:
        obj = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except (ValueError, RecursionError):
        raise _invalid("SECRET_CODE_MAP_INVALID") from None
    if not isinstance(obj, dict) or not obj:
        raise _invalid("SECRET_CODE_MAP_INVALID")
    from ...core.coring import Prefixer
    out = {}
    for key, value in obj.items():
        if not isinstance(value, str) or not value:
            raise _invalid("SECRET_CODE_MAP_INVALID")
        try:
            if Prefixer(qb64=key).qb64 != key:
                raise ValueError
        except Exception:
            raise _invalid("SECRET_CODE_MAP_INVALID") from None
        out[key] = value
    return MappingProxyType(out)


# ---------------------------------------------------------------------------
# generator publication
# ---------------------------------------------------------------------------

def publish_secret_file(path, secret):
    """Atomically publish secret + LF to a new 0600 file without clobbering.

    The destination directory is opened safely, must be owned by the
    effective uid and not group/other writable. A randomly named staging
    inode is created O_CREAT|O_EXCL 0600 in that directory, fchmod'ed,
    written, fsync'ed, then os.link'ed to the final basename (fails if any
    destination, including a symlink, exists). The staging name is unlinked
    and the directory fsync'ed. On failure only this call's staging file is
    removed. Returns {"path", "mode": "0600", "written": True}."""
    from types import MappingProxyType
    if not isinstance(path, str) or not path or path.endswith(os.sep):
        raise _invalid("DESTINATION_INVALID")
    if not isinstance(secret, str) or not secret:
        raise _invalid("SECRET_MALFORMED")
    directory, basename = os.path.split(os.path.abspath(path))
    if not basename or basename in (".", ".."):
        raise _invalid("DESTINATION_INVALID")
    dirfd = _open_directory_chain(directory)
    staging = None
    result = None
    payload = bytearray((secret + "\n").encode("utf-8"))
    try:
        try:
            dst = os.fstat(dirfd)
        except OSError:
            raise _unsafe("DESTINATION_DIR_UNSAFE") from None
        if dst.st_uid != os.geteuid() or (stat.S_IMODE(dst.st_mode) & 0o022):
            raise _unsafe("DESTINATION_DIR_UNSAFE")
        try:
            os.lstat(basename, dir_fd=dirfd)
        except FileNotFoundError:
            pass
        except OSError:
            raise _unsafe("DESTINATION_DIR_UNSAFE") from None
        else:
            raise SecretSourceError("invalid_state", "DESTINATION_EXISTS")
        staging = f".{basename}.{_stdlib_secrets.token_hex(8)}.tmp"
        try:
            fd = os.open(staging, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=dirfd)
        except OSError:
            staging = None
            raise SecretSourceError("internal", "PUBLICATION_FAILED") from None
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
        except OSError:
            raise SecretSourceError("internal", "PUBLICATION_FAILED") from None
        finally:
            os.close(fd)
        try:
            os.link(staging, basename, src_dir_fd=dirfd, dst_dir_fd=dirfd, follow_symlinks=False)
        except FileExistsError:
            raise SecretSourceError("invalid_state", "DESTINATION_EXISTS") from None
        except OSError:
            raise SecretSourceError("internal", "PUBLICATION_FAILED") from None
        # From here the destination is published: later failures are reported
        # as observed state, never as an absent or recreatable destination.
        staging_removed = synced = False
        try:
            os.unlink(staging, dir_fd=dirfd)
            staging_removed = True
        except OSError:
            pass
        staging = None   # never retry removal of a name we could not unlink
        try:
            os.fsync(dirfd)
            synced = True
        except OSError:
            pass
        result = {"path": path, "mode": "0600", "written": True,
                  "staging_removed": staging_removed, "synced": synced}
    except BaseException as primary:
        # W-17 G18: a staging inode this call could not remove after its own failure is cleanup
        # evidence on the primary error (redacted: the marker carries no path or OSError text).
        for i in range(len(payload)):
            payload[i] = 0
        if staging is not None:
            try:
                os.unlink(staging, dir_fd=dirfd)
            except OSError:
                from .storage import mark_cleanup_failed      # never at import time (cold-path guard)
                mark_cleanup_failed(primary)
            staging = None
        _close_quietly(dirfd)
        raise
    for i in range(len(payload)):
        payload[i] = 0
    # W-17 G18: the destination is linked; a directory-descriptor close failure is reported on the
    # written result, never allowed to replace it with a raw exception.
    result["dir_closed"] = _close_quietly(dirfd)
    return MappingProxyType(result)


def _close_quietly(fd):
    try:
        os.close(fd)
    except OSError:
        return False
    return True


def _open_directory_chain(directory):
    """Open an absolute directory path one component at a time through
    directory descriptors with O_NOFOLLOW (ADR-003 §3, W-17 G18): a symlink
    anywhere in the chain, ancestors included, is refused before any
    staging inode exists. Returns the final directory's descriptor."""
    parts = [p for p in directory.split(os.sep) if p]
    try:
        fd = os.open(os.sep, _DIR_FLAGS)
    except OSError:
        raise _unsafe("DESTINATION_DIR_UNSAFE") from None
    for part in parts:
        try:
            nxt = os.open(part, _DIR_FLAGS, dir_fd=fd)
        except OSError as ex:
            _close_quietly(fd)
            if ex.errno == errno.ENOENT:
                raise SecretSourceError("missing_resource", "DESTINATION_DIR_NOT_FOUND") from None
            raise _unsafe("DESTINATION_DIR_UNSAFE") from None
        _close_quietly(fd)
        fd = nxt
    return fd
