# -*- encoding: utf-8 -*-
"""
keri.cli.common.secrets module

CLI adapter for secret slots (ADR-003 §1, §1a, §2): resolves explicit
source precedence, environment names and TTY policy, then calls the pure
loaders in keri.cli.services.secrets. Typed failures become KliError with
fixed public templates; no value, path or OSError text is ever rendered.
"""
import os
import sys

from ..services import secrets as ssecrets
from . import errors
from .errors import Category, KliError

_STDIN_FD = 0   # patched in tests; `--*-file -` reads this descriptor

# slot -> (canonical flag, file flag, fd flag, namespace dests, env name)
SLOTS = {
    "passcode": {
        "flags": ("--passcode", "--passcode-file", "--passcode-fd"),
        "dests": ("bran", "bran_file", "bran_fd"),
        "env": "KLI_KEYSTORE_PASSCODE",
    },
    "salt": {
        "flags": ("--salt", "--salt-file", "--salt-fd"),
        "dests": ("salt", "salt_file", "salt_fd"),
        "env": "KLI_SALT",
    },
    "seed": {
        "flags": ("--seed", "--seed-file", "--seed-fd"),
        "dests": ("seed", "seed_file", "seed_fd"),
        "env": "KLI_SEED",
    },
    "new": {
        "flags": ("--new", "--new-file", "--new-fd"),
        "dests": ("new", "new_file", "new_fd"),
        "env": "KLI_KEYSTORE_NEW_PASSCODE",
    },
}

_MESSAGES = {
    "SECRET_SOURCE_CONFLICT": "a secret may be supplied through one source only",
    "SECRET_MALFORMED": "the secret value is empty or malformed",
    "SECRET_TOO_LARGE": "the secret source exceeds the 4096-byte bound",
    "SECRET_FILE_NOT_FOUND": "the secret file does not exist",
    "SECRET_FILE_UNSAFE": "the secret file must be a regular file owned by you with mode 0600 and no symlinks",
    "SECRET_FD_INVALID": "the secret descriptor must be a nonnegative number other than 1 or 2",
    "SECRET_FD_UNSAFE": "the secret descriptor must be a private regular file or a pipe, not a terminal",
    "SECRET_READ_TIMEOUT": "the secret source was not fully readable within the deadline",
    "SECRET_CODE_MAP_INVALID": "the witness code map must be a JSON object of distinct witness AIDs to codes",
    "PASSPHRASE_NOT_APPLICABLE": "a passcode was supplied but the keystore is not encrypted; "
                                 "remove the passcode source (including the environment variable)",
    "INPUT_REQUIRED": "the keystore is encrypted; a passcode is required",
    "KEYSTORE_NOT_FOUND": "the keystore does not exist",
    "KEYSTORE_AUTH_FAILED": "the keystore could not be opened with the supplied passcode",
    "KEYSTORE_UNREADABLE": "the keystore could not be read without writing; inspect it with the previous kli",
}

_SUGGESTIONS = {
    "PASSPHRASE_NOT_APPLICABLE": "unset KLI_KEYSTORE_PASSCODE or drop --passcode/--passcode-file/--passcode-fd",
    "INPUT_REQUIRED": "pass --passcode-file PATH or --passcode-fd N, or set KLI_KEYSTORE_PASSCODE",
    "KEYSTORE_NOT_FOUND": "run kli init first or check --name/--base",
    "SECRET_FILE_UNSAFE": "chmod 0600 the file and make sure no path component is a symlink",
}

_KIND_CATEGORY = {
    "invalid_input": Category.USAGE,
    "missing_resource": Category.NOT_FOUND,
    "authentication": Category.AUTH,
    "deadline": Category.TIMEOUT,
    "invalid_state": Category.CONFLICT,
    "internal": Category.INTERNAL,
}


def _error(code, category, **kwa):
    return KliError(code, category, _MESSAGES.get(code, errors.public_message(code)),
                    suggested_action=_SUGGESTIONS.get(code), **kwa)


def map_secret_error(err, *, argument):
    """SecretSourceError -> KliError with the canonical flag as argument."""
    resource = "file" if "FILE" in err.code or "DESTINATION" in err.code else None
    return _error(err.code, _KIND_CATEGORY.get(err.kind, Category.INTERNAL), argument=argument,
                  resource_type=resource)


def argv_warning(slot):
    flags = SLOTS[slot]["flags"]
    return {"code": "SECRET_ON_ARGV",
            "message": f"{flags[0]} exposes the value in process listings and shell history; "
                       f"prefer {flags[1]} PATH or {flags[2]} N"}


def resolve_slot(slot, values, *, env, budget, interactive=False):
    """Resolve one secret slot. values maps the slot's dests to the parsed
    namespace values. Returns (value_or_None, warnings). Exactly one explicit
    source wins over the environment; a selected source that fails never
    falls back; environment presence (even empty) is a selection."""
    spec = SLOTS[slot]
    literal_flag, file_flag, fd_flag = spec["flags"]
    literal, path, fd = (values.get(d) for d in spec["dests"])
    chosen = [flag for flag, val in ((literal_flag, literal), (file_flag, path), (fd_flag, fd)) if val is not None]
    if len(chosen) > 1:
        raise _error("SECRET_SOURCE_CONFLICT", Category.USAGE, argument=chosen[0])
    deadline = budget.deadline
    cancel = budget.cancel
    explicit_read = path is not None or fd is not None
    if explicit_read and cancel.requested:          # before the read (architect #1103)
        raise errors.interrupted_error()
    try:
        if literal is not None:
            return ssecrets.load_literal(literal), (argv_warning(slot),)
        if path is not None:
            if path == "-":
                value = ssecrets.load_fd(_STDIN_FD, deadline=deadline, cancel=cancel)
            else:
                value = ssecrets.load_file(path, deadline=deadline, cancel=cancel)
        elif fd is not None:
            value = ssecrets.load_fd(fd, deadline=deadline, cancel=cancel)
        elif spec["env"] in env:
            return ssecrets.load_literal(env[spec["env"]]), ()
        else:
            value = None
    except ssecrets.SecretSourceError as err:
        if err.code == "INTERRUPTED":
            raise errors.interrupted_error() from None
        argument = chosen[0] if chosen else literal_flag
        raise map_secret_error(err, argument=argument) from None
    if explicit_read:
        if cancel.requested:                         # after the read: the same check as before it
            raise errors.interrupted_error()
        return value, ()
    return None, ()


# runtime flag name -> (slot, dest, converter)
RUNTIME_SLOT_FLAGS = {
    "passcode-file": ("passcode", "bran_file", str),
    "passcode-fd": ("passcode", "bran_fd", int),
    "salt-file": ("salt", "salt_file", str),
    "salt-fd": ("salt", "salt_fd", int),
    "seed-file": ("seed", "seed_file", str),
    "seed-fd": ("seed", "seed_fd", int),
    "new-file": ("new", "new_file", str),
    "new-fd": ("new", "new_fd", int),
}


def runtime_slot_values(flags):
    """Convert entrypoint-owned secret flags ({"passcode-fd": "7", ...}) to
    namespace dest values ({"bran_fd": 7}). A descriptor that is not an
    integer is a usage error naming the flag."""
    values = {}
    for flag, raw in flags.items():
        slot, dest, convert = RUNTIME_SLOT_FLAGS[flag]
        try:
            values[dest] = convert(raw)
        except (TypeError, ValueError):
            raise KliError("INVALID_ARGUMENT", Category.USAGE, errors.public_message("INVALID_ARGUMENT"),
                           argument="--" + flag) from None
    return values


def resolve_passcode(args, *, env, budget, interactive=False):
    """Resolve the existing-passcode slot from a namespace that carries
    either the legacy dest (bran) or the catalog name (passcode) for the
    literal, plus bran_file/bran_fd. Hyphen removal and the first-21 rule
    stay in existing.py / Habery (audited derivation, unchanged)."""
    values = {d: getattr(args, d, None) for d in SLOTS["passcode"]["dests"]}
    if values["bran"] is None:
        values["bran"] = getattr(args, "passcode", None)
    return resolve_slot("passcode", values, env=env, budget=budget, interactive=interactive)


def guard_passcode_applicability(name, base, *, passcode_selected, creating=False, interactive=False):
    """H-12 admission guard (ADR-003 §1a) through the readonly aeid read:
    missing store -> KEYSTORE_NOT_FOUND unless this is a creation operation;
    empty aeid + any selected passcode -> PASSPHRASE_NOT_APPLICABLE;
    set aeid + no passcode -> INPUT_REQUIRED, unless interactive=True in
    which case the caller may prompt. Returns the aeid (None/""/qb64) and
    never passes the passcode on."""
    from ..services.storage import StoreUnsupported, cleanup_failed, mark_cleanup_failed, read_aeid   # never at import time
    try:
        aeid = read_aeid(name, base)
    except StoreUnsupported as unsupported:
        error = _error("KEYSTORE_UNREADABLE", Category.CONFLICT, resource_type="keystore")
        if cleanup_failed(unsupported):
            mark_cleanup_failed(error)       # W-17 G06: the reopen-close failure travels with the public error
        raise error from None
    if aeid is None:
        if creating:
            return aeid
        raise _error("KEYSTORE_NOT_FOUND", Category.NOT_FOUND, resource_type="keystore")
    if aeid == "":
        if passcode_selected:
            raise _error("PASSPHRASE_NOT_APPLICABLE", Category.USAGE, argument="--passcode")
        return aeid
    if not passcode_selected and not interactive:
        raise _error("INPUT_REQUIRED", Category.INPUT_REQUIRED, argument="--passcode")
    return aeid


def stdin_is_tty():
    try:
        return os.isatty(_STDIN_FD)
    except OSError:
        return False
