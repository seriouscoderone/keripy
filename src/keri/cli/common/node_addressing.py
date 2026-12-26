# -*- encoding: utf-8 -*-
"""
keri.cli.common.node_addressing module

ADR-011 Step (b), Part B (P6-ADR011-step-b.md at keripy-wt-arch 697fa225):
the private node address parser. ``resolve_address(argv, *, environ)``
turns an explicit tuple of address options and an explicit string mapping
into the six address fields

    head_dir, name, base, alias, http_port, tcp_port

as a fresh read-only mapping of native ``str``/``int``/``None`` values.

The module is private: no command, shared parser, catalog entry or URN uses
it. It reads no ambient environment, ``sys.argv``, HOME, configuration,
store, lock or node path. With no profile selector it resolves entirely in
memory. With ``--node`` (or ``KLI_NODE``) it reads exactly one explicitly
named profile file, once and bounded, after checking every ancestor
directory through directory descriptors, plus the packaged profile
schema of the admitted role. It never follows ``head_dir`` anywhere.

M1 section N (P7-M1-mailbox.md at keripy-wt-arch dda20f22) adds the
keyword-only ``role``: ``"witness"`` (the default, unchanged: the
``node-profile-v1`` schema and the witness defaults) or ``"mailbox"`` (the
closed ``node-profile-v2`` schema, no defaults, TCP always disabled). The
role and version of a selected profile are checked before any field is
projected, so a v2 profile never selects mailbox for a witness request and
a v1 profile is never overlaid into a mailbox address. Without a profile a
mailbox address needs every field explicitly: ``--head-dir``, ``--name``,
``--base`` (empty allowed), ``--alias``, ``--http`` and ``--no-tcp``.

W1 section N (P7-W1-watcher.md at keripy-wt-arch 18328b19) adds
``"watcher"`` with the same rules as a mailbox: the closed
``node-profile-v3`` schema, a selected profile of exactly that role and
version, no defaults, every field explicit without a profile, and TCP null
even after overrides. No role is ever taken from a profile.

P8-CHO section N (P8-CHO-hosted-bulk.md at keripy-wt-arch 8b64819a) adds
``"registrar"`` on the same terms with the closed ``node-profile-v4``
schema, and section N5 ``"observer"`` with the closed ``node-profile-v5``
schema.

Failures are ``common.errors.KliError`` values with fixed public messages.
They never carry a path, value, file content, validation text or chained
exception, and nothing is printed and no process exits here.
"""
import errno
import hashlib
import json
import os
import re
import stat
import unicodedata
from collections.abc import Mapping
from types import MappingProxyType

from .errors import Category, KliError, public_message

__all__ = ("resolve_address",)

FIELDS = ("head_dir", "name", "base", "alias", "http_port", "tcp_port")

DEFAULT_NAME = "witness"
DEFAULT_BASE = ""
DEFAULT_HTTP_PORT = 5631
DEFAULT_TCP_PORT = 5632

PROFILE_LIMIT = 65536                      # largest accepted profile, in bytes
PROFILE_READ_BOUND = PROFILE_LIMIT + 1     # the one bounded read detects oversize

SCHEMA_PACKAGE = "keri.cli.common.schemas"
SCHEMA_NAME = "node-profile-v1.schema.json"
SCHEMA_URN = "urn:keri:kli:node-profile:1"
SCHEMA_SHA256 = "bce5be600a30183feb525d7789fb63b87872b07419a39830d835454b63372f4e"

# The role an address is resolved for selects the one profile schema that
# may describe it: (schema_version, packaged name, $id, SHA-256). The v2
# bytes are frozen by P7-M1-mailbox.md "Three versioned resources", the v3
# bytes by P7-W1-watcher.md "Frozen schemas and examples", the v4 and v5
# bytes by P8-CHO-hosted-bulk.md section N.
ROLES = ("witness", "mailbox", "watcher", "registrar", "observer")
PROFILE_SCHEMAS = MappingProxyType({
    "witness": ("1", SCHEMA_NAME, SCHEMA_URN, SCHEMA_SHA256),
    "mailbox": ("2", "node-profile-v2.schema.json", "urn:keri:kli:node-profile:2",
                "9ccfd76ab0c1ffc686ecc817fafaa00739bf1d634d91112d005ab084a416c9f3"),
    "watcher": ("3", "node-profile-v3.schema.json", "urn:keri:kli:node-profile:3",
                "744b979c2a9548cf634c4ec148e169659bea3bfa407fc2297ad545fff64c484a"),
    "registrar": ("4", "node-profile-v4.schema.json", "urn:keri:kli:node-profile:4",
                  "d5fb31b1fcace15245bfd8a982c22e08cf9e06719a203e6b09db969c262c59d6"),
    "observer": ("5", "node-profile-v5.schema.json", "urn:keri:kli:node-profile:5",
                 "f7290c499f991cefecb466ee30ee8d6af3bf82eceaa5e78fe808e12ebacb253e"),
})
# Roles that never listen on TCP and have no defaults: without a profile
# their address must name every field explicitly.
EXPLICIT_ROLES = frozenset({"mailbox", "watcher", "registrar", "observer"})
_EXPLICIT_FIELDS = ("head_dir", "name", "base", "alias", "http_port", "tcp_port")

# Exact long options. Values are the field each option sets.
_VALUE_OPTIONS = MappingProxyType({
    "--node": "profile",
    "--head-dir": "head_dir",
    "--name": "name",
    "--base": "base",
    "--alias": "alias",
    "--http": "http_port",
    "--tcp": "tcp_port",
})
_SWITCHES = frozenset({"--no-tcp"})

_ENV_PROFILE = "KLI_NODE"
_ENV_HEAD_DIR = "KLI_HEAD_DIR"

_COMPONENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")
_DIGITS = re.compile(r"[0-9]+")
_COMPONENT_MAX = 128
_PATH_MIN, _PATH_MAX = 2, 4096
_PORT_DIGITS_MAX = 16                      # bounds int() work before the range check

_MESSAGES = MappingProxyType({
    "INVALID_ARGUMENT": public_message("INVALID_ARGUMENT"),
    "INPUT_FILE_NOT_FOUND": "the selected node profile file does not exist",
    "INVALID_PERMISSIONS": "the selected node profile file or a directory above it is not safely owned "
                           "and protected",
    "INVALID_STATE": "the selected node profile changed while it was being read",
    "INPUT_REQUIRED": "a node alias is required",
    "INTERNAL_ERROR": public_message("INTERNAL_ERROR"),
})

_CATEGORIES = MappingProxyType({
    "INVALID_ARGUMENT": Category.USAGE,
    "INPUT_FILE_NOT_FOUND": Category.NOT_FOUND,
    "INVALID_PERMISSIONS": Category.AUTH,
    "INVALID_STATE": Category.CONFLICT,
    "INPUT_REQUIRED": Category.INPUT_REQUIRED,
    "INTERNAL_ERROR": Category.INTERNAL,
})

_FILE_CODES = frozenset({"INPUT_FILE_NOT_FOUND", "INVALID_PERMISSIONS", "INVALID_STATE"})


class _Failure(Exception):
    """Internal carrier of a classification code only; never leaves this
    module. ``resolve_address`` converts it to a fresh ``KliError`` outside
    any ``except`` block so the public error has no cause or context."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _error(code):
    return KliError(code, _CATEGORIES[code], _MESSAGES[code],
                    resource_type="file" if code in _FILE_CODES else None)


class _Absent:
    """The absence sentinel: an option, variable or profile was not given."""
    __slots__ = ()

    def __repr__(self):
        return "<absent>"


ABSENT = _Absent()


# ---------------------------------------------------------------------------
# Lexical checks (pure)
# ---------------------------------------------------------------------------

def _is_component(value):
    return (type(value) is str and 1 <= len(value) <= _COMPONENT_MAX
            and _COMPONENT.fullmatch(value) is not None)


def _is_base(value):
    return value == "" or _is_component(value)


def _is_port(value):
    return type(value) is int and 1 <= value <= 65535


def _is_safe_path(value):
    """A normalized absolute POSIX path of 2..4096 characters outside "/",
    with no double separator, "." or ".." component, trailing separator,
    control or line-separator character, backslash, lone surrogate or tilde.
    Nothing is expanded and nothing is looked up."""
    if type(value) is not str or not _PATH_MIN <= len(value) <= _PATH_MAX:
        return False
    if not value.startswith("/") or value.endswith("/") or "//" in value:
        return False
    if "\\" in value or "~" in value:
        return False
    for ch in value:
        if "\ud800" <= ch <= "\udfff" or ch in "\u2028\u2029" or unicodedata.category(ch) == "Cc":
            return False
    return all(part not in ("", ".", "..") for part in value[1:].split("/"))


def _cli_port(text):
    if not (_DIGITS.fullmatch(text) and len(text) <= _PORT_DIGITS_MAX):
        raise _Failure("INVALID_ARGUMENT")
    port = int(text, 10)
    if not _is_port(port):
        raise _Failure("INVALID_ARGUMENT")
    return port


def _check_ports(http_port, tcp_port):
    if not _is_port(http_port):
        raise _Failure("INVALID_ARGUMENT")
    if tcp_port is not None and (not _is_port(tcp_port) or tcp_port == http_port):
        raise _Failure("INVALID_ARGUMENT")


# ---------------------------------------------------------------------------
# Argument parsing (pure, silent, non-exiting)
# ---------------------------------------------------------------------------

def _parse(argv):
    """Exact long options in ``--opt value`` or ``--opt=value`` form, one
    switch, no abbreviations, no positionals, no repeats (even if equal) and
    no ``--tcp`` with ``--no-tcp``. Explicit values are checked here, before
    any selector, profile or file is considered."""
    given = {}
    switches = set()
    i = 0
    while i < len(argv):
        token = argv[i]
        i += 1
        if token in _SWITCHES:
            if token in switches:
                raise _Failure("INVALID_ARGUMENT")
            switches.add(token)
            continue
        option, sep, inline = token.partition("=")
        if option not in _VALUE_OPTIONS:
            raise _Failure("INVALID_ARGUMENT")
        if sep:
            value = inline
        elif i < len(argv):
            value = argv[i]
            i += 1
        else:
            raise _Failure("INVALID_ARGUMENT")
        field = _VALUE_OPTIONS[option]
        if field in given:
            raise _Failure("INVALID_ARGUMENT")
        given[field] = value
    if "--no-tcp" in switches:
        if "tcp_port" in given:
            raise _Failure("INVALID_ARGUMENT")
        given["tcp_port"] = None

    for field, value in given.items():
        if field in ("profile", "head_dir"):
            ok = _is_safe_path(value)
        elif field in ("name", "alias"):
            ok = _is_component(value)
        elif field == "base":
            ok = _is_base(value)
        else:
            ok = True
        if not ok:
            raise _Failure("INVALID_ARGUMENT")
    for field in ("http_port", "tcp_port"):
        if field in given and given[field] is not None:
            given[field] = _cli_port(given[field])
    return given


# ---------------------------------------------------------------------------
# Packaged schema (lazy; only when a profile is selected)
# ---------------------------------------------------------------------------

def _schema_validator(role="witness"):
    """The packaged profile schema of ``role`` (node-profile-v1 for witness,
    v2 for mailbox, v3 for watcher, v4 for registrar, v5 for observer) as a local Draft 2020-12 validator with
    internal references only. Missing, altered or invalid packaging fails
    closed as INTERNAL_ERROR."""
    _, name, urn, digest = PROFILE_SCHEMAS[role]
    try:
        from importlib import resources
        from jsonschema import Draft202012Validator
        from referencing import Registry
        data = resources.files(SCHEMA_PACKAGE).joinpath(name).read_bytes()
    except Exception:
        raise _Failure("INTERNAL_ERROR") from None
    if hashlib.sha256(data).hexdigest() != digest:
        raise _Failure("INTERNAL_ERROR")
    try:
        schema = json.loads(data.decode("utf-8"))
        Draft202012Validator.check_schema(schema)
    except Exception:
        raise _Failure("INTERNAL_ERROR") from None
    if not isinstance(schema, dict) or schema.get("$id") != urn:
        raise _Failure("INTERNAL_ERROR")
    # An empty registry with no retrieval: any non-internal reference fails.
    return Draft202012Validator(schema, registry=Registry())


# ---------------------------------------------------------------------------
# The one bounded profile read
# ---------------------------------------------------------------------------

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_LEAF_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def _safe_dir(st, euid):
    return (stat.S_ISDIR(st.st_mode) and st.st_uid in (0, euid)
            and not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH))


def _same_file(a, b):
    return (a.st_dev, a.st_ino, stat.S_IFMT(a.st_mode), a.st_uid, a.st_nlink, a.st_size, a.st_mtime_ns) == \
           (b.st_dev, b.st_ino, stat.S_IFMT(b.st_mode), b.st_uid, b.st_nlink, b.st_size, b.st_mtime_ns)


def _ancestor_failure(name, parent_fd, err):
    """Classify a failed no-follow directory open of one ancestor."""
    if err.errno == errno.ENOENT:
        return "INPUT_FILE_NOT_FOUND"
    if err.errno == errno.ENAMETOOLONG:
        return "INVALID_ARGUMENT"
    try:
        st = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return "INPUT_FILE_NOT_FOUND"
    except OSError:
        return "INVALID_PERMISSIONS"
    if stat.S_ISLNK(st.st_mode):
        return "INVALID_PERMISSIONS"
    if not stat.S_ISDIR(st.st_mode):
        return "INPUT_FILE_NOT_FOUND"
    return "INVALID_PERMISSIONS"


def _read_profile(path):
    """Read the selected profile file exactly once, bounded.

    Walk from "/" with no-follow, close-on-exec directory descriptors and
    require every ancestor to be a directory owned by root or the effective
    user without group or other write. Require the leaf to be an effective-
    user-owned, single-link regular file without group or other write,
    checked by lstat before a nonblocking no-follow open, so special files
    are refused before anything could block. After the read, recheck the
    descriptor, the leaf by name and every ancestor's identity. All
    descriptors are closed on every path."""
    euid = os.geteuid()
    parts = path[1:].split("/")
    dirs, leaf = parts[:-1], parts[-1]
    fds = []
    idents = []
    leaf_fd = None
    try:
        try:
            fds.append(os.open("/", _DIR_FLAGS))
        except OSError:
            raise _Failure("INVALID_PERMISSIONS") from None
        root = os.fstat(fds[0])
        if not _safe_dir(root, euid):
            raise _Failure("INVALID_PERMISSIONS")
        idents.append(root)
        for name in dirs:
            try:
                fd = os.open(name, _DIR_FLAGS, dir_fd=fds[-1])
            except OSError as err:
                code = _ancestor_failure(name, fds[-1], err)
                raise _Failure(code) from None
            fds.append(fd)
            st = os.fstat(fd)
            if not _safe_dir(st, euid):
                raise _Failure("INVALID_PERMISSIONS")
            idents.append(st)

        parent = fds[-1]
        try:
            before = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            raise _Failure("INPUT_FILE_NOT_FOUND") from None
        except OSError as err:
            raise _Failure("INVALID_ARGUMENT" if err.errno == errno.ENAMETOOLONG
                           else "INVALID_PERMISSIONS") from None
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != euid or before.st_nlink != 1
                or before.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
            raise _Failure("INVALID_PERMISSIONS")
        try:
            leaf_fd = os.open(leaf, _LEAF_FLAGS, dir_fd=parent)
        except FileNotFoundError:
            raise _Failure("INVALID_STATE") from None
        except OSError as err:
            raise _Failure("INVALID_STATE" if err.errno == errno.ELOOP else "INVALID_PERMISSIONS") from None
        opened = os.fstat(leaf_fd)
        if not _same_file(before, opened):
            raise _Failure("INVALID_STATE")

        data = os.read(leaf_fd, PROFILE_READ_BOUND)

        after = os.fstat(leaf_fd)
        if not _same_file(opened, after):
            raise _Failure("INVALID_STATE")
        try:
            named = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
            current = [os.stat("/", follow_symlinks=False)]
            for i, name in enumerate(dirs):
                current.append(os.stat(name, dir_fd=fds[i], follow_symlinks=False))
        except OSError:
            raise _Failure("INVALID_STATE") from None
        if not _same_file(after, named):
            raise _Failure("INVALID_STATE")
        for was, now in zip(idents, current):
            if (was.st_dev, was.st_ino) != (now.st_dev, now.st_ino) or not _safe_dir(now, euid):
                raise _Failure("INVALID_STATE")
        if len(data) > PROFILE_LIMIT:
            raise _Failure("INVALID_ARGUMENT")
        if len(data) != after.st_size:
            raise _Failure("INVALID_STATE")
        return data
    finally:
        if leaf_fd is not None:
            os.close(leaf_fd)
        for fd in reversed(fds):
            os.close(fd)


# ---------------------------------------------------------------------------
# Strict profile decoding and validation
# ---------------------------------------------------------------------------

def _no_duplicates(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise _Failure("INVALID_ARGUMENT")
        out[key] = value
    return out


def _reject(_text):
    raise _Failure("INVALID_ARGUMENT")


def _decode_profile(data):
    """Strict UTF-8 JSON: no BOM, duplicate keys, floats, nonfinite numbers,
    trailing non-whitespace input or excessive nesting."""
    if data.startswith(b"\xef\xbb\xbf"):
        raise _Failure("INVALID_ARGUMENT")
    try:
        text = data.decode("utf-8", errors="strict")
        return json.loads(text, object_pairs_hook=_no_duplicates,
                          parse_float=_reject, parse_constant=_reject)
    except _Failure:
        raise
    except (ValueError, RecursionError):
        raise _Failure("INVALID_ARGUMENT") from None


def _validate_profile(document, validator, role="witness"):
    """The closed profile object of ``role`` plus the rules JSON Schema
    cannot state: native types, the full path rule (tilde, surrogates,
    traversal) and distinct enabled ports. The document's own role and
    schema version are compared with the admitted role first, before any
    other check and before a field is projected: a profile of the other
    role or version is refused, never reinterpreted."""
    version = PROFILE_SCHEMAS[role][0]
    if (not isinstance(document, dict) or type(document.get("schema_version")) is not str
            or type(document.get("role")) is not str or document["schema_version"] != version
            or document["role"] != role):
        raise _Failure("INVALID_ARGUMENT")
    if not validator.is_valid(document):
        raise _Failure("INVALID_ARGUMENT")
    if not (_is_safe_path(document["head_dir"]) and _is_component(document["name"])
            and _is_base(document["base"]) and _is_component(document["alias"])):
        raise _Failure("INVALID_ARGUMENT")
    if role in EXPLICIT_ROLES and document["tcp_port"] is not None:
        raise _Failure("INVALID_ARGUMENT")                 # unreachable past the v2-v5 schema; fail closed anyway
    _check_ports(document["http_port"], document["tcp_port"])
    return MappingProxyType({field: document[field] for field in FIELDS})


# ---------------------------------------------------------------------------
# Resolution
# ---------------------------------------------------------------------------

def _resolve(argv, environ, role="witness"):
    given = _parse(argv)
    explicit = role in EXPLICIT_ROLES
    if explicit and given.get("tcp_port", None) is not None:
        raise _Failure("INVALID_ARGUMENT")                 # these roles never listen on TCP

    if "profile" in given:
        selector = given["profile"]
    elif _ENV_PROFILE in environ:
        selector = environ[_ENV_PROFILE]
        if not _is_safe_path(selector):
            raise _Failure("INVALID_ARGUMENT")
    else:
        selector = ABSENT

    profile = ABSENT
    if selector is not ABSENT:
        validator = _schema_validator(role)
        data = _read_profile(selector)
        try:
            profile = _validate_profile(_decode_profile(data), validator, role)
        finally:
            del data
    elif explicit and not all(field in given for field in _EXPLICIT_FIELDS):
        raise _Failure("INVALID_ARGUMENT")                 # no environment head and no defaults for these roles

    def pick(field, env_name=None):
        if field in given:
            return given[field]
        if env_name is not None and env_name in environ:
            value = environ[env_name]
            if not _is_safe_path(value):
                raise _Failure("INVALID_ARGUMENT")
            return value
        if profile is not ABSENT:
            return profile[field]
        return ABSENT

    head_dir = pick("head_dir", _ENV_HEAD_DIR)
    if head_dir is ABSENT:
        raise _Failure("INVALID_ARGUMENT")
    if explicit:
        # Every field comes from an explicit option or the matching v2-v5
        # profile (checked above); there is no default to fall back to.
        name, base, alias = pick("name"), pick("base"), pick("alias")
        http_port, tcp_port = pick("http_port"), pick("tcp_port")
        if ABSENT in (name, base, alias, http_port, tcp_port) or tcp_port is not None:
            raise _Failure("INVALID_ARGUMENT")
    else:
        name = pick("name")
        name = DEFAULT_NAME if name is ABSENT else name
        base = pick("base")
        base = DEFAULT_BASE if base is ABSENT else base
        alias = pick("alias")
        if alias is ABSENT:
            raise _Failure("INPUT_REQUIRED")
        http_port = pick("http_port")
        http_port = DEFAULT_HTTP_PORT if http_port is ABSENT else http_port
        tcp_port = pick("tcp_port")
        tcp_port = DEFAULT_TCP_PORT if tcp_port is ABSENT else tcp_port

    # The resolved tuple is validated again as a whole.
    if not (_is_safe_path(head_dir) and _is_component(name) and _is_base(base) and _is_component(alias)):
        raise _Failure("INVALID_ARGUMENT")
    _check_ports(http_port, tcp_port)
    return MappingProxyType({"head_dir": head_dir, "name": name, "base": base, "alias": alias,
                             "http_port": http_port, "tcp_port": tcp_port})


def resolve_address(argv, *, environ, role="witness"):
    """Resolve the six node address fields for one admitted role.

    Parameters:
        argv (tuple[str, ...]): the address options only, never ``sys.argv``.
        environ (Mapping[str, str]): an explicit mapping; only ``KLI_NODE``
            and ``KLI_HEAD_DIR`` are consulted, and only when not shadowed.
        role (str): ``"witness"`` (default), ``"mailbox"``, ``"watcher"``, ``"registrar"``
            or ``"observer"``;
            selects the profile schema and whether defaults apply.

    Returns:
        MappingProxyType: a fresh read-only mapping with exactly
        ``head_dir, name, base, alias, http_port, tcp_port``.

    Raises:
        TypeError: ``argv`` is not a tuple of str, ``environ`` is not a
            mapping with str values for the consulted names, or ``role`` is
            not one of the five admitted roles.
        KliError: INVALID_ARGUMENT/usage/2, INPUT_FILE_NOT_FOUND/not-found/3,
            INVALID_PERMISSIONS/auth/4, INVALID_STATE/conflict/5,
            INPUT_REQUIRED/input-required/8 or INTERNAL_ERROR/internal/1.
    """
    if type(argv) is not tuple or not all(type(token) is str for token in argv):
        raise TypeError("argv must be a tuple of str")
    if not isinstance(environ, Mapping):
        raise TypeError("environ must be a mapping of str to str")
    present = {key: environ[key] for key in (_ENV_PROFILE, _ENV_HEAD_DIR) if key in environ}
    if not all(type(value) is str for value in present.values()):
        raise TypeError("environ must be a mapping of str to str")
    if type(role) is not str or role not in ROLES:
        raise TypeError("role must be 'witness', 'mailbox', 'watcher', 'registrar' or 'observer'")

    code = None
    try:
        return _resolve(argv, present, role)
    except _Failure as failure:
        code = failure.code
    raise _error(code)
