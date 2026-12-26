# -*- encoding: utf-8 -*-
"""
keri.cli.common.node_custody_options module

CLI-only admission, custody descriptors, frozen private schemas, input
custody and the terminal record for the seven offline node custody leaves
(P8-P at keripy-wt-arch 6b7dd218, sections A, D and E; W-128; and the hosted
bulk roles of P8-CHO at 8b64819a, section B; W-133):

==========================  ================  ===========  ============
leaf                        operation         role         success state
==========================  ================  ===========  ============
kli node init               init              --role R     pending
kli node provision          provision         --role R     provisioned
kli node client provision   client-provision  client       provisioned
kli node mailbox revise     mailbox-revise    mailbox      revised
kli node mailbox deny       mailbox-deny      mailbox      denied
kli node registrar revise   registrar-revise  registrar    revised
kli node observer revise    observer-revise   observer     revised
==========================  ================  ===========  ============

R is witness, mailbox or watcher (P8-P) or registrar or observer (P8-CHO).
The two bulk roles take --no-tcp on init and the separate frozen
node-bulk-manifest-v1 document on provision and revise. A registrar's
provision and revise also take --capture-fd D, a borrowed read-only private
0700 directory holding the issuer's captured publication (P8-CHO C), which
every other branch refuses. The bulk roles' result is the separate frozen
node-bulk-result-v1 document; the init and provision descriptors pin the
ordered anyOf of the whole P8-P result document then the whole bulk one.

The entrypoint's custody branch (``kli._dispatch_custody``) uses this
module in a fixed order, before anything is read or imported:

1. ``admit(prepared, flags, environ)`` makes every decision that needs no
   input. First the S1 refusals, all usage 2 even with --yes: runtime
   controls the leaves do not take (--once, --timeout, --lock-timeout, any
   salt, seed or new-passcode source), the ambient timeout, node selection
   and secret variables, two passcode sources, duplicates,
   option syntax, ports, the TCP choice and the closed input schema. Then
   consent (--yes) and the one explicit passcode source, both exit 8. It
   reads no file or descriptor and imports no service.
2. ``load_schemas(spec)`` verifies both packaged documents by exact length,
   SHA-256 and $id. It requires the descriptor's ``result_schema`` to be
   the whole result document and builds offline validators that have an
   empty registry.
3. ``budget(started)`` makes the one 120 s monotonic budget from the
   renderer's start. ``node_options.signal_observer`` installs the
   flag-only SIGINT/SIGTERM observers, and ``bind`` hands the invocation to
   the leaf's ``run_cli``.

The leaf's ``run_cli`` then calls ``run``. ``run`` checks every descriptor
and alias with ``hold_inputs`` before any source is consumed, and reads the
manifest once with ``read_manifest``. It reads the passcode once through the
held descriptor and builds the init-only ``enrollment_sink``. Only then
does it import ``keri.cli.services.node_custody`` and call ``execute`` once.
On a registrar's provision and revise only, ``execute`` also receives
``capture=``, a plain int: the adapter's own stable duplicate of the checked
D (W-133/Q1, architect #5862-63), held through ``finish`` and never a path;
every other call is the unchanged P8-P call. ``finish``
renders exactly one terminal record. Nothing here prints a value, a path, a
length, a descriptor number, exception text or manifest content.

Structural admission never proves the semantic checks of P8-P sections B
and C. Those belong to the service, which parses the same canonical bytes
again.
"""
import contextvars
import errno
import fcntl
import hashlib
import json
import os
import re
import stat
from contextlib import contextmanager
from dataclasses import dataclass
from importlib import resources
from types import MappingProxyType

from . import errors
from .errors import Category, KliError

INIT_PATH = ("node", "init")
PROVISION_PATH = ("node", "provision")
CLIENT_PROVISION_PATH = ("node", "client", "provision")
MAILBOX_REVISE_PATH = ("node", "mailbox", "revise")
MAILBOX_DENY_PATH = ("node", "mailbox", "deny")
REGISTRAR_REVISE_PATH = ("node", "registrar", "revise")
OBSERVER_REVISE_PATH = ("node", "observer", "revise")
CUSTODY_PATHS = (INIT_PATH, PROVISION_PATH, CLIENT_PROVISION_PATH, MAILBOX_REVISE_PATH, MAILBOX_DENY_PATH,
                 REGISTRAR_REVISE_PATH, OBSERVER_REVISE_PATH)
BULK_PATHS = (REGISTRAR_REVISE_PATH, OBSERVER_REVISE_PATH)
OPERATIONS = MappingProxyType({INIT_PATH: "init", PROVISION_PATH: "provision",
                               CLIENT_PROVISION_PATH: "client-provision",
                               MAILBOX_REVISE_PATH: "mailbox-revise", MAILBOX_DENY_PATH: "mailbox-deny",
                               REGISTRAR_REVISE_PATH: "registrar-revise",
                               OBSERVER_REVISE_PATH: "observer-revise"})
STATES = MappingProxyType({"init": "pending", "provision": "provisioned", "client-provision": "provisioned",
                           "mailbox-revise": "revised", "mailbox-deny": "denied",
                           "registrar-revise": "revised", "observer-revise": "revised"})
SERVICE_ROLES = ("witness", "mailbox", "watcher")
BULK_ROLES = ("registrar", "observer")
NODE_ROLES = SERVICE_ROLES + BULK_ROLES
FIXED_ROLES = MappingProxyType({CLIENT_PROVISION_PATH: "client", MAILBOX_REVISE_PATH: "mailbox",
                                MAILBOX_DENY_PATH: "mailbox", REGISTRAR_REVISE_PATH: "registrar",
                                OBSERVER_REVISE_PATH: "observer"})
ROLE_PATHS = (INIT_PATH, PROVISION_PATH)
MANIFEST_PATHS = (PROVISION_PATH, CLIENT_PROVISION_PATH, MAILBOX_REVISE_PATH, MAILBOX_DENY_PATH,
                  REGISTRAR_REVISE_PATH, OBSERVER_REVISE_PATH)
# --capture-fd: a parameter of these leaves only, required on a registrar's provision and revise (P8-CHO B)
CAPTURE_PATHS = (PROVISION_PATH, REGISTRAR_REVISE_PATH)
CAPTURE_BRANCHES = (("provision", "registrar"), ("registrar-revise", "registrar"))

BUDGET_S = 120.0
FD_MIN, FD_MAX = 3, 2147483647
MANIFEST_MAX = 8 * 1024 * 1024
MANIFEST_DEPTH = 12
MANIFEST_VALUES = 65536
INTEGER_MAX = 2 ** 63 - 1
ENROLLMENT_MAX = 360448
FRAME_MAX = 65536
_CHUNK = 65536

_FD_TEXT = re.compile(r"[1-9][0-9]{0,9}")
_INIT_PASSCODE = re.compile(r"[A-Za-z0-9_-]{21}")
_TOKEN44 = re.compile(r"[A-Za-z0-9_-]{44}")
_BASE64URL = re.compile(r"[A-Za-z0-9_-]+")

SCHEMA_PACKAGE = __package__ + ".schemas"
# P8-P section D: generated once from the normative recipe, never at run time.
SCHEMAS = MappingProxyType({
    "manifest": ("node-custody-manifest-v1.schema.json", "urn:keri:kli:node-custody-manifest:1", 5935,
                 "caca043497e4f5b7b3fbc3118a10cdbb0e6f3283877794c96b08edbcb5457c22"),
    "result": ("node-custody-result-v1.schema.json", "urn:keri:kli:node-custody-result:1", 3078,
               "1654e062de664c65f68a2c041944218e48af4ec4a0988e3776452c13a96ed02e"),
    # P8-CHO section B (W-133): the separate closed bulk documents, frozen by exact bytes.
    "bulk-manifest": ("node-bulk-manifest-v1.schema.json", "urn:keri:kli:node-bulk-manifest:1", 12578,
                      "3760ba06b76571b2f9162972e861b65f9c798fedaeba005884269b9afbd2ea3d"),
    "bulk-result": ("node-bulk-result-v1.schema.json", "urn:keri:kli:node-bulk-result:1", 2163,
                    "3af5ecee2a1f8de1f41673ff0ca6f9e4b4f58a0bfc861550598f469f403fb88b"),
})
# The order of the frozen anyOf branches: (operation, role) for each document.
MANIFEST_BRANCHES = (("provision", "witness"), ("provision", "mailbox"), ("provision", "watcher"),
                     ("client-provision", "client"), ("mailbox-revise", "mailbox"),
                     ("mailbox-deny", "mailbox"))
RESULT_BRANCHES = tuple(("init", r) for r in SERVICE_ROLES) + tuple(("provision", r) for r in SERVICE_ROLES) + (
    ("client-provision", "client"), ("mailbox-revise", "mailbox"), ("mailbox-deny", "mailbox"))
BULK_MANIFEST_BRANCHES = (("provision", "registrar"), ("provision", "observer"),
                          ("registrar-revise", "registrar"), ("observer-revise", "observer"))
BULK_RESULT_BRANCHES = (("init", "registrar"), ("init", "observer"), ("provision", "registrar"),
                        ("provision", "observer"), ("registrar-revise", "registrar"),
                        ("observer-revise", "observer"))

# Runtime controls the entrypoint strips that a custody leaf accepts; every
# other one (--once, --timeout, --lock-timeout, a salt, seed or new-passcode
# source) is refused. The bound is fixed and the lock wait belongs to the
# service.
_ALLOWED_CONTROLS = frozenset({"--passcode-file", "--passcode-fd", "--non-interactive"})
_PASSCODE_SOURCES = ("passcode-file", "passcode-fd")
_REFUSED_TEXT = "this control is not accepted by the offline node custody commands"
_DUPLICATE_TEXT = "this option may be given only once"


# ---------------------------------------------------------------------------
# The closed descriptor contract (P8-P section E). The sidecars carry it;
# these are the adapter's own copies, and an installed descriptor must equal
# them, so a substituted sidecar cannot loosen what the adapter accepts.
# ---------------------------------------------------------------------------

_DRAFT = "https://json-schema.org/draft/2020-12/schema"
_END = "(?![\\s\\S])"
_PORT_PATTERN = ("^(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])"
                 + _END)
_PROPERTIES = MappingProxyType({
    "head_dir": {"type": "string", "minLength": 2, "maxLength": 4096, "pattern": "^/[^\\u0000-\\u001f\\u007f]+" + _END},
    "name": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}" + _END},
    "base": {"type": "string", "pattern": "^(?:[A-Za-z0-9][A-Za-z0-9_.-]{0,127})?" + _END},
    "alias": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}" + _END},
    "role": {"type": "string", "enum": list(NODE_ROLES)},
    "http": {"type": "string", "pattern": _PORT_PATTERN},
    "tcp": {"type": "string", "pattern": _PORT_PATTERN},
    "no_tcp": {"const": True},
    "enrollment_fd": {"type": "integer", "minimum": FD_MIN, "maximum": FD_MAX},
    "expected_aid": {"type": "string", "minLength": 44, "maxLength": 44, "pattern": "^[A-Za-z0-9_-]+" + _END},
    "manifest_fd": {"type": "integer", "minimum": FD_MIN, "maximum": FD_MAX},
    "capture_fd": {"type": "integer", "minimum": FD_MIN, "maximum": FD_MAX},
    "yes": {"type": "boolean"},
})
_COMMON = ("head_dir", "name", "base", "alias")
_ROWS = MappingProxyType({
    INIT_PATH: ("role", "http", "tcp", "no_tcp", "enrollment_fd"),
    PROVISION_PATH: ("role", "expected_aid", "manifest_fd", "capture_fd"),
    CLIENT_PROVISION_PATH: ("expected_aid", "manifest_fd"),
    MAILBOX_REVISE_PATH: ("expected_aid", "manifest_fd"),
    MAILBOX_DENY_PATH: ("expected_aid", "manifest_fd"),
    REGISTRAR_REVISE_PATH: ("expected_aid", "manifest_fd", "capture_fd"),
    OBSERVER_REVISE_PATH: ("expected_aid", "manifest_fd"),
})
_OPTIONAL = frozenset({"tcp", "no_tcp", "yes"})
# P8-CHO section B: a registrar's provision and revise import the captured publication into the TEL
# stores, so those two leaves declare the TEL effect after the KEL one. The frozen command-v1
# vocabulary has no tel-irreversible mutability; kel-irreversible is its irreversible class.
_TEL = ["read", "local-write", "kel-irreversible", "tel-irreversible"]
_EFFECTS = MappingProxyType({
    INIT_PATH: ("kel-irreversible", ["read", "local-write", "kel-irreversible"]),
    PROVISION_PATH: ("kel-irreversible", _TEL),
    CLIENT_PROVISION_PATH: ("local-write", ["read", "local-write"]),
    MAILBOX_REVISE_PATH: ("kel-irreversible", ["read", "local-write", "kel-irreversible"]),
    MAILBOX_DENY_PATH: ("local-write", ["read", "local-write"]),
    REGISTRAR_REVISE_PATH: ("kel-irreversible", _TEL),
    OBSERVER_REVISE_PATH: ("kel-irreversible", ["read", "local-write", "kel-irreversible"]),
})
EXIT_CODES = (0, 1, 2, 3, 4, 5, 6, 7, 8, 130)


def parameter_names(path):
    """Parameters in common then row order, the consent flag last."""
    return _COMMON + _ROWS[path] + ("yes",)


def _flag(name):
    return "--" + name.replace("_", "-")


def input_schema(path):
    """The closed Draft 2020-12 input schema of one custody leaf."""
    names = parameter_names(path)
    optional = _OPTIONAL | ({"capture_fd"} if path == PROVISION_PATH else set())
    schema = {"$schema": _DRAFT, "type": "object", "additionalProperties": False,
              "required": [n for n in names if n not in optional],
              "properties": {n: dict(_PROPERTIES[n]) for n in names}}
    if path == PROVISION_PATH:
        # --capture-fd exactly on a registrar
        schema["if"] = {"required": ["role"], "properties": {"role": {"const": "registrar"}}}
        schema["then"] = {"required": ["capture_fd"]}
        schema["else"] = {"not": {"required": ["capture_fd"]}}
    if path == INIT_PATH:
        # exactly one TCP choice; only a witness listens on TCP
        schema["oneOf"] = [{"required": ["tcp"], "not": {"required": ["no_tcp"]},
                            "properties": {"role": {"const": "witness"}}},
                           {"required": ["no_tcp"], "not": {"required": ["tcp"]}}]
    return schema


def contract(path):
    """Every descriptor field of one custody leaf except its summary text."""
    path = tuple(path)
    if path not in CUSTODY_PATHS:
        raise _internal()
    mutability, effects = _EFFECTS[path]
    return {
        "contract_version": "1",
        "command": "kli " + " ".join(path),
        "path": list(path),
        "status": "upgraded",
        "mutability": mutability,
        "effects": list(effects),
        "input_schema": input_schema(path),
        "parameters": [{"name": n, "flags": [_flag(n)], "arity": "0" if n in ("no_tcp", "yes") else "1",
                        "secret": False, "env": []} for n in parameter_names(path)],
        "result_schema": None,          # the whole packaged result document; load_schemas compares it
        "item_schema": None,
        "formats": ["human", "json"],
        "features": ["--yes"],
        "exit_codes": list(EXIT_CODES),
        "protocol_versions": {"reads": ["2.0"], "emits": ["2.0"] if path == INIT_PATH else []},
    }


def result_document(path):
    """The result schema a leaf's descriptor pins: the whole P8-P result
    document, the whole bulk result document on the two bulk revise leaves,
    and on init and provision exactly the ordered anyOf of both whole
    documents (P8-CHO section B), each keeping its own $id."""
    path = tuple(path)
    if path in BULK_PATHS:
        return schema_document("bulk-result")
    if path in ROLE_PATHS:
        return {"anyOf": [schema_document("result"), schema_document("bulk-result")]}
    return schema_document("result")


def check_descriptor(path, spec):
    """The installed descriptor equals the adapter's contract; the summary
    is a nonempty string. The result schema is compared by load_schemas."""
    expected = contract(path)
    if (not isinstance(spec, dict) or set(spec) != set(expected) | {"summary"}
            or not isinstance(spec.get("summary"), str) or not spec["summary"].strip()):
        raise errors.internal_error("CATALOG_INVALID")
    for key, value in expected.items():
        if key != "result_schema" and spec[key] != value:
            raise errors.internal_error("CATALOG_INVALID")


# ---------------------------------------------------------------------------
# Errors with fixed public text
# ---------------------------------------------------------------------------

def _invalid(argument=None, message=None):
    return errors.usage_error("INVALID_ARGUMENT", argument=argument, message=message)


def _refused(argument, message=_REFUSED_TEXT):
    return KliError("UNSUPPORTED_CAPABILITY", Category.USAGE, message, argument=argument,
                    suggested_action="remove it; the command's --help lists the accepted options")


def confirmation_required(path):
    return KliError("CONFIRMATION_REQUIRED", Category.INPUT_REQUIRED,
                    "offline node custody changes need explicit consent", argument="--yes",
                    suggested_action="re-run with --yes after checking every argument")


def passcode_required(path):
    return KliError("INPUT_REQUIRED", Category.INPUT_REQUIRED,
                    "offline node custody needs the keystore passcode from one explicit source",
                    argument="--passcode-file", suggested_action="re-run with --passcode-file PATH or --passcode-fd N")


def unsafe_input(argument):
    """P8-P section E: unsafe custody is exit 4 (an input descriptor or file
    that is closed, of the wrong kind or mode, shared or aliased)."""
    if argument == "--capture-fd":
        action = "pass a private 0700 directory owned by you, opened read-only on its own descriptor"
    else:
        action = "pass a private 0600 regular file owned by you on its own descriptor"
    return KliError("INVALID_PERMISSIONS", Category.AUTH,
                    "an input descriptor or file is not a private, unshared source of the required kind",
                    argument=argument, suggested_action=action)


def manifest_invalid():
    return KliError("MANIFEST_INVALID", Category.USAGE,
                    "the manifest is not a valid custody manifest for this operation", argument="--manifest-fd",
                    suggested_action="check the manifest against the operation, role and expected AID")


def passcode_malformed(argument):
    return KliError("SECRET_MALFORMED", Category.USAGE, "the secret value is empty or malformed",
                    argument=argument)


def interrupted():
    from ..services.types import Observation
    return errors.interrupted_error(Observation(local="unchanged", network="not-started", cleanup="complete",
                                                stage="bootstrap", aid=None, sn=None, said=None))


def deadline():
    from ..services.types import Observation
    return errors.timeout_error(observation=Observation(local="unchanged", network="not-started",
                                                        cleanup="complete", stage="bootstrap", aid=None, sn=None,
                                                        said=None))


# ---------------------------------------------------------------------------
# 1. Admission: no input, no effect, no service import
# ---------------------------------------------------------------------------

@dataclass(frozen=True, repr=False)
class CustodyInvocation:
    """Validated, immutable inputs of one custody leaf. Holds no secret and
    no descriptor object: only the admitted numbers and the passcode source
    selection, which ``hold_inputs`` checks before anything is consumed."""
    path: tuple
    parsed: MappingProxyType
    operation: str
    role: str
    head_dir: str
    name: str
    base: str
    alias: str
    expected_aid: str | None
    http: int | None
    tcp: int | None
    manifest_fd: int | None
    enrollment_fd: int | None
    capture_fd: int | None
    passcode_source: str          # "passcode-file" or "passcode-fd"
    passcode_value: object        # the file path (str) or the descriptor number (int)

    def __repr__(self):
        return "CustodyInvocation(<redacted>)"


def canonical_fd(raw, flag):
    """A canonical unsigned decimal descriptor number 3..2147483647: digits
    only, no sign, no leading zero, no whitespace."""
    if type(raw) is int and not isinstance(raw, bool):
        value = raw
    elif type(raw) is str and _FD_TEXT.fullmatch(raw):
        value = int(raw)
    else:
        raise _invalid(flag)
    if not FD_MIN <= value <= FD_MAX:
        raise _invalid(flag)
    return value


def ambient_names():
    """Every ambient selection a custody leaf refuses when present (even
    empty): the generic timeout, the node selection variables the installed
    online node descriptors declare, and every secret slot's variable. Taken
    from their single sources, never restated here."""
    from . import catalog
    from .runtime import TIMEOUT_ENV
    from .secrets import SLOTS
    names = [TIMEOUT_ENV]
    for path in catalog.NODE_SERVICE_PATHS:
        names.extend(env for p in catalog.describe(path)["parameters"] for env in p["env"])
    names.extend(slot["env"] for slot in SLOTS.values())
    return tuple(dict.fromkeys(names))


def check_controls(flags, environ):
    """S1: the stripped runtime controls and ambient selections a custody leaf
    never takes, refused by name before any value is used."""
    seen = set()
    for name in flags.controls:
        if name not in _ALLOWED_CONTROLS:
            raise _refused(name)
        if name in seen:
            raise _invalid(name, _DUPLICATE_TEXT)
        seen.add(name)
    for name in ambient_names():
        if name in environ:
            raise _refused(name)
    sources = [flag for flag in _PASSCODE_SOURCES if flag in flags.secret_flags]
    if set(flags.secret_flags) - set(_PASSCODE_SOURCES):
        raise _refused("--" + sorted(set(flags.secret_flags) - set(_PASSCODE_SOURCES))[0])
    if len(sources) > 1:
        raise KliError("SECRET_SOURCE_CONFLICT", Category.USAGE, "a secret may be supplied through one source only",
                       argument="--" + sources[1])
    if "passcode-fd" in flags.secret_flags:
        canonical_fd(flags.secret_flags["passcode-fd"], "--passcode-fd")
    if "passcode-file" in flags.secret_flags:
        raw = flags.secret_flags["passcode-file"]
        if type(raw) is not str or not raw or raw == "-" or "\x00" in raw:
            raise _invalid("--passcode-file")


def typed_values(path, parsed):
    """The normalized public input as the closed schema types it: descriptor
    numbers become integers after canonical decimal parsing."""
    values = dict(parsed)
    for name in ("manifest_fd", "enrollment_fd", "capture_fd"):
        if name in values:
            values[name] = canonical_fd(values[name], _flag(name))
    return values


def _port(raw, flag):
    if type(raw) is not str or not re.fullmatch(_PORT_PATTERN[1:-len(_END)], raw):
        raise _invalid(flag)
    return int(raw)


def check_input(path, values):
    """The closed input checks shared by the CLI and typed library use:
    the init TCP choice and port rules by flag, then the descriptor's own
    closed schema, then the head directory rule. Returns the typed values."""
    from . import catalog, node_options
    path = tuple(path)
    if path not in CUSTODY_PATHS:
        raise _internal()
    spec = catalog.describe(path)
    if path == INIT_PATH:
        role = values.get("role")
        if "tcp" in values and "no_tcp" in values:
            raise _invalid("--no-tcp", "give exactly one of --tcp and --no-tcp")
        if "tcp" not in values and "no_tcp" not in values:
            raise _invalid("--tcp", "give exactly one of --tcp and --no-tcp")
        if "tcp" in values and role in NODE_ROLES and role != "witness":
            raise _invalid("--tcp", "only a witness listens on TCP")
        if "tcp" in values and "http" in values and _port(values["tcp"], "--tcp") == _port(values["http"], "--http"):
            raise _invalid("--tcp", "the HTTP and TCP ports must differ")
    if path == PROVISION_PATH:
        role = values.get("role")
        if role == "registrar" and "capture_fd" not in values:
            raise _invalid("--capture-fd", "a registrar needs --capture-fd")
        if role in NODE_ROLES and role != "registrar" and "capture_fd" in values:
            raise _invalid("--capture-fd", "only a registrar takes --capture-fd")
    catalog.validate_input(spec, values)
    if not node_options.safe_head_dir(values["head_dir"]):
        raise _invalid("--head-dir")
    return values


def admit(prepared, flags, environ):
    """Every decision that needs no input, in the P8-P order: S1 refusals and
    syntax (usage 2), then consent and the passcode source (exit 8)."""
    from . import catalog, node_options
    path = tuple(prepared.path)
    if path not in CUSTODY_PATHS:
        raise errors.internal_error("CATALOG_INVALID")
    spec = prepared.spec
    if not isinstance(spec, dict) or spec.get("path") != list(path) or spec != catalog.describe(path):
        raise errors.internal_error("CATALOG_INVALID")
    check_descriptor(path, spec)
    check_controls(flags, environ)
    occurrences = node_options._walk(spec, prepared.tokens)      # every repeat refused, through any spelling
    parsed = dict(prepared.parsed)
    if {name: value for name, value in occurrences} != parsed:
        raise _internal()
    values = check_input(path, typed_values(path, parsed))
    if values.get("yes") is not True:
        raise confirmation_required(path)
    sources = [flag for flag in _PASSCODE_SOURCES if flag in flags.secret_flags]
    if len(sources) != 1:
        raise passcode_required(path)
    source = sources[0]
    raw = flags.secret_flags[source]
    passcode_value = canonical_fd(raw, "--passcode-fd") if source == "passcode-fd" else raw
    operation = OPERATIONS[path]
    return CustodyInvocation(
        path=path, parsed=prepared.parsed, operation=operation,
        role=values["role"] if path in ROLE_PATHS else FIXED_ROLES[path],
        head_dir=values["head_dir"], name=values["name"], base=values["base"], alias=values["alias"],
        expected_aid=values.get("expected_aid"),
        http=int(values["http"]) if path == INIT_PATH else None,
        tcp=int(values["tcp"]) if path == INIT_PATH and "tcp" in values else None,
        manifest_fd=values.get("manifest_fd"), enrollment_fd=values.get("enrollment_fd"),
        capture_fd=values.get("capture_fd"), passcode_source=source, passcode_value=passcode_value)


# ---------------------------------------------------------------------------
# 2. Packaged private schemas (offline, fail closed)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Schemas:
    manifest: object            # validator over the whole P8-P manifest document
    result: object              # validator over the whole P8-P result document
    manifest_branches: tuple    # one validator per manifest branch, MANIFEST_BRANCHES order
    result_branches: tuple      # one validator per result branch, RESULT_BRANCHES order
    bulk_manifest: object       # the same four over the bulk documents (P8-CHO section B)
    bulk_result: object
    bulk_manifest_branches: tuple
    bulk_result_branches: tuple
    leaf_result: object         # validator over the leaf's own pinned result schema

    def for_role(self, role):
        """(manifest, manifest branch keys, validators, result, result keys,
        validators) of the document family that owns this role."""
        if role in BULK_ROLES:
            return (self.bulk_manifest, BULK_MANIFEST_BRANCHES, self.bulk_manifest_branches,
                    self.bulk_result, BULK_RESULT_BRANCHES, self.bulk_result_branches)
        return (self.manifest, MANIFEST_BRANCHES, self.manifest_branches,
                self.result, RESULT_BRANCHES, self.result_branches)


def schema_document(kind):
    """One packaged document, verified by exact length, digest and $id."""
    name, urn, size, digest = SCHEMAS[kind]
    try:
        data = resources.files(SCHEMA_PACKAGE).joinpath(name).read_bytes()
    except (OSError, ValueError):
        raise _internal() from None
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise _internal()
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise _internal() from None
    if not isinstance(doc, dict) or doc.get("$id") != urn or not isinstance(doc.get("anyOf"), list):
        raise _internal()
    return doc


def _validator(schema):
    from jsonschema import Draft202012Validator
    from jsonschema.exceptions import SchemaError
    from referencing import Registry
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError:
        raise _internal() from None
    return Draft202012Validator(schema, registry=Registry())     # nothing is retrieved or registered


def _const(branch, key):
    return branch.get("properties", {}).get(key, {}).get("const")


def _checked_branches(doc, expected):
    branches = doc["anyOf"]
    if [(_const(b, "operation"), _const(b, "role")) for b in branches] != list(expected):
        raise _internal()                                    # a swapped, missing or extra branch
    return tuple(_validator(b) for b in branches)


def load_schemas(spec):
    """Verify all four documents and require the descriptor's result schema
    to be exactly the leaf's ``result_document``; return the offline
    validators."""
    manifest, result = schema_document("manifest"), schema_document("result")
    bulk_manifest, bulk_result = schema_document("bulk-manifest"), schema_document("bulk-result")
    if not isinstance(spec, dict) or not isinstance(spec.get("path"), list) or spec.get("item_schema") is not None:
        raise _internal()
    path = tuple(spec["path"])
    if path not in CUSTODY_PATHS or spec.get("result_schema") != result_document(path):
        raise _internal()
    return Schemas(manifest=_validator(manifest), result=_validator(result),
                   manifest_branches=_checked_branches(manifest, MANIFEST_BRANCHES),
                   result_branches=_checked_branches(result, RESULT_BRANCHES),
                   bulk_manifest=_validator(bulk_manifest), bulk_result=_validator(bulk_result),
                   bulk_manifest_branches=_checked_branches(bulk_manifest, BULK_MANIFEST_BRANCHES),
                   bulk_result_branches=_checked_branches(bulk_result, BULK_RESULT_BRANCHES),
                   leaf_result=_validator(spec["result_schema"]))


# ---------------------------------------------------------------------------
# 3. Budget and binding
# ---------------------------------------------------------------------------

def budget(started):
    """The one monotonic budget: 120 s from the renderer's start."""
    from ..services.types import Cancellation, ExecutionBudget
    return ExecutionBudget(started=started, deadline=started + BUDGET_S, cancel=Cancellation())


@dataclass(frozen=True, repr=False)
class Bound:
    request: CustodyInvocation
    schemas: Schemas
    observe: object

    def __repr__(self):
        return "Bound(<redacted>)"


_BOUND = contextvars.ContextVar("kli_node_custody_invocation", default=None)


@contextmanager
def bind(request, *, schemas, observe):
    """Bind the admitted request, the verified schemas and the observer to
    exactly one ``run_cli`` call."""
    token = _BOUND.set(Bound(request=request, schemas=schemas, observe=observe))
    try:
        yield
    finally:
        _BOUND.reset(token)


def bound(path, parsed):
    """The invocation bound for this leaf and this parse; anything else (a
    direct call, another leaf, another parse) is internal."""
    invocation = _BOUND.get()
    if invocation is None or invocation.request.path != tuple(path) or invocation.request.parsed is not parsed:
        raise _internal()
    return invocation


# ---------------------------------------------------------------------------
# 4. Input custody: every descriptor and alias checked before any source is
#    consumed; borrowed descriptors stay the caller's, owned ones are closed.
# ---------------------------------------------------------------------------

def _identity(st):
    return (st.st_dev, st.st_ino)


def _snapshot(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_uid, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _fstat(fd, argument):
    try:
        return os.fstat(fd)
    except OSError:
        raise unsafe_input(argument) from None


def _access(fd, argument):
    try:
        return fcntl.fcntl(fd, fcntl.F_GETFL)
    except OSError:
        raise unsafe_input(argument) from None


def _offset(fd, argument):
    try:
        return os.lseek(fd, 0, os.SEEK_CUR)
    except OSError:
        raise unsafe_input(argument) from None


def _tty(fd):
    try:
        return os.isatty(fd)
    except OSError:
        return True


def _private_regular(st):
    return (stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.geteuid()
            and stat.S_IMODE(st.st_mode) == 0o600)


def _private_directory(st):
    return stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700


class Held:
    """The checked input descriptors of one invocation. ``inputs`` maps the
    canonical flag to (descriptor, owned, fstat snapshot). Its text is
    constant and redacted. A regular file is compared on every snapshot
    field; a pipe, whose size changes as it is read, and the enrollment
    destination, which grows by the export, on identity, type, mode, links
    and owner only."""

    __slots__ = ("inputs", "_closed")

    def __init__(self):
        self.inputs = {}
        self._closed = False

    def __repr__(self):
        return "Held(<redacted>)"

    def fd(self, argument):
        return self.inputs[argument][0]

    def identities(self):
        return frozenset(_identity_of(snap) for _, _, snap in self.inputs.values())

    def recheck(self, argument, *, size=None):
        """The descriptor still names the same unchanged file (a pipe: the
        same pipe). With ``size``, the identity fields and that exact size."""
        fd, _, snap = self.inputs[argument]
        st = _fstat(fd, argument)
        current = _snapshot(st)
        strict = stat.S_ISREG(st.st_mode) and argument != "--enrollment-fd" and size is None
        if current[:5] != snap[:5] or (strict and current != snap) or (size is not None and st.st_size != size):
            raise unsafe_input(argument)
        return st

    def unchanged(self):
        """True only while every held input names its original file."""
        try:
            for argument in self.inputs:
                self.recheck(argument)
        except KliError:
            return False
        return True

    def close(self):
        if self._closed:
            return
        self._closed = True
        for fd, owned, _ in self.inputs.values():
            if owned:
                try:
                    os.close(fd)
                except OSError:
                    pass


def _identity_of(snapshot):
    return snapshot[:2]


WALK_ENTRIES = 4096
WALK_DEPTH = 16


def _walk_identities(root):
    """Every (st_dev, st_ino) below an existing directory, read-only and
    without following any link, bounded by WALK_ENTRIES and WALK_DEPTH. An
    absent root is empty; an unreadable or oversized tree cannot be proven
    disjoint and is refused."""
    found = set()
    try:
        st = os.lstat(root)
    except FileNotFoundError:
        return found
    except OSError:
        raise unsafe_input(None) from None
    if not stat.S_ISDIR(st.st_mode):
        return {_identity(st)}
    pending = [(root, 0)]
    while pending:
        directory, depth = pending.pop()
        if depth > WALK_DEPTH:
            raise unsafe_input(None)
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    entry_st = entry.stat(follow_symlinks=False)
                    found.add(_identity(entry_st))
                    if len(found) > WALK_ENTRIES:
                        raise unsafe_input(None)
                    if stat.S_ISDIR(entry_st.st_mode):
                        pending.append((entry.path, depth + 1))
        except OSError:
            raise unsafe_input(None) from None
    return found


_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


def _walk_descriptor(fd, identity):
    """Every (st_dev, st_ino) below the directory open on ``fd``, read-only,
    through fresh no-follow descriptors relative to it (never a path, and
    never the borrowed descriptor's own position), bounded like
    ``_walk_identities``. The first descriptor must still name ``identity``.
    Any failure cannot prove the tree disjoint and is refused."""
    found = set()
    try:
        top = os.open(".", _DIRECTORY_FLAGS, dir_fd=fd)
    except OSError:
        raise unsafe_input("--capture-fd") from None
    pending = [(top, 0)]
    try:
        try:
            if _identity(os.fstat(top)) != identity:
                raise unsafe_input("--capture-fd")
        except OSError:
            raise unsafe_input("--capture-fd") from None
        while pending:
            directory, depth = pending.pop()
            try:
                if depth > WALK_DEPTH:
                    raise unsafe_input("--capture-fd")
                with os.scandir(directory) as entries:
                    for entry in entries:
                        entry_st = entry.stat(follow_symlinks=False)
                        found.add(_identity(entry_st))
                        if len(found) > WALK_ENTRIES:
                            raise unsafe_input("--capture-fd")
                        if stat.S_ISDIR(entry_st.st_mode):
                            child = os.open(entry.name, _DIRECTORY_FLAGS, dir_fd=directory)
                            pending.append((child, depth + 1))
                            if _identity(os.fstat(child)) != _identity(entry_st):
                                raise unsafe_input("--capture-fd")
            except OSError:
                raise unsafe_input("--capture-fd") from None
            finally:
                os.close(directory)
    finally:
        for directory, _ in pending:
            try:
                os.close(directory)
            except OSError:
                pass
    return found


def _root_identities(roots):
    """The identities of the existing roots themselves (absent ones have none)."""
    found = set()
    for root in roots:
        try:
            found.add(_identity(os.lstat(root)))
        except FileNotFoundError:
            continue
        except OSError:
            raise unsafe_input("--capture-fd") from None
    return found


def check_outside(held, request):
    """P8-P section A: no input may be a store or control file. Every held
    input's inode is compared with every inode below the head directory R
    and below the installation lock root, read-only, before any source is
    consumed (single-link files cannot hide under a second name). P8-CHO
    section B: the capture directory D and every descendant are disjoint
    from those trees and from every other held input."""
    from ...app.keeping import Keeper
    from .runtime import installation_lock_root
    roots = (request.head_dir, installation_lock_root(Keeper))
    taken = _walk_identities(roots[0]) | _walk_identities(roots[1])
    for argument, (_, _, snap) in held.inputs.items():
        if _identity_of(snap) in taken:
            raise unsafe_input(argument)
    if "--capture-fd" in held.inputs:
        fd, _, snap = held.inputs["--capture-fd"]
        others = {_identity_of(s) for a, (_, _, s) in held.inputs.items() if a != "--capture-fd"}
        tops = _root_identities(roots)                 # D may not be, or hold, R or the lock root itself
        if _identity_of(snap) in tops or _walk_descriptor(fd, _identity_of(snap)) & (taken | others | tops):
            raise unsafe_input("--capture-fd")


def _open_passcode_file(path):
    from ..services import secrets as ssecrets
    from . import secrets
    try:
        return ssecrets._open_nofollow_path(path)
    except ssecrets.SecretSourceError as err:
        raise secrets.map_secret_error(err, argument="--passcode-file") from None


@contextmanager
def hold_inputs(request):
    """Check every input descriptor and every alias before any source is
    consumed (P8-P section A): distinct descriptor numbers, open, not a TTY,
    the required access mode, private single-link 0600 regular files owned
    by the effective user at offset zero for the manifest (read-only) and
    the enrollment destination (write-only, empty, no append), a private
    0700 directory owned by the effective user opened read-only for the
    capture directory, a private regular file or a pipe for the passcode,
    and no two inputs (or an input and a standard stream) sharing an inode.
    A passcode file is opened once without following links and checked
    through that held descriptor."""
    held = Held()
    try:
        numbers = [fd for fd in (request.manifest_fd, request.enrollment_fd, request.capture_fd) if fd is not None]
        if request.passcode_source == "passcode-fd":
            numbers.append(request.passcode_value)
        if len(set(numbers)) != len(numbers):
            raise unsafe_input("--passcode-fd" if request.passcode_source == "passcode-fd" else None)
        if request.manifest_fd is not None:
            fd = request.manifest_fd
            st = _fstat(fd, "--manifest-fd")
            mode = _access(fd, "--manifest-fd")
            if (_tty(fd) or not _private_regular(st) or mode & os.O_ACCMODE != os.O_RDONLY
                    or _offset(fd, "--manifest-fd") != 0):
                raise unsafe_input("--manifest-fd")
            held.inputs["--manifest-fd"] = (fd, False, _snapshot(st))
        if request.enrollment_fd is not None:
            fd = request.enrollment_fd
            st = _fstat(fd, "--enrollment-fd")
            mode = _access(fd, "--enrollment-fd")
            if (_tty(fd) or not _private_regular(st) or mode & os.O_ACCMODE != os.O_WRONLY or mode & os.O_APPEND
                    or st.st_size != 0 or _offset(fd, "--enrollment-fd") != 0):
                raise unsafe_input("--enrollment-fd")
            held.inputs["--enrollment-fd"] = (fd, False, _snapshot(st))
        if request.capture_fd is not None:
            fd = request.capture_fd
            st = _fstat(fd, "--capture-fd")
            mode = _access(fd, "--capture-fd")
            if _tty(fd) or not _private_directory(st) or mode & os.O_ACCMODE != os.O_RDONLY:
                raise unsafe_input("--capture-fd")
            try:
                dup = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 3)      # the stable duplicate, held through finish
            except OSError:
                raise unsafe_input("--capture-fd") from None
            held.inputs["--capture-fd"] = (dup, True, _snapshot(st))   # owned from here, closed on every exit
            if _identity(_fstat(dup, "--capture-fd")) != _identity(st):
                raise unsafe_input("--capture-fd")
        if request.passcode_source == "passcode-fd":
            fd, owned, argument = request.passcode_value, False, "--passcode-fd"
        else:
            fd, owned, argument = _open_passcode_file(request.passcode_value), True, "--passcode-file"
            held.inputs[argument] = (fd, True, None)                # owned from here, closed on every exit
        st = _fstat(fd, argument)
        mode = _access(fd, argument)
        regular = stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o600
        fifo = stat.S_ISFIFO(st.st_mode) and not owned
        if _tty(fd) or not (regular or fifo) or mode & os.O_ACCMODE != os.O_RDONLY:
            raise unsafe_input(argument)
        held.inputs[argument] = (fd, owned, _snapshot(st))
        streams = set()
        for std in (0, 1, 2):
            try:
                streams.add(_identity(os.fstat(std)))
            except OSError:
                continue
        identities = [_identity_of(snap) for _, _, snap in held.inputs.values()]
        if len(set(identities)) != len(identities) or set(identities) & streams:
            raise unsafe_input(None)
        check_outside(held, request)
        yield held
    finally:
        held.close()


# ---------------------------------------------------------------------------
# 5. The manifest: one bounded read, strict JSON, the frozen document, the
#    request's branch and sorted unique lists; canonical bytes for the service
# ---------------------------------------------------------------------------

class _Reject(Exception):
    pass


def _bounded_read(fd, budget, limit):
    """Read a regular file through an owned duplicate to EOF, at most limit+1
    bytes, checking cancellation and the deadline between chunks."""
    import time
    try:
        dup = os.dup(fd)
    except OSError:
        raise unsafe_input("--manifest-fd") from None
    buf = bytearray()
    try:
        while True:
            if budget.cancel.requested:
                raise interrupted()
            if time.monotonic() >= budget.deadline:
                raise deadline()
            try:
                chunk = os.read(dup, min(_CHUNK, limit + 1 - len(buf)))
            except InterruptedError:
                continue
            except OSError:
                raise unsafe_input("--manifest-fd") from None
            if not chunk:
                return bytes(buf)
            buf += chunk
            if len(buf) > limit:
                raise manifest_invalid()
    finally:
        os.close(dup)


def _depth_ok(text, limit):
    """Nesting depth while scanning, outside strings, before any parse."""
    depth = 0
    in_string = escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > limit:
                return False
        elif ch in "]}":
            depth -= 1
    return True


def _pairs(pairs):
    seen = set()
    for key, _ in pairs:
        if key in seen:
            raise _Reject()
        seen.add(key)
    return dict(pairs)


def _integer(text):
    if text.startswith("-") or len(text) > 19:
        raise _Reject()
    value = int(text)
    if value > INTEGER_MAX:
        raise _Reject()
    return value


def _reject(_):
    raise _Reject()


def _count_and_check(value, budget_left):
    """Count every value; refuse lone surrogates in any string or key."""
    stack = [value]
    count = 0
    while stack:
        item = stack.pop()
        count += 1
        if count > budget_left:
            raise _Reject()
        if isinstance(item, str):
            _no_surrogate(item)
        elif isinstance(item, dict):
            for key, sub in item.items():
                _no_surrogate(key)
                stack.append(sub)
        elif isinstance(item, list):
            stack.extend(item)
    return count


def _no_surrogate(text):
    if any("\ud800" <= ch <= "\udfff" for ch in text):
        raise _Reject()


def strict_json(data, *, limit, depth=MANIFEST_DEPTH, values=MANIFEST_VALUES):
    """Strict UTF-8 JSON object with an optional single final LF: no BOM,
    leading or trailing content, duplicate keys, floats, nonfinite numbers,
    integers outside 0..2**63-1, lone surrogates, nesting above ``depth``
    or more than ``values`` values. Raises _Reject."""
    if not isinstance(data, bytes) or len(data) > limit or data.startswith(b"\xef\xbb\xbf"):
        raise _Reject()
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise _Reject() from None
    body = text[:-1] if text.endswith("\n") else text
    if not body or not _depth_ok(body, depth):
        raise _Reject()
    decoder = json.JSONDecoder(object_pairs_hook=_pairs, parse_float=_reject, parse_int=_integer,
                               parse_constant=_reject)
    try:
        doc, end = decoder.raw_decode(body, 0)
    except (ValueError, RecursionError):
        raise _Reject() from None
    if end != len(body) or not isinstance(doc, dict):
        raise _Reject()
    _count_and_check(doc, values)
    return doc


def canonical_bytes(doc):
    return (json.dumps(doc, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
            + "\n").encode("utf-8")


def _sorted_unique(items, key=lambda x: x):
    keys = [key(i) for i in items]
    return all(a < b for a, b in zip(keys, keys[1:]))


def _lists_ok(doc):
    """P8-P section C: sorted unique recipients, senders, topics, clear,
    revoked, subjects by oid and bindings by (controller, watcher,
    watched); P8-CHO section B: peers and readers by aid. Witness,
    evidence and KEL order are preserved, never sorted."""
    grants = doc.get("grants")
    if grants is not None:
        if not _sorted_unique(grants, key=lambda g: g["recipient"]):
            return False
        if not all(_sorted_unique(g["senders"]) and _sorted_unique(g["topics"]) for g in grants):
            return False
    for name in ("clear", "revoked"):
        if name in doc and not _sorted_unique(doc[name]):
            return False
    if "subjects" in doc and not _sorted_unique(doc["subjects"], key=lambda s: s["oid"]):
        return False
    if "bindings" in doc and not _sorted_unique(doc["bindings"],
                                                key=lambda b: (b["controller"], b["watcher"], b["watched"])):
        return False
    for name in ("peers", "readers"):                  # P8-CHO section B: sorted unique by aid
        if name in doc and not _sorted_unique(doc[name], key=lambda x: x["aid"]):
            return False
    return True


def check_manifest(doc, request, schemas):
    """The frozen document of the role's family (P8-P, or bulk for a
    registrar or observer), then exactly the request's branch and AID, then
    the sorted unique lists. Returns the canonical bytes."""
    whole, keys, branches = schemas.for_role(request.role)[:3]
    if not whole.is_valid(doc):
        raise manifest_invalid()
    key = (request.operation, request.role)
    if key not in keys or not branches[keys.index(key)].is_valid(doc):
        raise manifest_invalid()
    if doc["operation"] != request.operation or doc["role"] != request.role or doc["aid"] != request.expected_aid:
        raise manifest_invalid()
    if not _lists_ok(doc):
        raise manifest_invalid()
    return canonical_bytes(doc)


def read_manifest(held, request, schemas, budget):
    """Read M once through a bounded owned duplicate, require the file to be
    unchanged and fully read, then admit it. Returns canonical bytes."""
    held.recheck("--manifest-fd")            # changed since the checks: refused before any byte is read
    data = _bounded_read(held.fd("--manifest-fd"), budget, MANIFEST_MAX)
    if held.recheck("--manifest-fd").st_size != len(data):
        raise unsafe_input("--manifest-fd")                 # not the whole file, or it changed meanwhile
    try:
        doc = strict_json(data, limit=MANIFEST_MAX)
    except _Reject:
        raise manifest_invalid() from None
    canonical = check_manifest(doc, request, schemas)
    if data not in (canonical, canonical[:-1]):
        raise manifest_invalid()                  # normalize nothing: canonical text, optional final LF
    return canonical


# ---------------------------------------------------------------------------
# 6. The passcode, once, through the held descriptor
# ---------------------------------------------------------------------------

def read_passcode(held, request, budget):
    """Read the selected source once through its held descriptor with the
    guarded loader (4096 bytes, strict framing, the budget's deadline and
    cancellation, no TTY) and return a one-shot ``node_options.Passcode``.
    Init requires exactly 21 base64url characters after framing."""
    from ..services import secrets as ssecrets
    from . import node_options, secrets
    argument = "--" + request.passcode_source
    fd = held.fd(argument)
    held.recheck(argument)                   # a source changed since the checks is refused before any byte is read
    value = None
    try:
        try:
            value = ssecrets.load_fd(fd, deadline=budget.deadline, cancel=budget.cancel)
        except ssecrets.SecretSourceError as err:
            if err.code == "INTERRUPTED":
                raise interrupted() from None
            if err.kind == "deadline":
                raise deadline() from None
            raise secrets.map_secret_error(err, argument=argument) from None
        if budget.cancel.requested:
            raise interrupted()
        held.recheck(argument)
        if request.operation == "init" and not _INIT_PASSCODE.fullmatch(value):
            raise passcode_malformed(argument)
        return node_options.Passcode(value)
    finally:
        value = None


# ---------------------------------------------------------------------------
# 7. The init-only enrollment export capability over the checked E
# ---------------------------------------------------------------------------

def _canonical_frame(frame):
    import base64
    if type(frame) is not str or not _BASE64URL.fullmatch(frame):
        return False
    try:
        raw = base64.urlsafe_b64decode(frame + "=" * (-len(frame) % 4))
    except (ValueError, TypeError):
        return False
    return 1 <= len(raw) <= FRAME_MAX and base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") == frame


def check_enrollment(document, role):
    """P8-P section C "E output": one canonical compact sorted UTF-8 object
    with one final LF, at most 360448 bytes, exactly schema_version "1",
    the role, a 44-character AID and three or four canonical unpadded
    base64url frames of 1..65536 decoded bytes. Returns the AID."""
    if type(document) is not bytes or len(document) > ENROLLMENT_MAX or not document.endswith(b"\n"):
        raise _internal()
    try:
        doc = strict_json(document, limit=ENROLLMENT_MAX, depth=2, values=10)   # the object, 3 scalars, list, <=4 frames
    except _Reject:
        raise _internal() from None
    if (set(doc) != {"schema_version", "role", "aid", "evidence"} or doc["schema_version"] != "1"
            or doc["role"] != role or type(doc["aid"]) is not str or not _TOKEN44.fullmatch(doc["aid"])
            or type(doc["evidence"]) is not list or not 3 <= len(doc["evidence"]) <= 4
            or not all(_canonical_frame(f) for f in doc["evidence"]) or canonical_bytes(doc) != document):
        raise _internal()
    return doc["aid"]


class EnrollmentSink:
    """``export(document)`` for the service: check the document, recheck the
    held E (same file, empty, offset zero), write it all through an owned
    duplicate, fsync, then recheck the size and offset. One call only. Any
    failure raises and marks the export uncertain (a partial export)."""

    __slots__ = ("_held", "_role", "_calls", "aid", "uncertain")

    def __init__(self, held, role):
        self._held = held
        self._role = role
        self._calls = 0
        self.aid = None
        self.uncertain = False

    def __repr__(self):
        return "EnrollmentSink(<redacted>)"

    def __call__(self, document):
        self._calls += 1
        if self._calls != 1:
            self.uncertain = True
            raise _internal()
        aid = check_enrollment(document, self._role)
        fd = self._held.fd("--enrollment-fd")
        self._held.recheck("--enrollment-fd", size=0)
        if _offset(fd, "--enrollment-fd") != 0:
            raise unsafe_input("--enrollment-fd")
        self.uncertain = True                        # from the first byte on, a failure is a partial export
        dup = os.dup(fd)
        try:
            view = memoryview(document)
            while view:
                try:
                    written = os.write(dup, view)
                except InterruptedError:
                    continue
                if written <= 0:
                    raise OSError(errno.EIO, "short write")
                view = view[written:]
            os.fsync(dup)
        finally:
            os.close(dup)
        self._held.recheck("--enrollment-fd", size=len(document))
        if _offset(fd, "--enrollment-fd") != len(document):
            raise unsafe_input("--enrollment-fd")
        self.uncertain = False
        self.aid = aid


def enrollment_sink(held, request):
    return EnrollmentSink(held, request.role) if request.operation == "init" else None


# ---------------------------------------------------------------------------
# 8. The service call and the one terminal record
# ---------------------------------------------------------------------------

def load_service():
    """Import the custody service only now: after admission, the schemas, the
    descriptor checks and the input reads."""
    try:
        from ..services import node_custody
    except ImportError:
        raise _internal() from None
    execute, klass = getattr(node_custody, "execute", None), getattr(node_custody, "CustodyRequest", None)
    if not callable(execute) or not callable(klass):
        raise _internal()
    return execute, klass


def capture_for(held, request):
    """The registrar's borrowed D, after rechecking it: the plain int number
    of the adapter's held duplicate (3..2**31-1, never a bool), which the
    service may fstat and openat but never closes. Every other branch has
    none."""
    if (request.operation, request.role) not in CAPTURE_BRANCHES:
        return None
    held.recheck("--capture-fd")
    fd = held.fd("--capture-fd")
    if type(fd) is not int or not 3 <= fd <= 2 ** 31 - 1:
        raise unsafe_input("--capture-fd")
    return fd


def _uncertain(observation):
    from ..services.types import Observation
    return Observation(local="unknown", network="not-started", cleanup=observation.cleanup,
                       stage=observation.stage, aid=observation.aid, sn=observation.sn, said=observation.said)


def finish(renderer, outcome, *, request, held, sink, schemas, public_flags, public_names):
    """One terminal record for the service outcome. Success is only the
    request's own result: the leaf's pinned result schema, then the whole
    frozen document of the role's family and the request's branch there,
    operation, role, state and AID (for init, the exported AID), with every
    held input unchanged. A failure keeps the frozen public mapping;
    a verification failure is the leaves' bad-evidence exit 5. Possible local
    effects are reported after any uncertain write."""
    from . import node_options
    from ..services.types import ServiceOutcome
    if not isinstance(outcome, ServiceOutcome):
        return renderer.error(_internal())
    data, warnings, error = errors.finalize_outcome(outcome, public_flags=public_flags, public_names=public_names)
    if error is not None:
        if error.category is Category.VERIFICATION:
            # The service emits bad evidence as invalid_state (W-127 seam answer); a verification
            # kind would be exit 9, outside the leaves' exit codes, so it is the bad-evidence 5.
            error = error.with_observation(error.observation, category=Category.CONFLICT)
        if sink is not None and sink.uncertain and error.observation.local == "unchanged":
            error = error.with_observation(_uncertain(error.observation))
        return renderer.error(error)
    try:
        data = node_options._plain(data)
    except KliError:
        return renderer.error(_internal(outcome.observation))
    key = (request.operation, request.role)
    whole, keys, branches = schemas.for_role(request.role)[3:]
    if (not isinstance(data, dict) or not schemas.leaf_result.is_valid(data) or not whole.is_valid(data)
            or key not in keys or not branches[keys.index(key)].is_valid(data)
            or not node_options.same(data["operation"], request.operation)
            or not node_options.same(data["role"], request.role)
            or not node_options.same(data["state"], STATES[request.operation])):
        return renderer.error(_internal(outcome.observation))
    if request.operation == "init":
        if sink is None or sink.uncertain or sink.aid is None or not node_options.same(data["aid"], sink.aid):
            return renderer.error(_internal(outcome.observation))
    elif not node_options.same(data["aid"], request.expected_aid):
        return renderer.error(_internal(outcome.observation))
    if not held.unchanged():
        return renderer.error(_internal(outcome.observation))          # no success if an input changed
    if not renderer.mode.machine:
        for warning in warnings:
            renderer.diagnostic(f"kli: warning [{warning['code']}]: {warning['message']}")
        line = f"node {data['operation']}: role {data['role']}, aid {data['aid']}, state {data['state']}\n"
        if not renderer._write(line):
            return errors.EXIT_CODES[Category.INTERNAL]
        return renderer.result(data)
    return renderer.result(data, warnings=warnings)


def _internal(observation=None):
    if observation is None:
        return errors.internal_error()
    return errors.internal_error(observation=_uncertain(observation) if observation.local == "unchanged"
                                 else observation)


def run(path, parsed, *, flags, budget, renderer):
    """The whole leaf after admission: check every input, read the manifest
    once, read the passcode once, call the service once, render once."""
    from . import catalog
    invocation = bound(path, parsed)
    request, schemas = invocation.request, invocation.schemas
    if budget.cancel.requested:
        return renderer.error(interrupted())
    passcode = None
    with hold_inputs(request) as held:
        try:
            manifest = None
            if request.path in MANIFEST_PATHS:
                manifest = read_manifest(held, request, schemas, budget)
            passcode = read_passcode(held, request, budget)
            sink = enrollment_sink(held, request)
            if budget.cancel.requested:
                return renderer.error(interrupted())
            import time
            if time.monotonic() >= budget.deadline:
                return renderer.error(deadline())
            execute, klass = load_service()
            extra = {}
            if (request.operation, request.role) in CAPTURE_BRANCHES:
                extra["capture"] = capture_for(held, request)
            from ...app.keeping import Keeper
            from .runtime import installation_lock_root
            service_request = klass(operation=request.operation, role=request.role, head_dir=request.head_dir,
                                    name=request.name, base=request.base, alias=request.alias,
                                    expected_aid=request.expected_aid, http=request.http, tcp=request.tcp,
                                    manifest=manifest, authorized=True)
            outcome = execute(service_request, passcode=passcode, budget=budget,
                              select_root=lambda: installation_lock_root(Keeper), export=sink, **extra)
        finally:
            if passcode is not None:
                passcode.discard()
            passcode = None
        return finish(renderer, outcome, request=request, held=held, sink=sink, schemas=schemas,
                      public_flags=catalog.public_flags(path), public_names=catalog.public_paths())
