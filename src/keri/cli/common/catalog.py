# -*- encoding: utf-8 -*-
"""
keri.cli.common.catalog module

ADR-002 pure catalog boundary: the packaged inert legacy seed
(``legacy-catalog.json``) compiled together with adjacent upgraded
``<stem>.spec.json`` descriptors discovered under the ``commands`` tree
without initialising any command package (ADR-002 §2, §7; ADR-006 §4).

Public surface: ``catalog()``, ``describe(path)``, ``build_parser(spec)``,
``normalize_input(spec, namespace)``, ``validate_input(spec, values)``,
``capabilities(group=())``, ``catalog_revision()``, ``sidecars()``,
``validate_against(urn, document)`` and the token-aware bootstrap lexer
``lex(argv)`` used by the entrypoint. Loading metadata imports no command
module, constructs no handler, store or HIO scheduler, and resolves no
environment, configuration, secret or stdin value.
"""
import argparse
import contextvars
import copy
import difflib
import hashlib
import json
import re
from dataclasses import dataclass
from importlib import resources

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError
from referencing import Registry, Resource

from . import errors
from .outputting import Selector

CONTRACT_VERSION = "1"
PLATFORM = {
    "python_requires": "~=3.14.0",
    "hio": "0.7.21",
    "lmdb": "2.3.0",
    "output_schema_version": "1",
}
_SEED_RESOURCE = "legacy-catalog.json"
_SCHEMA_PACKAGE = __package__ + ".schemas"
SCHEMA_URNS = {
    "urn:keri:kli:envelope:1": "envelope-v1.schema.json",
    "urn:keri:kli:command:1": "command-v1.schema.json",
    "urn:keri:kli:capabilities:1": "capabilities-v1.schema.json",
    "urn:keri:kli:preview:1": "preview-v1.schema.json",
}
_COMMANDS_DIR = "commands"
_SIDECAR_SUFFIX = ".spec.json"
_PATH_TOKEN_RE = re.compile(r"^[a-z][a-z0-9_-]*$")
_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")
_FLAG_RE = re.compile(r"^-{1,2}[^= ]+$")
_ENV_RE = re.compile(r"^KLI_[A-Z0-9_]+$")
_NEGATIVE_NUMBER_RE = re.compile(r"^-\d+$|^-\d*\.\d+$")
_ARITIES = ("0", "1", "*", "+")
_MUTABILITY = ("read", "local-write", "kel-irreversible", "network-coord")
_EFFECTS = ("read", "local-write", "kel-irreversible", "tel-irreversible", "network-coord")
_IRREVERSIBLE = {"kel-irreversible", "tel-irreversible"}
_REQUIRED = ("contract_version", "command", "path", "status", "summary", "mutability", "effects",
             "input_schema", "parameters", "result_schema", "item_schema", "formats", "features",
             "exit_codes", "protocol_versions")
_SELECTOR_FLAG = "--output"
_VALID_SELECTORS = ("human", "json", "ndjson")
_SCHEMA_KEYWORDS_WITH_SCHEMAS = ("properties", "patternProperties", "$defs", "definitions", "dependentSchemas")
_SCHEMA_KEYWORDS_WITH_LISTS = ("allOf", "anyOf", "oneOf", "prefixItems")
_SCHEMA_KEYWORDS_SINGLE = ("items", "additionalProperties", "not", "if", "then", "else", "contains",
                           "propertyNames", "unevaluatedProperties", "unevaluatedItems")

_tables = None
_registry = None


@dataclass(frozen=True)
class Tables:
    """Compiled catalog: sorted descriptors, group summaries, leaf index and
    public flag sets. Values are the compiler's own copies; callers get
    deep copies through the public functions."""
    commands: tuple
    groups: dict
    by_path: dict
    flags: dict


def _invalid(reason):
    return errors.internal_error("CATALOG_INVALID")


# ---------------------------------------------------------------------------
# Packaged resources
# ---------------------------------------------------------------------------

def _seed_text():
    return resources.files(__package__).joinpath(_SEED_RESOURCE).read_text(encoding="utf-8")


def _schema_documents():
    docs = {}
    root = resources.files(_SCHEMA_PACKAGE)
    for urn, name in SCHEMA_URNS.items():
        try:
            doc = json.loads(root.joinpath(name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise _invalid("schema resource") from None
        if not isinstance(doc, dict) or doc.get("$id") != urn:
            raise _invalid("schema id")
        docs[urn] = doc
    return docs


def registry():
    """Local-only reference registry over the four packaged contract schemas."""
    global _registry
    if _registry is None:
        reg = Registry()
        for urn, doc in _schema_documents().items():
            reg = reg.with_resource(urn, Resource.from_contents(doc))
        _registry = reg
    return _registry


def validate_against(urn, document):
    """Validate ``document`` against a packaged contract schema; a failure
    is a catalog error (never a reason to fetch or import anything)."""
    if urn not in SCHEMA_URNS:
        raise _invalid("unregistered schema")
    try:
        Draft202012Validator({"$ref": urn}, registry=registry()).validate(document)
    except ValidationError:
        raise _invalid("schema violation") from None


def sidecars():
    """Adjacent ``<stem>.spec.json`` descriptors under the commands tree as
    ``(name, text)`` pairs, found by traversing the CLI package's resources.
    No command package is initialised."""
    found = []
    root = resources.files(__package__.rsplit(".", 1)[0]).joinpath(_COMMANDS_DIR)

    def walk(node, prefix):
        try:
            entries = list(node.iterdir())
        except (OSError, NotADirectoryError):
            return
        for child in sorted(entries, key=lambda c: c.name):
            if child.name == "__pycache__":
                continue
            if child.is_dir():
                walk(child, prefix + child.name + "/")
            elif child.name.endswith(_SIDECAR_SUFFIX):
                found.append((prefix + child.name if prefix else child.name,
                              child.read_text(encoding="utf-8")))

    if root.is_dir():
        walk(root, "")
    return tuple(found)


# ---------------------------------------------------------------------------
# Descriptor checks
# ---------------------------------------------------------------------------

def _check_effects(d):
    effects = d["effects"]
    if (not isinstance(effects, list) or not effects or len(set(effects)) != len(effects)
            or any(e not in _EFFECTS for e in effects) or "read" not in effects):
        raise _invalid("effects")
    eff = set(effects)
    m = d["mutability"]
    if m not in _MUTABILITY:
        raise _invalid("mutability")
    if m == "read" and eff != {"read"}:
        raise _invalid("read underclassified")
    if m == "local-write" and ("local-write" not in eff or eff & (_IRREVERSIBLE | {"network-coord"})):
        raise _invalid("local-write underclassified")
    if m == "kel-irreversible" and (not eff & _IRREVERSIBLE or "network-coord" in eff):
        raise _invalid("kel-irreversible underclassified")
    if m == "network-coord" and "network-coord" not in eff:
        raise _invalid("network-coord underclassified")


def _check_parameters(d):
    names, flags = set(), set()
    for p in d["parameters"]:
        if set(p) != {"name", "flags", "arity", "secret", "env"}:
            raise _invalid("parameter fields")
        if not _NAME_RE.match(p["name"]) or p["name"] in names:
            raise _invalid("parameter name")
        names.add(p["name"])
        for f in p["flags"]:
            if not _FLAG_RE.match(f) or f in flags:
                raise _invalid("flag")
            flags.add(f)
        if p["arity"] not in _ARITIES or not isinstance(p["secret"], bool):
            raise _invalid("arity/secret")
        if any(not _ENV_RE.match(e) for e in p["env"]) or len(set(p["env"])) != len(p["env"]):
            raise _invalid("env")
    return names, frozenset(flags)


def _check_legacy_descriptor(d):
    if set(d) != set(_REQUIRED):
        raise _invalid("fields")
    path = d["path"]
    if (not isinstance(path, list) or not path or
            any(not isinstance(t, str) or not _PATH_TOKEN_RE.match(t) for t in path)):
        raise _invalid("path")
    if d["contract_version"] != CONTRACT_VERSION or d["status"] != "legacy":
        raise _invalid("status")
    if d["command"] != "kli " + " ".join(path):
        raise _invalid("command")
    _check_effects(d)
    if (d["input_schema"] is not None or d["result_schema"] is not None or d["item_schema"] is not None
            or d["formats"] != ["human"] or d["features"] != [] or d["exit_codes"] != []
            or d["protocol_versions"] is not None or not isinstance(d["summary"], str)):
        raise _invalid("legacy fields")
    _, flags = _check_parameters(d)
    if path[0] == NODE_GROUP:
        raise _invalid("legacy node path")
    return tuple(path), flags


def _static(value):
    """A static documented default: JSON data without directive-like keys."""
    if isinstance(value, dict):
        return all(isinstance(k, str) and not k.startswith("$") and _static(v) for k, v in value.items())
    if isinstance(value, list):
        return all(_static(v) for v in value)
    return value is None or isinstance(value, (bool, int, float, str))


def _subschemas(schema):
    """Yield every subschema object of a schema, including itself."""
    if isinstance(schema, bool):
        return
    if not isinstance(schema, dict):
        raise _invalid("schema shape")
    yield schema
    for key in _SCHEMA_KEYWORDS_WITH_SCHEMAS:
        group = schema.get(key)
        if isinstance(group, dict):
            for sub in group.values():
                yield from _subschemas(sub)
    for key in _SCHEMA_KEYWORDS_WITH_LISTS:
        group = schema.get(key)
        if isinstance(group, list):
            for sub in group:
                yield from _subschemas(sub)
    for key in _SCHEMA_KEYWORDS_SINGLE:
        if key in schema:
            yield from _subschemas(schema[key])


def _check_embedded_schema(schema, *, root_closed):
    if schema is None:
        return
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError:
        raise _invalid("embedded schema") from None
    if root_closed and (not isinstance(schema, dict) or schema.get("additionalProperties", True) is not False
                        or schema.get("type") != "object"):
        raise _invalid("input root must be a closed object")
    for sub in _subschemas(schema):
        ref = sub.get("$ref")
        if ref is not None and not (isinstance(ref, str) and (ref.startswith("#") or ref in SCHEMA_URNS)):
            raise _invalid("non-local reference")
        if "default" in sub and not _static(sub["default"]):
            raise _invalid("non-static default")
        if sub.get("writeOnly") is True and ("default" in sub or "examples" in sub):
            raise _invalid("secret with default/example")


def _check_upgraded_descriptor(d):
    validate_against("urn:keri:kli:command:1", d)
    path = tuple(d["path"])
    if d["status"] != "upgraded" or d["contract_version"] != CONTRACT_VERSION:
        raise _invalid("status")
    if d["command"] != "kli " + " ".join(path):
        raise _invalid("command")
    _check_effects(d)
    names, flags = _check_parameters(d)
    _check_embedded_schema(d["input_schema"], root_closed=True)
    _check_embedded_schema(d["result_schema"], root_closed=False)
    _check_embedded_schema(d["item_schema"], root_closed=False)
    properties = d["input_schema"].get("properties", {})
    if not isinstance(properties, dict) or not names <= set(properties):
        raise _invalid("parameter without input property")
    for p in d["parameters"]:
        if p["secret"]:
            prop = properties[p["name"]]
            if not isinstance(prop, dict) or prop.get("writeOnly") is not True:
                raise _invalid("secret not writeOnly")
    if not set(d["features"]) <= flags:
        raise _invalid("feature without flag")
    if path[0] == NODE_GROUP:
        _check_node_descriptor(d, path, flags)
    return path, flags


# W-87 (ADR-011 C, W-80 "C adapter contract"): the node group is reserved for
# the four continuous-service paths, and only an upgraded descriptor may fill
# one. A D path is absent until its own descriptor ships. Every node leaf
# declares the packet's effect class. None takes a cleartext secret, preview,
# confirmation token, once or generic timeout flag. The legacy seed holds no
# node path (_check_legacy_descriptor runs this check too).
NODE_GROUP = "node"
NODE_SERVICE_PATHS = (("node", "run"), ("node", "start"), ("node", "status"), ("node", "stop"))
_NODE_EFFECTS = {
    ("node", "run"): ("network-coord", frozenset(_EFFECTS)),
    ("node", "start"): ("network-coord", frozenset(_EFFECTS)),
    ("node", "status"): ("read", frozenset({"read"})),
    ("node", "stop"): ("local-write", frozenset({"read", "local-write"})),
}
_NODE_FORBIDDEN_FLAGS = frozenset({"--dry-run", "--confirm-token", "--once", "--timeout", "--passcode"})

# W-128 (P8-P section E, keripy-wt-arch 6b7dd218): exactly five offline custody
# leaves join the four service paths, nine node leaves in all. Each is an
# upgraded descriptor with the packet's maximal effect class (imported KELs
# included; no TEL or network capability), human and JSON formats, --yes as
# its only feature, the fixed exit codes, no item schema, no environment
# name and no secret, profile, address-default, timeout or passcode option.
# Only init and provision take --role. The adapter (common/node_custody_options)
# additionally requires the descriptor to equal its own closed contract and
# the result schema to be the whole frozen result document.
#
# W-133 (P8-CHO section B, keripy-wt-arch 8b64819a): init and provision also
# take --role registrar|observer, and two more offline leaves revise a stopped
# registrar or observer, eleven node leaves in all. A registrar's provision
# and revise import the captured publication, so provision and registrar
# revise add the TEL effect (the mutability stays kel-irreversible, the frozen
# vocabulary's irreversible class); only those two leaves take --capture-fd.
# Init and provision pin the ordered anyOf of the whole P8-P result document
# then the whole bulk result document; the two bulk revise leaves pin the
# whole bulk result document.
NODE_CUSTODY_PATHS = (("node", "init"), ("node", "provision"), ("node", "client", "provision"),
                      ("node", "mailbox", "revise"), ("node", "mailbox", "deny"),
                      ("node", "registrar", "revise"), ("node", "observer", "revise"))
_KEL_EFFECTS = frozenset({"read", "local-write", "kel-irreversible"})
_TEL_EFFECTS = frozenset({"read", "local-write", "kel-irreversible", "tel-irreversible"})
_LOCAL_EFFECTS = frozenset({"read", "local-write"})
_NODE_EFFECTS.update({
    ("node", "init"): ("kel-irreversible", _KEL_EFFECTS),
    ("node", "provision"): ("kel-irreversible", _TEL_EFFECTS),
    ("node", "client", "provision"): ("local-write", _LOCAL_EFFECTS),
    ("node", "mailbox", "revise"): ("kel-irreversible", _KEL_EFFECTS),
    ("node", "mailbox", "deny"): ("local-write", _LOCAL_EFFECTS),
    ("node", "registrar", "revise"): ("kel-irreversible", _TEL_EFFECTS),
    ("node", "observer", "revise"): ("kel-irreversible", _KEL_EFFECTS),
})
_CUSTODY_FORBIDDEN_FLAGS = _NODE_FORBIDDEN_FLAGS | frozenset({
    "--node", "--lock-timeout", "--startup-timeout", "--passcode-file", "--passcode-fd", "--nopasscode",
    "--salt", "--seed", "--aeid", "--duration", "--ready-file", "--generation", "--non-interactive"})
_CUSTODY_ROLE_PATHS = frozenset({("node", "init"), ("node", "provision")})
_CUSTODY_CAPTURE_PATHS = frozenset({("node", "provision"), ("node", "registrar", "revise")})
_BULK_REVISE_PATHS = frozenset({("node", "registrar", "revise"), ("node", "observer", "revise")})
_CUSTODY_RESULT_ID = "urn:keri:kli:node-custody-result:1"
_BULK_RESULT_ID = "urn:keri:kli:node-bulk-result:1"
_CUSTODY_EXIT_CODES = [0, 1, 2, 3, 4, 5, 6, 7, 8, 130]


def _check_node_descriptor(d, path, flags):
    if path not in NODE_SERVICE_PATHS + NODE_CUSTODY_PATHS or d["status"] != "upgraded":
        raise _invalid("node path")
    mutability, effects = _NODE_EFFECTS[path]
    if d["mutability"] != mutability or set(d["effects"]) != effects:
        raise _invalid("node effects")
    if flags & _NODE_FORBIDDEN_FLAGS or any(p["secret"] for p in d["parameters"]):
        raise _invalid("node controls")
    if path in NODE_CUSTODY_PATHS:
        _check_custody_descriptor(d, path, flags)


def _check_custody_descriptor(d, path, flags):
    """W-128: the per-path closed shape of an offline custody leaf."""
    if (d["formats"] != ["human", "json"] or d["features"] != ["--yes"] or d["item_schema"] is not None
            or d["exit_codes"] != _CUSTODY_EXIT_CODES or not d["summary"].strip()):
        raise _invalid("custody fields")
    emits = ["2.0"] if path == ("node", "init") else []
    if d["protocol_versions"] != {"reads": ["2.0"], "emits": emits}:
        raise _invalid("custody protocol versions")
    if (flags & _CUSTODY_FORBIDDEN_FLAGS or ("--role" in flags) != (path in _CUSTODY_ROLE_PATHS)
            or ("--capture-fd" in flags) != (path in _CUSTODY_CAPTURE_PATHS)):
        raise _invalid("custody controls")
    if any(p["env"] or len(p["flags"]) != 1 for p in d["parameters"]):
        raise _invalid("custody parameters")
    if set(d["input_schema"].get("properties", {})) != {p["name"] for p in d["parameters"]}:
        raise _invalid("custody input")
    result = d["result_schema"]
    if not isinstance(result, dict):
        raise _invalid("custody result")
    if path in _CUSTODY_ROLE_PATHS:
        branches = result.get("anyOf")
        if (set(result) != {"anyOf"} or not isinstance(branches, list)
                or [b.get("$id") if isinstance(b, dict) else None for b in branches]
                != [_CUSTODY_RESULT_ID, _BULK_RESULT_ID]):
            raise _invalid("custody result")
    elif result.get("$id") != (_BULK_RESULT_ID if path in _BULK_REVISE_PATHS else _CUSTODY_RESULT_ID):
        raise _invalid("custody result")


# ---------------------------------------------------------------------------
# Compiler
# ---------------------------------------------------------------------------

def _compile(seed, sidecar_items):
    """Compile the seed document plus ``(name, text)`` sidecars into Tables.
    Sidecars override matching seed entries by canonical path; a duplicate
    upgraded path, or any invalid descriptor, fails the whole catalog."""
    if not isinstance(seed, dict) or seed.get("contract_version") != CONTRACT_VERSION:
        raise _invalid("seed")
    commands = seed.get("commands")
    if not isinstance(commands, list):
        raise _invalid("commands")
    by_path, flags = {}, {}
    for d in commands:
        path, pflags = _check_legacy_descriptor(d)
        if path in by_path:
            raise _invalid("duplicate path")
        by_path[path] = d
        flags[path] = pflags
    if [tuple(d["path"]) for d in commands] != sorted(by_path):
        raise _invalid("unsorted")
    upgraded = set()
    for name, text in sidecar_items:
        try:
            doc = json.loads(text)
        except ValueError:
            raise _invalid("sidecar json") from None
        if not isinstance(doc, dict):
            raise _invalid("sidecar shape")
        path, pflags = _check_upgraded_descriptor(doc)
        if path in upgraded:
            raise _invalid("duplicate upgraded path")
        upgraded.add(path)
        by_path[path] = doc
        flags[path] = pflags
    ordered = sorted(by_path)
    groups = {(): ""}
    for path in ordered:
        for i in range(1, len(path)):
            groups.setdefault(path[:i], "")
    for g in seed.get("groups", []):
        gpath = tuple(g.get("path", ()))
        if gpath not in groups or gpath in by_path:
            raise _invalid("group")
        groups[gpath] = str(g.get("summary", ""))
    for gpath in groups:
        if gpath in by_path:
            raise _invalid("group is leaf")
    return Tables(commands=tuple(by_path[p] for p in ordered), groups=groups, by_path=by_path, flags=flags)


def _load():
    global _tables
    if _tables is None:
        try:
            seed = json.loads(_seed_text())
        except ValueError:
            raise _invalid("json") from None
        _tables = _compile(seed, sidecars())
    return _tables


# ---------------------------------------------------------------------------
# Public catalog API
# ---------------------------------------------------------------------------

def catalog():
    """Fresh, sorted, JSON-compatible descriptors (legacy seed plus upgraded sidecars)."""
    return tuple(copy.deepcopy(d) for d in _load().commands)


def groups():
    return frozenset(_load().groups)


def group_summary(path):
    return _load().groups.get(tuple(path), "")


def children(path):
    path = tuple(path)
    seen = set()
    for leaf in _load().by_path:
        if len(leaf) > len(path) and leaf[:len(path)] == path:
            seen.add(leaf[len(path)])
    return tuple(sorted(seen))


def public_paths():
    return tuple(" ".join(p) for p in _load().by_path)


def public_flags(path):
    return _load().flags.get(tuple(path), frozenset())


def is_upgraded(path):
    d = _load().by_path.get(tuple(path))
    return d is not None and d["status"] == "upgraded"


def describe(path):
    """Exact leaf descriptor; an unknown path is a usage error with hints
    drawn only from the installed public command table."""
    path = tuple(path)
    by_path = _load().by_path
    if path not in by_path:
        hints = difflib.get_close_matches(" ".join(path), public_paths(), n=3, cutoff=0.7)
        raise errors.usage_error("UNKNOWN_COMMAND", did_you_mean=hints, resource_type="command")
    return copy.deepcopy(by_path[path])


# W-32 (W-24/D5; ADR-002 §4, architect #1657/#1663/#1664/#1721/#1723): on an
# upgraded descriptor a repeated optional flag either accumulates or is refused.
# Occurrences are tracked per parse call in a context variable that the strict
# parser resets on every exit, never inferred from namespace values or kept on
# an Action, so a reused parser is clean after success and after a failure.
_DUPLICATE_TEXT = "this option may be given only once"
_SEEN = contextvars.ContextVar("kli_catalog_seen_flags", default=None)


def _duplicate(action):
    seen = _SEEN.get()
    if seen is None:
        return False
    if action.dest in seen:
        return True
    seen.add(action.dest)
    return False


def _refuse(action):
    raise errors.usage_error("INVALID_ARGUMENT", argument=action.option_strings[0], message=_DUPLICATE_TEXT)


class _OnceStore(argparse.Action):
    """Scalar arity-1 flag: one occurrence per parse, across all its aliases."""

    def __call__(self, parser, namespace, values, option_string=None):
        if _duplicate(self):
            _refuse(self)
        setattr(namespace, self.dest, values)


class _OnceTrue(argparse.Action):
    """Arity-0 flag: one occurrence per parse, across all its aliases."""

    def __init__(self, option_strings, dest, default=False, required=False, help=None):
        super().__init__(option_strings=option_strings, dest=dest, nargs=0, const=True, default=default,
                         required=required, help=help)

    def __call__(self, parser, namespace, values, option_string=None):
        if _duplicate(self):
            _refuse(self)
        setattr(namespace, self.dest, True)


class _StrictParser(argparse.ArgumentParser):
    """Parser for upgraded descriptors: a fresh occurrence record per call."""

    def parse_known_args(self, args=None, namespace=None):
        token = _SEEN.set(set())
        try:
            return super().parse_known_args(args, namespace)
        finally:
            _SEEN.reset(token)

    def parse_known_intermixed_args(self, args=None, namespace=None):
        token = _SEEN.set(set())
        try:
            return super().parse_known_intermixed_args(args, namespace)
        finally:
            _SEEN.reset(token)


def _array_valued(spec, name):
    """True only when the normalized input property is exactly an array."""
    schema = spec.get("input_schema") or {}
    prop = (schema.get("properties") or {}).get(name)
    return isinstance(prop, dict) and prop.get("type") == "array"


def build_parser(spec):
    """Fresh strict parser for a descriptor: no environment/config
    resolution, no library-type conversion, no defaults for secrets.

    Upgraded descriptors (W-32): an optional arity-1 flag whose input
    property is an array appends one token per occurrence; optional
    '*'/'+' flags flatten their occurrences in order; any other optional
    arity-0/1 flag given twice, through any alias and even with an equal
    value, is INVALID_ARGUMENT/2 naming its canonical flag, never its value.
    Legacy descriptors keep argparse's last-wins so the inert pre-parse
    stays aligned with the unchanged legacy parser (staged compatibility,
    architect #1721)."""
    upgraded = spec.get("status") == "upgraded"
    klass = _StrictParser if upgraded else argparse.ArgumentParser
    parser = klass(prog=spec["command"], description=spec.get("summary") or None,
                   allow_abbrev=False, color=False)
    for p in spec["parameters"]:
        kwargs = {"dest": p["name"]}
        if p["arity"] == "0":
            kwargs["action"] = _OnceTrue if (upgraded and p["flags"]) else "store_true"
        elif p["arity"] in ("*", "+"):
            kwargs["nargs"] = p["arity"]
            if upgraded and p["flags"]:
                kwargs["action"] = "extend"
        elif upgraded and p["flags"]:
            kwargs["action"] = "append" if _array_valued(spec, p["name"]) else _OnceStore
        if p["secret"]:
            kwargs["help"] = "(secret; prefer file/fd sources)"
        if p["flags"]:
            parser.add_argument(*p["flags"], **kwargs)
        else:
            kwargs.pop("dest")
            kwargs["nargs"] = "?" if p["arity"] == "1" else kwargs.get("nargs", None)
            parser.add_argument(p["name"], **{k: v for k, v in kwargs.items() if v is not None})
    return parser


def normalize_input(spec, namespace):
    """Public normalized input values from a fresh parser's namespace: only
    declared parameters, repeated flags as arrays, omitted values dropped."""
    values = {}
    for p in spec["parameters"]:
        value = getattr(namespace, p["name"], None)
        if value is None:
            continue
        if p["arity"] in ("*", "+"):
            value = list(value)
            if not value and p["arity"] == "*" and not p["flags"]:
                continue
        values[p["name"]] = value
    return values


def validate_input(spec, values):
    """Validate normalized public input against the descriptor's input
    schema (ADR-002 §6); violations are usage errors naming the flag.

    A missing requirement at the root names the canonical flag of the first
    absent key in the schema's own required order; a key with no declared
    flag names nothing. The validator's message is never read and no input
    value is echoed (W-67, architect #3427)."""
    schema = spec["input_schema"]
    if schema is None:
        raise errors.usage_error("UNSUPPORTED_CAPABILITY", resource_type="command")
    flags_by_name = {p["name"]: (p["flags"][0] if p["flags"] else p["name"]) for p in spec["parameters"]}
    try:
        Draft202012Validator(schema, registry=registry()).validate(values)
    except ValidationError as ve:
        argument = None
        if ve.path:
            argument = flags_by_name.get(str(ve.path[0]))
        elif ve.validator == "required":
            argument = _missing_flag(spec, ve.validator_value, values)
        raise errors.usage_error("INVALID_ARGUMENT", argument=argument) from None
    return values


def _missing_flag(spec, required, values):
    """Canonical flag of the first key in `required` absent from `values`,
    or None when that key is no flagged parameter."""
    absent = next((key for key in required if key not in values), None)
    for p in spec["parameters"]:
        if p["name"] == absent:
            return p["flags"][0] if p["flags"] else None
    return None


def _canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def catalog_revision(commands=None):
    commands = list(catalog()) if commands is None else commands
    payload = {"platform": PLATFORM, "commands": commands, "exit_codes": dict(errors.EXIT_TABLE),
               "contract_version": CONTRACT_VERSION}
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


def capabilities(group=()):
    """Capabilities object for the full installed catalog, or for a group's
    descendant leaves; a subset keeps the full-catalog revision (ADR-002 §4)."""
    group = tuple(group)
    commands = list(catalog())
    revision = catalog_revision(commands)
    if group:
        tables = _load()
        if group in tables.by_path:
            raise errors.usage_error("INVALID_ARGUMENT", message="a command path is not a group",
                                     resource_type="command")
        if group not in tables.groups:
            hints = difflib.get_close_matches(" ".join(group), public_paths(), n=3, cutoff=0.7)
            raise errors.usage_error("UNKNOWN_COMMAND", did_you_mean=hints, resource_type="command")
        commands = [d for d in commands if tuple(d["path"][:len(group)]) == group]
    return {
        "contract_version": CONTRACT_VERSION,
        "catalog_revision": revision,
        "platform": dict(PLATFORM),
        "commands": commands,
        "exit_codes": dict(errors.EXIT_TABLE),
    }


# ---------------------------------------------------------------------------
# Bootstrap lexer (ADR-001 §2 / ADR-002 §4)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Lexed:
    path: tuple            # resolved catalog path tokens (group or leaf)
    leaf: dict | None      # descriptor when path is a leaf
    selectors: tuple       # Selector instances in argv order
    help: bool
    describe: bool
    argv: tuple            # argv with selector/describe tokens removed
    unknown: str | None    # first token that matched no catalog child, if any


def _looks_like_option(token):
    return token.startswith("-") and len(token) > 1 and not _NEGATIVE_NUMBER_RE.match(token)


def _arity_of(token, flags_arity):
    """Arity of a recognised option token; None when unknown."""
    if "=" in token and token.startswith("--"):
        return "0"  # inline payload: nothing further to consume
    if token in flags_arity:
        return flags_arity[token]
    if token.startswith("-") and not token.startswith("--") and len(token) > 2 and token[:2] in flags_arity:
        return "0"  # -nVALUE inline short payload
    return None


def lex(argv):
    argv = list(argv)
    by_path = _load().by_path
    path = ()
    leaf = None
    unknown = None
    selectors = []
    help_ = False
    describe_ = False
    kept = []
    flags_arity = {}
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == "--":
            kept.extend(argv[i:])
            break
        if tok in ("-h", "--help"):
            help_ = True
            kept.append(tok)
            i += 1
            continue
        if tok == "--describe":
            describe_ = True
            i += 1
            continue
        if tok == _SELECTOR_FLAG:
            if i + 1 < len(argv) and not _looks_like_option(argv[i + 1]):
                value = argv[i + 1]
                selectors.append(Selector(value=value, valid=value in _VALID_SELECTORS, position=i))
                i += 2
            else:
                selectors.append(Selector(value=None, valid=False, position=i))
                i += 1
            continue
        if tok.startswith(_SELECTOR_FLAG + "="):
            value = tok[len(_SELECTOR_FLAG) + 1:]
            selectors.append(Selector(value=value, valid=value in _VALID_SELECTORS, position=i))
            i += 1
            continue
        if _looks_like_option(tok):
            kept.append(tok)
            arity = _arity_of(tok, flags_arity)
            i += 1
            if arity == "1":
                if i < len(argv) and not _looks_like_option(argv[i]):
                    kept.append(argv[i])
                    i += 1
            elif arity in ("*", "+"):
                while i < len(argv) and not _looks_like_option(argv[i]):
                    kept.append(argv[i])
                    i += 1
            continue
        # non-option token
        if leaf is None and unknown is None:
            candidate = path + (tok,)
            if candidate in by_path:
                path = candidate
                leaf = by_path[candidate]
                flags_arity = {f: p["arity"] for p in leaf["parameters"] for f in p["flags"]}
            elif candidate[:-1] == path and tok in children(path):
                path = candidate
            else:
                unknown = tok
        kept.append(tok)
        i += 1
    return Lexed(path=path, leaf=copy.deepcopy(leaf) if leaf else None, selectors=tuple(selectors),
                 help=help_, describe=describe_, argv=tuple(kept), unknown=unknown)


# ---------------------------------------------------------------------------
# Discovery data and deliberate human rendering (ADR-002 §4; W-7)
# ---------------------------------------------------------------------------

DISCOVERY_PATHS = (("capabilities",), ("schema",))


def schema_data(path):
    """`kli schema` data: no path is the capabilities object, a leaf path is
    its descriptor, a group path is the exact subset; unknown paths are usage
    errors with installed-table hints only."""
    path = tuple(path)
    if not path:
        return capabilities()
    tables = _load()
    if path in tables.by_path:
        return describe(path)
    return capabilities(group=path)


def render_human(data):
    """Plain, deterministic human text for discovery data: one line per
    command for a capabilities object, indented JSON for a descriptor."""
    if "commands" in data and "catalog_revision" in data:
        lines = [f"catalog_revision {data['catalog_revision']}",
                 f"platform python{data['platform']['python_requires']} hio {data['platform']['hio']} "
                 f"lmdb {data['platform']['lmdb']} output-schema {data['platform']['output_schema_version']}"]
        for d in data["commands"]:
            lines.append(f"{d['command']:<36} {d['status']:<9} {d['mutability']:<16} {d['summary']}")
        return "\n".join(lines) + "\n"
    return json.dumps(data, indent=2, ensure_ascii=False, sort_keys=False) + "\n"
