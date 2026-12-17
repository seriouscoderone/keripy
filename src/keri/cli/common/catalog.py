# -*- encoding: utf-8 -*-
"""
keri.cli.common.catalog module

ADR-002 pure catalog boundary over the packaged inert legacy seed
(``legacy-catalog.json``): ``catalog()``, ``describe(path)``,
``build_parser(spec)``, ``capabilities()`` and the token-aware bootstrap
lexer ``lex(argv)`` used by the entrypoint. Loading metadata imports no
command module, constructs no handler, store or HIO scheduler, and resolves
no environment, configuration, secret or stdin value.
"""
import argparse
import copy
import difflib
import hashlib
import json
import re
from dataclasses import dataclass
from importlib import resources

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
_PATH_TOKEN_RE = re.compile(r"^[a-z][a-z0-9_-]*$")
_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")
_FLAG_RE = re.compile(r"^-{1,2}[^= ]+$")
_ENV_RE = re.compile(r"^KLI_[A-Z0-9_]+$")
_NEGATIVE_NUMBER_RE = re.compile(r"^-\d+$|^-\d*\.\d+$")
_ARITIES = ("0", "1", "*", "+")
_MUTABILITY = ("read", "local-write", "kel-irreversible", "network-coord")
_EFFECTS = ("read", "local-write", "kel-irreversible", "tel-irreversible", "network-coord")
_REQUIRED = ("contract_version", "command", "path", "status", "summary", "mutability", "effects",
             "input_schema", "parameters", "result_schema", "item_schema", "formats", "features",
             "exit_codes", "protocol_versions")
_SELECTOR_FLAG = "--output"
_VALID_SELECTORS = ("human", "json", "ndjson")

_seed = None  # (commands tuple, groups dict, by_path dict, flags dict)


def _invalid(reason):
    return errors.internal_error("CATALOG_INVALID")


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
    if d["mutability"] not in _MUTABILITY:
        raise _invalid("mutability")
    effects = d["effects"]
    if (not isinstance(effects, list) or not effects or len(set(effects)) != len(effects)
            or any(e not in _EFFECTS for e in effects) or "read" not in effects):
        raise _invalid("effects")
    eff = set(effects)
    if d["mutability"] == "read" and eff != {"read"}:
        raise _invalid("read underclassified")
    if d["mutability"] == "local-write" and ("local-write" not in eff or eff & {"kel-irreversible", "tel-irreversible", "network-coord"}):
        raise _invalid("local-write underclassified")
    if d["mutability"] == "kel-irreversible" and (not eff & {"kel-irreversible", "tel-irreversible"} or "network-coord" in eff):
        raise _invalid("kel-irreversible underclassified")
    if d["mutability"] == "network-coord" and "network-coord" not in eff:
        raise _invalid("network-coord underclassified")
    if (d["input_schema"] is not None or d["result_schema"] is not None or d["item_schema"] is not None
            or d["formats"] != ["human"] or d["features"] != [] or d["exit_codes"] != []
            or d["protocol_versions"] is not None or not isinstance(d["summary"], str)):
        raise _invalid("legacy fields")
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
    return tuple(path), frozenset(flags)


def _load():
    global _seed
    if _seed is not None:
        return _seed
    text = resources.files(__package__).joinpath(_SEED_RESOURCE).read_text(encoding="utf-8")
    try:
        doc = json.loads(text)
    except ValueError:
        raise _invalid("json") from None
    if not isinstance(doc, dict) or doc.get("contract_version") != CONTRACT_VERSION:
        raise _invalid("seed")
    commands = doc.get("commands")
    if not isinstance(commands, list):
        raise _invalid("commands")
    by_path, flags = {}, {}
    for d in commands:
        path, pflags = _check_legacy_descriptor(d)
        if path in by_path:
            raise _invalid("duplicate path")
        by_path[path] = d
        flags[path] = pflags
    ordered = sorted(by_path)
    if [tuple(d["path"]) for d in commands] != ordered:
        raise _invalid("unsorted")
    groups = {(): ""}
    for path in ordered:
        for i in range(1, len(path)):
            groups.setdefault(path[:i], "")
    for g in doc.get("groups", []):
        gpath = tuple(g.get("path", ()))
        if gpath not in groups or gpath in by_path:
            raise _invalid("group")
        groups[gpath] = str(g.get("summary", ""))
    for gpath in groups:
        if gpath in by_path:
            raise _invalid("group is leaf")
    _seed = (tuple(by_path[p] for p in ordered), groups, by_path, flags)
    return _seed


def catalog():
    """Fresh, sorted, JSON-compatible legacy descriptors."""
    return tuple(copy.deepcopy(d) for d in _load()[0])


def groups():
    return frozenset(_load()[1])


def group_summary(path):
    return _load()[1].get(tuple(path), "")


def children(path):
    path = tuple(path)
    seen = set()
    for leaf in _load()[2]:
        if len(leaf) > len(path) and leaf[:len(path)] == path:
            seen.add(leaf[len(path)])
    return tuple(sorted(seen))


def public_paths():
    return tuple(" ".join(p) for p in _load()[2])


def public_flags(path):
    return _load()[3].get(tuple(path), frozenset())


def describe(path):
    """Exact leaf descriptor; an unknown path is a usage error with hints
    drawn only from the installed public command table."""
    path = tuple(path)
    by_path = _load()[2]
    if path not in by_path:
        hints = difflib.get_close_matches(" ".join(path), public_paths(), n=3, cutoff=0.7)
        raise errors.usage_error("UNKNOWN_COMMAND", did_you_mean=hints, resource_type="command")
    return copy.deepcopy(by_path[path])


def build_parser(spec):
    """Fresh strict parser for a descriptor: no environment/config
    resolution, no library-type conversion, no defaults for secrets."""
    parser = argparse.ArgumentParser(prog=spec["command"], description=spec.get("summary") or None,
                                     allow_abbrev=False, color=False)
    for p in spec["parameters"]:
        kwargs = {"dest": p["name"]}
        if p["arity"] == "0":
            kwargs["action"] = "store_true"
        elif p["arity"] in ("*", "+"):
            kwargs["nargs"] = p["arity"]
        if p["secret"]:
            kwargs["help"] = "(secret; prefer file/fd sources)"
        if p["flags"]:
            parser.add_argument(*p["flags"], **kwargs)
        else:
            kwargs.pop("dest")
            kwargs["nargs"] = "?" if p["arity"] == "1" else kwargs.get("nargs", None)
            parser.add_argument(p["name"], **{k: v for k, v in kwargs.items() if v is not None})
    return parser


def _canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def catalog_revision(commands=None):
    commands = list(catalog()) if commands is None else commands
    payload = {"platform": PLATFORM, "commands": commands, "exit_codes": dict(errors.EXIT_TABLE),
               "contract_version": CONTRACT_VERSION}
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


def capabilities():
    commands = list(catalog())
    return {
        "contract_version": CONTRACT_VERSION,
        "catalog_revision": catalog_revision(commands),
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
    by_path = _load()[2]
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
