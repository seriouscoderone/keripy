# -*- encoding: utf-8 -*-
"""
keri.cli.common.dispatching module

CLI-only bridge from an upgraded leaf's inert descriptor to its adapter
(W-20 / P1-upgraded-dispatch; ADR-001/002/005/006). The entrypoint uses it
in three steps:

1. ``prepare(lexed, mode)``: metadata-only. Formats, preserved holds and a
   strict fresh descriptor parse (arity, payloads, unknown flags) decide
   before anything is imported. The result carries ``parsed``: an
   immutable mapping of the values the user explicitly supplied, so a
   parser-synthesized False/None/default never masquerades as input.
2. ``resolve_adapter(prepared)``: import exactly the leaf module named by
   the validated canonical path under ``keri.cli.commands`` and return its
   ``run_cli``. The import is the only one; parents initialise lazily. A
   missing or non-callable hook is a fixed catalog error, never a legacy
   fallback.
3. ``invoke(adapter, prepared, *, flags, budget, renderer)``: call the
   hook once with the original context, keep the central error boundary
   (fixed redacted templates), and enforce exactly one terminal record in
   machine modes.

Nothing here reads a secret, an environment default, a configuration
file or a store, and nothing is logged.
"""
import difflib
import importlib
import re
from dataclasses import dataclass
from types import MappingProxyType

from . import errors
from . import catalog
from .runtime import HELD_DEMOS

COMMANDS_PACKAGE = "keri.cli.commands"
HOOK = "run_cli"
_TOKEN_RE = re.compile(r"^[a-z][a-z0-9_-]*$")


@dataclass(frozen=True)
class Prepared:
    path: tuple
    spec: dict
    parsed: MappingProxyType
    module: str


def module_name(path):
    """Import target for a validated canonical path: underscore spellings
    are preserved, nothing descriptor-supplied is trusted."""
    path = tuple(path)
    if not path or any(not isinstance(t, str) or not _TOKEN_RE.match(t) for t in path):
        raise errors.internal_error("CATALOG_INVALID")
    return COMMANDS_PACKAGE + "." + ".".join(path)


def hold_for(path, parsed):
    """Preserved applicable holds (common/runtime.py): demo commands and a
    based witness start."""
    path = tuple(path)
    if path in HELD_DEMOS:
        return "demo-command"
    if path == ("witness", "start") and parsed.get("base"):
        return "based-witness"
    return None


def _explicit(spec, tokens, namespace):
    """Values the user actually supplied: an option is present when one of
    its flag tokens appears before ``--`` (``--flag=value`` and ``-cVALUE``
    included); a positional is present when the parser bound a value."""
    before_sep = []
    for tok in tokens:
        if tok == "--":
            break
        before_sep.append(tok)
    present = {}
    for p in spec["parameters"]:
        name = p["name"]
        if p["flags"]:
            hit = False
            for tok in before_sep:
                if tok in p["flags"]:
                    hit = True
                elif tok.startswith("--") and "=" in tok and tok.split("=", 1)[0] in p["flags"]:
                    hit = True
                elif (tok.startswith("-") and not tok.startswith("--") and len(tok) > 2
                      and tok[:2] in p["flags"]):
                    hit = True
                if hit:
                    break
            if not hit:
                continue
        value = getattr(namespace, name, None)
        if value is None:
            continue
        if not p["flags"] and p["arity"] in ("*", "+") and not value:
            continue
        present[name] = list(value) if isinstance(value, (list, tuple)) else value
    return MappingProxyType(present)


def prepare(lexed, mode):
    """Metadata-only admission of an upgraded leaf request."""
    spec = catalog.describe(lexed.path)
    if spec["status"] != "upgraded":
        raise errors.usage_error("UNSUPPORTED_CAPABILITY", resource_type="command")
    if mode.value not in spec["formats"]:
        raise errors.usage_error("UNSUPPORTED_CAPABILITY", resource_type="command")
    tokens = list(lexed.argv)[len(lexed.path):]
    parser = catalog.build_parser(spec)
    try:
        namespace, extras = parser.parse_known_args(tokens)
    except SystemExit:
        raise errors.usage_error("INVALID_ARGUMENT") from None
    if extras:
        known = sorted(catalog.public_flags(lexed.path))
        hints = []
        for tok in extras:
            if tok.startswith("-"):
                hints.extend(difflib.get_close_matches(tok.split("=", 1)[0], known, n=2, cutoff=0.6))
        code = "UNRECOGNIZED_ARGUMENT" if any(t.startswith("-") for t in extras) else "INVALID_ARGUMENT"
        raise errors.usage_error(code, did_you_mean=tuple(dict.fromkeys(hints)))
    parsed = _explicit(spec, tokens, namespace)
    hold = hold_for(lexed.path, parsed)
    if hold is not None:
        raise errors.usage_error("UNSUPPORTED_CAPABILITY", resource_type="command",
                                 message=f"this command is held in this release ({hold})")
    return Prepared(path=tuple(lexed.path), spec=spec, parsed=parsed, module=module_name(lexed.path))


def help_text(spec):
    """Explicit help for an upgraded leaf from its descriptor alone."""
    return catalog.build_parser(spec).format_help()


def resolve_adapter(prepared):
    """Import only the leaf module and return its ``run_cli``."""
    try:
        module = importlib.import_module(prepared.module)
    except ImportError:
        raise errors.internal_error("CATALOG_INVALID") from None
    hook = getattr(module, HOOK, None)
    if not callable(hook):
        raise errors.internal_error("CATALOG_INVALID")
    return hook


def invoke(adapter, prepared, *, flags, budget, renderer):
    """Call the adapter once; map escapes through the fixed templates and
    enforce one terminal record in machine modes. Returns the exit code."""
    machine = renderer.mode.machine
    restore = _arm_single_terminal(renderer)
    try:
        code = adapter(prepared.parsed, flags=flags, budget=budget, renderer=renderer)
    except errors.KliError as error:
        if renderer.terminal:
            return _late(renderer)
        return renderer.error(error)
    except KeyboardInterrupt:
        if renderer.terminal:
            return _late(renderer)
        return renderer.error(errors.interrupted_error())
    except Exception as exc:  # noqa: BLE001 - central boundary; nothing of exc is printed
        if renderer.terminal:
            return _late(renderer)
        for line in errors.diagnostic_record(exc) if _debug() else ():
            renderer.diagnostic(line)
        return renderer.error(errors.internal_error())
    finally:
        restore()
    if machine and not renderer.terminal:
        return renderer.error(errors.internal_error("NO_TERMINAL_RESULT"))
    if not isinstance(code, int) or isinstance(code, bool) or code < 0 or code > 255:
        if renderer.terminal:
            return _late(renderer)
        return renderer.error(errors.internal_error())
    return code


def _arm_single_terminal(renderer):
    """While the adapter runs, a second terminal record (result or error
    after one was written) is a programming failure raised at the call
    site, so nothing late reaches stdout. Returns the restore callable."""
    original_result, original_error = renderer.result, renderer.error

    def result(*args, **kwargs):
        if renderer.terminal:
            raise errors.internal_error()          # a second terminal record is a programming failure
        return original_result(*args, **kwargs)

    def error(*args, **kwargs):
        if renderer.terminal:
            raise errors.internal_error()          # a second terminal record is a programming failure
        return original_error(*args, **kwargs)

    renderer.result, renderer.error = result, error

    def restore():
        del renderer.result
        del renderer.error
    return restore


def _debug():
    import os
    return bool(os.environ.get("DEBUG_KLI"))


def _late(renderer):
    """A raise or bad status after the terminal record: no second record,
    a fixed diagnostic, internal status."""
    renderer.diagnostic("INTERNAL_ERROR: the command failed after its result was recorded")
    return errors.EXIT_CODES[errors.Category.INTERNAL]
