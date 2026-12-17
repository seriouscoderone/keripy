# -*- encoding: utf-8 -*-
"""
keri.cli.kli module

Token-aware ``kli`` entrypoint (W-3/P1, ADR-001/002/003).

Bootstrap order: lex argv against the inert catalog -> resolve the output
mode -> guard machine requests on legacy commands -> only then import the
legacy ``keri.cli.commands`` tree for human dispatch. Every path returns an
exit code from the frozen table; nothing here prints exception text.
"""
import argparse
import difflib
import os
import re
import signal
import sys
import threading
import time
from types import MethodType

from .common import errors
from .common.catalog import build_parser, lex, public_flags, public_paths
from .common.locking import acquire_lease
from .common.outputting import OutputMode, Renderer, command_string, resolve_output
from .common.runtime import namespace_warning, parse_runtime_flags, profile_for, start_budget
from .common.secrets import guard_passcode_applicability, resolve_passcode, runtime_slot_values
from .common.terming import color_enabled, set_machine_mode

_ARG_PREFIX_RE = re.compile(r"^argument (\S+?)/?(\S*): ")


class _ParseFailure(Exception):
    """Raised instead of argparse's SystemExit(2); carries no argv text."""

    def __init__(self, parser, message):
        super().__init__("parse failure")
        self.parser = parser
        self.message = message


def _raise_parse_failure(self, message):
    raise _ParseFailure(self, message)


def _patch_parsers(parser, color, seen=None):
    """Make every parser in the tree strict, non-exiting on error, and
    coloured only when the terming policy allows (machine mode, NO_COLOR,
    CLICOLOR=0, TERM=dumb and non-TTY all disable argparse colour)."""
    seen = set() if seen is None else seen
    if id(parser) in seen:
        return
    seen.add(id(parser))
    parser.allow_abbrev = False
    parser.color = color
    parser.error = MethodType(_raise_parse_failure, parser)
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for sub in action.choices.values():
                _patch_parsers(sub, color, seen)


def _legacy_parser():
    import multicommand
    from . import commands
    root = multicommand.create_parser(commands, prog="kli")
    _patch_parsers(root, color=color_enabled(sys.stdout))
    return root


def _flags_in(message, flags):
    """Public flags literally present in an argparse message, in message order."""
    found = []
    for token in re.findall(r"-{1,2}[A-Za-z0-9][\w-]*", message):
        if token in flags and token not in found:
            found.append(token)
    return found


def _classify_parse_failure(failure, flags):
    msg = failure.message
    flags = set(flags)
    if msg.startswith("the following arguments are required"):
        named = _flags_in(msg, flags)
        return errors.usage_error("MISSING_ARGUMENT", argument=named[0] if named else None)
    if msg.startswith("unrecognized arguments"):
        unknown = [t for t in msg[len("unrecognized arguments:"):].split() if t.startswith("-")]
        hints = []
        for tok in unknown:
            hints.extend(difflib.get_close_matches(tok.split("=", 1)[0], sorted(flags), n=2, cutoff=0.6))
        return errors.usage_error("UNRECOGNIZED_ARGUMENT", did_you_mean=tuple(dict.fromkeys(hints)))
    m = _ARG_PREFIX_RE.match(msg)
    argument = None
    if m:
        for cand in (m.group(1), m.group(2)):
            if cand in flags:
                argument = cand
                break
    return errors.usage_error("INVALID_ARGUMENT", argument=argument)


class _SigintObserver:
    """Records SIGINT delivery even when a downstream loop swallows the
    KeyboardInterrupt (hio 0.7.21 Doist, F-7)."""

    def __init__(self):
        self.seen = False
        self._previous = None

    def __enter__(self):
        if threading.current_thread() is threading.main_thread():
            try:
                self._previous = signal.signal(signal.SIGINT, self._handle)
            except (ValueError, OSError):
                self._previous = None
        return self

    def __exit__(self, *exc):
        if self._previous is not None:
            signal.signal(signal.SIGINT, self._previous)
        return False

    def _handle(self, signum, frame):
        self.seen = True
        raise KeyboardInterrupt


def _debug_diagnostics(renderer, exc):
    if os.environ.get("DEBUG_KLI"):
        for line in errors.diagnostic_record(exc):
            renderer.diagnostic(line)


def _pre_args(lexed, argv):
    """Inert pre-parse of the leaf argv with the catalog's strict parser:
    every leaf flag with its arity, no environment, no handler import."""
    parser = build_parser(lexed.leaf)
    parser.error = MethodType(_raise_parse_failure, parser)   # never print raw argv (ADR-001 §3)
    try:
        return parser.parse_args(list(argv[len(lexed.path):]))
    except (_ParseFailure, SystemExit):
        return None   # a usage error: the legacy parser reports it, nothing is admitted


def _env_default(args, attribute, env_name):
    if getattr(args, attribute, None) is None and os.environ.get(env_name):
        setattr(args, attribute, os.environ[env_name])


def _admit(renderer, lexed, flags, budget):
    """ADR-006 §1 admission before any legacy import: profile, holds,
    secrets (H-12 guard), lease. Returns (profile, passcode, lease)."""
    pre = _pre_args(lexed, list(lexed.argv))
    if pre is None:
        return None, None, None            # the legacy parser reports the usage error
    _env_default(pre, "name", "KLI_KEYSTORE_NAME")
    _env_default(pre, "base", "KLI_KEYSTORE_BASE")
    profile = profile_for(lexed.path, pre)
    if profile.hold is not None:
        raise errors.usage_error("UNSUPPORTED_CAPABILITY", resource_type="command",
                                 message=f"this command is held in this release ({profile.hold})")
    if not profile.supported:
        raise errors.usage_error("UNSUPPORTED_CAPABILITY", resource_type="command",
                                 message=f"this invocation cannot be admitted ({profile.reason})")
    if profile.mode == "none":
        return profile, None, None

    for key, value in runtime_slot_values(flags.secret_flags).items():
        setattr(pre, key, value)
    passcode, warnings = resolve_passcode(pre, env=os.environ, budget=budget)
    for warning in warnings:
        renderer.diagnostic(f"{warning['code']}: {warning['message']}")
    interactive = not flags.non_interactive and sys.stdin.isatty()
    guard_passcode_applicability(profile.name, profile.base, passcode_selected=passcode is not None,
                                 creating=profile.mode == "create", interactive=interactive)
    lease = acquire_lease(profile, budget=budget, lock_timeout=flags.lock_timeout)
    from .common import existing
    existing.set_invocation_budget(budget)   # legacy prompts (existingHby/setupHby) share the budget
    return profile, passcode, lease


def _check_prescan(profile, args):
    """A1: the pre-scan and the final legacy parse must agree on the store
    the command will open; a mismatch is an internal error, never a run."""
    for attribute in ("name", "base"):
        expected = getattr(profile, attribute, None)
        actual = getattr(args, attribute, None)
        if expected is not None and actual is not None and str(actual) != str(expected):
            raise errors.internal_error()


def _dispatch_legacy(renderer, lexed, flags):
    """Human-mode legacy dispatch. Returns an exit code."""
    lease = None
    profile = passcode = None
    budget = start_budget(flags)   # here, so machine-mode guards import no scheduler
    try:
        if lexed.leaf is not None and not lexed.help:
            profile, passcode, lease = _admit(renderer, lexed, flags, budget)

        parser = _legacy_parser()
        try:
            args = parser.parse_args(list(lexed.argv))
        except _ParseFailure as failure:
            error = _classify_parse_failure(failure, public_flags(lexed.path))
            renderer.diagnostic(failure.parser.format_usage().rstrip("\n"))
            return renderer.error(error)
        except SystemExit as leave:  # --help / --version
            return 0 if leave.code in (0, None) else renderer.error(errors.usage_error("INVALID_ARGUMENT"))

        if not hasattr(args, "handler"):
            parser.print_help()
            return 0

        if profile is not None:
            _check_prescan(profile, args)
            if hasattr(args, "bran") and passcode is not None:
                args.bran = passcode
            if profile.notifier_based and profile.base:
                warning = namespace_warning()
                renderer.diagnostic(f"{warning['code']}: {warning['message']}")

        with _SigintObserver() as observer:
            try:
                doers = args.handler(args)
                from ..app import directing
                # Legacy execution is bounded only by an explicit --timeout / KLI_TIMEOUT (W-6/H2 open).
                directing.runController(doers=doers, expire=flags.timeout if flags.explicit_timeout else 0.0)
            except KeyboardInterrupt:
                return renderer.error(errors.interrupted_error())
            except errors.KliError as error:
                return renderer.error(error)
            except SystemExit as leave:
                # ADR-001 §4: a legacy SystemExit (even code 0) is not proof of success.
                _debug_diagnostics(renderer, leave)
                return renderer.error(errors.internal_error())
            except Exception as exc:  # noqa: BLE001 - central boundary, never re-raised
                _debug_diagnostics(renderer, exc)
                return renderer.error(errors.internal_error())
            if observer.seen:
                return renderer.error(errors.interrupted_error())
        if flags.explicit_timeout and budget.expired():
            return renderer.error(errors.timeout_error())
        return 0
    finally:
        from .common import existing
        existing.set_invocation_budget(None)
        if lease is not None:
            lease.release()


def main(argv=None):
    started = time.monotonic()
    argv = list(sys.argv[1:]) if argv is None else list(argv)
    try:
        flags, flag_error = parse_runtime_flags(argv, os.environ, raising=False)
        lexed = lex(list(flags.argv))
    except errors.KliError as error:
        renderer = Renderer(OutputMode.JSON, "kli", started=started)
        return renderer.error(error)

    mode, mode_error = resolve_output(lexed.selectors, os.environ.get("KLI_OUTPUT"))
    set_machine_mode(mode is not OutputMode.HUMAN)
    renderer = Renderer(mode, command_string(lexed.path), started=started)
    try:
        if mode_error is not None:
            return renderer.error(mode_error)
        if flag_error is not None:
            return renderer.error(flag_error)

        if lexed.unknown is not None:
            hints = difflib.get_close_matches(" ".join(lexed.path + (lexed.unknown,)), public_paths(),
                                              n=3, cutoff=0.7)
            return renderer.error(errors.usage_error("UNKNOWN_COMMAND", did_you_mean=hints, resource_type="command"))

        if lexed.leaf is not None and lexed.help:
            return _dispatch_legacy(renderer, lexed, flags)

        if lexed.leaf is None:
            if mode.machine:
                return renderer.error(errors.usage_error("COMMAND_REQUIRED"))
            return _dispatch_legacy(renderer, lexed, flags)

        if mode.machine or lexed.describe:
            return renderer.error(errors.usage_error("UNSUPPORTED_CAPABILITY", resource_type="command"))

        return _dispatch_legacy(renderer, lexed, flags)
    except errors.KliError as error:
        return renderer.error(error)
    except KeyboardInterrupt:
        return renderer.error(errors.interrupted_error())
    except Exception as exc:  # noqa: BLE001
        _debug_diagnostics(renderer, exc)
        return renderer.error(errors.internal_error())
    finally:
        set_machine_mode(False)


if __name__ == "__main__":
    raise SystemExit(main())
