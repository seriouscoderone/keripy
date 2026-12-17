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
from .common.catalog import lex, public_flags, public_paths
from .common.outputting import OutputMode, Renderer, command_string, resolve_output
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


def _dispatch_legacy(renderer, lexed):
    """Human-mode legacy dispatch. Returns an exit code."""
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

    with _SigintObserver() as observer:
        try:
            doers = args.handler(args)
            from ..app import directing
            directing.runController(doers=doers, expire=0.0)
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
    return 0


def main(argv=None):
    started = time.monotonic()
    argv = list(sys.argv[1:]) if argv is None else list(argv)
    try:
        lexed = lex(argv)
    except errors.KliError as error:
        renderer = Renderer(OutputMode.JSON, "kli", started=started)
        return renderer.error(error)

    mode, mode_error = resolve_output(lexed.selectors, os.environ.get("KLI_OUTPUT"))
    set_machine_mode(mode is not OutputMode.HUMAN)
    renderer = Renderer(mode, command_string(lexed.path), started=started)
    try:
        if mode_error is not None:
            return renderer.error(mode_error)

        if lexed.unknown is not None:
            hints = difflib.get_close_matches(" ".join(lexed.path + (lexed.unknown,)), public_paths(),
                                              n=3, cutoff=0.7)
            return renderer.error(errors.usage_error("UNKNOWN_COMMAND", did_you_mean=hints, resource_type="command"))

        if lexed.leaf is not None and lexed.help:
            return _dispatch_legacy(renderer, lexed)

        if lexed.leaf is None:
            if mode.machine:
                return renderer.error(errors.usage_error("COMMAND_REQUIRED"))
            return _dispatch_legacy(renderer, lexed)

        if mode.machine or lexed.describe:
            return renderer.error(errors.usage_error("UNSUPPORTED_CAPABILITY", resource_type="command"))

        return _dispatch_legacy(renderer, lexed)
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
