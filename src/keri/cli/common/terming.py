# -*- encoding: utf-8 -*-
"""
keri.cli.common.terming module

Terminal presentation policy (ADR-001 §2): ANSI colour is emitted only when
stdout is a TTY, no standard disable variable is set, and the CLI is not in
a machine output mode. ``Colors`` keeps its historical attribute names so
existing callers (``Colors.OKGREEN`` ...) need no change; the attributes
resolve to the escape sequence or to ``""`` at access time.
"""
import os
import sys

_MACHINE_MODE = False  # set by the entrypoint when --output json|ndjson is active

_CODES = {
    "HEADER": '\033[95m',
    "OKBLUE": '\033[94m',
    "OKCYAN": '\033[96m',
    "OKGREEN": '\033[92m',
    "WARNING": '\033[93m',
    "FAIL": '\033[91m',
    "ENDC": '\033[0m',
    "BOLD": '\033[1m',
    "UNDERLINE": '\033[4m',
}


def set_machine_mode(enabled):
    """Record whether a machine output mode is active (never colour then)."""
    global _MACHINE_MODE
    _MACHINE_MODE = bool(enabled)


def color_enabled(stream=None, env=None):
    """True when ANSI colour may be written to stream (default sys.stdout).

    Order: machine mode -> False; NO_COLOR (non-empty) -> False;
    CLICOLOR_FORCE (non-empty, not "0") -> True; CLICOLOR == "0" -> False;
    TERM == "dumb" -> False; otherwise stream.isatty().
    """
    if _MACHINE_MODE:
        return False
    env = os.environ if env is None else env
    if env.get("NO_COLOR"):
        return False
    force = env.get("CLICOLOR_FORCE")
    if force and force != "0":
        return True
    if env.get("CLICOLOR") == "0":
        return False
    if env.get("TERM") == "dumb":
        return False
    stream = sys.stdout if stream is None else stream
    isatty = getattr(stream, "isatty", None)
    try:
        return bool(isatty()) if isatty is not None else False
    except (ValueError, OSError):
        return False


class _ColorsMeta(type):
    def __getattr__(cls, name):
        try:
            code = _CODES[name]
        except KeyError:
            raise AttributeError(name) from None
        return code if color_enabled() else ""


class Colors(metaclass=_ColorsMeta):
    """ Terminal colors (policy-aware; empty strings when colour is disabled) """


class Symbols:
    """ Terminal Symbols """
    CHECKMARK = '\u2714'
    FAILED = '\u2718'
