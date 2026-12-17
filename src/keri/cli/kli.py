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


LEGACY_TOCK = 0.03125


class LegacyRun:
    """Invocation-owned controller for legacy doers (ADR-005 §3, W-16).

    ``runner(doers, expire=0.0)`` has runController's call shape so a leaf
    that runs its own loop (witness start) can be handed it. It drives the
    same real-time Doist (same tock) and, between recurrences only, checks
    the one invocation cancellation flag and, when the invocation is bounded,
    the one remaining budget. A positive legacy ``expire`` can only tighten
    that: it ends the loop the way runController's limit does ("finished"),
    never extends the deadline, and 0.0 disables nothing. Every root deed is
    closed in its own try; the outcome is recorded before returning so a
    leaf's later cleanup or an empty outer doer list cannot erase it."""

    def __init__(self, budget, *, bounded):
        self.budget = budget
        self.bounded = bounded
        self.outcome = None          # "finished" | "timeout" | "interrupted"
        self.raised = None           # exception that left recur()/enter()
        self.cleanup_failures = []   # exceptions raised by deed closes
        self.started = False

    def runner(self, doers, expire=0.0):
        from hio.base import doing
        self.started = True
        doist = doing.Doist(tock=LEGACY_TOCK, real=True)
        doist.doers = list(doers or [])
        legacy_deadline = (time.monotonic() + expire) if expire and expire > 0 else None
        try:
            # A cancel or deadline that already arrived (during admission, the leaf's Keeper probe or
            # Habery open) is honoured before any deed is entered.
            if self.budget.cancel.requested:
                self.outcome = "interrupted"
                return
            if self.bounded and self.budget.expired():
                self.outcome = "timeout"
                return
            doist.enter()
            doist.timer.start()
            while doist.deeds:
                if self.budget.cancel.requested:
                    self.outcome = "interrupted"
                    return
                if self.bounded and self.budget.expired():
                    self.outcome = "timeout"
                    return
                if legacy_deadline is not None and time.monotonic() >= legacy_deadline:
                    self.outcome = "finished"
                    return
                doist.recur()
                while not doist.timer.expired:
                    time.sleep(max(0.0, min(doist.timer.remaining, LEGACY_TOCK)))
                doist.timer.restart()
            self.outcome = "finished"
        except BaseException as exc:
            self.raised = exc
            raise
        finally:
            self._close_all(doist)

    def _close_all(self, doist):
        while doist.deeds:
            dog, retyme, doer = doist.deeds.pop()
            try:
                dog.close()
            except Exception as ex:  # noqa: BLE001 - every deed is still attempted
                self.cleanup_failures.append(ex)
        for doer in doist.doers:
            if getattr(doer, "done", None) is None:
                try:
                    doer.done = True
                except Exception:  # noqa: BLE001
                    pass


class _InputGate:
    """Legacy input adaptation for one dispatch window (W-16 b).

    builtins.input and getpass.getpass are bound, on the main thread of the
    installing invocation only, to bounded readers. A read is interruptible
    by SIGINT only while it is in progress (``waiting``), so the raising
    path can never reach a commit; the deadline is checked inside the read
    loop with select(), never by a timer. Ordinary input receives the
    invocation deadline only when the invocation is bounded (human #800 H2);
    a secret read is always bounded. EOF without cancellation at a required
    input is INPUT_REQUIRED/8; cancellation is 130; deadline is 7. An empty
    line is returned as such (defaults keep working). Other threads and
    callers outside the window keep the original functions."""

    def __init__(self, budget, *, bounded):
        self.budget = budget
        self.bounded = bounded
        self.waiting = False
        self._main = threading.current_thread()
        self._orig_input = None
        self._orig_getpass = None

    def __enter__(self):
        import builtins
        import getpass
        self._orig_input = builtins.input
        self._orig_getpass = getpass.getpass
        builtins.input = self._input
        getpass.getpass = self._getpass
        return self

    def __exit__(self, *exc):
        import builtins
        import getpass
        if builtins.input is self._input:
            builtins.input = self._orig_input
        if getpass.getpass is self._getpass:
            getpass.getpass = self._orig_getpass
        self.waiting = False
        return False

    def _mine(self):
        return threading.current_thread() is self._main

    def _deadline(self, *, secret):
        if self.bounded:
            return self.budget.deadline
        if secret:
            from .common.existing import DEFAULT_PROMPT_SECONDS
            return time.monotonic() + DEFAULT_PROMPT_SECONDS
        return None

    def _input(self, prompt=""):
        if not self._mine():
            return self._orig_input(prompt)
        return self._read(str(prompt), secret=False)

    def _getpass(self, prompt="Password: ", stream=None):
        if not self._mine():
            return self._orig_getpass(prompt, stream)
        return self._read(str(prompt), secret=True)

    def _read(self, prompt, *, secret):
        import select
        if self.budget.cancel.requested:
            raise errors.interrupted_error()
        deadline = self._deadline(secret=secret)
        if deadline is not None and time.monotonic() >= deadline:
            raise errors.timeout_error("SECRET_READ_TIMEOUT" if secret else "OPERATION_TIMEOUT")
        try:
            fd = sys.stdin.fileno()
        except (AttributeError, OSError, ValueError):
            fd = None
        if fd is None:
            raise errors.KliError("INPUT_REQUIRED", errors.Category.INPUT_REQUIRED,
                                  "input is required and no bounded reader is available here")
        if secret:
            from .common.existing import _read_secret
            try:
                self.waiting = True
                try:
                    value = _read_secret(prompt, deadline if deadline is not None else time.monotonic() + 3600, fd=fd)
                finally:
                    self.waiting = False
            except KeyboardInterrupt:
                raise errors.interrupted_error() from None
            except TimeoutError:
                raise errors.timeout_error("SECRET_READ_TIMEOUT") from None
            if value is None or value == "":
                raise errors.KliError("INPUT_REQUIRED", errors.Category.INPUT_REQUIRED,
                                      "a passcode is required", argument="--passcode")
            return value
        sys.stdout.write(prompt)
        sys.stdout.flush()
        buf = bytearray()
        try:
            self.waiting = True
            try:
                while True:
                    remaining = None if deadline is None else deadline - time.monotonic()
                    if remaining is not None and remaining <= 0:
                        raise errors.timeout_error()
                    ready, _, _ = select.select([fd], [], [], 0.5 if remaining is None else min(remaining, 0.5))
                    if not ready:
                        continue
                    chunk = os.read(fd, 4096)
                    if not chunk:
                        if self.budget.cancel.requested:
                            raise errors.interrupted_error()
                        raise errors.KliError("INPUT_REQUIRED", errors.Category.INPUT_REQUIRED,
                                              "input is required but the input stream ended")
                    buf.extend(chunk)
                    if b"\n" in buf:
                        line, _, _ = bytes(buf).partition(b"\n")
                        return line.rstrip(b"\r").decode("utf-8", "replace")
            finally:
                self.waiting = False
        except KeyboardInterrupt:
            raise errors.interrupted_error() from None


class _GatedSigintObserver:
    """SIGINT sets the invocation's cancellation flag; it raises
    KeyboardInterrupt only while an input read is in progress, so the
    legacy loop (and every commit inside it) is never interrupted
    asynchronously (ADR-005 §3, W-16 b). Main thread only; restored on exit."""

    def __init__(self, cancel, gate):
        self.cancel = cancel
        self.gate = gate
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
        self.cancel.mark()
        if self.gate.waiting:
            raise KeyboardInterrupt


def _normalize_legacy(run, primary, late):
    """Decide the reported outcome of a legacy dispatch (W-16 c/d).

    A stop recorded by the owned loop (timeout/interrupted) is authoritative
    over a normal return, an empty outer doer list and any exception raised
    afterwards by the leaf's own cleanup. Once legacy execution has started,
    an interruption or timeout reports local/network effects as unknown.
    Deed-close failures and post-stop exceptions are cleanup failures:
    appended as a redacted CLEANUP_FAILED warning with cleanup=failed and
    retryable=False; apparent completion with such a failure is internal/1.
    Returns a KliError, or None for success."""
    from dataclasses import replace
    if primary is None:
        if run.outcome == "timeout":
            primary = errors.timeout_error()
        elif run.outcome == "interrupted" or run.budget.cancel.requested:
            primary = errors.interrupted_error()
    cleanup_failed = bool(run.cleanup_failures)
    if late is not None:
        if run.outcome in ("timeout", "interrupted") or run.raised is not None or primary is not None:
            cleanup_failed = True       # the stop/primary was already recorded; this is the leaf's teardown
        elif isinstance(late, SystemExit):
            primary = errors.internal_error()   # ADR-001 §4: a legacy SystemExit is not proof of success
        else:
            primary = errors.internal_error()
    if primary is not None and run.started:
        obs = primary.observation
        if obs.local == "unchanged" and obs.network == "not-started":
            obs = replace(obs, local="unknown", network="unknown")
        if obs.cleanup == "unknown" and not cleanup_failed:
            obs = replace(obs, cleanup="complete")
        primary = primary.with_observation(obs)
    if cleanup_failed:
        warning = {"code": "CLEANUP_FAILED", "message": "a resource did not close cleanly; inspect before retrying"}
        if primary is None:
            return errors.internal_error("CLEANUP_FAILED",
                                         observation=replace(errors.UNKNOWN_OBSERVATION, cleanup="failed"),
                                         warnings=(warning,))
        return primary.with_observation(replace(primary.observation, cleanup="failed"), retryable=False,
                                        warnings=primary.warnings + (warning,))
    return primary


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
    if profile.rotation_guard:
        # ADR-005 lines 243-244: revalidate after the move to the exclusive lease, before any writable access.
        try:
            _rotation_precheck(renderer, profile, getattr(pre, "alias", None))
        except BaseException:
            if lease is not None:
                lease.release()
            raise
    from .common import existing
    existing.set_invocation_budget(budget)   # legacy prompts (existingHby/setupHby) share the budget
    return profile, passcode, lease


def _rotation_precheck(renderer, profile, alias):
    """Q5 (ADR-005 lines 109-111, W-3/P2 criterion 10): before any writable
    access, read the keystore and KEL readonly and compare the stored next
    keys with the accepted next-key digests position by position. A mismatch
    is INVALID_STATE (5). A leftover replay row only warns (H-5 pending).
    A group AID or an alias the store does not know is left to the handler."""
    from .common.errors import Category, KliError
    from .services.storage import ReadSession, StoreMissing, StoreUnsupported, rotation_integrity
    if not alias:
        return
    try:
        with ReadSession() as session:
            from ..app.keeping import Keeper
            from ..db.basing import Baser
            db = session.open(Baser, name=profile.name, base=profile.base)
            pre = db.names.get(keys=("", alias))
            if pre is None:
                return
            ks = session.open(Keeper, name=profile.name, base=profile.base)
            integrity = rotation_integrity(ks, db, pre)
    except StoreMissing:
        return
    except StoreUnsupported as unsupported:
        raise KliError("KEYSTORE_UNREADABLE", Category.CONFLICT,
                       "the keystore could not be read without writing; inspect it with the previous kli",
                       resource_type="keystore") from None
    if not integrity.checked:
        return
    if not integrity.digests_match:
        raise KliError("INVALID_STATE", Category.CONFLICT,
                       "the stored next keys do not match the next-key digests the KEL committed; "
                       "rotation would diverge",
                       resource_type="aid",
                       suggested_action="inspect the keystore with the previous kli before rotating")
    if integrity.residue:
        renderer.diagnostic("ROTATION_RESIDUE: a leftover key set from an earlier failed rotation is present; "
                            "the accepted next-key count may differ from the stored one")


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

        if flags.explicit_timeout and budget.expired():
            return renderer.error(errors.timeout_error())   # admission/input/lock consumed the budget
        run = LegacyRun(budget, bounded=flags.explicit_timeout)
        if profile is not None and profile.own_loop:
            args._kli_witness_runner = run.runner      # W-16 choice A: the leaf's nested loop is ours
        gate = _InputGate(budget, bounded=flags.explicit_timeout)
        primary = None
        late = None
        with _GatedSigintObserver(budget.cancel, gate), gate:
            try:
                doers = args.handler(args)
                if run.outcome is None and run.raised is None:
                    run.runner(doers, 0.0)
            except KeyboardInterrupt:
                primary = errors.interrupted_error()
            except errors.KliError as error:
                primary = error
            except SystemExit as leave:
                _debug_diagnostics(renderer, leave)
                late = leave
            except Exception as exc:  # noqa: BLE001 - central boundary, never re-raised
                _debug_diagnostics(renderer, exc)
                late = exc
        result = _normalize_legacy(run, primary, late)
        return renderer.error(result) if result is not None else 0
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
