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
        self._entered_doers = []

    def runner(self, doers, expire=0.0):
        from hio.base import doing
        self.started = True
        doist = doing.Doist(tock=LEGACY_TOCK, real=True)
        doist.doers = list(doers or [])
        legacy_deadline = (time.monotonic() + expire) if expire and expire > 0 else None
        entered_all = False
        try:
            # A cancel or deadline that already arrived (during admission, the leaf's Keeper probe or
            # Habery open) is honoured before any deed is entered: entering would be new work (server
            # reopen/bind, ADR-005 stage rule). Resources a leaf opened in constructors are closed
            # through their pure-close owners only (advisor W-6/Q2 addendum, architect #957/#967).
            if self.budget.cancel.requested:
                self.outcome = "interrupted"
                return
            if self.bounded and self.budget.expired():
                self.outcome = "timeout"
                return
            doist.enter()
            entered_all = True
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
            if not entered_all:
                # Stopped before entry, or enter() itself raised part-way (architect #992, advisor #998):
                # owners that never got a deed still hold constructor-opened resources.
                entered = {id(doer) for _, _, doer in doist.deeds} | {id(d) for d in self._entered_doers}
                self._close_unentered([d for d in doist.doers if id(d) not in entered])

    def _close_unentered(self, doers):
        """Close resources opened before enter() through the only owners whose
        exit() is a pure close and needs no enter() state: keri BaserDoer
        (Reger/Baser LMDB) and hio http/tcp ServerDoer (bound listeners).
        Newest first, each in its own try. Every other never-entered doer is
        left alone: its exit() may assume enter() ran. The witness Mailboxer
        has no owning doer at all (pre-existing library gap, recorded)."""
        from hio.core.http import serving as http_serving
        from hio.core.tcp import serving as tcp_serving
        from ..db.basing import BaserDoer
        closers = (BaserDoer, http_serving.ServerDoer, tcp_serving.ServerDoer)
        for doer in reversed(list(doers or [])):
            if isinstance(doer, closers):
                try:
                    doer.exit()
                except Exception as ex:  # noqa: BLE001 - every owner is still attempted
                    self.cleanup_failures.append(ex)

    def _close_all(self, doist):
        self._entered_doers = [doer for _, _, doer in doist.deeds if doer is not None]
        while doist.deeds:
            dog, retyme, doer = doist.deeds.pop()
            if dog is None:          # the (None, None, None) marker Doist.exit itself skips
                continue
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
    callers outside the window keep the original functions.

    Overlap and nesting (architect #993/#1005): one process-level dispatcher
    is installed when the first gate enters and removed when the last one
    exits, under a lock. It routes a call to the innermost gate of the
    calling thread and to the original function on any thread without a
    gate, so overlapping windows on different threads exit in any order
    without leaving a stale wrapper, and same-thread nesting restores LIFO.

    Cancellation is per invocation (ADR-005, W-16): SIGINT marks only the
    main-thread invocation's budget (advisor #1006, architect #1004). A gate
    on a worker thread polls its own caller's token and deadline; Ctrl-C does
    not reach it and never marks an unrelated token."""

    _lock = threading.Lock()
    _stacks = {}            # thread ident -> [gate, ...] innermost last
    _orig_input = None
    _orig_getpass = None
    _installed_input = None     # the exact dispatcher objects installed (a classmethod binds afresh per access)
    _installed_getpass = None

    def __init__(self, budget, *, bounded):
        self.budget = budget
        self.bounded = bounded
        self.waiting = False
        self._thread = None               # the entering thread's ident (review minor: not the constructing one)
        self._leftover = bytearray()      # bytes read past the first newline, kept for the next prompt

    # -- dispatcher -------------------------------------------------------------------------------
    @classmethod
    def _current(cls):
        stack = cls._stacks.get(threading.get_ident())
        return stack[-1] if stack else None

    @classmethod
    def _dispatch_input(cls, prompt=""):
        gate = cls._current()
        if gate is None:
            return cls._orig_input(prompt)
        return gate._read(str(prompt), secret=False)

    @classmethod
    def _dispatch_getpass(cls, prompt="Password: ", stream=None):
        gate = cls._current()
        if gate is None:
            return cls._orig_getpass(prompt, stream)
        return gate._read(str(prompt), secret=True)

    def __enter__(self):
        import builtins
        import getpass
        cls = type(self)
        self._thread = threading.get_ident()
        with cls._lock:
            if not any(cls._stacks.values()):
                cls._orig_input = builtins.input
                cls._orig_getpass = getpass.getpass
                cls._installed_input = cls._dispatch_input
                cls._installed_getpass = cls._dispatch_getpass
                builtins.input = cls._installed_input
                getpass.getpass = cls._installed_getpass
            cls._stacks.setdefault(self._thread, []).append(self)
        return self

    def __exit__(self, *exc):
        import builtins
        import getpass
        cls = type(self)
        self.waiting = False
        with cls._lock:
            stack = cls._stacks.get(self._thread, [])
            if self in stack:
                stack.remove(self)
            if not stack:
                cls._stacks.pop(self._thread, None)
            if not any(cls._stacks.values()):
                if builtins.input is cls._installed_input:
                    builtins.input = cls._orig_input
                if getpass.getpass is cls._installed_getpass:
                    getpass.getpass = cls._orig_getpass
                # The saved originals are kept (architect #1030): a caller that captured the dispatcher
                # while a window was active and calls it later still reaches them. They are replaced
                # only at the next first installation.
                cls._installed_input = cls._installed_getpass = None
        return False

    def _deadline(self, *, secret):
        # One budget per invocation (ADR-005 §1): a secret read is always bounded by it; an ordinary
        # legacy read only when the invocation is explicitly bounded (human #800 H2).
        if self.bounded or secret:
            return self.budget.deadline
        return None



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
        if secret and os.isatty(fd):
            from .common.existing import _Cancelled, _read_secret
            try:
                self.waiting = True
                try:
                    value = _read_secret(prompt, deadline, fd=fd, cancel=self.budget.cancel)
                finally:
                    self.waiting = False
            except (KeyboardInterrupt, _Cancelled):
                raise errors.interrupted_error() from None
            except TimeoutError:
                raise errors.timeout_error("SECRET_READ_TIMEOUT") from None
            self._after_read(deadline, secret=True)
            if value is None or value == "":
                raise errors.KliError("INPUT_REQUIRED", errors.Category.INPUT_REQUIRED,
                                      "a passcode is required", argument="--passcode")
            return value
        if secret:
            # A piped secret: no echo to suppress; the buffered reader keeps the remainder for the
            # next prompt (reviewer m2) and the prompt goes to stderr like the terminal reader's.
            sys.stderr.write(prompt)
            sys.stderr.flush()
            value = self._read_line(fd, deadline)
            self._after_read(deadline, secret=True)
            if value == "":
                raise errors.KliError("INPUT_REQUIRED", errors.Category.INPUT_REQUIRED,
                                      "a passcode is required", argument="--passcode")
            return value
        sys.stdout.write(prompt)
        sys.stdout.flush()
        value = self._read_line(fd, deadline)
        self._after_read(deadline, secret=False)
        return value

    def _after_read(self, deadline, *, secret):
        """W-16 b: the same cancellation and deadline check after a successful read as before it,
        so a cancel or deadline that lands as the read completes is seen before the value is used."""
        if self.budget.cancel.requested:
            raise errors.interrupted_error()
        if deadline is not None and time.monotonic() >= deadline:
            raise errors.timeout_error("SECRET_READ_TIMEOUT" if secret else "OPERATION_TIMEOUT")

    def _read_line(self, fd, deadline):
        import select
        buf = self._leftover
        try:
            self.waiting = True
            try:
                while True:
                    if self.budget.cancel.requested:
                        raise errors.interrupted_error()
                    if b"\n" in buf:
                        line, _, rest = bytes(buf).partition(b"\n")
                        self._leftover = bytearray(rest)
                        return line.rstrip(b"\r").decode("utf-8", "replace")
                    remaining = None if deadline is None else deadline - time.monotonic()
                    if remaining is not None and remaining <= 0:
                        raise errors.timeout_error()
                    ready, _, _ = select.select([fd], [], [], 0.25 if remaining is None else min(remaining, 0.25))
                    if not ready:
                        continue
                    chunk = os.read(fd, 4096)
                    if not chunk:
                        if self.budget.cancel.requested:
                            raise errors.interrupted_error()
                        if buf:                     # a final line without a newline is still an answer
                            line = bytes(buf)
                            self._leftover = bytearray()
                            return line.rstrip(b"\r").decode("utf-8", "replace")
                        raise errors.KliError("INPUT_REQUIRED", errors.Category.INPUT_REQUIRED,
                                              "input is required but the input stream ended")
                    buf.extend(chunk)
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
    cleanup_failed = bool(run.cleanup_failures)
    recorded = None
    if run.outcome == "timeout":
        recorded = errors.timeout_error()
    elif run.outcome == "interrupted":
        recorded = errors.interrupted_error()
    elif isinstance(run.raised, errors.KliError):
        recorded = run.raised
    elif run.raised is not None and not isinstance(run.raised, KeyboardInterrupt):
        recorded = errors.internal_error()
    elif run.budget.cancel.requested:
        # ADR-005 §3/85: a cancellation observed by the flag (last recurrence, a finalizer, cleanup)
        # is 130 even though every doer finished; W-16 d then reports local/network unknown and the
        # result is not retryable as-is (advisor #1033: a finished rotate must not be re-run blindly).
        # When dispatch already holds its own INTERRUPTED (gate conversion before the runner, or a
        # KeyboardInterrupt converted on the way out) that object is the record (review M1): cleanup
        # status comes only from actual close results or a distinct late exception.
        if isinstance(primary, errors.KliError) and primary.code == "INTERRUPTED":
            recorded = primary
        else:
            recorded = errors.interrupted_error()
    if recorded is not None:
        # The runner's own record is authoritative: anything the leaf raised after it (its finally,
        # its close) is that leaf's teardown and is reported as cleanup, never as the primary.
        if primary is not None and primary is not recorded:
            cleanup_failed = True
        if late is not None and late is not run.raised:
            cleanup_failed = True        # the runner's own exception re-raised through the leaf is not a cleanup failure (reviewer M1)
        primary = recorded
    elif run.outcome == "finished":
        # Every doer finished: anything raised after that, typed or not, caught by the dispatcher as a
        # primary or escaping as late, is the leaf's teardown (reviewer M2, architect #991, W-16 c).
        if primary is not None or late is not None:
            cleanup_failed = True
        primary = None
    elif primary is None:
        if run.budget.cancel.requested:
            primary = errors.interrupted_error()
        elif late is not None:
            primary = errors.internal_error()   # ADR-001 §4: a legacy SystemExit (even 0) is not proof of success
    elif late is not None:
        cleanup_failed = True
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
    from .common import existing
    outer_budget = existing.get_invocation_budget()   # restored on exit: a nested invocation never clears its caller's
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
                run.started = True        # W-16 d: legacy execution begins at handler invocation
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
        existing.set_invocation_budget(outer_budget)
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
