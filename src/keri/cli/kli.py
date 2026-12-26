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
from .common import catalog as _catalog
from .common import dispatching
from .common.catalog import build_parser, lex, public_flags, public_paths
from .common.locking import acquire_lease
from .common.outputting import OutputMode, Renderer, command_string, resolve_output
from .common.runtime import apply_static_defaults, namespace_warning, parse_runtime_flags, profile_for, start_budget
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
        from hio.base import doing as _hio_doing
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
            elif isinstance(doer, _hio_doing.DoDoer):
                # W-17 G07: a never-entered parent still holds its children's constructor-opened
                # resources; its pure-close owners are reached the same way (their closes are
                # idempotent, so a child hio already exited is closed at most once more harmlessly).
                self._close_unentered(doer.doers)

    def _close_all(self, doist):
        from .services.runtime import drain_nested
        self._entered_doers = [doer for _, _, doer in doist.deeds if doer is not None]
        while doist.deeds:
            dog, retyme, doer = doist.deeds.pop()
            if dog is None:          # the (None, None, None) marker Doist.exit itself skips
                continue
            try:
                dog.close()
            except Exception as ex:  # noqa: BLE001 - every deed is still attempted
                self.cleanup_failures.append(ex)
        # W-17 G07: deeds a parent DoDoer left behind (a child close that raised, or a parent popped
        # by Doist.recur after raising) are drained the same way as the root deeds.
        self.cleanup_failures.extend(drain_nested(doist.doers))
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

    def __init__(self, budget, *, bounded, non_interactive=False):
        self.budget = budget
        self.bounded = bounded
        self.non_interactive = non_interactive   # W-17 G16: --non-interactive refuses every prompt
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
        if self.non_interactive or not os.isatty(fd):
            # ADR-003:155/172 (W-17 G16): no implicit stdin read occurs. Missing required input with
            # --non-interactive or a non-TTY stdin is INPUT_REQUIRED/8 before input()/getpass(); explicit
            # file/fd sources are the noninteractive path.
            raise errors.KliError("INPUT_REQUIRED", errors.Category.INPUT_REQUIRED,
                                  "input is required but this invocation is not interactive",
                                  argument="--passcode" if secret else None,
                                  suggested_action="pass the value explicitly (a file or descriptor source for a "
                                                   "secret) or run on a terminal without --non-interactive")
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

    Origin is told by timing, never by error code or object identity of
    synthesized errors (architect #1076/#1077, advisor #1078):

    * Before the runner recorded anything (no outcome, nothing raised):
      whatever escaped the handler is the primary; cleanup comes only from
      actual deed-close results.
    * After the runner recorded a result: that record is the primary
      (timeout 7, interrupted 130, its own exception; a finished loop with
      the cancel flag set is 130), and any exception that escaped afterwards
      and is not the runner's own re-raised exception is the leaf's teardown:
      cleanup=failed with a redacted CLEANUP_FAILED warning, retryable=False,
      typed or not. A clean finish followed by such an exception is
      CLEANUP_FAILED/1.

    Once legacy execution has started, an interruption or timeout reports
    local/network effects as unknown. Returns a KliError, or None for success."""
    from dataclasses import replace
    from .services.storage import cleanup_failed as _marked
    cleanup_failed = bool(run.cleanup_failures) or any(_marked(e) for e in (primary, late, run.raised) if e is not None)
    recorded_run = run.outcome is not None or run.raised is not None
    if not recorded_run:
        if primary is None:
            if late is not None:
                primary = errors.internal_error()   # ADR-001 §4: a legacy SystemExit (even 0) is not proof of success
            elif run.budget.cancel.requested:
                primary = errors.interrupted_error()
    else:
        # Precedence (architect #1097, advisor #1099): recorded raise, then recorded timeout/interrupted; the cancel flag only decides a
        # loop that finished cleanly. A cancellation arriving after a recorded failure (SIGINT during
        # cleanup) never replaces that failure's category.
        if isinstance(run.raised, errors.KliError):
            record = run.raised
        elif isinstance(run.raised, KeyboardInterrupt):
            record = errors.interrupted_error()
        elif run.raised is not None:
            record = errors.internal_error()
        elif run.outcome == "timeout":
            record = errors.timeout_error()
        elif run.outcome == "interrupted":
            record = errors.interrupted_error()
        elif run.budget.cancel.requested:
            # ADR-005 §3/85: a cancellation observed by the flag (last recurrence, a finalizer,
            # cleanup) is 130 even though every doer finished (advisor #1033: not retryable as-is).
            record = errors.interrupted_error()
        else:
            record = None                        # every doer finished and nothing was observed
        if primary is not None and primary is not run.raised:
            cleanup_failed = True
        if late is not None and late is not run.raised:
            cleanup_failed = True
        primary = record
    if primary is not None and run.started:
        obs = primary.observation
        if obs.local == "unchanged" and obs.network == "not-started":
            obs = replace(obs, local="unknown", network="unknown")
        if obs.cleanup == "unknown" and not cleanup_failed:
            obs = replace(obs, cleanup="complete")
        primary = primary.with_observation(obs)
    if cleanup_failed:
        return _cleanup_failed(primary)
    return primary


def _cleanup_failed(primary):
    """Decorate a decided result with a cleanup failure: a success becomes
    CLEANUP_FAILED/1; an error keeps its code with cleanup=failed, the
    redacted warning and retryable=False."""
    from dataclasses import replace
    warning = {"code": "CLEANUP_FAILED", "message": "a resource did not close cleanly; inspect before retrying"}
    if primary is None:
        return errors.internal_error("CLEANUP_FAILED",
                                     observation=replace(errors.UNKNOWN_OBSERVATION, cleanup="failed"),
                                     warnings=(warning,))
    if any(w["code"] == "CLEANUP_FAILED" for w in primary.warnings):
        return primary.with_observation(replace(primary.observation, cleanup="failed"), retryable=False)
    return primary.with_observation(replace(primary.observation, cleanup="failed"), retryable=False,
                                    warnings=primary.warnings + (warning,))


_normalize_legacy.cleanup_failed = _cleanup_failed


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


def _seed_on_existing_store():
    # W-18 memo (architect #1227/#1233): existing empty-aeid target plus a selected credential is
    # PASSPHRASE_NOT_APPLICABLE/2 whatever the credential; the seed is not a bypass.
    return errors.usage_error("PASSPHRASE_NOT_APPLICABLE", argument="--seed",
                              message="a seed credential cannot be applied to an existing unencrypted keystore")


def _refuse_unwired_sources(flags, pre, env):
    """W-17 G15 / ADR-003: only the passcode slot is delivered to legacy
    leaves in this release. An explicit salt/seed/new file or fd source, or
    a salt/seed environment selection on a leaf that has that slot, is
    refused truthfully before any effect instead of being accepted and
    ignored (init would otherwise derive from a random salt)."""
    from .common.secrets import RUNTIME_SLOT_FLAGS, SLOTS
    for flag in flags.secret_flags:
        if RUNTIME_SLOT_FLAGS[flag][0] != "passcode":
            raise errors.usage_error("UNSUPPORTED_CAPABILITY", argument="--" + flag,
                                     message="this secret source is not delivered to this command in this release")
    for slot in ("salt", "seed"):
        spec = SLOTS[slot]
        if spec["env"] in env and hasattr(pre, spec["dests"][0]):
            raise errors.usage_error("UNSUPPORTED_CAPABILITY", argument=spec["env"],
                                     message="this secret source is not delivered to this command in this release")


def _admit(renderer, lexed, flags, budget):
    """ADR-006 §1 admission before any legacy import: profile, holds,
    secrets (H-12 guard), lease. Returns (profile, passcode, lease)."""
    pre = _pre_args(lexed, list(lexed.argv))
    if pre is None:
        return None, None, None            # the legacy parser reports the usage error
    static = apply_static_defaults(lexed.path, pre)     # W-17 G08: the leaf's own static default wins over the env
    if "name" not in static:
        _env_default(pre, "name", "KLI_KEYSTORE_NAME")
    if "base" not in static:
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

    _refuse_unwired_sources(flags, pre, os.environ)
    for key, value in runtime_slot_values(flags.secret_flags).items():
        setattr(pre, key, value)
    passcode, warnings = resolve_passcode(pre, env=os.environ, budget=budget)
    for warning in warnings:
        renderer.diagnostic(f"{warning['code']}: {warning['message']}")
    interactive = not flags.non_interactive and sys.stdin.isatty()
    if lexed.path == ("init",):
        # W-17 G16 / ADR-003:109-116,172 (advisor #1192): every Habery rejection lands after ks/db are
        # written, so init's secret-combination conflicts are decided here, before any prompt, HIO start
        # or writable open. Seed+aeid is the complete credential; a seed alone cannot authenticate.
        nopasscode = bool(getattr(pre, "nopasscode", False))
        seed, aeid = getattr(pre, "seed", None), getattr(pre, "aeid", None)
        if nopasscode and passcode is not None:
            raise errors.usage_error("INVALID_ARGUMENT", argument="--nopasscode",
                                     message="--nopasscode conflicts with a selected passcode source")
        if seed is not None and aeid is None:
            raise errors.usage_error("INVALID_ARGUMENT", argument="--seed",
                                     message="--seed requires an explicit --aeid")
        if nopasscode and (seed is not None or aeid is not None):
            raise errors.usage_error("INVALID_ARGUMENT", argument="--nopasscode",
                                     message="--nopasscode conflicts with --aeid/--seed (an encrypted store)")
        if seed is not None and passcode is not None:
            raise errors.usage_error("INVALID_ARGUMENT", argument="--seed",
                                     message="--seed conflicts with a passcode from any source")
        if seed is None and not nopasscode and passcode is None and not interactive:
            raise errors.KliError("INPUT_REQUIRED", errors.Category.INPUT_REQUIRED,
                                  "an encrypted keystore needs a passcode and this invocation is not interactive",
                                  argument="--passcode",
                                  suggested_action="pass --passcode-file PATH or --passcode-fd N, set "
                                                   "KLI_KEYSTORE_PASSCODE, or use --nopasscode")
    seed_credential = lexed.path == ("init",) and getattr(pre, "seed", None) is not None

    def guard():
        from .services.storage import CloseFailed, cleanup_failed
        try:
            aeid = guard_passcode_applicability(profile.name, profile.base,
                                                passcode_selected=passcode is not None or seed_credential,
                                                creating=profile.mode == "create", interactive=interactive)
        except CloseFailed:
            raise _cleanup_failed(None) from None     # W-17 G06: a readonly check whose store did not close
        except errors.KliError as error:
            if cleanup_failed(error):
                raise _cleanup_failed(error) from None
            if seed_credential and error.code == "PASSPHRASE_NOT_APPLICABLE":
                # Advisor #1206 (W-18/Q1): against an existing store with no aeid, a seed credential is
                # refused under H-12 like a passcode (Habery would pin a matching aeid onto it). Against
                # a store whose aeid is set it passes to Habery, which verifies it, as a passcode does
                # (architect #1227: no blanket refusal beyond #1206).
                raise _seed_on_existing_store() from None
            raise
    guard()
    lease = acquire_lease(profile, budget=budget, lock_timeout=flags.lock_timeout)
    try:
        if lease is not None:
            # W-17 G13: the H12 observation made before the wait is stale once the exclusive lease is
            # held (another process may have created or re-keyed the store meanwhile): revalidate.
            guard()
        if profile.rotation_guard:
            # ADR-005 lines 243-244: revalidate after the move to the exclusive lease, before any writable access.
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
    from .services.storage import (CloseFailed, ReadSession, StoreMissing, StoreUnsupported, cleanup_failed,
                                   rotation_integrity)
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
    except CloseFailed:
        # W-17 G06: the readonly check completed but a store did not close: CLEANUP_FAILED / 1.
        raise _cleanup_failed(None) from None
    except StoreUnsupported as unsupported:
        error = KliError("KEYSTORE_UNREADABLE", Category.CONFLICT,
                         "the keystore could not be read without writing; inspect it with the previous kli",
                         resource_type="keystore")
        if cleanup_failed(unsupported):
            error = _cleanup_failed(error)       # W-17 G06: the reopen-close failure is not discarded
        raise error from None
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
        # W-17 G08: a store the legacy parser names that admission did not (or vice versa) is a
        # mismatch too; an unexplained None is not agreement.
        if str(actual or "") != str(expected or ""):
            raise errors.internal_error()


def _dispatch_legacy(renderer, lexed, flags):
    """Human-mode legacy dispatch. Returns an exit code."""
    budget = start_budget(flags)   # here, so machine-mode guards import no scheduler
    from .common import existing
    outer_budget = existing.get_invocation_budget()   # restored on exit: a nested invocation never clears its caller's
    gate = _InputGate(budget, bounded=flags.explicit_timeout, non_interactive=flags.non_interactive)
    # W-15 E5 / ADR-005 (architect #1102): one flag-only observation spans admission (secrets, lease),
    # the handler window, normalization/rendering and the lease release. SIGINT raises only while a
    # gated read is in progress; everywhere else it marks the shared token. The input binding itself
    # is scoped to the handler window below.
    with _GatedSigintObserver(budget.cancel, gate):
        return _dispatch_admitted(renderer, lexed, flags, budget, gate, existing, outer_budget)


def _dispatch_admitted(renderer, lexed, flags, budget, gate, existing, outer_budget):
    """Admission, the leaf, and the lease: the lease is released before the
    result is rendered, so a release failure is part of the rendered result
    (W-17 G02) and no pristine result can be invalidated afterwards."""
    lease = None
    release_failed = ()
    try:
        admitted = _admit_and_run(renderer, lexed, flags, budget, gate)
        lease = admitted.pop("lease", None)
        if lease is not None:
            release_failed = lease.release()
            lease = None
    finally:
        existing.set_invocation_budget(outer_budget)
        if lease is not None:                    # only when _admit_and_run itself raised
            lease.release()
    result = admitted.get("error")
    if release_failed:
        result = _normalize_legacy.cleanup_failed(result)
    if result is not None:
        return renderer.error(result)
    return admitted.get("code", 0)


def _admit_and_run(renderer, lexed, flags, budget, gate):
    """Returns {"lease", "error", "code"}: the lease (if any) is always
    handed back for the caller to release before rendering."""
    out = {}
    profile = passcode = None
    if lexed.leaf is not None and not lexed.help:
        profile, passcode, lease = _admit(renderer, lexed, flags, budget)
        out["lease"] = lease

    parser = _legacy_parser()
    try:
        args = parser.parse_args(list(lexed.argv))
    except _ParseFailure as failure:
        error = _classify_parse_failure(failure, public_flags(lexed.path))
        renderer.diagnostic(failure.parser.format_usage().rstrip("\n"))
        out["error"] = error
        return out
    except SystemExit as leave:  # --help / --version
        if leave.code not in (0, None):
            out["error"] = errors.usage_error("INVALID_ARGUMENT")
        return out

    if not hasattr(args, "handler"):
        parser.print_help()
        return out

    if profile is not None:
        _check_prescan(profile, args)
        if hasattr(args, "bran") and passcode is not None:
            args.bran = passcode
        if profile.notifier_based and profile.base:
            warning = namespace_warning()
            renderer.diagnostic(f"{warning['code']}: {warning['message']}")

    if flags.explicit_timeout and budget.expired():
        out["error"] = errors.timeout_error()   # admission/input/lock consumed the budget
        return out
    run = LegacyRun(budget, bounded=flags.explicit_timeout)
    if profile is not None and profile.own_loop:
        args._kli_witness_runner = run.runner      # W-16 choice A: the leaf's nested loop is ours
    primary = None
    late = None
    with gate:
        try:
            run.started = True        # W-16 d: legacy execution begins at handler invocation
            doers = args.handler(args)
            if run.outcome is None and run.raised is None:
                run.runner(doers, 0.0)
        except (KeyboardInterrupt, errors.KliError, SystemExit, Exception) as exc:  # noqa: BLE001 - central boundary
            if exc is run.raised:
                pass                      # the runner's own record decides (W-16 c): nothing escaped after it
            elif isinstance(exc, KeyboardInterrupt):
                primary = errors.interrupted_error()
            elif isinstance(exc, errors.KliError):
                primary = exc
            else:
                _debug_diagnostics(renderer, exc)
                late = exc
    out["error"] = _normalize_legacy(run, primary, late)
    return out


# ---------------------------------------------------------------------------
# Discovery routes (ADR-002 §4; W-7): capabilities, schema and leaf --describe
# are answered from the inert catalog in every output mode, before any legacy
# import, secret/config read, admission, lease or HIO work.
# ---------------------------------------------------------------------------

def _first_stripped_option(argv, kept):
    """Name (never value) of the first argv token that parse_runtime_flags
    removed; None when nothing was stripped."""
    kept = list(kept)
    j = 0
    for tok in argv:
        if j < len(kept) and tok == kept[j]:
            j += 1
            continue
        return tok.split("=", 1)[0] if tok.startswith("-") else None
    return None


def _remaining_after_path(lexed):
    tokens = list(lexed.argv)
    for part in lexed.path:
        if part in tokens:
            tokens.remove(part)
    return tokens


def _dispatch_discovery(renderer, argv, flags, lexed, mode):
    """Return an exit code for a discovery request. Only the path, the
    output selector, --describe and explicit help are accepted (ADR-002 §4);
    an execution, runtime or secret-source option is usage error 2 and no
    source is ever loaded or echoed."""
    if len(flags.argv) != len(argv):
        return renderer.error(errors.usage_error("INVALID_ARGUMENT", argument=_first_stripped_option(argv, flags.argv),
                                                 message="runtime and secret-source options are not accepted by discovery"))
    remaining = _remaining_after_path(lexed)
    if lexed.describe:
        if lexed.leaf is None:
            return renderer.error(errors.usage_error("COMMAND_REQUIRED", resource_type="command"))
        if remaining:
            first = remaining[0]
            return renderer.error(errors.usage_error("INVALID_ARGUMENT", argument=first if first.startswith("-") else None,
                                                     message="--describe accepts only the command path and the output selector"))
        spec = _catalog.describe(("schema",))
        if mode.machine and mode.value not in spec["formats"]:
            return renderer.error(errors.usage_error("UNSUPPORTED_CAPABILITY", resource_type="command"))
        data = _catalog.describe(lexed.path)
    else:
        spec = _catalog.describe(lexed.path)
        if mode.machine and mode.value not in spec["formats"]:
            return renderer.error(errors.usage_error("UNSUPPORTED_CAPABILITY", resource_type="command"))
        parser = _catalog.build_parser(spec)
        try:
            namespace, extras = parser.parse_known_args(remaining)
        except SystemExit:
            return renderer.error(errors.usage_error("INVALID_ARGUMENT"))
        if extras:
            flags_known = sorted(public_flags(lexed.path))
            hints = []
            for tok in extras:
                if tok.startswith("-"):
                    hints.extend(difflib.get_close_matches(tok.split("=", 1)[0], flags_known, n=2, cutoff=0.6))
            code = "UNRECOGNIZED_ARGUMENT" if any(t.startswith("-") for t in extras) else "INVALID_ARGUMENT"
            return renderer.error(errors.usage_error(code, did_you_mean=tuple(dict.fromkeys(hints))))
        values = _catalog.validate_input(spec, _catalog.normalize_input(spec, namespace))
        if lexed.path == ("capabilities",):
            data = _catalog.capabilities()
        else:
            data = _catalog.schema_data(tuple(values.get("path", ())))
    if mode.machine:
        return renderer.result(data)
    renderer.stdout.write(_catalog.render_human(data))
    renderer.stdout.flush()
    return errors.EXIT_SUCCESS


def _dispatch_upgraded(renderer, lexed, flags, mode):
    """W-20 / P1-upgraded-dispatch: metadata admission, then one finite
    budget and the accepted input/flag-only observer installed before the
    only import (the leaf's adapter), which runs inside the same window
    through rendering. No legacy parser, LegacyRun or static write profile
    wraps a typed operation: its declared access graph governs execute()."""
    prepared = dispatching.prepare(lexed, mode)
    if dispatching.is_node_custody(prepared.path):
        return _dispatch_custody(renderer, prepared, flags)
    if dispatching.is_node_service(prepared.path):
        return _dispatch_node(renderer, prepared, flags)
    budget = start_budget(flags)
    from .services.runtime import sigint_observer     # hio: only after metadata admission
    gate = _InputGate(budget, bounded=flags.explicit_timeout, non_interactive=flags.non_interactive)
    # One observer for the whole window (W-17 G04): the registered flag-only observer owns the
    # token so execute() installs no second one; the gated handler layered inside it is the
    # same token's input-aware variant (raises only while a gated read is in progress, W-16 b).
    with sigint_observer(budget.cancel), _GatedSigintObserver(budget.cancel, gate):
        adapter = dispatching.resolve_adapter(prepared)
        with gate:
            code = dispatching.invoke(adapter, prepared, flags=flags, budget=budget, renderer=renderer)
            if not isinstance(code, dispatching.LegacyDelegation):
                return code
            # W-36 / BC-1A: a validated human-mode control record is consumed here, inside the same
            # budget, flag-only observer and input gate (no re-entry, no second scheduler/token).
            decided = _continue_legacy(code, prepared, flags, budget, renderer)
    # Thread-local budget, input binding and signal state are restored before anything is rendered.
    return _render_decided(renderer, decided)


def _dispatch_node(renderer, prepared, flags):
    """W-87 / ADR-011 C: the continuous-service branch, after metadata
    admission and instead of the finite one. Every input-free decision (refused
    controls, role, expected AID, option syntax, consent) is made first. Then
    the one startup budget starts from main's own monotonic start, and the
    flag-only SIGINT/SIGTERM observers span implementation loading, input,
    execution and rendering. No legacy parser, LegacyRun, input gate or
    finite budget is involved; the central boundary and the single-terminal
    guard of dispatching.invoke are."""
    from .common import node_options
    request = node_options.admit(prepared, flags, os.environ)
    budget = node_options.startup_budget(renderer.started, request)
    with node_options.signal_observer(budget.cancel) as latch:
        adapter = dispatching.resolve_adapter(prepared)
        with node_options.bind(request, observe=latch.observe):
            code = dispatching.invoke(adapter, prepared, flags=flags, budget=budget, renderer=renderer)
    if not isinstance(code, int) or isinstance(code, bool):
        dispatching._clear(code)                     # a control record never reaches a node branch caller
        return renderer.error(errors.internal_error()) if not renderer.terminal else dispatching._late(renderer)
    if latch.restore_failed:
        if renderer.terminal or not renderer.mode.machine:
            renderer.diagnostic("INTERNAL_ERROR: a signal handler could not be restored")
            return errors.EXIT_CODES[errors.Category.INTERNAL]
        return renderer.error(errors.internal_error())
    return code


def _dispatch_custody(renderer, prepared, flags):
    """W-128 / P8-P sections A and E (and W-133 / P8-CHO section B for the
    registrar and observer roles): the offline custody branch, after
    metadata admission and before the online node branch. Every input-free
    decision comes first (S1 refusals and syntax, usage 2, even with --yes;
    then consent and the passcode source, exit 8). Then the frozen private
    schemas and the descriptor's result schema are verified, before any
    input. The one 120 s budget starts from main's own monotonic start, and
    the flag-only SIGINT/SIGTERM observers span adapter loading, input,
    execution and rendering. No legacy parser, LegacyRun, input gate,
    online child or write planner is involved; the central boundary and the
    single-terminal guard of dispatching.invoke are."""
    from .common import node_custody_options, node_options
    request = node_custody_options.admit(prepared, flags, os.environ)
    schemas = node_custody_options.load_schemas(prepared.spec)
    budget = node_custody_options.budget(renderer.started)
    with node_options.signal_observer(budget.cancel) as latch:
        adapter = dispatching.resolve_adapter(prepared)
        with node_custody_options.bind(request, schemas=schemas, observe=latch.observe):
            code = dispatching.invoke(adapter, prepared, flags=flags, budget=budget, renderer=renderer)
    if not isinstance(code, int) or isinstance(code, bool):
        dispatching._clear(code)                     # a control record never reaches a custody caller
        return renderer.error(errors.internal_error()) if not renderer.terminal else dispatching._late(renderer)
    if latch.restore_failed:
        if renderer.terminal or not renderer.mode.machine:
            renderer.diagnostic("INTERNAL_ERROR: a signal handler could not be restored")
            return errors.EXIT_CODES[errors.Category.INTERNAL]
        return renderer.error(errors.internal_error())
    return code


def _render_decided(renderer, decided):
    """Render a decided legacy-continuation result: None is success (0)."""
    if decided is None:
        return errors.EXIT_SUCCESS
    return renderer.error(decided)


class _LegacyContext:
    """The only state the entrypoint hands a leaf's ``run_legacy`` hook
    (P2-human-legacy-delegation): the invocation's one budget, and
    ``own(resource, closer="close")``, a LIFO registry of pure-close owners
    that the entrypoint drains after the doers finish and before the lease
    is released. Each owner is closed in its own try; one failure does not
    stop the others, and every failure is cleanup evidence."""

    __slots__ = ("_budget", "_owned", "_drained")

    def __init__(self, budget):
        self._budget = budget
        self._owned = []
        self._drained = False

    @property
    def budget(self):
        return self._budget

    def own(self, resource, closer="close"):
        if not isinstance(closer, str) or not closer.isidentifier() or closer.startswith("_"):
            raise TypeError("closer must name a public method")
        method = getattr(resource, closer, None)
        if not callable(method):
            raise TypeError("the resource has no such close method")
        if self._drained:
            raise RuntimeError("owned resources were already closed")
        self._owned.append(method)
        return resource

    def _drain(self):
        self._drained = True
        failures = []
        while self._owned:
            close = self._owned.pop()
            try:
                close()
            except Exception as ex:  # noqa: BLE001 - every owner is still attempted
                failures.append(ex)
        return failures


def _delegation_guard(profile, passcode_selected):
    """H-12 table for a delegated binding (P2 guard table), run before and
    after the one lease: the physical paths it probes must be claimed; a
    missing store is not-found, an empty or absent marker with a selected
    passcode is not-applicable, a set marker without one needs input, an
    absent marker without one is not-found. Never interactive: the
    adapter's intake already ended."""
    from .common.secrets import _error
    from .services import storage
    from .services.storage import CloseFailed, StoreUnsupported, cleanup_failed
    from ..app.keeping import Keeper
    from ..db.basing import Baser
    claimed = {claim.path for claim in profile.claims}
    probed = [Keeper] + ([Baser] if profile.rotation_guard else [])
    for klas in probed:
        if storage.resolve_store_path(klas, name=profile.name, base=profile.base).path not in claimed:
            raise errors.internal_error()          # the binding does not cover what admission reads
    if not storage.store_exists(Keeper, name=profile.name, base=profile.base):
        raise _error("KEYSTORE_NOT_FOUND", errors.Category.NOT_FOUND, resource_type="keystore")
    try:
        marker = storage.read_aeid(profile.name, profile.base)
    except CloseFailed:
        raise _cleanup_failed(None) from None
    except StoreUnsupported as unsupported:
        error = _error("KEYSTORE_UNREADABLE", errors.Category.CONFLICT, resource_type="keystore")
        raise (_cleanup_failed(error) if cleanup_failed(unsupported) else error) from None
    if passcode_selected:
        if not marker:
            raise _error("PASSPHRASE_NOT_APPLICABLE", errors.Category.USAGE, argument="--passcode")
        return
    if marker:
        raise _error("INPUT_REQUIRED", errors.Category.INPUT_REQUIRED, argument="--passcode")
    if marker is None:
        raise _error("KEYSTORE_NOT_FOUND", errors.Category.NOT_FOUND, resource_type="keystore")


def _continue_legacy(record, prepared, flags, budget, renderer):
    """Consume a validated LegacyDelegation (P2 state machine steps 4-9).
    Returns the decided KliError, or None for success. Owned resources are
    drained after the doers and before the lease release; a release failure
    is part of the decided result; secrets are cleared and the caller's
    thread-local budget restored before returning (nothing is rendered
    here)."""
    from .common import existing
    outer_budget = existing.get_invocation_budget()
    held = {}
    release_failed = ()
    try:
        decided = _delegated_run(record, prepared, flags, budget, renderer, existing, held)
    finally:
        try:
            lease = held.pop("lease", None)
            if lease is not None:
                release_failed = lease.release()
        finally:
            record.secrets.clear()
            existing.set_invocation_budget(outer_budget)
    if release_failed:
        decided = _cleanup_failed(decided)
    return decided


def _delegated_run(record, prepared, flags, budget, renderer, existing, held):
    """Admission against the resolved inputs (no reparse, environment,
    defaults or source lookup), then the hook and LegacyRun. The lease, once
    acquired, is left in ``held`` for the caller to release after cleanup."""
    secrets = record.secrets
    try:
        if budget.cancel.requested:
            return errors.interrupted_error()
        if budget.expired():
            return errors.timeout_error()          # admission is always bounded
        hook = dispatching.resolve_legacy_hook(prepared)
        profile = record.profile
        selected = secrets.get("passcode") is not None
        _delegation_guard(profile, selected)
        held["lease"] = lease = acquire_lease(profile, budget=budget, lock_timeout=flags.lock_timeout)
        if lease is not None:
            _delegation_guard(profile, selected)   # the pre-wait observation is stale once the lease is held
        if profile.rotation_guard:
            _rotation_precheck(renderer, profile, record.values["alias"])
    except errors.KliError as error:
        return error
    existing.set_invocation_budget(budget)        # legacy prompts share the one budget
    if budget.cancel.requested:
        return errors.interrupted_error()
    if flags.explicit_timeout and budget.expired():
        return errors.timeout_error()
    run = LegacyRun(budget, bounded=flags.explicit_timeout)
    context = _LegacyContext(budget)
    primary = late = None
    try:
        run.started = True            # legacy execution begins at hook invocation
        doers = hook(record.values, secrets=secrets, context=context)
        if type(doers) is not list:
            primary = errors.internal_error()     # nothing is scheduled; owned resources still close
        elif run.outcome is None and run.raised is None:
            run.runner(doers, 0.0)
    except (KeyboardInterrupt, errors.KliError, SystemExit, Exception) as exc:  # noqa: BLE001 - central boundary
        if exc is run.raised:
            pass                      # the runner's own record decides
        elif isinstance(exc, KeyboardInterrupt):
            primary = errors.interrupted_error()
        elif isinstance(exc, errors.KliError):
            primary = exc
        else:
            _debug_diagnostics(renderer, exc)
            late = exc
    finally:
        run.cleanup_failures.extend(context._drain())
    return _normalize_legacy(run, primary, late)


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
            if lexed.leaf["status"] == "upgraded":
                renderer.stdout.write(dispatching.help_text(lexed.leaf))
                renderer.stdout.flush()
                return errors.EXIT_SUCCESS
            return _dispatch_legacy(renderer, lexed, flags)

        if lexed.describe or tuple(lexed.path) in _catalog.DISCOVERY_PATHS:
            return _dispatch_discovery(renderer, argv, flags, lexed, mode)

        if lexed.leaf is None:
            if mode.machine:
                return renderer.error(errors.usage_error("COMMAND_REQUIRED"))
            return _dispatch_legacy(renderer, lexed, flags)

        if lexed.leaf["status"] == "upgraded":
            return _dispatch_upgraded(renderer, lexed, flags, mode)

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
