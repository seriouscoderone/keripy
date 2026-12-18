# -*- encoding: utf-8 -*-
"""
keri.app.cli.common.existing module

"""

import getpass  # noqa: F401 - legacy tests patch keri.cli.common.existing.getpass.getpass
import os
import sys
import time
from contextlib import contextmanager

from ...kering import AuthError
from ...app import Configer, Habery, Keeper
from ...db import Baser
from keri.kering import Version
from dataclasses import replace

from ..services.secrets import MAX_SECRET_BYTES
from ..services.storage import mark_cleanup_failed
from .errors import PRISTINE_OBSERVATION, UNKNOWN_OBSERVATION, Category, KliError
from .secrets import guard_passcode_applicability


import threading as _threading

_INVOCATION = _threading.local()   # one budget per invocation, per thread (architect #993): never visible to another thread


class _Cancelled(Exception):
    """Raised inside the bounded terminal reader when the caller's token is marked."""


def set_invocation_budget(budget):
    """Entry point hook: the budget every prompt of this invocation shares
    when the legacy caller (existingHby, witness start) passes none. The
    value is thread-local; the entry point snapshots and restores it around
    a nested invocation."""
    _INVOCATION.budget = budget


def get_invocation_budget():
    return getattr(_INVOCATION, "budget", None)


def setupHby(name, base="", bran=None, cf=None, temp=False, noPrompt=False, version=None, budget=None):
    """ Create Habery off of existing directory

    Parameters:
        name(str): name of habitat to create
        base(str): optional base directory prefix
        bran(str): optional passcode if the Habery was created encrypted
        cf (Configer): optional configuration for loading reference data
        temp (bool): True means create database in /tmp
        noPrompt (bool): True means not prompt. Default to False
        budget (ExecutionBudget): optional invocation budget; prompts share
            its cancellation and deadline (ADR-005 §1). Without one, prompts
            are bounded by a fresh observation only.

    Returns:
        Habery:  the configured habery

    Raises:
        KliError: KEYSTORE_NOT_FOUND (3), PASSPHRASE_NOT_APPLICABLE (2),
            INPUT_REQUIRED (8) or KEYSTORE_AUTH_FAILED (4). Nothing is
            printed and the process is never exited here (ADR-003 §1a).
    """
    if budget is None:
        budget = get_invocation_budget()
    # H-12: read the aeid through the readonly path before any writable open.
    if not temp:
        aeid = guard_passcode_applicability(name, base, passcode_selected=bool(bran), interactive=not noPrompt)
        if aeid and not bran:
            bran = _prompt("Passcode: ", budget)

    retries = 0
    while True:
        if bran:
            bran = bran.replace("-", "")
        retries += 1
        hby, stores = _open_habery(name, base, bran, cf, temp, version)
        if hby is not None:
            return hby
        # Authentication failed; every store we opened is closed. Never print
        # the library error: it can carry passcode material.
        if stores:   # cleanup failures: non-retryable, reported as failed cleanup (E4)
            raise KliError("KEYSTORE_AUTH_FAILED", Category.AUTH,
                           "the keystore could not be opened with the supplied passcode",
                           resource_type="keystore",
                           observation=replace(PRISTINE_OBSERVATION, cleanup="failed"),
                           suggested_action="retry in a new process; a store did not close cleanly")
        if noPrompt or retries >= 3:
            raise KliError("KEYSTORE_AUTH_FAILED", Category.AUTH,
                           "the keystore could not be opened with the supplied passcode",
                           resource_type="keystore")
        bran = _prompt("Passcode: ", budget)


def _open_habery(name, base, bran, cf, temp, version):
    """Own the Keeper, Baser and (default) Configer before they open, so a
    failure anywhere after an environment opened closes it (W-15 E1/E4).
    Returns (hby, ()) on success, (None, close_errors) on an authentication
    failure, and re-raises any other failure after closing what opened,
    noting close failures on the exception without replacing it."""
    ks = db = conf = None
    try:
        ks = Keeper(name=name, base=base, temp=temp, reopen=False)
        ks.reopen()
        db = Baser(name=name, base=base, temp=temp, reopen=False)
        db.reopen()
        if cf is None:
            conf = Configer(name=name, base=base, temp=temp, reopen=False)
            conf.reopen()
        hby = Habery(name=name, base=base, bran=bran, ks=ks, db=db, cf=cf if cf is not None else conf,
                     free=True, temp=temp, version=version if version is not None else Version)
        return hby, ()
    except (AuthError, ValueError):
        return None, tuple(_close_stores(ks, db, conf))
    except BaseException as exc:
        failures = _close_stores(ks, db, conf)
        if failures:
            exc.add_note(f"cleanup failed: {len(failures)} store(s) did not close")
            mark_cleanup_failed(exc)        # W-17 G06: evidence for the normalizer, not just a note
        raise


def _close_stores(*stores):
    """Close whichever stores opened, in reverse order, attempting every
    close even when one fails (W-15 E4). Returns the close failures; the
    caller decides how to report them and never loses its primary error."""
    failures = []
    for store in reversed(stores):
        if store is None or not getattr(store, "opened", False):
            continue
        try:
            store.close(clear=store.temp)
        except Exception as ex:  # noqa: BLE001
            failures.append(ex)
    return failures


DEFAULT_PROMPT_SECONDS = 30.0


def _stdin_is_tty():
    try:
        return os.isatty(0)
    except OSError:
        return False


def _read_line_bytes(prompt, deadline, fd=0, now=None, cancel=None, *, echo=False, limit=MAX_SECRET_BYTES):
    """Bounded terminal reader (ADR-003 §1a, lines 175-177) shared by the
    secret and the choice facades. The read waits with select() until a
    line is available or the deadline passes, so the deadline never needs a
    signal and cannot outlive the input phase. Returns the raw line bytes
    *including* the terminator when one arrived (LF, or CRLF), the bytes
    read so far at EOF (no terminator), None at EOF with nothing read, or,
    when more than ``limit`` bytes arrive without a terminator, the first
    ``limit`` + 1 bytes so a strict framer can reject the overflow without
    reading further. Raises TimeoutError at the deadline and _Cancelled when
    the caller's token (``cancel``) is marked, polled on every wakeup
    (architect #996). SIGINT during the wait is left to the installed
    observer (interrupting: input phases may raise). Nothing is decoded or
    stripped here (W-26 / W-25 A5).

    ``echo`` False (secrets) clears ECHO for the read and writes the newline
    the user's unechoed Enter did not show. ``echo`` True (non-secret
    choices, W-30) sets ECHO for the read; the terminal then shows the typed
    line itself, so a newline is written only when no terminator arrived.
    The attributes are changed only when they differ and are restored
    exactly on every exit."""
    import select
    import termios
    now = now or time.monotonic
    sys.stderr.write(prompt)
    sys.stderr.flush()
    old = termios.tcgetattr(fd)
    new = list(old)
    new[3] = (new[3] | termios.ECHO) if echo else (new[3] & ~termios.ECHO)
    changed = new != old
    if changed:
        termios.tcsetattr(fd, termios.TCSADRAIN, new)
    terminated = False
    try:
        buf = bytearray()
        while True:
            if cancel is not None and cancel.requested:
                raise _Cancelled
            remaining = deadline - now()
            if remaining <= 0:
                raise TimeoutError
            ready, _, _ = select.select([fd], [], [], min(remaining, 0.25))
            if not ready:
                continue
            chunk = os.read(fd, 4096)
            if not chunk:
                return None if not buf else bytes(buf)
            buf.extend(chunk)
            if b"\n" in buf:
                terminated = True
                return bytes(buf[:buf.index(b"\n") + 1])
            if len(buf) > limit:
                return bytes(buf[:limit + 1])
    finally:
        if changed:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)
        if not echo or not terminated:
            sys.stderr.write("\n")
        sys.stderr.flush()


def _read_secret_bytes(prompt, deadline, fd=0, now=None, cancel=None):
    """Secret transport (W-26): the shared bounded reader with echo off and
    the MAX_SECRET_BYTES bound."""
    return _read_line_bytes(prompt, deadline, fd=fd, now=now, cancel=cancel, echo=False,
                            limit=MAX_SECRET_BYTES)


def _read_secret(prompt, deadline, fd=0, now=None, cancel=None):
    """Legacy reader contract, unchanged: the line without its newline and
    without trailing CR bytes, decoded with replacement; None at EOF with
    nothing read; ValueError when more than MAX_SECRET_BYTES arrive without
    a newline. Shares the bounded transport with the strict facade."""
    raw = _read_secret_bytes(prompt, deadline, fd=fd, now=now, cancel=cancel)
    if raw is None:
        return None
    if b"\n" in raw:
        line, _, _ = raw.partition(b"\n")
        return line.rstrip(b"\r").decode("utf-8", "replace")
    if len(raw) > MAX_SECRET_BYTES:
        raise ValueError("line too long")
    return raw.decode("utf-8", "replace")


def prompt_passcode(*, budget):
    """Public CLI seam (W-26; W-25-A1-response §A5, ADR-003 §1a, ADR-005 §1):
    one bounded, no-echo terminal read of a passcode with strict raw-byte
    framing. ``budget`` is the caller's ExecutionBudget and is required: no
    default or replacement budget is created; its token and deadline are
    checked before and after the read. The fixed prompt ``Passcode: `` goes
    to stderr. The line bytes, terminator included, pass through
    services.secrets.frame_scalar before any decoding (at most
    MAX_SECRET_BYTES + 1 bytes are inspected): invalid UTF-8, stray CR, NUL
    and oversize input are the fixed usage errors; EOF or an empty line is
    INPUT_REQUIRED/8; no value by the deadline is SECRET_READ_TIMEOUT/7; an
    observed interrupt is INTERRUPTED/130. Without a terminal, or off the
    main thread, the prompt is refused with INPUT_REQUIRED/8. One attempt,
    no source policy, no retry, no Keeper/Manager/Habery, and the value is
    returned only (never logged, rendered or retained)."""
    import threading
    from ..services import secrets as ssecrets
    from ..services.runtime import interrupting_observer
    from ..services.types import ExecutionBudget
    from . import errors as cli_errors
    from .secrets import map_secret_error
    if not isinstance(budget, ExecutionBudget):
        raise TypeError("prompt_passcode requires the caller's ExecutionBudget (keyword budget=)")
    if budget.cancel.requested:
        raise cli_errors.interrupted_error()
    if budget.expired():
        raise cli_errors.timeout_error("SECRET_READ_TIMEOUT")
    if threading.current_thread() is not threading.main_thread() or not _stdin_is_tty():
        raise KliError("INPUT_REQUIRED", Category.INPUT_REQUIRED,
                       "a passcode is required and no bounded terminal prompt is available here",
                       argument="--passcode")
    with interrupting_observer(budget.cancel):
        try:
            raw = _read_secret_bytes("Passcode: ", budget.deadline, cancel=budget.cancel)
        except (KeyboardInterrupt, _Cancelled):
            raise cli_errors.interrupted_error() from None
        except TimeoutError:
            raise cli_errors.timeout_error("SECRET_READ_TIMEOUT") from None
    if budget.cancel.requested:
        raise cli_errors.interrupted_error()
    if budget.expired():
        raise cli_errors.timeout_error("SECRET_READ_TIMEOUT")
    if raw is None or raw in (b"", b"\n", b"\r\n"):
        raise KliError("INPUT_REQUIRED", Category.INPUT_REQUIRED,
                       "the keystore is encrypted; a passcode is required", argument="--passcode")
    if len(raw) > MAX_SECRET_BYTES + 1:
        raw = raw[:MAX_SECRET_BYTES + 1]
    try:
        return ssecrets.frame_scalar(raw)
    except ssecrets.SecretSourceError as err:
        raise map_secret_error(err, argument="--passcode") from None


MAX_CHOICE_BYTES = 64          # encoded input bytes including the LF/CRLF terminator (W-30)
_CHOICE_INVALID_TEXT = "the selection must be exactly one of the offered choices"


def _choice_invalid():
    from . import errors as cli_errors
    return cli_errors.usage_error("INVALID_ARGUMENT", message=_CHOICE_INVALID_TEXT)


def prompt_choice(*, prompt, options, budget):
    """Public bounded selection prompt for non-secret choices (W-30, W-24/D3;
    architect #1630/#1631/#1633/#1635/#1642).

    ``options`` is a nonempty sequence of unique public keys, frozen at
    entry; ``prompt`` is the caller's fixed public text, written once to
    stderr. One attempt: the line must equal one offered key exactly (no
    trimming, case folding or abbreviation) and is returned as that key.

    The read uses the caller's ``budget`` only (no default or replacement),
    ECHO on, at most MAX_CHOICE_BYTES encoded bytes including the LF/CRLF
    terminator (MAX_CHOICE_BYTES + 1 are inspected to detect overflow), and
    strict UTF-8. Invalid, oversize or unoffered input -> INVALID_ARGUMENT/2
    with fixed text: the raw input never enters an error, envelope or log
    (the terminal's own echo of it is the only place it appears). Empty line
    or EOF with nothing -> INPUT_REQUIRED/8; a nonempty EOF-completed line
    is still bounded, framed and matched. Deadline -> OPERATION_TIMEOUT/7;
    interrupt or a marked token -> INTERRUPTED/130. No real terminal, or a
    worker thread where no observer can be installed -> INPUT_REQUIRED/8.
    Terminal attributes and the SIGINT handler are restored on every exit.
    The caller gates human output and an allowed interactive mode before
    calling; no store, lease or resource is opened here."""
    import threading
    from collections.abc import Sequence
    from ..services.runtime import interrupting_observer
    from ..services.types import ExecutionBudget
    from . import errors as cli_errors

    if not isinstance(budget, ExecutionBudget):
        raise TypeError("prompt_choice requires the caller's ExecutionBudget")
    if not isinstance(prompt, str):
        raise TypeError("prompt must be text")
    if isinstance(options, (str, bytes)) or not isinstance(options, Sequence):
        raise TypeError("options must be a sequence of public keys")
    offered = tuple(options)
    if not offered:
        raise ValueError("options must not be empty")
    for key in offered:
        if not isinstance(key, str):
            raise TypeError("every option must be text")
        if not key or any(c in key for c in "\r\n\x00"):
            raise ValueError("an option must be a nonempty single-line key")
        if len(key.encode("utf-8")) + 1 > MAX_CHOICE_BYTES:
            raise ValueError("an option must fit the choice input bound")
    if len(set(offered)) != len(offered):
        raise ValueError("options must be unique")

    if budget.cancel.requested:
        raise cli_errors.interrupted_error()
    if budget.expired():
        raise cli_errors.timeout_error("OPERATION_TIMEOUT")
    if threading.current_thread() is not threading.main_thread() or not _stdin_is_tty():
        raise KliError("INPUT_REQUIRED", Category.INPUT_REQUIRED,
                       "a selection is required but no bounded terminal prompt is available")
    with interrupting_observer(budget.cancel):
        try:
            raw = _read_line_bytes(prompt, budget.deadline, cancel=budget.cancel, echo=True,
                                   limit=MAX_CHOICE_BYTES)
        except (KeyboardInterrupt, _Cancelled):
            raise cli_errors.interrupted_error() from None
        except TimeoutError:
            raise cli_errors.timeout_error("OPERATION_TIMEOUT") from None
    if budget.cancel.requested:
        raise cli_errors.interrupted_error()
    if budget.expired():
        raise cli_errors.timeout_error("OPERATION_TIMEOUT")
    if raw is None or raw in (b"\n", b"\r\n"):
        raise KliError("INPUT_REQUIRED", Category.INPUT_REQUIRED, "a selection is required")
    if len(raw) > MAX_CHOICE_BYTES:
        raise _choice_invalid()
    if raw.endswith(b"\r\n"):
        line = raw[:-2]
    elif raw.endswith(b"\n"):
        line = raw[:-1]
    else:
        line = raw
    if any(b in line for b in (b"\r", b"\n", b"\x00")):
        raise _choice_invalid()
    try:
        text = line.decode("utf-8", "strict")
    except UnicodeDecodeError:
        raise _choice_invalid() from None
    for key in offered:
        if key == text:
            return key
    raise _choice_invalid()


def _prompt(prompt, budget=None):
    """Interactive passcode prompt, always bounded and signal-free (ADR-003
    §1a, ADR-005 §1): the invocation budget (or a fresh default one when a
    legacy caller gives none) is the reader's deadline -> SECRET_READ_TIMEOUT
    7; a user SIGINT during the wait -> INTERRUPTED 130 (input phase only);
    EOF with no cancellation -> INPUT_REQUIRED 8 (architect #802). Without a
    terminal, or off the main thread where no observer can be installed, the
    prompt is refused with INPUT_REQUIRED 8 instead of blocking."""
    import threading
    from ..services.runtime import begin_budget, interrupting_observer
    from ..services.types import RunPolicy
    from . import errors as cli_errors
    if budget is None:
        budget = begin_budget(RunPolicy(timeout_s=DEFAULT_PROMPT_SECONDS))
    if budget.cancel.requested:
        raise cli_errors.interrupted_error()
    if budget.expired():
        raise cli_errors.timeout_error("SECRET_READ_TIMEOUT")
    if threading.current_thread() is not threading.main_thread() or not _stdin_is_tty():
        raise KliError("INPUT_REQUIRED", Category.INPUT_REQUIRED,
                       "a passcode is required and no bounded terminal prompt is available here",
                       argument="--passcode")
    with interrupting_observer(budget.cancel):
        try:
            value = _read_secret(prompt, budget.deadline, cancel=budget.cancel)
        except (KeyboardInterrupt, _Cancelled):
            raise cli_errors.interrupted_error() from None
        except TimeoutError:
            raise cli_errors.timeout_error("SECRET_READ_TIMEOUT") from None
        except ValueError:
            raise KliError("SECRET_MALFORMED", Category.USAGE, "the secret value is empty or malformed",
                           argument="--passcode") from None
    # The same check after the read as before it (architect #996): a cancel or deadline that lands as
    # the read completes is seen before the value is used.
    if budget.cancel.requested:
        raise cli_errors.interrupted_error()
    if budget.expired():
        raise cli_errors.timeout_error("SECRET_READ_TIMEOUT")
    if value is None or value == "":
        raise KliError("INPUT_REQUIRED", Category.INPUT_REQUIRED,
                       "the keystore is encrypted; a passcode is required", argument="--passcode")
    return value


@contextmanager
def existingHby(name, base="", bran=None):
    """
    Context manager wrapper for existing Habitat instance.
    Will raise exception if Habitat and database has not already been created.
    Context 'with' statements call .close on exit of 'with' block

    Parameters:
        name(str): name of habitat to create
        base(str): optional base directory prefix
        bran(str): optional passcode if the Habery was created encrypted
    """
    hby = setupHby(name=name, base=base, bran=bran)
    try:
        yield hby
    except BaseException as exc:
        failures = _close_habery(hby)
        if failures:
            exc.add_note(f"cleanup failed: {len(failures)} store(s) did not close")
            mark_cleanup_failed(exc)        # W-17 G06
        raise
    else:
        failures = _close_habery(hby)
        if failures:
            # ADR-005 §4: apparent completion plus a failed close is CLEANUP_FAILED / 1, never the raw error.
            raise KliError("CLEANUP_FAILED", Category.INTERNAL,
                           "the command completed but a store did not close cleanly",
                           observation=replace(UNKNOWN_OBSERVATION, cleanup="failed"),
                           suggested_action="inspect the keystore with the previous kli before retrying")


def _close_habery(hby):
    """Close every store of a Habery, attempting each even when one fails
    (Habery.close stops at the first failure)."""
    return _close_stores(hby.ks, hby.db, hby.cf)


@contextmanager
def existingHab(name, alias, base="", bran=None):
    """
    Context manager wrapper for existing Habitat instance.
    Will raise exception if Habitat and database has not already been created.
    Context 'with' statements call .close on exit of 'with' block

    Parameters:
        name(str): name of habitat to create
        alias(str): alias for the identifier required
        base(str): optional base directory prefix
        bran(str): optional passcode if the Habery was created encrypted
    """
    with existingHby(name, base, bran) as hby:
        hab = hby.habByName(name=alias)
        yield hby, hab


def aliasInput(hby):
    habs = list(hby.habs.values())
    if len(habs) == 1:
        return habs[0].name

    while True:
        print("Enter the number of your local AID to use:")
        for idx, hab in enumerate(habs):
            print(f"\t{idx+1}: {hab.name} ({hab.pre})")
        try:
            idx = input("Number: ")
            idx = int(idx) - 1
            if 0 <= idx < len(habs):
                return habs[idx].name
            else:
                print("Invalid number\n")
        except ValueError:
            print("Invalid number\n")
