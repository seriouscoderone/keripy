# -*- encoding: utf-8 -*-
"""
keri.cli.common.outputting module

ADR-001 output selection (§2), envelope v1 construction (§3) and the
JSON / NDJSON / human renderers. Machine stdout carries only UTF-8 RFC 8259
JSON with a final newline; diagnostics always go to stderr.
"""
import json
import os
import sys
import time
from dataclasses import dataclass
from enum import Enum

from . import errors
from .errors import KliError

SCHEMA_VERSION = "1"
_VALID_MODES = ("human", "json", "ndjson")
_COMMAND_RE_PREFIX = "kli"


class OutputMode(str, Enum):
    HUMAN = "human"
    JSON = "json"
    NDJSON = "ndjson"

    @property
    def machine(self):
        return self is not OutputMode.HUMAN


@dataclass(frozen=True)
class Selector:
    """One explicit output selection found by the bootstrap lexer."""
    value: str | None      # token after --output / after '=', or None when missing
    valid: bool            # value in human|json|ndjson
    position: int          # argv index of the selector token
    source: str = "argv"


def resolve_output(explicit, env_value):
    """ADR-001 §2 precedence. Returns (OutputMode, KliError | None).

    Rendering mode: first valid explicit selector, else valid environment
    selector, else human; a malformed explicit selector with no earlier
    valid one, or an invalid environment value with no valid explicit
    override, renders the usage error as JSON. Repeated selectors are usage
    errors rendered in the first valid selector's mode.
    """
    explicit = sorted(explicit, key=lambda s: s.position)
    env_valid = env_value in _VALID_MODES
    first_valid = next((s for s in explicit if s.valid), None)
    first_invalid = next((s for s in explicit if not s.valid), None)

    if first_invalid is not None and (first_valid is None or first_invalid.position < first_valid.position):
        return OutputMode.JSON, errors.usage_error("INVALID_OUTPUT", argument="--output")
    if first_valid is not None:
        mode = OutputMode(first_valid.value)
        if len(explicit) > 1:
            return mode, errors.usage_error("DUPLICATE_OUTPUT", argument="--output")
        return mode, None
    if env_value is None:
        return OutputMode.HUMAN, None
    if env_valid:
        return OutputMode(env_value), None
    return OutputMode.JSON, errors.usage_error("INVALID_OUTPUT", argument="KLI_OUTPUT")


def command_string(path):
    return " ".join((_COMMAND_RE_PREFIX, *path))


def _check_command(command):
    if not isinstance(command, str) or not (command == "kli" or command.startswith("kli ")):
        raise ValueError("command must be 'kli' plus catalog path tokens")
    return command


def _meta(*, keystore, duration_ms, dry_run, truncated, next_cursor, record_type, sequence, exit_code):
    if keystore is not None and not isinstance(keystore, str):
        raise ValueError("keystore must be a validated name or None")
    if isinstance(duration_ms, bool) or not isinstance(duration_ms, int) or duration_ms < 0:
        raise ValueError("duration_ms must be a nonnegative integer")
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 0:
        raise ValueError("sequence must be a nonnegative integer")
    if truncated and not (isinstance(next_cursor, str) and next_cursor):
        raise ValueError("truncated results need a non-empty next_cursor")
    if not truncated and next_cursor is not None:
        raise ValueError("complete results must have a null next_cursor")
    return {
        "keystore": keystore,
        "duration_ms": duration_ms,
        "dry_run": bool(dry_run),
        "truncated": bool(truncated),
        "next_cursor": next_cursor,
        "record_type": record_type,
        "sequence": sequence,
        "exit_code": exit_code,
    }


def _envelope(*, ok, command, data, warnings, meta, error):
    return {
        "schema_version": SCHEMA_VERSION,
        "ok": ok,
        "command": _check_command(command),
        "data": data,
        "warnings": [{"code": w["code"], "message": w["message"]} for w in warnings],
        "meta": meta,
        "error": error,
    }


def result_envelope(*, command, data, warnings=(), keystore=None, duration_ms, dry_run=False,
                    truncated=False, next_cursor=None, sequence=0, exit_code):
    if not isinstance(data, dict):
        raise ValueError("result data must be an object")
    if dry_run and exit_code != errors.EXIT_DRY_RUN:
        raise ValueError("dry-run results exit 10")
    if not dry_run and exit_code != errors.EXIT_SUCCESS:
        raise ValueError("results exit 0 unless dry_run")
    meta = _meta(keystore=keystore, duration_ms=duration_ms, dry_run=dry_run, truncated=truncated,
                 next_cursor=next_cursor, record_type="result", sequence=sequence, exit_code=exit_code)
    return _envelope(ok=True, command=command, data=data, warnings=warnings, meta=meta, error=None)


def item_envelope(*, command, data, keystore=None, duration_ms, sequence):
    if not isinstance(data, dict):
        raise ValueError("item data must be an object")
    meta = _meta(keystore=keystore, duration_ms=duration_ms, dry_run=False, truncated=False,
                 next_cursor=None, record_type="item", sequence=sequence, exit_code=None)
    return _envelope(ok=True, command=command, data=data, warnings=(), meta=meta, error=None)


def error_envelope(*, command, error, keystore=None, duration_ms, dry_run=False, sequence=0):
    if not isinstance(error, KliError):
        raise TypeError("error must be a KliError")
    meta = _meta(keystore=keystore, duration_ms=duration_ms, dry_run=dry_run, truncated=False,
                 next_cursor=None, record_type="result", sequence=sequence, exit_code=error.exit_code)
    return _envelope(ok=False, command=command, data=None, warnings=error.warnings, meta=meta,
                     error=error.to_error_object())


def serialize(obj):
    """One compact UTF-8 JSON line. Non-finite numbers or non-JSON values
    raise SERIALIZATION_ERROR (internal/1) before anything is written."""
    try:
        return json.dumps(obj, ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n"
    except (ValueError, TypeError):
        raise errors.internal_error("SERIALIZATION_ERROR") from None


def _silence_stdout_fd():
    """Point fd 1 at /dev/null so the interpreter's exit flush cannot raise
    a secondary traceback after a broken pipe."""
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, 1)
        os.close(devnull)
    except OSError:
        pass


class Renderer:
    """Mode-aware emitter bound to one command invocation.

    In machine modes ``result``/``error`` write exactly one terminal record
    (after any NDJSON items) and return the process exit code. In human
    mode ``result`` is a no-op (legacy handlers print their own primary
    output) and ``error`` writes a public template to stderr.
    """

    def __init__(self, mode, command, *, stdout=None, stderr=None, started=None, keystore=None):
        self.mode = OutputMode(mode)
        self.command = _check_command(command)
        self._stdout = stdout
        self._stderr = stderr
        self.started = time.monotonic() if started is None else started
        self.keystore = keystore
        self.sequence = 0
        self.terminal = False
        if self.mode.machine:
            reconfigure = getattr(self.stdout, "reconfigure", None)
            if reconfigure is not None:
                try:
                    reconfigure(encoding="utf-8", errors="strict")
                except (ValueError, OSError, TypeError):
                    pass

    @property
    def stdout(self):
        return sys.stdout if self._stdout is None else self._stdout

    @property
    def stderr(self):
        return sys.stderr if self._stderr is None else self._stderr

    def set_command(self, path):
        self.command = command_string(path)

    def duration_ms(self):
        return max(0, int((time.monotonic() - self.started) * 1000))

    # -- diagnostics ---------------------------------------------------
    def diagnostic(self, message):
        try:
            self.stderr.write(message + "\n")
            self.stderr.flush()
        except (OSError, ValueError):
            pass

    # -- machine writes ------------------------------------------------
    def _write(self, text):
        """Write one complete line; on a broken/unwritable stdout report on
        stderr, silence fd 1 and return False."""
        try:
            self.stdout.write(text)
            self.stdout.flush()
            return True
        except (OSError, ValueError):
            self.diagnostic(f"kli: error [OUTPUT_WRITE_FAILED]: {errors.public_message('OUTPUT_WRITE_FAILED')}")
            _silence_stdout_fd()
            return False

    def _emit_terminal(self, record, exit_code):
        self.terminal = True
        try:
            text = serialize(record)
        except KliError as serr:
            record = error_envelope(command=self.command, error=serr, keystore=self.keystore,
                                    duration_ms=self.duration_ms(), sequence=self.sequence)
            text = serialize(record)
            exit_code = serr.exit_code
        if not self._write(text):
            return errors.EXIT_CODES[errors.Category.INTERNAL]
        return exit_code

    def item(self, data):
        if self.mode is not OutputMode.NDJSON:
            raise errors.internal_error("INTERNAL_ERROR")
        if self.terminal:
            raise errors.internal_error("INTERNAL_ERROR")
        record = item_envelope(command=self.command, data=data, keystore=self.keystore,
                               duration_ms=self.duration_ms(), sequence=self.sequence)
        text = serialize(record)
        self.sequence += 1
        if not self._write(text):
            raise errors.internal_error("OUTPUT_WRITE_FAILED")

    def result(self, data, *, warnings=(), dry_run=False, truncated=False, next_cursor=None):
        exit_code = errors.EXIT_DRY_RUN if dry_run else errors.EXIT_SUCCESS
        if not self.mode.machine:
            return exit_code
        try:
            record = result_envelope(command=self.command, data=data, warnings=warnings,
                                     keystore=self.keystore, duration_ms=self.duration_ms(),
                                     dry_run=dry_run, truncated=truncated, next_cursor=next_cursor,
                                     sequence=self.sequence, exit_code=exit_code)
        except (ValueError, TypeError):
            return self.error(errors.internal_error("SERIALIZATION_ERROR"), dry_run=dry_run)
        return self._emit_terminal(record, exit_code)

    def error(self, error, *, dry_run=False):
        if not isinstance(error, KliError):
            raise TypeError("error must be a KliError")
        if not self.mode.machine:
            self._human_error(error)
            return error.exit_code
        record = error_envelope(command=self.command, error=error, keystore=self.keystore,
                                duration_ms=self.duration_ms(), dry_run=dry_run, sequence=self.sequence)
        return self._emit_terminal(record, error.exit_code)

    # -- human ---------------------------------------------------------
    def _human_error(self, error):
        line = f"kli: error [{error.code}]: {error.message}"
        if error.argument:
            line += f" ({error.argument})"
        self.diagnostic(line)
        if error.did_you_mean:
            self.diagnostic("  did you mean: " + ", ".join(error.did_you_mean))
        if error.suggested_action:
            self.diagnostic("  " + error.suggested_action)
        for warning in error.warnings:
            self.diagnostic(f"kli: warning [{warning['code']}]: {warning['message']}")
