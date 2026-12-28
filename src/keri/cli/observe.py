# -*- encoding: utf-8 -*-
"""
KERI
keri.cli.observe module

The shell presentation of ADR-015 (W-152 / P9-E)::

    python -m keri.cli.observe --name NAME [--base BASE] --pre PRE --said SAID
                               [--passcode-fd N] [--samples N]

Each sample reads the local evidence for one KERI 2.0 group inception
(sequence number zero) through the common admission gateway
(``keri.cli.gateway``, capability ``groups.inception``) and prints one
compact UTF-8 JSON object on its own line, flushed before anything else
happens::

    {"version":1,"sample":1,"value":{"pre":...,"sn":0,"said":...,"state":...,"reason":...}}

This is a separate observation format, outside the frozen ``kli`` envelope,
and the module is not a ``kli`` command: it has no console entry and adds
no leaf to the command tree.

One sample by default; ``--samples`` takes 1 to 60, at least one second
apart after each read, never overlapping. A passcode comes only from one
borrowed descriptor above 2 (``--passcode-fd``), read once for a single
sample, so repeats with a descriptor are refused. There is no passcode
argument, prompt or environment fallback, and the module never reads
standard input or writes terminal control sequences.

The first failure stops the invocation. Lines already printed stay valid
history. Standard error then gets one line, ``keri.cli.observe: CODE:
message``, with a fixed message and no runtime value, and the exit status
comes from the frozen table in ``keri.cli.common.errors``: usage 2,
missing 3, authentication 4, conflict 5, busy 6, deadline 7, required
input 8, internal 1, interrupt 130. A busy keystore is never waited for
(lock timeout zero) or retried: run the module again. An interrupt
requests cancellation of the sample in progress. A sample that finished
anyway is still printed, then the invocation ends with 130.

Every sample has its own 30 second budget covering the passcode read and
the lease, and runs under ``RunPolicy(timeout_s=30, lock_timeout_s=0)``.
Arguments are parsed before anything else is imported, so ``--help``
opens no store and loads no service.
"""
import argparse
import json
import sys
import time

PROG = "python -m keri.cli.observe"
NAME = "keri.cli.observe"
GROUP = "groups.inception"
MAX_SAMPLES = 60
SPACING_S = 1.0
TIMEOUT_S = 30.0
LOCK_TIMEOUT_S = 0.0
EXIT_INTERNAL, EXIT_USAGE, EXIT_INTERRUPTED = 1, 2, 130
_POLL_S = 0.05

# Fixed public wording for every code these adapters can show. No runtime
# value is ever interpolated; an unknown code gets the fixed fallback.
_TEXT = {
    "MISSING_ARGUMENT": "a required argument is missing",
    "INVALID_ARGUMENT": "an argument value is invalid",
    "UNRECOGNIZED_ARGUMENT": "an argument was not recognized",
    "INTERNAL_ERROR": "an internal error occurred; no outcome was recorded",
    "OUTPUT_WRITE_FAILED": "the result could not be written to standard output",
    "INTERRUPTED": "the observation was interrupted",
    "OPERATION_TIMEOUT": "the sample did not complete within its deadline",
    "INCOMPATIBLE_VERSION": "the gateway does not offer interface version 1",
    "UNSUPPORTED_CAPABILITY": "this installation does not offer the requested capability",
    "INVALID_REQUEST": "the gateway refused the request as malformed",
    "LOCK_ROOT_REQUIRED": "no installation lock root could be resolved",
    "LOCK_UNSAFE": "a lock file or lock directory is not safely owned and protected",
    "KEYSTORE_BUSY": "another process holds the keystore; run the observation again later",
    "KEYSTORE_NOT_FOUND": "the keystore does not exist",
    "KEYSTORE_UNREADABLE": "the keystore could not be read without writing; nothing was repaired",
    "KEYSTORE_AUTH_FAILED": "the keystore could not be opened with the supplied passcode",
    "PASSPHRASE_NOT_APPLICABLE": "a passcode was supplied but the keystore is not encrypted",
    "INPUT_REQUIRED": "the keystore is encrypted; supply its passcode with --passcode-fd",
    "INVALID_STATE": "the keystore selection changed while it was being read; nothing was opened",
    "INVALID_CURSOR": "the page position is not valid for this listing",
    "GROUP_NOT_FOUND": "the keystore holds no local group with that prefix",
    "GROUP_UNSUPPORTED": "the identifier is not a supported KERI 2.0 nondelegated unwitnessed group",
    "STATE_INVALID": "the stored group evidence is inconsistent; nothing was repaired",
    "SECRET_FD_INVALID": "the passcode descriptor is not valid",
    "SECRET_FD_UNSAFE": "the passcode descriptor is not a private file or a pipe",
    "SECRET_MALFORMED": "the passcode is empty or malformed",
    "SECRET_TOO_LARGE": "the passcode is too large",
    "SECRET_READ_TIMEOUT": "the passcode did not arrive within the sample's deadline",
    "CLEANUP_FAILED": "cleanup failed after the sample; inspect the keystore",
    "NO_TERMINAL_RESULT": "the sample finished without a recorded result",
}
_FALLBACK = "the sample failed"


class Usage(Exception):
    """A usage refusal with a fixed code and fixed message."""

    def __init__(self, code, message):
        super().__init__(code)
        self.code = code
        self.message = message


def message(code):
    """The fixed public message for code."""
    return _TEXT.get(code, _FALLBACK)


def exit_code(failure):
    """The frozen exit status of a ServiceFailure, by its kind."""
    from .common.errors import EXIT_CODES, KIND_TO_CATEGORY
    return EXIT_CODES[KIND_TO_CATEGORY[failure.kind]]


def report(prog, code, text=None):
    """One fixed line on standard error."""
    try:
        sys.stderr.write(f"{prog}: {code}: {text if text is not None else message(code)}\n")
        sys.stderr.flush()
    except (OSError, ValueError):
        pass


# ---------------------------------------------------------------------------
# Arguments: parsed before anything is imported
# ---------------------------------------------------------------------------

class Parser(argparse.ArgumentParser):
    """argparse with fixed refusals: its own messages can repeat what was
    typed, so they are never shown."""

    def error(self, message):
        raise Usage("INVALID_ARGUMENT", "an argument is missing its value or is malformed")


class _Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            raise Usage("INVALID_ARGUMENT", "an argument was given more than once")
        setattr(namespace, self.dest, values)


def _plain(text, low, high):
    """A plain decimal integer in [low, high], or None. The length is
    checked first, so an overlong string never reaches int()."""
    if not isinstance(text, str) or not text.isascii() or not text.isdigit() or len(text) > len(str(high)) \
            or text != str(int(text)):
        return None
    value = int(text)
    return value if low <= value <= high else None


def add_keystore(parser):
    parser.add_argument("--name", action=_Once, default=None, metavar="NAME",
                        help="keystore name: one path component (required)")
    parser.add_argument("--base", action=_Once, default=None, metavar="BASE",
                        help="optional keystore namespace: one path component")
    parser.add_argument("--passcode-fd", dest="fd", action=_Once, default=None, metavar="N",
                        help="read the keystore passcode once from inherited descriptor N (above 2); "
                             "no passcode argument, prompt or environment variable is accepted")


def parse_known(parser, argv):
    """Parse argv, refusing anything unrecognized by code only."""
    args, extra = parser.parse_known_args(argv)
    if extra:
        raise Usage("UNRECOGNIZED_ARGUMENT", "an argument was not recognized; see --help")
    if args.name is None:
        raise Usage("MISSING_ARGUMENT", "--name is required")
    if args.fd is not None:
        fd = _plain(args.fd, 3, 2 ** 31 - 1)
        if fd is None:
            raise Usage("INVALID_ARGUMENT", "--passcode-fd must be a descriptor number above 2")
        args.fd = fd
    return args


def selector(args):
    """The KeystoreSelector the arguments name; a usage refusal otherwise."""
    from .services.identifiers import KeystoreSelector
    try:
        return KeystoreSelector(name=args.name, base=args.base or "")
    except (TypeError, ValueError):
        raise Usage("INVALID_ARGUMENT",
                    "--name and --base must each be one path component without control characters") from None


def parse(argv):
    parser = Parser(prog=PROG, allow_abbrev=False,
                     usage=f"{PROG} --name NAME [--base BASE] --pre PRE --said SAID [--passcode-fd N] [--samples N]",
                     description="Print samples of the local evidence for one KERI 2.0 group inception (sn 0), "
                                 "one compact JSON line per sample: {\"version\":1,\"sample\":K,\"value\":{pre, "
                                 "sn, said, state, reason}}.",
                     epilog="The first failure stops with one fixed line on standard error and the kli exit "
                            "status (busy 6, deadline 7, interrupt 130). Nothing is retried: run it again.")
    add_keystore(parser)
    parser.add_argument("--pre", action=_Once, default=None, metavar="PRE", help="the group prefix (required)")
    parser.add_argument("--said", action=_Once, default=None, metavar="SAID",
                        help="the inception SAID, equal to the prefix (required)")
    parser.add_argument("--samples", action=_Once, default=None, metavar="N",
                        help=f"number of samples, 1 to {MAX_SAMPLES}, at least one second apart (default 1)")
    args = parse_known(parser, argv)
    if args.pre is None or args.said is None:
        raise Usage("MISSING_ARGUMENT", "--pre and --said are required")
    samples = 1 if args.samples is None else _plain(args.samples, 1, MAX_SAMPLES)
    if samples is None:
        raise Usage("INVALID_ARGUMENT", f"--samples must be a whole number from 1 to {MAX_SAMPLES}")
    if args.fd is not None and samples != 1:
        raise Usage("INVALID_ARGUMENT", "a passcode descriptor is read once: --samples must be 1 with --passcode-fd")
    args.samples = samples
    return args


def group_request(keystore, pre, said):
    """The groups.inception request; a usage refusal when malformed."""
    from .services.group_observation import GroupRequest
    try:
        return GroupRequest(keystore=keystore, pre=pre, sn=0, said=said)
    except (TypeError, ValueError):
        raise Usage("INVALID_ARGUMENT",
                    "the prefix and SAID must be the same qualified self-addressing digest") from None


# ---------------------------------------------------------------------------
# One sample
# ---------------------------------------------------------------------------

def _refused(kind, code):
    from .services.types import Observation, ServiceFailure, ServiceOutcome
    return ServiceOutcome(value=None, failure=ServiceFailure(kind=kind, code=code),
                          observation=Observation(local="unchanged", network="not-started", cleanup="complete",
                                                  stage="bootstrap", aid=None, sn=None, said=None))


def sample(capability, request, *, cancel, fd=None):
    """One gateway sample with its own budget: the borrowed passcode
    descriptor (if any) is read inside that budget, then the gateway is
    invoked once. Returns the terminal ServiceOutcome. The credential is
    dropped on return; nothing is cached."""
    from . import gateway
    from .services import runtime
    from .services.types import RunPolicy
    policy = RunPolicy(timeout_s=TIMEOUT_S, lock_timeout_s=LOCK_TIMEOUT_S)
    budget = runtime.begin_budget(policy, cancel=cancel)
    offered = gateway.discover(versions=(gateway.VERSION,))
    if offered.version != gateway.VERSION or capability not in {d.id for d in offered.descriptors}:
        return _refused("invalid_input", "UNSUPPORTED_CAPABILITY")    # before any secret intake
    credential = None
    if fd is not None:
        from .services import secrets
        from .services.identifiers import Credential
        try:
            credential = Credential(secrets.load_fd(fd, deadline=budget.deadline, cancel=budget.cancel))
        except secrets.SecretSourceError as refused:
            return _refused(refused.kind, refused.code)
    try:
        return gateway.invoke(version=gateway.VERSION, capability=capability, request=request,
                              credential=credential, policy=policy, budget=budget)
    finally:
        credential = None


def thaw(value):
    """A plain JSON-shaped copy of a frozen service value."""
    if isinstance(value, (str, bytes, int, float, bool)) or value is None:
        return value
    if hasattr(value, "items"):
        return {k: thaw(v) for k, v in value.items()}
    return [thaw(v) for v in value]


def _line(k, value):
    return (json.dumps({"version": 1, "sample": k, "value": thaw(value)}, separators=(",", ":"),
                       ensure_ascii=False) + "\n").encode("utf-8")


def _paused(seconds, cancel):
    """Wait, polling the cancellation; False when it was requested."""
    end = time.monotonic() + seconds
    while not cancel.requested:
        left = end - time.monotonic()
        if left <= 0:
            return True
        time.sleep(min(left, _POLL_S))
    return False


def _observe(args, request):
    from .services import runtime
    from .services.types import Cancellation
    cancel = Cancellation()
    out = sys.stdout.buffer
    with runtime.sigint_observer(cancel):                 # an interrupt marks the cancellation only
        for k in range(1, args.samples + 1):
            if k > 1 and not _paused(SPACING_S, cancel):
                report(NAME, "INTERRUPTED")
                return EXIT_INTERRUPTED
            outcome = sample(GROUP, request, cancel=cancel, fd=args.fd)
            if outcome.failure is not None:
                report(NAME, outcome.failure.code)
                return exit_code(outcome.failure)
            try:
                out.write(_line(k, outcome.value))
                out.flush()
            except OSError:
                report(NAME, "OUTPUT_WRITE_FAILED")
                return EXIT_INTERNAL
            if cancel.requested:                          # the sample won the race; the invocation stops here
                report(NAME, "INTERRUPTED")
                return EXIT_INTERRUPTED
    return 0


def main(argv=None):
    """Run the shell observation; returns the exit status."""
    argv = sys.argv[1:] if argv is None else list(argv)
    try:
        try:
            args = parse(argv)
            request = group_request(selector(args), args.pre, args.said)
        except Usage as refused:
            report(NAME, refused.code, refused.message)
            return EXIT_USAGE
        return _observe(args, request)
    except KeyboardInterrupt:
        report(NAME, "INTERRUPTED")
        return EXIT_INTERRUPTED
    except Exception:                                     # redacted: no traceback, no exception text
        report(NAME, "INTERNAL_ERROR")
        return EXIT_INTERNAL


if __name__ == "__main__":
    sys.exit(main())
