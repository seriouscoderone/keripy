# -*- encoding: utf-8 -*-
"""
KERI
keri.cli.terminal module

The terminal presentation of ADR-015 (W-152 / P9-E)::

    python -m keri.cli.terminal --name NAME [--base BASE] [--passcode-fd N]

A line-oriented keyboard interface over the common admission gateway
(``keri.cli.gateway``). It needs a terminal on both standard input and
standard output, and refuses otherwise with usage status 2 before any store
is touched; scripts use ``python -m keri.cli.observe``. It is not a ``kli``
command: no console entry, no leaf in the command tree.

Commands, one per line::

    list              the first page of identifiers (20 rows)
    next              the following page, when the last page offered one
    group PRE SAID    one KERI 2.0 group inception (sn 0): state and reason
    refresh           sample the current view again
    help              commands and constraints
    quit              detach (end of input detaches too)

Every list, next, group or refresh takes exactly one fresh sample through
the gateway, under ``RunPolicy(timeout_s=30, lock_timeout_s=0)``. Nothing
is retried automatically. While the terminal waits for input it holds no
lease, store, credential or cursor beyond what is on the screen.

Views. ``list`` and ``group`` start a new view (a client-local generation
number); ``next`` and ``refresh`` take the next sample of the current view.
Each view is labelled ``view G, sample S, at HH:MM:SS``. These numbers
belong to this process only and mean nothing to another client. A list
cursor lives only in its view and is discarded with it. When a sample fails
for a transient reason (busy, deadline, interrupt), the last good view
stays on screen and is marked stale with its sample and time; a listing
also loses its cursor, so ``next`` is refused and ``refresh`` takes page one
again. When a new view's first sample fails that way, the previous view
still on screen is named as stale. Any other failure clears the view.

Display. Plain text only: no cursor control, colour or pointer. Untrusted
text (aliases and stored prefixes alike) is escaped: backslash, control, format, bidi,
line-separator and unassigned characters are shown as ``\\xNN``,
``\\uNNNN`` or ``\\UNNNNNNNN``. Identifiers are never truncated. When the
terminal is too narrow for the table, each field gets its own line and a
long identifier may wrap visually, but it is never cut.

Passcodes. ``--passcode-fd N`` lends one descriptor above 2. ``help`` and
``quit`` work before it is used. The descriptor is read only when a valid
list or group is entered, and that single protected sample ends the
invocation with its exit status. Run the terminal again for another
protected read. There is no echo, prompt or environment fallback.

Exit status: 0 after quit or end of input, or after a successful protected
sample; 130 after an interrupt while idle; otherwise the frozen kli table
for a failed protected sample or a refused start.
"""
import os
import shutil
import sys
import time
import unicodedata

from . import observe

PROG = "python -m keri.cli.terminal"
NAME = "keri.cli.terminal"
PROMPT = "kli> "
PAGE = 20
MAX_LINE = 4096
LIST = "identifiers.list"
GROUP = observe.GROUP
LIST_FIELDS = ("alias", "prefix", "kind")
TRANSIENT = {"busy": "busy", "deadline": "timed out", "interrupted": "interrupted"}
_UNSAFE = {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}


def safe(text):
    """Untrusted text made inert for a terminal: backslash and every
    control, format, bidi, separator or unassigned character escaped."""
    out = []
    for ch in str(text):
        if ch == "\\":
            out.append("\\\\")
        elif unicodedata.category(ch) in _UNSAFE:
            code = ord(ch)
            out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}")
        else:
            out.append(ch)
    return "".join(out)


class View:
    """One client-local view: a target, its generation and samples, and
    the last good value (if any)."""

    def __init__(self, generation, capability, request):
        self.generation = generation
        self.capability = capability
        self.request = request
        self.samples = 0
        self.data = None
        self.good = None                # (sample, local time) of the last good sample
        self.first = request            # a list view's first page, taken again after any gap
        self.stale = False              # a sample failed since the last good one: no cursor is offered
        self.before = None              # the stamp of the previous view's last good sample, still on screen


class Session:
    """The interactive loop over one keystore. Single-threaded: a command
    finishes its one sample before the next line is read."""

    def __init__(self, keystore, manifest, fd):
        self.keystore = keystore
        self.offered = tuple(d.id for d in manifest.descriptors)
        self.fd = fd
        self.generation = 0
        self.view = None
        self.out = sys.stdout.buffer
        self.stdin = sys.stdin.buffer

    # -- output -----------------------------------------------------------

    def write(self, text):
        self.out.write(text.encode("utf-8"))
        self.out.flush()

    @staticmethod
    def width():
        return shutil.get_terminal_size((80, 24)).columns

    def stamp(self, view, sample, at):
        return f"view {view.generation}, sample {sample}, at {at}"

    def header(self, title, view, sample, at):
        line = f"{title}, {self.stamp(view, sample, at)}"
        if len(line) <= self.width():
            return line + "\n"
        return f"{title}\n{self.stamp(view, sample, at)}\n"

    def banner(self):
        where = safe(self.keystore.name) + (f" (base {safe(self.keystore.base)})" if self.keystore.base else "")
        text = f"kli terminal, interface v1, keystore {where}\n" \
               "commands: list, next, group PRE SAID, refresh, help, quit\n"
        if self.fd is not None:
            text += "protected: the passcode is read once, at the first list or group; that sample ends this session\n"
        self.write(text)

    def help(self):
        text = ("commands\n"
                f"  list              the first page of identifiers, {PAGE} rows\n"
                "  next              the following page, when the last page offered one\n"
                "  group PRE SAID    one KERI 2.0 group inception (sn 0): state and reason\n"
                "  refresh           sample the current view again\n"
                "  help              this text\n"
                "  quit              detach (end of input, Ctrl-D, also detaches)\n"
                f"offered by this installation: {', '.join(self.offered)} (interface v1)\n"
                f"each command takes one fresh sample: {int(observe.TIMEOUT_S)} s deadline, no wait for locks\n"
                "busy means a writer holds the keystore: type refresh to try again\n"
                "nothing is retried automatically\n"
                "no answers, approvals, signing or other effects are available\n")
        if self.fd is not None:
            text += "protected: the passcode descriptor is read at the first list or group, " \
                    "and that one sample ends this session\n"
        self.write(text)

    def render_list(self, view, sample, at):
        items = view.data["identifiers"]
        text = self.header(f"identifiers of {safe(self.keystore.name)}", view, sample, at)
        rows = [(str(n), safe(item.get("alias", "")), safe(item["prefix"]), safe(item.get("kind", "")))
                for n, item in enumerate(items, start=1)]
        alias_w = max([len("alias")] + [len(r[1]) for r in rows])
        prefix_w = max([len("prefix")] + [len(r[2]) for r in rows])
        needed = 3 + 2 + alias_w + 2 + prefix_w + 2 + max([len("kind")] + [len(r[3]) for r in rows])
        if needed <= self.width():
            text += f"{'#':>3}  {'alias':<{alias_w}}  {'prefix':<{prefix_w}}  kind\n"
            for n, alias, prefix, kind in rows:
                text += f"{n:>3}  {alias:<{alias_w}}  {prefix:<{prefix_w}}  {kind}\n"
        else:
            for n, alias, prefix, kind in rows:
                text += f"{n:>3}  alias:  {alias}\n     prefix: {prefix}\n     kind:   {kind}\n"
        if not rows:
            text += "no identifiers\n"
        text += "more: type next for the following page\n" if view.data["truncated"] else "end of list\n"
        self.write(text)

    def render_group(self, view, sample, at):
        value = view.data
        self.write(self.header("group observation", view, sample, at)
                   + f"  pre:    {safe(value['pre'])}\n  sn:     {value['sn']}\n  said:   {safe(value['said'])}\n"
                   f"  state:  {safe(value['state'])}\n  reason: {safe(value['reason'])}\n")

    # -- samples ------------------------------------------------------------

    def take(self, view):
        """One sample of view; returns the exit status when it ends the
        invocation (a protected sample), otherwise None."""
        from .services import runtime
        from .services.types import Cancellation
        if self.fd is not None:
            self.write("reading the passcode from the supplied descriptor\n")
        cancel = Cancellation()
        with runtime.sigint_observer(cancel):           # an interrupt cancels this sample only
            outcome = observe.sample(view.capability, view.request, cancel=cancel, fd=self.fd)
        view.samples += 1
        at = time.strftime("%H:%M:%S")
        if outcome.failure is None:
            view.data, view.good, view.stale = observe.thaw(outcome.value), (view.samples, at), False
            (self.render_list if view.capability == LIST else self.render_group)(view, view.samples, at)
            status = 0
        else:
            failure = outcome.failure
            label = TRANSIENT.get(failure.kind, "refused")
            text = f"{label}: {observe.message(failure.code)} [{failure.code}]\n"
            if failure.kind in TRANSIENT and view is self.view:
                view.stale = True               # a gap: discard the cursor; refresh takes page one again
                if view.capability == LIST:
                    view.request = view.first
                if view.good is not None:
                    text += f"stale: {self.stamp(view, *view.good)} is the last good sample; " \
                            "type refresh to sample again\n"
                else:
                    if view.before is not None:
                        text += f"stale: {view.before} is the last good sample on screen\n"
                    text += "no sample of this view has succeeded yet; type refresh to try again\n"
            else:
                self.view = None
                text += "the view was cleared\n"
            self.write(text)
            status = observe.exit_code(failure)
        if self.fd is not None:
            self.write("protected sample complete; start a new terminal for another read\n")
            return status
        return None

    def new_view(self, capability, request):
        if capability not in self.offered:
            self.write(f"this installation does not offer {capability}\n")
            return None
        previous = self.view
        self.generation += 1
        self.view = View(self.generation, capability, request)
        if previous is not None:
            self.view.before = self.stamp(previous, *previous.good) if previous.good else previous.before
        return self.take(self.view)

    # -- commands -----------------------------------------------------------

    def command(self, line):
        """Run one input line; returns an exit status to end, else None."""
        from .services.identifiers import ListRequest
        words = line.split()
        if not words:
            return None
        verb, rest = words[0], words[1:]
        if verb == "quit" and not rest:
            self.write("detached\n")
            return 0
        if verb == "help" and not rest:
            self.help()
            return None
        if verb == "list" and not rest:
            return self.new_view(LIST, ListRequest(keystore=self.keystore, limit=PAGE, fields=LIST_FIELDS))
        if verb == "group":
            if len(rest) != 2:
                self.write("usage: group PRE SAID\n")
                return None
            try:
                request = observe.group_request(self.keystore, rest[0], rest[1])
            except observe.Usage as refused:
                self.write(refused.message + "\n")
                return None
            return self.new_view(GROUP, request)
        if verb == "next" and not rest:
            view = self.view
            if view is not None and view.capability == LIST and view.stale:
                self.write("the listing is stale: type refresh to start again from page one\n")
                return None
            cursor = view.data.get("next_cursor") if view is not None and view.capability == LIST and \
                view.data is not None else None
            if not cursor:
                self.write("no further page: type list to start a listing\n")
                return None
            view.request = ListRequest(keystore=self.keystore, limit=PAGE, fields=LIST_FIELDS, cursor=cursor)
            return self.take(view)
        if verb == "refresh" and not rest:
            if self.view is None:
                self.write("nothing to refresh: type list or group PRE SAID\n")
                return None
            return self.take(self.view)
        if verb in ("quit", "help", "list", "next", "refresh"):
            self.write(f"{verb} takes no arguments\n")
            return None
        self.write(f"unknown command: {safe(verb)}; type help\n")
        return None

    def read(self):
        """One input line, decoded; None at end of input; "" for a line
        that was too long (it is discarded whole)."""
        data = self.stdin.readline(MAX_LINE + 1)
        if not data:
            return None
        if len(data) > MAX_LINE and not data.endswith(b"\n"):
            while True:
                more = self.stdin.readline(MAX_LINE + 1)
                if not more or more.endswith(b"\n"):
                    break
            self.write(f"input line too long (at most {MAX_LINE} bytes); ignored\n")
            return ""
        return data.decode("utf-8", "replace").rstrip("\r\n")

    def run(self):
        self.banner()
        while True:
            self.write(PROMPT)
            line = self.read()
            if line is None:
                self.write("\ndetached\n")
                return 0
            status = self.command(line)
            if status is not None:
                return status


def main(argv=None):
    """Run the terminal; returns the exit status."""
    argv = sys.argv[1:] if argv is None else list(argv)
    try:
        try:
            parser = observe.Parser(prog=PROG, allow_abbrev=False,
                                     usage=f"{PROG} --name NAME [--base BASE] [--passcode-fd N]",
                                     description="A line-oriented terminal over one keystore: list its "
                                                 "identifiers and observe KERI 2.0 group inceptions. Needs a "
                                                 "terminal on standard input and output.",
                                     epilog="Commands: list, next, group PRE SAID, refresh, help, quit. One "
                                            "fresh sample per command; nothing is retried automatically.")
            observe.add_keystore(parser)
            args = observe.parse_known(parser, argv)
            if not (os.isatty(0) and os.isatty(1)):           # refused before any service or store is loaded
                observe.report(NAME, "TERMINAL_REQUIRED", "standard input and output must both be a terminal; "
                                                          "scripts use python -m keri.cli.observe")
                return observe.EXIT_USAGE
            keystore = observe.selector(args)
        except observe.Usage as refused:
            observe.report(NAME, refused.code, refused.message)
            return observe.EXIT_USAGE
        from . import gateway
        manifest = gateway.discover(versions=(gateway.VERSION,))
        if not hasattr(manifest, "descriptors"):
            observe.report(NAME, manifest.code)
            return observe.EXIT_INTERNAL
        return Session(keystore, manifest, args.fd).run()
    except KeyboardInterrupt:
        try:
            sys.stdout.write("\ninterrupted; detaching\n")
            sys.stdout.flush()
        except (OSError, ValueError):
            pass
        return observe.EXIT_INTERRUPTED
    except OSError:
        return observe.EXIT_INTERNAL                       # the terminal went away
    except Exception:                                      # redacted: no traceback, no exception text
        observe.report(NAME, "INTERNAL_ERROR")
        return observe.EXIT_INTERNAL


if __name__ == "__main__":
    sys.exit(main())
