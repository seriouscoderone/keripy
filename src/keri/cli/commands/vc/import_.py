# -*- encoding: utf-8 -*-
"""
keri.kli.commands.vc.import_ module

``kli vc import_`` stays a legacy leaf (W-52 / P3-T2-credentials S3, Path 1:
no sidecar, human output only). In-place safety fixes:

* The file is read once, before any store opens, and those frozen bytes are
  what is parsed. A missing or unreadable file is a typed error; the legacy
  command crashed with a traceback after opening the keystore.
* With --said, the stream is first enumerated with no effect (a Parser with
  no processors). A SAID that is not a credential in the stream is refused
  before any store opens; the legacy command applied the stream and then
  waited for ever.
* Success with --said means the credential is saved (the Verifier accepted
  it) and its registry (TEL) state is recorded. The legacy command waited
  on the ``creds`` table, which the Verifier also writes for a credential it
  only escrows, so it printed "Credential successfully imported." for
  pending, unverified material.
* Escrow passes are bounded. Without --said there is one pass, as before.
  With --said there are at most (messages in the stream + 2) passes, all
  within the invocation budget, and they stop early when the credential is
  accepted or a pass changes no escrow entry and nothing about the
  credential. A credential that is still pending, or was not accepted, is
  IMPORT_INCOMPLETE (5) with what it waits for; the budget running out is a
  timeout (7) and cancellation is interrupted (130).
* The Verifier is built after the keystore is set up (``setupHby`` returns
  it set up) and is checked to be set up, so a credential is never dropped
  silently for want of a schema resolver.
* Each store is registered as it opens (the Habery, then the Reger) and all
  are closed, newest first, on every path: a constructor failure, a runtime
  failure or success. The legacy command never closed the Reger.

Unchanged: the import needs no confirmation, the stream is applied as the
library parses it (a malformed tail is dropped and the valid messages
before it are kept), and a keystore with no registry store gets one, as
before. Every escrow pass is global: it reprocesses every pending event in
the keystore, and may remove stale entries that have nothing to do with the
file. The command says so on stderr before the first pass. Re-importing a
stream can also mark the issuer's inception event as locally sourced
(F-46, tracked separately; it is in the library, not here).
"""
import argparse
import hashlib
import importlib
import sys

from hio.help import ogler
from hio.base import doing

from ...common import setupHby

from ....core import Parser
from ....vdr import Tevery, Verifier, Regery


logger = ogler.getLogger()

DISCLOSURE = ("note: importing also processes every pending (escrowed) event in this keystore, not only those in "
              "the file; stale pending entries may be removed")

parser = argparse.ArgumentParser(description='Import an ACDC credential in CESR stream format',
                                 epilog="The import runs the keystore's escrow processing, which covers every "
                                        "pending event in the keystore and can remove stale pending entries that "
                                        "are unrelated to the file. With --said it succeeds only when that "
                                        "credential is accepted and its registry state is recorded.")
parser.set_defaults(handler=lambda args: imprt(args),
                    transferable=True)
parser.add_argument('--name', '-n', help='keystore name and file location of KERI keystore', required=True)
parser.add_argument('--base', '-b', help='additional optional prefix to file location of KERI keystore',
                    required=False, default="")
parser.add_argument('--passcode', '-p', help='21 character encryption passcode for keystore (is not saved)',
                    dest="bran", default=None)  # passcode => bran
parser.add_argument("--file", help="File of streamed CESR credential to import", required=True)
parser.add_argument("--said", "-s", help="SAID of the credential to expect.", required=False, default=None)

MARGIN = 0.25    # seconds before the invocation deadline a wait reports its own timeout

# Every escrow the three processors reprocess (Kevery, Tevery, Verifier).
BASER_ESCROWS = ("ooes", "uwes", "ures", "vres", "pdes", "pwes", "pses", "ldes", "qnfs", "udes")
REGER_ESCROWS = ("taes", "oots", "twes", "txnsb", "mre", "mse", "mce")
PENDING = (("mre", "it is waiting for its registry state (the registry, its issuance event or the issuer's "
                   "anchoring event is missing here)"),
           ("mse", "it is waiting for its schema, which this keystore does not hold"),
           ("mce", "it is waiting for a credential it chains to (an edge)"))


def _create():
    return importlib.import_module("keri.cli.commands.vc.create")


def imprt(args):
    """ Command line credential import handler """
    data = read_input(args.file)
    msgs = None
    if args.said is not None:
        msgs = enumerate_stream(data, args.said)
    ed = ImportDoer(name=args.name,
                    base=args.base,
                    bran=args.bran,
                    file=args.file,
                    said=args.said,
                    data=data,
                    msgs=msgs)
    return [ed]


def read_input(path):
    """The file's bytes, read once before any store opens."""
    from ...common import errors
    try:
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        raise errors.KliError("INPUT_FILE_NOT_FOUND", errors.Category.NOT_FOUND, "the input file does not exist",
                              argument="--file", resource_type="file",
                              suggested_action="check the path given to --file") from None
    except OSError:
        raise errors.usage_error("INVALID_ARGUMENT", argument="--file", resource_type="file",
                                 message="the input file could not be read") from None


def stream_messages(data):
    """What the processing parse would extract from ``data``, with no effect:
    a Parser with no processors writes nothing. When the whole stream does
    not parse, the messages before the first extraction error (all the
    processing parse would apply before dropping the rest)."""
    found = Parser().parse(ims=bytes(data), processive=False)
    if found is not None:
        return list(found)
    ims, strict, out = bytearray(data), Parser(), []
    while ims:
        try:
            out.append(strict.parseOneBare(ims=ims, processive=False))
        except Exception:  # noqa: BLE001 - the extractable prefix is all that is wanted
            break
    return out


def enumerate_stream(data, said):
    """The number of messages in the stream, after checking that ``said``
    names a credential in it."""
    msgs = stream_messages(data)
    saids = {dom.serder.said for dom in msgs if getattr(dom.serder, "proto", None) == "ACDC"}
    if said not in saids:
        raise _create()._error("CREDENTIAL_NOT_IN_STREAM", "NOT_FOUND",
                               "the input file holds no credential with that SAID; nothing was changed",
                               "check --said against the credentials in the file", argument="--said",
                               resource_type="credential")
    return len(msgs)


def tel_state(reger, said):
    """The ilk of the credential's latest TEL event here (iss, rev, bis or
    brv), or None when no TEL event for it is recorded."""
    from ....core import SerderKERI
    from ....db.dbing import dgKey
    digs = [dig for _, _, dig in reger.tels.getAllItemIter(keys=said.encode("utf-8"))]
    if not digs:
        return None
    raw = reger.tvts.get(keys=dgKey(said, digs[-1].encode("utf-8")))
    if raw is None:
        return None
    return SerderKERI(raw=raw.encode("utf-8")).ilk


def markers(reger, said):
    """What this keystore records about the credential: saved (accepted),
    the escrows holding it, and its TEL state. ``creds`` is not consulted:
    the Verifier writes it for escrowed credentials too."""
    return (reger.saved.get(keys=(said,)) is not None,
            tuple(name for name, _ in PENDING if getattr(reger, name).get(keys=(said,)) is not None),
            tel_state(reger, said))


def _tables(store, names):
    for name in names:
        sub = getattr(store, name)
        if hasattr(sub, "sdb"):
            yield name, sub
        else:                               # a Broker: every table it keeps
            for part in sorted(vars(sub)):
                inner = getattr(sub, part)
                if hasattr(inner, "sdb"):
                    yield f"{name}.{part}", inner


def fingerprint(hby, reger, said):
    """A digest of every escrow key the passes touch plus the credential's
    markers: equal before and after a pass means the pass changed nothing
    observable here."""
    h = hashlib.blake2b(digest_size=32)
    for store, names in ((hby.db, BASER_ESCROWS), (reger, REGER_ESCROWS)):
        for name, sub in _tables(store, names):
            h.update(name.encode("utf-8") + b"\x00")
            for key, _ in sub.db.getTopItemIter(db=sub.sdb):
                key = bytes(key)
                h.update(len(key).to_bytes(4, "big") + key)
    h.update(repr(markers(reger, said)).encode("utf-8"))
    return h.digest()


def incomplete(state):
    """IMPORT_INCOMPLETE (5) for a credential that is not accepted, saying
    what it waits for. Never "rejected": keripy records no rejection."""
    saved, pending, tel = state
    if saved:
        reason = "it is saved but no registry state is recorded for it"
    elif pending:
        reason = "; ".join(text for name, text in PENDING if name in pending)
    else:
        reason = "it was not accepted and nothing is pending for it (the stream may be incomplete or invalid)"
    return _create()._error("IMPORT_INCOMPLETE", "CONFLICT", f"the credential was not imported: {reason}",
                            "import what it waits for (for example the schema with kli vc schema import_, or an "
                            "export with --tels --kels --chains), then import the file again", argument="--said",
                            resource_type="credential")


class Budget:
    """The invocation budget's deadline and cancellation, checked between
    passes."""

    def __init__(self):
        from ...common import existing
        self.budget = existing.get_invocation_budget()

    def expired(self):
        if self.budget is None:
            return False
        if self.budget.cancel.requested:
            from ...common import errors
            raise errors.interrupted_error()
        return self.budget.remaining() <= MARGIN


def timed_out(state):
    from ...common import errors
    err = errors.timeout_error()
    return _create()._error(err.code, err.category.name,
                            "the credential was not imported before the deadline: " + incomplete(state).message,
                            "rerun with a longer --timeout, or import what it waits for first",
                            resource_type="credential")


class ImportDoer(doing.DoDoer):

    def __init__(self, name, base, bran, file, said=None, data=None, msgs=None):
        self.file = file
        self.said = said
        self.data = read_input(file) if data is None else bytes(data)
        if said is not None and msgs is None:        # a direct caller: the same checks as the handler
            msgs = enumerate_stream(self.data, said)
        self.msgs = msgs
        create = _create()
        self.owned = []                              # each store as it opens (D-VC-CREATE-HANDLE)
        try:
            self.hby = setupHby(name=name, base=base, bran=bran)
            self.owned.append(self.hby)
            self.rgy = Regery(hby=self.hby, name=name, base=base,
                              reger=create.owned_reger(self.owned, self.hby, name, base))
            self.tvy = Tevery(db=self.hby.db, reger=self.rgy.reger)
            self.vry = Verifier(hby=self.hby, reger=self.rgy.reger)   # after setup (F-45)
            if not self.vry.inited:
                from ...common import errors
                raise errors.KliError("INTERNAL_ERROR", errors.Category.INTERNAL,
                                      "the credential verifier could not be set up; nothing was imported")
            super(ImportDoer, self).__init__(doers=[doing.doify(self.importDo)])
        except BaseException:
            create.close_owned(self.owned)
            raise

    def exit(self, deeds=None):
        try:
            super(ImportDoer, self).exit(deeds=deeds)
        finally:
            _create().close_owned(self.owned)

    def escrows(self):
        self.tvy.processEscrows()
        self.vry.processEscrows()
        self.hby.kvy.processEscrows()

    def importDo(self, tymth, tock=0.0, **kwa):
        """ Import the frozen stream, run bounded escrow passes, and check
        the --said goal.

        Parameters:
            tymth (function): injected function wrapper closure returned by .tymen() of
                Tymist instance. Calling tymth() returns associated Tymist .tyme.
            tock (float): injected initial tock value

        Returns:
            doifiable Doist compatible generator method

        """
        # enter context
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        try:
            reger = self.rgy.reger
            before = markers(reger, self.said) if self.said else None
            print(DISCLOSURE, file=sys.stderr)
            Parser(kvy=self.hby.kvy, tvy=self.tvy, vry=self.vry, local=False).parse(ims=self.data)
            self.escrows()

            if self.said:
                budget = Budget()
                cap = (self.msgs or 0) + 2
                passes = 1
                last = fingerprint(self.hby, reger, self.said)
                while not accepted(markers(reger, self.said)) and passes < cap:
                    if budget.expired():
                        raise timed_out(markers(reger, self.said))
                    yield self.tock
                    self.escrows()
                    passes += 1
                    now = fingerprint(self.hby, reger, self.said)
                    if now == last:                      # nothing observable changed
                        break
                    last = now

                state = markers(reger, self.said)
                if not accepted(state):
                    raise incomplete(state)
                print("Credential successfully imported.")
                if before[0]:
                    print(f"note: credential {self.said} was already accepted in this keystore before this import",
                          file=sys.stderr)
                if state[2] in ("rev", "brv"):
                    print(f"note: credential {self.said} is revoked in its registry", file=sys.stderr)
        finally:
            _create().close_owned(self.owned)
        return True


def accepted(state):
    """Saved (accepted by the Verifier) and a TEL state recorded for it."""
    saved, _, tel = state
    return saved and tel is not None
