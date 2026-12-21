# -*- encoding: utf-8 -*-
"""
keri.kli.commands module

``kli multisig update`` (W-45 / P3-T2-multisig S1, Option B): a legacy
leaf with in-place safety fixes; no sidecar, no typed operation.

* --sn is a non-negative decimal sequence number and --said an event SAID,
  both checked before any store opens (2). The legacy comparison ignored
  --sn (a string compared with an int) and refused only when the SAID also
  differed; now the witness must report exactly the requested sn AND SAID.
* Readonly checks under the lease kli already holds, before any writable
  open: the alias (3), a group identifier (2), its accepted key state (5)
  and a usable URL for --witness (5).
* Only this witness's key-state pointer knas[(group, witness)] is removed
  before the query; the key-state record it pointed at is shared by every
  witness and watcher reporting the same event (advisor W-45/C1, F-47) and
  is kept. The legacy command removed it and dangled the others.
* No accepted key-state reply within the legacy 10 s window (or the
  invocation budget) is OPERATION_TIMEOUT (7): a reply keripy rejected
  looks the same as silence. A witness reporting a later sn is
  WITNESS_AHEAD (5); a different state is WITNESS_STATE_MISMATCH (5).
  The legacy command printed and exited 0 for both.
* The KEL is then queried from that witness only (legacy picked a random
  endpoint) and accepted when the local KEL holds the requested SAID at
  the requested sn (a KEL that has moved past sn still passes; legacy
  waited for the head and could wait for ever). A different event at sn is
  KEL_CONFLICT (5). Every wait is bounded by the invocation budget.
* Unrelated effects stay: the mailbox and witness clients poll every local
  identifier and process escrows (advisor W-45/C4).

This module also holds the readonly group check and the budget helpers the
S1 multisig leaves share.
"""
import argparse
import time

from hio.base import doing
from hio.help import decking, ogler

from ...common import Parsery, setupHby, printIdentifier

from ....app import (GroupHab, WitnessInquisitor,
                     MailboxDirector, HaberyDoer, messenger)

logger = ogler.getLogger()

parser = argparse.ArgumentParser(description='Request KEL for local multisig AID from witness',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: update(args))
parser.add_argument('--alias', '-a', help='human readable alias for the new identifier prefix', required=True)
parser.add_argument('--witness', '-w', help='QB64 identifier of witness to query', default="", required=True)

parser.add_argument('--aeid', help='qualified base64 of non-transferable identifier prefix for  authentication '
                                   'and encryption of secrets in keystore', default=None)

parser.add_argument('--sn', help="Serial number of the event expected on witness (decimal)", default=0,
                    required=True)
parser.add_argument('--said', help="Said of the event expected on witness", default=None, required=True)

KSN_WINDOW = 10.0          # the legacy wait for a key-state reply, seconds
MARGIN = 0.25              # seconds before the invocation deadline a wait reports its own timeout
URL_SCHEMES = ("http", "https", "tcp")


def update(args):
    sn = parse_sn(args.sn)
    said = parse_said(args.said, "--said")
    wit = parse_prefix(args.witness, "--witness")
    group_precheck(name=args.name, base=args.base, alias=args.alias, witness=wit)
    qryDoer = UpdateDoer(name=args.name, alias=args.alias, base=args.base, bran=args.bran, wit=wit, sn=sn,
                         said=said)
    return [qryDoer]


# ---------------------------------------------------------------------------
# typed errors and checks shared by the S1 multisig leaves

def error(code, category, message, suggestion, *, argument=None, resource_type=None):
    from ...common import errors
    return errors.KliError(code, getattr(errors.Category, category), message, argument=argument,
                           resource_type=resource_type, suggested_action=suggestion)


def alias_not_found():
    return error("ALIAS_NOT_FOUND", "NOT_FOUND", "no local identifier has that alias; nothing was changed",
                 "run kli list to see the local aliases", argument="--alias", resource_type="alias")


def not_a_group():
    return error("NOT_A_GROUP", "USAGE", "the alias is not a local group multisig identifier; nothing was changed",
                 "use the alias of a group created or joined with kli multisig", argument="--alias",
                 resource_type="alias")


def conflict(code, message, suggestion, *, argument=None):
    return error(code, "CONFLICT", message, suggestion, argument=argument, resource_type="state")


def parse_sn(value):
    text = str(value)
    if not text.isascii() or not text.isdigit():
        from ...common import errors
        raise errors.usage_error("INVALID_ARGUMENT", argument="--sn",
                                 message="--sn must be a non-negative decimal sequence number",
                                 resource_type=None)
    return int(text)


def parse_said(value, argument):
    from ...common import errors
    from ....core import Diger
    try:
        return Diger(qb64=value).qb64
    except Exception:  # noqa: BLE001 - every malformed value is the same public fact
        raise errors.usage_error("INVALID_ARGUMENT", argument=argument,
                                 message=f"{argument} must be a qualified event SAID",
                                 resource_type=None) from None


def parse_prefix(value, argument):
    from ...common import errors
    from ....core import Prefixer
    try:
        return Prefixer(qb64=value).qb64
    except Exception:  # noqa: BLE001
        raise errors.usage_error("INVALID_ARGUMENT", argument=argument,
                                 message=f"{argument} must be a qualified identifier prefix",
                                 resource_type=None) from None


def usable_urls(db, eid):
    """The endpoint URLs the legacy messengers can use for ``eid`` (exact
    eid; Hab.fetchUrls with an empty scheme)."""
    return {keys[1]: loc.url for keys, loc in db.locs.getTopItemIter(keys=(eid, ""))
            if loc.url and keys[1] in URL_SCHEMES}


def group_precheck(*, name, base, alias, witness=None, check=None):
    """Readonly checks before any writable store opens, under the lease kli
    already holds: the keystore, the alias, a local group record, its
    accepted key state and, for ``witness``, a usable URL. ``check(db, pre,
    kever)`` adds leaf-specific readonly checks. Returns the group prefix."""
    from ...services import identifiers
    from ...common import errors
    from ...services.storage import CloseFailed, ReadSession, StoreMissing, StoreUnsupported
    from ....db.basing import Baser
    session = ReadSession()
    try:
        try:
            db = session.open(Baser, name=name, base=base or "")
        except (StoreMissing, StoreUnsupported):
            raise error("KEYSTORE_NOT_FOUND", "NOT_FOUND", "the keystore does not exist",
                        "run kli init first or check --name/--base", resource_type="keystore") from None
        try:
            habord = identifiers.select_habitat(db, alias)
            kind = identifiers.record_kind(habord)
            kever = identifiers.current_kever(db, habord.hid) if kind == "group" else None
        except identifiers.IdentifierRefusal as refusal:
            if refusal.code == "ALIAS_NOT_FOUND":
                raise alias_not_found() from None
            raise error(refusal.code, errors.KIND_TO_CATEGORY[refusal.kind].name,
                        "the stored identifier state is inconsistent; nothing was changed",
                        "inspect the keystore with the previous kli", resource_type="state") from None
        if kind == "external":
            raise alias_not_found()
        if kind != "group":
            raise not_a_group()
        if kever is None:
            raise conflict("GROUP_NOT_ACCEPTED", "the group has no accepted key state yet; nothing was changed",
                           "complete the group inception first (kli multisig continue)", argument="--alias")
        if witness is not None and not usable_urls(db, witness):
            raise conflict("NO_ENDPOINT", "no usable endpoint URL is known for that witness; nothing was changed",
                           "resolve the witness OOBI first", argument="--witness")
        if check is not None:
            check(db, habord.hid, kever)
        pre = habord.hid
    except BaseException:
        try:
            session.close()
        except CloseFailed:   # the primary failure wins
            logger.error("a readonly store did not close after a failed check")
        raise
    try:
        session.close()
    except CloseFailed:
        raise error("READONLY_CLOSE_FAILED", "INTERNAL",
                    "the keystore did not close cleanly after checking; nothing was changed",
                    "inspect the keystore before retrying", resource_type="keystore") from None
    return pre


def writable_group(hby, alias):
    """The rechecked group habitat under the lease, after the writable open."""
    hab = hby.habByName(alias)
    if hab is None:
        raise alias_not_found()
    if not isinstance(hab, GroupHab):
        raise not_a_group()
    return hab


def close_quietly(hby):
    try:
        hby.close()
    except Exception:  # noqa: BLE001 - the primary failure wins
        logger.error("the keystore did not close after a failed setup")


class Waiter:
    """Bounds legacy waits by the invocation budget (deadline and
    cancellation) and, when given, a local window in seconds."""

    def __init__(self, window=None):
        from ...common import existing
        self.budget = existing.get_invocation_budget()
        self.end = None if window is None else time.monotonic() + window

    def expired(self):
        if self.budget is not None:
            if self.budget.cancel.requested:
                from ...common import errors
                raise errors.interrupted_error()
            if self.budget.remaining() <= MARGIN:   # report before the runner's own deadline does
                return True
        return self.end is not None and time.monotonic() >= self.end


def timed_out(message, suggestion):
    from ...common import errors
    err = errors.timeout_error()
    return error(err.code, err.category.name, message, suggestion, resource_type="state")


class UpdateDoer(doing.DoDoer):

    def __init__(self, name, alias, base, bran, wit, sn, said, **kwa):
        self.hby = setupHby(name=name, base=base, bran=bran)
        try:
            doers = []
            self.hbyDoer = HaberyDoer(habery=self.hby)  # setup doer
            self.hab = writable_group(self.hby, alias)

            self.wit = wit
            self.sn = sn
            self.said = said
            self.cues = decking.Deck()

            self.mbd = MailboxDirector(hby=self.hby, topics=["/replay", "/receipt", "/reply"])
            self.witq = WitnessInquisitor(hby=self.hby)
            doers.extend([self.hbyDoer, self.mbd, self.witq])

            self.toRemove = list(doers)
            doers.extend([doing.doify(self.updateDo)])
            super(UpdateDoer, self).__init__(doers=doers, **kwa)
        except BaseException:
            close_quietly(self.hby)
            raise

    def updateDo(self, tymth, tock=0.0, **opts):
        """
        Returns:
            doifiable Doist compatible generator method
        Usage:
            add result of doify on this method to doers list
        """
        # enter context
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        pre = self.hab.pre
        keys = (pre, self.wit)
        if not usable_urls(self.hab.db, self.wit):   # rechecked under the lease
            raise conflict("NO_ENDPOINT", "no usable endpoint URL is known for that witness; nothing was changed",
                           "resolve the witness OOBI first", argument="--witness")

        print(f"Querying witness {self.wit}")
        # Only this witness's pointer: the key-state record is shared (F-47).
        self.hab.db.knas.rem(keys)

        witer = messenger(self.hab, self.wit)
        self.extend([witer])

        msg = self.hab.query(pre=pre, src=self.wit, route="ksn")
        witer.msgs.append(bytearray(msg))

        wait = Waiter(KSN_WINDOW)
        while not witer.idle:
            if wait.expired():
                raise self._no_reply()
            yield self.tock

        self.remove([witer])

        while (saider := self.hab.db.knas.get(keys)) is None or \
                (witstate := self.hab.db.ksns.get((saider.qb64,))) is None:
            if wait.expired():
                raise self._no_reply()
            yield self.tock

        print("")

        wsn = int(witstate.s, 16)
        if wsn > self.sn:
            raise conflict("WITNESS_AHEAD", f"the witness reports sn {wsn}, later than the requested sn {self.sn}; "
                           "the local KEL was not updated",
                           "check the requested --sn and --said against the group's latest event")
        if wsn != self.sn or witstate.d != self.said:
            raise conflict("WITNESS_STATE_MISMATCH", "the witness state does not match the requested sn and SAID; "
                           "the local KEL was not updated", "check --sn and --said, or query another witness")

        print("Witness at requested state, updating now...")
        self.witq.query(src=pre, pre=pre, r="logs", wits=[self.wit])

        wait = Waiter()
        while True:
            yield self.tock
            found = self.hab.db.kels.getLast(keys=pre, on=self.sn)
            if found == self.said:
                break
            if found is not None:
                raise conflict("KEL_CONFLICT", f"the local KEL holds a different event at sn {self.sn}",
                               "inspect the group's KEL with kli status")
            if wait.expired():
                raise timed_out("the requested event was not accepted into the local KEL within the time budget; "
                                "a key-state pointer was removed and replies may still arrive",
                                "rerun with a longer --timeout, or run kli multisig continue")

        print("")
        printIdentifier(self.hby, pre)

        self.remove(self.toRemove)

        return

    def _no_reply(self):
        return timed_out(f"no accepted key-state reply from the witness within the time allowed; a reply this keystore "
                         f"rejected looks the same. Its key-state pointer for the group was removed",
                         "check the witness and its OOBI, then rerun")
