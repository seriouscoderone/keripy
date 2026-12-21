# Repair-first: proposed witness transition and inspection order

**Draft for review, not an approval question.** W-12 is incomplete. The
Supervisor owns the eventual single question after independent review and after
opening the reviewed document in VS Code. No new popup now (board525/528).

You selected **Option 2: repair operational commands first** (board487/488).
Decision B, the based notification repair, stays approved (board428/432).

## Your recorded clarification (board516)

> The escrow is a tool so that Users wait. like in the case of multisig.. lots of coordination external to the system is happening. Humans waiting on Humans is OK. that is purpose of escrow as I understand it. . I am not sure why you are saying `kli-witness demo` is waiting or ``kli witness start` is waiting. unless its just a demo background service like a daemon, which is fine to wait.. the "wait" is not waiting its just "working" ... no waiting means I can run all the kli commands I need to wit

The stored response ends at `wit`. We have not inferred its missing completion.
An active witness is serving; escrow can represent legitimate external
coordination. The concern here is whether another command can run against that
same keystore while a protected service remains active.

## What can proceed separately

The escrow packet approved at `8b297b35` fixes its base selection and closes its
owned registry handle. It still needs a separate implementation item and human
gate. It remains a writable legacy read and can create a missing intended store.
That repair does not enable inspection alongside a running same-keystore service.

## Newly discovered witness transition cost

Witness registry storage currently follows alias without base; mailbox storage
already follows base, but also follows alias. Different keystores can share data.
The proposed repair makes both follow keystore name and base.

Changing paths alone can lose visible credential history or restart mailbox
numbers so receivers miss new messages. The advisor therefore proposes stopping
startup when a changed old path has data. Existing data stays untouched; a
separately approved restoration tool would be needed before those witnesses can
use the repaired build. Populated destinations and mixed ownership need their own
resolution. Direct Python callers are affected too.

Further checks found that sharing an issuer's open registry handle with a witness
can remove pending issuer escrow membership. Opening the same path twice in one
process fails instead. The proposed shared namespace needs a compatibility
decision; a dedicated witness namespace avoids that default overlap but moves
every witness registry. Neither design is frozen or approved.

The pending event and anchor remain stored: this is a silent stall, not proven
data loss. The advisor reproduced acceptance after resubmission through issuer
checks; no recovery command is delivered by this repair proposal.

The proposed restoration copies, verifies and archives the old folder by rename.
That needs approval and coordinated cutover for every owner of a shared source.
Retiring it for the first owner alone could leave another witness starting empty.
Existing openers also need a fixed-path correction: checking after opening is too
late to prevent fallback effects.

**You have not approved this startup refusal or a copy tool.** It is an additional
operational interruption, so we cannot claim the result holds only two demos.
The concrete namespace/transition choice and required restoration/opening work must be settled
before this page becomes ready for approval. W-6/W-10 remain held.

## Inspection order for the later decision

| Path | Scope before W-6 activation | Same-keystore inspection while a witness/watch runs |
| --- | --- | --- |
| **2A: routing/transition first** | Obtain separate approval for the proposed operational routing and data transition, then implement them. Readonly inspection follows later. | Existing lifetime leases may still make legacy list/status/escrow inspection wait, then return busy. |
| **2B: include readonly inspection** | In addition to separately approved routing/transition repairs, design, review, approve and implement genuine readonly `escrow list`, `list` and `status` before activation. | These specified readers can run without the service's exclusive writer lease; exact cross-store consistency limits must be defined. |

Both retain writer serialization. These choices do not approve concurrent
mutations on one keystore. The existing lifetime-lease policy was approved
earlier; this page discloses its effect, without asking to approve that baseline
again. Different independent keystores can proceed under their complete claims.

**2C**, leases around mutation sections only, is separate unapproved research.
The advisor recommends **not adopting it now**: a long-running process can keep
old state and sign a conflicting event even when each action takes a lock. It is
**not a selectable answer to the routing question**. It needs complete state
refresh, safe cleanup and its own reviewed ADR-005 amendment and human decision.

A witness in a separate keystore avoids the controller's primary lease after
shared-path repairs. That does not authorize moving an existing witness or make
its data transition safe. Ending a pending operation and resuming from fresh
state is another design direction, not an implemented multisig feature here.
Neither direction adds an unlimited service mode or changes the approved timeout.

The technical draft is [ADR-009](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-009-operational-routing-repairs.md).
There is no source change, migration, implementation approval or release in this
draft. The Supervisor will present one concrete reviewed question when ready.
