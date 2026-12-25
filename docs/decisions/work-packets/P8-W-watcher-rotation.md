# W-126 · P8-W watcher subject rotation

Wave 0 engineering proposal · 2026-12-25 · architect · [Sign-off](W-126/SIGN-OFF.md)

Parent 8b64819aa120984f0c39546f76b7fb7ab98db5a2.
[ADR-014](../ADR-014-hosted-layers-and-provisioning.md):326–373 W=A
(#5539), [W-100](P7-W1-watcher.md) E/V/Q and limits,
W-122-phase8-hosted-provisioning-audit.md Q3 and #5517, #5520,
#5524, #5526. Source coordinates under weboftrust/keripy src/keri
at 2699ea91fcd18b8e996b34bab6236eb72b697d65 unless marked tests.
Python 3.14, HIO, Baser LMDB. **G-2 stays open** until an independent
review of executable vectors and actual acceptance, escrow and storage
traces. Shipping the forward path also requires the policy, acquisition
and integration gates below. Keep the W1 pause at app/watchevidence.py:684
for all other installations.

## Policy and authority

W observes O. C remains the single pinned nontransferable controller.
Keep W nontransferable, original grant, signed add/cut, direct query,
replay floors, watcher reply and client adjudication unchanged. No
transferable C, delegated inception or rotation, group, multisig,
resolution, new route, command, daemon or CLI schema. W never signs for
O or sends receipts. Observation never authorizes validator fork choice.

Offer an explicit stopped, offline library operation
`prepareRotation(*, db, priorBinding, subjects, budget)` under the
existing exclusive watcher lease and full P8-P custody fence. No startup
migration. Only after a separately approved offline caller owns the
fence may it invoke this operation. No unattended conversion. Require
original w1. binding v=1, all subscriptions cut or never enabled,
no active clients or pending work. Stage exact v=2 binding with unchanged
app/watchserving.py:83–107,213–274 fields, fresh random lowercase hex32
epoch and unchanged identity, grant and subject list. Each subject keeps
inception witnesses in original order and adds one required field
`extra`, sorted by aid, containing zero or more {aid,port} pins.
Require 1–4 total distinct pins per O including inception, same identity
separation, per-subject distinct ports and accepted nontransferable keys
and exact signed HTTP locations as for inception (:409–449). Only use
http://127.0.0.1:PORT/ from independently accepted offline evidence.
The inception OOBI remains a label even if that witness is later cut.
Never discard historical verification keys when a witness leaves.

Revalidate the signed grant, root and service, every stored enrollment,
clock and query floor, inception, retained candidate, signature, receipt,
source membership and accepted KEL/FEL linkage from zero under the new
rules before activation. Reject this conversion on pending, quarantine,
conflict, gap, unsupported history, unknown row, missing evidence,
noncanonical encoding or quota failure. Keep the old binding and all
evidence intact on refusal. Never reinterpret or clear old latches.
Compare exact binding and scanned rows again under exclusive custody,
replace binding only in one Baser transaction, sync and revalidate on
reopen before releasing the fence. Preserve old cuts and monotonic
floors. Crash or uncertain commit keeps service blocked. Require fresh
signed add and full round. No online pin edits or downgrade. Existing
v1 decoder and behavior stay exact. Older readers must refuse v2.

Use generation G=(exact binding bytes including epoch, active add SAID).
The second component remains service.active(oid), never replace it
with epoch. Carry G through round, candidate, pending, in-memory result
and queued response. Compare both components inside each write using
commitEvidence (:1206–1232), before live processing, after settlement
and before every output fragment (:800–803,895–918). No yield between
a live event's final guard, processEvent and postcheck. A cut cancels
fetch, discards uncommitted work and unsent replies, invalidates freshness
and preserves accepted, held and conflicting evidence. Re-add cannot
clear a hold. Loss of binding integrity faults the service.

## Verification seam

Replace the fixed inception tuple for v2 only. A branch snapshot is a
detached immutable value holding O, sn, SAID, lastEst (s,d), ordered
current keys, kt, ordered next digests, nt, ordered witnesses and bt.
One candidate is exact raw bytes, verified indexed signatures, receipts
and source AIDs. Implement pure transition checks and a private scratch
replay in app/watchrotation.py. Input is pinned inception plus exact
predecessor chain, never a supplied key state. Return a verified snapshot
and evidence or a typed invalid, incomplete, unsupported or unresolved
outcome. No calls into cli. No live write from verification.

1. Use W1 bounded frame decoding (app/watchevidence.py:99–109,657–710).
   Require exact V2 JSON SerderKERI, SAID, O, canonical sequence and
   predecessor digest, one controller Siger and at most four Wigers.
   Only those groups and optional one FirstSeen couple. Ignore remote
   FirstSeen for ordering. Reject truncation, unrelated traffic, extra
   groups, duplicate indices and trailing bytes. Pin exact ordinary
   transferable icp, one key, kt=1, one next digest, nt=1, no traits
   or delegation and positive witnessed inception. No skip past an
   unsupported event. ixn inherits predecessor keys and witnesses.
2. For forward rot use core/eventing.py:718–863,2434–2555,2639–2715,
   2888–2905,2977–3020. Check one new current key and threshold one,
   one usable next commitment and threshold one before logging.
   Reject exhausted prior commitments. A terminal empty next set is
   outside this trial. Verify Siger on raw rot using new key at index.
   Require distinct valid current indices satisfying new tholder.
   For each verified signer require present in-range ondex into the
   predecessor's ndigers. Recompute Diger over that verfer.qb64b with
   the indicated prior digest code. Collect distinct matching ondices
   and require prior ntholder.satisfy. In scope both indices resolve
   to zero. No implicit ondex for current-only signatures. Key list
   equality or a signature by the previous current key is insufficient.
3. br and ba are ordered lists relative to prior B (core/serdering.py:
   2586–2605). Require unique cuts contained in B, unique additions
   absent from B and disjoint lists. Compute B' by deleting cuts without
   reordering survivors, then appending ba in wire order. Require
   1 ≤ bt' ≤ len(B') ≤ 4, all pinned. Empty B' with bt'=0 can be
   protocol-valid but is unobservable here. Verify the rotation itself
   and following interactions under B',bt'. Earlier events keep their
   own B,bt. Verify each receipt over exact raw bytes by indexed
   nontransferable witness. Count distinct indices once per event digest
   across sources. Reject invalid extras even if threshold met. Preserve
   independently valid signed evidence before rejecting a bad suffix.
4. Replay from inception through predecessor then candidate on private
   disposable Baser with non-lax remote Kevery, local=False, direct=False,
   no local prefixes, independent cue deck, no dispatcher or escrow
   processing. Compare accepted Kever including last establishment,
   keys, next commitments, cuts, adds, witnesses and threshold against
   expected snapshot. Require accepted KEL, FEL, signatures and receipt
   rows, no unresolved escrow for the candidate. Close scratch stores
   on every exit. No copy of a live environment, signer, network or
   transaction across yields. Meter replay like acquisition. Divergence
   from library behavior blocks promotion.

## Acquisition across a transition

Preserve app/watchevidence.py:167–274,522–656 and W-100 limits across
the **whole** round, including discovery, replay, competing branches and
settlement. Freeze G and build an ordered work queue from verified
inception through accepted segments, first occurrence of each witness.
An explicitly enrolled extra pin may supply discovery when the old
segment ends. Query remaining enrolled pins once in binding order if
needed for discovery. Newly controller-verified transitions can append
only already pinned AIDs, ordered survivors then additions, deduplicated
against queued and attempted AIDs. Never follow a URL from an event.
For multiple transitions take the stable union over all historical sets.
No second fetch of an already used source. Missing pin, budget or
unverified transition blocks advancement. No direct contact with O.

Use one nonblocking GET /query?typ=kel&pre=O per source, no sn, TEL,
DNS, redirect, proxy or retry. app/indirecting.py:1672–1740 can skip
failed clones. Require bounded 200 application/cesr, single exact
Content-Length and identity encoding. Empty, partial or ambiguous
responses cannot establish agreement. Parse bounded contiguous segments.
A new witness may start at its joining rot only with a verified predecessor
from the agreed prefix. A removed witness may stop at the preceding
event. Buffer detached suffixes until anchored. Never fill a gap from
another source inside a required segment. Compare all authenticated
competing candidates including outside a source's voting segment.

For each maximal constant membership/threshold interval, **every**
applicable witness must return the same event bytes at every required
height. Require identical final tip from all final members. In addition
to digest continuity require at least one independently verified bridge
covering both predecessor and rotation from the same pinned source.
A surviving witness covering both suffices. Complete replacement without
a cross-boundary transcript blocks the round. An added member's prefix or removed
member's suffix may supply overlap but cannot replace a required vote.
If a source leaves and rejoins require a continuous verified response
covering both memberships. Source agreement never adds receipt weight.
Short, missing or conflicting required coverage fails the round. If a
new segment is disclosed late, adjudicate against already fetched bodies
or fail, never reset budgets or silently accept a shorter tip.

| Resource | Inclusive W-100 cap |
| --- | --- |
| Scheduling | 8 subjects queued, 2 rounds and 2 clients globally, 1 client/O, 1 attempt/witness, 8 s/client, 60 s/round from scheduling. Back off 30 s on failure, renew 60 s after completion, maximum successful age 90 s. |
| History | 64 heights including inception per O, 8 KiB/frame, 512 KiB/source, 8 KiB response head, 8 KiB read/client/tick. 2 MiB/O and 4 MiB globally for queued data. Meter before allocation. |
| CPU | 1 event/tick globally including scratch work, 1 controller and 4 witness signatures/event, 1 reply signature/tick. Yield fairly. No quadratic replay loop inside a tick. |
| Storage | w1. ≤16 MiB logical, ≤1100 rows, binding ≤16 KiB, other rows ≤64 KiB, 256 KiB reserve for cuts and safety latches. No eviction or resize. Keep W-100 HTTP, service and deadline limits unchanged. |

## G-2 · Precedence before any live write

Use core/eventing.py:2639–2679,2729,3192–3235,4522–4556,4574–4604.
Let T be accepted kever.sn, E=lastEst.s and **sno=T+1**. The
Kevery condition E < n ≤ sno includes ordinary forward admission at
sno. True nondelegated recovery has E < n ≤ T. Compare against the
accepted chain and concurrent independently verified branches at their
first divergence. A row beyond the current Kever tip is no proof of
membership. Evaluate both delivery orders. Do not advance an ambiguous
prefix merely because one source completed first.

| Condition after framing and identity checks | Library interpretation | Watcher disposition |
| --- | --- | --- |
| Identical accepted bytes and SAID | Duplicate, possible later signatures | Merge only verified additions, no new height or freshness from duplicate alone. |
| Malformed, invalid signature, wrong commitment or bad predecessor with no independently verified alternate prefix | Invalid or incomplete | Reject source and fail round. No fabricated competing row or latch. |
| Gap n>sno, absent accepted predecessor, partial signatures, insufficient receipts or escrow only | Out-of-order, partial or undecided | No advancement. Keep verified partial evidence. Suppress positive output. Never infer conflict from escrow. |
| n=sno with one valid ixn or rot and no competing history | Ordinary forward | Advance only after all segment and threshold checks. |
| A0 rot against ixn, E<n≤T, interaction tip, accepted n−1 matches p, no intervening establishment | Eligible for recovery checks only | Hold both, replay from predecessor and compare tip behavior. Even complete recovery proof never switches live history. |
| rot against ixn at n before a later accepted rot, n≤E | Stale for recovery even if signed | A0 excluded. Reject unverified stale input. Hold an independently substantiated alternative for offline review. No automatic conflict or rollback. |
| A1 different ordinary rot against rot at same n and same verified predecessor | Neither supersedes the other | Require two independently accepted, fully witnessed, incompatible establishment branches for conflict:O. A signed but incomplete pair stays held. |
| A2 ixn against rot, or concurrent rot/ixn | ixn supersedes nothing | Check reverse A0 on the interaction branch. Hold credible ambiguity even when rot arrived first. Never latch merely by arrival order. |
| A2 two distinct ixn | Neither supersedes | Preserve existing W1 latches. Under v2 retain competing controller-valid evidence and suppress on hold. Do not assert establishment conflict from interactions alone. |
| dip, drt, delegated B1–B3/C recursion, group or unsupported version | Out of scope | Pause without following delegator references, no advancement or new latch. |

**Proof boundary.** Invalid or incomplete inputs cannot erase a valid
competing pair already seen. Apply the pair rules to authenticated
candidates before discarding a bad remainder. A signed competing
candidate means a structurally valid transition with its controlling
threshold and, for rot, prior commitments verified against its own
predecessor. Missing receipts can justify a hold but never a rotation
conflict. An isolated stale packet or LikelyDuplicitousError alone
proves neither. Baser ldes may later empty. Do not rely on dels,
automatic escrow promotion, signature count alone or a remote claim.
Resolve an A1 pair only from independent scratch branch acceptance,
even if the second candidate entered likely-duplicity escrow at the
tip. Two authenticated divergent histories with insufficient proof
remain unavailable. Review this stricter v2 classification explicitly.

**Non-advancing witness trap.** Kever.deriveBacks returns current
(wits,cuts,adds) when self.sn ≥ serder.sn, bypassing br/ba validation
and ordered derivation. Kever.rotate still checks bt against that
returned list. Two separate scratch runs are mandatory for A0:

* Tip run replays the accepted branch through T then submits the rot
  to actual remote Kevery. Record pre/post state, exception, escrows,
  latest KEL row at n, FEL and displaced rows above n.
* Prefix run replays accepted events through n−1 only. Require exact
  accepted predecessor digest. Apply the same rot forward and compare
  independently derived cuts, adds, ordered keys, receipts, bt and
  Kever state. Never patch self.sn, borrow old-index receipts or
  substitute the prefix result into the live KEL.

A changed-witness recovery is **always held**. An old-set-only pass at
the tip cannot validate the new set. A new-set-only pass at the prefix
cannot authorize live recovery. Even equal outcomes do not authorize
a fork switch. Preserve discrepancies as a library gap for separate
ADR and operator review before any recovery support. No core patch.
tests/core/test_kevery.py:515–558 deliberately uses unchanged witnesses,
local ownership and a leftover above the recovered tip. It and
tests/core/test_eventing_v2.py:2689 are controls, insufficient for
remote witness-changing acceptance.

## Evidence, publication and restart

Extend only the v2 w1. reader and writer in app/watchserving.py and
app/watchevidence.py:355–469,710–867. Retain W-100 canonical event,
pending and conflict rows, encoding, quota and clock. Add exactly
`hold:O` with {sn,left,right,dt,reason}, same distinct digest pair,
sequence and local timestamp rules as conflict. reason is recovery,
precedence or incomplete. Atomically store the first competing pair,
their verified evidence and either hold or conflict with floor and G
check. Keep accepted branch and prior suffix untouched. At most two
candidates per height, stop at first unresolved divergence. No third
candidate replacement. Reserve space before collection. Fail service
and drain on uncertain persistence or inability to preserve the pair.

On startup validate held pairs, source pins and signatures under their
historical branch snapshots. Exactly one matching marker for a pair,
no orphan or ambiguous rows. Hold is durable quarantine, no new live
acquisition for that O pending separate offline adjudication. Preserve
single partial candidates in W1 event form. Unmatched nonaccepted rows
quarantine on restart. No auto-clear, automatic branch selection or
answer from an earlier tip. Invalidate observation and queued replies
as soon as ambiguity arises. After ordinary authorization and replay
checks return empty 503 for unavailable, hold or quarantine, 409 for
latched conflict. Other O continue unless service integrity failed.

Only uncontested complete common history enters live acceptance.
For each next event atomically precommit pending:O and evidence under
G, end transaction, feed once to private non-lax remote Kevery on the
watcher Baser. No nested write, dispatch, receipt or escrow retry.
Discard cues immediately, abort on witness cue. Verify _accepted
(:850–862), Kever snapshot and state including establishment identity
and ordered receipts. Settle pending in a separate guarded transaction
with the same G. Restart with pending, lost generation after mutation,
acceptance uncertainty or partial state quarantines. Do not roll back
committed events. Publish Observation only after whole round and final
G check. Restart and round failure invalidate freshness. Check direct
reply against actual accepted state. Preserve client-side independent
validation and no automatic local KEL replacement.

## Frozen vector contract

These are required inputs and expected dispositions for new executable
fixtures, not results of running them. Use deterministic disposable
V2 test signers K0–K3 and nontransferable A,B,D,F distinct from O,W,C.
Pin ports 6101–6104 respectively in isolated scratch. I0 is icp(K0,
next=H(K1), B0=[A,B], bt=2). Xn is ixn at n extending the immediately
prior event signed by that segment's key. Rn exposes K1 at (0,0),
commits H(K2), cuts [A], adds [D], bt=2 unless specified. R'n differs
by committing H(K3) with otherwise valid signatures. H uses the
commitment's own Diger code. Each event has exact prior SAID and full
ordered indexed receipts unless varied. Distinct SAIDs require new
signatures. Freeze raw frames, expected digest chains and engine trace
in the independently reviewed vector commit before enabling any path.

| ID | Transcript or mutation | Expected evidence |
| --- | --- | --- |
| V0 | I0 X1 R2 X3. A supplies 0–1, B 0–3, D 2–3. | Fetch A,B,D once. A[0]/B[1] sign 0–1, B[0]/D[1] sign 2–3. Accept tip 3 with lastEst=2. Reopen and require a new round. |
| V1 | R2 with empty cuts/adds, bt=1 then another forward rotation at 3 exposing K2, cutting B, adding F then D, bt=2. | Sets [A,B] then [A,F,D]. Verify indices 0,2 on last event. Historical receipts stay under their original order. |
| V2 | Independently vary wrong prior, wrong SAID, wrong key, missing or out-of-range ondex, duplicate index, malformed nt, exhausted next, invalid extra receipt. | Fail each without promotion or false conflict. Capture actual partial-signature escrow separately. |
| V3 | Duplicate/absent cut, duplicate/existing add, intersection, bt beyond length, bt=0 with survivors, cut all and bt=0, unpinned F, old indices on R2. | Reject or pause. Zero-witness case stays unavailable even if library accepts. Zero requests to unpinned endpoints. |
| V4 | Missing D, missing B bridge, full replacement without overlap, missing interior frame, wrong content length, divergent heights, union of five pins. | No positive answer. No extra client or retry. Test each W-100 limit and limit+1, slow peer and fairness under two rounds. |
| V5 | Accepted I0 X1 X2 X3 then rot at 2 with p=X1, unchanged [A,B] and bt=2. Also n=T. | Compare actual A0 tip acceptance with prefix replay. Record leftovers. Durable recovery hold, unchanged live tip, no conflict. |
| V6 | Same at 2 with R2. Run B[0]/D[1] then separate A[0]/B[1] receipts. | Tip deriveBacks returns [A,B], prefix [B,D]. Record actual differing witness acceptance or escrow. Never grant live recovery even if one passes. |
| V7 | Accepted I0 X1 X2 R3 then competing rot at 2 with p=X1. Also try n=E, bad p and n>T+1. | E=3 excludes A0 at 2. No stale-triggered latch. Test same-height A1 separately. Missing predecessor and out-of-order escrow never advance. |
| V8 | R2 and R'2 after I0 X1 in both orders and concurrent. Remove D receipt from second in a separate run. | Two complete branch proofs latch conflict atomically. Partial pair holds. Third candidate cannot replace either. Survive restart, cut and re-add. |
| V9 | X2 versus R2 both orders, two different signed X2, duplicate X2, invalid alternate, partial witness escrow, likely duplicity escrow and later removal. | Apply A2 and reverse A0, preserve evidence, no stale or escrow-only conflict. Identical duplicate idempotent. |
| V10 | Change G during fetch, staged verification, settlement and partial reply. Crash on both sides of every marker commit. Swap binding, remove pin, fill map and reopen v1 and v2 independently. | No stale output or lost latch. Pending quarantines. Uncertain durability drains. No v1 migration by startup. |
| V11 | Valid new KSN through direct client, stale local view, unauthorized C, delegated or group subject, rollback clock, controller cut during slow reply. | Existing grant, replay, client result and custody protections remain. No new controller privilege or unsolicited network. |

## Ownership and release sequence

1. **G-2 first, dev-core.** Only new tests/app/test_watch_precedence.py
   and tests/app/fixtures/watch_rotation/ for frozen transcripts and
   real remote Kevery probes. Record exceptions, escrows before/after,
   KEL/FEL rows, witness lists and branch proofs for V0–V9. No service
   enablement. Independent reviewer reproduces vectors on pinned code.
   Escalate any unresolved discrepancy before continuing.
2. **After G-2 review, disjoint branches.** dev-core owns
   src/keri/app/{watchrotation,watchevidence,watchserving,watching}.py
   and tests/app/test_watch_{rotation,evidence,service}.py. Implement
   the policy, bounded engine and v2-only disposition under explicit
   opt-in. dev-commands owns tests/cli/test_node_watcher_rotation.py
   and docs/kli-node-watcher.md only, proving unchanged options,
   defaults, v3 outputs, error rendering and absence of new authority
   using doubles. No shared fixture edits or CLI implementation.
3. **Joined gate, dev-core after both approvals.** Merge reviewed
   heads, own tests/cli/test_node_watcher_contract.py and
   tests/app/test_watch_round.py for real V0–V11, restart, direct
   client, cancellation and privacy checks. Route fixes to the original
   owner under separate review. No core/eventing.py edits, live upgrade,
   migration tool or activation without reviewed offline custody.

Use supervisor-assigned parents, verified disposable HOME and TMPDIR
before imports, canary checks, no live stores or external hosts.
Record exact SHAs, commands, positive and negative traces and resource
cleanup. Independent review and operator sign-off are separate gates.
If any gate fails keep existing W1 behavior.
