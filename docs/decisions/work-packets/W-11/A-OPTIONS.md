# Decision A: choices and effects

- **Status:** Explanation for human choice; A remains undecided. No implementation authority.
- **Work:** W-11; Supervisor owns W-10's approval record and W-6 release.
- **Baseline:** ADR-008 independently approved at `2c87f9a8cff6528e25e8caabb1edac8c07085fde`.
- **B:** Human board428/432 approves B separately; [full B scope](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/work-packets/W-9/HUMAN-DECISION.md) is unchanged. W-6 stays held by W-10 while A is undecided.

## What A changes

A coordinates the actual notification, registry, mailbox and configuration paths
a command may write, in addition to its keystore. Shared resources serialize;
unrelated sets remain concurrent. A lock cannot correct a wrong-owner store.
These effects begin when the upgraded CLI is adopted; approval starts development.

## Existing ADR-005 policy: a running command keeps the keystore busy

Protected commands keep the lease until they end. While a witness/watch holds
it, legacy `list`/`status` on that same keystore would wait, then return6 when
their budget expires (`--lock-timeout 0` fails immediately). They need exclusive
access because their constructors open stores writable. The advisor's baseline
observed both commands exit0 while the witness stayed running; the changed behavior is
**inferred from ADR-005**, not yet measured in a finished W-6.

This policy is already approved under ADR-005 and applies to1/2/4 and protected
flows in3. It is disclosed here, not submitted for approval again as part of A.
Routing fixes alone do not remove it. Concurrent inspection needs real readonly
readers or another reviewed design. Exempting a long-running writer would amend
ADR-005 and requires a separate concrete proposal and human question.

## Options

This page uses **2 = repair first, 3 = warning exceptions**, reversing those two
numbers from advisor board430. Record the choice by name as well as number.

| Choice | Protection and availability | Cost or remaining risk |
| --- | --- | --- |
| **1. Full A in W-6** | Complete leases plus the four temporary holds below; independent resource sets remain concurrent. | Held invocations wait for repairs. Same-keystore legacy inspection can return6 during a long-running command. This is the reviewed A proposal. |
| **2. Repair operational commands first** | Fix escrow/witness routing, then activate complete leases; hold only the demos if repaired profiles pass review. | Later W-6 activation and extra reviewed CLI/library work. If concurrent inspection is required, include that work before activation too. Current legacy risks remain until adoption. |
| **3. Keep the four legacy flows with warnings** | Complete coordination for supported flows, but leave those four outside its guarantee. | Wrong-registry effects remain and can undermine concurrent protected commands sharing stores. Needs a reviewed exception preventing overlap or excluding those workflows. Warnings do not fix it. |
| **4. Keystore lock only** | Primary lock without physical companion locks or A's four new holds; the same-keystore busy effect remains. | Companion overlaps stay uncoordinated and routing defects remain. Does not meet the complete concurrency/integrity target; needs an explicit scope exception and future repair plan. |

Options2–4 need new concrete sequencing/exception scopes and review. They are
directions to develop, not preapproved edits or waived safety requirements. An
exception to ADR-005, including any writer-lifetime exemption, needs its own decision.

## The four holds in option1

| Invocation | Why it is held |
| --- | --- |
| `kli multisig demo` | Twelve stores across three identities, including companion/configuration stores; the legacy handler would reopen an options path after preflight parsing. |
| `kli witness demo` | Eighteen stores/configuration files before the event loop; later it can add twelve registry/mailbox stores and twelve ports. No complete owned profile yet. |
| `kli escrow list` with nonempty resolved base | Opens the unbased registry and can report the wrong escrow state. |
| `kli witness start` with nonempty resolved base, or a known foreign empty-base alias registry | The registry uses the witness alias and omits base; it can belong to another keystore. |

Empty-base witness startup is not automatically refused because alias differs
from name. Its actual registry/mailbox paths and ownership still need a valid
profile. An unresolved additional case stays inactive and returns to the human
with its exact invocation before activation; this is not blanket shutdown authority.

## Recommendation

Recommend **1** to implement the reviewed expanded protection, then prioritize
routing and genuine readonly inspection. Choose **2** if the held operational
invocations must be repaired before the first adopted build; concurrent-inspection
work can also be prioritized there. This is delivery sequencing, not approval
of the existing lease policy again. Choices3/4 reduce protection and are not recommended.

For W-10, open this page in VS Code before one A-choice question. Disclose the
existing busy effect without requesting approval of ADR-005 again. If the human
requests a lifetime exemption, develop that separately before asking its approval.
Keep the already approved B decision separate; no option silently moves old notes.

Sources: [ADR-008](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-008-persistent-resource-identity.md),
[review](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-9-review-2c87f9a8.md),
[Q1 evidence](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-9-Q1-response.md),
advisor board430's alternative directions.
Long-running consequence: advisor board440 and its
[baseline probe](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-10-longrun-check.py).
