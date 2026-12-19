# W-39/D1 — Approved local human confirmation policy

- **Status:** documentation amendment for independent exact-SHA review; no implementation or runtime acceptance.
- **Authority:** human2088, replying to Supervisor2077, explicitly accepted recommended Option A. Supervisor2092 confirmed it and board2114 allocated W-39. Human211 remains the original Phase 0 confirmation approval. No repeat approval of Option A is required.
- **Parent / ownership:** accepted W-35 `5b230675e2b1b328aed49654c1b13c867913a260`; only this memo, [ADR-004](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-004-dry-run-and-confirm.md) and [W-34 transition contract](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-34-BatchC-T1T5-contract.md). No source/tests, handoff ABI, shared API, schema or library changes.
- **Evidence pins:** library `c8c1870c60744d505eba82602c83cb4796085f31`; current CLI base W-37 `6567e0632f043830efda5ec464172bd8617345d4` (parent W-36 `59cb528aa662ccbdf4caabc092a86f0606e00b28`). Source observations below do not claim a test run.

## Decision and scope

Only **admitted typed local incept, rotate and interact** receive this exception. HUMAN output without a selected dry-run/token approves the current validated intent immediately, with existing human primary output and no confirmation prompt. This includes non-TTY, closed stdin and --non-interactive. Explicit --yes also approves current validated intent. Admitted JSON/NDJSON execution requires explicit --yes or --confirm-token, otherwise exit8 before a creating/writable open, even on a TTY.

Output selection and interactivity are independent. [OutputMode:24–31](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/common/outputting.py:24) defines HUMAN, JSON and NDJSON; [mode resolution:43–68](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/common/outputting.py:43) uses explicit/environment/default selection rather than TTY. [prepare:113–119](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/common/dispatching.py:113) still rejects an unadvertised format with unsupported2. This policy grants no new NDJSON or domain capability; the matrix's execution rows assume the format and local mode were admitted.

Validate the original mutually exclusive controls before deriving implicit approval. Dry-run alone is readonly preview/10. An explicit token remains selected even when empty/falsey, follows its established validation/comparison path and cannot fall back to implicit human approval. A stale valid token gives stale/5 before any creating/writable open. Each pair of yes/token/dry-run remains usage/2; the all-three combination also fails2. H-10/private-intent gates and all existing error precedence remain.

Conceptually, after original-control validation and supported local classification:

```text
implicit_current_intent = local_typed AND renderer.mode is HUMAN
                          AND NOT dry_run AND confirm_token is None
effective_current_intent_approval = explicit_yes OR implicit_current_intent
```

These are semantic local variables, not new shared fields. The leaf adapter supplies operation-owned effective approval and any original token to its pure service request/binding. It preserves original parsed values, resolved inputs/secrets, budget and invocation context. No global yes flag, argv rewrite or renderer-derived request change may leak into another leaf or LegacyDelegation.

The actual control carrier is [ConfirmFlags:18–30](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/common/dryrun.py:18); its check enforces exclusivity, not token syntax. [RuntimeFlags:89–96](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/common/runtime.py:89) and [RunPolicy:77–88](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/types.py:77) contain no confirmation/output fields. [execute:155](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/runtime.py:155) remains `execute(operation, *, policy, budget=None)`: do not add renderer/TTY/yes parameters. [OobiCleanRequest:513–532](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/lifecycle.py:513) illustrates existing operation-owned approval; it does not freeze W-29's new request names or extend this exception to OOBI clean. Services never inspect renderer, TTY, environment or CLI flags to infer approval.

## Freshness and lifecycle stay in force

Implicit approval has the same current-intent meaning as explicit yes. W-34 T1–T5 still requires the complete closed claims, fresh deterministic public-plan and internal resource-binding comparison under the exclusive lease, successful readonly close and only then the selected writable transition. A changed alias, configuration selection/content or relevant accepted state remains stale5 before effects; no silent refresh/retry is authorized by immediate human execution. Supplied tokens always compare, including in HUMAN mode. Output formatting stays outside public intent, so changing output mode alone must not change a token for an otherwise identical plan.

No confirmation prompt is added for these local HUMAN modes. Existing credential-source applicability and guarded credential prompts remain their own policy: absent required authentication can still fail8. H12, Q5, H-10, source-once input custody, canonical paths, original deadlines, cancellation, accepted-event readback, cleanup and truthful post-open changed/unknown evidence are unchanged. This grants no initialization/repair, fresh-LMDB path, diagnostic waiver or protocol behavior change.

## Version routing and the corrected compatibility evidence

Every incept/rotate/interact invocation cited from [basic/demo-script.sh:17–44](/Users/seriouscoderone/code/KERI/keripy-wt-arch/scripts/demo/basic/demo-script.sh:17), [69–82](/Users/seriouscoderone/code/KERI/keripy-wt-arch/scripts/demo/basic/demo-script.sh:69) explicitly uses --version 1.0. The script is CI-driven through [test_scripts.sh:78](/Users/seriouscoderone/code/KERI/keripy-wt-arch/scripts/demo/test_scripts.sh:78) and [python-app-ci.yml:132](/Users/seriouscoderone/code/KERI/keripy-wt-arch/.github/workflows/python-app-ci.yml:132). Those calls therefore exercise the separately admitted **human legacy v1** route retained by W-34; they do not prove a typed-v2 confirmation regression. The count of scripts calling a leaf does not classify their version/mode path.

Architect2089/2090 corrected that premise; Supervisor2092 recorded that human2088's actual Option A choice stands. Option A also preserves immediate behavior for the **default-v2 typed local human** route. Existing [legacy parser/handler tests:28](/Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/test_kli_commands.py:28) remain protected; they do not substitute for main/run_cli tests of the newly upgraded route.

Explicit-v1 HUMAN and other gated-human modes keep the accepted [handoff control restrictions](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/work-packets/Phase2/P2-human-legacy-delegation.md): yes, confirm-token, dry-run and once cannot delegate. Preserve the original controls on those records. Adding --yes to the v1 demo as a compatibility workaround would itself reject delegation. Machine v1/gated requests remain unsupported2 before the legacy hook; explicit approval cannot enable them. No demo edit or weakening of protected version tests is allocated.

## Actual-entrypoint implementation test matrix

Run each applicable row for all three leaves, using otherwise valid supported local state, fully resolved input/authentication and isolated roots. Exercise actual main/run_cli and installed console routing with the real sidecar, rather than only multicommand's legacy parser/handler. A successful mutation row requires exact accepted event/state readback and existing human output, not merely a zero exit or an empty doer queue.

| Selected route / controls | Expected observation |
| --- | --- |
| Typed local HUMAN; no confirmation controls | Current intent executes without a confirmation prompt. Repeat for real/simulated TTY, non-TTY, closed stdin and --non-interactive; poison confirmation-prompt access. Verify default/explicit/environment HUMAN selection follows the same rule. |
| Typed local HUMAN; explicit yes | Execute current validated intent with unchanged locks/freshness; original explicit selection remains distinguishable from implicit adapter policy. |
| Admitted typed local JSON or NDJSON; no controls | Exit8 before creating/writable effects, with the existing machine error envelope. Repeat on TTY and non-TTY; no confirmation prompt. For an unadvertised format expect existing unsupported2 instead, with no adapter execution. |
| Any admitted typed local output; dry-run only | Readonly preview/token and exit10; no execution factory or creating/writable open. HUMAN policy must not synthesize a conflicting yes. |
| Any admitted typed local output; explicit yes | Execute current validated intent only after fresh readonly comparison and successful close under the complete exclusive lease. |
| Any admitted typed local output; matching token | Execute only after token comparison against fresh state before writable transition. Cross HUMAN-preview to JSON-execution and the reverse to prove output formatting is outside intent. |
| Any admitted typed local output; stale token | Exit5 with no creating/writable open; HUMAN implicit policy cannot override the supplied token. Test relevant alias/state/configuration drift after waiting for the lease. An empty/invalid supplied token retains its normal validation/failure path, never implicit approval. |
| Any admitted typed local output; yes+token, yes+dry-run, token+dry-run, all three | Usage2 before effects. Validate original control receipt before deriving effective approval; no silent discard or token replacement. |
| Explicit-v1 HUMAN; no confirmation/dry-run/once controls | Existing admitted LegacyDelegation path and legacy result/output; no typed confirmation prompt and no synthetic yes on the record. Preserve actual explicit-version assertions. |
| Explicit-v1/gated HUMAN; any forbidden yes/token/dry-run/once control | Existing unsupported2 before legacy hook/effects; local implicit policy never reaches this branch. |
| Explicit-v1 or gated machine; with or without approval | Existing unsupported2 before legacy hook; no capability is created by approval. |
| Other command requiring approval, e.g. OOBI clean; HUMAN noninteractive without approval | Existing required-approval refusal remains. Shared prompt/confirmation tests and other leaves are not changed to fit this exception. |

For execution rows also test existing missing/invalid credentials, H12 conflict, missing/unsupported state, invalid private intent, failed readonly close, lock wait, expired budget and cancellation. Their established failures and no-write/changed-state boundaries remain; implicit approval waives none. Missing machine approval is not a substitute for existing intake/capability/error precedence. After an actual mutation, timeout/cancel/close failure cannot manufacture pristine state or trigger a second event.

## Allocation and review

W-39 changes only the three owned documents on parent5b230675 and requires independent exact-SHA review. It records an already granted human decision; no library or confirmation-core implementation is allocated. W-29 retains its nine-file scope and current accepted W-37 base; it implements adapter-owned effective approval and the main-route tests within its two lifecycle test files. Any extra file returns to Supervisor before edits. W-29 final acceptance must cite the independently reviewed W-39 amendment and the actual runtime evidence; this matrix and source-only audits are not that evidence.
