# W-58 · H-23 · Preserve pending TEL candidates

Human #3120 approved P4-D2 A. Supervisor #3141 narrows the allowed W-54 updates below. W-59 belongs to dev-core on the independently accepted W-57 integration of 970b1732, 35302018 and d4580356. Pins below refer to those parents. W-58 changes documentation only. W-59 requires architect acceptance checks and independent exact-SHA review. P4-D4 holds remain.

## Scope and decision

The implementation allowlist is exhaustive (paths from the W-57 tree).

* `src/keri/vdr/eventing.py` — only Tevery.processEscrowOutOfOrders and processEscrowAnchorless, the eight sites below and adjacent inaccurate removal comments.
* `tests/vdr/test_eventing.py` — focused real Reger regressions.
* `tests/cli/commands/test_tier2_multisig.py` — W-54 group TEL acceptance, within the bounds below.
* `src/keri/cli/commands/multisig/join.py` — solely the F-66 disclosure in the module docstring at 60–63. Retain the exact sentence “join does not replay the escrow.” Require test_s3 to assert it alongside the updated disclosure. No edits below the docstring or to executable code.

Evidence comes from advisor-keri #3080, #3087–88, F-66/F-67, team artifact `W-54-Q-tel-escrow-advisor-response.md` and addenda. The isolated v1 probe lost a pending event on the first pass. Two digests at one ordinal both disappeared. Group Registrar writes the anchor only after Counselor completion (credentialing.py:803–837). No general conclusion about every issuer command follows from this probe.

| Defect | 35302018 eventing.py | 970b1732 eventing.py after Set W | Required change |
|---|---|---|---|
| F-66 | 2142, 2152, 2199, 2209 | 2191, 2201, 2248, 2258 | Interpolate the already decoded string `digb` directly in each missing-event and missing-anchor diagnostic. Preserve message meaning and exception types. |
| F-67 | 2168, 2178, 2226, 2236 (locate by method) | 2217, 2227, 2275, 2285 | In both success and generic-error cleanup of each queue call its `rem(keys=pre, on=sn, val=digb)`. |

Reger uses OnIoDupSuber for both queues (970b1732:2486–88). Its public rem without val removes all candidates (db/subing.py, OnIoDupSuber.rem). A formatting fix alone leaves that loss intact. Keep iterating the surviving entries. Each gets its own decision, including separately invalid siblings.

| Observation | Anchorless taes | Out-of-order oots |
|---|---|---|
| Missing event bytes | ValidationError, remove this digest | Same |
| Missing anchor couple | MissingAnchorError, retain | ValidationError, remove this digest |
| Normal validation | Keep on MissingAnchorError | Keep on OutOfOrderError |
| Accepted or existing generic rejection path | Remove this digest only | Same |

A disposable Reger probe at 633cbf18 visited a,b,c at one ordinal and d at the next in both queues. Removing a and c by value during iteration left b and d. This checks the primitive only. Advisor #3155, F-68 (team artifact `W-58-Q1Q2-advisor-response.md`) confirms the read snapshot at db/subing.py:2815–2833 and db/dbing.py:1450–1488. Newly inserted entries may wait for another pass. Retained siblings may accumulate until resolved. No new expiry policy or twes processor.

Preserve each existing catch boundary, anchor verification, stored tibs as wigers, ordering, duplicate/conflict rules and serialization. No extra calls, changes to storage/schema, sweeps, CLI retries, synthetic cues, or recovery of rows already lost. A one-off manual replay worked for a probe but bypasses normal escrow ownership and can omit backer evidence. No library import of the CLI.

## Acceptance on the integrated base

1. Reproduce the old failure first. With real temporary stores and a valid event, assert exact pending digest and retained tvts through at least two unanchored passes, no accepted tels/ctel. Supply the matching seal through normal processing. Assert the exact TEL digest is accepted once, pending entry gone, subsequent pass idempotent. Include anchor-before-first-pass control, non-sealing anchor negative, missing raw event and a real out-of-order predecessor wait. Missing oots anchor must still take ValidationError. Check exception classification independently of deletion.
2. Independently for each queue and both cleanup branches, seed two distinct digests at one prefix and ordinal. Exercise each insertion order. Make one succeed or fail permanently while its sibling remains pending for the queue-specific reason. Verify actual surviving values and continued visitation, including adjacent ordinals and another prefix. Use real iteration/removal, with controlled processEvent outcomes if needed for isolation. This catches both broad deletion and cursor skips. If iterator changes are needed, stop and return evidence for separate scope.
3. Run the strict W-54 test with its marker first and demonstrate XPASS for the intended reason. This intermediate strict XPASS fails pytest by design. Remove the marker and obsolete F66 reason only after normal group processing succeeds. Preserve `test_join_registry_completes_once_the_library_escrow_keeps_the_vcp` (35302018:2415–29). Require real three-member signatures, exact accepted group KEL and cgms, Registrar-recorded ancs, accepted tels matching the VCP and ctel matching the **anchor** SAID, registrar.complete with its internal publication cue (no additional CLI output), exit 0, named registry, notice gone and stores reopenable. No injected completion state or relaxed assertions.
4. Check all W-54 dependent tests (2332–2503). Do not manufacture success from fixture-accepted prerequisites. Verify issuance and revocation independently through normal group progression before claiming either. Require their exact accepted TEL events, group anchors and completion predicates (credentialer.complete for issuance at join.py:1158 and registrar.complete for revocation at :1239), saved credential evidence for issuance, notice disposition and reopen. Preserve both default and explicit 1.0 ingestion and all negative cases. A genuinely pending deadline still requires 7, retained notice, signatures and truthful partial effects. Under #3141 amend only the F-66-specific helpers, timeout assumptions, fixture prerequisites and corresponding test_s3 disclosure check (:2662, #3150). Replace assumed failure with real progression and create separate deterministic deadline cases by withholding required progress, without disabling validation. Keep signature, notice, deadline and version coverage. Report other conflicts before widening.
5. Run full unfiltered `tests/vdr/` and `tests/cli/` under the worktree Python 3.14, no H-23 xfail/skip, no new failures. Record base, exact SHA, paths, commands, counts, before/after evidence and residual limits in W-59 evidence. T1–T3 preserve outputs, refusal and bounded interruption. T4–T6 prove no extra mutation, secret output or leaked resources. T7–T8 preserve grammar, packaging and boundaries. T9 requires the distinct state proofs above. No new typed command credit.
