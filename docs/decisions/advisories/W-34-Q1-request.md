# Consultation Request — W-34/Q1

- **Correlation:** `W-34/Q1`, following accepted W-33 and human1856 (`1A, 2A, 3B`).
- **Requester:** architect.
- **Blocking:** yes, for final Configer/Habery transition contract; independent core ABI work continues.
- **Objective:** freeze the existing-public-API, CLI-only four-leaf route authorized by BC-2A without turning candidate T1–T5 into a guessed lifecycle implementation.
- **Environment:** keripy `c8c1870c60744d505eba82602c83cb4796085f31`, accepted CLI `c4ea12d913ad37ac3978c17ffd4ebf4d6129d4a8`, Python3.14.7 / hio0.7.21 / lmdb2.3.0. W-34 owns docs only.
- **Authority:** human1856 permits a scoped post-consent physical-write transition, not writable preview, library edits, copied initialization, repair, or a blanket compatibility waiver. W-33 remains the operative qualification of its frozen advisor response.

## Questions

1. **Configer path selection:** verify actual default/custom `Configer` filename/base/head/extension/temp semantics, primary versus alternate selection and the no-create reading/freeze procedure. Include the hio filed-open branches, not only `resolve_store_path`'s generic store-directory selection. In hio0.7.21 an inaccessible *existing* primary filed path appears to select alternate but omit opening an already-existing alternate file; distinguish it from missing-primary creation-failure fallback. Which exact branches are usable via public `Configer` path/reopen parameters, and which must remain explicitly unsupported before effects? Preserve W-18's persistent custom Configer even with temporary init. No creating Configer during preview.
2. **Public ownership/transition sequence:** [Habery construction/setup:135–289](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/habbing.py:135) accepts injected `ks/db/cf` and defers setup while stores are closed. Verify a minimal sequence using independently owned public `Keeper/Baser/Configer/Reger` objects constructed closed, selected paths pinned, readonly phase closed successfully, then writable opens and public Habery setup exactly once. No access to `_inits`, copied private initializer or service import of `common`. Identify any unavoidable constructor/close/path fallback obstacle and required pre-effect gate rather than claiming a certified route from signatures alone.
3. **Scope and effects:** for local `init/incept/rotate/interact`, confirm complete T1–T5 conditions: required named tables/orphans; H12/W18; existing Signator marker *and* public state; effective dated global URL fields, named new-Hab/Signator endpoint sections and persisted `oobis/woobi`; whole-plan comparison before writable setup. Fresh absent-target init is intended creation, not an existing-store missing-Signator refusal. State exact additional branch restrictions needed to bound the reached local graph, including temporary targets/custom config. Preserve post-writable failure changed/unknown and existing readonly no-create race limits.

## Evidence and alternatives

- [W-33 operative consultation](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-33-C-response.md), approved at `63e26b0664e16f3c9e5ce48d2e59081bab77a50d`.
- [W-33 frozen domain response](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-33-Q1-response.md), whose Configer path selection was expressly unknown.
- Accepted [storage path resolver:1](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/storage.py:1) and [legacy profile/config claims:264](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/common/runtime.py:264) are evidence to audit, not a presumption of correct filed Configer fallback.
- Preferred: source-pinned, pre-effect admission with public resource injection and exact physical claims, followed only after consent by the explicitly approved writable setup.
- Alternative when a public branch cannot satisfy that contract: retain the specific mode as unsupported/legacy and report the exact missing prerequisite. No new global hold or library approval follows.

## Requested output

Source-cited facts, source versus reproduced versus unknown clearly separated, and a minimal public-call sequence/precondition table. A reproduction is optional; any actual store/config test must force primary **and** alternate heads plus all custom paths beneath scratch before construction (HOME alone is insufficient). Do not touch production stores, worktrees or protocol endpoints. Do not change KDFs, witness policy or schemas. Your response informs a reviewed contract; it does not accept W-29 or allocate implementation files.
