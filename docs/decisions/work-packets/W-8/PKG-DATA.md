# Work Packet Supplement — W-8 / PKG-DATA for W-7

- **Status:** Proposed; apply only after exact-SHA independent review and explicit human resource-packaging approval.
- **Objective / Phase:** Phase 1/P3 — installed catalog/schema/sidecar parity.
- **Owner:** dev-core in `/Users/seriouscoderone/code/KERI/keripy-wt-core`, branch `feat/kli-core-runtime`.
- **Reviewer:** reviewer-adversarial.
- **Dependencies:** Accepted W-5 and W-6; reviewed W-8 decision and human approval; Supervisor must update W-7 ownership before claim.
- **Applicable ADRs:** ADR-002 and proposed ADR-007; ADR-001/003–006 remain unchanged.
- **Base:** Supervisor supplies the exact accepted W-6 SHA; do not reset an active implementation or infer a base from this documentation commit.

## Scope and Deliverables

Extend W-7 ownership to
`/Users/seriouscoderone/code/KERI/keripy-wt-core/setup.py` for ADR-007's package-list
reuse and `package_data` declaration, and to
`/Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/common/test_packaged_catalog.py`
for artifact selection and cold installed-catalog verification. Also allocate
exactly these five new files under
`/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/common/schemas/`:
an empty `__init__.py` and `{envelope,command,capabilities,preview}-v1.schema.json`.
The four JSON files must be byte-identical to the frozen counterparts in
`/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/contracts/` at
`22abf8471ecda2bc6dc2de41c6aed933263cb374`. Existing W-7 files remain with
dev-core; dev-commands owns no packaging changes.

The public seed remains `src/keri/cli/common/legacy-catalog.json`; sidecars remain
adjacent to their owning command module under `src/keri/cli/commands/`.
The schema initializer contains no execution logic. Load resources from a safe
CLI package without importing command packages, through `importlib.resources`
and a local-only reference registry. A different resource plan returns to
architect before approval/implementation.

No changes to `MANIFEST.in`, requirements, versions, console scripts, library
files, schema bodies, public output contracts or packet ownership outside this
supplement. PKG-ENTRY is separate. No remote publish, push or merge authority.

## Observable Acceptance and Evidence

1. Build wheel and sdist from a fresh scratch snapshot of the exact W-7 SHA using existing pinned setuptools 84.0.0/wheel 0.48.0 and Python 3.14. Rebuild a wheel from the extracted sdist. No stale build/egg-info caches and no new build dependency.
2. Use stdlib archive readers to compare a sorted `{relative_resource_path: sha256}` map with source for all three artifacts. Fail if the seed, any of the four schemas, or any tracked command sidecar is missing/different, or a synthetic non-CLI `.spec.json`/unrelated JSON/unapproved schema filename is selected by the added declaration. Check schema-copy equality to the frozen source separately. Include a new deeper regular command package in the fixture without importing it.
3. Install each wheel into its own fresh throwaway environment with the existing pinned dependencies and run outside the source tree. Record exact commands, interpreter and build-tool versions, environment isolation and `keri.cli.__file__` provenance. Do not reuse an editable environment or use source-tree `PYTHONPATH`.
4. Compare complete source/installed capabilities `data` and `catalog_revision`; verify no-path/leaf/group `schema` plus leaf `--describe` equivalence. Retain stream, inert-import and no-store tests from P3. Schema content must be present without the documentation checkout.
5. Run W-7's focused tests and existing `tests/cli/` under the pinned interpreter. Attach artifact hashes, resource-map comparison, installed subprocess outputs and test summary to the independent exact-SHA review. Packaging fixture results alone do not satisfy runtime acceptance.

Build/install only in disposable directories. W-7 acceptance is blocked on any
missing resource or source/install discrepancy. A successful editable run is not
a substitute. Stop if a new resource path, dependency, entry-point edit, or
library change is needed; return it to Supervisor/architect for scoped review.

## Adversarial Focus and Budget

T7: installed discovery matches source; missing metadata cannot disappear silently.
T8: build imports no handlers and preserves the approved CLI/library boundary.
Other runtime safety guarantees remain covered by W-7's original P3 packet.
One active developer item; at most two correction cycles before re-evaluation.
