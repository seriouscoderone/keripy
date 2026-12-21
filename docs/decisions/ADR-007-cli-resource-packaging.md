# ADR-007: Package CLI catalog, schemas and command sidecars

- **Status:** Proposed; documentation only, not implementation authority
- **Date:** 2026-12-17
- **Author:** architect
- **Reviewer:** reviewer-adversarial; exact-SHA review pending
- **Human Approval Required:** Yes; separate PKG-DATA/H-4b resource inclusion decision
- **Related Work Item:** W-8; implementation belongs to W-7 after Supervisor updates its scope
- **Advisory Memos Cited:** None; no library, HIO, storage or protocol design changes

## Context

The binding [introspection standard](/Users/seriouscoderone/code/KERI/agent-teams/kli-agentic-upgrade/assessment/agentic-cli-standards.md:73)
and [assessment](/Users/seriouscoderone/code/KERI/agent-teams/kli-agentic-upgrade/assessment/kli-agentic-assessment.md:63)
require installed discovery. Accepted [ADR-002](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-002-schema-introspection.md:204)
assigns the legacy seed to dev-core and adjacent command descriptors to the owner
of each command. Its installed-wheel parity criterion is explicit. The accepted
[P3 packet](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/work-packets/W-3/P3-discovery-planning.md:22)
conditions any packaging edit on a separate scoped approval.

At baseline `c8c1870c60744d505eba82602c83cb4796085f31`, unchanged through
approved documentation head `8a3d871992c26907dc299b649e19eeef26a1c67e`,
[setup.py:41-44](/Users/seriouscoderone/code/KERI/keripy-wt-arch/setup.py:41)
discovers Python packages with `find_packages('src')` and sets
`include_package_data=True`, without `package_data`, a `MANIFEST.in`, or a
configured VCS file-selection plugin. The proposed seed and sidecars do not yet
exist at this documentation revision. Board257 reports the resulting editable
versus built-install gap. Board266 specifies that W-7 also needs installed copies
of the four frozen schemas. W-8 verifies selection with synthetic public catalog
fixtures and the real frozen schema bytes, not an implemented catalog.

[Setuptools data-file documentation](https://setuptools.pypa.io/en/stable/userguide/datafiles.html#package-data)
describes explicit `package_data` as independent of a manifest/VCS plugin.
Patterns apply to files inside named packages; package-name globs are unsupported.
An explicit entry for each discovered command package therefore covers new group
depths without maintaining another command registry. W-8 probes use the project's
existing setuptools 84.0.0 and wheel 0.48.0, not the documentation site's newer version.
These are verification-environment versions. There is no explicit build-system
configuration at this pin; `install_requires` does not constrain an isolated
frontend's build backend. This decision does not introduce a build-system migration.

## Decision

After independent review and human approval of this exact proposal, authorize
only the following resource selection in
`/Users/seriouscoderone/code/KERI/keripy-wt-core/setup.py` during W-7:

```python
packages = find_packages('src')

setup(
    # Existing metadata and other arguments stay unchanged.
    packages=packages,
    package_dir={'': 'src'},
    # Existing py_modules declaration stays unchanged.
    include_package_data=True,
    package_data={
        'keri.cli.common': ['legacy-catalog.json'],
        'keri.cli.common.schemas': [
            'envelope-v1.schema.json',
            'command-v1.schema.json',
            'capabilities-v1.schema.json',
            'preview-v1.schema.json',
        ],
        **{
            name: ['*.spec.json']
            for name in packages
            if name == 'keri.cli.commands'
            or name.startswith('keri.cli.commands.')
        },
    },
    # Existing remaining arguments stay unchanged.
)
```

The snippet illustrates the changed arguments, not a replacement setup script.
Reuse the same package list for ordinary package discovery and resource selection.
Select only the public seed, four named schemas and adjacent `<stem>.spec.json`
descriptors. Preserve their bytes and relative locations; packaging must not
generate descriptors, import command modules or rewrite metadata. Existing
regular package discovery remains unchanged: nested command directories need
their ordinary `__init__.py`.

Allocate `src/keri/cli/common/schemas/` as an ordinary resource package with an
empty `__init__.py` and byte-identical copies of the four accepted files from
`docs/decisions/contracts/` at `22abf8471ecda2bc6dc2de41c6aed933263cb374`.
The empty initializer lets existing `find_packages('src')` discover it without
adding namespace discovery or a special build hook. It contains no loader or
handler logic. Test each copy against the frozen source bytes; no independent
schema version or edited duplicate is authorized.

Do not add `MANIFEST.in`, a global `*.json`/`*.spec.json` pattern, a custom build
hook, a dependency, or a new package discovery strategy for this fix. Leave
version, requirements, console scripts and all library source unchanged.
In particular, the separate PKG-ENTRY/dangling `klid` decision is not included.

ADR-002's shapes and inert resource-loading boundary remain authoritative.
W-7 loads the named schemas through `importlib.resources`, rooted in a safe CLI
package without initializing command packages, with its existing local-only
schema registry. Runtime files never come from `docs/decisions/`, the checkout or
the network. If W-7 needs another non-Python resource, amend the exact filename
selection and ownership before implementing it. Never treat an absent packaged
seed/schema as an empty catalog or silently fall back to source-tree files.

## Architectural Invariant Check

- **LMDB sole source of truth:** Only public install-time metadata is selected; no runtime state or journal is added.
- **Python 3.14 / HIO:** No execution, cancellation, store lifecycle or protocol-version behavior changes.
- **Library boundary:** Build-time package enumeration imports no command handler and adds no library-to-CLI dependency.
- **Backward compatibility:** Existing package discovery, CLI spelling, flags, exit codes and human output remain unchanged. The installed resource set gains only the declared seed/schemas/sidecars. Existing `tests/cli/` still apply to W-7.

## Alternatives Considered

1. `MANIFEST.in` plus existing `include_package_data=True`: valid, but adds a second file-selection surface for this narrow package-data requirement.
2. An empty package key or broad JSON globs: unnecessarily selects matching files from unrelated packages or private fixtures.
3. A finite list of group depths or package names: breaks later ordinary command migrations or forces shared packaging edits.
4. Editable-only discovery, checkout fallback or a generated catalog at build time: hides missing artifacts or duplicates the authoritative sidecars.

## Failure Modes and Acceptance Criteria

1. **Missing/stale resources:** Build from a fresh scratch snapshot of the exact implementation SHA, with no inherited `build/`, `dist/` or `*.egg-info/SOURCES.txt`. Verify the seed, four frozen schema copies and every tracked sidecar path and SHA-256 against both the direct wheel and sdist. Rebuild a wheel from that sdist and compare the same resource map. Archive container bytes need not be identical.
2. **Overbroad inclusion:** Synthetic fixtures must cover root and nested command packages, a future deeper regular package, unrelated JSON, an unapproved schema filename in the schema package, and a `.spec.json` in a non-CLI package. Only the seed, four named schemas and command sidecars are selected by the new declaration. Do not claim unrelated baseline package contents are globally excluded by this change.
3. **False editable parity:** Install the direct and sdist-derived wheels into separate fresh Python 3.14 environments with pinned existing dependencies. Run outside every checkout, clear `PYTHONPATH`, use disposable user/config paths, close stdin and disable network. Verify `keri.cli` resolves inside that environment's site-packages.
4. **Runtime discovery:** Compare source, direct-wheel and sdist-derived-wheel capabilities `data`, including descriptors and `catalog_revision`. Also compare `schema`, a leaf schema, group schema and matching `--describe`. Ignore envelope elapsed time only; do not normalize catalog data. Discovery must retain ADR-002's no-handler-import/no-store/no-prompt/no-network guarantees.
5. **Scope:** Review the exact implementation SHA: only the approved setup declaration and W-7-owned implementation/tests may change. No dependency, version, entry-point or library modification. Any missing resource or parity failure blocks W-7 acceptance rather than weakening its criterion.

The [implementation supplement](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/work-packets/W-8/PKG-DATA.md)
defines the ownership and evidence handoff. The [W-8 probe](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-8-packaging-probe.md)
records baseline omission and proposed inclusion in the three artifacts. These
fixture builds verify packaging selection only; Phase 1 runtime parity remains
untested until W-7 exists.
