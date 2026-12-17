# W-8: Packaging selection probe

This is implementation evidence for the proposed selection in
[ADR-007](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-007-cli-resource-packaging.md),
not independent review, human approval, or a Phase 1 runtime result.

The architect's helper extracted only `setup.py` and `src/` from
`8a3d871992c26907dc299b649e19eeef26a1c67e` into fresh disposable directories.
It added a synthetic seed and four public command sidecars at root, nested and
new deeper regular-package paths. It also copied the real four contract schemas
and added an empty schema-package initializer. No source worktree was changed.
All four schema hashes were separately compared with accepted content
`22abf8471ecda2bc6dc2de41c6aed933263cb374`; the bytes match.

The interpreter was Python 3.14.7 with setuptools 84.0.0 and wheel 0.48.0.
The probe called `setuptools.build_meta.__legacy__.build_wheel` and
`build_sdist` in subprocesses, without a frontend, downloads or installations.
It also rebuilt a wheel from the extracted proposed sdist. This checks the
existing build backend in that pinned environment; runtime dependency pins do
not pin an isolated frontend's build backend.

| Artifact | Baseline selection | Proposed selection |
| --- | --- | --- |
| Direct wheel | All nine target resources omitted | All nine present with source-identical bytes |
| Source distribution | All nine target resources omitted | All nine present with source-identical bytes |
| Wheel rebuilt from sdist | Not run for the omitted-resource baseline | Same nine resource paths and bytes as the proposed direct wheel |

Five negative fixtures remain excluded: unrelated JSON in common, command root
and nested group directories, a non-CLI `.spec.json`, and an unapproved schema
filename inside the schema package. These are scoped checks of the added
selection, not a claim that every unrelated baseline file is excluded.

The sorted nine-resource map digest is
`ac32ede756f6af4f100349c0e12ba0e5c0d0e6d3cd4121387222455f6884eeea`.
It hashes the UTF-8 concatenation of sorted `path + NUL + sha256 + LF` entries.
Archive container hashes are not compared because build metadata can differ.

Reproduce with the existing interpreter; the script creates a fresh scratch tree
and prints its report path:

```sh
/tmp/w1rev.t9p4/venv/bin/python -B /Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-8-packaging/reproduce.py
```

Published evidence: [JSON report](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-8-packaging/report.json),
[reproducer](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-8-packaging/reproduce.py),
and five build logs in the same artifact directory. Each run is disposable and
uses only public fixtures. The schemas are real; the synthetic descriptors are
not valid command descriptors and are never loaded by the CLI.

No CLI invocation, fresh installation, network access, store operation or runtime
catalog parity test was performed. Those remain W-7 acceptance requirements.
