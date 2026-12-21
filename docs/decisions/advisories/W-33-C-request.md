# W-29 plan and questions: Batch C (dev-commands), DRAFT for architect, advisor-keri and supervisor

- **Base:** accepted W-24 `c4ea12d9` (parent e332cc6e).
- **Allowlist:** 15 files (`init`, `incept`, `rotate`, `interact`, `witness/submit`, `oobi/resolve` `.py` + `.spec.json`; `services/lifecycle.py`; the two lifecycle test files).
- **Authority:**
  - P2-T1-mutations 16d4a755 and W-18 1b76401d;
  - human #1397: P2-D1 B1/B2 use strict true/false and keep arity; P2-D2 rejects a fresh nonempty aeid with nopasscode as usage/2; P2-D4 Option A is CLI-only;
  - architect #1592 (C-D1): CLI quarantine is not LC-DIAG clearance; reached impure library prints stay gated.

## 1. Where the library prints (source, c8 pins; to be confirmed)

| Print site | Function | Reached by |
|---|---|---|
| `app/agenting.py:115` | `Receiptor.receipt` (non-200), **corrected per architect #1793** | the `--endpoint` branches; the default branches use `WitnessReceiptor.receiptDo` (purity is for advisor C-Q1) |
| `app/httping.py:261` | `Clienter.request`, **corrected per #1793** | to be mapped by advisor C-Q1 |
| `app/oobiing.py:221` (`OobiRequestHandler`, separate from the Oobiery parser graph, #1793); `487,503,509,625` | `Oobiery.processOobis`/`request` | oobi resolve; init with config `iurls`/`durls`/`wurls` |
| `app/oobiing.py:730` | `Authenticator.processMultiFactorAuth` | init with Authn (`wurls`) |
| `app/habbing.py:1832` | `Hab.witness` | witness-side only; not on a controller path |
| `db/basing.py:1481-1507` / `1539` | `Baser.migrate` / `_trimAllEscrows` | not on `reopen` (advisor #1677); `migrate` is explicit only |

> Per #1793, the witnessed-mode gating below is provisional until advisor C-Q1 distinguishes the default from the endpoint graphs.

## 2. Proposed mode matrix (safe = migrated; gated = recorded and not advertised)

| Leaf | Proposed safe (stream-pure, local) modes | Gated |
|---|---|---|
| init | Fresh/existing init with no config OOBI/Authn inputs: the full W-18 admission matrix (incl. P2-D2 usage/2), B2 `--temp` strict true/false, owned Configer/Habery/Regery, expected Signator creation declared in effects | Config with `iurls`/`durls`/`wurls` (LC-DIAG: oobiing prints); B5 lives on that path (fixed only when its mode is migrated) |
| incept | Witnessless, non-delegated, single-sig inception: B1 `--est-only` strict, B3 `cnfg`, Versionage membership, exact accepted `icp` read back; dry-run intent-only (random/salty next-key prediction null) | Any `--wits`/toad>0 (agenting/httping prints); delegated (`--delpre`, waits on cdel via a network path); group |
| interact | Witnessless, non-delegated, local single-sig: data frozen before effects, accepted `ixn` read back | Witnessed or delegated AIDs; group (MissingSignatureError escrow) |
| rotate | Witnessless, non-delegated, local single-sig: B4 file-vs-flag precedence, Q5 own-code next-digest checks before planning and under the lease, H5 residue warning, no auto-repeat | Witnessed, delegated, group; LC-ROT H5 repair |
| witness submit | **none** (the command exists only to send) | Whole leaf stays legacy: LC-DIAG (agenting/httping). D-W2-1 is not landable without its send path |
| oobi resolve | **none** (`processOobis` prints on 404/invalid/error) | Whole leaf stays legacy: LC-DIAG |

If confirmed, W-29 migrates **four** leaves for local modes and keeps `witness submit` and `oobi resolve` legacy, with no sidecar. That is again a partial outcome.

## 3. Questions

### Architect (decision owner)

- **C-D2 (blocking):** How does an upgraded leaf serve its gated modes?
  - (a) The upgraded `run_cli` refuses gated modes with UNSUPPORTED_CAPABILITY/2 in machine **and** human mode. This breaks human `kli incept --wits ...` until LC-DIAG, which needs a human decision on breaking tested human behavior.
  - (b) Human mode delegates gated modes to the unchanged legacy doer, and machine mode refuses with 2. This is a legacy delegation, which #1597 forbade for the generator TTY case.
  - (c) The leaf stays legacy until all its modes are clear; that would defer all four leaves.
  - Proposed: (b), scoped to modes gated by LC-DIAG, with the sidecar advertising only the safe modes.
- **C-D3:** Is the B2 Habery writable transition acceptable under the #1680-#1684 pattern? That is: readonly admission and plan (Keeper+Baser), plus readonly predicates for a missing Signator (`hbys[SIGNER]` absent) and orphan state → PREVIEW_UNSUPPORTED/2. Then close the readonly phase, then a writable `Habery` under the same exclusive lease, then a revalidated anchor digest. The packet's LC-RO row asks for "human-approved ... transition hooks". Does the `oobi clean` acceptance (Baser-only) extend to a full Habery, given that `Habery.setup` also runs `reconfigure` (config OOBIs into `db.oobis`) and `loadHabs`?
- **C-D4:** Leaves with no safe mode (`witness submit`, `oobi resolve`): confirm they stay legacy (no sidecar) in W-29, and the evidence records them as gated.

### Advisor-keri

- **C-Q1:** Confirm the reachability table above for controller paths. Specifically, does any print site get reached by:
  - witnessless `makeHab`/`rotate`/`interact`;
  - `Habery` setup and Signator inception;
  - `Regery` construction;
  - a fresh `init` without config OOBIs?
- **C-Q2:** Exact accepted-event read-back for a local `icp`/`rot`/`ixn`: `db.getKeLast(snKey(pre, sn))` dig == event SAID, plus `kever.sn`/`kever.serder.said`. Anything else (`fels`, `fons`) required for "exact accepted"?
- **C-Q3:** Q5 own-code comparison. For each index i, compare `kever.ndigers[i]` against `Diger(ser=ks.pubs(next)[i], code=ndiger.code)` from `ks.sits.get(pre).nxt.pubs`, in order and with equal length. Is that the right pair of sources, and the right per-code digest?
- **C-Q4:** Init effects when no config OOBIs are given: exactly which stores and rows a fresh `Habery`+`Regery` creates (Signator AID/KEL? `hbys[SIGNER]`?), so the dry-run prediction and declared effects are honest.
- **C-Q5:** For a dry-run of incept/rotate/interact: which readonly anchors are needed to detect stale state before writable setup? Proposed: Keeper `keeper_anchor` (W-7), plus Baser `states[pre]` digest and the KEL last digest.

### Supervisor

Please confirm the scope reduction (four leaves for local modes; `witness submit` and `oobi resolve` gated) once C-D2…C-D4 are answered, and whether the allowlist shrinks accordingly.

## 4. Sequencing after answers

1. C1 init
2. C2 incept
3. C3 interact
4. C4 rotate

Each step: service in `lifecycle.py` (factory owns stores; plan readonly), then leaf + sidecar, then focused tests with all-store snapshots. After all four: full `tests/cli`, wheel parity, evidence, a single commit and review.
