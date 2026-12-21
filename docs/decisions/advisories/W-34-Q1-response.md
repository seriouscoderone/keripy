# Advisory Response — W-34/Q1 (Configer paths, public Habery transition, T1–T5 scope)

- **Correlation:** `W-34/Q1` (#1866, `keripy-wt-arch/docs/decisions/advisories/W-34-Q1-request.md`), following human #1856 (`1A, 2A, 3B`).
- **Pins:** keripy `c8c1870c60744d505eba82602c83cb4796085f31`, hio 0.7.21 (venv `site-packages/hio/base/filing.py`), Python 3.14.7, lmdb 2.3.0. Accepted CLI `c4ea12d9` (read-only audit of `keripy-wt-core`).
- **Disposition:** `answered`.
  - Q1: the hio filed branches are verified (Documented and Reproduced). The architect's suspected fallback defect is **confirmed**.
  - Q2: a public, independently owned sequence exists and was **reproduced**, with three obstacles that need gates.
  - Q3: the conditions are complete, with additional branch restrictions.
- **Decision Owner:** architect (W-34 contract); supervisor (scope). No library change is proposed. Everything below uses public constructors and parameters only.
- **Method:**
  - Source was read via `git show c8c1870c:…` and the installed hio 0.7.21.
  - Reproductions are in `/private/tmp/claude-501/s/981936871687/scratchpad/w34/` (`cfg.py`, `seq.py`, `run.sh`).
  - `HOME` (which sets hio's `AltHeadDirPath` at import) and every custom `headDirPath` were placed under scratch before construction.
  - On this host the default primary head `/usr/local/var` does not exist and `/usr/local` is not writable, so default primaries always take the creation-failure → alternate branch.
  - Case E (`temp=True`) used the hard-coded `/tmp/keri_cf_*_test` head. I removed it with `close(clear=True)`.
  - No worktree, `~/.keri` or endpoint was touched.

---

## Q1. Configer filed path selection

### Facts (`[code] Documented`)

**Class constants** (`configing.py:86-90`, hio `filing.py:54-68`):

| Constant | Value |
|---|---|
| `HeadDirPath` | `/usr/local/var` (inherited from hio; Configer does not override it) |
| `TailDirPath` | `keri/cf` |
| `AltHeadDirPath` | `os.path.expanduser("~")`, **evaluated at hio import time** |
| `AltTailDirPath` | `.keri/cf` |
| `TempHeadDir` | `/tmp` on Darwin |
| `TempPrefix` | `keri_cf_` |
| `TempSuffix` | `_test` |
| `Perm` | `0o1700` (inherited) |

**Constructor defaults** (`configing.py:92-93`): `filed=True`, `mode="r+b"`, `fext="json"`, `human=True`. `extensioned` defaults to False (hio `filing.py:91-93`).

**Name rule** (`filing.py` `remake`): when `filed`, `.json` is appended only if `name` has no extension. `Configer.get` parses `.json` as hjson (human) or json, `.mgpk`/`.cbor` by extension, and raises `IOError` for any other extension (`configing.py` `get`).

**Path formulas** (`filing.py` `remake`, non-temp):
- primary = `abspath(expanduser(join(headDirPath or HeadDirPath, "keri/cf", base, name)))`
- alternate = `abspath(expanduser(join(AltHeadDirPath, ".keri/cf", base, name)))`

**The alternate ignores `headDirPath`**, so a custom `--config-dir` still falls back to `~/.keri/cf/<file>`.

**Temp branch:** `temp=True` runs `tempfile.mkdtemp(prefix="keri_cf_", suffix="_test", dir="/tmp")` on **every** `reopen`. That gives a new random head each time, so the config is always a new empty file and the path cannot be predicted.

**Branch table** (`filing.py` lines cited):

| # | State | hio behaviour | Result |
|---|---|---|---|
| F1 | primary exists, `os.access(F_OK\|R_OK\|W_OK)` | `395-397` `ocfn(primary,"r+b")` | opens primary |
| F2 | primary absent, `makedirs(head)` + `O_EXCL` create succeeds | `343-350` | **new empty primary file** (shadows any existing alternate) |
| F3 | primary absent, creation raises `OSError`, alternate exists | `354-374` → `372-374` `ocfn(alt)` | opens the existing alternate **with no access check** |
| F4 | primary absent, creation fails, alternate absent | `362-368` | creates an empty alternate |
| F5 | **primary exists but is not R/W**, alternate absent | `377-391` | creates an empty alternate, **silently ignoring the unreadable primary** |
| F6 | **primary exists but is not R/W, alternate exists** | `377-385`; the `else` at `393` belongs to `if filed or extensioned`, and the `else` at `395` belongs to the `os.access` test | **no `ocfn` call, so `file=None`**, then `chmod(alt)` at `400`. The architect's suspicion is **confirmed**. |
| all | any non-extensioned remake | `399-400` `os.chmod(path, 0o1700)` | the file mode is reset on **every** open |

`ocfn` (hio `help/helping.py:371-391`) tries `O_EXCL|O_CREAT|O_RDWR` first. On `EEXIST` it falls back to `open(path, mode)`. Any other error propagates.

### Reproduced (`w34/cfg.py`)

```
A custom existing 0o644, accessible primary  -> opened True, path==primary, mode after 0o1700, get keys ['dt']
B primary 0o000 + existing alt               -> opened False, file None, path==alt, alt mode 0o1700, get -> ValueError "not opened"
C primary 0o000, alt absent                  -> opened True, path==alt, alt created, get {}
D primary head not writable, alt exists      -> opened True, path==alt, get {'alt': 'd'}
E temp=True                                  -> /tmp/keri_cf_…_test path, empty
```

Consequence of F6 in legacy code (`[code] Documented` composition): `Habery.__init__` builds the Configer **after** the writable Keeper and Baser (`habbing.py` constructor). `reconfigure()` then calls `cf.get()` inside `loadHabs`, after `Manager` and `Signator` (`habbing.py:285-289`, `851`). So F6 raises `ValueError` **after** writable store effects.

### Usable versus unsupported branches

| Branch | Status | Preview (no Configer construction) |
|---|---|---|
| F1 | **supported** | read the file bytes directly and parse them as `Configer.get` would (extension rule, hjson for `.json`) |
| F2 | **supported** as declared creation of an empty file, so the config is empty (local) | predicted with the same `_creatable` rule `storage.py:89-99` already uses. For a file, this checks the nearest existing ancestor of the file path, which is equivalent to hio's `makedirs(head)` plus `O_EXCL` in the head. |
| F3 | **supported only if** the alternate is also R/W (hio does not check, so an unreadable alternate raises at `ocfn`) | read the alternate bytes |
| F4 | **supported** as declared creation of an empty alternate | requires the alternate to be creatable |
| F5 | **unsupported**: it silently discards the user's primary config | refuse before effects |
| F6 | **unsupported**: the Configer is left unopened and fails after effects | refuse before effects |
| temp default cf | supported for fresh `init --temp` only (always empty; path is intent, not prediction) | — |
| extension other than json/mgpk/cbor, or unparsable content | **unsupported**: legacy raises inside setup | refuse before effects |

**Freeze procedure:**
1. Compute primary and alternate.
2. Classify the branch from F1–F6.
3. Record the chosen path plus the content digest. For a new file, record "absent/empty".
4. After consent, `cf.reopen()` **first**, before any store is opened writable.
5. Assert `cf.opened`, `cf.path == frozen path`, and that the content digest matches.
6. If any check fails, abort before the Keeper/Baser writable open. The only possible effect is then the declared Configer file creation or chmod, reported as `changed/unknown` for the config resource only.

**W-18 persistent custom Configer:** legacy `init` constructs the custom Configer with `temp=False` even under `--temp` (`init.py:105-111`). Keep that.

### Audit of accepted `keripy-wt-core@c4ea12d9` (`[code] Documented`)

- `services/storage.py:102-118` `resolve_store_path` is correct for **directories** (LMDBer: in F6 the directory alternate needs no open, `393-394`). It is **not** sufficient for a filed Configer: it returns `(alternate, exists=True)` for F6, which hio leaves unopened. It also does not separate F5.
- `common/runtime.py` `_config_claim`, for custom `--config-dir`, claims only the primary under `config_dir`. It omits the alternate `~/.keri/cf/<file>` that hio uses for F3–F6, so the lock can be on the wrong file.
- `_claim(..., filed=True)` for the default Configer uses `resolve_store_path` and inherits the F6 gap. It also does not model `temp=True` (random mkdtemp).

---

## Q2. Public, independently owned transition sequence

### Facts (`[code] Documented`)

- `Habery.__init__` (`habbing.py:135-210`) accepts injected `ks`, `db` and `cf`. It calls `self.setup(**self._inits)` **only if** `self.db.opened and self.ks.opened`. Otherwise setup is deferred to `HaberyDoer.enter`.
- `_inits` is the public keyword arguments of the constructor (`bran`, `seed`, `aeid`, `salt`, `algo`, `tier`, …) plus `temp`.
- The default Configer is built without `headDirPath`, so Habery's `headDirPath` does not reach the cf.
- `Filer.__init__(reopen=False)` computes no path and touches nothing: `path=None` and `opened=False` (hio `filing.py:91-153`). The path is chosen only in `remake`.
- `LMDBer.reopen(readonly=…)` (`dbing.py:414-431`) **always** calls `Filer.reopen` → `remake`, which creates a missing directory and chmods the directory, even when `readonly=True`. It writes the version only when the store is writable and new or temp.
- `Habery.close` (`habbing.py:751-…`) closes `ks`, `db` and `cf` **including injected ones** (`ks.close(clear=ks.temp or clear)`, …). Ownership therefore returns to nobody: the owner must treat them as closed afterwards.
- `Regery(hby, …, reger=…)` uses an injected `Reger` (`credentialing.py:41-61`). `Reger` is `keri/vdr/eventing.py:2313` (`class Reger(LMDBer)`). `Habery.close` does not close it.

### Reproduced sequence (`w34/seq.py` on a healthy encrypted store; `run.sh`)

```
closed: paths None None None None opened False False False False
ro aeid set: True signator: True oobis 0 woobi 0
cf opened True cf.get {}
same paths: True readonly now False False
setup calls 1 inited True signator pre ok True
regery reger is injected True rg path same True
after hby.close: ks/db/cf opened False False False rg opened True
ks/db/reg logical content changed: []  (all three)
```

**Minimal public call sequence** (no `_inits`, no copied initializer, no `common` import from services):

1. **No-create pre-check:** use the accepted resolver plus `data.mdb` existence (`storage.py:133-135`). A readonly `reopen` of a missing store would otherwise **create directories** through `remake`.
2. **Construct closed:**
   - `Keeper(name, base, temp=False, reopen=False)`;
   - `Baser(...)`, `Reger(...)`, the same way;
   - `Configer(name, base[, headDirPath], temp=False, reopen=False)`.
3. **Readonly phase:**
   - `s.reopen(readonly=True, reuse=True)` for `ks`/`db`/`reg`, then assert `s.readonly` and `s.path == resolved path`;
   - read every T1–T5 anchor and build the whole `PublicPlan`;
   - read the config by path (Q1), never with `cf.reopen()`;
   - `close()` all three, and require each close to succeed.
4. **Consent, then under the exclusive lease:** recompute the plan, again readonly, and compare it as a whole (ADR-005 race limit).
5. **Writable phase, in order:**
   - `cf.reopen()` with the Q1 assertions.
   - `ks.reopen(readonly=False, reuse=True)` and `db.reopen(readonly=False, reuse=True)`, then assert the paths are unchanged. The Baser reopen runs `reload()`, which is the T1 effect point.
   - **Before Habery:** re-read the cheap anchors through the writable handles (aeid presence, `hbys[__signatory__]`, `states[pre].d`, keeper anchor). On a mismatch, abort as `changed/unknown`.
   - `Habery(name, base, temp=False, ks=ks, db=db, cf=cf, bran=…/seed=…/salt=…/algo=…/tier=…)`. That runs `setup` **exactly once**, inside the constructor (Reproduced: 1 call).
   - `reg.reopen(readonly=False, reuse=True)`, then `Regery(hby=hby, name, base, reger=reg, temp=False)` (`init` only).
6. **Close:** `hby.close()` closes ks/db/cf; the owner closes `reg`. Any failure from step 5 onwards is `changed/unknown`.

**Obstacles that are not solvable from signatures alone:**
- **O1, readonly is not metadata-free:** `remake` chmods the store directory to `0o1700` on every open, including readonly opens. Reproduced: a `0755` ks directory became `drwx-----T` and its ctime changed after a readonly `Keeper` open. LMDB data is unchanged. This is pre-existing in the accepted W-23 `ReadSession`. Disclose it as "no data change", not "no filesystem change". Stores keripy creates already have mode `1700`, so normally only ctime moves.
- **O2, the Configer chmod:** opening a user's custom config resets its mode to `0o1700` (Reproduced, case A). This is a post-consent physical effect on a user file and must be declared.
- **O3, injected-store close ownership:** `Habery.close` closes the injected stores (above). There is no public "do not close injected" flag.
- **No public readonly Habery and no public setup-without-writable-stores** (W-33). Setup needs both stores writable-open before construction, so the effects of `Baser.reopen` (reload) and `Manager.setup` happen at steps 5b and 5d by design. They are approved post-consent writes (human #1856 BC-2A).

---

## Q3. Complete T1–T5 conditions and branch restrictions (local `init/incept/rotate/interact`)

| ID | Condition before writable open | Source |
|---|---|---|
| T1 | Readonly `Baser`/`Keeper`/`Reger` open succeeds. It fails on orphan habs and missing named tables (W-24/B2), so a successful open rules both out. | `basing.py:1431-1460`, W-24/B2 |
| T2 | H-12/W-18: empty or absent aeid plus any passcode or seed source → `PASSPHRASE_NOT_APPLICABLE`/2. A set aeid with no supported credential → 8. | ADR-003 §1a |
| T3 | Existing store: `hbys['__signatory__']` present **and** `states[spre]` present, with the `Kever` loadable through readonly `statedict`. Fresh absent-target `init` is intended creation, not a refusal. | `habbing.py` `Signator.__init__`, `285` |
| T4 | Config, using the Q1 branch table: only F1–F4, a parseable known extension, **and** content with no `dt`-dated `iurls`/`durls`/`wurls`. **incept:** no `dt` block keyed by the new alias. **fresh init:** no `dt` block keyed `__signatory__`. | `habbing.py:851-865`, `1198-1225`, `3023` |
| T5 | `init`: `db.oobis` and `db.woobi` empty, otherwise legacy runs Oobiery/Authenticator (`init.py:122-160`). incept/rotate/interact never run those, but dated config URLs still **write** `oobis`/`woobi` rows on open (T4). | — |
| T6 | Whole `PublicPlan` equality under the lease, then the writable-handle anchor recheck (Q2 step 5). | ADR-005 |

`Hab.reconfigure` is called only from `Hab.make` (`habbing.py:3023`). `Habery.reconfigure` is called only from `loadHabs` (`318`, `361`). So **rotate/interact never apply named sections**. Named sections of *existing* habs are inert on reopen (`[code] Documented`, grep of `self.reconfigure(` callers).

**Additional branch restrictions:**
- **R1, temp:** allow `--temp` only for fresh `init`. A temp Keeper/Baser is a new `mkdtemp` store on every open (`filing.py` temp branch), so `incept/rotate/interact --temp` can never see an existing AID. Refuse as not-found before effects. The default cf with `temp=True` is always empty; the custom cf stays `temp=False` (W-18).
- **R2, config branches:** refuse F5, F6, an unreadable alternate in F3, unknown or unparsable extensions, and an uncreatable target in F2 or F4. Model the custom `--config-dir` alternate (`~/.keri/cf/<file>`) in both the lock claim and the plan. The current `_config_claim` omits it.
- **R3, no clear:** never pass `clear=True` to the Habery or Configer. `Habery` forwards `clear` to the default cf.
- **R4, headDirPath:** do not offer a Habery `headDirPath` override. It moves ks/db but not the default cf (`habbing.py` constructor).
- **R5, witnesses and delegation:** unchanged from W-29. The MailboxDirector graph is not reproduced (W-33).

**Declared intent only, never predicted** (unchanged from W-33): new prefixes, the Signator prefix and keys, salt, `dtss`, the paths of temp heads. **Physical post-consent effects to declare:** Configer creation or chmod (O2), store directory chmod (O1), the Baser txnid and `updateAeid` re-pin (W-33), and on fresh init the creation of everything listed in the W-29/C-Q4 table.

---

## Spec-vs-keripy Gaps

None. This is hio/keripy storage behaviour with no protocol counterpart. F6 is an hio defect (`[code] Documented`, Reproduced). Report it to hio maintainers only with human approval; it is not needed for this contract.

## Alternatives

If the architect prefers a narrower scope, support only F1 and F2/F4 on a default cf, and keep custom `--config-dir` modes legacy until the claim covers the alternate. That is smaller, at the cost of less init coverage.

## Pitfalls

- `resolve_store_path` reused for the filed Configer hides F6.
- A readonly `reopen` on a missing store creates directories (pre-check `data.mdb`).
- `AltHeadDirPath` is fixed when hio is imported, so tests must set `HOME` before `import keri`/`hio`.
- `Habery.close` closes the injected stores.

## Minimal Validation

1. Run cases A–E from `w34/cfg.py` through the upgraded preview. Expect: F1 plans the primary; F6 and F5 refuse before effects (the `data.mdb` and config bytes and mode are unchanged); F2/F4 declare creation.
2. Run `seq.py`-style ordering on healthy encrypted and unencrypted stores. Expect exactly one setup call and no logical content change.
3. With a custom `--config-dir` whose head is not writable and an existing `~/.keri/cf/<file>` under a scratch `HOME`, the lock claim and plan must name the alternate.
4. After a failure injected at writable step 5, the outcome must be `changed/unknown`.

## Risk If Wrong

- **F6 not gated:** init or incept fails after writable setup and reports a partial state as an error. **Medium.**
- **The alternate not claimed:** two processes write the same `~/.keri/cf` file under different locks. **Medium.**
- **The O1 and O2 chmods undisclosed:** users see permission changes on their files. **Low to medium.**

---

## Addendum A (re #1875): fresh temp route versus stable existing reuse

**Confirmed: separate route.** The public fresh-temp route is plain default construction. No injection, preview or pre-creation is needed, because a temp store has no prior state to read.

- **Route:** `Habery(name, base, temp=True, cf=<custom persistent Configer or None>, bran/salt/algo/tier…)`, then `Regery(hby, name, base, temp=True)`.
  - Each `reopen` of a temp Keeper, Baser, default Configer or Reger runs `tempfile.mkdtemp(prefix=<TempPrefix>, suffix="_test", dir="/tmp")` (hio `filing.py` temp branch).
  - The prefixes are `keri_ks_` (`keeping.py:233`), `keri_lmdb_` (Baser, inherited from `dbing.py:367`), `keri_cf_` (`configing.py:90`) and `keri_reg_` (`vdr/eventing.py:2374`).
  - The path is unique and unknowable before creation, and never aliases a persistent identity.
  - Reproduced: all four landed under `/tmp/keri_*_<rand>_test`, with `inited` True.
- **The version row is part of creation, not a workaround:** `LMDBer.reopen` writes the version when the store is `not exists or self.temp` (`dbing.py:429-430`). There is nothing to pre-create, and no pre-mkdir or version-row step is needed or appropriate.
- **Claims:** the only persistent resource reached is the custom `--config-file` Configer, which legacy builds with `temp=False` (`init.py:105-111`). Claim that file only, using the Q1 F1–F4 rules including the `~/.keri/cf` alternate. The temp default Configer is ephemeral.
- **Cleanup:**
  - `Habery.close` clears temp ks, db and cf (`clear=…temp`); Reproduced: all three were removed.
  - **`Regery.close` calls `reger.close()` with no clear** (`credentialing.py` `Regery.close`), so the temp Reger directory **survives**. Reproduced: `/tmp/keri_reg_*_test` remained after both closes, and I deleted mine by hand.
  - Legacy `init --temp` closes only `hby` (`init.py:158`), so it leaks the temp reg directory under `/tmp`.
  - Declare ephemeral allocation and cleanup intent. Either close the Reger with `clear=True` when temp, which is a public `LMDBer.close(clear=…)` parameter, or declare the leftover. The architect decides whether to match legacy here.
- **A temp passcode derives a different aeid:** `Habery.setup` stretches the bran with `signer(..., temp=temp)` (`habbing.py:262-271`), and `Salter.stretch(temp=True)` uses the quick method (`signing.py:422-438`). Reproduced: the same passcode gives a **different aeid** for a temp store than for a persistent store. That is fine for ephemeral stores, but a temp result must never be presented as matching or reusable for a persistent store.
- **Stable existing reuse** stays on the Q2 sequence: closed construction, readonly phase, then writable reopen of the same objects. Per R1, `--temp` is never valid there.

---

## Addendum B (re #1880 and #1869): preset-path reuse, empty headDirPath, and a frozen cf.get facade

### B1. Correction to O1 (architect #1880 is right)

hio `Filer.reopen` (`filing.py:212-225`) calls `remake` only when `not self.path or not os.path.exists(self.path) or not reuse`. With a preset existing `.path` and `reuse=True`, it **skips `remake` entirely**, including the chmod at `:400` and the alternate selection. A filed store instead gets `ocfn(self.path, mode)`.

The accepted `ReadSession.open` presets `store.path = sp.path` before `reopen(readonly=True, reuse=True)` (`keripy-wt-core storage.py:133-141`). It therefore does **not** chmod while the store is stable.

My O1 reproduction used `path=None` (a different call sequence), so **O1 does not apply to the accepted ReadSession**. Reproduced (`w34/preset.py`): a Keeper with a preset path and readonly reuse left a `0755` directory at `0755`.

To keep the transition chmod-free as well, apply the same preset `.path` plus `reuse=True` to the writable `ks.reopen`/`db.reopen`/`reg.reopen` in Q2 step 5. `remake` then runs only if the path vanished between the phases. That is a race, and should be treated as `changed/unknown`.

### B2. Preset-path reuse for the Configer (stronger than the Q1 branch table)

For an **existing** frozen config file (F1 or F3), set `cf.path = frozen_path` and call `cf.reopen(reuse=True)`. hio then opens exactly that file through `ocfn(path, "r+b")`, with **no chmod, no alternate selection, and no F5/F6 behaviour**. An unreadable file raises `PermissionError` at that call, before any store is opened.

Reproduced:
- preset and reuse gave `opened True`, mode `0o644` unchanged, and the same path;
- an unreadable preset gave `PermissionError`.

This removes O2 for existing files. Only F2/F4 (creation of a new empty file) still go through `remake`, which recomputes the path from name/base/head and chmods the new file. Assert `cf.path == frozen path` afterwards.

### B3. Empty `headDirPath` is not `None` (`[code] Documented`, Reproduced)

`Filer.__init__` keeps `headDirPath` whenever it `is not None` (`filing.py:91-…`), and `remake` substitutes `HeadDirPath` only for `None`. So `headDirPath=""` gives `abspath(join("", "keri/cf", base, name))`, which is **relative to the process CWD**. Reproduced: `Configer(headDirPath="")` opened `<cwd>/keri/cf/e.json`.

Legacy `init --config-dir ""` passes `""` through (`init.py:105-111`). The accepted `_config_claim` (`runtime.py`) uses `config_dir if config_dir else HeadDirPath`, which maps `""` to `/usr/local/var`, **a different file**.

Recommendation: either refuse an empty `--config-dir` before effects, or model it as CWD-relative in both the claim and the plan. Never let `""` collapse into the default.

### B4. Frozen `cf.get` facade for `Habery(cf=…)` (#1869)

**Every Configer access in the selected graph** (`[code] Documented`, from a `grep` of `cf.<attr>`, `if self.cf` and `cf=` in `habbing.py`, plus the `cf=self.cf`/`.cf.` users across `src/keri`):

| Use | Site | Facade needs |
|---|---|---|
| `Habery.reconfigure` | `habbing.py:851` `self.cf.get()` | `get()` with no args |
| `Hab.reconfigure` (from `Hab.make` only) | `habbing.py:1198` | `get()` |
| `Hab.incept` guard | `habbing.py:2939` `self.cf.opened` | `opened` truthy |
| `GroupHab.incept` guard | `habbing.py:3744` | out of scope (group) |
| `makeHab(cf=None)` passes `self.cf` | `habbing.py:401` | passthrough only |
| `Habery.close` | `habbing.py:764-765` `if self.cf: self.cf.close(clear=self.cf.temp)` | truthiness, `temp`, `close(clear=…)` |
| `Kevery` → `Kramer(cf=cf)` | `eventing.py:4231-4233` | Habery builds `Kevery` without `cf`, so it is not reached |
| `setupWitness` `cf=hby.cf` | `indirecting.py:75` | witness graph, not reached |

No `isinstance(…, Configer)` check exists in `src/keri` (grep: none). `Signator` and `loadHabs` pass `cf=self.cf` into `Hab` constructors, which only store it.

**Conclusion:**
- A CLI-owned facade exposing `get()` (returning a deep copy of the frozen decoded dict), `opened = True`, `temp = False` and a no-op `close(clear=False)` covers the whole selected graph (Habery setup, Signator, loadHabs, `makeHab`/`Hab.make`/`incept`, `rotate`, `interact`, `close`).
- It needs no monkeypatch and no copied initializer. It is duck typing against the attributes keripy actually reads.
- The real pinned Configer stays independently owned: open it with B2 or create it (F2/F4) after consent, then close it.
- Because the facade's `close` is a no-op, `Habery.close` cannot close or clear the real file.

**Caveats:**
- **The interface is inferred from a grep at c8:** any keripy update must re-run the access grep. Treat this as a pinned compatibility check (`[code] Inferred`, complete only for c8).
- **Legacy parity:** in legacy code `reconfigure` re-reads the file twice in one setup (`318`, `361`). The facade returns the same frozen content both times, which only differs if the file changes mid-setup. Under the lease that is the intended freeze.
- **Don't pass the facade where a real file is needed:** it must not be handed to `Regery` (Regery takes no cf), `setupWitness`, or anything outside the table above.

---

## Addendum C (re #1881, #1883, #1890): fresh persistent creation without unclaimed fallback

### Facts

- **Fallback on creation errors** (`[code] Documented`): a first `reopen` of an absent store or file goes through `Filer.remake`. A `makedirs` or `ocfn` `OSError` in the primary branch switches to the alternate (`filing.py:343-374`). `creatable()` predicts the normal case; it cannot rule out every `OSError` (ENOSPC, EIO, a permission change, a race). **The architect is right.**
- **The version is decided before the open:**
  - `LMDBer.reopen` computes `exists = self.exists(name, base)` **before** `Filer.reopen`, and writes `self.version = __version__` only when `not exists or self.temp` (`dbing.py:414-431`).
  - `Filer.exists` checks primary then alternate **directory** existence. With no argument it uses the class `HeadDirPath`, not the instance `headDirPath` (`filing.py:405-475`).
- **Pre-creating the directory breaks Baser** (Reproduced, `w34/fresh.py`):
  - `Baser` → `DatabaseError: Database migrations must be run. DB version None`, because `reload` checks `current` inside `reopen` (`basing.py:1431-1437`). The caller gets no chance to set the version first.
  - `Keeper` → opens, but with `version None`, which is not what legacy creates.
  - Normal fresh opens of both → `version 2.1.0-dev1`.

### Answer

**For LMDB stores (Keeper, Baser, Reger):** c8 has **no** public route that creates *only* the selected path *and* initializes the version. Pre-mkdir plus reuse is not lawful (above). The public `LMDBer.version` setter could repair Keeper and Reger afterwards, but not Baser, so I reject it as non-uniform copied initialization. Options:

- **C1 (recommended, public, no library change):** for a fresh persistent store, **claim both candidate paths** (primary and alternate, as `resolve_store_path` computes them) before any effect.
  1. Open with the plain public constructor (`klas(name, base, temp=False, reopen=True)`, or closed construction plus `reopen()` with **no** preset path).
  2. Then assert `store.path in {primary, alternate}`.
  3. If it equals the predicted path, proceed.
  4. If it is the other claimed candidate, stop: `changed/unknown`, record the actual path.

  Every possible effect, including partial `makedirs` under the primary, then lands on a claimed resource. There is no unclaimed fallback, and no claim is needed after the lock.
- **C2 (gate):** keep fresh persistent `init` legacy or unsupported until a human-approved exact-path creation hook exists. That is a library change under `src/keri/db/`.

**For a fresh Configer (F2/F4):** a Configer has no exists-dependent initialization, so exact-path creation is lawful.
1. `os.makedirs(dirname(frozen), exist_ok=True)`.
2. `fd = os.open(frozen, O_CREAT|O_EXCL|O_RDWR, 0o600)`, then `os.close(fd)`.
3. Optionally `os.chmod(frozen, Configer.Perm)` for legacy mode parity, which is `0o1700`.
4. Preset `cf.path = frozen` and call `cf.reopen(reuse=True)`. That reaches only `ocfn(frozen)` (Addendum B2).

`EEXIST` means the state changed under the lease: abort before stores open. Any `OSError` leaves effects only at the claimed path (`[code] Inferred` from `filing.py:212-225`, `helping.py:371-391`). This is stdlib creation of an empty file at a claimed path, not a copied `remake`. Alternatively apply C1 to the Configer too (claim both, plain `reopen()`, assert). Which one is the architect's choice.

**Temp stores** stay on Addendum A (unique `mkdtemp`, no persistent claims).
