# W-41/Q1 and W-41/Q2: Advisor response on node roots and service lifecycle (ADR-011)

- **Correlations:** W-41/Q1 (#2226, node roots) and W-41/Q2 (#2227, service lifecycle). The request allowed one shared memo. Sections are marked Q1-n and Q2-n.
- **Disposition:** `answer` (source-verified), plus several **human-reserved library-fix proposals** listed in Q1-4 and Q2-8. Nothing here authorizes an edit, lifts a hold or resumes W-12.
- **Decision Owner:** the architect drafts ADR-011. **Human** signs off on any new library hook or default, on witness/demo unholds, and on W-12.
- **Pins:** keripy `c8c1870c60744d505eba82602c83cb4796085f31`; hio 0.7.21 (scratch venv source); Python 3.14.7; lmdb 2.3.0; keri-bible `71fca938cd39`.
  - Every line number is from `git show c8c1870c:<path>` or the installed hio file.
  - The method was source reading only. No store, port, network or signal experiment was run.
  - I did not read the W-37 or W-38 lineage diff for this memo. Where I say an "accepted fix keeps its authority", I am deferring to those reviews, not re-checking them.
- **Markers:** [code], [spec], [proposal], [practice] and [architect], each with a basis of Documented, Reproduced, Inferred or Unknown.

---

# Q1: Isolated node root and companion-store routing

## Q1-1. Inventory of stores and the arguments they receive

Physical path rule [code] Documented, from hio `filing.py:remake`:
- **Primary path:** `abspath(expanduser(join(headDirPath, TailDirPath, base, name)))` (`filing.py:325-331`).
- **Temp path:** `tempfile.mkdtemp(prefix=TempPrefix, dir=TempHeadDir)` (295-300).
- **Alternate path:** `join(AltHeadDirPath, AltTailDirPath, base, name)`, where `AltHeadDirPath = expanduser("~")` is fixed when hio is imported (`filing.py:80`).
- **Default head:** `HeadDirPath = /usr/local/var` (75).

### Store classes (every LMDBer/Filer subclass in `src/` at c8)

| Role | Class (file:line) | TailDirPath / AltTailDirPath | Constructor accepts `headDirPath`? |
|---|---|---|---|
| ks | `Keeper` (`app/keeping.py:142`) | `keri/ks` / `.keri/ks` (231-232) | yes (`__init__(headDirPath=None, perm=None, reopen=False, **kwa)`) |
| db | `Baser` (`db/basing.py:167`) | inherits LMDBer `keri/db` / `.keri/db` (`dbing.py:361,364`) | yes (929) |
| reg (TEL) | `Reger` (`vdr/eventing.py:2313`) | `keri/reg` / `.keri/reg` (2372-2373) | yes (2376) |
| acdc reg | `RegBaser` (`acdc/regbasing.py:16`) | `keri/acdc/reg` / `.keri/acdc/reg` (74-75) | yes (78) |
| not | `Noter` (`app/notifying.py:186`) | `keri/not` / `.keri/not` (190-191) | yes (194) |
| mbx | `Mailboxer` (`app/storing.py:18`) | `keri/mbx` / `.keri/mbx` (21-22) | yes (24) |
| cf | `Configer` (`app/configing.py:40`, a Filer) | `keri/cf` / `.keri/cf` (86, 88) | yes |

### Arguments each library construction site passes

**This is the core finding:** most companion stores are constructed without the node's head directory.

| Construction site | Store built | head | base | name | temp | Owner |
|---|---|---|---|---|---|---|
| `Habery.__init__` (`habbing.py:172-189`) | Keeper | **passed** | passed | `name` | passed | Habery when it builds the store; the caller when injected |
| same | Baser | **passed** | passed | `name` | passed | same |
| same | **Configer** | **NOT passed** | passed | `name` | passed | same |
| `Regery.__init__` (`credentialing.py:60`) | Reger | **NOT passed** | passed | Regery `name` | passed | Regery when it builds the store; the caller when injected (`reger=`) |
| `Notifier.__init__` (`notifying.py:354`) | Noter | **NOT passed** | **NOT passed** | `hby.name` | `hby.temp` | Notifier when it builds the store; the caller when injected (`noter=`) |
| `Respondant.__init__` (`storing.py:164`) | Mailboxer | **NOT passed** | **NOT passed** | `hby.name` | **NOT passed** | Respondant when it builds the store; the caller when injected |
| `setupWitness` (`indirecting.py:59`) | Reger | **NOT passed** | **NOT passed** | **`hab.name` (the alias)** | `hby.temp` | setupWitness, closed by `BaserDoer` (`basing.py` BaserDoer exit) |
| `setupWitness` (`indirecting.py:62`) | Mailboxer | **NOT passed** | passed (`hby.base`) | **`alias`** | `hby.temp` | setupWitness when it builds the store, otherwise the caller (`mbx=`). **No doer closes it.** |
| `Verifier.__init__` (`vdr/verifying.py:125`) | Reger | NOT passed | NOT passed | `hby.name` | `hby.temp` | Verifier when it builds the store |
| `Tever`/`Tevery` defaults (`vdr/eventing.py:831, 1587`) | `Reger()` | none | none | default | default | must always be injected in practice |
| `registering.py:30` | RegBaser | via `**kwa` | via `**kwa` | via `**kwa` | via `**kwa` | the caller |

Basis: [code] Documented.

Consequences (Inferred from those rows):
- (a) Passing `headDirPath` only to `Habery` leaves **cf, reg, not and mbx outside the node root**. They go to `/usr/local/var/keri/<role>/…`, or to `~/.keri/<role>/…` after fallback.
- (b) The witness Reger and Mailboxer are keyed by **alias, with no base** (the Reger) or by **alias plus base** (the Mailboxer). Two nodes that share a HOME and an alias but differ in `--name` or `--base` would **share the same `keri/reg/<alias>` LMDB**. Per the request: never infer a namespace from `db=hby.db`. Here `Reger(db=hab.db)` only binds a reference to the Baser for lookups; it does not place the Reger under the Baser.

## Q1-2. Proposed logical root versus the physical layout

- **A flat `<root>/{ks,db,reg,not,mbx,cf}` layout is not reachable through public APIs.** The tail is a class attribute (`TailDirPath`), and `remake` always joins it. With `headDirPath=R` the physical layout is:

  ```
  R/keri/ks/<base>/<name>/        (Keeper LMDB dir)
  R/keri/db/<base>/<name>/        (Baser)
  R/keri/reg/<base>/<name>/       (Reger)
  R/keri/acdc/reg/<base>/<name>/  (RegBaser, if used)
  R/keri/not/<base>/<name>/       (Noter)
  R/keri/mbx/<base>/<name>/       (Mailboxer)
  R/keri/cf/<base>/<name>.json    (Configer, filed)
  R/run/                          (new; CLI-owned; no library store)
  ```

  [code] Documented composition. Changing the tail would need a class subclass or a global mutation, which the request rules out.
- **Recommended interpretation [architect proposal]:**
  - The logical roles `ks/ db/ reg/ not/ mbx/ cf/` are **names in the plan only**.
  - The physical contract is "every store's `headDirPath` equals R, its tail is the class default, and `base` and `name` are the profile's values".
  - `run/` sits beside `keri/` and is owned by the CLI.
  - ADR-011 should draw the real layout.
- **`name` must stay relative.** `remake` raises `FilerError` for an absolute name (`filing.py:291-292`).

## Q1-3. Fallback outside the root

What does happen [code] Documented, hio `filing.py:remake`:

| Case | Behaviour |
|---|---|
| Primary missing, create succeeds | Creates under R. |
| Create raises `OSError` | Switches to `AltHeadDirPath` (`~`) + AltTail, outside R and outside the node (filing `remake`, `except OSError` at 354). |
| Primary exists but is not R/W | Switches to the alternate (`os.access` check at 377). |
| Alternate exists while the primary is unreadable | `file=None` for Configer (F6, recorded as fact F-27). |

What prevents it:
- **Nothing in the library.** An explicit head does not disable the fallback.
- The accepted W-34 rules prevent it in the CLI:
  - for existing stores, preset `.path` plus `reopen(reuse=True)`, which skips `remake` entirely;
  - for cf, the explicit pre-effect selection plus O_EXCL.

  These are stable-path rules, not atomic no-create.

**Fresh stores (D-INIT-FRESH-PATH):**
- There is **no public exact-fresh-path LMDB route** (my W-34 Addendum C).
- A fresh node root needs remake-created stores, so they are exposed to the `OSError` → `~` fallback.
- Pre-creating the directory is not a workaround:
  - `LMDBer.reopen` computes `exists` before remake and writes the version only when it did not exist;
  - so a pre-made directory makes Baser raise `DatabaseError` and leaves Keeper's version `None` (established W-34 evidence).

Recommendation:
- Until a human-approved exact-fresh-path hook exists, **creating a new isolated node stays gated** under D-INIT-FRESH-PATH.
- ADR-011 can define the root contract and existing-node startup (every store present, preset and reused), but not first creation.
- After any remake, validate that the post-open `.path` is under R. Treat anything else as a refused or changed effect. This is a check after the fact, not prevention, so it cannot replace the hook.

## Q1-4. New library-fix candidates (all human-reserved proposals)

Every row must keep the default compatible: `None` keeps today's behaviour exactly.

| # | Owner, file | Proposed public change | Why |
|---|---|---|---|
| L-1 | `Habery.__init__`, `app/habbing.py` | Forward the existing `headDirPath` to the **default Configer** (`Configer(..., headDirPath=headDirPath)`), or add a separate keyword-only `cfHeadDirPath=None` | Today only an injected cf can live in R. **Caution:** forwarding by default changes where existing callers that pass `headDirPath` find their config. That is a behaviour change, so the opt-in keyword is safer. `habbing.py` is a human-reserved file. |
| L-2 | `Regery.__init__`, `vdr/credentialing.py:60` | Add keyword-only `headDirPath=None`, passed to the default Reger | The registry store lands outside R. |
| L-3 | `Notifier.__init__`, `app/notifying.py:354` | Add keyword-only `headDirPath=None` and `base=None`, passed to the default Noter | It has neither head nor base today. |
| L-4 | `Respondant.__init__`, `app/storing.py:164` | Add keyword-only `headDirPath=None`, `base=None` and `temp=None`, passed to the default Mailboxer | It has none of them today. |
| L-5 | `setupWitness`, `app/indirecting.py:59-62` | Accept injected `reger=None` (as it already accepts `mbx=`) and keyword-only `headDirPath=None`. The defaults keep today's alias-keyed names | Lets the CLI own and place the witness Reger and Mailboxer. **Do not change the default name keys**: that would orphan existing witness registries and mailboxes (see Q1-5). |
| L-6 | `setupWitness` | Close or own on partial start (see Q2-1). At minimum, return or expose created owners so the caller can close them | Today a `RuntimeError` on bind leaks the opened Reger, Mailboxer and HTTP server. |
| L-7 | hio / `LMDBer` exact-fresh-path (a hio change is a new-dependency question) | A public "create exactly here or fail" route with no alternate fallback | Required for creating a new node (D-INIT-FRESH-PATH). Out of W-41's docs-only scope; needs its own ADR. |

The architect's **CLI-only alternative**, which needs no library change: inject every companion store yourself (`Habery(ks=, db=, cf=)`, `Regery(reger=)`, `Notifier(noter=)`, `Respondant(mbx=)`, `setupWitness(mbx=)`) with explicit `headDirPath`, `base` and `name`. This covers everything **except the witness Reger** (setupWitness has no `reger=` parameter). So L-5's `reger=` is the one hook the witness path cannot avoid. [code] Documented signatures; conclusion Inferred.

Existing accepted fixes (H-14, the escrow and witness-run fixes in W-37/W-38) keep their authority and are not reopened here.

## Q1-5. ADR-008/W-12 dependencies and transition

- A **new** isolated root contains no existing state, so it can satisfy at most the holds that only need clean, exclusive ownership of a fresh node graph. It cannot do even that until L-7 (fresh path) and L-5 (witness Reger ownership) exist.
- A new root **does not touch** the existing data, alias, registry or mailbox problems of a store under `~/.keri` or `/usr/local/var/keri`. Those stay under ADR-008 holds and parked W-12/ADR-009. Choice X stays parked.
- **Silent relocation risk.** The alias-keyed witness Reger and Mailboxer (`indirecting.py:59, 62`) mean that pointing a node at R while leaving these defaults would create *new, empty* `reg/` and `mbx/` stores under R, or under `~`, beside an existing populated legacy store. It would look like a reset. ADR-011 must require that a node either:
  - finds every store of its declared graph present under R (existing-node start); or
  - is a declared fresh creation (gated).

  Never a mix.
- **Sharing.** Two roots must never resolve to the same physical store. Validate the post-open realpaths of every store against R and against each other before readiness. ADR-008 closed claims apply to every resolved path, cf included.

---

# Q2: Infrastructure service startup, readiness and shutdown

## Q2-1. Actual service surfaces at c8

| Role | Runnable server in keripy c8? | Evidence |
|---|---|---|
| **Witness** | **Yes.** `kli witness start` calls `runWitness` (`cli/commands/witness/start.py:105-155`), which calls `setupWitness` (`app/indirecting.py:42-132`), which calls `runController` (`app/directing.py:606-611`, which runs `Doist(limit=expire, tock=0.03125, real=True).do`) | [code] Documented |
| Witness demo | Yes. `kli witness demo` runs six Haberys (`wan`, `wil`, `wes`, `wit`, `wub`, `wyz`) with **fixed salts** and `Configer(headDirPath="scripts")` in one process (`witness/demo.py:45-67`) | [code] Documented. Demo only: fixed salts are not production keys. |
| **Mailbox** | **Not separate.** The only mailbox server is the one built into every witness (`setupWitness` Mailboxer at 62, `HttpEnd(mbx=)`, `Respondant`). `kli mailbox add/list/update/debug` are client commands | [code] Documented. Bible: "The specification has no mailbox" (ch. 11 §9 `#mailbox-status`) [spec via bible] |
| **Watcher** | **No server.** `kli watcher add/list/adjudicate` are client workflows (adjudicate is a one-shot `MailboxDirector` + `Adjudicator`, `app/watching.py:35, 163`). `kli local watch` is a client loop | [code] Documented by file listing and grep for `ServerDoer`/`createHttpServer`; only `indirecting`, `end/ending`, `demo/demoing` and `app/__init__` contain them |
| **Registrar** | **No server.** `kli vc registry incept/list/status` are client one-shots | [code] Documented |

**ADR-011 must not invent watcher, registrar or standalone-mailbox servers.** Only the witness (and the demo) have a public server surface at c8. [code] Documented.

Startup order in `runWitness`, with partial-start failures:
1. A `Keeper(reopen=True)` probe reads `gbls['aeid']`, then closes (113-119). **If the keystore is missing, `Habery(...)` creates a fresh one** (128). That is implicit fresh creation.
2. The custom Configer uses `headDirPath=configDir`, but its alternate is still `~/.keri/cf` (fact from W-34).
3. `Habery` or `setupHby` opens ks, db and cf.
4. `setupWitness`:
   - `habByName(alias)`, otherwise `makeHab(transferable=False)`.
   - Reger opened, then Mailboxer opened.
   - The **HTTP server binds** at `server.reopen()`; on failure it raises `RuntimeError` (`indirecting.py:107-108`). The **TCP server** does the same (116-117).
   - Because binding happens **before HIO starts**, a TCP bind failure leaks the already-open HTTP server, Reger and Mailboxer. Only `hby.close()` runs, in `runWitness` `finally` (`start.py:152-155`).

## Q2-2. HIO and the signals

Doist loop [code] Documented, hio `doing.py`:
- `Doist.do`: `try: enter(); loop { recur(); real-time sleep; break if no deeds or limit expired }` (228-249).
- The inner `except KeyboardInterrupt: break` (250-251) catches only a `KeyboardInterrupt` raised **during `recur` or the sleep**.
- `SystemExit` and `Exception` are re-raised (253-257).
- `finally: self.exit()` (259-260) closes the remaining deeds **in reverse order** with `GeneratorExit`, and each doer's `exit()` runs (447-480).

**SIGINT:**
- Python's default handler raises `KeyboardInterrupt`.
- **During the loop:** the loop breaks, then `exit()` runs, then `ServerDoer.exit` calls `server.close()` (hio `http/serving.py` and `tcp/serving.py` ServerDoer exit), `BaserDoer.exit` closes the Reger, and `HaberyDoer.exit` closes the Habery only if `free` (`habbing.py:990-997`). Then `runWitness`'s `finally` calls `hby.close()`. The Mailboxer is **never closed**.
- **During `enter()` or the synchronous setup before `do()`:** the exception propagates. `exit()` still runs for any deeds already entered, then `runWitness`'s `finally` runs. `logger.critical` does not run, because `except Exception` does not catch `KeyboardInterrupt`.
- Basis: [code] Documented, with the path consequences Inferred.

**SIGTERM:**
- At c8 neither keripy `src/` nor hio `base/doing.py` installs a handler. A grep finds `signal` only in hio `multidoing.py` (Boss/Crew, not used here). The current upgraded CLI (worktrees, `kli.py:445`) installs a flag-only handler **for SIGINT only**.
- So SIGTERM takes Python's **default disposition: immediate process termination**. No `finally`, no `Doist.exit`, no `close()`.
- Effects: the kernel releases flocks and sockets. LMDB keeps committed transactions and loses uncommitted ones. No terminal record is written. This is **not** like `KeyboardInterrupt`.
- Basis: [code] Documented absence of a handler; OS and LMDB consequences Inferred.

Proposed flag-only stop. This is a CLI orchestration change with **no library hook**:
- Install flag-only handlers for **both SIGINT and SIGTERM** for the duration of the service run, and restore them afterwards (extending the ADR-005/W-16 pattern).
- Drive the loop with the public **`Doist.enter()` / `Doist.recur()` / `Doist.exit()`** (all public methods of hio `Doist`, used by `do` itself) inside a CLI loop that:
  - checks the stop flag between recurs;
  - keeps the same real-time tock;
  - always calls `exit()` in `finally`.
- This makes a stop a graceful drain at a recur boundary. It never interrupts a doer mid-recur, so existing commit boundaries are kept. [architect proposal]
- Alternative: a stop-observer doer that raises a dedicated exception. `Doist` re-raises `Exception` after `exit()`, so cleanup still runs, but this leaves an error to relabel. The `enter`/`recur`/`exit` loop is cleaner.

## Q2-3. Readiness predicate

Readiness means **all** of the following hold. Each item names its evidence.

1. **Stores admitted and open** under R: ks, db and cf through the W-34 route; the Reger and Mailboxer opened by the CLI and injected (L-5). Post-open realpaths are under R, distinct from each other, and claimed under ADR-008.
2. **Intended AID loaded and valid:**
   - `hab = hby.habByName(alias)` already exists, because creating the witness AID at startup is a fresh-creation effect and stays gated;
   - `hab.accepted` is true;
   - **`hab.kever.prefixer.transferable is False`**. This is required by doctrine: "A witness AID 'MUST be non-transferable…'" (keri-bible `03-key-management-and-identifier-lifecycle.md#witnesses-non-transferable`, citing KERI spec L353, L1252) [spec via bible].
   - **c8 gap:** `setupWitness` reuses an existing alias **without checking transferability** (`indirecting.py:53-55`). It forces `transferable=False` only when it creates the hab. [code] Documented. Readiness must refuse a transferable alias.
3. **Listeners actually bound:** `server.reopen()` returned truthy for HTTP and for TCP if enabled (`indirecting.py:107, 116`). Report the actually bound port as observed from the server or socket, not the requested value. Whether hio exposes the bound port after binding port 0 is **Unknown**; verify on the server object before offering ephemeral ports.
4. **All mandatory doers entered:** `Doist.enter()` returned without an exception. Enter order follows the doers list order (hio `Doist.enter`, `doing.py:323ff`; order Inferred from the iteration).
5. **Owner registry established:** every resource above has an independent closer registered before the ready record is written.

**Not readiness:** a returned doer, a PID, elapsed time, or "listening" alone. Local readiness is **not remote acceptance or receipt quorum** (Q2-7).

States:
- `starting` → `ready` → (`stop-requested` | `duration-expired` | `post-ready-failure`) → `draining` → terminal.
- `startup-failure` goes straight to `draining` and then to the terminal record.
- Do not write a success terminal record until the loop has exited, every doer has exited and every resource and lease is closed.

## Q2-4. Budgets

- **`--startup-timeout`:**
  - Startup is **synchronous Python before HIO runs**: store opens, passcode stretch, hab lookup, binds. A timeout cannot pre-empt those safely.
  - Recommend a **deadline checked at phase boundaries** (after each store opens, after the AID check, after each bind, after `Doist.enter`). If it expires, drain and report a startup timeout.
  - Document it as non-pre-emptive. No threads and no signals to enforce it.
- **`--duration`:** maps naturally to `Doist` limit semantics (the loop breaks on `tymer.expired`, then `exit()` runs). Implement it in the CLI loop of Q2-2, so the drain path is the same as for a stop.
- **Do not reuse or reinterpret the existing one-shot `--timeout`**, whose typed one-shot default is 30 s. Refuse `--timeout` on the service leaf as an unsupported control (usage/2) rather than mapping it, so existing invocations are never silently reinterpreted.
- `runWitness`'s `expire` (default 0.0, which means no limit) is a legacy-only parameter. Do not surface it.

## Q2-5. Lock, PID and readiness-file safety

- **LMDB does not stop two processes from opening the same environment.** LMDB is multi-process by design. keripy adds no per-node lock. Two `kli witness start` runs on the same name share the stores; only a port conflict stops the second. [code] Documented absence in keripy; LMDB semantics Inferred.
- So the **node lease must be the ADR-005/008 stable flock**: one lock file per node root under `R/run/`, created once and **never unlinked**, held from before the first store open until after every close.
- A PID file is **advisory metadata only**:
  - Write it after the lease is acquired, with an atomic write-temp + `fsync` + `rename`, with `O_NOFOLLOW`/`openat`-style checks on `R/run/`.
  - Remove it in `finally`.
  - Never `kill` a PID read from a file. Liveness is answered only by attempting the flock (held means live).
  - Include a start generation (a random nonce plus the start time) so stale metadata is recognisable.
- **Path or symlink swaps:** realpath-check `R/run/` and the lock inode against the values recorded at acquisition, before readiness and before cleanup.
- **Concurrent starts:** the second start fails to get the flock and refuses (busy/stale class per ADR-005). It never deletes metadata or the lock.

## Q2-6. Ready data and the ready file

- Do **not** add a top-level NDJSON `ready` event or new envelope fields (ADR-001 is frozen).
- Emit readiness as **ordinary item data** of a versioned domain object, then one terminal record at the end. Suggested object, for the architect to finalize:

  ```
  {"schema": "keri.node.ready/1",
   "pid", "generation",
   "aid": <hab.pre>,
   "ports": {"http": <bound>, "tcp": <bound|null>},
   "oobis": [<witness-role OOBI URLs for aid>]}
  ```

- The same object, alone, is written to `--ready-file`, atomically, only after the Q2-3 predicate holds. It is removed or truncated on drain, so a stale ready file never survives a stopped node. If the process is killed (for example by SIGKILL), the generation nonce lets readers detect staleness.
- **Where each value comes from:**
  - `aid` from `hab.pre`;
  - ports from the bound sockets;
  - `oobis` built from the node's own configured or bound endpoints, **never** from config text taken verbatim.
- No secrets, no passcodes and no raw exceptions. URLs only as constructed public OOBI URLs.

## Q2-7. Doctrine on protocol-only coordination

All citations are keri-bible `71fca93`, with the bible's own markers.

- **Discovery is separated from trust; OOBIs are untrusted.** "an OOBI itself is not trusted but MUST be verified..." and "KERI does not, therefore, need its own dedicated discovery network; OOBIs with URLs will do." [spec, KERI spec L2629/L2635 via `bible/01-foundations-and-worldview.md#discovery-vs-trust` and `bible/11-infrastructure-and-operations.md#oobis-will-do`]
- **Separated control over shared data; the controller chooses witness hosting; the validator controls watchers.** [spec, KERI spec L43/L45 via `bible/11-infrastructure-and-operations.md#role-split`]
- **KAWA is controller-scoped, not global consensus.** [via `bible/02-security-model-and-threat-posture.md#kawa`, quoting background.md, a [proposal]/analysis-class source]
- **The arithmetic** is the only normative pool content. [spec L1866 via `bible/11…#kawa-arithmetic`]
- **The controller must propagate events widely enough to prevent eclipse.** [spec L1638 via `bible/11…#eclipse-validator`]
- **Mailboxes are not a spec concept.** keripy bundles one into each witness. [spec absence + code via `bible/11…#mailbox-status`, `#mailbox-conflation`]. I cite only the spec and keripy-code sentences of those sections and skip their agent-product passages, per my role constraint.

What follows for ADR-011 [architect proposal, doctrine-consistent]:
- Isolated nodes interact **only** through KERI messages sent to network endpoints and discovered through OOBIs, never through another node's LMDB, a shared store directory or a shared cf.
- A node's readiness is a **local** fact. It is not a receipt, not witness agreement (toad), not delegation approval and not watcher confirmation.
- Witness receipt, all-witness and delegation semantics are unchanged.

## Q2-8. Library hooks versus CLI orchestration

| Item | Kind | Human sign-off? |
|---|---|---|
| SIGINT/SIGTERM flag handlers; `Doist.enter/recur/exit` loop; deadlines; duration | CLI orchestration only | Yes, as ADR-011 sign-off. No library change. |
| Readiness predicate, owner registry, flock lease, PID/ready-file publication | CLI orchestration only | Yes, as ADR-011 sign-off. |
| `setupWitness(reger=…, headDirPath=…)` (L-5); partial-start ownership (L-6) | **Library hook** in `app/indirecting.py` | **Yes, a separate human-reserved library change** |
| Head propagation in Regery, Notifier and Respondant (L-2 to L-4); Configer head in Habery (L-1, a reserved file) | **Library hook** | **Yes** |
| Refuse a transferable existing witness alias | CLI readiness check now; optionally a library guard in `setupWitness` later | The CLI check needs ADR sign-off; a library guard needs a separate sign-off. |
| Exact-fresh-path creation (L-7) | hio/LMDBer; possibly a new-dependency question | **Yes; its own ADR** |

## Spec-vs-keripy gaps

- **G-1 (doctrine vs code):** the spec requires a non-transferable witness AID. c8 `setupWitness` enforces that only when it creates the hab, and does not check a reused alias (`indirecting.py:53-55`). It is not a silent conflict, because the creation path is correct, but the reuse path can violate the spec. **Surface it in ADR-011.**
- **G-2 (spec silent, code opinionated):** the spec has no mailbox. keripy builds one into every witness, and `MailboxDirector(witnesses=True)` polls witnesses as mailboxes (bible ch. 11 §9). ADR-011 should state that a witness node includes a mailbox at c8 **as implementation behaviour**, not as a protocol role.

## Pitfalls and unknowns

- **U-1:** whether hio's `Server` exposes the actually bound port after binding port 0. This is Unknown; verify before supporting ephemeral ports.
- **U-2:** the exact interaction of `HaberyDoer.exit` with `runWitness`'s `finally` double close (`free=True` path, then `hby.close()` again). Probably idempotent, but Unknown; the new CLI should use single ownership anyway.
- **P-1:** `runWitness` creates a fresh keystore when none exists (`start.py:128`). An upgraded `witness start` must refuse this as fresh creation (D-INIT-FRESH-PATH) unless that path is approved.
- **P-2:** the demo's fixed salts and `headDirPath="scripts"` config are relative to the CWD. Never treat the demo as an isolation reference.

## Minimal validation (later, fully isolated)

Precondition for every step: HOME, every primary/alternate/custom/cf/mailbox root, `TempHeadDir` and `AltHeadDirPath` must point at scratch **before** importing hio or keri, because `AltHeadDirPath` is fixed at import. Use loopback-only, disposable ports.

1. Construct the witness graph with an explicit R and every store injected. Assert that every `.path` realpath is under R and that `~/.keri` is untouched.
2. Make the second bind fail. Assert which owners stay open today (documents L-6), and that the CLI's owners close them all.
3. Send SIGINT and SIGTERM separately, both with and without CLI handlers. Record the terminal record, which `exit()` calls ran and the lease release.
4. Start twice on one root. The second start gets busy from the flock, before any store is opened.
5. Use a transferable existing alias. Readiness refuses it.

## Risk if wrong

- **The Q1 head-propagation gaps are ignored:** "isolated" nodes silently share `~/.keri/reg/<alias>` and mailbox stores. That is cross-node state sharing, which violates the doctrine of separated control. **High.**
- **SIGTERM is assumed graceful:** no terminal record, uncommitted work lost, operators misled. **Medium.**
- **Readiness is taken as remote acceptance:** clients assume receipts or quorum exist. **High doctrinal error.**

---

## Addendum A: the architect's source leads #2232 and #2238 (verified)

**A-1 (Q1-3, fresh-path existence check; #2232). Confirmed, and it is worse than a fresh-path gap.**
- `LMDBer.reopen` computes `exists = self.exists(name=self.name, base=self.base)` (`dbing.py:438`) **without** `headDirPath`.
- `Filer.exists` then defaults to the **class** `HeadDirPath` (hio `filing.py:438-439`). It checks that primary path, and failing that the **alternate** `AltHeadDirPath` path (`filing.py:462-467`).
- `LMDBer.reopen` then writes the version only `if opened and not readonly and (not exists or temp)` (`dbing.py:458-459`).
- Basis: [code] Documented throughout; the consequences are Inferred and **not reproduced**.

Consequences for a store at a custom head R:
- **(i) Fresh store in R, while a store with the same `name`/`base` exists in the default or `~/.keri` root:** `exists=True`, so the **version is not written** into the new R store. For Baser, `reload()` then fails its `current` check with `DatabaseError("Database migrations must be run…")` (`basing.py:1437-1438`). Keeper is left with version `None`.
- **(ii) Existing R store, with no same-name store in the default roots:** `exists=False`, so every writable reopen **re-stamps `__version__`** on an existing R store. That can hide a needed migration.

So the version initialisation for any custom-head LMDB store depends on unrelated default-root state. Preset/reuse and pre-mkdir prove nothing about it (agreed).

New library-fix candidate, human-reserved:
- **L-9:** in `LMDBer.reopen` (`db/dbing.py`), check existence with the instance's own resolved path. For example, test `os.path.exists(self.path)` before remake when a preset path is used, or pass `headDirPath=self.headDirPath`.
- Default compatibility: a behaviour change only for custom-head callers, which is exactly the bug.
- `db/` is human-reserved.
- This joins L-7 (exact fresh path). Until L-7 and L-9 exist, **creating a fresh custom-root store stays gated**.
- An existing-root start must refuse any writable open whose effect would re-stamp the version of an existing store. In practice: read `__version__` readonly first, and treat a mismatch as an effect that needs migration, not as something to stamp over.
- Proposed validation (scratch, isolated): create a default-root store `X`, then a fresh R store `X`, and check the version row. Then repeat with no default store and an existing R store, and observe the re-stamp.

**A-2 (Q2-3, binding happens twice; #2238). Confirmed; this corrects Q2-3 item 3.**
- `setupWitness` binds through `server.reopen()` and checks the result (`indirecting.py:107, 116`).
- Then **`ServerDoer.enter` calls `self.server.reopen(temp=temp)` again** (hio `tcp/serving.py:1058`, `http/serving.py:1344`) **and ignores the return value**.
- hio TCP `Server.reopen` is `self.close(); return self.open()` (`tcp/serving.py:157-160`): a real close and rebind.
- Effects:
  - a short window with no listener;
  - a rebind that can fail **silently** at `Doist.enter`;
  - with port 0, possibly a **different** port from the one observed during setup.
- Basis: [code] Documented; consequences Inferred.
- **Correction:** readiness must be observed **after `Doist.enter()`**, from the live server sockets: still listening, with the actual bound address and port read from them. The `setupWitness` check alone is not readiness. If the bound port cannot be read after enter, port 0 stays unsupported (this resolves U-1 against port 0 for now).

**A-3 (bind host; #2238). Confirmed.**
- `setupWitness` hard-codes the hosts:
  - HTTP binds `"0.0.0.0"` (`"127.0.0.1"` on Windows) (`indirecting.py:46-48`);
  - TCP binds `host=""` (all interfaces) (`indirecting.py:115`).
- There is no host parameter. Root isolation is not network isolation: every node listens on all interfaces.

New library-fix candidate, human-reserved:
- **L-8:** add keyword-only `httpHost=None` and `tcpHost=None` to `setupWitness`. `None` keeps today's hosts exactly.
- The advertised address is separate from the bind address. A witness's OOBIs come from its stored location records: the `loc` scheme replies built from config `curls` in `Hab.reconfigure`, `habbing.py:1198-1225`. They do **not** come from the bind.
- So the readiness `oobis` field must be built from the advertised location records, and readiness must check that each advertised port equals an actually bound port. If they differ, refuse readiness rather than publish an OOBI that will not resolve.

Q2-8 gains rows L-8 (library hook; human sign-off) and L-9 (library `db/`; human-reserved). The CLI-only parts (observing readiness after enter, the advertised-versus-bound check) need ADR sign-off only.

---

## Addendum B: W-41/Q3 clarification (#2275)

**B-1. The witness's self-discovery URL is `{url}/oobi/{hab.pre}/controller`.** Disposition: answered. Decision owner: architect.

What c8 does:
- [code] Documented: c8 `cli/commands/oobi/generate.py:68-75` builds the own-endpoint OOBI as `{url}/oobi/{hab.pre}/controller`. The URL comes from `hab.fetchUrls(eid=hab.pre, …)`, i.e. this AID's own location records. If there are none, it prints "does not have any controller endpoints" and returns.
  - Note: the architect cited 75-82 from the `keripy-wt-arch` copy. At c8 the controller branch is 68-75 and the witness branch is 55-67.
- [code] Documented: the `witness` role (`generate.py:55-67`) prints `{witurl}/oobi/{hab.pre}/witness`. That describes **another** AID (`hab.pre`) as reached through each of its witnesses (`hab.kever.wits`). It is not a witness's self-OOBI. A witness AID has no witnesses of its own, so `generate --role witness` exits -1 for it (line 56-58).
- [code] Documented: the records the controller URL needs are created by `Hab.reconfigure` (`habbing.py:1198-1225`). Only when the config file has an entry for the alias with `dt` does it make `makeEndRole(eid=self.pre, role=controller)` plus one `makeLocScheme` per `curls` entry.
- [code] Documented: `setupWitness` serves the route through `loadEndingEnds(app, hby=hby, default=hab.pre)` (`indirecting.py:69`). `OOBIEnd.on_get` (`end/ending.py:535-594`) does three things:
  - it returns 404 unless `aid` is in `kevers` and the event is `fullyWitnessed`;
  - for its own prefix it uses `hab = hby.habs[aid]` and `hab.replyToOobi(aid, role=…)`;
  - with no aid (blind `/oobi`) it uses `default=hab.pre`.
- [code] Documented: keripy's own demo config `scripts/keri/cf/demo-witness-oobis.json` and `scripts/demo/basic/clean.sh:18-22` use `http://127.0.0.1:564x/oobi/<witness pre>/controller` as witness OOBIs.

Inferred, not reproduced:
- A witness with no witnesses has `toad=0`, so `fullyWitnessed` (`basing.py`, about 2071-2073: `not len(wigers) < toad`) is True.
- If the `dt`/`curls` config entry is missing, `/oobi/<pre>/controller` can still return 200 with only the KEL replay: `replyEndRole` replays `cid`'s KEL before the end records, and has no location record to add. That OOBI resolves the KEL but does not advertise an endpoint.
- **Readiness should therefore require:**
  - an enabled or allowed `ends[(pre, controller, pre)]` record;
  - at least one `locs` record for `pre`;
  - each advertised port equal to a port actually bound after `Doist.enter` (A-2/A-3).
- The ready object's `oobis` should then be `[f"{u.rstrip('/')}/oobi/{pre}/controller" for each advertised http(s) loc]`.

Spec status:
- [spec]: Unknown at this pin. In keri-bible `71fca938cd39` the only hits for the literal `/controller` path are in Signify/KERIA passages (`bible/03`), which are excluded, so I cite nothing from them.
- `bible/11#oobis-will-do` supports URL OOBIs in general, not this exact path. No Spec-vs-keripy gap is claimed; the URL form is keripy practice ([code]/[practice]).

**B-2. L-9 must test whether the store itself exists. Agreed; this corrects A-1.**
- [code] Documented: hio `Filer.exists` falls back to `AltHeadDirPath` and its `altTailDirPath` **whatever `headDirPath` is passed** (`filing.py:462-467`). Passing `headDirPath=self.headDirPath` would still let a `~/.keri` store with the same `name`/`base` count as "exists".
- L-9 must therefore decide from the instance's own resolved target before `super().reopen` (which may mkdir it). The test should be `data.mdb` existing in that LMDB directory, not the directory itself, because a pre-made directory is not a store.
- Still `db/`, still human-reserved.

**B-3. Reading the version first does not prevent the write. Agreed; this corrects A-1's interim mitigation.**
- [code] Documented: the `version` setter always calls `setVer` (`dbing.py:478-488`), and `setVer` opens a write transaction with `cursor.replace(b'__version__', val)` (`dbing.py:519-529`). Neither compares the value first.
- So when `exists` is False, a writable reopen always commits a write transaction, even when the stored version already equals `__version__`. A readonly pre-read can only *detect* a mismatch and refuse. It cannot avoid the write.
- I withdraw A-1's wording that suggested a pre-read made existing-root writable opens acceptable. **Gating writable opens of existing custom-root stores on L-9, as well as fresh creation on L-7, is correct** (matches #2270).

---

## Addendum C: W-41/Q3 items 2-4 (#2278, #2280; request file `W-41-Q3-readiness-and-graph-request.md`)

Addendum B answers item 1 (self-OOBI). For item 3 (L-9), **B-2 and B-3 stand, with these additions:**
- [proposal]: the exact-target check covers existing opens as well as fresh ones.
- If the admitted target's `data.mdb` disappears between admission and open, refuse. Never fall back to remaking it or to an alternate root.
- Agreed that defaults stay byte-for-byte unchanged only through an **opt-in** path. A global `exists` fix would also change the case where a default-primary store is created beside an existing alternate (`~/.keri`) store. That case today is silently "exists" (no version stamp) because of `filing.py:462-467`. [code] Documented; consequence Inferred.

### C-1 (item 2): diagnostics the `setupWitness` graph still reaches outside ADR-010

Method:
- I grepped the c8 sources for `print(`, `traceback.`, `logging.` and ogler `logger.` in each module the graph constructs, then checked whether each site is reachable from the c8 wiring.
- ADR-010/W-38 (`b927de98`) changes only the 14 sites in `W-38-evidence.md`.
- Basis: [code]. Each site's location is Documented; "reached" is **Inferred** from the wiring and was not executed.

**(a) Sites ADR-010 covers but `setupWitness` cannot select (reached, default presentation only).**
- `setupWitness` builds `clienter = Clienter()` and `Oobiery(hby=hby, clienter=clienter)` with no `diagnostic=` (`indirecting.py` about 65-66).
- Under ADR-010, Oobiery passes a sink only to a Clienter **it builds itself**.
- So in the witness graph every ADR-010 Oobiery/Clienter site keeps its default output:
  - B3/B4/B5/B6 prints at `oobiing.py:487/503/509/625`;
  - L5 `logging.info` at `oobiing.py:445` (stdlib; triggers `basicConfig`, F-28);
  - L4 logger;
  - B8 print at `httping.py:261`.
- All are reached only when this node resolves OOBIs (`oobiery.doers` are in the doer list).

**(b) Print sites outside ADR-010.**

| Site | Where | Phase | Reached? |
|---|---|---|---|
| `indirecting.py:192` `print("Witness", name, ":", pre)` | `WitnessStart.start` | startup, every run | yes |
| `forwarding.py:531` `print("error with message, nothing to forward", ked)` | `ForwardHandler.handle` (the witness Exchanger's only handler) | failure, on a `/fwd` exn with an empty payload | yes, peer-triggerable |
| `vdr/eventing.py:1401` `print("BAK :", bak)`, once per backer | `Tever.valAnchorBigs`, called from `Tever.__init__`/`update` (852, 1022, 1193) | **normal path**, for any TEL event with backers | yes, through the HTTP parser's `tvy` (`indirecting.py:85`) and the TCP `Reactant`'s `tevery` (`directing.py:476`); peer-triggerable |
| hio `http/serving.py:690` `environ['wsgi.errors'] = sys.stderr` | WSGI environment for every falcon request | failure: falcon's default handler for an uncaught responder exception writes to `wsgi.errors` | likely; falcon side is **Unknown** at this pin (not read) |

**(c) Not reached in the witness graph (Inferred):**
- `oobiing.py:221`: `OobiRequestHandler` is not registered; the Exchanger has only `[forwarder]`.
- `oobiing.py:715/730`: no `Authenticator` is built.
- `agenting.py:115`: no `Receiptor` is built.
- `indirecting.py:779` (`Poller.eventDo` traceback): no `MailboxDirector` or `Poller` is built.
- `vdr/verifying.py:222/232`: no parser in the graph gets `vry=`.
- `basing.py:1481-1539`: these are `migrate`/`_trimAllEscrows` prints; reopen never migrates, it raises `DatabaseError`.

**(d) ogler `logger.*` sites** (about 290 across eventing, parsing, routing, exchanging, kraming, storing, ending, forwarding, agenting, directing, vdr):
- These are silent by default. keri's `help/__init__.py:29` uses `initOgler(prefix='keri', syslogged=False)`, whose default level is `logging.CRITICAL` (hio `ogling.py:18`).
- The getLogger handler goes to stderr (`ogling.py:156, 344`) with `propagate=False` (339).
- The highest calls in these modules are `logger.exception` (ERROR level, e.g. `eventing.py:6119`), which stays below CRITICAL.
- They speak only if someone lowers the shared ogler level. That is process-global, so it is outside a per-instance contract. The hio ogler (`hio/help/__init__.py:15`) is also CRITICAL by default.

**Answer to item 2:**
- No; "presentation-free direct service execution" **cannot be claimed at c8+ADR-010.**
- One unconditional startup print (192) plus two peer-triggerable prints (forwarding 531, vdr 1401) sit outside ADR-010.
- The ADR-010 Oobiery/Clienter sites stay in default mode because `setupWitness` has no way to select them.

To claim it, a **scoped, instance-local** hook is necessary ([proposal]; library change, human-reserved):
- `setupWitness(..., *, diagnostic=None)` builds `Clienter(diagnostic=…)` and `Oobiery(..., diagnostic=…)`.
- New ADR-010-shaped sites: `WitnessStart` (192), `ForwardHandler` (531) and `Tever.valAnchorBigs` (1401).
  - The Tever site has to travel `Tevery`→`Tever`, two classes in `src/keri/vdr/`. Alternatively, delete the `BAK` debug print outright; that is a behaviour change and still human-reserved.
- `None` keeps every default byte-for-byte.
- No global stream or logger mutation, and no `keri.cli` import.
- Until then, the ADR should say the witness service emits these presentation lines and the CLI owns stdout/stderr around it.
- The WSGI `wsgi.errors` path needs a falcon error handler or `environ` override, which is a separate hook. Mark it Unknown until falcon's default handler is read at the pinned falcon version.

### C-2 (item 4): L-6 must own resources before `setupWitness` returns. Agreed.

[code] Documented:
- `setupWitness` builds `Reger` (59) and `Mailboxer` (62), creates and binds the HTTP server (107-108), then binds TCP (116-117), and returns `doers` only at the end.
- An exception at any of these steps leaves the earlier resources with no owner.
- `Mailboxer` has no doer at all (F-31).

[code] Documented (hio 0.7.21 `doing.py`):
- `Doist.enter` appends each entered deed to `self.deeds` one at a time (around 366-383).
- `Doist.do` wraps `enter` in `try/finally: self.exit()` (around 228-260).
- `Doer.do` and `DoDoer.do` run `abort` and then `exit` in `finally`, and re-raise (around 769-777, 1202-1212).

So, Inferred:
- A doer whose **enter raised** runs its own exit.
- Doers that **already entered** are closed by `Doist.exit`, but only if the CLI calls `exit` in `finally` around its public `enter`/`recur`.
- Doers **after** the failing one never entered, so their exits never run. Their resources, which `setupWitness` built, leak: for example `regDoer`→Reger and `httpServerDoer`→the bound HTTP server, when an earlier doer fails at enter.

L-6 therefore needs two things ([proposal]; API shape stays gated):
- **(i)** `setupWitness` closes, in reverse order, everything it built before re-raising. That covers the HTTP-success/TCP-failure case and a failure in `makeHab`, Reger or Mailboxer.
- **(ii)** Each resource is registered with a caller-supplied owner **as it is created**, before the next fallible step, so the CLI can close resources whose doers never entered. Closing must be safe after a doer exit already closed the same resource (U-2, double close, is still Unknown and needs a test).

Returning an owner list only on success is not enough (agreed).
