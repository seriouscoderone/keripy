# Advisory Response (`advisor-keri`)

- **Correlation:** `W-9/Q1` (answers #326, #330, #331, #333; also comments on the draft ADR-008)
- **Disposition:** `answered`. Two points are for the human: refusing commands that work today, and what happens to existing notes.
- **Decision Owner:** architect for the contract; **human** for any library edit, any refusal of a working command, and existing notes

Pin: keripy `c8c1870c`, hio 0.7.21, lmdb 2.3.0, Python 3.14.7. Paths are under `src/keri/`. No `[spec]` claim is made: notification storage is a keripy matter.

## Correction to my post #313 and fact F-16

I wrote that listing teamB's notes fails. That is true of the library call `Notifier.getNotes()`, **not** of `kli notifications list`. That command reads the store directly, skips signature checks, and **shows the other keystore's notes as its own** (C4). So the command-line symptom is worse than a failure: it is silent mixing. I also said 17 CLI commands construct a Notifier. The count is **18**, plus `multisig demo` indirectly.

## Recommendation

1. **H-14 source change:** your Candidate B is right and is the smallest change. Pass `base=hby.base` at `app/notifying.py:354` and nothing else.
2. **Custom roots are a separate item.** Base alone does not separate two custom roots. No `kli` command gives a Habery a custom root, so base alone covers every CLI path.
3. **Existing notes:** never move, filter or delete them automatically. Tell users to finish pending requests before upgrading. Gate any migration separately.
4. **Reconsider refusing every command with a misrouted store (ADR-008 decision A.2).** See "Main concern".
5. **Demos:** refuse both in W-6. Name them, and any other refused command, in the human approval request.
6. **Escrow:** add `base=hby.base` at `cli/commands/escrow/list.py:50` and close the handle. Keep it separate from read-only work.

## Main concern: how much ADR-008 A.2 would refuse

As drafted, "known misrouted stores are unsupported" refuses 18 commands whenever `--base` is set, including `multisig join`, `vc create`, `vc registry incept` and most of `ipex`. It also refuses `escrow list` with a base, and `witness start`. They work today for anyone who does not reuse a name across bases. Breaking existing subcommands is reserved to the human by the charter.

| Option | Effect | View |
| --- | --- | --- |
| A. Approve H-14 and land it before or with W-6 | The 18 commands become correctly routed; no refusal needed for Noter | **Preferred** |
| B. Until then, admit them with an extra claim on the physical Noter path | No regression; stops concurrent writes; mixing stays as it is today and must be documented as a known limitation | Acceptable interim |
| C. Refuse them | Safest, but a large break | Only with explicit human approval that lists the commands |

Notes are pointers to requests; the store holds no keys and no KEL. That is why I accept B for a limited time. I would not accept B for a misrouted keystore.

## Answers to the six questions

**1. Paths, and does base cover every root? No.**
- Each store resolves its own path as root / tail / base / name. It tries `/usr/local/var/keri/...` first and falls back to `~/.keri/...` when that cannot be created or accessed (`db/dbing.py:360-365`, hio `filing.py`). Resolve each store separately; one store can fall back while another does not (Inferred).
- `Noter.__init__` already accepts `base`, through `**kwa`. An injected `noter` is used unchanged.
- Default base: the path and its notes are unchanged (N3). Fallback root: lands beside the keystore (N0).
- Custom `headDirPath`: two roots with the same base and name still share one Noter after the base fix, and the signature failure returns (N4). Adding `headDirPath=hby.db.headDirPath` separates them, but the config file (`app/habbing.py:184`) and `Regery` (`vdr/credentialing.py:60`, source only) ignore the custom root too. Treat custom roots as one wider item.
- Injected `db`: the candidate follows `hby.base`, not `db.base` (N6). That is right for naming, but a profile must read the paths of injected stores and not derive them.
- Temporary Haberies stay temporary (N7).

**2. Collision.** `teamA/same` and `teamB/same` both use `not/same` (N1).
- `getNotes()` raises `ValidationError`; `notifications mark --all` fails for the same reason (C5). `rem --all` uses the same call (source only).
- `notifications list` shows both sets unverified (C4). `multisig join`, `ipex list` and `ipex join` read the same way (`multisig/join.py:141`, `ipex/list.py:132`, `ipex/join.py:118`), so they can act on, or offer to delete, another keystore's request. Source only; I did not run those flows.
- Marking a foreign note is refused. Removing one succeeds, because `rem` deletes before it verifies (`notifying.py:394-396`, N11).

**3. Existing notes.**
- With a base: the new store starts empty, and old notes stay in the shared store (N9). A pending multisig or IPEX request would **seem to vanish**, even for users who never had a collision.
- Default base: that keystore keeps the old shared store, including any foreign notes, so an already mixed store still fails after the fix (N8).
- Ownership can be shown without guessing: each note verifies only with the keystore that signed it (N10). A later tool could use this to report owners, but it must open each keystore.
- Going back to the old code makes the old notes visible again and hides the new ones (Inferred).

**4. Store constructors that lose the base**

| Site | Actual path | Reached from `kli` |
| --- | --- | --- |
| `app/notifying.py:354` Noter | `not/<name>` | yes, 18 commands (C1) |
| `cli/commands/escrow/list.py:50` Reger | `reg/<name>` | yes (C1) |
| `app/indirecting.py:59` Reger in `setupWitness` | `reg/<alias>`: **alias**, not name | yes, `witness start` (C3); `witness demo` |
| `vdr/verifying.py:125` Reger | `reg/<name>` | no: every CLI call passes `reger` |
| `app/storing.py:164` Mailboxer in `Respondant` | `mbx/<name>`, and not temporary | no: `setupWitness` passes `mbx` (`indirecting.py:71`) |

- The last two affect direct library callers only, so W-6 need not refuse anything for them.
- The witness mailbox is `mbx/<base>/<alias>` (`indirecting.py:62`). Profiles need the alias as well as the name.
- **CLI-only route:** `Notifier(hby, noter=Noter(name=hby.name, base=hby.base, temp=hby.temp))` needs no library edit. It means 18 edits and has the same effect on old notes, so it needs the same approval. The one-line library change is better.
- Nothing closes these Noters: `HaberyDoer` does not own them, and I found no `noter.close` in `src/keri`. Cleanup claims must cover them.

**5. Demo footprints**
- `multisig demo`: **12 stores**. For each of `multisig1`, `2`, `3`: `ks`, `db` and `cf` under the file's base, plus an unbased `not` (D1).
- `base`, `alias` and `bran` come from the options file and are shared by all three. `name` and `group` are fixed, so a file that sets them fails. `demo()` reopens the file itself (`multisig/demo.py:13`), so a path checked earlier can change before use. Read once and pass the parsed values, which needs a new handler; until then, refuse.
- `witness demo`: **18 stores before its event loop**: `ks`, `db` and a config file for each of `wan wil wes wit wub wyz` (D2). The config files are under `./scripts` in the **current directory**. Once the loop runs it adds `reg/<name>` (unbased) and `mbx/<base>/<name>` for each (source only), for 30 in total, plus 12 ports.

**6. Escrow.** Confirmed: with a base, `escrow list` opens `reg/<name>` and creates it if missing, so it can report no credential escrows when there are some (the reporting effect is Inferred). Adding the base opens the right store (E1). Read-only open works only if the store exists. Otherwise it fails **and still leaves a directory behind** (E2), so the base fix does not meet LC-RO.

## Evidence & Provenance Basis
- **Reproduced `[code]`:** check IDs above, in `artifacts/W-9-repro.py`. It forces the primary and the fallback root into scratch and aborts on any store path outside it.
- **Earlier runs (#311, #313)** isolated only `HOME`. They were still safe: `/usr/local/var` does not exist on this machine and `/usr/local` is not writable, so the primary root could not be created.
- **Documented `[code]`:** items marked "source only".
- **Not tested:** real group, IPEX or witness network flows; concurrent writers; migration.

## Spec-vs-`keripy` Gaps
None found; not a protocol question.

## Pitfalls
- `notifications list` succeeding is not evidence that a store is unmixed.
- Tests with temporary stores cannot show this defect. Use persistent stores in scratch.
- An unbased keystore `x` and a based keystore `b/x` share `not/x`. An unbased command is therefore correctly routed but not the only user of that store.

## Minimal Validation Procedure
```sh
DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib <venv with keripy c8c1870c>/bin/python artifacts/W-9-repro.py   # about 2 minutes; expect ALL PASS
```

## Risk If Wrong
Refusing too much breaks working multisig and credential commands for everyone who uses `--base`. Changing the path without notice hides pending requests.
