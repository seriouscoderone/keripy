# W-41/Q1 — Isolated node root and companion-store routing

- **Requester:** architect; native W-41, claimed attempt1.
- **Blocking:** yes for ADR-011's path/API and library-fix contracts; independent source/schema analysis may continue.
- **Authority:** W-41 is docs-only on accepted W-39 `df696b6ee75abd62ea60f1dc8b4ff6dc0d018bd6`. No witness/demo hold is lifted and no library/source/test change is allocated.
- **Environment:** exact library baseline `c8c1870c60744d505eba82602c83cb4796085f31`; active reviewed CLI/library lineage includes W-37 `6567e0632f043830efda5ec464172bd8617345d4` and W-38 `b927de98df7d5a96980405fed3ff9d901d953196`. Distinguish existing accepted base/ownership fixes from newly required root propagation. Python3.14 / hio0.7.21 / lmdb2.3.0.
- **Question:** Which public constructor/injection contracts and minimal missing library hooks can make one KERI node's complete persistent graph stay inside a selected node root, with exact physical claims and no implicit fallback to another node or HOME?

## Required source evidence

1. Inventory Keeper, Baser, Configer, Habery, Regery/Reger, Noter/Notifier, Mailboxer/Respondant/Verifier, and witness/watch/registrar startup wrappers. Trace **headDirPath, base, name, temp and injected owners** from public entrypoints through every companion store, including optional branches and partial constructors. Cite exact file:line and distinguish default from caller-injected ownership. Do not infer a storage namespace from `db=hby.db`.
2. The proposed root has logical roles ks/, db/, reg/, not/, mbx/, cf/ and run/. Verify actual class primary/alternate TailDirPath spelling: passing headDirPath alone can produce keri/<role> or other suffixes. State whether a flat physical layout is supported by public APIs; do not invent tail overrides or class-global monkeypatches to make the drawing true. Recommend a precise minimal root/layout interpretation or identify the separately approved hook needed.
3. Audit primary **and alternate** root behavior. What prevents an explicit head from falling back outside it after a creation/access error? Existing-path preset/reuse is stable-path behavior, not atomic no-create. Relate fresh LMDB version initialization and the missing exact-fresh-path API to deferred D-INIT-FRESH-PATH; no pre-mkdir/private version-row workaround.
4. List each newly required library fix with exact owner, file and public signature/default-compatibility requirement. Include companion head/base propagation, exact-path/fallback policy and independent partial-open/close ownership if needed. Existing H-14 and accepted escrow/witness-run fixes retain their authority; do not reopen them as unanswered permissions. Every genuinely new library fix remains a human-reserved proposal for ADR-011 review/sign-off.
5. Preserve [ADR-008](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-008-persistent-resource-identity.md), its closed claim set and ownership rules, and [parked ADR-009/W-12](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-009-operational-routing-repairs.md). Explain which witness/demo holds a **new isolated node** might eventually satisfy and which existing data/alias/registry/mailbox transition problems remain. A new root must not silently relocate, reset or share existing LMDB state; Choice X stays parked.

## Known source starting points

- [Habery:135–208](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/habbing.py:135): head propagation and default CF construction.
- [Regery:35–77](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/vdr/credentialing.py:35): injected/default registry lifecycle.
- [Noter:186](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/notifying.py:186), [Mailboxer:18–46](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/storing.py:18).
- [setupWitness:42–132](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:42): witness AID, alias Reger, mailbox and port graph.
- [ADR-008 named holds:57–76](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-008-persistent-resource-identity.md:57); [ADR-009 exact-path gate:160](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-009-operational-routing-repairs.md:160).

## Requested output and limits

Please provide a source-pinned role/constructor/path/ownership table, a minimal root propagation/fallback proposal, exact library-fix candidates and a dependency/transition map. Separate proven public API, inferred behavior, reproducible unknown and architectural recommendation. Source-only is sufficient initially; no live store/network probe. Any later reproduction must force **all** primary/alternate/custom/CF/mailbox roots and HOME under scratch before import/construction. No production class-global root mutation, library edit, hold removal or migration is authorized by this consultation.
