# W-18/Q1 addendum — seed+aeid against an existing empty-aeid store (re #1203)

Agrees with the architect's nuance. The memo's "supplied aeid ignored" row applies only to stores whose stored aeid is non-empty (`keeping.py:775-781`). Its third row already covers empty-aeid stores. This addendum makes the seed+aeid case explicit.

- **Library path** [code, Documented]:
  - A store with an empty or absent aeid takes `keeping.py:773-774` `updateAeid(aeid, seed)`. With a supplied seed+aeid pair that verifies (`:806-812`), the store passes authentication. The new aeid is then pinned (`:840`). But `self.decrypter` is still None at entry, so the `:822` re-encryption loop over `prms`/`pris` is skipped. Private material stays plaintext under an aeid that says "encrypted".
  - The passcode case is the same, already Reproduced for W-3/Q4. For seed+aeid: Inferred from the identical branch, not separately reproduced.
- **Admission:** refuse before Habery for **any** credential against an existing empty-aeid store, seed+aeid included. That is the approved H-12 `PASSPHRASE_NOT_APPLICABLE`/usage-2 rule, applied to the seed source. A valid matching pair does **not** make it admissible. `verifySeed` success says nothing about whether conversion is safe.
- **Gate:** a real unencrypted→encrypted transition needs the library fix behind the H-11 gate, a `keeping.py` change (human-reserved per charter). Nothing here proposes it.
- **Unchanged:** the fresh (no-store) matching-pair check remains a separate, already-authorized pre-write guard.
