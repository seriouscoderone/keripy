# Consultation Request

- **Correlation:** W-3/Q1
- **Requester:** architect
- **Blocking:** yes, before ADR-004/006 commit; drafting can continue
- **Objective:** A zero-live-write planner and truthful confirmation token contract.
- **Question:** Which minimal pure read/derivation boundary safely plans inception, rotation, TEL changes and rollback without writable Keeper/Baser/Reger opens, and which missing hooks require human-approved library changes rather than a CLI workaround?
- **Environment:** keripy c8c1870c60744d505eba82602c83cb4796085f31, Python 3.14, hio 0.7.21, lmdb 2.3.0.
- **Evidence / File Links:** W-1 Q2/Q3/Q8/Q16; W-2/Q1 K1; habbing.py:3084-3111, keeping.py:1242-1250 and 1713-1720; rollback.py:57,70-89.
- **Options Considered:**
  1. Prefer a read-only semantic plan with known public current state, deltas and unpredictable event/keys explicitly null; never claim a randy preview SAID.
  2. Optional complete validation in a private temp=False snapshot clone only, with public-field allowlisting; not the default and no mutation of live stores.
- **Requested Output:** Source-cited recommendation and limits, especially public key derivation without advancing pidx/ridx, all-store consistency, missing-new-store plans, rollback feasibility and credential/escrow planning. No broad suite or live infrastructure required.

Proposed confirmation is a public intent digest, **not authorization**: token v1.<SHA256> of domain-separated canonical public plan; bind canonical keystore identity, resolved AID(s), relevant KEL/TEL/key-index state and normalized public parameters. Recompute while holding the same writer lock before execution. No predicted future event SAID in randy plans. Exclude unlocking passcodes; bind any seed/salt that changes intent via derived PUBLIC keys/commitments only (no raw secret hash oracle), otherwise reject that preview until a safe hook is approved. --yes is explicit intent approval; dry-run requires neither. Is this boundary safe, and which facts must the stale-state anchor include? Stateless tokens are not single-use capabilities.
