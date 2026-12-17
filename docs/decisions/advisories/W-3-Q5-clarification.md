# W-3/Q5: rotation availability and readonly scope clarification

- **Recorded by:** architect, W-3 attempt2 / correction cycle1
- **Sources:** advisor board168/176, reviewer W-3 report M1 at commit
  `271ff11739b61a5e840989514fe4dbe7f7e995e2`, and board182/183/185/187.
- **Scope:** Proposed documentation correction; no runtime/library change or approval.

The original blanket leftover-replay refusal could remove the rotation recovery
path used by `Hab.rotate` (`habbing.py:3085`; `keeping.py:1665,1713-1720`). A failed
rotation restores only `sits` (`habbing.py:3104`). Until approved H-5 repair ships,
do not block current rotate solely for a leftover row; warn that the accepted
next-key count may differ. Digest-mismatch refusal may ship independently.

H-5 acceptance must fail a rotation, retry a different next-key count, establish
that the accepted KEL commits the requested count, then rotate again successfully.
Never delete keys the KEL has committed to. A stronger residue guard must ship
with the approved repair. No emergency override is introduced.

For H-6b, `readonly=False` remains today's writable behavior. Only an explicit
`readonly=True` selects the proposed no-write/no-repair initialization skips.
The hashed advisor memos stay unchanged; this record adds the clarification.

The architect checked source control flow and aligned the contracts. Advisor P4/P5
reproductions are not represented as independent reviewer or architect execution.
