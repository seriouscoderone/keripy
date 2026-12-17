# W-12: Witness registry source audit (pre-consultation)

Source-only helper audit at `c8c1870c60744d505eba82602c83cb4796085f31`;
not a routing decision, runtime test, migration or approval.

The [default Reger](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:59)
uses witness alias without base. It feeds Tevery (lines85–88), persistent escrow
processing (234–238) and [TEL query replay](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:1260).
[Tever logging](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/vdr/eventing.py:1342)
retains event bytes, anchors, signatures, backers and ordering indexes; the store
also retains registry state and escrows. An empty replacement is not established
as equivalent, and reconstructing state depends on compatible KEL context.
`db=hab.db` supplies that cache dependency, not the filesystem identity.

Three unresolved alternatives are in W-12/Q1:

- Adding base while keeping alias still aliases distinct Haberies sharing that alias/base.
- Habery name/base matches [issuer Regery](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/vdr/credentialing.py:60), potentially sharing issuer state and collapsing multiple witness aliases.
- An owner/component-scoped namespace can distinguish them, but changes existing paths and needs an explicit transition policy.

The pinned tree has seven production call sites: witness/start.py and six demo
calls. [setupWitness is a public export](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/__init__.py:27),
so unknown external callers are affected too. No direct call was found in current
Locksmith Python source; this is not a claim about other consumers or installed runtimes.

Eighteen textual test calls use temporary Haberies/default empty bases and do
not prove persistent-path or migration behavior. Tests explicitly allow
[Habery name differing from alias](/Users/seriouscoderone/code/KERI/keripy-wt-arch/tests/app/test_agenting.py:342).
[Indirecting tests](/Users/seriouscoderone/code/KERI/keripy-wt-arch/tests/app/test_indirecting.py:257)
deliberately reuse the already-open Reger in QueryEnd; an injection seam must
preserve defined handle ownership rather than opening a second environment.

The advisor must settle the logical owner, target conflicts, history/escrow
preservation, active-writer quiescence and non-CLI/custom-root compatibility.
Concurrent readonly inspection remains a separate requirement being clarified
by Supervisor, not an inferred writer-lease exemption.
