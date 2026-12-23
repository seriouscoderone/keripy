# W-84 · Wave A2 · close TCP clients on failed messenger entry

## Decision and sequence

Fix **both** TCPMessenger.receiptDo and TCPStreamMessenger.receiptDo.
Each method owns the new client until the same two-doer extension
succeeds. A failure entering the second doer can strand the first socket
outside the scheduler's published collections. Both sites have the same
local remedy. Deferring the stream variant would leave the same failure
in the same file.

This narrow amendment to [W-80](P6-ADR011-step-c-and-daemon.md) inserts
one implementation item between approved Wave A Join (W-83) and Wave C.
No change to W-81, W-82 or W-83 submissions. W-84 itself is documentation
only, on 22ba121a6c92ce2aa9c3d441870d914e6776fd1f.

After W-84 approval, Supervisor records the full **approved W-83 SHA**
as the sole implementation parent. Confirm it contains the reviewed
W-82 F2 test and the two statements below. Stop on drift. Submit one
local implementation commit for exact-SHA independent review. Wave C
starts only on the **approved A2 SHA**, subject to all existing C gates.
No main change, merge to main, push, dependency change or service launch.

## Evidence

See board #3945, #3948–49, #3955, F-80 and the team artifacts
`~/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-82-evidence.md`
and `~/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-84-Q1-tcpmessenger-cleanup.md`.
Repository paths below are relative to keripy.

| Source | Relevant operation |
| --- | --- |
| src/keri/app/agenting.py at c8c1870c | Advisor's public pin, extension sites 728 and 803 |
| Same file at ff81191293ab81bea0e550efc864f97058db6cb2 | Team pin, extension sites 747 and 822 |
| tests/app/test_node_dynamic_owners.py at 867d788f86827aaf7a9f8d27cf15b015278f8f08 | Lines 574–632, normal TCP control and retained-traceback F2 characterization |
| hio 0.7.21 core/tcp/clienting.py:239,280–290,797–809 | ClientDoer enters via reopen and exits via close. Client.close guards cs and clears it after socket close. |
| hio 0.7.21 base/doing.py:1253–1284,1367–1380 | DoDoer.enter builds a local deque. DoDoer.extend publishes doers and deeds only after enter returns. |

W-82 reproduced the TCPMessenger failure. The stream sibling has the
identical ownership gap by inspection. Require a failing control on each.
Holding the traceback keeps the local deque reachable even with cyclic GC
disabled. A later owner walk cannot see that deque. Releasing traceback
references, waiting for finalizers or retrying the outer exit cannot
establish deterministic closure.

## Implementation allowlist

Exactly two existing files, one worker, no new test module.

1. `src/keri/app/agenting.py` — only the two receiptDo extension sites.
2. `tests/app/test_node_dynamic_owners.py` — only F2-related module
   documentation, the TCP fixture helper, the existing TCP success control,
   the F2 case and adjacent targeted TCP failure tests. Preserve other
   tests, shared fixtures and the F1 characterization unchanged.

Use the existing real-loopback harness. Adding a second test file while
leaving the original F2 assertion would require the same socket to be
both open and closed at the same checkpoint. Replace that obsolete
expectation explicitly in the A2 diff. Preserve the evidence of the
failure sequence and strengthen the assertion about resource ownership.

## Required behavior

At each site leave construction and all post-success work unchanged.
Guard only the existing expression, in its original order.

```python
clientDoer = clienting.ClientDoer(client=client)
try:
    self.extend([clientDoer, doing.doify(self.msgDo)])
except BaseException:
    client.close()
    raise
```

The direct close must finish before the original failure leaves receiptDo.
Use bare raise after successful cleanup, preserving the exception object
and traceback, including interruption and termination. Do not convert,
log, return from or retry a failed extension. If close itself raises,
let the cleanup failure propagate with the original failure retained in
the exception chain. Never swallow either failure or claim a successful
close. No guarantee of FD release after a failing OS close.

A client may already be closed after its own failed enter. Guarded repeated
close is safe. Count actual socket releases, not every close method call.
On success the scheduler keeps custody. No unconditional finally-close,
new owner argument, helper hierarchy, split extension, queue or parser
change. The protection applies to all callers of these two methods.
No edits to HTTP messengers, Poster, Clienter, CLI, HIO or other library
modules. This does not make arbitrary multi-doer extensions atomic.

## Acceptance on both classes

1. **Baseline.** Apply just the proposed test diff to a disposable export
   of the pinned W-83 parent. Show the retained-traceback socket assertion
   fails independently for each class. Record the failing assertion and
   actual open descriptor state. Never alter the approved parent.
2. **Failure location.** Parameterize the W-82 F2 test over both classes.
   Drive the real ClientDoer.enter, DoDoer.extend and loopback socket.
   At the first advance of the replacement msgDo generator, record that
   exactly one tracked client socket is already open, then raise a known
   exception instance before yielding. Keep the tracker and client
   references. Confirm no new ClientDoer or corresponding deed was
   published. Preserve the original doer/deed assertions for the W-82 path.
3. **Immediate closure.** Save the prior GC state and call gc.disable()
   before the failing recurrence. Catch the exact injected RuntimeError
   and hold both it and its non-null traceback. Before deleting references,
   restoring GC, calling any exit, pumping more ticks or tearing down peers,
   require client.cs is None, the same socket's fileno() == -1 and zero
   tracked open client sockets. Repeat with just the traceback retained.
   Retain the final empty tracker check after normal teardown. Restore the
   prior GC state and close the harness in finally even on assertion failure.
4. **Propagation.** Repeat with a direct BaseException subclass and
   KeyboardInterrupt or SystemExit. Exercise GeneratorExit at the direct
   receiptDo generator boundary where outer scheduler handling could mask
   it. Verify exception identity and cleanup before propagation. Inject a
   close failure after real socket closure and check both failures remain
   observable. Cover first-enter failure and harmless repeated cleanup.
5. **Normal path.** Run the existing successful TCP test on both classes.
   Require both deeds to enter, a live socket during use, real loopback
   delivery, the expected sent queue and closure on exit. A successful
   extension must never take the new error branch. Keep the R7/R8,
   Verifier and Set W controls green.

Under Python 3.14 and pinned HIO use a fresh interpreter with verified
private scratch HOME and TMPDIR before imports. Redirect primary,
alternate, clean, temporary, configuration, mailbox, notification and lock
roots before construction. Deny outside-store effects with a positive
control, compare canary identity and contents, use only disposable
loopback peers and capture sanitized socket evidence. No live home access.

Run tests/app/test_node_dynamic_owners.py, tests/app/test_agenting.py,
tests/app/test_forwarding.py, tests/app/test_node_verifier_boundary.py,
tests/app/test_node_http_owner.py and tests/cli/test_node_set_w_contract.py.
Submit parent and candidate SHAs, exact two-file diff, diff check,
commands, versions, pre-fix failures, post-fix counts and isolation evidence.
No skipped failure paths or weakened tests. Report any conflicting W-83
assertion to Supervisor before widening scope.

Wave C still must stop recurrence permanently, drain reachable dynamic
deeds including unpublished clients, then attempt closeClients independently
and retain leases through quiescence (#3948). Keep only sanitized failure
observations in service outcomes (#3949). Test-only traceback retention
proves cleanup does not depend on production exception retention policy.
