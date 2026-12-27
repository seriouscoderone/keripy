# Running a standalone watcher node with kli

A watcher node observes the key state of a few subject identifiers on behalf
of one controller, and answers that controller's signed key state queries
with replies it signs itself. It holds one local, non-transferable
identifier (W). The controller (C), every subject (O, O2, ...) and every
subject's witnesses (B1, B2, ...) are remote: each keeps its own keystore,
and W learns a subject's events only by fetching them from that subject's
declared witnesses.

`kli node run --role watcher` runs the node in the foreground.
`kli node start --role watcher` runs it detached; `kli node status` and
`kli node stop` then work exactly as they do for a witness or a mailbox. The
watcher role never opens a registry or mailbox store, never listens on TCP,
never receipts events and never resolves OOBIs.

## Before the first run: offline provisioning

Provisioning is a one-time offline step, done while no node runs on the
root. With kli it takes two commands, described in full in
[kli-node-custody.md](kli-node-custody.md):

```sh
kli node init --head-dir R --name <name> --base <base> --alias <alias> --role watcher \
  --http <port> --no-tcp --enrollment-fd 4 4>enroll.json --yes --passcode-fd 3 3<passcode.txt
kli node provision --head-dir R --name <name> --base <base> --alias <alias> --role watcher \
  --expected-aid <W> --manifest-fd 4 4<manifest.json --yes --passcode-fd 3 3<passcode.txt
```

`init` creates W and the stores below. It also writes the public enrollment
evidence that C needs in order to sign its watcher grant. `provision` admits
C's grant and the subjects' evidence, and does everything described in the
rest of this section. Between the two commands, R is fenced: `kli node run`
and `kli node start` refuse it with `INVALID_STATE`. The node checks the
result at every start and refuses anything incomplete; it never finishes
provisioning for you.

The root R must be new and dedicated: a fresh identity, no witness or
mailbox duties and no earlier service history. It holds exactly three
stores:

| Store | Path under R |
| --- | --- |
| Keystore (encrypted with your passcode) | `keri/ks/<base>/<name>` |
| Database | `keri/db/<base>/<name>` |
| Configuration, exactly `{}` | `keri/cf/<base>/<name>.json` |

`kli node provision` checks and imports the following before it calls
`keri.app.watchserving.provisionWatcher(db=..., binding=...)`. If you use
the library directly instead, under your own exclusive custody, the
database must already hold the following, imported through normal KERI
processing:

- W as the only local identifier, under the alias `<alias>`, with one key
  and no next keys;
- W's controller end role and exactly one location, `http://127.0.0.1:<port>/`;
  no TCP location;
- C's KEL and C's signed end role grant naming W as its watcher;
- each subject's witnessed inception, and each of its witnesses' KEL and
  `http://127.0.0.1:<port>/` location.

`provisionWatcher` writes the binding and a clock floor into the database's
`w1.` reservation in one transaction. The binding has exactly the fields
`v`, `role`, `root`, `root_dev`, `root_ino`, `name`, `base`, `alias`, `aid`,
`http_port`, `controller`, `grant_said`, `epoch` and `subjects`: it names R,
its device and inode, the store names, W and its port, C and the SAID of
C's accepted grant, a fresh 32-character hex epoch and up to 8 subjects.
Each subject names its identifier, the SAID of its inception, one loopback
witness OOBI and up to 4 witnesses, each with its identifier and loopback
port.

This binding is version 1 (`v` is 1), and its scope is narrow: a KERI 2.0
transferable subject with one key, threshold one, a fixed witness list and
a positive witness threshold. W observes its inception and the interaction
events that follow; a rotation or any other event pauses that subject
without skipping past it, and queries about it then answer 503. An event
that carries more than one controller signature, such as a group rotation
to two keys at threshold two, does not pause the subject: the source that
returns it fails the whole round, and W keeps retrying after the
failed-round wait (see [Limits](#limits)). Clients see the same thing
either way: nothing past the last observed event is promoted, and queries
answer 503. A version 1 binding keeps exactly this behaviour. Following
rotations needs the offline conversion to version 2 described in
[Subject rotation](#subject-rotation-binding-version-2).

A database carrying `w1.`, even an empty or corrupt one, can never run as a
witness or a mailbox, and a database carrying the mailbox reservation
`m1policy.` can never run as a watcher. `provisionWatcher` refuses a root
that already carries either reservation, so there is no in-place revision:
to change the subjects, provision a new root. The one in-place change is the
offline conversion to version 2, and it keeps the subject list.

On C's side, `kli node client provision` (see
[kli-node-custody.md](kli-node-custody.md)) or the library call
`keri.app.watchclient.provisionClient(db=..., bindings=[...])` reserves
`w1client.` in C's own database. The kli command proves more than the
library call does. Before it reads the passcode, it requires each subject's
accepted witnessed inception, exactly one successfully resolved loopback
witness OOBI for it, and that witness's accepted KEL, authorization and
pinned location. Each binding names C, W, one
subject, W's loopback port and the SAID of C's grant. C's database must
already hold W's KEL, end role and location, C's own grant, the subject's
KEL and exactly one pinned OOBI label for the subject, equal to the
subject's witness OOBI in W's binding.

## Running

Write a version 3 profile, for example `watch.json`:

```json
{"schema_version": "3", "kind": "keri.node.profile", "role": "watcher",
 "head_dir": "/srv/watcher/R", "name": "watch", "base": "east", "alias": "eye",
 "http_port": 5641, "tcp_port": null}
```

Then run in the foreground, passing the passcode on a private descriptor:

```sh
kli node run --role watcher --node watch.json --expected-aid <W> --yes --passcode-fd 3 3<passcode.txt
```

The six address options (`--head-dir`, `--name`, `--base`, `--alias`,
`--http` and `--no-tcp`) can replace `--node`. `--role watcher` is always
required: a version 3 profile never selects the role by itself, a version 2
profile is refused for the watcher, and a watcher address with a TCP port
is refused before anything is read. These are `INVALID_ARGUMENT` failures.

With `--output ndjson`, the node prints one ready document while it serves:

```json
{"schema_version": "3", "kind": "keri.node.ready", "role": "watcher", "pid": 41,
 "generation": "0123456789abcdef0123456789abcdef", "aid": "<W>",
 "ports": {"http": 5641, "tcp": null},
 "oobis": ["http://127.0.0.1:5641/oobi/<W>/controller"]}
```

Ready means the node can observe. It says nothing about the freshness of
any subject's state, and it holds before C has enrolled anything.

When `--duration` expires it ends with a `keri.node.stopped` result
(schema version 3, reason `duration-expired`). A signal ends it with exit
code 130.

`kli node start --role watcher` takes the same options and returns once the
detached node's ready document has been checked. `kli node status --head-dir R`
reports the live generation. `kli node stop --head-dir R --generation G --yes`
stops only that generation.

Every start checks, while every store is still read-only, that W matches
`--expected-aid` and that the `w1.` binding is complete and names exactly
this root (including its inode), store names, alias and HTTP port, with no
`m1policy.` beside it. Any of these failures ends the start with
`INVALID_STATE` before any store is reopened for writing.

The keystore passcode is checked later: the stores are reopened for writing
first, and the passcode is read when the keystore is unlocked to build the
node. A wrong passcode ends the start with `KEYSTORE_AUTH_FAILED` and writes
nothing to the stores.

## What the node serves

- `GET /oobi/<W>/controller`: W's OOBI.
- `PUT /` with C's signed `/watcher/<W>/add` or `/watcher/<W>/cut` reply:
  enrolls or removes one subject for C, then answers 204.
- `POST /` with C's signed `ksn` query about an enrolled subject: answers
  200 with one reply signed by W alone, route `/ksn/<W>`, carrying W's
  accepted key state record of that subject.

Every other path answers 404, including `/receipts`, `/query`,
`/ext/oobi` and any listing of enrolled subjects; another method on `/` or
on the OOBI path answers 405. A request carrying a query string is refused
with 400, and more than 2 requests in one scheduler tick answer 429.

An update or query signed by anyone but C, or naming another W, subject or
OOBI than the binding's, answers 403; malformed framing answers 400; an
update or query no newer than the last accepted one answers 409, so the
same signed bytes sent twice are refused even after a restart. A query
about a subject C has cut answers 403. A query answers 503 while W has no
current observation of the subject, including while the subject is paused,
held or quarantined, and 409 only once the subject is latched in conflict.

To get the state from the controller's side, use the library client:
`watchclient.setWatch(hab=C, watcher=W, watched=O, enabled=True, ...)` sends
the add, and `watchclient.requestState(...)` sends the query and checks the
reply independently with `watchclient.verifyStateReply`. Its result status
is `observed`; `unavailable` for a 503 or any other refusal but 403 and 409,
a timeout, a broken exchange or a reply that fails verification; `conflict`
for a 409; `denied` for a 403 or a tuple C has not authorized; or `missing`
when C does not hold the subject's KEL. One round of such
results, one per selected watcher, goes to
`watching.Adjudicator(hby=..., hab=C).adjudicateRound(watched=O, observations=..., toad=...)`,
which returns one of `keyStateConsistent`, `keyStateUpdate`,
`keyStateLagging`, `keyStateDuplicitous`, `insufficient` or `missing`. It
never changes C's KEL.

## How W learns a subject's state

While a subject is enrolled, W fetches its KEL from every declared witness
with `GET /query?typ=kel&pre=<O>` on that witness's pinned loopback port.
A round advances W's own copy of the subject's KEL only when every
declared witness returns the same valid chain and each event carries the
witness threshold of distinct verified witness signatures. W then answers
queries from that state for as long as the round is fresh.

Under a version 1 binding, if W ever sees two different controller-signed
events at the same sequence number, it records both and latches the subject
in conflict for good:
nothing is erased or chosen, collection for that subject stops, and every
later query about it answers 409, across restarts, cuts and re-adds.
Freshness is kept only in memory, so after a restart W answers 503 until a
new round completes.

## Subject rotation (binding version 2)

A version 2 binding lets W follow a subject's forward rotations and the
witness changes they make. It is an opt-in for a stopped node, and there is
no kli command, flag, profile, schema or daemon mode for it:
`kli node run --role watcher` and `kli node start --role watcher` keep every
option and default above and still report the version 3 ready and stopped
documents, which say nothing about the binding's version. W gains no
controller authority: C stays the single pinned nontransferable controller,
and W still never signs for a subject, receipts its events or contacts it.

The conversion is the library operation
`prepareRotation(*, db, priorBinding, subjects, budget)`. Only a separately
approved offline caller that holds the exclusive watcher lease and the full
custody fence may call it; kli has no such caller. The node never migrates
a binding at startup: a version 1 root stays version 1, with the pause
described above, until it is converted offline.

The conversion requires the original version 1 binding, every subscription
cut or never enabled, and no active client or pending work. It stages a
version 2 binding with the same fields, a fresh epoch and unchanged
identity, grant and subject list. Each subject keeps its inception
witnesses in their original order and gains one required field, `extra`:
zero or more `{aid, port}` pins, sorted by identifier. A subject has 1 to 4
distinct pins in all, its inception witnesses included, each with its own
`http://127.0.0.1:<port>/` taken from independently accepted offline
evidence. The inception OOBI stays a label even after that witness leaves.

Before activating, the conversion revalidates from zero the grant, every
stored enrollment, the clock and query floors, and every inception,
candidate, signature and receipt. Pending work, a quarantine, a conflict, a
gap, unsupported history, an unknown row, missing evidence, a noncanonical
encoding or a quota failure refuses it and leaves the old binding and all
evidence intact. On success it replaces the binding in one transaction and
revalidates it on reopen; old cuts, latches and floors are kept. C must
then send a fresh signed add, and W must complete a full round, before W
answers about the subject again. Pins cannot be edited online and a binding
cannot be downgraded. An older reader refuses a version 2 binding.

Under version 2, W follows:

- interaction events, as before;
- forward `rot` events that expose the key the prior establishment event
  committed to, with one key, threshold one and one next commitment;
- witness cuts and additions, only to witnesses already pinned for that
  subject. W never follows a URL found in an event.

A round then needs, for each stretch of constant witness membership, the
same event bytes from every witness of that stretch, the same final tip
from every final witness, and at least one pinned witness whose verified
response covers both the rotation and the event before it. Anything short
of that gives no positive answer. Delegated events, an empty next key set
and any other unsupported event still pause the subject. A group or
multisig event does not pause it: it carries more than one controller
signature or a key threshold other than one, so the source that returns
it fails the whole round, and W keeps retrying after the failed-round
wait. Either way nothing past the last observed event is promoted, and
queries answer 503.

### Holds and conflicts

When W sees competing histories for a version 2 subject, it stores the
first competing pair with its verified evidence and records either
`hold:<O>`, with a reason of `recovery`, `precedence` or `incomplete`, or
`conflict:<O>`. Neither changes W's accepted history, and arrival order
never decides between the candidates:

| Competing candidates | Record |
| --- | --- |
| A rotation against an accepted interaction at a height recovery could reach (A0) | hold |
| An interaction against a rotation, a concurrent rotation and interaction, or two different interactions (A2) | hold |
| Two different rotations from the same predecessor, signed but not both independently accepted and fully witnessed (A1) | hold |
| Two different rotations from the same predecessor, each independently accepted and fully witnessed (A1) | conflict |

A recovery that changes witnesses is always held, and even a complete
recovery proof never switches W's history. A stale rotation, an invalid
candidate, missing receipts or an escrowed event alone never records a
conflict. Conflicts latched under version 1 stay latched, and two
interaction events alone never latch a conflict under version 2.

A hold is a durable quarantine. W acquires nothing more for that subject,
nothing clears the hold automatically, and a cut followed by a re-add does
not clear it: it waits for separate offline adjudication. While a subject
is held or quarantined, a query about it answers 503, as when W has no
current observation, and C's `requestState` reports `unavailable`. Only
`conflict:<O>` answers 409, which `requestState` reports as `conflict`.
Other subjects keep being served.

## Limits

| Limit | Value |
| --- | --- |
| Subjects per binding | 8 |
| Witnesses per subject | 4 |
| Request body | 32 KiB |
| Signed `dt` freshness | within 30 s of UTC |
| Requests per scheduler tick | 2 |
| Pending state replies | 8, one per subject, each signed within 5 s |
| Active witness rounds | 2, each client 8 s, each round 60 s |
| Retry after a failed round | 30 s; a completed round is renewed after 60 s |
| Usable age of a round's result | 90 s |
| Events per subject, including inception | 64 |
| Bytes per event frame | 8 KiB |
| Body bytes per witness response | 512 KiB |
| Policy storage | 16 MiB, 256 KiB of it kept for cuts and conflict latches |
| Client: tuples per controller database | 32 |
| Client: watchers per subject | 4 |
| Client: exchange time, reply size | 5 s, 32 KiB |

When a limit is reached the request is refused or the round is abandoned.
Nothing is evicted.

## Rollback and recovery boundaries

- A clock found below the stored floor, or a binding row that changed under
  the running node, latches a fault: every later request answers 503 and
  the node stops. A start while the clock is still below the floor is
  refused. A withdrawn grant only refuses C's requests with 403; the node
  keeps running.
- A transition into W's copy of a subject's KEL that did not finish leaves
  a pending marker; the subject is quarantined for offline review and never
  repaired automatically.
- A held subject is never resolved, rolled back or switched to another
  branch automatically; deciding a hold is an offline step outside kli.
- The node trusts the operator and the local storage. It does not resist an
  owner restoring a backup of R. A state reply signs an observation without
  a request nonce over plain loopback HTTP: it provides no channel binding
  or confidentiality and does not prove the world's latest state.
- Moving or copying R gives it a new inode, and the binding then no longer
  matches. Provision the new root instead.
- After a crash or a kill, `kli node status` shows no live node and a new
  run starts a fresh generation over the same stored data.
