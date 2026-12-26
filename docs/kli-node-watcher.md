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

The first scope is narrow: a version 2 transferable subject with one key,
threshold one, a fixed witness list and a positive witness threshold. W
observes its inception and the interaction events that follow; a rotation
or any other event pauses that subject without skipping past it.

A database carrying `w1.`, even an empty or corrupt one, can never run as a
witness or a mailbox, and a database carrying the mailbox reservation
`m1policy.` can never run as a watcher. `provisionWatcher` refuses a root
that already carries either reservation, so there is no in-place revision:
to change the subjects, provision a new root.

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
current observation of the subject, and 409 once the subject is latched in
conflict.

To get the state from the controller's side, use the library client:
`watchclient.setWatch(hab=C, watcher=W, watched=O, enabled=True, ...)` sends
the add, and `watchclient.requestState(...)` sends the query and checks the
reply independently with `watchclient.verifyStateReply`. One round of such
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

If W ever sees two different controller-signed events at the same sequence
number, it records both and latches the subject in conflict for good:
nothing is erased or chosen, collection for that subject stops, and every
later query about it answers 409, across restarts, cuts and re-adds.
Freshness is kept only in memory, so after a restart W answers 503 until a
new round completes.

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
- The node trusts the operator and the local storage. It does not resist an
  owner restoring a backup of R. A state reply signs an observation without
  a request nonce over plain loopback HTTP: it provides no channel binding
  or confidentiality and does not prove the world's latest state.
- Moving or copying R gives it a new inode, and the binding then no longer
  matches. Provision the new root instead.
- After a crash or a kill, `kli node status` shows no live node and a new
  run starts a fresh generation over the same stored data.
