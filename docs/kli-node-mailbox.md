# Running a standalone mailbox node with kli

A mailbox node stores messages that a permitted sender forwards to a
recipient, and lets that recipient read them back over HTTP. It holds one
local, non-transferable identifier (M). Every recipient (A, B, ...) and
sender (S) is remote: each keeps its own keystore and reaches M only through
M's OOBI.

`kli node run --role mailbox` runs the node in the foreground.
`kli node start --role mailbox` runs it detached; `kli node status` and
`kli node stop` then work exactly as they do for a witness. The mailbox role
never opens a registry store, never listens on TCP and never receipts
events.

## Before the first run: offline provisioning

Provisioning is a one-time offline step, done while no node runs on the
root. With kli it takes two commands, described in full in
[kli-node-custody.md](kli-node-custody.md):

```sh
kli node init --head-dir R --name <name> --base <base> --alias <alias> --role mailbox \
  --http <port> --no-tcp --enrollment-fd 4 4>enroll.json --yes --passcode-fd 3 3<passcode.txt
kli node provision --head-dir R --name <name> --base <base> --alias <alias> --role mailbox \
  --expected-aid <M> --manifest-fd 4 4<manifest.json --yes --passcode-fd 3 3<passcode.txt
```

`init` creates M and the stores below. It also writes the public enrollment
evidence that each recipient needs in order to sign its grant. `provision`
admits those signed grants and does everything described in the rest of
this section. Between the two commands, R is fenced: `kli node run` and
`kli node start` refuse it with `INVALID_STATE`. The node checks the result
at every start and refuses anything incomplete; it never finishes
provisioning for you.

The root R must be new and dedicated: a fresh identity, no witness duties
and no earlier service history. It holds exactly four stores:

| Store | Path under R |
| --- | --- |
| Keystore (encrypted with your passcode) | `keri/ks/<base>/<name>` |
| Database | `keri/db/<base>/<name>` |
| Configuration, exactly `{}` | `keri/cf/<base>/<name>.json` |
| Mailbox | `keri/mbx/<base>/<alias>` |

`kli node provision` checks and imports the following before it calls
`keri.app.mailboxing.provisionMailbox`. If you use the library directly
instead, under your own exclusive custody, the database must already hold:

- M as the only local identifier, under the alias `<alias>`, with one key
  and no next keys;
- M's controller end role and exactly one location, `http://127.0.0.1:<port>/`;
  no TCP location;
- every recipient's and sender's KEL, and each recipient's signed grant
  naming M as its mailbox, imported through normal KERI processing.

`provisionMailbox` writes the binding into the database's `m1policy.`
reservation, initialises replay protection in the mailbox store, and then
publishes the deny control `R/mailbox-deny.json`. The binding names R, its
device and inode, name, base, alias, M, a fresh 32-character hex epoch, and
up to 32 grants. Each grant names one recipient, the SAID of its accepted
grant, up to 16 permitted senders and a subset of the topics `/challenge`,
`/credential`, `/delegate`, `/multisig`, `/receipt` and `/replay`.

A database carrying `m1policy.`, even an empty or corrupt one, can never run
as a witness: `kli node run --role witness` refuses it before opening
anything for writing.

## Running

Write a version 2 profile, for example `post.json`:

```json
{"schema_version": "2", "kind": "keri.node.profile", "role": "mailbox",
 "head_dir": "/srv/mailbox/R", "name": "post", "base": "east", "alias": "box",
 "http_port": 5631, "tcp_port": null}
```

Then run in the foreground, passing the passcode on a private descriptor:

```sh
kli node run --role mailbox --node post.json --expected-aid <M> --yes --passcode-fd 3 3<passcode.txt
```

The six address options (`--head-dir`, `--name`, `--base`, `--alias`,
`--http` and `--no-tcp`) can replace `--node`. `--role mailbox` is always
required: a version 2 profile never selects the role by itself, and a
mailbox address with a TCP port is refused before anything is read.

With `--output ndjson`, the node prints one ready document while it serves:

```json
{"schema_version": "2", "kind": "keri.node.ready", "role": "mailbox", "pid": 41,
 "generation": "0123456789abcdef0123456789abcdef", "aid": "<M>",
 "ports": {"http": 5631, "tcp": null},
 "oobis": ["http://127.0.0.1:5631/oobi/<M>/controller"]}
```

When `--duration` expires it ends with a `keri.node.stopped` result
(schema version 2, reason `duration-expired`). A signal ends it with exit
code 130.

`kli node start --role mailbox` takes the same options and returns once the
detached node's ready document has been checked. `kli node status --head-dir R`
reports the live generation. `kli node stop --head-dir R --generation G --yes`
stops only that generation.

Every start checks, while every store is still read-only, that M matches
`--expected-aid`, that the binding is complete and names exactly this root
(including its inode), that every grant still verifies against its accepted
evidence, and that the deny control matches the binding's epoch. Any of
these failures ends the start with `INVALID_STATE` before any store is
reopened for writing.

The keystore passcode is checked later: the stores are reopened for writing
first, and the passcode is read when the keystore is unlocked to build the
node. A wrong passcode ends the start with `KEYSTORE_AUTH_FAILED` and writes
nothing to the stores.

## What the node serves

- `GET /oobi/<M>/controller`: M's OOBI.
- `POST /` with a signed `/fwd` exchange from a permitted sender: stores the
  nested message for the recipient and topic, then answers 204.
- `POST /` with a signed `mbx` query from a recipient: answers with an
  event stream from the requested index.

Every other route answers 404, including `/receipts`, `/query` and
`/ext/oobi`.

## Delivery limits

| Limit | Value |
| --- | --- |
| Stored messages per recipient topic | 256 |
| Stored messages in total | 4096 |
| Stored bytes in total | 16 MiB |
| Request body | 16 KiB; attachments 24 KiB; nested child 8 KiB |
| Signed `dt` freshness | within 30 s of UTC |
| Replay markers | 4096 live; a duplicate answers 409, a full table 503 |
| Open streams | 16 in total, 2 per recipient, each lives 25 s |
| Events sent per scheduler tick | 4 across all streams |

When a limit is reached the request is refused. Nothing is evicted.

## Reading, and historical access

Each recipient topic is a sequence numbered from 0. A query asks for one or
more granted topics from an index, which may run up to the next free
index; anything beyond the tail answers 409. The kli Poller records the last
index it received for each topic in its own database and asks for the next
one, so after a restart it resumes where it stopped. That index records
receipt, not processing, and a disconnect before it is recorded can repeat
a message. There is no exactly-once delivery.

Stored messages keep their indices when a grant is removed. Granting the
same recipient again, through an offline revision, restores access to
everything still stored under its granted topics. M1 has no history
transfer or truncation.

## Revoking a recipient

With the node stopped, `kli node mailbox deny` publishes a larger deny list
for the current epoch (see [kli-node-custody.md](kli-node-custody.md)). It
takes the node lock, so it returns `KEYSTORE_BUSY` while the node runs. To
cut a recipient off while the node keeps running, publish the list with the
library instead, using
`keri.app.mailboxing.publishMailboxDeny(root=R, epoch=..., revoked=[...])`.
Either way, the file is replaced atomically and recipients are only ever
added. The running
node rereads the control at every request and at each maintenance check
(every 0.25 s): it then closes that recipient's open streams and refuses its
reads and any further forwards to it with 403, while other recipients
continue. The denial persists across restarts.

To change grants, senders or topics, stop the node and run
`kli node mailbox revise` with the current epoch and the full new grant
list. It calls `provisionMailbox(..., expected_epoch=<current epoch>)` with
a fresh epoch. A revision keeps every stored message, index and replay
marker, and carries existing denials unless you clear them explicitly. Root
and identity fields cannot change.

## Rollback and recovery boundaries

- A missing, unsafe, malformed or mismatched deny control (for example one
  restored from an older epoch) stops a running node and refuses every
  later start. It fails closed; nothing reverts silently to allow.
- Policy or integrity uncertainty while running latches a fault: every
  later request answers 503 and the node stops. Restart only after the
  cause is fixed offline.
- An interrupted provisioning is refused at start and left for offline
  inspection; the node never completes or repairs it. An interrupted kli
  custody command leaves the fence `R/run/.custody-v1` in place, and every
  start refuses the root until it is resolved. Never delete the fence; see
  [kli-node-custody.md](kli-node-custody.md).
- The node trusts the operator and the local storage. It does not resist
  an owner restoring a backup of R, and it does not provide transport
  confidentiality or protect against a compromised local host.
- Moving or copying R gives it a new inode, and the binding then no longer
  matches. Provision the new root instead.
- After a crash or a kill, `kli node status` shows no live node and a new
  run starts a fresh generation over the same stored data.
