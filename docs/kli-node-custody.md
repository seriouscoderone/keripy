# Setting up a node offline with kli

Five kli commands create and maintain the stores of a witness, mailbox or
watcher node while no node runs. All five stay offline: they open no
listener and do no HTTP, DNS or OOBI work, and nothing keeps running after
they exit.

| Command | What it does | Result state |
| --- | --- | --- |
| `kli node init` | Creates a new identity and its stores under an empty root, and writes public enrollment evidence | `pending` |
| `kli node provision` | Admits the signed grants for that identity's role | `provisioned` |
| `kli node client provision` | Records the watchers a controller has chosen, in the controller's own database | `provisioned` |
| `kli node mailbox revise` | Replaces a stopped mailbox's grants | `revised` |
| `kli node mailbox deny` | Revokes recipients of a stopped mailbox | `denied` |

`kli node init` and `kli node provision` also set up a hosted bulk
registrar or observer, and two more commands, `kli node registrar revise`
and `kli node observer revise`, maintain them.
[kli-node-bulk.md](kli-node-bulk.md) covers those two roles.

`kli node run`, `kli node start`, `kli node status` and `kli node stop`
are unchanged, and roots set up before these commands existed keep working
as before. [kli-node-mailbox.md](kli-node-mailbox.md) and
[kli-node-watcher.md](kli-node-watcher.md) describe how each role runs.

## The sequence for a new node

1. **Create the identity.** Run `kli node init` on an empty directory R
   that you own. It creates the role's stores, one nontransferable KERI 2.0
   identifier with its controller end role and loopback locations, and an
   empty configuration. It writes the enrollment evidence to a file you
   supply, then leaves R pending.
2. **Collect the grants.** Give the enrollment evidence to the parties
   that will use the node. Each of them signs a grant naming the new
   identifier: for a mailbox, every recipient; for a watcher, the
   controller. Gather their signed grants and the KEL evidence into one
   manifest file. A witness needs no grants.
3. **Admit the grants.** Run `kli node provision` with that manifest. It
   verifies every frame, imports the evidence, writes the role's policy,
   and clears the pending state.
4. **Run the node.** Use `kli node run` or `kli node start`, exactly as
   before.

Until step 3 succeeds, R is fenced: `kli node run`, `kli node start` and
the start probe all refuse it with `INVALID_STATE` (exit 5), for every
role, the witness included.

## Inputs and consent

Every custody command takes the address explicitly: `--head-dir R`,
`--name`, `--base` and `--alias`. It does not accept `--node` profiles,
`KLI_NODE`, `KLI_HEAD_DIR` or any node selector.

Each command also needs both of the following:

- **`--yes`.** Without it the command stops with `CONFIRMATION_REQUIRED`
  (exit 8) before reading anything.
- **Exactly one passcode source: `--passcode-file PATH` or
  `--passcode-fd N`.** The file must be a regular file you own, mode 0600.
  A descriptor may also be a pipe. Without a source the command stops with
  `INPUT_REQUIRED` (exit 8). For `init`, the passcode must be exactly 21
  base64url characters (`A-Z`, `a-z`, `0-9`, `-`, `_`). The other commands
  take the passcode of the existing keystore, at least 21 characters.

Manifests and enrollment evidence travel on descriptors, never as paths:

- **`--manifest-fd N`** must be a read-only descriptor of a private file:
  regular, mode 0600, one link, owned by you, at offset 0.
- **`--enrollment-fd N`** (init only) must be a write-only, non-append
  descriptor of an empty private file of the same kind.

Descriptor numbers start at 3. No input may share an inode with another
input, a standard stream, anything under R or anything under the
installation lock directory. Any of these problems is refused as unsafe
input (exit 4) before anything is read.

The commands refuse `--dry-run`, `--confirm-token`, `--once`, `--timeout`,
`--lock-timeout` and literal secret options with usage (exit 2). The whole
operation is bounded at 120 seconds. Waiting for the node lock takes at
most 5 seconds of that, and contention ends with `KEYSTORE_BUSY` (exit 6).

### When the passcode is read and checked

The passcode is loaded once and used once. kli loads its bytes from
`--passcode-file` or `--passcode-fd` before it hands the request to the
custody service, so an unreadable or malformed source fails before any
lock is taken. The service does not use the passcode yet. It first takes
the node lock and the installation lease, then surveys and probes every
existing store **read-only**, and checks everything that can be decided
from reading alone: the identity, the fence, the manifest's grants and
evidence, the epoch and the deny set. Only then does it take the
passcode. It verifies the passcode **read-only**, against the keystore's
stored authentication key (`init_credential_verifies`), before any store
is opened for writing and before any fence is written. A refusal before
that point discards the loaded bytes unused. A wrong passcode is `KEYSTORE_AUTH_FAILED`
(exit 4) and changes nothing. For `init` there is no keystore yet, so the
passcode creates the keystore's encryption, and the new identity is
verified with it before the command finishes.

## Commands

### kli node init

```sh
kli node init --head-dir /srv/mailbox/R --name post --base east --alias box \
  --role mailbox --http 5631 --no-tcp \
  --enrollment-fd 4 4>enroll.json --yes --passcode-fd 3 3<passcode.txt
```

`--role` is `witness`, `mailbox` or `watcher` (or `registrar` or
`observer`, described in [kli-node-bulk.md](kli-node-bulk.md)). A witness
needs a TCP port with `--tcp`; every other role takes `--no-tcp`. Create `enroll.json`
empty, with mode 0600, before you run the command.

R must be an existing, empty directory that you own. The command creates:

- `R/run` and its node lock;
- the role's stores: ks and db for every role; reg for a witness; mbx for
  a witness or a mailbox;
- `keri/cf/<base>/<name>.json`, containing exactly `{}`.

It then creates the identifier and signs its controller end role and its
`http://127.0.0.1:<port>/` location. A witness also gets a `tcp`
location.

Then the command writes, syncs and verifies the enrollment evidence:

```json
{"aid": "<AID>", "evidence": ["<base64url frame>", "..."], "role": "mailbox", "schema_version": "1"}
```

The evidence holds the inception and the signed replies, each encoded as
an unpadded base64url CESR frame. It contains no passcode, path or
private key.

The JSON result is:

```json
{"schema_version": "1", "operation": "init", "role": "mailbox", "aid": "<AID>", "state": "pending"}
```

### kli node provision

```sh
kli node provision --head-dir /srv/mailbox/R --name post --base east --alias box \
  --role mailbox --expected-aid <AID> --manifest-fd 4 4<manifest.json --yes --passcode-fd 3 3<passcode.txt
```

The ports come from the pending state, so you don't repeat them. The
manifest is canonical JSON: sorted keys, compact separators and one final
newline.

**Witness manifest:**

```json
{"aid":"<AID>","operation":"provision","role":"witness","schema_version":"1"}
```

**Mailbox manifest:** add `grants`, at most 32, sorted by recipient. Each
grant names:

- `recipient`;
- `end_said`, the SAID of the recipient's signed `/end/role/add` naming
  this mailbox;
- `senders`, 1 to 16;
- `topics`, 1 to 6 of `/challenge`, `/credential`, `/delegate`,
  `/multisig`, `/receipt` and `/replay`.

Also add `evidence`: the frames of every recipient's and sender's
inception, followed by each recipient's signed grant.

**Watcher manifest:** add these fields:

- `controller`;
- `grant_said`, the SAID of the controller's signed watcher grant;
- `subjects`, at most 8. Each gives the subject's `oid`, the SAID of its
  inception, one loopback witness OOBI, and up to 4 witnesses with their
  ports.
- `evidence`: the controller's, witnesses' and subjects' inceptions,
  each subject's witnessed inception, the witnesses' locations, and the
  controller's grant.

Every frame is proven to be one complete KERI 2.0 message before anything
is imported. It is then imported by strict remote-origin processing and
must be accepted with nothing left in escrow. A manifest that is missing
evidence is refused before the fence moves. The root stays pending, and
you can retry with a corrected manifest.

The result state is `provisioned`.

### kli node client provision

```sh
kli node client provision --head-dir /home/me/C --name me --base "" --alias me \
  --expected-aid <C> --manifest-fd 4 4<bindings.json --yes --passcode-file ~/.secrets/pc
```

This command runs on the controller's own existing root. That root must
hold C as a local nontransferable identifier at the given alias, with no
earlier service or client reservation. The manifest lists up to 32
`bindings`, each `{controller, watcher, watched, port, grant_said}`.

For each binding, the command first proves the following about the
watched identifier from the controller's database, read-only:

- it has an accepted KERI 2.0 inception, whose witness receipts verify and
  meet its threshold;
- exactly one OOBI for it was resolved successfully earlier, and that OOBI
  is a loopback witness OOBI naming one of the inception's witnesses;
- that witness's KEL is accepted, the watched identifier authorizes it as a
  witness, and its location matches the OOBI's port.

A label alone, or a manifest claim, proves nothing. If any of these facts
is missing, the command refuses with `INVALID_STATE` (exit 5) before it
reads the passcode, and it writes nothing.

The command then checks the passcode, fences the root and calls
`keri.app.watchclient.provisionClient`. That call checks the rest of each
binding: the watcher has an accepted end role and the pinned loopback
location on `port`, and the controller's own signed watcher grant has the
SAID `grant_said`. A refusal at this point comes after the fence, so the
root stays fenced for offline review. Check these facts before you run the
command. It creates no key and signs no endpoint.

### kli node mailbox revise and kli node mailbox deny

Both commands need the mailbox stopped, because they take the same node
lock as a running node. A live node makes them return `KEYSTORE_BUSY`
(exit 6). Both also need the binding's current `expected_epoch`, a
32-character hex string. A stale epoch is refused with `INVALID_STATE`.

**Deny** publishes the manifest's `revoked` recipients as the new denial
set. Denials can only be added to: the new set must include every
recipient already denied, and only granted recipients can be named. Deny
writes only `R/mailbox-deny.json`. No policy, message, replay or evidence
store changes. The result state is `denied`.

**Revise** replaces the grants with the manifest's full `grants` list and
starts a new epoch. Every stored message, index and replay marker is kept
byte for byte. A denied recipient that stays in the new grants stays
denied, unless you list it in `clear`; you can clear only such a
recipient. A denied recipient that leaves the grants loses its denial
together with its grant. A new recipient needs its signed grant and inception
in `evidence`. The result state is `revised`.

## Exit codes

| Exit | Meaning |
| --- | --- |
| 0 | Success. The single result names the operation, role, AID and state |
| 2 | Usage, or a malformed or mismatched manifest |
| 3 | A required store or installation is missing |
| 4 | Unsafe input or custody, or a failed passcode |
| 5 | The root is fenced, the state or epoch is wrong, or evidence is bad |
| 6 | The node lock or installation lease is held by someone else |
| 7 | The 120 second bound expired |
| 8 | Consent (`--yes`) or a passcode source is missing |
| 130 | Stopped by SIGINT or SIGTERM between steps, never inside a commit |
| 1 | An unexpected error, or a publication that could not be proven |

JSON output is one final record. Human output prints one line, and it
names only the operation, role, AID and state.

## The custody fence and recovery

While a custody command changes stores, `R/run/.custody-v1` marks R as
fenced. A replacement is staged under `R/run/.custody-v1.tmp` first. If
either name exists, every start, run and probe refuses the root, whether
the file is empty, corrupt or left behind.

| Phase | Meaning |
| --- | --- |
| `creating` | init has started |
| `awaiting` | init finished and the enrollment evidence was exported; only a matching provision may continue |
| `applying` | provision, maintenance or client work is under way |

A command that finishes removes the fence, after reopening every store
read-only and verifying the result independently. A command that is
killed or fails partway leaves the fence:

- **Killed before any store change.** R is either untouched or still
  `awaiting`, and the same command can be repeated.
- **Killed after init's enrollment export.** R is `awaiting`, and a
  matching provision can continue.
- **Killed or failed during writes.** R stays `creating` or `applying`.
  Every command refuses it, and nothing retries or repairs it
  automatically. A partial export never authorizes a provision.

Never delete a fence to get a node running. Inspect R offline, and treat
a fenced root as needing a separate, reviewed recovery procedure, or set
up a new root.

Moving or copying R gives it a new device and inode, and its recorded
identity no longer matches. Set up the new root instead.
