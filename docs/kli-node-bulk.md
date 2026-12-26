# Setting up and running a hosted bulk registrar and observer

A bulk registrar (P) holds a read-only copy of one issuer's bulk
credential publication, which P imports from an export the issuer wrote.
A bulk observer (O) will later mirror that publication from P. kli sets
up both roles offline, while no node runs, with the same custody commands
and safeguards as a witness, mailbox or watcher
([kli-node-custody.md](kli-node-custody.md)).

| Command | Registrar (P) | Observer (O) | Result state |
| --- | --- | --- | --- |
| `kli node init --role registrar\|observer` | yes | yes | `pending` |
| `kli node provision --role registrar\|observer` | yes, with `--capture-fd` | yes | `provisioned` |
| `kli node registrar revise` | yes, with `--capture-fd` | no | `revised` |
| `kli node observer revise` | no | yes | `revised` |

Once provisioned, P serves its publication to its enrolled observers
with `kli node run` or `kli node start` and `--role registrar` (see
"Running the registrar" below). The observer cannot run yet:
`--role observer` is refused by run and start, so no mirror syncs.

## The issuer's export

The issuer's own software produces the export, not kli. It calls
`keri.acdc.bulkcapture.finalizeCaptured` once for each anchored bulk
update. Each call finalizes the update exactly once and appends to one
export directory D:

- `b:<16 hex digits>`: one record per update height, holding the exact
  CESR stream the issuer returned for it;
- `manifest-<16 hex digits>.json`: a cumulative manifest per height that
  lists every record so far with its length and SHA-256.

D is a directory with mode 0700 and owned by the issuer's user. Every
file in it has mode 0600 and one link. If a call fails partway, D is
quarantined at the last verified height and the call is never retried.
The issuer's software can compare D with its own history after a restart
(`checkCapture`), which reports either a gap or a quarantine.

The SHA-256 of the newest manifest is the **capture digest**. Hand it to
P's operator over a private channel kept apart from D. kli checks D only
against the digest in P's manifest file. A digest stored beside the
records, or anything else found in D, counts for nothing.

## The sequence

1. **Create the identities.** Run `kli node init` once for P and once for
   each observer, each on its own empty root, with `--http <port>` and
   `--no-tcp`. Each run writes the same three public enrollment frames as
   the other roles, labelled with the selected role.
2. **Exchange enrollment evidence.** P's manifest names 1 to 8 observers.
   Each observer's manifest names exactly one registrar, P.
3. **Choose an epoch.** Generate 16 fresh random bytes and write them as
   32 lowercase hex characters. Give the epoch only to P and its
   observers, offline, and never reuse it.
4. **Provision P**, passing its manifest and D.
5. **Provision each observer.** Its mirror stays empty until it first
   syncs from P, which a later release adds.

```sh
kli node init --head-dir /srv/reg/R --name svc --base "" --alias node \
  --role registrar --http 5701 --no-tcp \
  --enrollment-fd 4 4>enroll.json --yes --passcode-fd 3 3<passcode.txt

kli node provision --head-dir /srv/reg/R --name svc --base "" --alias node \
  --role registrar --expected-aid <P's AID> \
  --manifest-fd 4 4<manifest.json --capture-fd 5 5</srv/export/D \
  --yes --passcode-fd 3 3<passcode.txt
```

`--capture-fd` must name a read-only descriptor of D itself.
`5</srv/export/D` opens the directory that way in sh, bash and zsh. D
must lie outside R and outside the installation lock root, and it must
not be one of the other descriptors. The command only reads D, never
writes to it and never closes the descriptor.

## The manifest

The manifest is one canonical JSON object, sorted and compact, in a
private 0600 file. Every field is required.

| Field | Registrar (P) | Observer (O) |
| --- | --- | --- |
| `schema_version`, `operation`, `role`, `aid` | `"1"`, `provision` or `registrar-revise`, `registrar`, P's AID | `"1"`, `provision` or `observer-revise`, `observer`, O's AID |
| `prior` | `null` on provision; the current epoch on revise | the same |
| `epoch` | the new epoch, 32 lowercase hex | the same |
| `checkpoint` | the pin: `[issuer, masterRipSaid, tuid, lastMasterSn, lastUpdateSaid, mainRoot, kelSn, kelSaid, capturedUtc]` | the same |
| `capture` | the capture digest, 64 lowercase hex | `null` |
| `peers` | 1 to 8 observers, sorted by AID | exactly one registrar |
| `readers` | `[]` | 1 to 8 readers, sorted by AID, each `{aid, evidence}` with one signed nontransferable inception |
| `kel` | the issuer's signed KEL frames up to the pin, at most 512 frames of at most 16 KiB each | the same |
| `observation` | `null` | `[issuer, sn, said, observedUtc]`, an independent observation of the issuer's accepted event |

Each peer is `{aid, http, end, loc, evidence}`:

- `aid` and `http` are the peer's identifier and loopback port.
- `end` and `loc` are the SAIDs of its controller end role and its
  location reply.
- `evidence` holds the three enrollment frames from that peer's
  `kli node init`.

## What is checked before the passcode

Each of these checks runs read-only, before the passcode is used and
before any fence is written. A refusal leaves R exactly as it was, still
`awaiting` after init:

- **Peers and readers.** Every peer's and reader's evidence verifies. Each
  peer's signed location is exactly `http://127.0.0.1:<http>/`, and its
  end role and location SAIDs match. No peer is this service, the issuer,
  or a duplicate. No two ports collide.
- **Issuer KEL.** The KEL frames reach the pinned `kelSn` and `kelSaid`,
  and they don't contradict any history this root has already accepted.
- **Observation.** On an observer, it is independent of the KEL frames and
  not in the future.
- **The export (P only).**
  - D is a private 0700 directory, the same object at every check, and
    neither R, R's run directory, nor anything below R.
  - Its files and manifest chain are exact, and the newest manifest
    matches the manifest's capture digest.
  - D's height equals the pin.
  - Every record is canonical, and every stream passes the single-step
    framing proof before anything parses it.
- **Revise only.**
  - R holds a complete registrar or observer that matches the root, AID
    and alias.
  - `prior` equals the current epoch.
  - The issuer, master registry and tree are unchanged.
  - The pin does not go back, and it doesn't replace a different update
    at the same height.

After the passcode verifies, the command imports the issuer KEL and the
evidence, one proven frame at a time. On P it then replays every height
of D from inception against that KEL. It checks signatures, children and
anchors, then builds the publication registry in one transaction, with
its head written last. It writes the role's policy, its bindings and the
replay floor in one commit to the service database. Finally it reopens
everything read-only and verifies the result before clearing the fence.

## Stores

Init creates a keystore, a database and the empty configuration, and no
reg or mbx store. Provision adds the role's registry at
`keri/acdc/reg/<base>/<name>` (with no base directory when `--base` is
empty):

- **On P**, it holds the verified publication. It is read-only from then
  on, except for revise.
- **On O**, it starts as an empty mirror.

No other role accepts a root that carries the bulk tables, even empty
ones.

## Revising

`kli node registrar revise` and `kli node observer revise` take the common
options of `kli node mailbox revise`, with no `--role`. The node must be
stopped. A revise does the following:

- It replaces the whole peer list. An observer revise also replaces the
  reader list. Leaving an observer out revokes it.
- It rotates the epoch.
- It may advance the pin, but only to a later height of the same tree:
  - **Registrar revise** needs `--capture-fd` pointing at the issuer's
    export as grown to the new pin. It imports only the new heights, and
    the rows it already has must match byte for byte.
  - **Observer revise** advances the trusted pin and keeps the mirror as
    it was.

The ports never change. Stop P and all of its observers before a revise.
Then revise every one of them with the same new epoch. A running P
refuses requests from any observer on a different epoch.

## Running the registrar

Write a version 4 profile, for example `pub.json`:

```json
{"schema_version": "4", "kind": "keri.node.profile", "role": "registrar",
 "head_dir": "/srv/bulk/P", "name": "pub", "base": "", "alias": "reg",
 "http_port": 5661, "tcp_port": null}
```

Then run in the foreground, passing the passcode on a private descriptor:

```sh
kli node run --role registrar --node pub.json --expected-aid <P> --yes --passcode-fd 3 3<passcode.txt
```

The six address options (`--head-dir`, `--name`, `--base`, `--alias`,
`--http` and `--no-tcp`) can replace `--node`. `--role registrar` is
always required, because a profile never selects the role by itself. A
profile of another version or role, and a registrar address with a TCP
port, are refused before any secret or store is read (`INVALID_ARGUMENT`,
exit 2).
`kli node start` takes the same options and leaves P running detached.
`kli node status` and `kli node stop` stay role-free.

Before P reports ready, the run checks, under the node's locks:

- the custody fence is absent;
- the service binding names exactly this head, name, base, alias, HTTP
  port and AID;
- the replay table is intact and its floor is not ahead of the clock;
- the publication, opened read-only, still verifies against its pin;
- the listener is bound to the configured port.

Any other outcome is `INVALID_STATE` (exit 5), and nothing is served.

P publishes no OOBI and takes part in no discovery, so its ready
document carries an empty `oobis` list. With `--output ndjson`:

```json
{"schema_version": "4", "kind": "keri.node.ready", "role": "registrar", "pid": 41,
 "generation": "0123456789abcdef0123456789abcdef", "aid": "<P>",
 "ports": {"http": 5661, "tcp": null}, "oobis": []}
```

`--output json` prints only the final record. Human output prints
`oobi none` in the ready line. The schemas are `node-ready-v4`,
`node-run-result-v4` and `node-profile-v4`.

### What P serves

P listens on `127.0.0.1` only, on one route, `POST /bulk/page`, one
request per connection. Each request is a signed KERI query from one of
the observers in P's peer list, naming P, the current epoch, P's exact
pin and a cursor. P answers with one signed reply holding the next page
of the publication, until a terminal reply marks the end. Every refusal
has an empty body:

| Status | Meaning |
| --- | --- |
| 400 | malformed request, wrong method, path or query, keep-alive |
| 403 | unknown sender, bad signature, wrong destination or epoch, a request time more than 30 seconds off, or a replay |
| 409 | an authenticated request with a different pin or an unknown cursor |
| 413 | a request, header block or attachment over its limit |
| 503 | P is busy, draining or no longer trusts its own state |

A request whose framing is ambiguous, for example a transfer coding or
conflicting lengths, gets no response: P closes the connection.

P accepts a request only within 30 seconds of its own timestamp, and
records it durably before it reads the publication. The record covers
that whole window and survives a restart, so no request is served twice.
P serves at most one page at a time per observer and four in total. If P's replay
store or clock cannot be trusted, P stops serving and the node drains.
Revise P while it is stopped.

## Exit codes and the fence

Exit codes, the custody fence and its phases are those in
[kli-node-custody.md](kli-node-custody.md). For these roles:

- `--capture-fd` missing on a registrar, or given on any other branch, is
  usage (exit 2).
- An unsafe D is exit 4. That covers a D that is not private, a D that
  aliases R, its run directory or another descriptor, and a D that lies
  below R.
- Wrong evidence, a wrong digest, a wrong pin or a wrong epoch is
  `INVALID_STATE` (exit 5).

Every refusal listed under "What is checked before the passcode" leaves
R `awaiting`, and the same command can run again with corrected inputs.

One case reaches the fence. Suppose the manifest's capture digest is
genuine for its export, but the records in that export don't replay
against the issuer's KEL: children reordered, a historical signature
missing, or a root swapped. Only the full replay after the passcode can
see that, and by then the command has already imported the issuer's KEL
and the peers' evidence into the service database. It refuses with exit
5 before it writes any registry, TEL row or bulk policy. Those imported
KEL rows remain as possible local changes. As with any failure during
writes, R stays `applying`, and no command retries or recovers it
automatically.
