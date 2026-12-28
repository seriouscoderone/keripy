# Watching a group inception from a shell and a terminal

keripy ships two small programs that read the same local evidence through one
gateway. Each can be stopped, killed or restarted without affecting the other:

- `python -m keri.cli.observe` prints one JSON line per sample, for scripts and
  pipelines.
- `python -m keri.cli.terminal` is a line-oriented keyboard interface for a
  person at a terminal.

Neither is a `kli` command. Neither has a console entry point or adds a leaf to
the `kli` command tree. `kli` itself, its 110 commands and its output envelope
are unchanged. Both programs only read. They never sign, send, process an
escrow or repair a store, so the only way a group moves forward is for its own
writer to act.

Both work on one keystore at a time, named by `--name` and an optional
`--base`, which resolve the way `kli` resolves them. They read two things:

- **the keystore's identifiers** (capability `identifiers.list`, terminal only);
- **one KERI 2.0 group inception** at sequence number zero (capability
  `groups.inception`): a local, nondelegated, unwitnessed group with a local
  member. The group's prefix and its inception SAID are the same digest.

## Observing from a shell

```sh
python -m keri.cli.observe --name NAME [--base BASE] --pre PRE --said SAID \
                           [--passcode-fd N] [--samples N]
```

Each sample prints one compact UTF-8 JSON object on its own line and flushes it
before doing anything else:

```text
{"version":1,"sample":1,"value":{"pre":"EMq_…","sn":0,"said":"EMq_…","state":"pending","reason":"partial_signatures"}}
```

`version` is the line format (1). `sample` counts from 1 in this process only.
`value` is the group record and always has exactly these five fields. The
format is separate from the `kli` JSON envelope and is not a `kli` output
mode.

By default the program takes one sample. `--samples N` takes N samples, from 1
to 60, waiting at least one second after each read, and never runs two reads
at once. There is no streaming or follow mode, and the program never reads
standard input.

The first failure ends the run. Lines already printed stay valid as history.
Standard error gets exactly one line of the form `keri.cli.observe: CODE:
message`, where the message is fixed text that never contains a value you
supplied. The exit status follows the `kli` table:

| Status | Meaning | Typical codes |
|---|---|---|
| 0 | every sample printed, whatever the state it reports | |
| 2 | usage, unsupported group or capability | `INVALID_ARGUMENT`, `UNRECOGNIZED_ARGUMENT`, `GROUP_UNSUPPORTED`, `PASSPHRASE_NOT_APPLICABLE` |
| 3 | missing keystore or group | `KEYSTORE_NOT_FOUND`, `GROUP_NOT_FOUND` |
| 4 | authentication or an unsafe passcode descriptor | `KEYSTORE_AUTH_FAILED`, `SECRET_FD_UNSAFE` |
| 5 | inconsistent stored evidence (nothing is repaired) | `STATE_INVALID` |
| 6 | a writer holds the keystore | `KEYSTORE_BUSY` |
| 7 | the 30 s sample deadline passed | `SECRET_READ_TIMEOUT`, `OPERATION_TIMEOUT` |
| 8 | the keystore is encrypted and no passcode was supplied | `INPUT_REQUIRED` |
| 130 | interrupted | `INTERRUPTED` |

A busy keystore is never waited for and never retried. Run the program again
once the writer has finished. An interrupt cancels the sample in progress. If
that sample had already finished, its line is printed and the run still ends
with 130, so the line and the status together show which one won.

## Using the terminal

```sh
python -m keri.cli.terminal --name NAME [--base BASE] [--passcode-fd N]
```

Standard input and standard output must both be a terminal. Otherwise the
program exits with status 2 (`TERMINAL_REQUIRED`) before it loads a service or
touches a store. Scripts should use the shell program above.

| Command | Effect |
|---|---|
| `list` | the first page of identifiers, 20 rows |
| `next` | the following page, when the last page offered one |
| `group PRE SAID` | one group inception: state and reason |
| `refresh` | sample the current view again |
| `help` | the commands and the constraints this installation offers |
| `quit` | detach; end of input (Ctrl-D) also detaches |

Every `list`, `next`, `group` or `refresh` takes exactly one fresh sample, with
a 30 s deadline and no wait for locks. While the terminal waits for your input
it holds no lease, store or credential.

### A keyboard-only walkthrough

The excerpt below is from the recorded test walkthrough, on a disposable
keystore with 25 identifiers and a pending group. The terminal started 40
columns wide, so `list` shows each field on its own line. It was then widened
to 120 columns, where `list` shows a table:

```text
kli> list
identifiers of c-m1
view 1, sample 1, at 06:06:05
  1  alias:  extra11
     prefix: EACiumXN-KHlCDBUFISJw8DPZ5FTHVqT03r0xuA2ho09
     kind:   single
…
kli> list
identifiers of c-m1, view 2, sample 1, at 06:06:05
  #  alias            prefix                                        kind
  7  back\\slash      EFF-hWkAowR5ow0xS1_jSoRguBmx78Vjeqyj-wAH6LPt  single
 12  ls\u2028x        EIoLM1glWm5ID3sSqrxSoRmIrdnkE_Jm6q_QzlKZdaZM  single
 18  \x1b[31mred      ELxeX65ZeN6zDbORf94HxkdC2LRl82jiSA2XQwbv-1iX  single
…
more: type next for the following page
kli> group EMq_BIE0s4Gq5_XGr10AV1YybLqGl9S6hOwT4K5ooKIx EMq_BIE0s4Gq5_XGr10AV1YybLqGl9S6hOwT4K5ooKIx
group observation, view 3, sample 1, at 06:06:05
  pre:    EMq_BIE0s4Gq5_XGr10AV1YybLqGl9S6hOwT4K5ooKIx
  sn:     0
  said:   EMq_BIE0s4Gq5_XGr10AV1YybLqGl9S6hOwT4K5ooKIx
  state:  pending
  reason: partial_signatures
kli> refresh
group observation, view 3, sample 2, at 06:06:05
…
kli> quit
detached
```

Three of those aliases were planted to attack the screen. One holds an ANSI
colour sequence, one a Unicode line separator, and one a backslash. They are
printed as the escapes `\x1b`, `\u2028` and `\\` rather than acted on. Bidi
overrides, zero-width characters, tabs and every other control or format
character are escaped the same way, in every displayed value, prefixes
included. A valid prefix contains none of these characters, so it is shown
unchanged. Identifiers are never shortened. On a
narrow terminal a long prefix wraps onto the next screen line, but it is still
the complete value.

### Views, staleness and failures

`list` and `group` each start a new **view**. `next` and `refresh` take the
next sample of the current view. Every result is labelled `view G, sample S, at
HH:MM:SS`. These numbers belong to this process only: another terminal or a
restarted one counts from 1 again, and the numbers cannot be compared across
clients. A list cursor belongs to its view. Starting a `group` view discards
it, so `next` then answers "no further page".

When a sample fails for a transient reason (busy, timed out or interrupted),
the failure is printed as `busy: … [KEYSTORE_BUSY]`. The last good view stays
on screen and is marked `stale: view G, sample S, at T is the last good
sample`. Type `refresh` to try again; nothing is retried for you. After such
a failure in a listing, the list cursor is gone: `next` answers "the listing is
stale", and `refresh` starts again from page one. When the first sample of a
new `list` or `group` fails this way, the previous view still on screen is
named as stale, and `refresh` retries the new request. Any other failure is printed
as `refused: … [CODE]` and clears the view. Output already
printed to the terminal cannot be taken back.

An interrupt (Ctrl-C) during a sample cancels only that sample. An interrupt
while the terminal waits for input ends it with status 130. End of input and
`quit` end it with status 0.

## What the four states mean

A group record has one of four (state, reason) pairs. Each is checked against
the stored evidence in the observed keystore, in this order:

| State | Reason | Evidence |
|---|---|---|
| `complete` | `local_completion` | the inception is accepted (stored body, KEL at sn 0, first-seen links both ways) and the local Counselor completion marker names it |
| `accepted` | `local_kel` | the same acceptance without the completion marker; completion is unknown |
| `pending` | `partial_signatures` | the stored body and a matching partial-signature escrow row, not yet accepted |
| `unknown` | `insufficient_evidence` | not enough matching evidence, for instance a body whose escrow row has gone |

A sample describes what the store held when it was read. The next sample may
differ, and a page is not a snapshot or a change feed. A missing escrow row
never means completion or failure. Contradictory or damaged evidence is
refused as `STATE_INVALID`. ADR-015, "What one group snapshot means", gives
the exact rules.

## Trust boundary and secrets

Both programs are local processes that act with your operating-system user's
existing access to the keystore. Authority comes from that access, the
capability the gateway offers, and the keystore's own passcode. Neither
program accepts a principal, permission, lock root, path or node address from
its input.

- **Passcodes.** A passcode for an encrypted keystore comes only from one
  descriptor above 2, lent with `--passcode-fd N` (for example `3<passcode.txt`
  with a private file, or a pipe). There is no passcode argument, prompt, echo
  or environment fallback: `KLI_KEYSTORE_PASSCODE` is ignored. The descriptor
  is read once, for one sample, and the credential is not kept afterwards.
  - The shell program refuses `--samples` above 1 together with
    `--passcode-fd`.
  - Both programs check that the installation offers the requested
    capability before they read the descriptor, so a refused request leaves
    it unread.
  - The terminal lets you use `help` and `quit` without touching the
    descriptor. It reads it only when you enter a valid `list` or `group`, and
    that one sample ends the session with its exit status.
- **Stores.** Every sample takes shared read claims on the keystore and its
  database, opens them read-only, and releases everything before it returns.
  If the store's location changes while it is being read, the sample is
  refused. A writer holding the claims makes the sample busy (status 6)
  instead of waiting. Reading never changes a store's data files: only LMDB's
  reader table (`lock.mdb`) is touched.
- **Isolated node roots.** These programs never consult them. `--node` and
  `--head-dir` are not accepted, and `KLI_NODE` and `KLI_HEAD_DIR` are ignored.
- **Nothing persistent or networked.** Neither program opens a network
  connection, starts a child process or listener, writes a session file,
  journal or cache, or keeps a handle open between samples.

## Limitations

- **Narrow scope.** Only list and the one group capability exist. No command
  answers, approves, signs, cancels or resumes anything, and no interaction
  capability is advertised.
- **One reader process.** Each process runs one sample at a time. Several
  processes may read the same keystore at once.
- **No long-lived reads.** Neither program holds a live handle, subscription
  or cursor across processes. Reattaching always takes a full fresh sample.
- **Cooperative locks.** Locking protects against writers that take the same
  claims. It is not a sandbox against other programs writing to the store
  directly.
- **List memory.** The list service reads every record before returning a
  page, so memory use is not constant for very large keystores.
- **Canonical terminal input.** A pseudo-terminal in canonical mode limits the
  length of a typed line (1024 bytes on macOS). The terminal itself discards
  any line longer than 4096 bytes whole.

## Rollback

Stop any running copies of either program. Then install the previous approved
build, or delete `src/keri/cli/observe.py` and `src/keri/cli/terminal.py`.
There is nothing else to undo: the programs create no files, configuration or
database records, and neither `kli`, the gateway nor any store depends on
them. Never restore or rewind protocol data as part of this rollback.

## How this is verified

`tests/cli/test_p9_clients.py` runs both programs as real child processes, with
the terminal in its own pseudo-terminal. The stores are written by the real
KERI 2.0 group fixture in `tests/cli/p9_fixture.py`. The tests cover:

- both programs following one group from pending to complete while either one
  is killed or detaches and later reattaches;
- busy, timeout and interrupt handling, end of input, and malformed input;
- narrow and resized terminals, and hostile labels;
- credentials, damaged records and unchanged data files;
- latency over ten runs, and the 60-sample bounds.

The source of truth is ADR-015, "Read the same KERI evidence from shell and
terminal", and its staged plan, section E.
