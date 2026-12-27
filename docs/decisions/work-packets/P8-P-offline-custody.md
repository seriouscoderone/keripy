# W-123 · P8-P offline node custody

**Wave 0 proposal · 2026-12-25 · architect · independent review by reviewer-adversarial**

[Operator choices](W-123/SIGN-OFF.md) · [ADR-014](../ADR-014-hosted-layers-and-provisioning.md)
lines 34–120, P=A (#5539). Parent b6f1866b17a9540420d884b8547d13df09f6c13e.
Code coordinates refer to weboftrust/keripy at
`2699ea91fcd18b8e996b34bab6236eb72b697d65` under `src/keri/` unless
specified. Python 3.14.7, HIO 0.7.24, LMDB 3.0.0, jsonschema 4.26.0.
Apply ADR-001/004/007/011–014, W-97 M1, W-100 W1 and W-122/Q1 §2.
Work only in assigned worktrees on reviewed parents.

**Goal.** Create a new service identity offline, export enrollment evidence,
then admit independently signed grants on a second invocation. A separate
controller operation selects already authorized watchers. Maintenance is
offline. No role switching, repair, implicit provisioning, delegated/group
expansion, hosted roles, legacy migration, new dependencies or library edits.
No listener, OOBI resolution, HTTP, DNS, daemon, background process or
network scheduler, including during verification.

## A · Requests and effects

Prefix every row with `kli node`. The path selects operation. Only the
first two accept a role flag. No defaults or aliases for leaf options.

| Suffix and additional required arguments | operation | role | successful state |
| --- | --- | --- | --- |
| init --role R --http H (--tcp T or --no-tcp) --enrollment-fd E | init | witness, mailbox or watcher | pending |
| provision --role R --expected-aid A --manifest-fd M | provision | same three | provisioned |
| client provision --expected-aid C --manifest-fd M | client-provision | client | provisioned |
| mailbox revise --expected-aid A --manifest-fd M | mailbox-revise | mailbox | revised |
| mailbox deny --expected-aid A --manifest-fd M | mailbox-deny | mailbox | denied |

All five require explicit `--head-dir`, `--name`, `--base` (empty allowed),
`--alias`, `--yes` and exactly one of `--passcode-fd` or `--passcode-file`.
Use `cli/services/node_planning.py`:25–105 component and absolute head rules. Require
ports 1..65535, H distinct from T. Only witness permits T. Other roles
require --no-tcp. Init rejects expected AID. Provision inherits ports only
from the matching pending marker. Maintenance needs no port selection.
Compare the independently supplied AID to alias, local state, manifest and
any marker under custody. Record it outside the root at enrollment.

**Order before effects.** Parse inert metadata and syntax only. Reject
preview, --dry-run, --confirm-token, --once, profile/--node, generic timeout,
ambient node/head/passcode/timeout controls, prompt, --nopasscode, raw argv
secrets, seed/salt/aeid, source conflicts, unsupported flags and duplicates
with usage 2. Apply even with --yes and before schema resource loads beyond
discovery, profile resolution, stdin, file/FD reads, locks or imports of
service adapters. Help and schema discovery remain inert. No token, hash of
private intent, length, echo, argument value, exception text, traceback,
KEL bytes or denial list in output or logs. S1/H-10 leaves the public
preview path unchanged.

Then require consent and secret selection (8), validate the two pinned
resources and sidecar before consuming inputs, install the flag-only
SIGINT/SIGTERM observer through cleanup and rendering. Use one monotonic
120 s budget from renderer start, lock wait at most 5 s total clipped to
remaining time. Stop at cancellation or deadline between bounded steps,
never interrupt an LMDB commit. No detached handoff. Direct library callers
provide cancellation and have the same checks without signal installation.

Use canonical unsigned decimal FD numbers 3..2147483647. Reject closed,
wrong-mode, TTY, shared descriptor or inode including standard streams,
store/control files and path aliases. Retain checked descriptors across
use. Manifest and enrollment require private single-link 0600 regular
files owned by the effective user, outside the root and lock directory,
at offset zero. Manifest read-only, enrollment write-only empty without
append. Never truncate or follow a path supplied as evidence. Guard the
passcode source as in `cli/common/node_options.py:799–824,851–867`
(4096 bytes, no TTY, bounded FD waits, no environment). Check all aliases
before consuming any source, including a passcode file through its held
descriptor. Borrow caller FDs, close owned duplicates, never reread or
seek back. No success if input identity changes. Use one-shot credential
consumption and discard references in finally. Init requires exactly
21 base64url characters after normal line framing, avoiding hidden suffix
truncation in `app/habbing.py:262–273`. Existing credentials retain the
pinned verifier rules. Never expose derived material.

## B · Custody and durable fence

| Role | Ordered targets under head R, omitting empty base |
| --- | --- |
| witness | keri/ks/base/name, keri/db/base/name, keri/cf/base/name.json, keri/reg/base/alias, keri/mbx/base/alias |
| mailbox | ks, db, cf, mbx as above |
| watcher | ks, db, cf as above |
| client | ks, db, cf of C's existing private root only. No service role or startup. |

1. Compute the exact paths and one WRITE claim per target with
   `cli/services/node_planning.py:149–195` and library exactPath checks.
   Factor a custody-only target builder for client and portless requests.
   Never add client to role_kinds. Recompute and compare selected kinds,
   paths, lock identities and order at the service boundary. No caller
   subset, sibling survey, fallback head or second environment per inode.
2. Pin a trusted no-follow ancestor walk and owned 0700 R. Init requires
   an empty existing R. Create only R/run (0700, exclusive) and node.lock
   (0600) as bootstrap coordination before store mutation. Client may
   create missing run/lock on a verified existing controller root.
   A competing creator must lose. Recheck init emptiness except those two
   verified entries after locking. Refuse stale PID metadata or partial
   setup for manual review. Never delete another generation's records.
3. Acquire exclusive flock on R/run/node.lock first, then one installation
   lease over the complete claim tuple sorted by ASCII lock identity.
   Reuse `cli/services/node_coordination.py:468–554` overlap exclusions,
   common installation lock root, deadline and held-identity checks.
   No PID, control socket, ready file or invocation of _Run.body for offline
   writes. Recheck fstat against retained paths after each wait, before
   opens, writes, publications and release. Refuse replaced files, links,
   unsafe owner/mode, lock-root overlap or inode collision. Require external
   quiescence of nonparticipating tools, older binaries and live deny writers.
4. On existing roots first survey and probe read-only with
   `cli/services/node_admission.py:477–585,614–659`. Require existing version, required
   named handles and exact flags with create=False, protected Keeper globals, valid
   signator and alias material, credential verification before writable
   access and matching empty CF. Use init_credential_verifies
   (`cli/services/lifecycle.py:2090`) against the stored aeid.
   Do not let Habery heal missing state. Close probes before writable opens.
   Each reopen uses a new closed instance registered before fallible work.
   No simultaneous duplicate opens. For first provision require the
   pending identity and absence of all service/client reservations. Do
   not require the final role binding before the call that creates it.
   For maintenance verify existing M1 fully. For client require a clean
   controller with no prior service/client reservation. Native lock.mdb touches count as
   possible effects. Only explicit provisioning creates new policy tables.
5. Publish the fence below before the **first store mutation**. After work
   finish all transactions, force durable environment sync, fsync owned files
   and changed directories, close in reverse order with clear=False. Under
   both locks independently reopen exact-existing readonly with fresh
   instances, verify identity, bindings, table contents and operation
   postconditions, close again. Publish final control state only then.
   Release lease then flock then descriptors. If closure cannot be proved,
   retain custody until teardown. No rollback across environments or
   assumption that a failed response undoes a commit.

### Pending marker protocol

Use `R/run/.custody-v1` and only `.custody-v1.tmp` for staged replacement.
Both names are outside ready-name grammar (leading dot). Fsync R after creating run and run after creating node.lock. Any presence,
including empty, corrupt, linked or abandoned temp, blocks all three
service roles. Open through retained run FD, no-follow, regular single-link
0600 effective owner. Check identity before and after bounded read. Strict
canonical UTF-8 JSON (sorted keys, compact separators, ensure_ascii=False,
one final LF, ≤32768 bytes). All keys required, no additional keys:

~~~text
{v,phase,operation,role,nonce,root,root_dev,root_ino,name,base,alias,aid,http,tcp}
~~~

v is integer 1. nonce is 16 random bytes as 32 lowercase hex digits.
root is exact R, root_dev and root_ino nonnegative integers from retained
R. Components and operation/role pairs follow A. aid is the canonical
44-character local nontransferable AID, null only in creating. Init and
provision use the original H and T (null for no TCP). Maintenance and
client use two null ports. Never store the manifest, credentials or intent
digest. Reject booleans for numbers and duplicate keys at every depth.

| Prior | Permitted transition under lock | Last publication |
| --- | --- | --- |
| absent, fresh root | exclusive creating / init, aid null | after verification and enrollment FD fsync, replace with awaiting / init and actual aid, same nonce |
| awaiting / init | only exact matching provision may replace with applying / provision, retaining nonce and ports | after durable verification unlink marker and fsync run |
| absent, admitted M or eligible C | exclusive applying with exact maintenance or client operation and fresh nonce | after durable verification unlink marker and fsync run |
| creating, applying, malformed, mixed temp or other | refuse every mutator | no retry, removal or automatic repair |

Exclusive creation uses O_CREAT|O_EXCL, full write, fsync file then run.
Replace via exclusive temp, full write, fsync, compare prior inode and
contents, same-directory atomic replace and fsync run. No writes while
publication durability is uncertain. Unlink only the verified applying
record. A crash before the first durable fence may leave coordination
debris only. A crash during writes leaves a fence. Failure after final
unlink may leave fully verified stores with uncertain acknowledgement.
Reinspect offline, never infer success or blindly repeat. A partial export
cannot authorize provision. Operator recovery requires a separate reviewed
procedure. Never instruct operators to remove a fence.

Startup must check both names under rank zero before PID publication,
again before writable access and before readiness, including probe,
foreground and detached child. A preliminary missing-store refusal is
allowed on incomplete roots. No guard may race a writer by trusting only
a pre-lock scan. Preserve marker-free Phase 7 roots and normal control
status/stop. Keep existing _Inspection.check_binding checks. Reject any
bulkpolicy. or w1client. service collision, incompatible m1policy. or w1.
presence even if empty, and unmatched mailbox replay state. Do not open
another role's stores to decide. Protect R/run as part of the installation.
A malicious owner deleting all control evidence or starting an older
binary is outside this advisory-lock guarantee. No downgrade while fenced.

## C · Identity and enrollment

**Init.** Under creating, create only the ordered targets in B.
Use `db/dbing.py:323,499,615–735` with reopen=False then
reopen(exact="fresh", readonly=False) on the selected Keeper, Baser,
legacy Reger and Mailboxer as applicable. Require exclusive leaves,
trusted components and no alternate location. Inject the actual open
Baser into Reger. Create CF exclusively at mode 0600 containing exactly
`{}` without LF and hold a verified immutable empty config
view. Recheck actual selected paths. No call to generic init, Regery,
setupWitness, setupMailbox or setupWatcher. Those have different store
or network ownership.

Inject open ks, db and held cf into persistent Habery with explicit head,
name, base, bran, version=Vrsn_2_0, temp=False, free=False, clear=False.
`app/habbing.py:211–296,363` derives the protection signer and chooses
fresh Salter material separately. Let Manager maintain pidx/ridx. No
manual increments, supplied salt, deterministic fixture keys or lowering
the tier. Create exactly one visible local habitat via makeHab under alias,
nontransferable, one current key, threshold one, no next keys, witnesses,
delegation or group. Require signator, protected private material and
accepted inception. Verify freshly opened aeid against the consumed
credential within one protected service invocation. No second secret read.

Generate only the service's V2 JSON inception, self controller end
and exact HTTP loopback location, plus TCP location if selected
(`app/habbing.py:2178,2277`, makeEndRole and makeLocScheme).
URLs are `http://127.0.0.1:H/` and `tcp://127.0.0.1:T/`.
Process the local replies through normal verification and check accepted
rows, no unconsumed bytes or pending escrows. Independently verify the
alias, names, chain, endpoints, configuration and empty selected auxiliary
stores on reopen. Never start the service to test preparation.

**E output.** After verification but before awaiting, write one canonical
object to E with exactly schema_version="1", role, aid, evidence. Evidence
is an array of three or four unpadded base64url frames in the order above,
one signed V2 JSON body and counted CESR V2 attachments per item. Exclude paths, passcodes, configuration, peer lists and the internal
signator. Include only public enrollment evidence. Limit 65536 decoded bytes per frame and 360448 bytes
for the complete compact sorted UTF-8 document with one final LF. Require
full write and fsync before publishing awaiting. Short write or changed
destination leaves creating, exit 1. Never emit enrollment on stdout.

**M input.** Read M once before mutation through a bounded descriptor,
at most 8 MiB plus one overflow detector, strict UTF-8 JSON object,
optional single final LF. Reject BOM, duplicate keys, trailing content,
surrogates, nonfinite numbers, floats, nesting above 12, >65536 values,
integers outside 0..2^63−1 and boolean substitutes. Enforce limits while
scanning. Validate D then semantic invariants. Require the branch for
the selected operation and role, exact AID and full canonical CESR values.
Require sorted unique lists of recipients, senders, topics, clear, revoked,
subjects by oid and bindings by (controller,watcher,watched). Preserve
witness inception order and evidence dependency order. Normalize nothing.
No paths, binding epoch choice, private key material, raw database rows,
arbitrary options or remote references. An OOBI here is a checked label.

**Evidence boundary.** Validate every frame before dispatch. Require
canonical unpadded base64url round trip and 1..65536 decoded bytes.
Cap each reply body at 32768 bytes (watchclient.ReplyMax).
Each is a single signed JSON V2 message with counted CESR V2 attachments.
Bound total decoded bytes to 6 MiB. No nested, pipelined, generic or
trailing groups. Precheck declared byte counts, exact consumption, SAID,
ilk, role-specific route, authorized parties and signature shapes. Apply
the W-116 fixed-buffer discipline (`acdc/bulkreading.py:690–725`):
direct groupParsator with version=Vrsn_2_0, framed=False,
processive=False must immediately stop with a one-element list and an
empty buffer. Close on yield or refusal. Never drive an unbounded parse
loop on finite input. Verify intact real enrollment vectors pass this
encoding before freezing adapters. Reject shortage, extra material and
unrelated but valid messages.

Use normal Kevery and Revery with explicit remote origin, lax=False
and only the necessary reply routes. Never take local provenance from M.
Dispatch only validated enrollment frames. Require accepted records and
proof of the exact SAIDs and signatures after each step. Refuse unresolved
escrow, collision, superseded grant, silent drop or verification failure.
No OOBI resolution, direct row pin or trust in a claimed key. Changes
after applying remain fenced even on verification failure. Witness and
client have no evidence member. Revise may reuse verified existing facts.
Do not modify service key state or sign arbitrary input during provision.

| Branch | Required checks and exact operation under custody |
| --- | --- |
| witness | Verify fresh five-store graph, protected AID, self end and selected endpoints, absence of imported history, standalone reservations and delivery replay. No grant or policy table creation. |
| mailbox | Accept only referenced single-key nontransferable recipient and sender inceptions then recipients' signed /end/role/add naming this mailbox. For each grant check accepted end, eans, rpys and sole verifying Cigar via checkGrant. Derive binding, call provisionMailbox(db=db, mbx=mbx, binding=b, grants=grants). Require m1policy., m1seen. and matching deny control. |
| watcher | Import C and witness inceptions, pinned witness /loc/scheme replies, witnessed subject inceptions and C's /end/role/add for W. Require exact ports, distinct witnesses, valid indexed threshold against ordered witnesses and matching label. Call provisionWatcher(db=db,binding=b) once. Verify w1. clock and binding, no incompatible reservation. No watched add or network activation. |
| client | Require existing local nontransferable C matching alias and every controller, known W with accepted end and pinned location, C's signed grant and verified subject evidence. Require one existing matching roobi label per subject. Call provisionClient(db=db,bindings=bindings) once. Verify readClient rows, clock, initially unset confirmation and pending fields. No key creation, endpoint signing, remote enrollment or live add. |
| mailbox-revise | Verify old binding, deny control and expected_epoch, then full replacement grants. Require clear ⊆ previously denied retained recipients. Generate distinct fresh epoch. Call provisionMailbox with expected_epoch and clear. Verify carried denials equal (old denials ∩ new recipients) minus clear. Check all delivery/replay bytes preserved. |
| mailbox-deny | Verify complete M1 and expected_epoch. Require revoked to include all existing denials and contain only current recipients. Call publishMailboxDeny(root=R,epoch=expected_epoch,revoked=revoked), verify exact readback. No policy, messages, replay or evidence writes. No clearing. |

Derive b from retained R, device, inode, name, base, alias, aid, integer
v=1, role and a new random 32-lowercase-hex epoch. Mailbox uses exactly
`app/mailboxing.py:167–193` fields except grants passed separately.
Watcher adds http_port from awaiting plus controller, grant_said and
subjects. Require `app/watchserving.py:210–269,383–499` including binding
≤16384 bytes, 1–8 subjects and 1–4 witnesses each, exact OOBI
`http://127.0.0.1:PORT/oobi/O/witness/B`. Preserve W1 inception-only
scope. Client enforces `app/watchclient.py:167–237,273–282`, ≤4 W per
(C,O), ≤32 tuples. Require preexisting controller authority. The direct
roobi.pin in `tests/cli/test_node_watcher_contract.py:295–311` builds
a fixture, never a production authorization path.

**G-W123.** Advisor-keri W-123/Q1 (#5545, #5553,
`~/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-123-Q1-advisor-response.md`).
Enforce before applying and on reopen. For each watched O require
db.kevers.get(O), accepted V2 inception with independently verified
indexed witness receipts meeting bt, and exactly one resolved loopback
witness OOBI for O from prior normal resolution. Require obr.cid == O
and obr.state == Result.resolved. Check B in that inception's witnesses,
accepted witness KEL, matching authorized endpoint and exact location.
Check grant provenance against C's accepted signed reply. Refuse absent,
stale, inconsistent or unprovable evidence. `app/oobiing.py:546–619`
stores failures too. Neither a matching label nor the resolved flag alone
proves authority. provisionClient checks C and W but omits this O check.
Never accept a manifest label as client evidence. The watcher subject's
label in M is separately checked against signed evidence, never stored as
a resolved controller label.

M1 policy ≤65536 bytes, denial control ≤4096 bytes, 1–32 recipients,
1–16 senders per grant. Use `app/mailboxing.py:302–400,465–533`.
Read current epoch from protected `R/mailbox-deny.json` for offline
administration. No new epoch on deny. Refuse mixed epoch even if the
policy write previously succeeded. The CLI requires stopped M, unlike
the existing independent live denial channel. Require exclusive operator
control of that channel during maintenance. Never narrow on a race.

## D · Frozen private schemas

The following Python 3.14 recipe is normative. For each name write raw
unchanged as `cli/common/schemas/node-custody-<name>-v1.schema.json`.
Hash includes one LF. No network lookup, resolver injection, global URN
addition or code evaluation at runtime. Validate Draft 2020-12 schemas
offline, require literal resource digest and exact embedded result schema.
Structural admission alone never proves the semantic checks in A–C.

~~~python
import hashlib, json
draft = "https://json-schema.org/draft/2020-12/schema"
def obj(**p):
    return dict(type="object", properties=p, required=sorted(p),
                additionalProperties=False)
def seq(item, lo, hi):
    return dict(type="array", items=item, minItems=lo, maxItems=hi,
                uniqueItems=True)
def token(n):
    return dict(type="string", minLength=n, maxLength=n,
                pattern="^[A-Za-z0-9_-]+$")
def const(x):
    return dict(const=x)
def doc(stem, branches):
    return {"$schema": draft, "$id": "urn:keri:kli:node-"+stem+":1",
            "anyOf": branches}
aid = token(44)
epoch = dict(type="string", minLength=32, maxLength=32, pattern="^[0-9a-f]+$")
port = dict(type="integer", minimum=1, maximum=65535)
frame = dict(type="string", minLength=2, maxLength=87382,
             pattern="^[A-Za-z0-9_-]+$")
topics = dict(enum=["/challenge","/credential","/delegate","/multisig",
                    "/receipt","/replay"])
grant = obj(recipient=aid, end_said=aid, senders=seq(aid,1,16),
            topics=seq(topics,1,6))
subject = obj(oid=aid, inception_said=aid,
              oobi=dict(type="string",minLength=1,maxLength=160),
              witnesses=seq(obj(aid=aid,port=port),1,4))
binding = obj(controller=aid,watcher=aid,watched=aid,port=port,grant_said=aid)
def base(op,role):
    return dict(schema_version=const("1"),operation=const(op),
                role=const(role),aid=aid)
def m(role, op="provision", **fields):
    return obj(**base(op,role), **fields)
roles = ["witness","mailbox","watcher"]
proof = seq(frame,1,1024)
manifest = doc("custody-manifest", [
    m("witness"),
    m("mailbox",grants=seq(grant,1,32),evidence=proof),
    m("watcher",controller=aid,grant_said=aid,subjects=seq(subject,1,8),
      evidence=proof),
    m("client","client-provision",bindings=seq(binding,1,32)),
    m("mailbox","mailbox-revise",expected_epoch=epoch,clear=seq(aid,0,32),
      grants=seq(grant,1,32),evidence=seq(frame,0,1024)),
    m("mailbox","mailbox-deny",expected_epoch=epoch,revoked=seq(aid,1,32))])
def result(op,role,state):
    return obj(**base(op,role),state=const(state))
output = doc("custody-result",
    [result("init",r,"pending") for r in roles] +
    [result("provision",r,"provisioned") for r in roles] +
    [result("client-provision","client","provisioned"),
     result("mailbox-revise","mailbox","revised"),
     result("mailbox-deny","mailbox","denied")])
for name, schema in (("manifest",manifest),("result",output)):
    raw = (json.dumps(schema, sort_keys=True, ensure_ascii=False,
                      separators=(",",":"))+"\n").encode("utf-8")
    print(name, len(raw), hashlib.sha256(raw).hexdigest())
~~~

| name | bytes | SHA-256 |
| --- | ---: | --- |
| manifest | 5935 | caca043497e4f5b7b3fbc3118a10cdbb0e6f3283877794c96b08edbcb5457c22 |
| result | 3078 | 1654e062de664c65f68a2c041944218e48af4ec4a0988e3776452c13a96ed02e |

## E · Sidecars, dispatch and outcomes

Under `cli/commands/node/` add exactly init, provision, client/provision,
mailbox/revise and mailbox/deny, each with .py and .spec.json.
Keep the four online paths, defaults and v1/v2/v3 resource bytes intact.
Exactly nine node leaves. No legacy alias or wildcard expansion.
Use inert upgraded contract_version "1", command = path joined with
spaces prefixed by "kli ", path array starting with "node", nonempty
summary naming offline writes and refusal effects, formats ["human","json"],
features ["--yes"], item_schema null, exit_codes [0,1,2,3,4,5,6,7,8,130].
protocol_versions reads ["2.0"] for signed evidence, emits ["2.0"]
only on init, otherwise []. Existing v1 runtime reads remain unchanged.

Use closed Draft 2020-12 input_schema with the exact public leaf arguments
of A, snake_case property names, parameters in common then row order,
one flag per parameter, env=[], secret=false, arity "1" except no_tcp
("0", true). Keep --yes and passcode sources in runtime controls only.
Require all applicable fields, init exactly one TCP choice. Reuse node
run lexical constraints for head_dir, name, base, alias, expected_aid and
ports, narrowed to A. Restrict role to the three service literals.
FD properties are integers with A bounds after canonical decimal parsing.
No credential or manifest contents in parameters. Pin every result_schema
to the entire D result document and additionally match operation, role,
state and independent AID to the request before rendering. Fail closed on
resource drift, swapped branches, absent package or substituted sidecar.

| Leaves | mutability | ordered effects |
| --- | --- | --- |
| init, provision, mailbox revise | kel-irreversible | read, local-write, kel-irreversible |
| client provision, mailbox deny | local-write | read, local-write |

Classify by maximal effects including imported KELs. Do not add TEL or
network capabilities. Preserve `cli/common/catalog.py:164–181,308–326`
strict per-path checks. Use a separate custody path predicate before
online node dispatch (`cli/kli.py:924–964`). Never route to the online
child, normal write planner or legacy parser. Keep discovery import-free
of service code. Load only the admitted adapter after A. Ensure typed
library use has the same closed input and output checks.

Single final result through existing envelope and finalizer. Human output
only names role, operation, AID and state. No streaming or provisional
success. Usage/invalid manifest shape 2, missing store or required existing
installation 3, unsafe custody or failed credential 4, stale epoch,
unsupported state, pending or bad evidence 5, lock contention 6, deadline
7, missing consent or passcode 8, signal 130, unexpected error or failed
publication 1. Retain existing fixed error codes and post-effect cleanup
precedence. Report possible local effects after any uncertain write,
including partial export, failed output and failed close. Network remains
not-started. A rendering failure never causes a retry.

## F · Disjoint engineering waves

Names below expand beneath `src/keri/cli/` for implementation and
`tests/cli/` for tests unless marked repository root. A plus denotes
a proposed new file. Supervisor assigns exact parents and integration
owner. Each branch needs independent review of its exact SHA. Never ship
the adapter branch alone.

**Wave 1 · dev-core, library-facing custody and admission**

- +services/node_custody.py owns frozen CustodyRequest, custody_plan,
  check_fence, run_offline, publish_pending and finish_pending. Define
  `execute(request, *, passcode, budget, select_root, export)` returning
  one ServiceOutcome. Request contains operation, role, head_dir, name,
  base, alias, expected_aid, http, tcp, manifest. Inapplicable fields
  are None. Passcode is a one-shot callable. Export is an init-only
  write-and-sync capability over the checked E, no path argument.
  The adapter supplies immutable validated data as canonical manifest
  bytes or None. The service independently parses those same bytes. Revalidate types, branch,
  scopes, authority and consent at the service boundary. Require explicit
  `authorized` boolean on CustodyRequest, true only for --yes or direct
  caller consent. No live stores or callables inside the request.
- +services/node_enrollment.py owns create_identity, verify_frame,
  apply_manifest and verify_reopen. Keep library imports one-way.
  No changes to keri.app, core, db or Keeper. Reuse the existing methods
  in B/C. No run-time execution of the recipe. Share pure semantic checks
  through this module, independent of discovery and argparse.
- services/node_planning.py factors _targets/_claims for custody only.
  services/node_coordination.py factors _Run.lock helpers, inserts
  check_fence in _Run.body under locks before publish and on checkpoints.
  services/node_admission.py extends _Inspection.check_binding and checks
  the fence before open_writable. services/node_runtime.py checks in
  _Node.work and handoff before ready. services/node_daemon.py checks
  start_node and _Start.verify against a held run directory. Preserve
  rank order, signals, PID generation and online role table.
- +services/test_node_custody.py, +services/test_node_enrollment.py and
  services/test_node_{coordination,admission,runtime,daemon,planning}.py.
  Use raw service requests and real scratch stores. No sidecar imports.

**Wave 2 · dev-commands, parallel from same pin after contract freeze**

- common/catalog.py owns NODE_CUSTODY_PATHS, _NODE_EFFECTS,
  _check_node_descriptor. common/dispatching.py owns is_node_custody.
  kli.py owns _dispatch_upgraded and new _dispatch_custody.
  +common/node_custody_options.py owns admit, load_schemas,
  read_manifest, enrollment_sink and finish. Reuse read_passcode.
  No change to the four online entry points.
- E's five module/sidecar pairs own run_cli(parsed, *, flags, budget,
  renderer). Add commands/node/{client,mailbox}/__init__.py for package
  discovery. Add both D resources and literal entries in repository-root
  setup.py alongside the other local node resources. Test the service seam
  with doubles only. No core implementation in the adapter tree.
- +commands/test_node_custody.py, +common/test_node_custody_options.py,
  common/test_{catalog,packaged_catalog,upgrade_catalog_growth,upgraded_dispatch}.py.
  Keep negative coverage for unlisted paths and sidecar drift.

**Wave 3 · dev-core integration on both approved heads**

- Merge without source edits. Own +test_node_custody_contract.py,
  test_{kli_agentic_contract,packaged_entrypoints,node_admission_contract,node_run_contract,node_daemon_contract,node_mailbox_contract,node_watcher_contract}.py
  and repository-root +docs/kli-node-custody.md,
  docs/kli-node-{mailbox,watcher}.md. Update the pinned installed command count from 103 to 108. Replace obsolete four-leaf and
  no-provision assertions precisely. Keep old semantics and fixture
  shortcuts isolated. Any implementation defect goes back to its owner
  on a separate reviewed SHA.

### Acceptance and stopping rules

Use verified private scratch HOME and TMPDIR before imports, canary zero,
non-temp stores under disposable heads for restart. Prohibit live-store
access and external peers. Instrument descriptors, services and networking.

| Gate | Required independent vectors |
| --- | --- |
| F0 | Generate D twice and compare exact hashes in source, wheel and rebuilt sdist. Validate all six manifest and nine result alternatives offline. Mutate each required key, enum, type, branch order, extra field and digest. Poison runtime imports on discovery. |
| F1 | Poison reads, imports, locks, signatures and mutation on every S1 refusal, with and without consent. Exercise private file/FD, closed FD, alias of stderr, same inode, timeout, cancellation, wrong passcode and missing consent. Scan stdout, stderr, debug and repr for input fragments. |
| F2 | Real init → export → provision → existing run/start/stop on all three roles. Before provision, prove probe, run and detached start refuse including witness. Test unchanged marker-free roots and refusal of every mismatched role, AID, base, port, binding and store claim. |
| F3 | Hold rank zero then contend on first and last lease claim. Inject drift of root, lock, run, temp, target, policy, CF and enrollment FD. No second env per inode. Trace no use of sibling stores. Verify all closures before release or retained custody on unknown close. |
| F4 | Kill before/after every fence write, fsync, replace, target creation, transaction, mailbox deny publication, independent reopen, export, final unlink and render. Restart in a new process. Only untouched prior state, fenced refusal or independently verified complete state is admissible. Confirm no silent retry, PID fabrication or repair. |
| F5 | M1 real grants and delivery, deny superset, narrowing refusal, stale revision, explicit clear, retained cursor and replay bytes. Crash between binding and denial. Concurrent live owner yields busy. No history loss or grant substitution. |
| F6 | W1 real witnessed subject, controller and independent peers. Reject forged signature, missing witness, wrong index, failed/absent/multiple roobi, unverified subject, fixture-only label, swapped grant or controller, duplicate reservation and exhausted table capacity. Prove no online enrollment. |
| F7 | Isolated child timeout on short frames, inconsistent counts, valid plus garbage, unrelated route, duplicate JSON, depth/size caps and invalid escrow. Prove no hang. On all offline paths assert zero socket, DNS and resolver work. |
| F8 | Run full existing CLI and affected app/db/core/vdr suites, both offline validators, packaging and final descriptor snapshots. Compare before/after canaries and all pinned online data schemas. No skipped new gates. |

Stop on a failed safety invariant, missing library verifier, need for
core/db changes or unverified authority. Consult advisor-keri on new code
gaps and return scope changes to supervisor. Two correction rounds maximum
before re-evaluation. No push or implementation authority from this packet.
