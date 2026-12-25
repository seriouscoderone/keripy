# Bulk publication reader and observer mirror

This guide covers two in-process Python libraries: `keri.acdc.bulkreading` (the publication side, P) and `keri.acdc.mirroring` (the observer side, O). They were written for work packet P7-R1-O2-L1 (W-101, tracks R1b and O2).

They are a local prototype for preserving and mirroring an issuer's original V2 ACDC bulk publications. They are not a service. There is no listener, transport, URL, message route, role token or `kli` verb for either of them; see [What is not available](#what-is-not-available).

The tables in this guide (reason codes, limits, statuses, constants, value shapes and API signatures) are read back from the libraries by `test_guide_matches_the_libraries` in `tests/acdc/test_bulk_mirror_contract.py`. That test also checks that every row of [Evidence](#evidence) names a test that exists.

## Roles and stores

- **Issuer I** finalizes V2 bulk updates (`rip` master registry inception, `bup` bulk updates) with keripy's `Registrar`. I's keys and stores never enter P or O.
- **Publication service P** has its own root. It holds a Baser with I's verified KEL and a `bulkpolicy.` grant, plus a dedicated RegBaser whose `bulkpub.` table carries the original signed batches. Both are provisioned offline. P only reads them.
- **Observer O** has its own root. It holds a Baser with I's KEL, accepted through an independent verified source, plus a dedicated RegBaser whose `bulkmirror.` table is O's only durable copy of the batches. O alone writes `bulkmirror.`.

Each RegBaser is opened with `LMDBer.reopen(exact="existing")`, P read-only and O writable. Only the fixed named tables are opened, each with `create=False`. P requires `bulkpub.` and refuses `bulkmirror.`; O requires `bulkmirror.` and refuses `bulkpub.`. Any other extra table refuses. Neither side constructs a `Regery`, `RegistryStore` or `Suber`, or calls `RegBaser.reopen`.

Each master batch is stored at the key `b:` plus 16 lowercase hex digits of its master sequence number, starting at one. The record format is version byte 1, then a big-endian uint32 child count, then for each field in order a big-endian uint32 length and the exact bytes. The fields are `rip.raw`, `event.raw`, each child's `raw`, then `stream`, the issuer-signed disclosure. P and O store the same record bytes.

## API

All identifiers and digests are qb64 strings. Counters are native non-negative integers, never `bool`. Every refusal raises `bulkreading.BulkReadError` or `mirroring.MirrorError` (both are `ValidationError`) with `.reason` set to one code from [Reason codes](#reason-codes). The message is the code alone.

bulkreading.openPublication(*, baser, db, checkpoint, budget=None)
bulkreading.page(*, publication, grant, cursor, budget)
bulkreading.startCursor(checkpoint)
bulkreading.encodeCheckpoint(checkpoint)
bulkreading.decodeCheckpoint(raw)
bulkreading.recordKey(sn)
bulkreading.encodeRecord(batch)
bulkreading.decodeRecord(raw, budget=None)
bulkreading.FixtureAuthority.grant(self, *, observer, request, cursor, expires, approved=True)
bulkreading.FixtureAuthority.revoke(self, observer)
mirroring.ingestPage(*, baser, db, checkpoint, cursor, page, budget)
mirroring.syncRound(*, baser, db, checkpoint, fetch, budget)
mirroring.openView(*, baser, db, checkpoint, observation, budget=None)
mirroring.lookup(*, view, registry, sn, now)

- `openPublication` takes P's opened private store and P's Baser. It verifies every retained record against the pin and returns a `Publication`, which holds detached record bytes only and no store, Baser, habitat or key reference.
- `FixtureAuthority(publication)` is the only grant authority. It exists for offline tests, has no transport, and allows one authority per publication.
- `page` serves one page under one grant.
- `ingestPage` commits one page to O.
- `syncRound` runs one import round through an injected `fetch(cursor)` callable that returns a `Page`.
- `openView` builds an immutable `MirrorView`, and `lookup` answers from that view alone.
- A `budget` of `None` means the limits in [Limits](#limits).

## Value shapes

| Type | Fields in order |
| --- | --- |
| `bulkreading.Checkpoint` | `(issuer, masterRipSaid, tuid, lastMasterSn, lastUpdateSaid, mainRoot, kelSn, kelSaid, capturedUtc)` |
| `bulkreading.Cursor` | `(masterRipSaid, tuid, afterMasterSn, afterSaid)` |
| `bulkreading.Page` | `(checkpoint, priorCursor, batch, nextCursor, done)` |
| `bulkreading.PublishedBatch` | `(rip, event, children, stream)` |
| `bulkreading.Budget` | `(clock, monotonic, cancelled, updates, registries, leaves, peers, children, event_bytes, stream_bytes, page_bytes, kel_events, kel_event_bytes, signatures, witnesses, nesting, table_bytes, memory_bytes, reads, page_seconds, rebuild_seconds, read_seconds, policy_bytes)` |
| `mirroring.Ingested` | `(cursor, changed, complete)` |
| `mirroring.KelObservation` | `(issuer, sn, said, observedUtc)` |
| `mirroring.MirrorView` | `(trusted, complete, verifiedThrough, index, fault, kel, kelThrough, observedAt)` |
| `mirroring.LookupResult` | `(status, checkpoint, verifiedThrough, kelThrough, ageSeconds, lagBatches, eventSaid)` |

## Constants

| Name | Value |
| --- | --- |
| `bulkreading.PUBLICATION_TABLE` | `'bulkpub.'` |
| `bulkreading.MIRROR_TABLE` | `'bulkmirror.'` |
| `bulkreading.HEAD_KEY` | `b'head'` |
| `bulkreading.RECORD_PREFIX` | `b'b:'` |
| `bulkreading.RECORD_VERSION` | `1` |
| `bulkreading.POLICY_TABLE` | `b'bulkpolicy.'` |
| `bulkreading.POLICY_KEY` | `b'binding'` |
| `bulkreading.STORE_TABLES` | `('evts.', 'ancs.', 'tels.', 'heds.', 'maes.', 'ooes.', 'sits.', 'regs.')` |
| `mirroring.TIP_KEY` | `b'tip'` |
| `mirroring.COMPLETE_KEY` | `b'complete'` |
| `mirroring.CAPTURE_AGE` | `300` |
| `mirroring.KEL_AGE` | `120` |
| `mirroring.MAX_LAG` | `0` |

## Capture and checkpoint rules

- **The checkpoint** (the pin) is the operator's trusted statement of a published frontier: the issuer, master, tree identifier, last master sn and update SAID, cumulative root, the issuer KEL position covering the anchors, and the capture time. It arrives through a trusted offline channel at both P and O. Neither side takes it from a page.
- **At P,** `openPublication` refuses:
  - a capture time later than the budget's clock (`checkpoint-invalid`);
  - a pin older than the retained head (`checkpoint-rollback`);
  - a pin at the same height with different content (`checkpoint-substituted`);
  - a pin past the head (`checkpoint-ahead`).

  It then replays every retained record through `regeventing.ingestSitBatch` on disposable state, and compares it with P's local accepted rows, I's KEL and the pin before it returns.
- **At O,** a page is accepted only when its `checkpoint` equals the pin O was given and its `priorCursor` equals the requested cursor. Otherwise it refuses as `page-invalid`.
  - A pin below O's committed tip refuses as `checkpoint-rollback`.
  - A pin at the same height as O's last complete checkpoint, but different, refuses as `checkpoint-substituted`.
  - A capture time later than the budget's clock refuses as `checkpoint-invalid`.
- **A new pin is a separate offline action.** In these tests P at pin 2 is provisioned as its own root.
- **What a pin captures:** an update that was staged but not finalized is not part of any pin. P at pin 1 never serves U2, even though U2 is staged and anchored in the issuer rows copied to P.

## Pages and cursors

- **The cursor** is `(masterRipSaid, tuid, afterMasterSn, afterSaid)`, starting at `startCursor(pin) = (masterRipSaid, tuid, 0, masterRipSaid)`. There is no client-selected child.
- **The page** for cursor `(M, tuid, n, said)` carries the one complete batch for master sn `n + 1`, whose prior is `said`. Its `nextCursor` is `(M, tuid, n + 1, that batch's said)`. `done` is true only when that batch is the pinned frontier.
- **The empty page:** only at the exact terminal cursor does `page` return `batch=None`, an unchanged cursor and `done=True`.
- **Grants:**
  - `page` checks the grant before any lookup.
  - The grant is consumed on admission and checked again before output.
  - An observer that is not enrolled, or a revoked, expired, reused, unapproved or mismatched grant, refuses as `unauthorized`. For such a grant the check happens before the cursor is examined, so the refusal is the same whether or not the cursor names a retained batch. An enrolled observer holding a valid grant for a cursor off the retained prefix gets `cursor-invalid`.

## Mirror ingestion and recovery

- **`ingestPage` verification order:**
  1. The arguments and store.
  2. I's KEL: events 0 through the local tip present, the SAID at the pin's `kelSn`, and no entries for I in the Baser's `dels.` or `ldes.` duplicity tables (`kel-duplicity`).
  3. A replay of every committed row from sn 1 on fresh `ingestSitBatch` state. The stored `tip` must name the last row, and the stored `complete` must be reproduced by the rows.
  4. The page. A batch page must sit exactly at the committed tip: exact redelivery of a committed page is a no-op; different bytes at a committed ordinal are a `conflict`; any other cursor is a `gap`; a page past the pin is `record-extra`. Its batch is re-encoded and decoded from the original bytes, replayed after the committed rows, its master anchors checked to lie at or before `kelSn`, and its frontier, `nextCursor` and `done` checked.
  5. I's KEL and the anchors once more, then one write transaction. That transaction compares `tip`, inserts the record without overwrite, advances `tip`, and writes `complete` only on the page that ends exactly at the pin.
- **A full map** (`lmdb.MapFullError`) aborts the whole transaction as `storage-full`.
- **Exact redelivery** also checks the page's `nextCursor` and `done`.
- **`syncRound`** checks the store, I's KEL and the full replay before its first `fetch`. A store that fails that proof refuses with no request at all. It then requests pages from the committed tip until the pin is complete or a refusal stops it, and makes at most `lastMasterSn - tip + 1` requests. Exceptions from `fetch` itself (P offline) propagate unchanged and write nothing.
- **The mirror stores the tip cursor, not the pin of an extension in progress.** A pin is checked against the committed rows at its terminal page. A pin whose frontier the committed rows do not reproduce refuses there as `checkpoint-mismatch` and writes no `complete`. A pin the committed rows do reproduce completes.
- **A process killed** before an ingest transaction commits leaves the previous rows. Killed after the commit, it leaves the whole page committed. A restarted round resumes from the committed tip.

## Lookup statuses

| Status | Meaning |
| --- | --- |
| `observed` | The child event `(registry, sn)` is in the last complete checkpoint. `eventSaid` is its SAID. |
| `absentAtCheckpoint` | The child event is not in the last complete checkpoint. This says nothing about the issuer's current state. |
| `stale` | Evidence is too old or a newer verified issuer state exists; see below. |
| `unknown` | No answer can be given from the evidence held. |
| `conflict` | Stored or KEL evidence contradicts itself or the trusted pin. |

`openView` replays every committed row, but exposes only children committed at or below the last complete checkpoint. `lookup` then decides in this order:

1. **`conflict`** when the view's fault is `conflict`, or the KEL observation's SAID differs from the locally accepted event at that sn. A stored-data fault other than a missing KEL, cancellation, budget or busy store is a `conflict` fault. So is a trusted pin behind the mirror's complete checkpoint, or at the same height but different.
2. **`unknown`** when:
   - there is no complete checkpoint, or the view has an `unknown` fault;
   - there is no KEL observation, or the observation is not verifiable locally: its sn is below `kelSn` or beyond the local KEL tip, or O has no accepted event at that sn;
   - `now` is not an aware `datetime`, is before the capture, or is before the observation time.
3. **`stale`** when:
   - the lag (trusted pin height minus complete height) exceeds `MAX_LAG`;
   - the capture age exceeds `CAPTURE_AGE` seconds;
   - the KEL observation age exceeds `KEL_AGE` seconds;
   - the local KEL or the observation is past the pin's `kelSn`.
4. **`observed` or `absentAtCheckpoint`.**

Ages are whole seconds, rounded down. A capture age of 300 is still fresh and 301 is stale; a KEL observation age of 120 is fresh and 121 is stale.

`LookupResult` always carries the complete checkpoint, `verifiedThrough` (its master sn and SAID), `kelThrough` (the verified observation's sn and SAID, or `None`), `ageSeconds` and `lagBatches`. Unknown values are `None`.

## Privacy and lag boundaries

- **A lookup reads only the view.** The view holds plain values and a read-only index. It has no store, client, reader, queue, scheduler or callback. In the contract test, lookups that between them return every status, with P offline, make no reader call and no call to the trapped `socket`, DNS, `subprocess`, `os.open`/`mkdir`/`makedirs` or `Thread.start` functions. They raise no audit event either, outside the `object.*`, `sys._getframe`, `builtins.id` and `time.*` families the hook ignores.
- **Imports are scheduled, not lookup-driven.** Two mirrors running the same scheduled rounds while answering different lookup traces make identical requests at identical times, and end with identical rows.
- **An issuer rotation without republication** turns results `stale` once the rotation is accepted in O's Baser. A rotation that is only reported, without verification at O, turns results `unknown`.
- **No telemetry, logging or per-wallet cache** exists in either library.

## Recovery limits

- O can rebuild only from its own committed rows. P can serve only the records it was provisioned with. Neither derives, re-signs, repairs or shortens a history, and neither reopens I's stores.
- At P, a missing, extra or changed record, or one that differs from P's local accepted history, refuses before the publication is ready.
- At O, a stored row that contradicts the replay, a missing or extra row, an unknown key, or a malformed `tip` or `complete` refuses ingestion and rounds, and a view of such a store answers `conflict`.
- Missing issuer history refuses without network work: `kel-missing` or `kel-mismatch`, with no reader call.
- Production capture, crash consistency between issuance and export, and custody of complete checkpoints are outside these libraries (packet R1b "Hard stop").

## What is not available

The packet's hosted gate stays closed (P7-R1-O2-L1, "Hosted gate stays closed"). These libraries provide none of the following, and the contract test does not claim them:

- a listener, transport, URL, message route, interchange format or `kli` verb;
- network synchronization of pages or of issuer KELs;
- a registrar, registry, observer or backer node role. `kli node run --role` refuses each of these as `UNSUPPORTED_CAPABILITY` before touching P's or O's root.
- backer service, TEL receipts or KEL witness receipts for TELs. Track R1a is a documented no-go.
- legacy registry events (vcp, vrt, iss, rev, bis, brv). A legacy body refuses as `unsupported` at P and at O.
- authenticated or confidential transport, or KRAM-based authorization. The `FixtureAuthority` is an offline test fixture only.
- live interoperability, freshness beyond the checkpoint and observation ages above, or any statement about the issuer's current global state.

## Short or malformed reply streams

Before any batch is replayed, at P in `openPublication` and at O in `ingestPage` and `syncRound`, `bulkreading._signatures` checks that the batch's `stream` is exactly one complete signed reply. It takes one step of the parser over a private copy of the bytes. The check passes only when that step finishes at once with exactly one message and no bytes left over.

Any other stream refuses as `batch-invalid`, without waiting for more bytes, and the parser is closed. That covers a stream cut short, a wrong attachment count, an empty stream, a trailing partial or complete second reply, and a bare group counter. The record codec frames fields by length, so such a stream still decodes, and this check is what refuses it. A refused page writes no row and releases the store, so the next round on the same store can proceed.

## Reason codes

| Code | Defined in | Meaning |
| --- | --- | --- |
| `store-invalid` | bulkreading | not an opened private store or Baser, or wrong type |
| `store-handles` | bulkreading | a fixed handle is missing, unexpected or has other flags |
| `store-role` | bulkreading | the role's table is absent, or the other role's table is present |
| `policy-absent` | bulkreading | no `bulkpolicy.` grant in P's Baser |
| `policy-invalid` | bulkreading | the grant is not the closed v=1 JSON object |
| `policy-mismatch` | bulkreading | the grant does not bind this root, identity or pin |
| `config-invalid` | bulkreading | P's configuration is not exactly `{}` |
| `checkpoint-invalid` | bulkreading | malformed checkpoint, or a capture time in the future |
| `checkpoint-rollback` | bulkreading | the pin is older than the retained head or the committed tip |
| `checkpoint-substituted` | bulkreading | same height as the retained or complete checkpoint, different content |
| `checkpoint-ahead` | bulkreading | the pin extends past P's retained head |
| `checkpoint-mismatch` | bulkreading | replay does not end at the pinned frontier |
| `kel-missing` | bulkreading | the issuer KEL or a peer KEL is not in the Baser |
| `kel-mismatch` | bulkreading | the pinned KEL position is not the accepted event |
| `anchor-beyond-kel` | bulkreading | a master anchor lies after the pinned KEL position |
| `record-missing` | bulkreading | a retained record or the head is absent |
| `record-extra` | bulkreading | an unexpected key or a record past the pin |
| `record-invalid` | bulkreading | a record fails the codec |
| `record-mismatch` | bulkreading | a record differs from the local accepted history or the expected master position |
| `batch-invalid` | bulkreading | a batch's stream is not exactly one complete signed reply, or the batch fails `ingestSitBatch` verification |
| `unsupported` | bulkreading | not a V2 ACDC `rip` or `bup` (legacy vcp and the like) |
| `cursor-invalid` | bulkreading | malformed cursor, or not on the retained prefix |
| `unauthorized` | bulkreading | no valid one-use grant for this exact request |
| `busy` | bulkreading | read limit reached, this peer already reading, or an ingest already running on this mirror store |
| `over-budget` | bulkreading | a size, count, memory or time limit was exceeded |
| `cancelled` | bulkreading | the budget's cancel check returned true |
| `closed` | bulkreading | the publication was closed |
| `page-invalid` | mirroring | not a Page for this pin and cursor, or its claims are wrong |
| `gap` | mirroring | the page does not follow the committed tip |
| `conflict` | mirroring | different bytes at a committed ordinal, or stored rows disagree |
| `tip-invalid` | mirroring | the stored tip or complete marker is malformed |
| `storage-full` | mirroring | the mirror environment's map is full; the transaction was aborted |
| `kel-duplicity` | mirroring | the issuer KEL has entries in `dels.` or `ldes.` |
| `view-invalid` | mirroring | not a MirrorView, or an invalid lookup or observation argument |

The mirror reuses the bulkreading codes for checks the two sides share.

## Limits

These are the packet's ceilings, `bulkreading.LIMITS`. A `Budget` may lower any of them. When a budget is used, a limit that is zero, negative or above its ceiling refuses as `over-budget`.

| Name | Value |
| --- | --- |
| `updates` | 128 |
| `registries` | 512 |
| `leaves` | 2048 |
| `peers` | 8 |
| `children` | 16 |
| `event_bytes` | 16384 |
| `stream_bytes` | 65536 |
| `page_bytes` | 393216 |
| `kel_events` | 512 |
| `kel_event_bytes` | 16384 |
| `signatures` | 8 |
| `witnesses` | 8 |
| `nesting` | 32 |
| `table_bytes` | 67108864 |
| `memory_bytes` | 134217728 |
| `reads` | 4 |
| `page_seconds` | 5.0 |
| `rebuild_seconds` | 120.0 |
| `read_seconds` | 1.0 |
| `policy_bytes` | 16384 |

## Evidence

Each claim above is backed by at least one of these tests.

| Claim | File | Test |
| --- | --- | --- |
| Hosting roles refused on both roots, no change | `tests/acdc/test_bulk_mirror_contract.py` | `test_gate_a_hosting_roles_are_refused_on_both_roots` |
| Legacy bodies unsupported at P and at O | `tests/acdc/test_bulk_mirror_contract.py` | `test_gate_a_legacy_bodies_are_unsupported_on_both_sides` |
| No backer, receipt, transport, key or CLI code | `tests/acdc/test_bulk_mirror_contract.py` | `test_gate_a_neither_library_holds_backer_receipt_transport_key_or_cli_code` |
| Pin 1 serves only U1; staged U2 absent at the checkpoint | `tests/acdc/test_bulk_mirror_contract.py` | `test_r_pin_one_serves_only_u1_and_the_mirror_completes_h1` |
| Extension to pin 2 from (1, U1) after restarts; same bytes at P and O | `tests/acdc/test_bulk_mirror_contract.py` | `test_r_extend_to_pin_two_after_restarting_both_sides` |
| Altered pages never reach the mirror | `tests/acdc/test_bulk_mirror_contract.py` | `test_r_minus_altered_pages_never_reach_the_mirror` |
| Outsider, revocation and no existence oracle | `tests/acdc/test_bulk_mirror_contract.py` | `test_r_minus_outsider_revocation_and_no_existence_oracle` |
| Kill before and after each commit; resume from the tip | `tests/acdc/test_bulk_mirror_contract.py` | `test_o_kill_before_and_after_each_commit_during_a_live_round` |
| A pin is checked against the committed prefix at its terminal page | `tests/acdc/test_bulk_mirror_contract.py` | `test_o_restart_mid_extension_completes_only_at_a_frontier_that_matches` |
| O− refusals and disk full keep the preceding view | `tests/acdc/test_bulk_mirror_contract.py` | `test_o_minus_refusals_keep_h1_while_p_stays_online` |
| Missing issuer history asks P for nothing | `tests/acdc/test_bulk_mirror_contract.py` | `test_o_minus_missing_signer_history_asks_p_for_nothing` |
| Lookups never reach P, in every status | `tests/acdc/test_bulk_mirror_contract.py` | `test_privacy_lookups_never_reach_p_in_any_state` |
| Scheduled rounds independent of query traces | `tests/acdc/test_bulk_mirror_contract.py` | `test_privacy_scheduled_rounds_are_identical_for_different_query_traces` |
| Age 300/301 and KEL age 120/121 | `tests/acdc/test_bulk_mirror_contract.py` | `test_privacy_age_and_kel_age_boundaries_on_the_joined_view` |
| Rotation without republication is stale | `tests/acdc/test_bulk_mirror_contract.py` | `test_privacy_rotation_without_republication_turns_results_stale` |
| Shared caps at the limit and one below | `tests/acdc/test_bulk_mirror_contract.py` | `test_bounds_shared_caps_at_limit_and_one_below` |
| Cancellation before any request | `tests/acdc/test_bulk_mirror_contract.py` | `test_bounds_cancellation_stops_a_round_before_any_request` |
| Resource balance with the collector off and a held traceback | `tests/acdc/test_bulk_mirror_contract.py` | `test_bounds_joined_rounds_balance_with_the_collector_off` |
| This guide matches the libraries | `tests/acdc/test_bulk_mirror_contract.py` | `test_guide_matches_the_libraries` |
| P opens read-only and never writes | `tests/acdc/test_bulkreading.py` | `test_store_is_opened_read_only_and_never_written` |
| P's policy is closed and bound to the actual root | `tests/acdc/test_bulkreading.py` | `test_policy_is_closed_and_bound_to_the_actual_root` |
| P refuses stale, substituted and extending pins | `tests/acdc/test_bulkreading.py` | `test_stale_substituted_and_extending_pins_are_refused` |
| P's grants are private, one-use and exact | `tests/acdc/test_bulkreading.py` | `test_r_minus_grants_are_private_one_use_and_exact` |
| Tampered batches never open at P | `tests/acdc/test_bulkreading.py` | `test_r_minus_tampered_batches_never_open` |
| Short or malformed streams refuse in one step | `tests/acdc/test_bulkreading.py` | `test_signatures_take_one_bounded_step_on_every_framing` |
| The parser is closed on every path | `tests/acdc/test_bulkreading.py` | `test_signatures_close_the_parsator_on_every_path` |
| A short-stream record never opens at P | `tests/acdc/test_bulkreading.py` | `test_open_publication_refuses_a_short_stream_record` |
| A short-stream page writes no row and releases the store | `tests/acdc/test_bulkreading.py` | `test_mirror_round_refuses_a_short_stream_page_and_retries_cleanly` |
| O's stored rows that disagree fail closed, and a round asks P for nothing | `tests/acdc/test_mirroring.py` | `test_conflicting_or_extra_stored_rows_fail_closed` |
| O refuses duplicity in `dels.` and `ldes.` | `tests/acdc/test_mirroring.py` | `test_kel_duplicity_refuses_and_conflicts` |
| O refuses rollback, substitution and future capture | `tests/acdc/test_mirroring.py` | `test_pins_never_roll_back_or_substitute` |
| O's store changes under the commit are refused | `tests/acdc/test_mirroring.py` | `test_store_changes_under_the_commit_are_refused` |
| O's capture and KEL age boundaries | `tests/acdc/test_mirroring.py` | `test_capture_and_kel_age_boundaries` |
