# W-44/Q2 and Q3: witness composition and ownership; witness diagnostics and WSGI/logger boundary

- **Correlation:** W-44/Q2 (#2386, #2394), W-44/Q3 (#2387), with the ledger `W-44-D1-source-obligations.md` (#2392).
- **Pins:** keripy `c8c1870c`, hio 0.7.21 (`scratchpad/w1` venv), Falcon 4.3.1 (`keripy-wt-core/.venv`), W-38 `b927de98`. All findings come from reading source; nothing was executed.
- **Disposition:**
  - Q2: answered, with a recommended "owner mode" that has no side effects before return, plus two stated residuals.
  - Q3: answered for the named sites. **Escalate** the WSGI/HIO stderr and configured-logger paths as separate gates: no minimal instance-local API closes them.
- **Decision owners:** the human for every library or HIO change; the architect for the ADR-012 contract.

## Correction to my frozen W-41 memo (not edited in place)

Addendum C listed three `Tever.valAnchorBigs` call sites (852, 1022, 1193). **There are four:**
- `__init__`/vcp at 852;
- `update`/vrt at 1022;
- `issue`/bis at 1193;
- `revoke`/brv at 1265.

All are in c8 `vdr/eventing.py`; the method itself is defined at 1375. My earlier grep output was cut off. The architect's count is right.

---

# Q2: setupWitness injection, hosts and ownership

## Q2-1. What c8 `setupWitness` does, in order ([code] Documented, `indirecting.py:42-110`)

1. Hosts: `"0.0.0.0"`, or `"127.0.0.1"` on Windows.
2. `hab = habByName(alias)`, or **`makeHab(..., transferable=False, **kwa)`**: a keystore and database write when the alias is missing.
3. **`Reger(name=hab.name, db=hab.db, temp=hby.temp)`**. Reger's constructor defaults to `reopen=True` (`vdr/eventing.py:2376`), so it **opens at construction**; a failure there exposes no object.
4. `Verifier`.
5. **`mbx` or `Mailboxer(name=alias, base=hby.base, temp=hby.temp)`**, which also opens at construction (`storing.py:25`, `reopen=True`).
6. `ForwardHandler`, `Exchanger([forwarder])`, `Clienter()`, `Oobiery(clienter=...)`, a falcon `App` and its routes.
7. `Respondant(mbx=...)`, which builds a **`Poster`**.
8. Revery, `Kevery(enableKram=True, lax=True, local=False)`, Tevery and the parser.
9. `createHttpServer(...)`, then **`server.reopen()` (bind) at 107-108**: `RuntimeError` on failure.
10. `BaserDoer(reger)`.
11. If `tcpPort is not None`: `serving.Server(host="", port)`, **bind at 116-117**, `ServerDoer`, and `Directant(hab, server, verifier)`. The Exchanger is **not** passed to TCP.
12. `WitnessStart`.
13. Returns `doers = [directant, serverDoer]? + [regDoer, httpServerDoer, rep, witStart, receiptEnd, clienter, scoobiDo]`. The last two come from `*oobiery.doers` (`oobiing.py:328`).

Relevant HIO and keripy behaviour:
- **`ServerDoer.enter` binds again** (A-2).
- **`BaserDoer.enter` reopens the store if it is closed, and `exit` closes it with `clear=temp`** (`basing.py:2166-2216`).
- **tcp `Server.close` closes every accepted connection and then the listen socket** (hio `tcp/serving.py:342-347`). **http `Server.close` closes requests, responses and connections, then its servant** (`http/serving.py:646-660`). So closing the top-level server reaches every *incoming* connection.
- **`DoDoer.exit` and `Doist.exit` stop at the first exception from `dog.close()`.** The remaining deeds are left for garbage collection (`doing.py:1335-1365`). Basis: [code] Documented; the consequence is Inferred.

## Q2-2. Recommendation: one keyword-only "owner mode" with no effects before return ([proposal])

```python
def setupWitness(hby, alias="witness", mbx=None, aids=None, tcpPort=5631, httpPort=5632,
                 keypath=None, certpath=None, cafilepath=None, *,
                 reger=None, httpHost=None, tcpHost=None, owner=None, **kwa):
```

- The nine positional parameters are unchanged. The four new keywords are consumed by the signature and so **never enter `kwa`**. They therefore never reach `makeHab` or `kwa.get("version")`.
- **Default** (`reger is None and owner is None`, hosts None): every step, order, bind, doer list, exception and namespace is byte-for-byte today's.
- **`httpHost` / `tcpHost`:** `None` keeps today's hosts. Otherwise the value must be a non-empty `str` (`TypeError`/`ValueError` before step 2).
  - Pre-effect refusal: **`httpHost is not None` together with all three TLS paths raises `ValueError("httpHost unsupported with TLS")` before step 2.** The TLS branch builds `tcp.ServerTls(..., port=port)` with no host (`indirecting.py:148-154`), and `http.Server(host=..., servant=servant)` does not retarget a supplied servant.
  - This is the minimal choice. A servant-host fix would change a TLS construction path, needs its own scoped approval, and is not recommended now.
- **`reger`:** when given, it is used unchanged as `verfer.reger`, `tvy` and `QueryEnd`. It is **borrowed**:
  - no `BaserDoer` is created for it, so it is never reopened or closed by the graph;
  - it is not reopened, migrated or renamed;
  - it must be an opened `Reger` (`TypeError` if not a Reger, `ValueError` if not `.opened`, both before step 2).
  - Injection is not namespace adoption: the caller chose the path.
- **`owner`** (callable or None). With `owner is not None` ("owner mode"), all of the following apply. Every check raises **before any effect**.
  - **(a)** `reger` and `mbx` are required, so setupWitness constructs **no store**.
  - **(b)** The alias must already exist. A missing alias raises `ValueError("witness alias not found")`; **`makeHab` is never called**. Refusing a transferable alias stays the adapter's job (ADR-011), so no general library guard is added.
  - **(c)** **No early bind:** steps 9 and 11 construct the servers unbound, and the only bind is `ServerDoer.enter`. That removes the double bind, A-2's silent rebind window and every bind effect before return. Readiness is already defined after entry (ADR-011).
  - **(d)** `owner(resource)` is called synchronously for each **independently closable resource the call constructs**, in acquisition order and immediately after construction, before anything later that can fail:
    1. the http `Server`, whose `close` closes its servant and connections;
    2. the tcp `Server` (if enabled), whose `close` closes its connections;
    3. the `Clienter`.
  - **(e)** Owner-callback errors: if `owner(x)` raises, `x` counts as unregistered. setupWitness calls `x.close()` (safe on an unbound server, Inferred; to be tested), then re-raises the owner's exception. Any `close` error is attached as `__context__` and does not replace the owner error. Resources registered earlier stay the owner's.
  - **(f)** The return value is the same doer list, minus `regDoer`, because the Reger is borrowed. The doer order is otherwise unchanged.
  - **(g)** Borrowed `hby`, `reger` and `mbx` are never closed by setupWitness or by any doer it returns. The caller owns them (ADR-011 composition).
- **Validation timing:** all type, value and selection checks happen at the top, before `habByName`. A `callable` check applies to `owner` as well (`TypeError`).

**Why a callback and not a builder or handle:**
- With (a) to (c) in place, setupWitness performs **no fallible acquisition before return**. A raise before return leaves only unbound, unopened Python objects plus the resources already handed to the owner, so there is nothing to abandon.
- The callback is needed only because the CLI must close the top-level servers and the Clienter **independently of HIO's exit chain**, which stops at the first close error.
- A separate builder class would duplicate the graph and is excluded.

## Q2-3. Ownership on every path

| Resource | Default mode (unchanged) | Owner mode: who closes it on success, early raise, failed `Doist.enter`, sibling close error |
|---|---|---|
| Habery, `hab` | caller | caller (borrowed) |
| Reger | constructed and opened by setupWitness; `regDoer` closes it | caller (borrowed; no `regDoer`) |
| Mailboxer | default constructed and opened; **no closer** (F-31; kept as is) | caller (required, borrowed) |
| http Server, plus its connections | `httpServerDoer.exit`, i.e. `server.close()` | owner (registered); its doer exit may close it too |
| tcp Server, plus accepted connections and Reactant sockets | `serverDoer.exit` | owner (registered); also closed by the doer exit |
| Clienter's dynamic outbound clients | `Clienter` DoDoer exit closes the client doers | owner (registered Clienter). See Q2-4. |
| `Poster` outbound messengers (in Respondant) | HIO exit chain only | **residual R-Q2-1** (Q2-4) |
| Reactant DoDoers (one per TCP connection, dynamic) | Directant DoDoer exit | sockets: via the tcp Server owner; generator state: HIO chain |

Rules:
- **Closing twice is tolerated, not promised exactly once.** hio `Server.close` and `Acceptor.close` act on `self.ss` and the connections. Whether a second close is a no-op is **Unknown (U-2)**, so it needs a test.
- The owner must treat a close error on a resource that a doer already closed as a recorded cleanup failure, not a crash.
- **Order and precedence:** the CLI runs `Doist.exit()` first. Then, regardless of its result, it closes each registered resource in reverse registration order, keeping the first error primary and recording the rest. Then come the borrowed stores (ADR-011 Decision 3).

## Q2-4. Dynamic children and residual gates

- **Clienter** keeps a public `clients` list of `(client, doer, dt)` (`httping.py:236`, 277). It has no public close-all.
  - *Proposed minimal seam (in scope):* add `Clienter.close()`, which closes each client and clears the list.
  - Otherwise the owner falls back to Clienter's DoDoer exit, which stops at the first error.
  - Add `httping.py` and its test to the allowlist only if this seam is accepted.
- **Poster** messengers in `Respondant` are created per message. There is no public enumeration or close. **R-Q2-1:** after an aborted HIO exit chain, outbound messenger sockets are released only by garbage collection or process exit.
  - That is acceptable for the foreground `node run`, which exits after drain, provided it is reported honestly.
  - Closing it fully needs a Poster or Respondant ownership seam. That is separate scope; I do not recommend it now.
- **HIO exit chain:** a close error in one sibling stops the remaining `dog.close()` calls (`doing.py:1345-1360`).
  - **R-Q2-2:** making that chain continue needs a HIO change: a dependency change, human-reserved.
  - The owner-registered closes above shrink the residual to generator state and Poster sockets.
- **Failed `Doist.enter`:** a doer whose enter raised runs its own exit. Doers already entered are closed by `Doist.exit` in the CLI's `finally`. Doers never entered hold nothing in owner mode, because there is no early bind and no `regDoer`. [code] Documented (hio `doing.py` 323-383, 760-777); Inferred for the owner graph.

## Q2-5. Allowlist and evidence

- **Library:**
  - `src/keri/app/indirecting.py` (`setupWitness` only);
  - `tests/app/test_indirecting.py`;
  - optionally `src/keri/app/httping.py` and its test, for `Clienter.close`.
- **Not needed:** L-1 to L-4, any `db/` change, any HIO change.
- **T1, defaults:** byte-for-byte doer list, order, routes, binds and exceptions with the new keywords omitted. A spy on `makeHab` gets the same `kwa`.
- **T2:** the new keywords never reach `kwa`, `makeHab` or the version.
- **T3, hosts:** the selected HTTP and TCP hosts bind where they say; TLS plus `httpHost` refuses before any effect.
- **T4, reger:** an injected reger is used, never reopened or closed, and there is no `regDoer`. A wrong type or a closed reger refuses before any effect.
- **T5, owner mode:**
  - missing `reger`/`mbx`/alias refuse before any effect;
  - no `makeHab`;
  - no bind before return (spy on `reopen`);
  - registration order;
  - an owner exception closes that resource and keeps earlier ones registered.
- **T6:** a fault at every construction step, with the owner holding every constructed closable.
- **T7:** a failed enter in each doer; sockets reachable through the owners.
- **T8:** a sibling close error in the HIO chain; the owner closes still run, and the error is recorded.
- **T9:** double close. Pin the hio behaviour (U-2) and tolerate it without claiming exactly once.

---

# Q3: witness diagnostics

## Q3-1. The named sites: signatures and vocabulary ([proposal]; ADR-010 discipline)

- At every site: `None` keeps the old expression character for character.
- When selected: `try: sink("<literal>") except Exception: pass`. The literal carries no values, and `BaseException` propagates.
- Selection is by `is None`, so a falsey callable still counts as selected.
- Each constructor or function runs `if not (diagnostic is None or callable(diagnostic)): raise TypeError("diagnostic must be callable or None")` as its first statement.
- Nothing is inferred from environment, output mode or the CLI.

| Site | API | Code |
|---|---|---|
| `WitnessStart.start` (192) | `WitnessStart(..., *, diagnostic=None, **opts)`, stored as `.diagnostic` | `witness.start.ready` |
| `ForwardHandler.handle` (531) | `ForwardHandler(hby, mbx, *, diagnostic=None)` | `forwarder.payload.empty` |
| `Tever.valAnchorBigs` (1401, once per backer iteration, count kept) | **per call:** `valAnchorBigs(self, serder, seqner, saider, bigers, toad, baks, *, diagnostic=None)` | `tever.anchor.backer` |
| `Clienter`/`Oobiery` (ADR-010, already accepted) | setupWitness passes `diagnostic` to **`Clienter(diagnostic=...)`** and to `Oobiery(..., diagnostic=...)` | existing B3-B6, B8, L4, L5 |

setupWitness gains `*, diagnostic=None` and passes it to:
- `WitnessStart`;
- `ForwardHandler`;
- the HTTP `Tevery(..., diagnostic=)`;
- `Directant(..., diagnostic=)`;
- `Clienter`;
- `Oobiery`.

Oobiery passes its sink only to a Clienter *it* builds (W-38), so setupWitness must configure **both** explicitly.

## Q3-2. Tever propagation without changing shared or cached state

Facts at c8:
- **[code] Documented:** `Tevery.tevers` is the shared `reger.tevers` (an `rbdict`). New Tevers are built for vcp (`processEvent` around 1650), and cached or restored instances are fetched by `self.tevers[regk]` (1682, 1756, 1876, 1990). `rbdict` restores a Tever lazily with `Tever(rsr=..., db, reger)` (2265).
- **[code] Inferred:** a sink set on a Tever at construction would be missing from restored instances. It would also **leak between Teverys** sharing one Reger: the HTTP Tevery and every TCP `Reactant`'s Tevery share `verfer.reger`.

Proposal (per call; nothing stored on a Tever):
- `Tevery(reger=None, db=None, local=False, lax=False, cues=None, rvy=None, *, diagnostic=None)` stores its sink.
- `Tever.__init__(..., *, diagnostic=None)` uses it **only during construction** (vcp, 852) and **does not store it**.
- `Tever.update`, `issue` and `revoke` each gain `*, diagnostic=None` and pass it to `valAnchorBigs`.
- `Tevery.processEvent` passes `diagnostic=self.diagnostic` on every Tever call it makes.

Precedence: the per-call argument is the only source. A cached, restored or borrowed Tever never carries a sink, and other callers keep `None`, which means the old print.

TCP path:
- `Directant(hab, server, verifier=None, exchanger=None, doers=None, *, diagnostic=None, **kwa)` stores the sink and passes it to each **future** `Reactant(..., diagnostic=)` (`directing.py` 382). That Reactant passes it to its `Tevery(..., diagnostic=)` (476).
- Exchanger wiring on TCP is **unchanged**: still not passed. Diagnostics do not enable TCP forwarding.

## Q3-3. WSGI and HIO error output: escalate as a separate gate

Verified at the pins ([code] Documented):
- **HIO `http/serving.py`:**
  - `buildEnviron` sets `environ['wsgi.errors'] = sys.stderr` (690).
  - `serviceReqs` calls `sys.stderr.write(str(ex))` on `HTTPException` (766) and `sys.stderr.write(requestant.error)` (772). Both can be **triggered by any peer** with a malformed HTTP request, and the content may include peer bytes.
  - The Responder logs iteration errors through the hio ogler (around 468-471). `Responder.service` calls the app at 445, before its `try`.
- **Falcon 4.3.1:**
  - `App.__init__` registers `_python_error_handler` for `Exception` (`app.py:399`). That handler calls `req.log_error(traceback.format_exc())` (1226), which writes `timestamp + method + path + ?query + message` to `wsgi.errors` (`request.py:2689-2706`).
  - `_parse_form_urlencoded` also calls `log_error` (2741). It is reached only with `auto_parse_form_urlencoded` on; setupWitness uses the defaults. Inferred unreached.
  - Request and response construction (`app.py` about 420-421) happens **before** Falcon's `try`.

Minimal hooks:
- **Falcon generic path (closable with a public instance API):** in setupWitness, when `diagnostic` is selected, call `app.add_error_handler(Exception, handler)`. The handler calls the sink with a literal such as `witness.http.unhandled` and sets a 500 response with no traceback. More specific HTTPError and HTTPStatus handlers stay in place (Falcon resolves the most specific handler).
  - That is still `indirecting.py`. It must be tested to show the default (`None`) leaves Falcon's handler untouched.
- **HIO `serviceReqs` 766 and 772, and `wsgi.errors=sys.stderr` for other WSGI writers:** **not closable** with any public instance API.
  - The writes go to the process-global `sys.stderr` inside HIO.
  - Overriding `serviceReqs` would copy a broad HIO method (excluded). Redirecting `sys.stderr` is global (excluded).
  - **Remaining gate:** a HIO change, i.e. a new HIO release that takes an instance error sink. That is a dependency change and human-reserved.
  - Until then, ADR-012 must state that peer-triggerable malformed-request stderr lines **remain** in the witness graph.
- Request construction before Falcon's `try`, plus `Responder.service` calling the app outside its `try`: a construction error propagates out of `serviceReps` into the HIO doer, which is a **service failure, not output**. That is robustness, not LC-DIAG. Inferred; to be tested.

## Q3-4. Configured KERI and HIO loggers: escalate; out of instance scope

- About 290 keri ogler `logger.*` sites are reached in this graph (W-41 Addendum C-1(d)). The hio ogler sites include `serviceReqs` `logger.info("Parsed Request: ...")` and `logger.debug(headers/body)` (around 776-779) and `WitnessStart.msgDo` `logger.debug(... parser.ims[:1024])` (`indirecting.py:214`).
- Several log **raw peer input** at INFO or DEBUG.
- They are module-level loggers shared by every instance. Default CRITICAL is **filtering, not suppression**, as the request says.
- No instance-local control exists. Closing this would mean passing a logger or sink into Kevery, Parser, Revery, Exchanger, Tevery and others: a broad protocol-module change (excluded).
- **What can be claimed:** "named print/stderr sites closed under the default ogler levels, when the host has not configured the keri/hio loggers". The `node run` CLI must **not** lower those levels; refraining is not a global mutation.
- A host that configures them opts into their output. **LC-DIAG stays incomplete** for configured-logger purity and for the HIO stderr writes; each is a separate approved follow-up.

## Q3-5. Allowlist and evidence

- **Library:**
  - `app/indirecting.py` (setupWitness, WitnessStart; overlaps Q2, so do them in one item or serialise them);
  - `app/forwarding.py`;
  - `app/directing.py` (Directant, Reactant);
  - `vdr/eventing.py` (Tevery, Tever, valAnchorBigs);
  - tests: `tests/app/test_indirecting.py`, `tests/app/test_forwarding.py`, `tests/app/test_directing.py`, `tests/vdr/test_eventing.py`.
- **No** change to `httping.py` or `oobiing.py` (ADR-010 already accepted), HIO or Falcon.
- **Tests:**
  - **Defaults:** each site's old `print` with exact arguments. Every Tever call path (vcp, vrt, bis, brv) prints `BAK :` once per backer when no sink is set.
  - **Selected:** literal codes only, with natural count and order; `print`, `sys.stderr` and `traceback` poisoned; a falsey callable selects; a sink raising `Exception` is contained; `KeyboardInterrupt`, `SystemExit` and `GeneratorExit` propagate; a non-callable raises `TypeError` first.
  - **Propagation:** HTTP Tevery; two TCP connections opened after start each get a Reactant and Tevery carrying the sink; a cached and a lazily restored Tever produce the selected code via the per-call path; a second Tevery sharing the Reger with `None` still prints, so no state leaks; TCP has no Exchanger.
  - **Privacy:** sentinel strings in backers, payloads, alias and pre never reach the sink.
  - **Falcon:** a selected handler emits `witness.http.unhandled` with no traceback or query text; a `None` handler leaves Falcon untouched.
  - **Residuals:** HIO 766/772 are documented with a test pinning the residual, not hiding it.

---

## Addendum A: architect follow-ups #2402 and #2405

**A1 (#2402).** The architect read the pinned `mdb.c`:
- readonly opens the data file with `MDB_O_RDONLY`;
- writable opens it with `O_RDWR|O_CREAT` (4071-72, 4814-16);
- the lock file uses write and create flags (4079).

That confirms Q1 §1's two Inferred points: a readonly exact open cannot create `data.mdb`, and lock-file creation is an effect of every exact open. Basis: [architect] Documented; I have not read the file myself.

**A2 (#2405). This corrects Q2-1 and Q2-3: closing the tcp Server does *not* reach every accepted socket.** Basis: [code] Documented, hio `tcp/serving.py`.
- `Acceptor.close` closes only the listen socket (162-171). `Server.close` adds `closeAllIx()`, which reaches only promoted `Remoter`s in `.ixes` (342-348).
- Sockets queued in **`.axes`** by `serviceAccepts` (`accept()` at 176-190) are **not closed**.
- `serviceAxes` (261-285) pops `(cs, ca)` and then **raises `ValueError`** on a peer or port mismatch *before* wrapping it. That popped `cs` is unreachable.
- It also only calls `shutdownIx(ca)` (shutdown, not close) on a `Remoter` it replaces.
- All three are peer-reachable socket leaks outside every owner. Inferred.

**Recommendation ([proposal]; owner mode only; no HIO patch):**
- Add a small keripy subclass in `indirecting.py`, for example `class OwnedServer(serving.Server)`.
- `accept()` calls `super().accept()` and adds each non-None `cs` to a per-server set. Use a `weakref.WeakSet` if sockets support weak references (**Unknown**; test it), or else a set pruned whenever a `Remoter` closes.
- `close()` calls `super().close()`, then closes every queued `.axes` socket and every tracked raw socket, continuing past errors.
- Python's `socket.close()` is idempotent, so a socket that its `Remoter` already closed is harmless. [stdlib] Documented.
- **Custody stays one object per server.** The owner registers only the server, not every socket. That avoids an owner registry that grows without bound, which is the "retirement" problem.
- **HTTP:** in owner mode, pass `servant=OwnedServer(host=httpHost-or-default, port=httpPort)` into `http.Server(...)`, which accepts an injected servant. That also routes the selected host through the servant. TLS plus `httpHost` stays refused, as in Q2-2.
- **TCP:** construct `OwnedServer(host=tcpHost-or-default, port=tcpPort)` instead of `serving.Server`.
- Default mode keeps the plain hio classes.
- **Not covered, still separate** (agreeing with #2405):
  - outbound DNS and construction effects (Clienter and Poster);
  - TLS wrapping (`ServerTls` is a different subclass);
  - long-run retirement of closed remoters;
  - draining failed nested deeds (R-Q2-2).
- **Additions to Q2-5:**
  - **T10:** a queued `.axes` socket and a `serviceAxes` `ValueError` socket are both closed by the owner close.
  - **T11:** the default mode still uses the plain `serving.Server` and the servant built by `http.Server`.
