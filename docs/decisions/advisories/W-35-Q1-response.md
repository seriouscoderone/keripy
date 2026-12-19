# W-35/Q1 — Advisor response: minimal library diagnostic sink (ADR-010, LC-DIAG)

- **Correlation:** W-35/Q1 (request #1962, addendum #1964, checkpoint #1967; scope note #1965)
- **Disposition:** `answer` (source-verified), with one scope item for the supervisor (logger sites, #1965) and one graph-coverage limit the ADR must state.
- **Decision Owner:** architect drafts ADR-010; supervisor decides #1965 scope; **human** signs off on ADR-010 and on any later library change (`src/keri/app/*` is outside the human-reserved `core/`, `db/`, `habbing.py`, `keeping.py`, but #1856 3B requires separate human sign-off).
- **Pins:** keripy `c8c1870c60744d505eba82602c83cb4796085f31`; hio 0.7.21; Python 3.14.7. All line numbers are from `git show c8c1870c:<path>`. No store, network or source change was made; the only runtime check was reading stdlib/hio source in the scratch venv.

## 1. Recommendation (short)

1. **Inventory confirmed:** 8 bare sites and 6 logger calls, exactly as listed in the request ([code] Reproduced by grep at c8). Of the 6 logger calls, **oobiing:445 and :715 are not ogler calls**. They call the stdlib *module-level* `logging.info` / `logging.error`. In the default configuration they are the most serious same-class leaks (§3.2).
2. **API:** one keyword-only parameter, `diagnostic: Callable[[str], None] | None = None`, on `Receiptor`, `Poller`, `MailboxDirector`, `Oobiery`, `Authenticator` and `Clienter`.
   - `None` runs the exact old expression at each site.
   - A callable receives one fixed, library-owned code string per reached site, and its return value is ignored.
   - A no-op callable is quiet mode. Add no Boolean, no new module and no dependency.
3. **Validation:** if `diagnostic` is neither `None` nor `callable`, raise `TypeError`. It must be the **first statement** of each constructor, before any other side effect (§5, P1).
4. **Sink failure:** catch ordinary `Exception` from the callable, discard it, and emit no fallback output. `BaseException` (GeneratorExit, KeyboardInterrupt, SystemExit) propagates. In default mode, no try/except is added around the old print. I agree with the architect's #1964 preference, with the evidence in §4.
5. **Logger sites (#1965):** put all 6 under the same per-instance seam. 445 and 715 are **required** if ADR-010 is to claim quiet. The 4 ogler calls are recommended, so that "quiet" does not depend on the host's ogler level. Default behaviour stays byte-identical.
6. **Graph limit to state in the ADR:** four library-internal constructions never receive the parameter: `delegating.py:46`, `grouping.py:59`, `credentialing.py:565` and `indirecting.py:65-66`. Flows that go through them (Anchorer, Counselor, Registrar, witness setup) stay noisy under this ADR (§2.3).

## 2. Evidence and provenance

### 2.1 Bare diagnostic sites (8): all [code] Documented at c8

| # | Owner · method | Line | Expression (default must be kept byte-identical) | Data leaked today |
|---|---|---|---|---|
| B1 | `agenting.Receiptor.receipt` | 115 | `print(f"invalid response {rep.status} from witnesses {wit}")`, to stdout | status, witness AID |
| B2 | `indirecting.Poller.eventDo` | 779 | `traceback.print_exception(e, file=sys.stderr)` on `MissingEntryError` from `httpClient`; then `yield self.tock; continue` | full traceback |
| B3 | `oobiing.Oobiery.processOobis` | 487 | `print(f"error requesting invalid OOBI URL {ex}", url)` on `ValueError` | exception text and URL |
| B4 | `oobiing.Oobiery.processClients` | 503 | `print(f"{url} not found")` | URL |
| B5 | `oobiing.Oobiery.processClients` | 509 | `print("invalid status for oobi response: {}".format(response["status"]))` | status |
| B6 | `oobiing.Oobiery.request` | 625 | `print(f"error getting client for {url}, aborting OOBI")` | URL |
| B7 | `oobiing.Authenticator.processMultiFactorAuth` | 730 | `print(wurl, "succeeded")` | well-known URL |
| B8 | `httping.Clienter.request` | 261 | `print(f"error establishing client connection={e}")` on any `Exception` from `http.clienting.Client(...)`; then `return None` | exception text |

These are out of scope, being separate owners or graphs (this agrees with the request):
- `oobiing.py:221` (`OobiRequestHandler`, a falcon handler);
- `indirecting.py:192` (`WitnessStart`);
- `oobiing.py:710`, which is a comment, not code.

My W-33 table also lists `forwarding.py:531` and print sites in `basing` and `credentialing`. They stay outside ADR-010.

### 2.2 Adjacent logger calls (6) in the same classes

| # | Owner · method | Line | Call | Logger | Default effect at c8 |
|---|---|---|---|---|---|
| L1 | `Receiptor.receipt` | 97 | `logger.error(f"unable to create http client for witness {wit}: {e}")` | ogler `keri` logger | Suppressed by default (see note) |
| L2 | `Poller.eventDo` | 824 | `logger.error(f"bad mailbox event: {evt}")` | ogler | Suppressed by default |
| L3 | `Poller.eventDo` | 831 | same text | ogler | Suppressed by default |
| L4 | `Oobiery.processClients` | 588-589 | `logger.error("invalid content type for oobi response: {}"...)` | ogler | Suppressed by default |
| L5 | `Oobiery.processOobis` | 445 | `logging.info(f"OOBI {url} already resolved, skipping")` | **stdlib root, module-level function** | No visible line, but a **global side effect** (§3.2) |
| L6 | `Authenticator.processWoobis` | 715 | `logging.error(f"wurl {wurl} is not a valid well known OOBI ...")` | **stdlib root, module-level function** | **Emits `ERROR:root:wurl … ` to stderr** and installs a root handler |

**Note on "suppressed by default" (L1–L4):**
- `keri/help/__init__.py:29` runs `ogling.initOgler(prefix='keri', syslogged=False)`. `initOgler` defaults to `level=logging.CRITICAL` (hio `ogling.py:18`).
- `Ogler.getLogger` sets `logger.propagate = False` and `setLevel(self.level)` (hio `ogling.py:338-341`).
- So with the stock level, ERROR calls are dropped. A host that lowers the ogler level would see them, and each one interpolates a URL or AID, exception text, or the event dict.

This is [code] Documented. "Dropped by default" is Inferred from the level comparison; I did not run it.

### 2.3 Constructors, child edges and construction sites

| Class | c8 signature (line) | Children it creates | Notes |
|---|---|---|---|
| `agenting.Receiptor` | `__init__(self, hby, msgs=None, gets=None, cues=None)` (31) | `self.clienter = Clienter()` (45) | No `**kwa`; DoDoer. |
| `indirecting.MailboxDirector` | `__init__(self, hby, topics, ims=None, verifier=None, kvy=None, exc=None, rep=None, cues=None, rvy=None, tvy=None, witnesses=True, version=None, gvrsn=None, kind=None, **kwa)` (512) | `Poller(...)` at 627, 635 and **643 (`addPoller`, public; called by `cli/commands/rotate.py:234`)** | `**kwa` goes to `DoDoer.__init__` (indirecting:580). Propagation only; it owns no site. |
| `indirecting.Poller` | `__init__(self, hab, witness, topics, msgs=None, retry=1000, version=None, gvrsn=None, kind=None, **kwa)` (735) | none (B2 calls `httpClient`, not Clienter) | `**kwa` goes to `DoDoer`. |
| `oobiing.Oobiery` | `__init__(self, hby, rvy=None, clienter=None, cues=None, version=None)` (302) | `self.clienter = clienter or Clienter()` (315) | Plain class with a `.doers` list. **Mutates `rvy.rtr` at 312-313** (registerReplyRoutes) before 315. |
| `oobiing.Authenticator` | `__init__(self, hby, clienter=None)` (654) | `clienter if clienter is not None else Clienter()` (661) | Plain class. |
| `httping.Clienter` | `__init__(self)` (227) | none | DoDoer. |

**Compatibility of a keyword-only addition [code] Documented, Inferred:**
- hio `Doer.__init__(self, *, tymth=None, tock=0.0, opts=None, temp=False, **kwa)` (hio `doing.py:667`) and `DoDoer.__init__(self, doers=None, always=False, **kwa)` (1068) both swallow unknown keywords.
- So today, `Poller(..., diagnostic=f)` and `MailboxDirector(..., diagnostic=f)` are accepted and **silently ignored**. The other four classes raise `TypeError`.
- After the change, these keywords are consumed. That is a semantic change only for a caller already passing `diagnostic=`, and no such caller exists in `src/` at c8 (grep).
- Write it as `…, kind=None, *, diagnostic=None, **kwa)`. That is valid syntax and keeps every positional parameter where it is.

**`Clienter` truthiness:** hio `doing.py` defines no `__len__` or `__bool__` (grep), so any Clienter instance is truthy. Oobiery's `or` (315) and Authenticator's `is not None` (661) differ only for a falsy non-None argument. Keep both expressions exactly as they are, as the request says.

**Library-internal construction sites that will NOT inherit** ([code] Documented; Inferred consequence):
- `delegating.py:46` (`Receiptor(hby=self.hby)` in Anchorer);
- `grouping.py:59` (Counselor);
- `credentialing.py:565`;
- `indirecting.py:65-66` (`Clienter()` and `Oobiery(hby=hby, clienter=clienter)` in witness setup; a separate graph).

All other constructions are in `src/keri/cli/commands/**` (about 35 sites). Each W-35 follow-on CLI caller that wants quiet must pass the parameter explicitly.

**Not** in this ADR: Anchorer, Counselor and Registrar flows keep B1 noise. The ADR must not claim graph-wide quiet for those flows.

## 3. Detailed points

### 3.1 Propagation rule (verified edges)

- **Receiptor:** `self.clienter = Clienter() if diagnostic is None else Clienter(diagnostic=diagnostic)`. The default path is the exact old call.
- **MailboxDirector:** store `self.diagnostic`. At 627, 635 and 643, pass `diagnostic=self.diagnostic` **only when it is not None**, so the default Poller call text is unchanged. `addPoller` must propagate too; it is a public entry that a CLI caller uses directly.
- **Oobiery:** `self.clienter = clienter or (Clienter() if diagnostic is None else Clienter(diagnostic=diagnostic))`. This keeps the truthiness selection.
- **Authenticator:** `clienter if clienter is not None else (Clienter() if diagnostic is None else Clienter(diagnostic=diagnostic))`.
- **Injected Clienter:** never read, set or wrapped. `Oobiery(diagnostic=f, clienter=Clienter())` still prints B8 from the injected child. Document this as caller responsibility and do not warn or raise. A warning would itself be a new presentation site.

### 3.2 Why L5 and L6 are mandatory for a quiet claim

[code] Documented, from the stdlib source on Python 3.14.7 (`inspect.getsource`):
- `logging.info` and `logging.error` call `basicConfig()` when `len(root.handlers) == 0`, then log on root.
- At root's default WARNING level:
  - L6 writes `ERROR:root:<message>` to stderr.
  - L5 writes nothing, but it **installs a process-wide root StreamHandler(stderr)**. After that, any propagating non-ogler logger in the process changes from the `lastResort` handler (message only) to the basicConfig format.

So in default mode L5 is a global side effect, not just a message. In the opt-in branch, the module-level `logging` function **must not be called at all**, not even with a level guard. Otherwise `basicConfig` still runs. In default mode, keep the exact old calls, side effect included, for compatibility.

### 3.3 Fixed codes

- One literal string per site, with no interpolation and no data.
- Build the code only inside the `diagnostic is not None` branch. Never format the old f-string first. That keeps default mode free of new work and opt-in mode free of private strings.
- Suggested codes (architect's choice; stable once frozen):

| Site | Code |
|---|---|
| B1 | `receiptor.receipt.bad_status` |
| B2 | `poller.client.missing_entry` |
| B3 | `oobiery.url.invalid` |
| B4 | `oobiery.response.not_found` |
| B5 | `oobiery.response.bad_status` |
| B6 | `oobiery.client.unavailable` |
| B7 | `authenticator.mfa.succeeded` |
| B8 | `clienter.connect.failed` |
| L1 | `receiptor.client.create_failed` |
| L2, L3 | `poller.event.malformed` (one code for both is fine; they are the same condition) |
| L4 | `oobiery.response.bad_content_type` |
| L5 | `oobiery.url.already_resolved` |
| L6 | `authenticator.woobi.invalid` |

[proposal] Inferred.

## 4. Sink-failure policy (evidence for catching `Exception`)

hio `Doer.do` (`doing.py:766-771`) handles `GeneratorExit` by calling `cease()`. For `Exception` it calls `abort(ex)` and then **re-raises**. `Doist.do` re-raises `Exception` (256-257) [code] Documented. So a raising sink would abort the owning doer and end the whole Doist run, with partial state:

| Site | What happens if the sink raises [code] Documented order; consequence Inferred |
|---|---|
| B7 (730) | Raises before `addAuthToAid`, `clienter.remove`, `mfa.rem` and `rmfa.pin`. The MFA stays pending and the client leaks. |
| B4 (503), B5 (509) | Raises **after** `client.responses.popleft()` and `self.clienter.remove(client)` (499-500), but before `coobi.rem`, `eoobi.pin` or `roobi.put`. The response is lost; a later run re-requests it. |
| B6 (625) | Raises after `oobis.rem`. The OOBI is dropped with no `coobi` record (same as default; only the abort is new). |
| B3 (487) | Raises inside the `except ValueError` handler, ending the `processOobis` loop for the remaining URLs. |
| B2 (779) | Ends Poller.eventDo, so mailbox polling for that witness stops. |
| B8 (261) | Raises out of `Clienter.request` instead of returning `None`. Callers then skip their `None` branches (B6). |

Conclusion: catch `Exception` around the callable only, discard it, and do no fallback print or log.
- `BaseException` is untouched. This matters because the callable runs inside generators, and `GeneratorExit` must reach hio's `cease()`.
- The default print path stays **unwrapped**, so its existing failure surface (for example a `BrokenPipeError` on closed stdout) is unchanged. That is a compatibility requirement, not an improvement to make here.

## 5. Pitfalls and unknowns

- **P1, validate first:** Oobiery mutates `rvy.rtr` (312-313) before it creates the Clienter. A late `TypeError` would leave a caller's router with Oobiery's routes registered. Make the `callable` check the first statement in all six constructors.
- **P2, sink contract:** the callable runs synchronously inside the hio tymth loop. It must not block, yield, or touch the Habery, Baser or Keeper. State this in the ADR; it cannot be enforced.
- **P3, no default-mode drift:** do not add `self.diagnostic` reads, helper calls or try blocks on the default path where that changes evaluation order. Use `if self.diagnostic is None: <old expr> else: <sink>`.
- **P4, MailboxDirector all-hab polling:** it is unchanged (out of scope per the request). A quiet MailboxDirector still polls every accepted hab. Quiet means silent, not narrowed.
- **P5, B1 and L1 only fire on `--endpoint` style Receiptor flows.** The default WitnessReceiptor/HTTPMessenger path has no print (my W-33 finding). The ADR should not imply that WitnessReceiptor needs the parameter.
- **Unknown:** whether any host application already passes `diagnostic=` through `MailboxDirector(**kwa)` or `Poller(**kwa)`. Nothing in keripy does at c8. Outside keripy is unknown and out of scope.

## 6. Spec-vs-keripy gaps

None. This is presentation and API surface only. There is no KERI, CESR, ACDC or IPEX protocol semantics involved, and no keri-bible doctrine applies beyond the general rule to keep the key-state source of truth unchanged, which this ADR does not touch.

## 7. Alternatives and tradeoffs

- **Boolean `quiet=`:** smaller, but loses safe diagnostics and still needs the same per-site branching. Not recommended.
- **Shared event helper or module:** adds public surface and an import edge. Not needed for 14 sites.
- **Global logger or stream redirection:** cannot stop L5's `basicConfig`, it reaches across process scope, and it proves nothing about direct-library purity. Rejected.
- **Wrap the default print in try/except:** changes default failure behaviour. Rejected (P3).

## 8. Minimal source and test allowlist

- **Source (4):**
  - `src/keri/app/agenting.py` (Receiptor)
  - `src/keri/app/indirecting.py` (MailboxDirector, Poller)
  - `src/keri/app/oobiing.py` (Oobiery, Authenticator)
  - `src/keri/app/httping.py` (Clienter)
- **Tests (4, existing at c8):**
  - `tests/app/test_agenting.py`
  - `tests/app/test_indirecting.py`
  - `tests/app/test_oobiing.py`
  - `tests/app/test_httping.py`

## 9. Deterministic validation (no network; temp stores only inside pytest fixtures)

For each site, run three modes:
1. `diagnostic=None`: `capsys` and `caplog` show the old text exactly.
2. Recording sink: exactly `[code]`, with nothing on stdout or stderr and no root handler added.
3. Raising sink (`RuntimeError`): no exception escapes; state matches the default path.

The faults:
- **B8:** monkeypatch `keri.app.httping.http.clienting.Client` to raise `ValueError`. `request()` returns `None`.
- **B6:** fake clienter whose `request` returns `None`. Assert `oobis` is removed and there is no `coobi` row.
- **B4 and B5:** fake clienter whose returned client has `.responses = deque([{"status": 404}])` (B4) or `{"status": 500}` (B5). Assert the `eoobi.pin` or `roobi` state matches default.
- **B3:** put an OOBI URL whose path matches but whose `urlparse` or regex step raises `ValueError`. Alternatively, monkeypatch `self.request` to raise `ValueError`.
- **L5:** seed `roobi` (resolved) and `eoobi` plus an `oobis` row. In opt-in mode assert `logging.getLogger().handlers` is unchanged. Remove handlers in a fixture, then restore them.
- **L4:** response `{"status": 200, "headers": {"Content-Type": "text/plain"}, "body": b""}`.
- **B7 and L6:** Authenticator with a fake clienter.
  - B7: `mfa` row plus a 200 response. Assert the `wkas` add and `rmfa` pin happen in all three modes.
  - L6: a `woobi` row with a non-well-known URL.
- **B2:** Poller with `httpClient` monkeypatched to raise `MissingEntryError`. Drive one `eventDo` step with `doing.Doist(limit=…)`.
- **L2 and L3:** fake client with `.events` holding `{}` and `{"id": "", "data": "", "name": ""}`.
- **B1 and L1:** Receiptor with `httpClient` monkeypatched to return a fake client (status 500), or to raise `MissingEntryError` (L1). This needs a temp Habery with one witnessed hab. Use the existing `test_agenting` fixtures.
- **Propagation:**
  - `Receiptor(hby, diagnostic=f).clienter`, `Oobiery(hby, diagnostic=f).clienter` and `Authenticator(...)` children carry `f`.
  - Injected Clienter keeps its own setting (identity and attribute unchanged).
  - `MailboxDirector(diagnostic=f).addPoller(...)` Poller carries `f`.
  - With the default, the Pollers' `diagnostic` is `None`.
- **Validation:** `diagnostic=1` raises `TypeError`, and Oobiery's `rvy.rtr` is unmodified.

## 10. Risk if wrong

- **If L5 and L6 are left out:** a "quiet" OOBI or Authenticator flow still writes `ERROR:root:…` with a URL to stderr, and changes process-global logging. That is a false quiet claim. **Medium.**
- **If sink exceptions propagate:** a host callback bug aborts the Doist and leaves MFA or OOBI records half-processed. **Medium.**
- **If the default path drifts (P3):** existing tests and human-facing output covered by tests change. That is a human-reserved breaking change. **High**, but caught by the mode-1 tests.
