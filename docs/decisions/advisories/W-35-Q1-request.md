# W-35/Q1 — Minimal library diagnostic control

- **Correlation:** W-35/Q1
- **Requester:** architect
- **Blocking:** yes, for the final API/inventory and ADR submission; independent source/contract review may continue.
- **Objective:** Draft ADR-010 under human1856 BC-3B, preserving default library callers exactly while enabling explicit safe/quiet diagnostics. W-34 is accepted at `9cb572a77cbeb49a5a72f7ac761117d3251cad44`; this work authorizes documentation only. Library implementation requires independent review and separate human approval.
- **Environment:** library `c8c1870c60744d505eba82602c83cb4796085f31`, accepted CLI `c4ea12d913ad37ac3978c17ffd4ebf4d6129d4a8`, Python3.14.7, hio0.7.21, lmdb2.3.0.
- **Question:** What is the smallest source-verified optional public constructor/sink contract, with exact same-class site inventory and ownership propagation, that preserves today's default diagnostics and leaves HIO/protocol/state behavior unchanged when explicitly quiet?

## Source inventory to verify

| Owner | Known bare diagnostic and constructor |
| --- | --- |
| Receiptor, not WitnessReceiptor | [agenting.py:115](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/agenting.py:115); [constructor:31](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/agenting.py:31) creates Clienter at :45. |
| Poller, reached through MailboxDirector | [indirecting.py:779](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:779); [Poller:735](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:735); [MailboxDirector:512](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:512) creates pollers at :627/:635/:643. |
| Oobiery | [oobiing.py:487](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/oobiing.py:487), :503/:509/:625; [constructor:302](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/oobiing.py:302) creates or accepts Clienter at :315. |
| Authenticator | [oobiing.py:730](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/oobiing.py:730); :710 is commented-out print; [constructor:654](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/oobiing.py:654) creates or accepts Clienter at :661. |
| Clienter, not a nonexistent HTTPRequester | [httping.py:261](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/httping.py:261); [constructor:227](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/httping.py:227). |

Adjacent **existing logger calls in these same classes** occur at agenting:97, indirecting:824/:831, oobiing:445/:588–589/:715. Please verify whether these should join the same opt-in control now; leaving them unchanged must not imply quiet direct-service coverage. OobiRequestHandler:221 and WitnessStart:192 are separate owners/graphs, not automatically included. No global logging change is proposed.

## Minimal candidate, not a frozen API

1. Add one keyword-only `diagnostic=None` to the six public constructors above (MailboxDirector is propagation only). Existing positional parameters and `**kwa` behavior remain. `None` keeps each exact old print/traceback/logger expression, stream, timing and control flow. A callable gets one fixed library-owned string code per reached site, with no URL, exception, traceback, body, credential, record or arbitrary metadata. A no-op callable supplies quiet mode without a second Boolean flag or new module/dependency.
2. Propagate only to internally created Clienter/Poller children; preserve the exact old child-constructor calls when the parent uses its default. Never mutate a caller-supplied Clienter or change Oobiery's existing truthiness selection versus Authenticator's `is not None` selection. Caller-configured injected dependencies need separate graph evidence.
3. Choose an explicit sink-failure policy: propagate an opt-in callback exception, or ignore ordinary `Exception` without fallback output so diagnostics cannot change existing protocol branches. `BaseException` process-control/cancellation must remain observable. No callback invocation in default mode and no private-string formatting before the opt-in branch.

Alternatives: shared structured-event helper/module (broader public surface); Boolean quiet only (smaller but loses safe diagnostics); global logger redirection or stream quarantine (does not prove direct-library purity). Please recommend exact parameter name/type, validation/failure policy and minimal source/test allowlist, and identify any compatibility blocker.

## Requested output and limits

Provide a source-pinned memo with exact class/method/site and public constructor signatures, child propagation, every adjacent presentation site, default output compatibility, test paths and deterministic fake-response fault cases. No store/network reproduction is needed; if any is necessary, obtain the scoped need first. Do not open live stores or change source. This is an LC-DIAG enabler only: no receipt threshold/all-witness/delegation change, OOBI success/status bug fix, MailboxDirector all-hab scoping change, LC-RO/fresh-creation permission or witnessed/OOBI CLI acceptance.
