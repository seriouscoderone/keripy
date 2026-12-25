# W-125 · Hosted bulk trial sign-off

[Engineering contract, frozen schemas and tests](../P8-CHO-hosted-bulk.md)
under ADR-014 C=A H=A O=A. Choose after independent review.
Recommended response `C=A B=A H=A O=A N=A`.

| Decision | A · Recommended | B · Hold |
| --- | --- | --- |
| C · Issuer | Opt into exact signed export. A crash can leave issued events without export. Stop at the verified prefix and require retained originals. | Hold hosted work. |
| B · Custody | Extend offline enrollment and stopped revisions to four stores. Coordinate fresh policy epochs across peers. Interrupted writes can block startup. | Hold provisioning and hosting. |
| H · Registrar | Allow synthetic private loopback trials only, signed V2 pages without KRAM, durable replay and independent issuer verification. | Keep publication offline. |
| O · Observer | Permit one owned sync worker and authenticated local reads only after lifecycle and privacy tests pass. | Hold observer and v5. |
| N · CLI | Freeze v4 registrar and v5 observer documents. Enable each only after its service passes. | Hold hosted CLI release. |

B depends on approved offline custody and C. H depends on B. O depends
on H. Review any reduced release separately. A service can be ready
with stale or unavailable observations. Loopback does not protect
sensitive data. No public deployment, lossless issuance guarantee,
automatic recovery, production authorization or push.
