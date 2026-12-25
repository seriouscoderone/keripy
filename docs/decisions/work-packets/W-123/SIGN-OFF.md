# W-123 · Offline custody sign-off

[Engineering contract and acceptance tests](../P8-P-offline-custody.md)
for ADR-014 P=A. Choose after independent review. Recommended response
`F=A E=A M=A C=A S=A`.

| Decision | A · Recommended | B · Hold |
| --- | --- | --- |
| F · Fence | Use the exclusive node lock, full installation lease and durable pending marker. Block all service startup until verified completion. | Hold all five commands. |
| E · Enrollment | Create a fresh encrypted witness, mailbox or watcher identity offline. Send public evidence to a private output FD. Require a separate provision step and independent AID check. | Keep existing manual preparation. |
| M · Maintenance | Require a stopped mailbox for CLI revisions and denial supersets. Clear denials only in an explicit epoch-changing revision. | Keep the current library controls only. |
| C · Controller | Require existing accepted grants, witnessed subject history, successful prior resolution and independently verified endpoints. Do no resolution or signing during client provision. | Keep controller setup outside this CLI. |
| S · CLI contract | Freeze the two private schema hashes, nine node paths and sensitive-input exclusions. Preserve existing online formats. | Hold CLI release. |

F and S gate every new command. E covers init and provision together.
M and C can target previously prepared installations. If any subset is
held, review the reduced catalog and schema set before shipping it.

**Operational consequence.** An interrupted operation can leave durable
changes and a blocked installation. No automatic retry, rollback or
marker removal. Preserve the installation for separate recovery review.
Keep older binaries and independent writers stopped throughout custody.
There is no network grant, production data access, migration, hosted
registrar or observer, rotation expansion, deployment or push in this packet.
