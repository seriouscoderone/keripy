# W-9/Q1a: Pre-upgrade, library-consumer and witness clarification

- **Source:** advisor-keri board369, repeated in board379; accepted by architect in board376/382.
- **Status:** Applied to the revised W-9 proposal; no implementation or approval claim.
- **Baseline:** keripy `c8c1870c60744d505eba82602c83cb4796085f31`.

## Previous version is a prerequisite

The previous based CLI uses the old shared unbased Noter. The proposed fixed
CLI uses a different based path, so it cannot display those old notifications.
The operator must finish/reconcile pending requests using the **previous
kli/application and previous keripy version before upgrading**. A warning in
the new executable cannot perform or replace that step. Existing shared rows
are not moved or filtered. If new rows already exist in the corrected store,
switching versions changes visibility again and needs a separate reconciliation
plan; no automatic downgrade is prescribed.

## Non-CLI consumers are affected

H-14 changes Notifier's library default for every Python consumer with a
nonempty Habery base. The CLI warning has no effect on other applications, and
no presentation/logging is added to the library.

The source audit independently confirmed this in Locksmith at clean selected
files under commit `0d68fad459420c78135a895261ed353813c0122e`:

- [Main vault:183](/Users/seriouscoderone/code/KERI/locksmith/src/locksmith/core/vaulting.py:183) constructs Notifier without an injected Noter.
- [Habery opening:163](/Users/seriouscoderone/code/KERI/locksmith/src/locksmith/core/habbing.py:163) passes a supplied `base`.
- [Vault creation:186](/Users/seriouscoderone/code/KERI/locksmith/src/locksmith/ui/vaults/create.py:186) forwards the configured base.

These are source facts, not a claim about the user's selected configuration,
installed dependency or active vault. No configuration/vault was read and no
application was launched, edited or upgraded. Human H-14 approval must account
for all affected application consumers before a shared-library upgrade.

## Empty-base witness footprint

[runWitness](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/witness/start.py:113)
uses the selected keystore name/base and passes an independent alias to
[setupWitness](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:53).
That function opens Reger using `hab.name` without base at line59, and Mailboxer
using alias/base at line62. Even an empty-base profile must therefore include
`reg/<alias>` and `mbx/<alias>`, not only the primary keystore name. The registry
can overlap another keystore's store.

Establish actual path ownership and the complete lease set. Known foreign
registry ownership is explicitly included in Decision A's fourth hold; an
unresolved case remains inactive and returns to the human before activation.
This is not permission to impose `alias == name` or a blanket empty-base refusal.

The corrected transition-warning timing also includes listings with no note mutation:
emit before any affected Noter open or notification read/write, including
`notifications list`. A mutation-only condition would miss the command that
shows the empty corrected namespace.
