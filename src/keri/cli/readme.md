# kli

`kli` is the KERI command line: it creates keystores and identifiers, rotates
keys, signs and verifies, manages contacts and OOBIs, and works with ACDC
credentials. Run `kli --help` for the command tree and `kli <command> --help`
for one command.

```shell
kli init --name ks --passcode-file ./passcode       # mode 0600
kli incept --name ks --alias me --passcode-file ./passcode --transferable \
    --icount 1 --isith 1 --ncount 1 --nsith 1 --toad 0
kli rotate --name ks --alias me --passcode-file ./passcode
kli list --name ks --passcode-file ./passcode
```

## Calling kli from a program

Upgraded commands speak a versioned machine contract: one JSON envelope on
stdout (`--output json`), an exit code that means the same thing everywhere,
`--dry-run` previews with `--confirm-token` approval, bounded waits, no prompts
when stdin is closed, and no secrets in any output. Ask the installation which
commands are upgraded:

```shell
kli capabilities --output json
kli rotate --describe --output json
```

The whole contract, including exit codes, envelope fields, the preview and
token rules, secrets, time limits, locking and the known gaps, is in
[docs/kli-agentic-contract.md](../../../docs/kli-agentic-contract.md). A
command whose `status` is `legacy` keeps its old behaviour and refuses
`--output json` with exit 2.

## How the package is laid out

| Path | Holds |
|---|---|
| `kli.py` | the entry point: platform flags (`--output`, `--timeout`, `--lock-timeout`, `--once`, `--non-interactive`), the keystore lease, dispatch and the final exit code |
| `commands/` | one module per command, with its `argparse` parser. An upgraded command also has a `<name>.spec.json` sidecar beside the module and a `run_cli(parsed, *, flags, budget, renderer)` adapter |
| `common/` | envelope rendering, errors and exit codes, the catalog behind `capabilities`, `schema` and `--describe`, secret intake, locking, and the packaged JSON schemas under `common/schemas/` |
| `services/` | typed operations that open the stores, plan, apply and report what they observed. They know nothing about argv or output modes |

`common/legacy-catalog.json` describes the commands that have no sidecar yet.

Two rules keep the layers apart. Modules outside `keri.cli` never import from
it. A sidecar is the only published description of an upgraded command: kli
builds that command's parser from it, and `capabilities`, `schema` and
`--describe` read the same file, so the flags kli publishes are the flags it
accepts. Whether a flag is required is published in the sidecar's input
schema too; the contract page lists the places where it is not yet.

## Tests

```shell
pytest tests/cli/                                   # the whole CLI
pytest tests/cli/test_kli_agentic_contract.py       # the T1-T9 contract suite on its own
```

The contract suite runs every upgraded command in its own process against a
disposable installation, and fails when a newly upgraded command has not been
added to it.
