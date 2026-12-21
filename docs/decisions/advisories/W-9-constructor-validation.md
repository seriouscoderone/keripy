# W-9: Independent constructor-argument check

Architect executed this check against the pinned source through documentation
head `d277de7348622524de586680502c6922de7f81d4`, using Python 3.14.7,
HIO 0.7.21 and LMDB 2.3.0. It replaces Noter in memory with a capture-only test
double; no LMDB environment or persistent store directory is opened, and no
network connection is used by this constructor-argument check.

```sh
DYLD_LIBRARY_PATH=/opt/homebrew/lib /tmp/w1rev.t9p4/venv/bin/python -B - <<'PY'
from types import SimpleNamespace
from unittest.mock import patch
import sys
sys.path.insert(0, '/Users/seriouscoderone/code/KERI/keripy-wt-arch/src')
from keri.app import notifying
calls = []
class CaptureNoter:
    def __init__(self, **kwargs):
        calls.append(kwargs)
with patch.object(notifying, 'Noter', CaptureNoter):
    one = SimpleNamespace(name='fixture', base='teamA', temp=False)
    two = SimpleNamespace(name='fixture', base='teamB', temp=False)
    notifying.Notifier(one)
    notifying.Notifier(two)
    assert calls == [
        {'name': 'fixture', 'temp': False},
        {'name': 'fixture', 'temp': False},
    ]
    injected = object()
    assert notifying.Notifier(one, noter=injected).noter is injected
    assert len(calls) == 2
print('PASS: distinct bases omitted; explicit Noter injection preserved; no LMDB open')
PY
```

Result: **PASS**. Different Habery bases reach the same default Noter argument
set; the existing explicit injection branch is preserved.

This independently verifies constructor argument propagation only. It does not
reproduce signed-note corruption, select a primary/alternate path, test readonly
opening, validate a migration, or establish full dispatch-profile coverage.
Source audits and advisor reproductions remain separately attributed.

## Independent persistent-library subset

After receiving W-9/Q1, architect copied the advisor's delivered reproducer,
removed its CLI/network-trace section, and removed its HOME environment change.
The preserved [advisor source](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-9-advisor-repro.py)
is unchanged; the derived [subset script](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-9-validation/library-subset.py)
still forces persistent primary and alternate heads into newly allocated scratch
storage and aborts on a persistent path outside it. Its temporary-store case
uses the library's separate fresh private temporary directory and clears it.

```sh
DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib PYTHONPATH=/Users/seriouscoderone/code/KERI/keripy-wt-arch/src /tmp/w1rev.t9p4/venv/bin/python -B /Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-9-validation/library-subset.py
```

Result: **14 checks passed (N0–N11, E1/E2), ALL PASS** under Python 3.14.7,
HIO 0.7.21 and LMDB 2.3.0. [Exact output](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-9-validation/library-subset.log).

This independently reproduces the shared-base signature failure, base-only
candidate routing through explicit Noter injection, unchanged empty-base paths,
custom-root limitations, old-note visibility, unsafe removal ordering, and the
wrong/missing registry behavior. It does not patch production source or exercise
the CLI. C1–C5/D1–D2 CLI/demo trace claims remain the advisor's evidence; no real
multisig, IPEX, witness network flow, concurrency or migration is independently
tested here. The W-6 lease implementation and transition warning do not yet exist.
