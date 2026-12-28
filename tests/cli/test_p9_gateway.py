# -*- encoding: utf-8 -*-
"""
tests.cli.test_p9_gateway module

W-150 / P9-C (ADR-015 Python interface v1, reviewed at 8a907763): the
common admission gateway ``keri.cli.gateway`` and the ``kli list``
execution handoff. Fitness gates for identifiers.list: G1 boundaries, G2
contracts, G3 shell parity with e613f032, G5 concurrency and recovery and
G7 security and data.

Every store lives under the per-test scratch heads. Each child process gets
a scratch HOME and TMPDIR, verifies which source tree it imported and
patches both heads of every store class before it runs anything.
"""
import ast
import concurrent.futures
import dataclasses
import importlib
import importlib.abc
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import threading
import time
import types
from argparse import Namespace
from pathlib import Path

import pytest

from keri.cli import gateway
from keri.cli.commands import list as listing
from keri.cli.services import identifiers as ids
from keri.cli.services import runtime
from keri.cli.services.locking import Lease
from keri.cli.services.types import (AccessMode, Cancellation, ExecutionBudget, RunPolicy, ServiceFailure,
                                     ServiceOutcome)
from keri.db.basing import HabitatRecord
from tests.cli.services.test_identifiers_read import (PASSCODE, FAKE_GROUP, build, cli, scratch,  # noqa: F401
                                                      secret_file, sel, thaw, writable_db)

REPO = Path(__file__).resolve().parents[2]
SRC = REPO / "src"
BASELINE = "e613f0328276932ce896f02cddc9f5a8de32472d"
BINDING = "keri.cli.group_capability"
WRONG = "WrongPasscodeSentinel0123"          # throwaway value that opens nothing


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _policy(**kw):
    return RunPolicy(**{"timeout_s": 30.0, **kw})


def invoke(request, credential=None, *, version=1, capability="identifiers.list", policy=None, budget=None):
    policy = policy if policy is not None else _policy()
    budget = budget if budget is not None else runtime.begin_budget(policy)
    return gateway.invoke(version=version, capability=capability, request=request, credential=credential,
                          policy=policy, budget=budget)


def refused(outcome, code, kind="invalid_input"):
    assert isinstance(outcome, ServiceOutcome) and outcome.value is None, outcome
    assert (outcome.failure.kind, outcome.failure.code) == (kind, code), outcome.failure
    return thaw(outcome.failure.public_details)


def listed(outcome):
    assert isinstance(outcome, ServiceOutcome)
    assert outcome.failure is None, outcome.failure
    return thaw(outcome.value)


def request(**kw):
    return ids.ListRequest(keystore=sel(), **kw)


@pytest.fixture
def counted(monkeypatch):
    """Every list_operation build, and every entry into the factory of the
    Operation it hands out (the factory is what opens stores)."""
    seen = types.SimpleNamespace(builds=[], factories=0, real=ids.list_operation)

    def builder(req, *, credential=None, lock_root=None):
        operation = seen.real(req, credential=credential, lock_root=lock_root)
        seen.builds.append(req)

        def factory(*args, **kwargs):
            seen.factories += 1
            return operation.factory(*args, **kwargs)
        return dataclasses.replace(operation, factory=factory)
    monkeypatch.setattr(ids, "list_operation", builder)
    return seen


def _writer(scratch, name="t"):
    """An exclusive lease on the keystore's own claim identities, held by
    this process the way a cooperating writer holds it."""
    claims = tuple(dataclasses.replace(c, mode=AccessMode.WRITE)
                   for c in ids.read_access(sel(name), scratch.lock_root).claims)
    lease = Lease(scratch.lock_root, claims)
    lease.acquire(deadline=time.monotonic() + 5.0, once=True, cancel=Cancellation())
    return lease


def _add_identifier(name, alias, pre, member):
    db = writable_db(name)
    try:
        db.habs.put(keys=pre, val=HabitatRecord(hid=pre, name=alias, mid=member, smids=[member], rmids=[member]))
        db.names.put(keys=("", alias), val=pre)
    finally:
        db.close()


@pytest.fixture
def absent(monkeypatch):
    """The reserved group module is unavailable in this process, whatever
    the installed tree holds: a None entry in sys.modules is how the import
    system marks a module as not importable, and find_spec then reports
    None (the layout before D ships)."""
    monkeypatch.setitem(sys.modules, BINDING, None)
    assert importlib.util.find_spec(BINDING) is None


# ---------------------------------------------------------------------------
# Child processes
# ---------------------------------------------------------------------------

BOOT = r"""
import os, sys
root, src, mode = os.environ["P9_ROOT"], os.environ["P9_SRC"], sys.argv[1]
import keri
if not os.path.realpath(keri.__file__).startswith(os.path.realpath(src) + os.sep):
    sys.stderr.write("P9: wrong source tree imported\n")
    sys.exit(97)
from keri.app import keeping, configing, notifying, storing
from keri.db import basing
from keri.vdr import eventing
for klas in (keeping.Keeper, basing.Baser, eventing.Reger, configing.Configer, notifying.Noter, storing.Mailboxer):
    klas.HeadDirPath = os.path.join(root, "primary")
    klas.AltHeadDirPath = os.path.join(root, "alt")
if mode == "catalog":
    import hashlib, json
    from keri.cli.common import catalog
    rows = [[" ".join(p) if isinstance(p, tuple) else p,
             hashlib.sha256(json.dumps(catalog.describe(tuple(p.split()) if isinstance(p, str) else p),
                                       sort_keys=True, default=str).encode()).hexdigest()]
            for p in catalog.public_paths()]
    sys.stdout.write(json.dumps({"revision": catalog.catalog_revision(), "paths": rows}) + "\n")
    sys.exit(0)
from keri.cli import kli
ready = os.environ.get("P9_READY")
if ready:
    open(ready, "w").close()
sys.exit(kli.main(sys.argv[2:]))
"""


def _env(root, src, **extra):
    home, tmp = os.path.join(root, "home"), os.path.join(root, "tmp")
    os.makedirs(home, exist_ok=True)
    os.makedirs(tmp, exist_ok=True)
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home, "TMPDIR": tmp, "LANG": "C.UTF-8",
           "NO_COLOR": "1", "PYTHONDONTWRITEBYTECODE": "1", "P9_ROOT": str(root), "P9_SRC": str(src),
           "DYLD_FALLBACK_LIBRARY_PATH": os.environ.get("DYLD_FALLBACK_LIBRARY_PATH", "/opt/homebrew/lib")}
    if Path(src) != SRC:
        env["PYTHONPATH"] = str(src)
    env.update(extra)
    return env


def _popen(root, *argv, src=SRC, mode="kli", env=None):
    return subprocess.Popen([sys.executable, "-B", "-c", BOOT, mode, *argv], cwd=str(root),
                            env=_env(root, src, **(env or {})), stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def _child(root, *argv, src=SRC, mode="kli", env=None, timeout=120):
    proc = _popen(root, *argv, src=src, mode=mode, env=env)
    out, err = proc.communicate(timeout=timeout)
    return types.SimpleNamespace(rc=proc.returncode, out=out.decode(), err=err.decode())


# ---------------------------------------------------------------------------
# G2 · negotiation and the manifest
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("offer", [(1,), (1, 2), (3, 2, 1)])
def test_g2_discovery_selects_version_1_from_any_offer_containing_it(absent, offer):
    manifest = gateway.discover(versions=offer)
    assert isinstance(manifest, gateway.Manifest) and manifest.version == 1
    assert [d.id for d in manifest.descriptors] == ["identifiers.list"]


@pytest.mark.parametrize("offer", [(), (2,), (1, 1), (True,), (1, True), (0, 1), (-1, 1), (1.0,), ("1",),
                                   [1], None, 1, (2**64,)])
def test_g2_discovery_refuses_every_other_offer_and_advertises_version_1(offer):
    failure = gateway.discover(versions=offer)
    assert isinstance(failure, ServiceFailure)
    assert (failure.kind, failure.code) == ("invalid_input", "INCOMPATIBLE_VERSION")
    assert thaw(failure.public_details) == {"supported": [1]}


def test_g2_discovery_and_invocation_are_keyword_only():
    with pytest.raises(TypeError):
        gateway.discover((1,))
    with pytest.raises(TypeError):
        gateway.invoke(1, "identifiers.list", request(), None, _policy(), runtime.begin_budget(_policy()))


def test_g2_manifest_and_descriptors_are_frozen_constant_records(absent):
    manifest = gateway.discover(versions=(1,))
    (desc,) = manifest.descriptors
    assert (desc.id, desc.revision, desc.effect, desc.view, desc.events, desc.interactions) == \
        ("identifiers.list", 1, "read", "table", (), ())
    assert desc.summary and isinstance(desc.inputs, tuple) and isinstance(desc.outputs, tuple)
    for record in (manifest, desc, *desc.inputs, *desc.outputs):
        with pytest.raises(dataclasses.FrozenInstanceError):
            record.summary = "changed"
    assert gateway.discover(versions=(2, 1)) == manifest
    text = repr(manifest)
    assert PASSCODE not in text and "/" not in text.replace("n/a", "")


def test_g2_list_descriptor_is_generated_from_the_typed_request(absent):
    (desc,) = gateway.discover(versions=(1,)).descriptors
    names = [f.name for f in desc.inputs]
    assert names == ["keystore.name", "keystore.base", "verbose", "limit", "cursor", "fields"]
    request_fields = {f.name: f for f in dataclasses.fields(ids.ListRequest)}
    selector_fields = {f.name: f for f in dataclasses.fields(ids.KeystoreSelector)}
    assert set(request_fields) - {"operation", "keystore"} | {"keystore." + n for n in selector_fields} == set(names)
    inputs = {f.name: f for f in desc.inputs}
    assert (inputs["keystore.name"].type, inputs["keystore.name"].required) == ("string", True)
    assert (inputs["keystore.base"].type, inputs["keystore.base"].required,
            inputs["keystore.base"].default) == ("string", False, selector_fields["base"].default)
    for name in ("verbose", "limit", "cursor", "fields"):
        assert inputs[name].required is False and inputs[name].default == request_fields[name].default
    assert (inputs["verbose"].type, inputs["limit"].type, inputs["cursor"].type, inputs["fields"].type) == \
        ("boolean", "integer", "string", "array")
    assert inputs["limit"].bounds == (1, None) and inputs["cursor"].bounds == (1, None)
    assert inputs["fields"].enum == ids.LIST_FIELDS
    assert [(f.name, f.type) for f in desc.outputs] == [("identifiers", "array"), ("truncated", "boolean"),
                                                        ("next_cursor", "string")]
    assert inputs["keystore.name"].enum is None and desc.outputs[2].required is False


# ---------------------------------------------------------------------------
# G1/G2 · admission before any operation
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("version", [0, 2, True, 1.0, "1", None, (1,)])
def test_g2_invoke_rechecks_the_version_before_any_operation(scratch, counted, version):
    build("t")
    assert refused(invoke(request(), version=version), "INCOMPATIBLE_VERSION") == {"supported": [1]}
    assert counted.builds == [] and counted.factories == 0


@pytest.mark.parametrize("capability", ["identifiers.status", "IDENTIFIERS.LIST", "", None, "identifiers.list ",
                                        "keri.cli.commands.list", "groups.inception", 1])
def test_g2_unknown_or_disabled_capability_is_unsupported_before_any_operation(scratch, counted, absent,
                                                                                capability):
    build("t")
    assert refused(invoke(request(), capability=capability), "UNSUPPORTED_CAPABILITY") == {}
    assert counted.builds == [] and counted.factories == 0


def _forced(obj, **attrs):
    for key, value in attrs.items():
        object.__setattr__(obj, key, value)
    return obj


@dataclasses.dataclass(frozen=True, kw_only=True)
class _SubList(ids.ListRequest):
    pass


@dataclasses.dataclass(frozen=True)
class _SubSelector(ids.KeystoreSelector):
    pass


BAD_REQUESTS = {
    "forged operation": lambda: ids.ListRequest(operation="identifiers.status", keystore=sel()),
    "other request type": lambda: ids.StatusRequest(keystore=sel()),
    "request subclass": lambda: _SubList(keystore=sel()),
    "mapping": lambda: {"operation": "identifiers.list", "keystore": {"name": "t", "base": ""}},
    "none": lambda: None,
    "extra field": lambda: _forced(request(), extra=1),
    "bypassed limit": lambda: _forced(request(), limit=0),
    "boolean limit": lambda: _forced(request(), limit=True),
    "string limit": lambda: _forced(request(), limit="2"),
    "empty cursor": lambda: _forced(request(), cursor=""),
    "unknown projection": lambda: _forced(request(), fields=("alias", "secret")),
    "verbose type": lambda: _forced(request(), verbose="yes"),
    "selector mapping": lambda: _forced(request(), keystore={"name": "t", "base": ""}),
    "selector subclass": lambda: ids.ListRequest(keystore=_SubSelector(name="t")),
    "selector traversal": lambda: ids.ListRequest(keystore=_forced(sel(), name="../t")),
    "selector separator": lambda: ids.ListRequest(keystore=_forced(sel(), base="a/b")),
    "selector control": lambda: ids.ListRequest(keystore=_forced(sel(), name="t\x1b[2J")),
    "selector extra field": lambda: ids.ListRequest(keystore=_forced(sel(), path="/elsewhere")),
}


@pytest.mark.parametrize("case", sorted(BAD_REQUESTS))
def test_g2_g7_malformed_or_forged_requests_fail_closed_before_any_operation(scratch, counted, case):
    build("t")
    outcome = invoke(BAD_REQUESTS[case]())
    assert refused(outcome, "INVALID_REQUEST") == {}
    assert counted.builds == [] and counted.factories == 0
    assert outcome.observation.local == "unchanged" and outcome.observation.network == "not-started"


class _Lookalike:
    def reveal(self):
        return PASSCODE


@pytest.mark.parametrize("credential", [PASSCODE, PASSCODE.encode(), _Lookalike(), {"passcode": PASSCODE}])
def test_g7_only_a_private_credential_is_accepted_and_nothing_is_echoed(scratch, counted, credential):
    build("enc", bran=PASSCODE)
    outcome = invoke(ids.ListRequest(keystore=sel("enc")), credential)
    assert refused(outcome, "INVALID_REQUEST") == {}
    assert counted.builds == [] and PASSCODE not in repr(outcome) and PASSCODE not in str(outcome)


def test_g2_policy_and_budget_are_trusted_composition_types(scratch, counted):
    build("t")
    with pytest.raises(TypeError):
        invoke(request(), policy={"timeout_s": 30.0})
    with pytest.raises(TypeError):
        gateway.invoke(version=1, capability="identifiers.list", request=request(), credential=None,
                       policy=_policy(), budget=None)
    assert counted.builds == []


def test_g1_g2_an_admitted_sample_runs_one_operation_equal_to_the_direct_read(scratch, counted, absent):
    build("t", aliases=("a1", "a2", "a3"), group=True, interact=1)
    req = request(verbose=True)
    via = invoke(req)
    assert len(counted.builds) == 1 and counted.factories == 1 and counted.builds[0] == req
    direct = runtime.execute(counted.real(req, lock_root=scratch.lock_root), policy=_policy())
    assert listed(via) == listed(direct)
    assert via.observation == direct.observation and via.public_warnings == direct.public_warnings
    (desc,) = gateway.discover(versions=(1,)).descriptors
    assert list(listed(via)) == [f.name for f in desc.outputs]


def test_g2_paging_through_the_gateway_walks_the_view_once(scratch, counted):
    pres = build("t", aliases=tuple(f"a{i}" for i in range(5)))
    seen, cursor = [], None
    while True:
        page = listed(invoke(request(limit=2, cursor=cursor, fields=("alias",))))
        seen += [item["prefix"] for item in page["identifiers"]]
        assert all(set(item) == {"alias", "prefix"} for item in page["identifiers"])
        if not page["truncated"]:
            assert page["next_cursor"] is None
            break
        cursor = page["next_cursor"]
    assert seen == sorted(pres.values()) and len(counted.builds) == 3 == counted.factories


# ---------------------------------------------------------------------------
# G2 · the reserved first-party group binding
# ---------------------------------------------------------------------------

# Importing the binding stays inert like discovery itself: the request type
# needs services.identifiers (lmdb, hio, keri.app), so it is made on first bind().
_GOOD_BINDING = '''
import dataclasses
from dataclasses import dataclass
from keri.cli import gateway
from keri.cli.services.types import OperationRequest

SEEN = []
_TYPES = []

DESCRIPTOR = gateway.Descriptor(id="groups.inception", summary="fake group observation", view="record",
                                inputs=(gateway.FieldDef(name="sn", type="integer", default=0),), outputs=())


class Reached(Exception):
    pass


def _request_type():
    if not _TYPES:
        from keri.cli.services.identifiers import KeystoreSelector

        @dataclass(frozen=True, kw_only=True)
        class GroupRequest(OperationRequest):
            operation: str = "groups.inception"
            keystore: KeystoreSelector
            sn: int = 0
        _TYPES.append(GroupRequest)
    return _TYPES[0]


def bind():
    GroupRequest = _request_type()

    def builder(request, *, credential=None, lock_root=None):
        SEEN.append((request, credential, lock_root))
        raise Reached()
    return GroupRequest, builder
'''


# The same binding, whose builder returns a real Operation over the keystore's
# read claims, transformed by CLAIMS (an expression over ``claims``).
_OPERATION_BINDING = _GOOD_BINDING.replace("        raise Reached()\n", '''\
        from keri.cli.services import identifiers as ids
        from keri.cli.services.types import AccessMode, AccessProfile, Operation, ResourceClaim
        claims = ids.read_access(request.keystore, lock_root).claims
        claims = CLAIMS

        def factory(scope):
            SEEN.append("factory")
            return []
        return Operation(request=request, access=AccessProfile(claims=claims, lock_root=lock_root),
                         factory=factory, finish=lambda scope: None)
''')


class _Finder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """Supplies the reserved binding module from source, as if D shipped it."""

    def __init__(self, source):
        self.source = source

    def find_spec(self, name, path=None, target=None):
        return importlib.machinery.ModuleSpec(name, self) if name == BINDING else None

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        exec(compile(self.source, "<p9 binding>", "exec"), module.__dict__)


def _group_request(mod):
    return mod._request_type()


@pytest.fixture
def binding(monkeypatch):
    """Installs a synthetic reserved module in place of whatever the tree
    holds (absent before D, D's own module after integration), and puts the
    real state back afterwards, including the package attribute."""
    import keri.cli as package
    monkeypatch.delitem(sys.modules, BINDING, raising=False)
    monkeypatch.delattr(package, "group_capability", raising=False)
    installed = []

    def install(source):
        monkeypatch.setattr(sys, "meta_path", [_Finder(source), *sys.meta_path])
        installed.append(source)
    yield install
    synthetic = sys.modules.pop(BINDING, None)
    if synthetic is not None and getattr(package, "group_capability", None) is synthetic:
        delattr(package, "group_capability")


@pytest.fixture
def overlaid(monkeypatch, tmp_path):
    """Ships a real keri.cli.group_capability file on the package path (a
    scratch directory, never the tree under test), as D will; restores the
    package path, the module table and the package attribute afterwards."""
    import keri.cli as package
    monkeypatch.delitem(sys.modules, BINDING, raising=False)
    monkeypatch.delattr(package, "group_capability", raising=False)

    def ship(source):
        overlay = tmp_path / "overlay"
        overlay.mkdir()
        (overlay / "group_capability.py").write_text(source)
        monkeypatch.setattr(package, "__path__", [str(overlay), *package.__path__])
        importlib.invalidate_caches()
    yield ship
    shipped = sys.modules.get(BINDING)
    if shipped is not None and str(tmp_path) in (getattr(shipped, "__file__", "") or ""):
        del sys.modules[BINDING]
        if getattr(package, "group_capability", None) is shipped:
            delattr(package, "group_capability")


def test_g2_a_shipped_group_module_is_published_and_simulated_absence_still_wins(scratch, counted, monkeypatch,
                                                                                  overlaid):
    build("t")
    overlaid(_GOOD_BINDING)
    assert importlib.util.find_spec(BINDING) is not None
    assert [d.id for d in gateway.discover(versions=(1,)).descriptors] == ["identifiers.list", "groups.inception"]
    mod = importlib.import_module(BINDING)
    with pytest.raises(mod.Reached):
        invoke(_group_request(mod)(keystore=sel()), capability="groups.inception")
    with monkeypatch.context() as m:              # the absent layout, simulated over a real module
        m.setitem(sys.modules, BINDING, None)
        assert [d.id for d in gateway.discover(versions=(1,)).descriptors] == ["identifiers.list"]
        assert refused(invoke(request(), capability="groups.inception"), "UNSUPPORTED_CAPABILITY") == {}
        assert len(listed(invoke(request()))["identifiers"]) == 1
    assert sys.modules[BINDING] is mod and len(mod.SEEN) == 1 and len(counted.builds) == 1
    _free(scratch)


def test_g1_the_capability_table_is_closed():
    assert isinstance(gateway.CAPABILITIES, types.MappingProxyType)
    assert dict(gateway.CAPABILITIES) == {"identifiers.list": "keri.cli.services.identifiers",
                                          "groups.inception": BINDING}
    with pytest.raises(TypeError):
        gateway.CAPABILITIES["plugin.anything"] = "x"
    assert [n for n in dir(gateway) if re.search(r"regist|plugin|^add_|^load_|^enable", n, re.I)] == []


def test_g2_without_the_group_module_only_group_is_disabled(scratch, counted, absent):
    build("t")
    assert refused(invoke(request(), capability="groups.inception"), "UNSUPPORTED_CAPABILITY") == {}
    assert counted.builds == []
    listed(invoke(request()))
    assert len(counted.builds) == 1 and sys.modules[BINDING] is None


def test_g2_a_present_group_module_adds_its_fixed_descriptor_and_dispatch(scratch, counted, binding):
    build("t")
    binding(_GOOD_BINDING)
    assert [d.id for d in gateway.discover(versions=(1,)).descriptors] == ["identifiers.list", "groups.inception"]
    mod = importlib.import_module(BINDING)
    with pytest.raises(mod.Reached):
        invoke(_group_request(mod)(keystore=sel(), sn=0), capability="groups.inception")
    ((req, credential, lock_root),) = mod.SEEN
    assert type(req) is mod._request_type() and req.sn == 0 and credential is None and lock_root == scratch.lock_root
    assert refused(invoke(request(), capability="groups.inception"), "INVALID_REQUEST") == {}
    assert refused(invoke(_group_request(mod)(keystore=sel()), capability="identifiers.list"), "INVALID_REQUEST") == {}
    assert len(mod.SEEN) == 1 and counted.builds == []
    assert len(listed(invoke(request()))["identifiers"]) == 1     # a builder that raised left no sample held


def test_g2_a_broken_group_module_is_never_swallowed(scratch, counted, binding):
    build("t")
    binding("import keri.cli._p9_absent_dependency\n")
    with pytest.raises(ModuleNotFoundError) as info:
        gateway.discover(versions=(1,))
    assert info.value.name == "keri.cli._p9_absent_dependency"
    with pytest.raises(ModuleNotFoundError):
        invoke(request(), capability="groups.inception")
    assert counted.builds == []
    listed(invoke(request()))                    # list never imports the group binding


@pytest.mark.parametrize("stage, source", [
    ("discover", _GOOD_BINDING.replace('id="groups.inception"', 'id="identifiers.list"')),
    ("discover", _GOOD_BINDING.replace("DESCRIPTOR = ", "UNUSED = ")),
    ("invoke", _GOOD_BINDING.replace("return GroupRequest, builder", "return dict, builder")),
    ("invoke", _GOOD_BINDING.replace("return GroupRequest, builder", "return GroupRequest, None")),
    ("invoke", _GOOD_BINDING.replace("def bind():", "def unbound():")),
    ("invoke", _GOOD_BINDING.replace("            keystore: KeystoreSelector\n", ""))])
def test_g2_a_malformed_group_binding_fails_closed(scratch, counted, binding, stage, source):
    build("t")
    binding(source)
    if stage == "discover":
        with pytest.raises(TypeError):
            gateway.discover(versions=(1,))
        with pytest.raises(TypeError):
            invoke(request(), capability="groups.inception")
    else:
        assert [d.id for d in gateway.discover(versions=(1,)).descriptors][-1] == "groups.inception"
        with pytest.raises(TypeError):
            mod = importlib.import_module(BINDING)
            kw = {"keystore": sel()} if "keystore" in {f.name for f in dataclasses.fields(mod._request_type())} else {}
            invoke(mod._request_type()(**kw), capability="groups.inception")
    assert counted.builds == [] and len(getattr(sys.modules.get(BINDING), "SEEN", [])) == 0


def test_g2_a_bound_operation_runs_under_the_keystore_read_claims(scratch, counted, binding):
    build("t")
    binding(_OPERATION_BINDING.replace("CLAIMS", "claims"))
    mod = importlib.import_module(BINDING)
    outcome = invoke(_group_request(mod)(keystore=sel()), capability="groups.inception")
    assert len(mod.SEEN) == 2 and mod.SEEN[1] == "factory"     # built once, rechecked under lease, entered
    assert refused(outcome, "NO_TERMINAL_RESULT", "internal") == {}
    _free(scratch)


_SWAPPED = "tuple(dataclasses.replace(c, kind={'ks': 'db', 'db': 'ks'}[c.kind]) for c in claims)"
_FORGED = "tuple(dataclasses.replace(c, identity=c.identity[::-1]) for c in claims)"


@pytest.mark.parametrize("claims", [
    "tuple(dataclasses.replace(c, mode=AccessMode.WRITE) for c in claims)",
    "claims[:1]",
    "()",
    "claims + (dataclasses.replace(claims[0], kind='reg', path=claims[0].path + '-reg', identity='0' * 64),)",
    _SWAPPED,
    _FORGED])
def test_g2_a_bound_operation_must_claim_exactly_the_keystore_for_reading(scratch, counted, binding, claims):
    """A builder breaking the contract fails closed: a wrong claim set is a
    TypeError before anything is leased; claims whose paths are not the
    keystore's own selections, or whose lock identities are not those
    paths' own (a lease that would not exclude the keystore's writers), are
    refused under the lease as drift."""
    build("t")
    binding(_OPERATION_BINDING.replace("CLAIMS", claims))
    mod = importlib.import_module(BINDING)
    if claims in (_SWAPPED, _FORGED):
        outcome = invoke(_group_request(mod)(keystore=sel()), capability="groups.inception")
        assert refused(outcome, "INVALID_STATE", "invalid_state") == {"resource_type": "keystore"}
    else:
        with pytest.raises(TypeError):
            invoke(_group_request(mod)(keystore=sel()), capability="groups.inception")
    assert len(mod.SEEN) == 1 and "factory" not in mod.SEEN and counted.builds == []
    assert len(listed(invoke(request()))["identifiers"]) == 1
    _free(scratch)


def test_g2_the_installed_layout_publishes_what_it_ships():
    """No simulation: the manifest of the tree under test. Before D ships
    only list is published; once keri.cli.group_capability exists, its
    descriptor must be published after list, through a valid binding, and
    its import must stay inert (the headless test checks that)."""
    present = importlib.util.find_spec(BINDING) is not None
    manifest = gateway.discover(versions=(1,))
    ids_ = [d.id for d in manifest.descriptors]
    if not present:
        assert ids_ == ["identifiers.list"]
        return
    mod = importlib.import_module(BINDING)
    assert ids_ == ["identifiers.list", "groups.inception"]
    assert manifest.descriptors[1] is mod.DESCRIPTOR
    request_type, builder = gateway._group_binding(mod)
    assert "keystore" in {f.name for f in dataclasses.fields(request_type)} and callable(builder)


# ---------------------------------------------------------------------------
# G1 · boundaries
# ---------------------------------------------------------------------------

def _package(path):
    parts = list(path.relative_to(SRC).with_suffix("").parts)
    return ".".join(parts[:-1])


def _imports(path):
    package = _package(path)
    for node in ast.walk(ast.parse(path.read_text(), str(path))):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name, node
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = package.split(".")[: len(package.split(".")) - node.level + 1]
                module = ".".join(base + ([node.module] if node.module else []))
            else:
                module = node.module
            yield module, node
            for alias in node.names:
                yield f"{module}.{alias.name}", node


def _under(name, prefixes):
    return any(name == p or name.startswith(p + ".") for p in prefixes)


def test_g1_static_import_boundaries():
    library = [p for p in (SRC / "keri").rglob("*.py") if p.relative_to(SRC / "keri").parts[0] != "cli"]
    assert library and [(str(p), m) for p in library for m, _ in _imports(p) if _under(m, ("keri.cli",))] == []
    services = list((SRC / "keri" / "cli" / "services").rglob("*.py"))
    adapters = ("keri.cli.gateway", BINDING, "keri.cli.commands", "keri.cli.common", "keri.cli.kli", "argparse")
    assert [(str(p), m) for p in services for m, _ in _imports(p) if _under(m, adapters)] == []
    source = SRC / "keri" / "cli" / "gateway.py"
    names = list(_imports(source))
    ui = ("keri.cli.commands", "keri.cli.kli", "keri.cli.common.catalog", "keri.cli.common.outputting",
          "keri.cli.common.terming", "keri.cli.common.displaying", "keri.cli.common.parsing",
          "keri.cli.common.existing", "keri.cli.common.secrets", "argparse", "curses", "tty", "termios",
          "readline", "getpass", "socket", "subprocess", "signal", "os.environ", "multiprocessing",
          "concurrent", "asyncio", "_thread")
    assert [m for m, _ in names if _under(m, ui)] == []
    # threading supplies only the one process-wide sample lock: no thread is ever started
    assert {m for m, _ in names if _under(m, ("threading",))} <= {"threading", "threading.Lock"}
    assert "Thread(" not in source.read_text() and "Timer(" not in source.read_text()
    tree = ast.parse(source.read_text())
    top = [m for node in tree.body if isinstance(node, (ast.Import, ast.ImportFrom))
           for m, _ in _imports_of(node, "keri.cli")]
    assert all(not m.startswith("keri") or _under(m, ("keri.cli.services.types",)) for m in top), top


def _imports_of(node, package):
    if isinstance(node, ast.Import):
        return [(a.name, node) for a in node.names]
    base = package.split(".")[: len(package.split(".")) - node.level + 1] if node.level else []
    module = ".".join(base + ([node.module] if node.module else [])) if node.level else node.module
    return [(module, node)]


HEADLESS = r"""
import builtins, getpass, json, os, sys
import socket
events, syslog = [], []
SYSLOG = ("/var/run/syslog", "/dev/log")     # hio's ogler logging handler, created at library import
def hook(event, args):
    if event == "socket.__new__":
        if args[1] != socket.AF_UNIX:
            events.append(event)
    elif event in ("socket.connect", "socket.bind"):
        (syslog if args[1] in SYSLOG and event == "socket.connect" else events).append(event)
    elif event.startswith(("socket.", "subprocess.", "os.exec", "os.posix_spawn", "os.fork", "pty.")) \
            or event in ("os.system", "os.startfile"):
        events.append(event)
sys.addaudithook(hook)
def refuse(*a, **k):
    raise AssertionError("interactive input attempted")
builtins.input = refuse
getpass.getpass = refuse
class Closed:
    def __getattr__(self, name):
        raise AssertionError("stdin touched")
sys.stdin = Closed()
root, result, layout = sys.argv[1], sys.argv[2], sys.argv[3]
BINDING = "keri.cli.group_capability"
if layout == "absent":
    sys.modules[BINDING] = None
elif layout == "present":                  # a real module file on the package path, as D would ship it
    import keri.cli
    keri.cli.__path__.insert(0, sys.argv[4])
# importing the keri package itself loads keri.kering and hio.help (baseline); the scheduler is hio.base
heavy = ("lmdb", "hio.base", "hio.core", "keri.app", "keri.db", "keri.core", "keri.vdr", "keri.cli.services.identifiers",
         "keri.cli.services.runtime", "keri.cli.common")
ui = ("keri.cli.kli", "keri.cli.commands", "keri.cli.common.outputting", "keri.cli.common.terming",
      "keri.cli.common.displaying", "keri.cli.common.catalog", "keri.cli.common.parsing", "curses", "tty",
      "termios", "readline")
def loaded(prefixes):
    return sorted(m for m in sys.modules if any(m == p or m.startswith(p + ".") for p in prefixes))
already = set(loaded(ui))                 # getpass, patched above, brings termios with it
import keri
source = os.path.realpath(keri.__file__)
from keri.cli import gateway
manifest = gateway.discover(versions=(1,))
after_discovery = sorted(set(loaded(heavy + ui)) - already)
from keri.app import keeping, configing, notifying, storing
from keri.db import basing
from keri.vdr import eventing
for klas in (keeping.Keeper, basing.Baser, eventing.Reger, configing.Configer, notifying.Noter, storing.Mailboxer):
    klas.HeadDirPath = os.path.join(root, "primary")
    klas.AltHeadDirPath = os.path.join(root, "alt")
from keri.cli.services import identifiers as ids, runtime
from keri.cli.services.types import RunPolicy
real, factories = ids.list_operation, []
def counting(request, **kw):
    operation = real(request, **kw)
    def factory(*a, **k):
        factories.append(request.operation)
        return operation.factory(*a, **k)
    import dataclasses
    return dataclasses.replace(operation, factory=factory)
ids.list_operation = counting
policy = RunPolicy(timeout_s=30.0)
req = ids.ListRequest(keystore=ids.KeystoreSelector(name="t"))
ok = gateway.invoke(version=1, capability="identifiers.list", request=req, credential=None, policy=policy,
                    budget=runtime.begin_budget(policy))
admitted = len(factories)
denied = [gateway.invoke(version=v, capability=c, request=r, credential=None, policy=policy,
                         budget=runtime.begin_budget(policy)).failure.code
          for v, c, r in ((2, "identifiers.list", req), (1, "groups.inception", req),
                          (1, "identifiers.list", ids.StatusRequest(keystore=req.keystore)))]
with open(result, "w") as f:
    json.dump({"source": source, "descriptors": [d.id for d in manifest.descriptors],
               "after_discovery": after_discovery, "ui": sorted(set(loaded(ui)) - already), "events": events, "syslog": len(syslog),
               "count": len(ok.value["identifiers"]), "admitted": admitted, "after_denied": len(factories),
               "denied": denied}, f)
"""


@pytest.mark.parametrize("layout", ["absent", "present", "installed"])
def test_g1_headless_invocation_needs_no_ui_tty_stdin_network_or_output(scratch, tmp_path, layout):
    build("t", aliases=("a1", "a2"))
    result, overlay = tmp_path / "headless.json", tmp_path / "overlay"
    overlay.mkdir()
    (overlay / "group_capability.py").write_text(_GOOD_BINDING)
    proc = subprocess.run([sys.executable, "-B", "-c", HEADLESS, str(tmp_path), str(result), layout, str(overlay)],
                          cwd=str(tmp_path), env=_env(tmp_path, SRC), stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=120, start_new_session=True)
    assert (proc.returncode, proc.stdout, proc.stderr) == (0, b"", b"")
    got = json.loads(result.read_text())
    assert got["source"].startswith(os.path.realpath(SRC) + os.sep)
    group = layout == "present" or (layout == "installed" and importlib.util.find_spec(BINDING) is not None)
    assert got["descriptors"] == ["identifiers.list", *(["groups.inception"] if group else [])]
    assert got["after_discovery"] == []             # discovery imports no store, scheduler, service or adapter
    assert got["ui"] == [] and got["events"] == []
    assert got["count"] == 2 and got["admitted"] == 1 and got["after_denied"] == 1
    # a list request offered to the group capability: disabled without the module, the wrong type with it
    assert got["denied"] == ["INCOMPATIBLE_VERSION", "INVALID_REQUEST" if group else "UNSUPPORTED_CAPABILITY",
                             "INVALID_REQUEST"]


# ---------------------------------------------------------------------------
# The list adapter hands every attempt to the gateway
# ---------------------------------------------------------------------------

@pytest.fixture
def spied(monkeypatch):
    calls = []
    real = gateway.invoke

    def spy(**kw):
        calls.append(kw)
        return real(**kw)
    monkeypatch.setattr(gateway, "invoke", spy)
    return calls


def test_shell_list_executes_only_through_the_gateway(scratch, cli, spied, counted):
    build("t", aliases=("a1", "a2"))
    rc, out, err = cli("list", "--name", "t", "--limit", "1", "--fields", "alias", "--output", "json")
    assert rc == 0 and err == ""
    (call,) = spied
    assert (call["version"], call["capability"], call["credential"]) == (1, "identifiers.list", None)
    assert call["request"] == ids.ListRequest(keystore=sel(), limit=1, fields=("alias",))
    assert isinstance(call["budget"], ExecutionBudget) and isinstance(call["policy"], RunPolicy)
    assert len(counted.builds) == 1 and counted.factories == 1


def test_legacy_doer_executes_only_through_the_gateway(scratch, spied, counted, capsys):
    pres = build("t", aliases=("a1",))
    args = Namespace(name="t", base="", bran=None, verbose=False, limit=None, cursor=None, fields=None)
    doer = listing.ids(tymth=None, args=args)
    next(doer)
    with pytest.raises(StopIteration):
        doer.send(None)
    assert capsys.readouterr().out == f"a1 ({pres['a1']})\n"
    (call,) = spied
    assert call["capability"] == "identifiers.list" and isinstance(call["budget"], ExecutionBudget)
    assert len(counted.builds) == 1 and counted.factories == 1


@pytest.mark.parametrize("answers, expected_rc", [((WRONG, WRONG, WRONG), 4), ((WRONG, PASSCODE), 0)])
def test_g5_prompt_retries_each_enter_the_gateway_once_on_the_original_budget(scratch, cli, spied, counted,
                                                                               monkeypatch, answers, expected_rc):
    build("enc", bran=PASSCODE)
    budgets, queue = [], list(answers)

    def prompt(*, budget):
        budgets.append(budget)
        return queue.pop(0)
    monkeypatch.setattr("keri.cli.common.existing.prompt_passcode", prompt)
    rc, out, err = cli("list", "--name", "enc")
    assert rc == expected_rc and queue == []
    assert len(spied) == len(answers) == len(budgets) == len(counted.builds)
    assert all(call["budget"] is budgets[0] for call in spied) and all(b is budgets[0] for b in budgets)
    assert counted.factories == len(answers)
    assert WRONG not in out + err and PASSCODE not in out + err


# ---------------------------------------------------------------------------
# G3 · shell parity with e613f032
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def baseline_src(tmp_path_factory):
    data = subprocess.run(["git", "-C", str(REPO), "archive", BASELINE, "src"], capture_output=True,
                          check=True, timeout=120).stdout
    out = tmp_path_factory.mktemp("baseline")
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        archive.extractall(out, filter="data")
    assert not (out / "src" / "keri" / "cli" / "gateway.py").exists()
    return out / "src"


_DURATION = re.compile(r'"duration_ms": ?\d+')


def _normal(text, root):
    """The only documented nondeterminism: elapsed milliseconds, and the
    side's own scratch root (never expected, replaced if ever present)."""
    return _DURATION.sub('"duration_ms": 0', text).replace(str(root), "<ROOT>")


def _side(scratch, tmp_path, label):
    root = tmp_path / label
    root.mkdir()
    for head in ("primary", "alt"):
        if os.path.isdir(os.path.join(scratch.root, head)):
            shutil.copytree(os.path.join(scratch.root, head), root / head, symlinks=True)
    return root


def test_g3_shell_parity_with_e613f032(scratch, tmp_path, baseline_src):
    build("t", aliases=("a1", "a2", "a3"), group=True, interact=1)
    build("enc", bran=PASSCODE, aliases=("e1",))
    good, bad = secret_file(tmp_path, PASSCODE, "good"), secret_file(tmp_path, WRONG, "bad")
    sides = {"baseline": (_side(scratch, tmp_path, "baseline"), baseline_src),
             "candidate": (_side(scratch, tmp_path, "candidate"), SRC)}
    scenarios = {
        "help": (["list", "--help"], {}),
        "human": (["list", "--name", "t"], {}),
        "human-verbose": (["list", "--name", "t", "--verbose"], {}),
        "json": (["list", "--name", "t", "--output", "json"], {}),
        "json-verbose": (["list", "--name", "t", "-V", "--output", "json"], {}),
        "ndjson": (["list", "--name", "t", "--output", "ndjson"], {}),
        "fields": (["list", "--name", "t", "--fields", "kind,alias", "--output", "json"], {}),
        "page-json": (["list", "--name", "t", "--limit", "2", "--output", "json"], {}),
        "page-human": (["list", "--name", "t", "--limit", "2"], {}),
        "page-ndjson": (["list", "--name", "t", "--limit", "1", "--output", "ndjson"], {}),
        "env-name": (["list", "--output", "json"], {"KLI_KEYSTORE_NAME": "t"}),
        "env-overridden": (["list", "--name", "t", "--output", "json"], {"KLI_KEYSTORE_NAME": "nope"}),
        "env-output": (["list", "--name", "t"], {"KLI_OUTPUT": "json"}),
        "missing": (["list", "--name", "nope", "--output", "json"], {}),
        "missing-human": (["list", "--name", "nope"], {}),
        "no-name": (["list", "--output", "json"], {}),
        "bad-limit": (["list", "--name", "t", "--limit", "0", "--output", "json"], {}),
        "bad-cursor": (["list", "--name", "t", "--cursor", "bogus", "--output", "json"], {}),
        "bad-field": (["list", "--name", "t", "--fields", "alias,secret", "--output", "json"], {}),
        "unknown-flag": (["list", "--name", "t", "--bogus"], {}),
        "closed-input-human": (["list", "--name", "enc"], {}),
        "closed-input-json": (["list", "--name", "enc", "--output", "json"], {}),
        "non-interactive": (["list", "--name", "enc", "--non-interactive"], {}),
        "passcode-file": (["list", "--name", "enc", "--passcode-file", good, "--output", "json"], {}),
        "passcode-env": (["list", "--name", "enc", "--output", "json"], {"KLI_KEYSTORE_PASSCODE": PASSCODE}),
        "wrong-passcode": (["list", "--name", "enc", "--passcode-file", bad, "--output", "json"], {}),
        "wrong-passcode-human": (["list", "--name", "enc", "--passcode-file", bad], {}),
        "not-applicable": (["list", "--name", "t", "--passcode-file", good, "--output", "json"], {}),
        "expired-budget": (["list", "--name", "t", "--timeout", "0.000001", "--output", "json"], {}),
        "lock-timeout-zero": (["list", "--name", "t", "--lock-timeout", "0", "--output", "json"], {}),
        "once": (["list", "--name", "t", "--once", "--output", "json"], {}),
    }

    def run(label, name, argv, env):
        root, src = sides[label]
        res = _child(root, *argv, src=src, env=env)
        return (label, name), (res.rc, _normal(res.out, root), _normal(res.err, root))

    jobs = [(label, name, argv, env) for name, (argv, env) in scenarios.items() for label in sides]
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = dict(pool.map(lambda job: run(*job), jobs))
    for label in sides:                                     # follow each side's own cursor
        first = json.loads(results[(label, "page-json")][1])
        results[(label, "page-2")] = run(label, "page-2", ["list", "--name", "t", "--limit", "2", "--cursor",
                                                           first["meta"]["next_cursor"], "--output", "json"], {})[1]
        cat = _child(sides[label][0], src=sides[label][1], mode="catalog")
        results[(label, "catalog")] = (cat.rc, cat.out, cat.err)
    names = [*scenarios, "page-2", "catalog"]
    diffs = [name for name in names if results[("baseline", name)] != results[("candidate", name)]]
    assert diffs == [], {n: (results[("baseline", n)], results[("candidate", n)]) for n in diffs}
    rcs = {name: results[("candidate", name)][0] for name in names}
    assert rcs["human"] == rcs["json"] == rcs["ndjson"] == rcs["passcode-file"] == rcs["page-2"] == 0
    assert (rcs["missing"], rcs["bad-limit"], rcs["wrong-passcode"], rcs["closed-input-json"],
            rcs["expired-budget"]) == (3, 2, 4, 8, 7)
    catalog = json.loads(results[("candidate", "catalog")][1])
    assert len(catalog["paths"]) == 110
    for name in names:
        rc, out, err = results[("candidate", name)]
        assert PASSCODE not in out + err and WRONG not in out + err, name
        assert "Traceback" not in out + err and "\x1b[" not in out + err, name


# ---------------------------------------------------------------------------
# G5 · concurrency and recovery
# ---------------------------------------------------------------------------

def _free(scratch, name="t"):
    """No lease is retained: an exclusive lease is granted at once."""
    _writer(scratch, name).release()


def test_g5_exclusive_overlap_is_busy_in_both_paths_then_a_fresh_sample_succeeds(scratch, counted, tmp_path):
    build("t")
    lease = _writer(scratch)
    try:
        assert refused(invoke(request(), policy=_policy(lock_timeout_s=0.0)), "KEYSTORE_BUSY", "busy") == {}
        shell = _child(tmp_path, "list", "--name", "t", "--lock-timeout", "0", "--output", "json")
        assert shell.rc == 6 and json.loads(shell.out)["error"]["code"] == "KEYSTORE_BUSY"
    finally:
        lease.release()
    assert len(counted.builds) == 1 and counted.factories == 0       # busy before the factory, no implicit retry
    assert len(listed(invoke(request()))["identifiers"]) == 1
    assert len(counted.builds) == 2 and counted.factories == 1
    _free(scratch)


def test_g5_simultaneous_readers_share_the_store(scratch, counted, tmp_path):
    build("t", aliases=("a1", "a2"))
    claims = ids.read_access(sel(), scratch.lock_root).claims
    with Lease(scratch.lock_root, claims):
        assert len(listed(invoke(request(), policy=_policy(lock_timeout_s=0.0)))["identifiers"]) == 2
        procs = [_popen(tmp_path, "list", "--name", "t", "--lock-timeout", "0", "--output", "json") for _ in range(3)]
        outs = [p.communicate(timeout=120) for p in procs]
    assert [p.returncode for p in procs] == [0, 0, 0]
    assert len({json.dumps(json.loads(o)["data"], sort_keys=True) for o, _ in outs}) == 1
    _free(scratch)


def test_g5_duplicate_samples_are_fresh_reads(scratch, counted):
    pres = build("t", aliases=("a1",))
    first = listed(invoke(request()))
    _add_identifier("t", "late", FAKE_GROUP, pres["a1"])
    second = listed(invoke(request()))
    assert len(second["identifiers"]) == len(first["identifiers"]) + 1
    assert len(counted.builds) == 2 == counted.factories


def test_g5_expired_or_cancelled_budgets_never_reach_the_factory(scratch, counted):
    build("t")
    now = time.monotonic()
    expired = ExecutionBudget(started=now, deadline=now, cancel=Cancellation())
    assert refused(invoke(request(), budget=expired), "OPERATION_TIMEOUT", "deadline") == {}
    cancelled = runtime.begin_budget(_policy())
    cancelled.cancel.mark()
    assert refused(invoke(request(), budget=cancelled), "INTERRUPTED", "interrupted") == {}
    assert counted.factories == 0
    _free(scratch)


def test_g5_cancellation_while_waiting_for_a_writer_is_interrupted_and_leaves_no_lease(scratch, counted):
    build("t")
    lease = _writer(scratch)
    policy = _policy()
    budget = runtime.begin_budget(policy)
    box = {}
    worker = threading.Thread(target=lambda: box.setdefault("outcome", invoke(request(), policy=policy,
                                                                               budget=budget)))
    try:
        worker.start()
        deadline = time.monotonic() + 10
        while not counted.builds and time.monotonic() < deadline:     # admitted; now waiting on the lease
            time.sleep(0.01)
        budget.cancel.mark()
        worker.join(10)
        assert not worker.is_alive()
    finally:
        lease.release()
    assert refused(box["outcome"], "INTERRUPTED", "interrupted") == {}
    assert counted.factories == 0
    _free(scratch)
    assert len(listed(invoke(request()))["identifiers"]) == 1


@pytest.mark.parametrize("how", ["interrupt", "kill"])
def test_g5_a_shell_stopped_while_blocked_leaves_no_lease_and_no_change(scratch, tmp_path, how):
    build("t")
    before = scratch.snapshot("t")
    lease = _writer(scratch)
    ready = tmp_path / "ready"
    try:
        proc = _popen(tmp_path, "list", "--name", "t", "--lock-timeout", "60", "--output", "json",
                      env={"P9_READY": str(ready)})
        deadline = time.monotonic() + 60
        while not ready.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert ready.exists() and proc.poll() is None
        time.sleep(1.0)                          # still blocked: the writer holds the lease
        assert proc.poll() is None
        proc.send_signal(signal.SIGINT if how == "interrupt" else signal.SIGKILL)
        out, err = proc.communicate(timeout=60)
    finally:
        lease.release()
    if how == "interrupt":
        assert proc.returncode == 130 and json.loads(out)["error"]["code"] == "INTERRUPTED"
    else:
        assert proc.returncode == -signal.SIGKILL
    _free(scratch)
    assert scratch.snapshot("t") == before


@pytest.fixture
def held_open(monkeypatch):
    """Pauses the first admitted readonly open until released, so a second
    sample can be attempted while the first one holds its stores."""
    from keri.cli.services import storage
    gate = types.SimpleNamespace(entered=threading.Event(), release=threading.Event(), opens=[])
    real = storage.ReadSession.open

    def open_(self, klas, **kw):
        gate.opens.append((threading.get_ident(), klas.__name__))
        if len(gate.opens) == 1:
            gate.entered.set()
            assert gate.release.wait(30)
        return real(self, klas, **kw)
    monkeypatch.setattr(storage.ReadSession, "open", open_)
    return gate


@pytest.mark.parametrize("stop", [None, "cancelled", "expired"])
def test_g5_one_sample_per_process_a_concurrent_one_fails_fast(scratch, counted, held_open, stop):
    build("t", aliases=("a1", "a2"))
    box = {}
    worker = threading.Thread(target=lambda: box.setdefault("first", invoke(request(), policy=_policy(
        lock_timeout_s=0.0))))
    worker.start()
    try:
        assert held_open.entered.wait(30)
        policy = _policy(lock_timeout_s=30.0)
        budget = runtime.begin_budget(policy)
        if stop == "cancelled":
            budget.cancel.mark()
        elif stop == "expired":
            now = time.monotonic()
            budget = ExecutionBudget(started=now, deadline=now, cancel=Cancellation())
        started = time.monotonic()
        second = invoke(request(), policy=policy, budget=budget)
        assert time.monotonic() - started < 5.0                      # fails fast; never waits on the first
        code, kind = {None: ("KEYSTORE_BUSY", "busy"), "cancelled": ("INTERRUPTED", "interrupted"),
                      "expired": ("OPERATION_TIMEOUT", "deadline")}[stop]
        assert refused(second, code, kind) == {}
        assert second.observation.local == "unchanged" and second.observation.cleanup == "complete"
        assert len(counted.builds) == 1 and counted.factories == 1   # the second built and entered nothing
    finally:
        held_open.release.set()
        worker.join(30)
    assert not worker.is_alive() and len(listed(box["first"])["identifiers"]) == 2
    assert {ident for ident, _ in held_open.opens} == {worker.ident}
    assert len(listed(invoke(request()))["identifiers"]) == 2         # a later fresh sample succeeds
    assert len(counted.builds) == 2 and counted.factories == 2
    _free(scratch)


# ---------------------------------------------------------------------------
# G7 · security and data
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("moved", ["Keeper", "Baser", "both"])
def test_g7_target_drift_under_the_lease_is_refused_before_any_open(scratch, counted, monkeypatch, tmp_path,
                                                                    moved):
    """Simulates a different canonical selection appearing between the
    claim and the open (ADR-015: check the selected paths still match the
    claims under lease, reject drift, never repair)."""
    from keri.app.keeping import Keeper
    from keri.cli.services import storage
    from keri.db.basing import Baser
    build("t")
    before = scratch.snapshot("t")
    elsewhere = str(tmp_path / "elsewhere")
    opens = []
    real_open, real_acquire = storage.ReadSession.open, Lease.acquire

    def acquire(self, *args, **kwargs):
        result = real_acquire(self, *args, **kwargs)
        for klas in {"Keeper": (Keeper,), "Baser": (Baser,), "both": (Keeper, Baser)}[moved]:
            monkeypatch.setattr(klas, "HeadDirPath", elsewhere)
        return result

    def open_(self, klas, **kw):
        opens.append(klas.__name__)
        return real_open(self, klas, **kw)
    monkeypatch.setattr(Lease, "acquire", acquire)
    monkeypatch.setattr(storage.ReadSession, "open", open_)
    outcome = invoke(request())
    assert refused(outcome, "INVALID_STATE", "invalid_state") == {"resource_type": "keystore"}
    assert outcome.observation.local == "unchanged" and outcome.observation.cleanup == "complete"
    assert opens == [] and len(counted.builds) == 1 and counted.factories == 0
    assert not os.path.exists(elsewhere)                              # nothing repaired or created
    monkeypatch.setattr(Lease, "acquire", real_acquire)
    for klas in (Keeper, Baser):
        monkeypatch.setattr(klas, "HeadDirPath", scratch.primary)
    _free(scratch)                                                    # the lease was released
    assert scratch.snapshot("t") == before
    assert len(listed(invoke(request()))["identifiers"]) == 1


def test_g7_drift_reaches_the_shell_as_a_conflict(scratch, cli, monkeypatch, tmp_path):
    from keri.app.keeping import Keeper
    build("t")
    real_acquire = Lease.acquire

    def acquire(self, *args, **kwargs):
        result = real_acquire(self, *args, **kwargs)
        monkeypatch.setattr(Keeper, "HeadDirPath", str(tmp_path / "elsewhere"))
        return result
    monkeypatch.setattr(Lease, "acquire", acquire)
    rc, out, err = cli("list", "--name", "t", "--output", "json")
    assert rc == 5 and json.loads(out)["error"]["code"] == "INVALID_STATE" and "elsewhere" not in out + err

def test_g7_credentials_are_checked_by_the_service_and_never_echoed(scratch, counted):
    build("enc", bran=PASSCODE)
    build("t")
    enc = ids.ListRequest(keystore=sel("enc"))
    wrong = invoke(enc, ids.Credential(WRONG))
    assert refused(wrong, "KEYSTORE_AUTH_FAILED", "authentication") is not None
    assert refused(invoke(enc), "INPUT_REQUIRED", "needs_input") is not None
    assert len(listed(invoke(enc, ids.Credential(PASSCODE)))["identifiers"]) == 1
    assert refused(invoke(request(), ids.Credential(PASSCODE)), "PASSPHRASE_NOT_APPLICABLE") is not None
    for outcome in (wrong,):
        text = repr(outcome) + str(outcome) + json.dumps(thaw(outcome.failure.public_details))
        assert WRONG not in text and PASSCODE not in text
    assert counted.factories == 4


def test_g7_reads_leave_data_indices_and_lock_identity_unchanged(scratch, counted):
    build("t", aliases=("a1", "a2"), group=True)
    locks = [os.path.join(d, "lock.mdb") for d in scratch.store_dirs("t")]

    def identity(path):
        st = os.lstat(path)
        return st.st_dev, st.st_ino, stat.S_IMODE(st.st_mode)
    before, held = scratch.snapshot("t"), [identity(p) for p in locks]
    for _ in range(3):
        listed(invoke(request(verbose=True)))
    refused(invoke(request(), ids.Credential(WRONG)), "PASSPHRASE_NOT_APPLICABLE")
    assert scratch.snapshot("t") == before and [identity(p) for p in locks] == held
    _free(scratch)


def test_g7_a_missing_target_is_not_found_and_creates_nothing(scratch, counted):
    refused(invoke(ids.ListRequest(keystore=sel("ghost"))), "KEYSTORE_NOT_FOUND", "missing_resource")
    assert len(counted.builds) == 1
    assert not any(os.path.exists(d) for d in scratch.store_dirs("ghost"))
