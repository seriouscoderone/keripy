# -*- encoding: utf-8 -*-
"""
KERI
keri.cli.gateway module

The common admission gateway, Python interface v1 (ADR-015, W-150 / P9-C).
Shell and terminal adapters call ``discover`` and ``invoke`` here, above the
application services. The gateway negotiates the interface version, admits
one capability from a closed table, checks the public request and the
credential, resolves the installation lock root, builds exactly one
operation and hands it to the service runner. One call returns one
terminal ``ServiceOutcome``. There are no sessions, listeners, callbacks,
journals or caller-supplied factories.

The capability table is closed. ``identifiers.list`` is built in.
``groups.inception`` is reserved for one first-party module,
``keri.cli.group_capability``. When that exact module is absent, only the
group capability is disabled. Anything that fails while that module is
being imported propagates, and a module that breaks the binding contract
below fails closed with ``TypeError``. Nothing registers capabilities at
run time.

Binding contract for ``keri.cli.group_capability``. Importing it must open
and load nothing.

* ``DESCRIPTOR``: a ``Descriptor`` whose id is ``groups.inception``.
* ``bind()``: returns ``(request_type, builder)``. ``request_type`` is a
  frozen dataclass subclass of ``OperationRequest``.
  ``builder(request, *, credential, lock_root)`` returns an ``Operation``.

Discovery is inert. It imports no store, scheduler, service or adapter
module, so the manifest is constant metadata. The tests check the list
descriptor field by field against the typed request it describes
(``services.identifiers.ListRequest`` and ``LIST_FIELDS``). Store, service
and runner modules are imported only when an admitted request is invoked.
"""
import importlib
import importlib.util
import re
import typing
from dataclasses import dataclass, fields, is_dataclass
from types import MappingProxyType

from .services.types import Observation, OperationRequest, ServiceFailure, ServiceOutcome

VERSION = 1
SUPPORTED_VERSIONS = (VERSION,)

LIST = "identifiers.list"
GROUP = "groups.inception"
GROUP_BINDING = "keri.cli.group_capability"

# capability id -> the one module that may supply it (closed; never extended at run time)
CAPABILITIES = MappingProxyType({LIST: "keri.cli.services.identifiers", GROUP: GROUP_BINDING})

FIELD_TYPES = ("string", "boolean", "integer", "array", "object")
_ID_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")
_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$")
_PRISTINE = Observation(local="unchanged", network="not-started", cleanup="complete", stage="bootstrap",
                        aid=None, sn=None, said=None)


def _plain_int(value):
    return type(value) is int


def _text(name, value):
    if not isinstance(value, str) or not value or any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in value):
        raise ValueError(f"{name} must be nonempty text without control characters")


@dataclass(frozen=True)
class FieldDef:
    """One public input or output field. ``bounds`` is an inclusive
    (minimum, maximum) pair, either side None, on the value of an integer
    and on the length of a string or array. ``enum`` lists the permitted
    values of a string, or of the items of an array."""
    name: str
    type: str
    required: bool = False
    default: object = None
    bounds: tuple | None = None
    enum: tuple | None = None

    def __post_init__(self):
        if not isinstance(self.name, str) or not _NAME_RE.match(self.name):
            raise ValueError("field name must be a dotted lowercase name")
        if self.type not in FIELD_TYPES:
            raise ValueError(f"field type must be one of {FIELD_TYPES}")
        if not isinstance(self.required, bool):
            raise TypeError("required must be a bool")
        if self.default is not None and type(self.default) not in (str, bool, int):
            raise TypeError("default must be a plain scalar or None")
        if self.required and self.default is not None:
            raise ValueError("a required field has no default")
        if self.bounds is not None:
            if (type(self.bounds) is not tuple or len(self.bounds) != 2
                    or any(b is not None and not _plain_int(b) for b in self.bounds)
                    or self.bounds == (None, None)):
                raise ValueError("bounds must be an inclusive (minimum, maximum) pair of plain integers or None")
        if self.enum is not None:
            if (type(self.enum) is not tuple or not self.enum or len(set(self.enum)) != len(self.enum)
                    or any(not isinstance(e, str) or not e for e in self.enum)):
                raise ValueError("enum must be a nonempty tuple of distinct strings")


@dataclass(frozen=True)
class Descriptor:
    """One capability of interface v1: read effect, revision 1, no events
    and no interactions. A client renders an unknown view as plain text."""
    id: str
    summary: str
    inputs: tuple = ()
    outputs: tuple = ()
    revision: int = 1
    effect: str = "read"
    view: str = "table"
    events: tuple = ()
    interactions: tuple = ()

    def __post_init__(self):
        if not isinstance(self.id, str) or not _ID_RE.match(self.id):
            raise ValueError("descriptor id must be a dotted lowercase name")
        _text("summary", self.summary)
        for label in ("inputs", "outputs"):
            items = getattr(self, label)
            if type(items) is not tuple or any(type(f) is not FieldDef for f in items):
                raise TypeError(f"{label} must be a tuple of FieldDef")
            if len({f.name for f in items}) != len(items):
                raise ValueError(f"{label} names must be distinct")
        if not _plain_int(self.revision) or self.revision != 1:
            raise ValueError("interface v1 publishes revision 1 only")
        if self.effect != "read":
            raise ValueError("interface v1 publishes read capabilities only")
        if not isinstance(self.view, str) or not _NAME_RE.match(self.view):
            raise ValueError("view must be a lowercase hint")
        if self.events != () or self.interactions != ():
            raise ValueError("interface v1 advertises no events and no interactions")


@dataclass(frozen=True)
class Manifest:
    """The negotiated version and the ordered capability descriptors."""
    version: int
    descriptors: tuple

    def __post_init__(self):
        if not _plain_int(self.version) or self.version not in SUPPORTED_VERSIONS:
            raise ValueError("unsupported manifest version")
        if type(self.descriptors) is not tuple or any(type(d) is not Descriptor for d in self.descriptors):
            raise TypeError("descriptors must be a tuple of Descriptor")
        if len({d.id for d in self.descriptors}) != len(self.descriptors):
            raise ValueError("descriptor ids must be distinct")


# The projectable item fields of identifiers.list (services.identifiers.LIST_FIELDS, kept equal by test).
_LIST_ITEM_FIELDS = ("alias", "prefix", "kind", "namespace", "accepted", "current_event")

LIST_DESCRIPTOR = Descriptor(
    id=LIST,
    summary="List the local identifiers of one keystore in record-key order",
    inputs=(FieldDef(name="keystore.name", type="string", required=True),
            FieldDef(name="keystore.base", type="string", default=""),
            FieldDef(name="verbose", type="boolean", default=False),
            FieldDef(name="limit", type="integer", bounds=(1, None)),
            FieldDef(name="cursor", type="string", bounds=(1, None)),
            FieldDef(name="fields", type="array", enum=_LIST_ITEM_FIELDS)),
    outputs=(FieldDef(name="identifiers", type="array", required=True),
             FieldDef(name="truncated", type="boolean", required=True),
             FieldDef(name="next_cursor", type="string")),
    view="table")


# ---------------------------------------------------------------------------
# Negotiation and discovery
# ---------------------------------------------------------------------------

def _incompatible():
    return ServiceFailure(kind="invalid_input", code="INCOMPATIBLE_VERSION",
                          public_details={"supported": SUPPORTED_VERSIONS})


def _offer_selects(versions):
    """A nonempty tuple of distinct positive plain integers containing 1."""
    if type(versions) is not tuple or not versions:
        return False
    if any(not _plain_int(v) or v < 1 for v in versions):
        return False
    return len(set(versions)) == len(versions) and VERSION in versions


def discover(*, versions):
    """Negotiate the interface version and return the Manifest, or the
    typed INCOMPATIBLE_VERSION failure naming the supported versions. Opens
    no store, resolves no secret and starts no scheduler."""
    if not _offer_selects(versions):
        return _incompatible()
    group = _group_module()
    descriptors = (LIST_DESCRIPTOR,) if group is None else (LIST_DESCRIPTOR, group.DESCRIPTOR)
    return Manifest(version=VERSION, descriptors=descriptors)


def _group_module():
    """The reserved first-party group binding, or None when that exact
    module is absent. Import errors raised inside it propagate."""
    if importlib.util.find_spec(GROUP_BINDING) is None:
        return None
    module = importlib.import_module(GROUP_BINDING)
    descriptor = getattr(module, "DESCRIPTOR", None)
    if type(descriptor) is not Descriptor or descriptor.id != GROUP:
        raise TypeError("the first-party group binding does not supply the groups.inception descriptor")
    return module


def _group_binding(module):
    bind = getattr(module, "bind", None)
    if not callable(bind):
        raise TypeError("the first-party group binding has no bind()")
    bound = bind()
    if type(bound) is not tuple or len(bound) != 2:
        raise TypeError("bind() must return (request_type, builder)")
    request_type, builder = bound
    if (not isinstance(request_type, type) or not is_dataclass(request_type)
            or not issubclass(request_type, OperationRequest)
            or not request_type.__dataclass_params__.frozen or not callable(builder)):
        raise TypeError("bind() must return a frozen OperationRequest dataclass and a callable builder")
    return request_type, builder


# ---------------------------------------------------------------------------
# Invocation
# ---------------------------------------------------------------------------

def _refusal(code, **details):
    return ServiceOutcome(value=None, failure=ServiceFailure(kind="invalid_input", code=code,
                                                             public_details=details),
                          observation=_PRISTINE)


def _declared(field):
    kind = field.type
    if isinstance(kind, type):
        return (kind,)
    return tuple(arg for arg in typing.get_args(kind) if isinstance(arg, type))


def _canonical(value, expected):
    """A revalidated copy of a public request record of exactly the
    expected dataclass type, with exactly its declared fields (nested
    records likewise), or None. The copy reruns every constructor check,
    so values forced past them are refused."""
    if type(value) is not expected:
        return None
    declared = fields(expected)
    names = {f.name for f in declared}
    state = getattr(value, "__dict__", None)
    if state is not None and set(state) != names:
        return None
    kwargs = {}
    for f in declared:
        item = getattr(value, f.name)
        if is_dataclass(item) and not isinstance(item, type):
            if type(item) not in _declared(f):
                return None
            item = _canonical(item, type(item))
            if item is None:
                return None
        kwargs[f.name] = item
    try:
        return expected(**kwargs)
    except (TypeError, ValueError):
        return None


def invoke(*, version, capability, request, credential, policy, budget):
    """Admit and run one sample of one capability; returns one terminal
    ServiceOutcome. Version, capability, request and credential are checked
    before anything is built, probed or opened, and a refusal is a typed
    invalid_input outcome. ``policy`` and ``budget`` come from trusted
    composition, so a wrong type is a TypeError. The budget is passed on
    unchanged, so every attempt of a caller shares one deadline and one
    cancellation."""
    from .services.types import ExecutionBudget, RunPolicy
    if type(policy) is not RunPolicy:
        raise TypeError("policy must be a RunPolicy")
    if type(budget) is not ExecutionBudget:
        raise TypeError("budget must be an ExecutionBudget")
    if not _plain_int(version) or version not in SUPPORTED_VERSIONS:
        return _refusal("INCOMPATIBLE_VERSION", supported=SUPPORTED_VERSIONS)
    if type(capability) is not str or capability not in CAPABILITIES:
        return _refusal("UNSUPPORTED_CAPABILITY")
    if capability == LIST:
        from .services import identifiers
        request_type, builder = identifiers.ListRequest, None
    else:
        module = _group_module()
        if module is None:
            return _refusal("UNSUPPORTED_CAPABILITY")
        request_type, builder = _group_binding(module)
    admitted = _canonical(request, request_type)
    if admitted is None or admitted.operation != capability:
        return _refusal("INVALID_REQUEST")
    if credential is not None:
        from .services.identifiers import Credential
        if type(credential) is not Credential:
            return _refusal("INVALID_REQUEST")
    if builder is None:
        builder = identifiers.list_operation            # looked up per call: one fixed builder
    from ..app.keeping import Keeper
    from .common.runtime import installation_lock_root
    from .services import runtime
    operation = builder(admitted, credential=credential, lock_root=installation_lock_root(Keeper))
    return runtime.execute(operation, policy=policy, budget=budget)
