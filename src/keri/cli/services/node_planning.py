# -*- encoding: utf-8 -*-
"""
keri.cli.services.node_planning module

ADR-011 Step (b) Part A (P6-ADR011-step-b.md): a pure, immutable node
address, the lexical plan of the five node stores below its head directory,
and the prospective order of their WRITE claims.

Everything here is a function of its inputs alone. It does not query, open,
create or lock any path; it reads no environment, clock, PID or randomness;
it constructs no store, lease or lock root; it logs nothing. A plan is a
description of future exclusivity, never an admission: symlinks, case
aliases, permissions and ownership stay unknown, and a plan is never handed
directly to a lease or a runtime.

Errors are TypeError for a wrong native type and ValueError for a domain
violation, with fixed messages that never contain an input value. Reprs
never show a path or a path component.
"""
import posixpath
import re
from dataclasses import dataclass

from .locking import lock_identity
from .types import AccessMode, ResourceClaim

_COMPONENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*", re.ASCII)
_COMPONENT_MAX = 128
_HEAD_MIN, _HEAD_MAX = 2, 4096
_PORT_MIN, _PORT_MAX = 1, 65535
_HEAD_FORBIDDEN = frozenset("~\\\u2028\u2029")  # "$" stays literal: nothing is ever expanded

# (kind, store tail below the head, leaf from "name" or "alias", suffix),
# in target-table order: Keeper, Baser, Configer, Reger, Mailboxer, and the
# hosted bulk RegBaser (W-132 · P8-CHO §B), which only the custody-only
# registrar and observer target sets select. Noter (keri/not) stays reserved.
_LAYOUT = (
    ("ks", ("keri", "ks"), "name", ""),
    ("db", ("keri", "db"), "name", ""),
    ("cf", ("keri", "cf"), "name", ".json"),
    ("reg", ("keri", "reg"), "alias", ""),
    ("mbx", ("keri", "mbx"), "alias", ""),
    ("acdc", ("keri", "acdc", "reg"), "name", ""),
)
# W-132 · P8-CHO §B: the hosted bulk registrar (P) and observer (O) own
# Keeper, Baser, Configer and the exact RegBaser keri/acdc/reg[/base]/name.
_BULK_KINDS = ("ks", "db", "cf", "acdc")
# Closed role table (W-97 P7-M1 S.1, W-118 P7-W1 N.2, W-135 P8-CHO §N4): role
# token -> the kinds it owns, in target-table order. A mailbox owns no Reger;
# a watcher owns only its Keeper, Baser and Configer; the registrar its bulk
# kinds. None of the three runs a TCP listener. The observer stays a custody
# target set until wave O.
_ROLE_KINDS = (
    ("witness", ("ks", "db", "cf", "reg", "mbx")),
    ("mailbox", ("ks", "db", "cf", "mbx")),
    ("watcher", ("ks", "db", "cf")),
    ("registrar", _BULK_KINDS),
)
_NO_TCP_ROLES = frozenset({"mailbox", "watcher", "registrar"})
_RUN_DIR = "run"
_NODE_LOCK = "node.lock"


def _unsafe_head_char(ch):
    o = ord(ch)
    return (ch in _HEAD_FORBIDDEN or o < 0x20 or 0x7F <= o <= 0x9F or 0xD800 <= o <= 0xDFFF)


def _check_head(head):
    if type(head) is not str:
        raise TypeError("head_dir must be a str")
    if not (_HEAD_MIN <= len(head) <= _HEAD_MAX):
        raise ValueError("head_dir must be 2 to 4096 characters")
    if (not head.startswith("/") or head == "/" or "//" in head
            or posixpath.normpath(head) != head):
        raise ValueError("head_dir must be a normalized absolute path other than /")
    if any(_unsafe_head_char(ch) for ch in head):
        raise ValueError("head_dir contains a forbidden character")


def _check_component(field, value, *, empty_ok=False):
    if type(value) is not str:
        raise TypeError(f"{field} must be a str")
    if value == "" and empty_ok:
        return
    if len(value) > _COMPONENT_MAX or not _COMPONENT.fullmatch(value):
        raise ValueError(f"{field} must be one safe path component")


def _check_port(field, value, *, none_ok=False):
    if value is None and none_ok:
        return
    if type(value) is not int:
        raise TypeError(f"{field} must be an int")
    if not (_PORT_MIN <= value <= _PORT_MAX):
        raise ValueError(f"{field} must be 1 to 65535")


def _validate(a):
    """Type checks for every field first, then domain checks, in field order."""
    for field in ("head_dir", "name", "base", "alias"):
        if type(getattr(a, field)) is not str:
            raise TypeError(f"{field} must be a str")
    _check_port("http_port", a.http_port)
    _check_port("tcp_port", a.tcp_port, none_ok=True)
    _check_head(a.head_dir)
    _check_component("name", a.name)
    _check_component("base", a.base, empty_ok=True)
    _check_component("alias", a.alias)
    if a.tcp_port is not None and a.tcp_port == a.http_port:
        raise ValueError("http_port and tcp_port must differ")


@dataclass(frozen=True, kw_only=True, slots=True, repr=False)
class NodeAddress:
    """Validated, immutable address of one node: its head directory R, the
    keystore name and base, the registry/mailbox alias, and the loopback
    HTTP port with an optional TCP port (None disables TCP)."""
    head_dir: str
    name: str
    base: str
    alias: str
    http_port: int
    tcp_port: int | None

    def __post_init__(self):
        _validate(self)

    def __repr__(self):
        return "NodeAddress(<redacted>)"


@dataclass(frozen=True, kw_only=True, slots=True, repr=False)
class NodePlan:
    """Lexical plan for one validated address and role: the role's (kind,
    path) targets in table order (five for witness, four for mailbox, three
    for watcher), R/run,
    the rank-zero R/run/node.lock string and one rank-one WRITE claim per
    target in ascending identity-byte order."""
    address: NodeAddress
    targets: tuple
    run_dir: str
    node_lock: str
    claims: tuple
    role: str = "witness"

    def __repr__(self):
        return f"NodePlan(<redacted>, targets={len(self.targets)}, claims={len(self.claims)})"


def _join(*parts):
    """Lexical POSIX join of a validated head and safe components; an empty
    base component is omitted. No normalization, expansion or lookup."""
    return "/".join(p for p in parts if p != "")


def _targets(a, kinds):
    leaves = {"name": a.name, "alias": a.alias}
    return tuple((kind, _join(a.head_dir, *tail, a.base, leaves[leaf] + suffix))
                 for kind, tail, leaf, suffix in _LAYOUT if kind in kinds)


# W-127 · P8-P §B.1: custody also covers a controller's existing private
# root (Keeper, Baser, Configer only). "client" is a custody target set,
# never a node role: it stays out of _ROLE_KINDS and role_kinds.
# W-132 · P8-CHO §B: the observer (O) is a custody target set here, not a
# node role; the registrar (P) is both since W-135.
_CUSTODY_KINDS = dict(_ROLE_KINDS + (("client", ("ks", "db", "cf")), ("observer", _BULK_KINDS)))


def custody_targets(*, head_dir, name, base, alias, role):
    """(targets, claims) for one offline custody request: the role's (kind,
    path) targets in table order and one WRITE claim per target in ascending
    identity-byte order. Portless: the same checks as NodeAddress for the
    head and components, the closed custody role set (the three service
    roles plus client). Pure: no I/O or effects."""
    for field, value in (("head_dir", head_dir), ("name", name), ("base", base), ("alias", alias)):
        if type(value) is not str:
            raise TypeError(f"{field} must be a str")
    if type(role) is not str:
        raise TypeError("role must be a str")
    _check_head(head_dir)
    _check_component("name", name)
    _check_component("base", base, empty_ok=True)
    _check_component("alias", alias)
    kinds = _CUSTODY_KINDS.get(role)
    if kinds is None:
        raise ValueError("role is not a custody role")
    leaves = {"name": name, "alias": alias}
    targets = tuple((kind, _join(head_dir, *tail, base, leaves[leaf] + suffix))
                    for kind, tail, leaf, suffix in _LAYOUT if kind in kinds)
    return targets, _claims(targets)


def role_kinds(role):
    """The closed table's kinds for role. TypeError for a non-str role,
    ValueError for one outside the table."""
    if type(role) is not str:
        raise TypeError("role must be a str")
    kinds = dict(_ROLE_KINDS).get(role)
    if kinds is None:
        raise ValueError("role is not a node role")
    return kinds


def _check_role(address, role):
    kinds = role_kinds(role)
    if role in _NO_TCP_ROLES and address.tcp_port is not None:
        raise ValueError("this role runs without TCP")
    return kinds


def _claims(targets):
    """WRITE claims for (kind, path) candidates, identity from the path alone,
    sorted by identity as ASCII bytes. Duplicate paths or identities fail."""
    claims = tuple(ResourceClaim(kind=kind, path=path, mode=AccessMode.WRITE, identity=lock_identity(path=path))
                   for kind, path in targets)
    if len({c.path for c in claims}) != len(claims) or len({c.identity for c in claims}) != len(claims):
        raise ValueError("duplicate claim path or identity")
    return tuple(sorted(claims, key=lambda c: c.identity.encode("ascii")))


def plan(address, *, role="witness"):
    """Lexical NodePlan for a validated NodeAddress and a role of the closed
    table, checked (with its address compatibility) before any target is
    built. Pure: no I/O or effects."""
    if type(address) is not NodeAddress:
        raise TypeError("plan requires a NodeAddress")
    _validate(address)
    kinds = _check_role(address, role)
    targets = _targets(address, kinds)
    run_dir = _join(address.head_dir, _RUN_DIR)
    return NodePlan(address=address, targets=targets, run_dir=run_dir,
                    node_lock=_join(run_dir, _NODE_LOCK), claims=_claims(targets), role=role)
