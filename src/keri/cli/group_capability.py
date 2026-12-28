# -*- encoding: utf-8 -*-
"""
KERI
keri.cli.group_capability module

The first-party binding of the ``groups.inception`` capability that the
common admission gateway reserves (ADR-015, W-151 / P9-D). See the binding
contract in ``keri.cli.gateway``.

Importing this module loads nothing beyond the gateway's constant
metadata types: ``DESCRIPTOR`` is constant field metadata, and the request
type and builder of ``services.group_observation`` are imported on the
first ``bind()`` only, when an admitted request is invoked. Discovery stays
inert.
"""
from .gateway import GROUP, Descriptor, FieldDef

STATES = ("complete", "accepted", "pending", "unknown")
REASONS = ("local_completion", "local_kel", "partial_signatures", "insufficient_evidence")

DESCRIPTOR = Descriptor(
    id=GROUP,
    summary="Observe the local evidence for one KERI 2.0 group inception",
    inputs=(FieldDef(name="keystore.name", type="string", required=True),
            FieldDef(name="keystore.base", type="string", default=""),
            FieldDef(name="pre", type="string", required=True),
            FieldDef(name="sn", type="integer", required=True, bounds=(0, 0)),
            FieldDef(name="said", type="string", required=True)),
    outputs=(FieldDef(name="pre", type="string", required=True),
             FieldDef(name="sn", type="integer", required=True),
             FieldDef(name="said", type="string", required=True),
             FieldDef(name="state", type="string", required=True, enum=STATES),
             FieldDef(name="reason", type="string", required=True, enum=REASONS)),
    view="record")


def bind():
    """The request type and the one builder of ``groups.inception``: the
    same ``GroupRequest`` type on every call, and ``group_operation``."""
    from .services import group_observation
    return group_observation.GroupRequest, group_observation.group_operation
