# -*- encoding: utf-8 -*-
"""
KERI
keri.cli.commands.node.registrar package

Offline registrar maintenance (kli node registrar revise), P8-CHO section B (W-133). The package initialises
nothing. The entrypoint's custody branch imports a leaf module only to
execute it, and discovery reads the adjacent ``*.spec.json`` descriptors
without importing this package.
"""
