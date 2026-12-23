# -*- encoding: utf-8 -*-
"""
KERI
keri.cli.commands.node package

Continuous node services (ADR-011). The package initialises nothing: the
entrypoint's node branch imports a leaf module only to execute it, and
discovery reads the adjacent ``*.spec.json`` descriptors without importing
this package.
"""
