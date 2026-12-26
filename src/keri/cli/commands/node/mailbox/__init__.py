# -*- encoding: utf-8 -*-
"""
KERI
keri.cli.commands.node.mailbox package

Offline mailbox maintenance (kli node mailbox revise and deny), P8-P section E (W-128). The package initialises
nothing. The entrypoint's custody branch imports a leaf module only to
execute it, and discovery reads the adjacent ``*.spec.json`` descriptors
without importing this package.
"""
