# -*- encoding: utf-8 -*-
"""
KERI
keri.cli.commands.node.client package

Client-side offline custody (kli node client provision), P8-P section E (W-128). The package initialises
nothing. The entrypoint's custody branch imports a leaf module only to
execute it, and discovery reads the adjacent ``*.spec.json`` descriptors
without importing this package.
"""
