# -*- encoding: utf-8 -*-
"""
KERI
keri.app.cli.commands.vc.registry package

"""
from ... import _lazy_package

_lazy_package(globals(), (
    ('incept', 'RegistryInceptor'),
    ('list', 'list_registries'),
    ('status', 'registryStatus', 'RegistryStatusor'),
))
