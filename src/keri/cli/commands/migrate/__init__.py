# -*- encoding: utf-8 -*-
"""
KERI
keri.app.cli.commands.migrate Package

"""
from .. import _lazy_package

_lazy_package(globals(), (
    ('list', 'ListDoer'),
    ('run', 'MigrateDoer'),
    ('show', 'CleanDoer'),
))
