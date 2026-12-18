# -*- encoding: utf-8 -*-
"""
KERI
keri.app.cli.commands.delegate Package

"""
from .. import _lazy_package

_lazy_package(globals(), (
    ('confirm', 'ConfirmDoer'),
    ('request', 'RequestDoer'),
))
