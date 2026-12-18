# -*- encoding: utf-8 -*-
"""
KERI
keri.app.cli.commands.ipex Package

"""
from .. import _lazy_package

_lazy_package(globals(), (
    ('admit', 'AdmitDoer'),
    ('grant', 'GrantDoer'),
    ('join', 'JoinDoer'),
    ('list', 'ListDoer'),
    ('spurn', 'SpurnDoer'),
))
