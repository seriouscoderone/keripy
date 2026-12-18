# -*- encoding: utf-8 -*-
"""
KERI
keri.app.cli.commands.oobi package

"""
from .. import _lazy_package

_lazy_package(globals(), (
    ('clean', 'list_oobis', 'oobis'),
    ('generate', 'generate'),
    ('resolve', 'OobiDoer'),
))
