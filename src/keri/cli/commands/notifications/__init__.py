# -*- encoding: utf-8 -*-
"""
KERI
keri.app.cli.commands.notifications package

"""
from .. import _lazy_package

_lazy_package(globals(), (
    ('list', 'NotesDoer'),
    ('mark', 'MarkDoer'),
    ('rem', 'RemoveDoer'),
))
