# -*- encoding: utf-8 -*-
"""
KERI
keri.app.cli.commands.contacts Package

"""
from .. import _lazy_package

_lazy_package(globals(), (
    ('add', 'ContactAddDoer'),
    ('delete', 'delete'),
    ('find', 'find'),
    ('get', 'get'),
    ('list', 'list'),
    ('query', 'ContactQueryDoer'),
    ('rename', 'rename'),
    ('replace', 'replace'),
))
