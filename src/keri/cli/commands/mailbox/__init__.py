# -*- encoding: utf-8 -*-
"""
KERI
keri.app.cli.commands.mailbox Package

"""
from .. import _lazy_package

_lazy_package(globals(), (
    ('add', 'AddDoer', 'add'),
    ('debug', 'ReadDoer'),
    ('list', 'listMailboxes'),
    ('update', 'update'),
))
