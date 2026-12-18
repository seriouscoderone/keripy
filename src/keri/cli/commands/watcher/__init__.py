# -*- encoding: utf-8 -*-
"""
KERI
keri.app.cli.commands.watcher Package

"""
from .. import _lazy_package

_lazy_package(globals(), (
    ('add', 'add', 'AddDoer'),
    ('adjudicate', 'AdjudicationDoer'),
    ('list', 'listWatchers'),
))
