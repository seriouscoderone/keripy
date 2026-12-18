# -*- encoding: utf-8 -*-
"""
KERI
keri.app.cli.commands.witness Package

"""
from .. import _lazy_package

_lazy_package(globals(), (
    ('authenticate', 'AuthDoer'),
    ('demo', 'demo', 'InitDoer'),
    ('list', 'listWitnesses'),
    ('start', 'launch', 'runWitness'),
    ('submit', 'SubmitDoer'),
))
