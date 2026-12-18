# -*- encoding: utf-8 -*-
"""
KERI
keri.app.cli.commands.challenge Package

"""
from .. import _lazy_package

_lazy_package(globals(), (
    ('generate', 'generate', 'generateWords'),
    ('respond', 'RespondDoer'),
    ('verify', 'VerifyDoer'),
))
