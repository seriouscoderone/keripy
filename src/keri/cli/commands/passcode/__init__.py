# -*- encoding: utf-8 -*-
"""
KERI
keri.app.cli.commands.passcode package

"""
from .. import _lazy_package

_lazy_package(globals(), (
    ('generate', 'salt'),
    ('remove', 'remove'),
    ('set', 'set_passcode'),
))
