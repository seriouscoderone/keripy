# -*- encoding: utf-8 -*-
"""
KERI
keri.app.cli.commands.multisig Package

"""
from .. import _lazy_package

_lazy_package(globals(), (
    ('continue_', 'ContinueDoer'),
    ('demo', 'demo'),
    ('incept', 'inceptMultisig', 'GroupMultisigIncept'),
    ('interact', 'interactGroupIdentifier', 'GroupMultisigInteract'),
    ('join', 'join', 'JoinDoer'),
    ('notice', 'NoticeDoer'),
    ('rotate', 'rotateGroupIdentifier', 'GroupMultisigRotate'),
    ('shell', 'MultiSigShell'),
    ('update', 'update', 'UpdateDoer'),
))
