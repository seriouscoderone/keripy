# -*- encoding: utf-8 -*-
"""
KERI
keri.app.cli.commands.vc package

"""
from .. import _lazy_package

_lazy_package(globals(), (
    ('create', 'CredentialIssuer'),
    ('export', 'export_credentials', 'ExportDoer'),
    ('import_', 'ImportDoer'),
    ('list', 'ListDoer'),
    ('revoke', 'RevokeDoer'),
))
