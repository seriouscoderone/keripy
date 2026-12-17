# -*- encoding: utf-8 -*-
"""
KERI
keri.cli package

The public ``keri.cli.main`` callable is resolved lazily (PEP 562) so that
importing metadata-only paths such as ``keri.cli.common.catalog`` or
``keri.cli.services.types`` never imports command handlers, stores or the
HIO scheduler (ADR-002 §2).
"""

__all__ = ("main",)


def __getattr__(name):
    if name == "main":
        from .kli import main
        return main
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
