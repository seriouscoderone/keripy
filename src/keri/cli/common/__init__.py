# -*- encoding: utf-8 -*-
"""
KERI
keri.cli.common Package

The historical re-exports (``from keri.cli.common import Parsery`` ...)
are resolved lazily (PEP 562) so that metadata-only paths such as
``keri.cli.common.catalog`` never import store, Habery or display code
(ADR-002 §2). Command modules keep working unchanged.
"""

_EXPORTS = {
    "loadConfig": "config",
    "parseData": "config",
    "checkRequiredArgs": "config",
    "loadFileOptions": "config",
    "printIdentifier": "displaying",
    "printExternal": "displaying",
    "setupHby": "existing",
    "existingHby": "existing",
    "existingHab": "existing",
    "aliasInput": "existing",
    "Parsery": "parsing",
    "parseDataItems": "parsing",
    "parseVersion": "parsing",
    "addRotationArgs": "rotating",
    "Colors": "terming",
    "Symbols": "terming",
}

__all__ = tuple(_EXPORTS)


def __getattr__(name):
    try:
        modname = _EXPORTS[name]
    except KeyError:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from None
    from importlib import import_module
    value = getattr(import_module(f"{__name__}.{modname}"), name)
    globals()[name] = value
    return value


def __dir__():
    return sorted(set(globals()) | set(_EXPORTS))
