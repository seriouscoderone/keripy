# -*- encoding: utf-8 -*-
"""
KERI
keri.app.cli.commands Package
"""

import importlib as _importlib
import sys as _sys
import types as _types


class _LazyPackage(_types.ModuleType):
    """Module type for an inert command package (W-20 / P1-upgraded-dispatch).

    ``_lazy_exports`` maps every public name the eager initialiser used to
    bind to ``(submodule, attribute | None)``. A name is resolved on first
    access by importing only that submodule. When the import machinery
    installs a child module on this package under a name whose baseline
    winner is an object *from that same child* (``status``, ``event``,
    ``rotate``...), the object replaces the module exactly as the eager
    ``from .child import name`` line did, in either import order. A child
    whose baseline winner comes from another module (``passcode`` from
    ``salt``) keeps the machinery's module, as the eager tree did.
    """

    def __getattr__(self, name):
        spec = self.__dict__["_lazy_exports"].get(name)
        if spec is None:
            raise AttributeError(f"module {self.__name__!r} has no attribute {name!r}")
        submodule, attribute = spec
        module = _importlib.import_module(f"{self.__name__}.{submodule}")
        value = module if attribute is None else getattr(module, attribute)
        super().__setattr__(name, value)
        return value

    def __setattr__(self, name, value):
        spec = self.__dict__.get("_lazy_exports", {}).get(name)
        if (spec is not None and spec[0] == name and spec[1] is not None and isinstance(value, _types.ModuleType)
                and value.__name__ == f"{self.__name__}.{name}"):
            value = getattr(value, spec[1])
        super().__setattr__(name, value)

    def __dir__(self):
        return sorted(set(super().__dir__()) | set(self.__dict__["_lazy_exports"]))


def _lazy_package(namespace, lines):
    """Install lazy exports into a package from its baseline import lines,
    ``(submodule, name, ...)`` in the eager initialiser's order: the first
    import of a submodule installs the module attribute, each named import
    rebinds that name, later lines win."""
    exports, loaded = {}, set()
    for submodule, *names in lines:
        if submodule not in loaded:
            loaded.add(submodule)
            exports[submodule] = (submodule, None)
        for name in names:
            exports[name] = (submodule, name)
    module = _sys.modules[namespace["__name__"]]
    namespace["_lazy_exports"] = exports
    namespace["__all__"] = sorted(set(exports) | {k for k in namespace if not k.startswith("_")})
    module.__class__ = _LazyPackage

_lazy_package(globals(), (
    ('aid', 'status'),
    ('clean', 'CleanDoer'),
    ('decrypt', 'decrypt'),
    ('event', 'event'),
    ('export', 'ExportDoer'),
    ('import_', 'ImportDoer'),
    ('incept', 'InceptOptions', 'emptyOptions', 'mergeArgsWithFile', 'InceptDoer'),
    ('init', 'InitDoer'),
    ('interact', 'InteractDoer'),
    ('introduce', 'IntroduceDoer'),
    ('kevers', 'KeverDoer'),
    ('list', 'list_identifiers', 'ids'),
    ('nonce', 'nonce'),
    ('query', 'query', 'LaunchDoer'),
    ('rename', 'rename'),
    ('rollback', 'rollback'),
    ('rotate', 'RotateOptions', 'rotate', 'emptyOptions', 'mergeArgsWithFile', 'RotateDoer'),
    ('saidify', 'saidify'),
    ('salt', 'passcode'),
    ('sign', 'sign'),
    ('status', 'status'),
    ('time', 'time'),
    ('verify', 'verify'),
    ('version', 'version'),
))
