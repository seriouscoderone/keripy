# -*- encoding: utf-8 -*-
"""
KERI
keri.app.cli.commands.escrow Package

"""
from .. import _lazy_package
import argparse
parser = argparse.ArgumentParser(description="A collection of escrow operations")

_lazy_package(globals(), (
    ('clear', 'clear'),
    ('list', 'escrows'),
))
