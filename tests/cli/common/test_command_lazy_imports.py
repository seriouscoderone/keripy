# -*- encoding: utf-8 -*-
"""
W-20 / P1-upgraded-dispatch criterion 5: the command packages initialise
lazily (no handler module is imported by importing a package), yet every
baseline public export, final collision winner and group parser is
preserved, in both import orders.

BASELINE_EXPORTS and COLLISION_WINNERS were generated from the accepted W-7
tree 4431063194980a8a0fe136ff6df92fdb16417a18 (eager initialisers) by
importing every package in a fresh subprocess and recording each public
attribute as ["module", name] or ["object", defining module, qualname].
COLLISION_WINNERS holds the final attribute for every export whose name is
also a child module, identical at the baseline for parent-first and
child-first import orders.
"""
import importlib
import json
import os
import pathlib
import pkgutil
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[3]

BASELINE_EXPORTS = {'keri.cli.commands': {'CleanDoer': ['object', 'keri.cli.commands.clean', 'CleanDoer'],
                       'ExportDoer': ['object', 'keri.cli.commands.export', 'ExportDoer'],
                       'ImportDoer': ['object', 'keri.cli.commands.import_', 'ImportDoer'],
                       'InceptDoer': ['object', 'keri.cli.commands.incept', 'InceptDoer'],
                       'InceptOptions': ['object', 'keri.cli.commands.incept', 'InceptOptions'],
                       'InitDoer': ['object', 'keri.cli.commands.init', 'InitDoer'],
                       'InteractDoer': ['object', 'keri.cli.commands.interact', 'InteractDoer'],
                       'IntroduceDoer': ['object', 'keri.cli.commands.introduce', 'IntroduceDoer'],
                       'KeverDoer': ['object', 'keri.cli.commands.kevers', 'KeverDoer'],
                       'LaunchDoer': ['object', 'keri.cli.commands.query', 'LaunchDoer'],
                       'RotateDoer': ['object', 'keri.cli.commands.rotate', 'RotateDoer'],
                       'RotateOptions': ['object', 'keri.cli.commands.rotate', 'RotateOptions'],
                       'aid': ['module', 'keri.cli.commands.aid'],
                       'clean': ['module', 'keri.cli.commands.clean'],
                       'decrypt': ['object', 'keri.cli.commands.decrypt', 'decrypt'],
                       'emptyOptions': ['object', 'keri.cli.commands.rotate', 'emptyOptions'],
                       'event': ['object', 'keri.cli.commands.event', 'event'],
                       'export': ['module', 'keri.cli.commands.export'],
                       'ids': ['object', 'keri.cli.commands.list', 'ids'],
                       'import_': ['module', 'keri.cli.commands.import_'],
                       'incept': ['module', 'keri.cli.commands.incept'],
                       'init': ['module', 'keri.cli.commands.init'],
                       'interact': ['module', 'keri.cli.commands.interact'],
                       'introduce': ['module', 'keri.cli.commands.introduce'],
                       'kevers': ['module', 'keri.cli.commands.kevers'],
                       'list': ['module', 'keri.cli.commands.list'],
                       'list_identifiers': ['object', 'keri.cli.commands.list', 'list_identifiers'],
                       'mergeArgsWithFile': ['object', 'keri.cli.commands.rotate', 'mergeArgsWithFile'],
                       'nonce': ['object', 'keri.cli.commands.nonce', 'nonce'],
                       'passcode': ['object', 'keri.cli.commands.salt', 'passcode'],
                       'query': ['object', 'keri.cli.commands.query', 'query'],
                       'rename': ['object', 'keri.cli.commands.rename', 'rename'],
                       'rollback': ['object', 'keri.cli.commands.rollback', 'rollback'],
                       'rotate': ['object', 'keri.cli.commands.rotate', 'rotate'],
                       'saidify': ['object', 'keri.cli.commands.saidify', 'saidify'],
                       'salt': ['module', 'keri.cli.commands.salt'],
                       'sign': ['object', 'keri.cli.commands.sign', 'sign'],
                       'status': ['object', 'keri.cli.commands.status', 'status'],
                       'time': ['object', 'keri.cli.commands.time', 'time'],
                       'verify': ['object', 'keri.cli.commands.verify', 'verify'],
                       'version': ['object', 'keri.cli.commands.version', 'version']},
 'keri.cli.commands.challenge': {'RespondDoer': ['object',
                                                 'keri.cli.commands.challenge.respond',
                                                 'RespondDoer'],
                                 'VerifyDoer': ['object', 'keri.cli.commands.challenge.verify', 'VerifyDoer'],
                                 'generate': ['object', 'keri.cli.commands.challenge.generate', 'generate'],
                                 'generateWords': ['object',
                                                   'keri.cli.commands.challenge.generate',
                                                   'generateWords'],
                                 'respond': ['module', 'keri.cli.commands.challenge.respond'],
                                 'verify': ['module', 'keri.cli.commands.challenge.verify']},
 'keri.cli.commands.contacts': {'ContactAddDoer': ['object',
                                                   'keri.cli.commands.contacts.add',
                                                   'ContactAddDoer'],
                                'ContactQueryDoer': ['object',
                                                     'keri.cli.commands.contacts.query',
                                                     'ContactQueryDoer'],
                                'add': ['module', 'keri.cli.commands.contacts.add'],
                                'delete': ['object', 'keri.cli.commands.contacts.delete', 'delete'],
                                'find': ['object', 'keri.cli.commands.contacts.find', 'find'],
                                'get': ['object', 'keri.cli.commands.contacts.get', 'get'],
                                'list': ['object', 'keri.cli.commands.contacts.list', 'list'],
                                'query': ['module', 'keri.cli.commands.contacts.query'],
                                'rename': ['object', 'keri.cli.commands.contacts.rename', 'rename'],
                                'replace': ['object', 'keri.cli.commands.contacts.replace', 'replace']},
 'keri.cli.commands.delegate': {'ConfirmDoer': ['object',
                                                'keri.cli.commands.delegate.confirm',
                                                'ConfirmDoer'],
                                'RequestDoer': ['object',
                                                'keri.cli.commands.delegate.request',
                                                'RequestDoer'],
                                'confirm': ['module', 'keri.cli.commands.delegate.confirm'],
                                'request': ['module', 'keri.cli.commands.delegate.request']},
 'keri.cli.commands.did': {'generate': ['object', 'keri.cli.commands.did.generate', 'generate']},
 'keri.cli.commands.ends': {'ExportDoer': ['object', 'keri.cli.commands.ends.export', 'ExportDoer'],
                            'RoleDoer': ['object', 'keri.cli.commands.ends.list', 'RoleDoer'],
                            'add': ['module', 'keri.cli.commands.ends.add'],
                            'export': ['module', 'keri.cli.commands.ends.export'],
                            'list': ['module', 'keri.cli.commands.ends.list']},
 'keri.cli.commands.escrow': {'argparse': ['module', 'argparse'],
                              'clear': ['object', 'keri.cli.commands.escrow.clear', 'clear'],
                              'escrows': ['object', 'keri.cli.commands.escrow.list', 'escrows'],
                              'list': ['module', 'keri.cli.commands.escrow.list'],
                              'parser': ['object', 'argparse', None]},
 'keri.cli.commands.exn': {'SendDoer': ['object', 'keri.cli.commands.exn.send', 'SendDoer'],
                           'send': ['module', 'keri.cli.commands.exn.send']},
 'keri.cli.commands.ipex': {'AdmitDoer': ['object', 'keri.cli.commands.ipex.admit', 'AdmitDoer'],
                            'GrantDoer': ['object', 'keri.cli.commands.ipex.grant', 'GrantDoer'],
                            'JoinDoer': ['object', 'keri.cli.commands.ipex.join', 'JoinDoer'],
                            'ListDoer': ['object', 'keri.cli.commands.ipex.list', 'ListDoer'],
                            'SpurnDoer': ['object', 'keri.cli.commands.ipex.spurn', 'SpurnDoer'],
                            'admit': ['module', 'keri.cli.commands.ipex.admit'],
                            'grant': ['module', 'keri.cli.commands.ipex.grant'],
                            'join': ['module', 'keri.cli.commands.ipex.join'],
                            'list': ['module', 'keri.cli.commands.ipex.list'],
                            'spurn': ['module', 'keri.cli.commands.ipex.spurn']},
 'keri.cli.commands.local': {'WatchDoer': ['object', 'keri.cli.commands.local.watch', 'WatchDoer'],
                             'watch': ['object', 'keri.cli.commands.local.watch', 'watch']},
 'keri.cli.commands.location': {'LocationDoer': ['object', 'keri.cli.commands.location.add', 'LocationDoer'],
                                'add': ['module', 'keri.cli.commands.location.add'],
                                'add_loc': ['object', 'keri.cli.commands.location.add', 'add_loc']},
 'keri.cli.commands.mailbox': {'AddDoer': ['object', 'keri.cli.commands.mailbox.add', 'AddDoer'],
                               'ReadDoer': ['object', 'keri.cli.commands.mailbox.debug', 'ReadDoer'],
                               'add': ['object', 'keri.cli.commands.mailbox.add', 'add'],
                               'debug': ['module', 'keri.cli.commands.mailbox.debug'],
                               'list': ['module', 'keri.cli.commands.mailbox.list'],
                               'listMailboxes': ['object', 'keri.cli.commands.mailbox.list', 'listMailboxes'],
                               'update': ['object', 'keri.cli.commands.mailbox.update', 'update']},
 'keri.cli.commands.migrate': {'CleanDoer': ['object', 'keri.cli.commands.migrate.show', 'CleanDoer'],
                               'ListDoer': ['object', 'keri.cli.commands.migrate.list', 'ListDoer'],
                               'MigrateDoer': ['object', 'keri.cli.commands.migrate.run', 'MigrateDoer'],
                               'list': ['module', 'keri.cli.commands.migrate.list'],
                               'run': ['module', 'keri.cli.commands.migrate.run'],
                               'show': ['module', 'keri.cli.commands.migrate.show']},
 'keri.cli.commands.multisig': {'ContinueDoer': ['object',
                                                 'keri.cli.commands.multisig.continue_',
                                                 'ContinueDoer'],
                                'GroupMultisigIncept': ['object',
                                                        'keri.cli.commands.multisig.incept',
                                                        'GroupMultisigIncept'],
                                'GroupMultisigInteract': ['object',
                                                          'keri.cli.commands.multisig.interact',
                                                          'GroupMultisigInteract'],
                                'GroupMultisigRotate': ['object',
                                                        'keri.cli.commands.multisig.rotate',
                                                        'GroupMultisigRotate'],
                                'JoinDoer': ['object', 'keri.cli.commands.multisig.join', 'JoinDoer'],
                                'MultiSigShell': ['object',
                                                  'keri.cli.commands.multisig.shell',
                                                  'MultiSigShell'],
                                'NoticeDoer': ['object', 'keri.cli.commands.multisig.notice', 'NoticeDoer'],
                                'UpdateDoer': ['object', 'keri.cli.commands.multisig.update', 'UpdateDoer'],
                                'continue_': ['module', 'keri.cli.commands.multisig.continue_'],
                                'demo': ['object', 'keri.cli.commands.multisig.demo', 'demo'],
                                'incept': ['module', 'keri.cli.commands.multisig.incept'],
                                'inceptMultisig': ['object',
                                                   'keri.cli.commands.multisig.incept',
                                                   'inceptMultisig'],
                                'interact': ['module', 'keri.cli.commands.multisig.interact'],
                                'interactGroupIdentifier': ['object',
                                                            'keri.cli.commands.multisig.interact',
                                                            'interactGroupIdentifier'],
                                'join': ['object', 'keri.cli.commands.multisig.join', 'join'],
                                'notice': ['module', 'keri.cli.commands.multisig.notice'],
                                'rotate': ['module', 'keri.cli.commands.multisig.rotate'],
                                'rotateGroupIdentifier': ['object',
                                                          'keri.cli.commands.multisig.rotate',
                                                          'rotateGroupIdentifier'],
                                'shell': ['module', 'keri.cli.commands.multisig.shell'],
                                'update': ['object', 'keri.cli.commands.multisig.update', 'update']},
 'keri.cli.commands.notifications': {'MarkDoer': ['object',
                                                  'keri.cli.commands.notifications.mark',
                                                  'MarkDoer'],
                                     'NotesDoer': ['object',
                                                   'keri.cli.commands.notifications.list',
                                                   'NotesDoer'],
                                     'RemoveDoer': ['object',
                                                    'keri.cli.commands.notifications.rem',
                                                    'RemoveDoer'],
                                     'list': ['module', 'keri.cli.commands.notifications.list'],
                                     'mark': ['module', 'keri.cli.commands.notifications.mark'],
                                     'rem': ['module', 'keri.cli.commands.notifications.rem']},
 'keri.cli.commands.oobi': {'OobiDoer': ['object', 'keri.cli.commands.oobi.resolve', 'OobiDoer'],
                            'clean': ['module', 'keri.cli.commands.oobi.clean'],
                            'generate': ['object', 'keri.cli.commands.oobi.generate', 'generate'],
                            'list_oobis': ['object', 'keri.cli.commands.oobi.clean', 'list_oobis'],
                            'oobis': ['object', 'keri.cli.commands.oobi.clean', 'oobis'],
                            'resolve': ['module', 'keri.cli.commands.oobi.resolve']},
 'keri.cli.commands.passcode': {'generate': ['module', 'keri.cli.commands.passcode.generate'],
                                'remove': ['object', 'keri.cli.commands.passcode.remove', 'remove'],
                                'salt': ['object', 'keri.cli.commands.passcode.generate', 'salt'],
                                'set': ['module', 'keri.cli.commands.passcode.set'],
                                'set_passcode': ['object', 'keri.cli.commands.passcode.set', 'set_passcode']},
 'keri.cli.commands.ssh': {'export': ['object', 'keri.cli.commands.ssh.export', 'export']},
 'keri.cli.commands.vc': {'CredentialIssuer': ['object', 'keri.cli.commands.vc.create', 'CredentialIssuer'],
                          'ExportDoer': ['object', 'keri.cli.commands.vc.export', 'ExportDoer'],
                          'ImportDoer': ['object', 'keri.cli.commands.vc.import_', 'ImportDoer'],
                          'ListDoer': ['object', 'keri.cli.commands.vc.list', 'ListDoer'],
                          'RevokeDoer': ['object', 'keri.cli.commands.vc.revoke', 'RevokeDoer'],
                          'create': ['module', 'keri.cli.commands.vc.create'],
                          'export': ['module', 'keri.cli.commands.vc.export'],
                          'export_credentials': ['object',
                                                 'keri.cli.commands.vc.export',
                                                 'export_credentials'],
                          'import_': ['module', 'keri.cli.commands.vc.import_'],
                          'list': ['module', 'keri.cli.commands.vc.list'],
                          'revoke': ['module', 'keri.cli.commands.vc.revoke']},
 'keri.cli.commands.vc.registry': {'RegistryInceptor': ['object',
                                                        'keri.cli.commands.vc.registry.incept',
                                                        'RegistryInceptor'],
                                   'RegistryStatusor': ['object',
                                                        'keri.cli.commands.vc.registry.status',
                                                        'RegistryStatusor'],
                                   'incept': ['module', 'keri.cli.commands.vc.registry.incept'],
                                   'list': ['module', 'keri.cli.commands.vc.registry.list'],
                                   'list_registries': ['object',
                                                       'keri.cli.commands.vc.registry.list',
                                                       'list_registries'],
                                   'registryStatus': ['object',
                                                      'keri.cli.commands.vc.registry.status',
                                                      'registryStatus'],
                                   'status': ['module', 'keri.cli.commands.vc.registry.status']},
 'keri.cli.commands.vc.schema': {'ImportDoer': ['object',
                                                'keri.cli.commands.vc.schema.import_',
                                                'ImportDoer'],
                                 'import_': ['module', 'keri.cli.commands.vc.schema.import_']},
 'keri.cli.commands.watcher': {'AddDoer': ['object', 'keri.cli.commands.watcher.add', 'AddDoer'],
                               'AdjudicationDoer': ['object',
                                                    'keri.cli.commands.watcher.adjudicate',
                                                    'AdjudicationDoer'],
                               'add': ['object', 'keri.cli.commands.watcher.add', 'add'],
                               'adjudicate': ['module', 'keri.cli.commands.watcher.adjudicate'],
                               'list': ['module', 'keri.cli.commands.watcher.list'],
                               'listWatchers': ['object', 'keri.cli.commands.watcher.list', 'listWatchers']},
 'keri.cli.commands.witness': {'AuthDoer': ['object', 'keri.cli.commands.witness.authenticate', 'AuthDoer'],
                               'InitDoer': ['object', 'keri.cli.commands.witness.demo', 'InitDoer'],
                               'SubmitDoer': ['object', 'keri.cli.commands.witness.submit', 'SubmitDoer'],
                               'authenticate': ['module', 'keri.cli.commands.witness.authenticate'],
                               'demo': ['object', 'keri.cli.commands.witness.demo', 'demo'],
                               'launch': ['object', 'keri.cli.commands.witness.start', 'launch'],
                               'list': ['module', 'keri.cli.commands.witness.list'],
                               'listWitnesses': ['object', 'keri.cli.commands.witness.list', 'listWitnesses'],
                               'runWitness': ['object', 'keri.cli.commands.witness.start', 'runWitness'],
                               'start': ['module', 'keri.cli.commands.witness.start'],
                               'submit': ['module', 'keri.cli.commands.witness.submit']}}

COLLISION_WINNERS = {'keri.cli.commands': {'aid': ['module', 'keri.cli.commands.aid'],
                       'clean': ['module', 'keri.cli.commands.clean'],
                       'decrypt': ['object', 'keri.cli.commands.decrypt', 'decrypt'],
                       'event': ['object', 'keri.cli.commands.event', 'event'],
                       'export': ['module', 'keri.cli.commands.export'],
                       'import_': ['module', 'keri.cli.commands.import_'],
                       'incept': ['module', 'keri.cli.commands.incept'],
                       'init': ['module', 'keri.cli.commands.init'],
                       'interact': ['module', 'keri.cli.commands.interact'],
                       'introduce': ['module', 'keri.cli.commands.introduce'],
                       'kevers': ['module', 'keri.cli.commands.kevers'],
                       'list': ['module', 'keri.cli.commands.list'],
                       'nonce': ['object', 'keri.cli.commands.nonce', 'nonce'],
                       'passcode': ['module', 'keri.cli.commands.passcode'],
                       'query': ['object', 'keri.cli.commands.query', 'query'],
                       'rename': ['object', 'keri.cli.commands.rename', 'rename'],
                       'rollback': ['object', 'keri.cli.commands.rollback', 'rollback'],
                       'rotate': ['object', 'keri.cli.commands.rotate', 'rotate'],
                       'saidify': ['object', 'keri.cli.commands.saidify', 'saidify'],
                       'salt': ['module', 'keri.cli.commands.salt'],
                       'sign': ['object', 'keri.cli.commands.sign', 'sign'],
                       'status': ['object', 'keri.cli.commands.status', 'status'],
                       'time': ['object', 'keri.cli.commands.time', 'time'],
                       'verify': ['object', 'keri.cli.commands.verify', 'verify'],
                       'version': ['object', 'keri.cli.commands.version', 'version']},
 'keri.cli.commands.challenge': {'generate': ['object', 'keri.cli.commands.challenge.generate', 'generate'],
                                 'respond': ['module', 'keri.cli.commands.challenge.respond'],
                                 'verify': ['module', 'keri.cli.commands.challenge.verify']},
 'keri.cli.commands.contacts': {'add': ['module', 'keri.cli.commands.contacts.add'],
                                'delete': ['object', 'keri.cli.commands.contacts.delete', 'delete'],
                                'find': ['object', 'keri.cli.commands.contacts.find', 'find'],
                                'get': ['object', 'keri.cli.commands.contacts.get', 'get'],
                                'list': ['object', 'keri.cli.commands.contacts.list', 'list'],
                                'query': ['module', 'keri.cli.commands.contacts.query'],
                                'rename': ['object', 'keri.cli.commands.contacts.rename', 'rename'],
                                'replace': ['object', 'keri.cli.commands.contacts.replace', 'replace']},
 'keri.cli.commands.delegate': {'confirm': ['module', 'keri.cli.commands.delegate.confirm'],
                                'request': ['module', 'keri.cli.commands.delegate.request']},
 'keri.cli.commands.did': {'generate': ['object', 'keri.cli.commands.did.generate', 'generate']},
 'keri.cli.commands.ends': {'add': ['module', 'keri.cli.commands.ends.add'],
                            'export': ['module', 'keri.cli.commands.ends.export'],
                            'list': ['module', 'keri.cli.commands.ends.list']},
 'keri.cli.commands.escrow': {'clear': ['object', 'keri.cli.commands.escrow.clear', 'clear'],
                              'list': ['module', 'keri.cli.commands.escrow.list']},
 'keri.cli.commands.exn': {'send': ['module', 'keri.cli.commands.exn.send']},
 'keri.cli.commands.ipex': {'admit': ['module', 'keri.cli.commands.ipex.admit'],
                            'grant': ['module', 'keri.cli.commands.ipex.grant'],
                            'join': ['module', 'keri.cli.commands.ipex.join'],
                            'list': ['module', 'keri.cli.commands.ipex.list'],
                            'spurn': ['module', 'keri.cli.commands.ipex.spurn']},
 'keri.cli.commands.local': {'watch': ['object', 'keri.cli.commands.local.watch', 'watch']},
 'keri.cli.commands.location': {'add': ['module', 'keri.cli.commands.location.add']},
 'keri.cli.commands.mailbox': {'add': ['object', 'keri.cli.commands.mailbox.add', 'add'],
                               'debug': ['module', 'keri.cli.commands.mailbox.debug'],
                               'list': ['module', 'keri.cli.commands.mailbox.list'],
                               'update': ['object', 'keri.cli.commands.mailbox.update', 'update']},
 'keri.cli.commands.migrate': {'list': ['module', 'keri.cli.commands.migrate.list'],
                               'run': ['module', 'keri.cli.commands.migrate.run'],
                               'show': ['module', 'keri.cli.commands.migrate.show']},
 'keri.cli.commands.multisig': {'continue_': ['module', 'keri.cli.commands.multisig.continue_'],
                                'demo': ['object', 'keri.cli.commands.multisig.demo', 'demo'],
                                'incept': ['module', 'keri.cli.commands.multisig.incept'],
                                'interact': ['module', 'keri.cli.commands.multisig.interact'],
                                'join': ['object', 'keri.cli.commands.multisig.join', 'join'],
                                'notice': ['module', 'keri.cli.commands.multisig.notice'],
                                'rotate': ['module', 'keri.cli.commands.multisig.rotate'],
                                'shell': ['module', 'keri.cli.commands.multisig.shell'],
                                'update': ['object', 'keri.cli.commands.multisig.update', 'update']},
 'keri.cli.commands.notifications': {'list': ['module', 'keri.cli.commands.notifications.list'],
                                     'mark': ['module', 'keri.cli.commands.notifications.mark'],
                                     'rem': ['module', 'keri.cli.commands.notifications.rem']},
 'keri.cli.commands.oobi': {'clean': ['module', 'keri.cli.commands.oobi.clean'],
                            'generate': ['object', 'keri.cli.commands.oobi.generate', 'generate'],
                            'resolve': ['module', 'keri.cli.commands.oobi.resolve']},
 'keri.cli.commands.passcode': {'generate': ['module', 'keri.cli.commands.passcode.generate'],
                                'remove': ['object', 'keri.cli.commands.passcode.remove', 'remove'],
                                'set': ['module', 'keri.cli.commands.passcode.set']},
 'keri.cli.commands.ssh': {'export': ['object', 'keri.cli.commands.ssh.export', 'export']},
 'keri.cli.commands.vc': {'create': ['module', 'keri.cli.commands.vc.create'],
                          'export': ['module', 'keri.cli.commands.vc.export'],
                          'import_': ['module', 'keri.cli.commands.vc.import_'],
                          'list': ['module', 'keri.cli.commands.vc.list'],
                          'revoke': ['module', 'keri.cli.commands.vc.revoke']},
 'keri.cli.commands.vc.registry': {'incept': ['module', 'keri.cli.commands.vc.registry.incept'],
                                   'list': ['module', 'keri.cli.commands.vc.registry.list'],
                                   'status': ['module', 'keri.cli.commands.vc.registry.status']},
 'keri.cli.commands.vc.schema': {'import_': ['module', 'keri.cli.commands.vc.schema.import_']},
 'keri.cli.commands.watcher': {'add': ['object', 'keri.cli.commands.watcher.add', 'add'],
                               'adjudicate': ['module', 'keri.cli.commands.watcher.adjudicate'],
                               'list': ['module', 'keri.cli.commands.watcher.list']},
 'keri.cli.commands.witness': {'authenticate': ['module', 'keri.cli.commands.witness.authenticate'],
                               'demo': ['object', 'keri.cli.commands.witness.demo', 'demo'],
                               'list': ['module', 'keri.cli.commands.witness.list'],
                               'start': ['module', 'keri.cli.commands.witness.start'],
                               'submit': ['module', 'keri.cli.commands.witness.submit']}}


PACKAGES = sorted(BASELINE_EXPORTS)
SUBPROCESS_ENV_KEYS = ("HOME", "PATH", "DYLD_FALLBACK_LIBRARY_PATH")

_KIND = '''
import types
def kind(v):
    if isinstance(v, types.ModuleType):
        return ["module", v.__name__]
    return ["object", getattr(v, "__module__", None), getattr(v, "__qualname__", getattr(v, "__name__", None))]
'''


def _cold(code, *args):
    env = {k: os.environ[k] for k in SUBPROCESS_ENV_KEYS if k in os.environ}
    real_home = env.get("HOME", "")
    env["DYLD_FALLBACK_LIBRARY_PATH"] = ":".join(p for p in (env.get("DYLD_FALLBACK_LIBRARY_PATH", ""), real_home + "/lib",
                                                           "/opt/homebrew/lib", "/usr/local/lib", "/usr/lib") if p)
    env.update({"PYTHONPATH": str(ROOT / "src"), "PYTHONDONTWRITEBYTECODE": "1"})
    r = subprocess.run([sys.executable, "-I", "-c", _KIND + code, *args], capture_output=True, text=True, timeout=180, env=env,
                       stdin=subprocess.DEVNULL)
    assert r.returncode == 0, (args, r.stderr[-800:])
    return json.loads(r.stdout)


# ---------------------------------------------------------------------------
# Section L: laziness
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("pkg", PACKAGES)
def test_l_importing_a_package_initialises_no_child_module(pkg):
    """Importing a command package must not import any leaf module, handler,
    store or scheduler: only the package chain itself appears in sys.modules."""
    code = '''
import importlib, json, sys
pkg = importlib.import_module(sys.argv[1])
chain = {sys.argv[1].rsplit(".", i)[0] for i in range(sys.argv[1].count(".") + 1)}
loaded = sorted(m for m in sys.modules if m.startswith("keri.cli.commands") and m not in chain)
bad = sorted(m for m in sys.modules if m.startswith(("keri.app", "keri.db", "keri.vdr", "hio.base.doing", "lmdb")))
print(json.dumps({"loaded": loaded, "bad": bad}))
'''
    out = _cold(code, pkg)
    assert out["loaded"] == [], out["loaded"]
    assert out["bad"] == [], out["bad"]


def test_l_root_package_keeps_the_group_parser_without_children():
    code = '''
import importlib, json, sys, argparse
esc = importlib.import_module("keri.cli.commands.escrow")
loaded = sorted(m for m in sys.modules if m.startswith("keri.cli.commands.escrow."))
print(json.dumps({"is_parser": isinstance(esc.parser, argparse.ArgumentParser), "desc": esc.parser.description, "loaded": loaded}))
'''
    out = _cold(code)
    assert out == {"is_parser": True, "desc": "A collection of escrow operations", "loaded": []}


# ---------------------------------------------------------------------------
# Section E: every baseline export, with its final winner
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("pkg", PACKAGES)
def test_e_every_baseline_public_export_resolves_to_the_same_object(pkg):
    code = '''
import importlib, json, sys
pkg = importlib.import_module(sys.argv[1])
names = json.loads(sys.argv[2])
print(json.dumps({n: kind(getattr(pkg, n)) for n in names}))
'''
    expected = BASELINE_EXPORTS[pkg]
    out = _cold(code, pkg, json.dumps(sorted(expected)))
    assert out == expected


@pytest.mark.parametrize("pkg", PACKAGES)
def test_e_star_import_and_dir_cover_the_baseline_exports(pkg):
    code = '''
import importlib, json, sys
pkg = importlib.import_module(sys.argv[1])
ns = {}
exec("from " + sys.argv[1] + " import *", ns)
print(json.dumps({"star": sorted(k for k in ns if not k.startswith("_")), "dir": sorted(n for n in dir(pkg) if not n.startswith("_"))}))
'''
    out = _cold(code, pkg)
    expected = sorted(BASELINE_EXPORTS[pkg])
    assert sorted(set(out["star"]) & set(expected)) == expected
    assert sorted(set(out["dir"]) & set(expected)) == expected


# ---------------------------------------------------------------------------
# Section O: collision winners in both import orders (architect #1385)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("order", ["parent-first", "child-first"])
@pytest.mark.parametrize("pkg", sorted(COLLISION_WINNERS))
def test_o_collision_winners_survive_child_imports_in_both_orders(pkg, order):
    code = '''
import importlib, json, sys
pkg_name, order = sys.argv[1], sys.argv[2]
names = json.loads(sys.argv[3])
if order == "parent-first":
    pkg = importlib.import_module(pkg_name)
    for n in names:
        importlib.import_module(pkg_name + "." + n)
else:
    for n in names:
        importlib.import_module(pkg_name + "." + n)
    pkg = importlib.import_module(pkg_name)
print(json.dumps({n: kind(getattr(pkg, n)) for n in names}))
'''
    names = sorted(COLLISION_WINNERS[pkg])
    out = _cold(code, pkg, order, json.dumps(names))
    assert out == COLLISION_WINNERS[pkg]


def test_o_named_winners_are_the_documented_ones():
    """The packet's named cases, stated explicitly."""
    root = COLLISION_WINNERS["keri.cli.commands"]
    assert root["status"] == ["object", "keri.cli.commands.status", "status"]       # status.py after aid.py
    assert root["event"] == ["object", "keri.cli.commands.event", "event"]
    assert root["time"] == ["object", "keri.cli.commands.time", "time"]
    assert BASELINE_EXPORTS["keri.cli.commands"]["emptyOptions"][1] == "keri.cli.commands.rotate"   # rotate after incept
    assert BASELINE_EXPORTS["keri.cli.commands"]["mergeArgsWithFile"][1] == "keri.cli.commands.rotate"
    assert BASELINE_EXPORTS["keri.cli.commands"]["passcode"] == ["object", "keri.cli.commands.salt", "passcode"]
    assert root["passcode"] == ["module", "keri.cli.commands.passcode"]              # the child package wins once imported
    assert BASELINE_EXPORTS["keri.cli.commands.ends"]["RoleDoer"][1] == "keri.cli.commands.ends.list"   # list after add
    assert BASELINE_EXPORTS["keri.cli.commands"]["init"] == ["module", "keri.cli.commands.init"]
    assert BASELINE_EXPORTS["keri.cli.commands.witness"]["start"] == ["module", "keri.cli.commands.witness.start"]
    assert BASELINE_EXPORTS["keri.cli.commands.vc"]["list"] == ["module", "keri.cli.commands.vc.list"]
    assert BASELINE_EXPORTS["keri.cli.commands.vc"]["create"] == ["module", "keri.cli.commands.vc.create"]


# ---------------------------------------------------------------------------
# Section G: the legacy tree still builds its full parser
# ---------------------------------------------------------------------------

def test_g_multicommand_root_parser_lists_every_group_and_leaf():
    code = '''
import json, multicommand
from keri.cli import commands
from keri.cli.common import catalog as cat
root = multicommand.create_parser(commands, prog="kli")
def walk(parser, prefix=()):
    out = []
    for action in parser._actions:
        if action.__class__.__name__ == "_SubParsersAction":
            for name, sub in action.choices.items():
                out.extend(walk(sub, prefix + (name,)))
    if not any(a.__class__.__name__ == "_SubParsersAction" for a in parser._actions):
        out.append(" ".join(prefix))
    return out
leaves = sorted(set(walk(root)))
baseline = sorted(" ".join(d["path"]) for d in cat.catalog() if d["status"] == "legacy")
print(json.dumps({"missing": sorted(set(baseline) - set(leaves))}))
'''
    assert _cold(code) == {"missing": []}
