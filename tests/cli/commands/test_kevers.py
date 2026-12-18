# -*- encoding: utf-8 -*-
"""
tests.cli.commands.test_kevers module

W-23 (P2-T1-reads; architect W-25/A8): ``kli kevers`` stays legacy. Its
query/poll path opens a writable Habery and MailboxDirector (network and
cache writes), which the readonly read service does not cover, so it gets
no upgraded sidecar and no local-only substitute. Machine requests fail with
usage/2 before its module is imported; the human route is unchanged.
"""
import json
import os
import subprocess
import sys

from keri.cli.common import catalog


def _env():
    env = dict(os.environ, DYLD_FALLBACK_LIBRARY_PATH="/opt/homebrew/lib", NO_COLOR="1")
    for key in ("KLI_OUTPUT", "KLI_KEYSTORE_NAME", "KLI_KEYSTORE_BASE", "KLI_KEYSTORE_PASSCODE"):
        env.pop(key, None)
    return env


def test_kevers_remains_a_legacy_leaf():
    d = catalog.describe(("kevers",))
    assert d["status"] == "legacy" and not catalog.is_upgraded(("kevers",))
    import keri.cli.commands as pkg
    sidecar = os.path.join(os.path.dirname(pkg.__file__), "kevers.spec.json")
    assert not os.path.exists(sidecar)


def test_machine_request_fails_2_before_import(tmp_path):
    code = ("import sys; from keri.cli import kli;"
            "rc = kli.main(['kevers', '--name', 'x', '--prefix', 'E', '--output', 'json']);"
            "print('RC', rc, 'keri.cli.commands.kevers' in sys.modules, file=sys.stderr)")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=tmp_path, env=_env(),
                       stdin=subprocess.DEVNULL, timeout=60)
    rec = json.loads(r.stdout.strip())
    assert rec["error"]["code"] == "UNSUPPORTED_CAPABILITY" and rec["meta"]["exit_code"] == 2
    assert "RC 2 False" in r.stderr


def test_human_help_route_is_unchanged(tmp_path):
    r = subprocess.run([sys.executable, "-m", "keri.cli.kli", "kevers", "--help"], capture_output=True, text=True,
                       cwd=tmp_path, env=_env(), stdin=subprocess.DEVNULL, timeout=60)
    assert r.returncode == 0 and "--prefix" in r.stdout and "--poll" in r.stdout
