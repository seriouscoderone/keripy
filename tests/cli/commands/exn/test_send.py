import os

import pytest

from hio.base import doing

from keri.app import openHby, runController
from keri.cli.commands.exn import send as send_cmd
from keri.app import forwarding


@pytest.fixture
def isolated_store_roots(tmp_path, monkeypatch):
    """W-71, the W-68 pattern (INC-2026-12-21-HOME-DB-MAIN): point every default (temp=False)
    store root of a test that requests this fixture at the test's own
    tmp_path, so that test creates, changes or deletes nothing under the real
    ~/.keri or /usr/local/var/keri. LMDBer is the base of Baser, Keeper and Reger;
    Configer covers the config store. The primary head is writable, so stores
    resolve there; the alternate head is a separate empty directory."""
    from keri.app.configing import Configer
    from keri.db.dbing import LMDBer as _LMDBer
    head = str(tmp_path / "w68-head")
    alt = str(tmp_path / "w68-alt")
    for klas in (_LMDBer, Configer):
        monkeypatch.setattr(klas, "HeadDirPath", head)
        monkeypatch.setattr(klas, "AltHeadDirPath", alt)
    return head, alt


def _under(path, root):
    """True when path is root or lies inside it, after resolving symlinks."""
    path, root = os.path.realpath(path), os.path.realpath(root)
    return path == root or path.startswith(root + os.sep)


def patch_poster(monkeypatch):
    calls = []
    cues = []

    class PosterStub(doing.DoDoer):
        def __init__(self, **kwargs):
            self.cues = cues
            super().__init__(doers=[])

        def send(self, *, src, dest, topic, serder, attachment):
            calls.append(
                {
                    "src": src,
                    "dest": dest,
                    "topic": topic,
                    "serder": serder,
                    "attachment": bytes(attachment),
                }
            )
            cues.append({"dest": dest, "topic": topic, "said": serder.said})

    monkeypatch.setattr(send_cmd, "Poster", PosterStub)
    return calls, cues


def test_exn_send_with_json_obj(monkeypatch, capsys, isolated_store_roots):
    calls, cues = patch_poster(monkeypatch)

    name = f"test-exn-send-{os.urandom(4).hex()}"

    with openHby(name=name, temp=False) as hby:
        # W-71: the non-temp stores live under this test's isolated roots
        assert _under(hby.db.path, isolated_store_roots[0])
        assert _under(hby.ks.path, isolated_store_roots[0])
        assert _under(hby.cf.path, isolated_store_roots[0])
        alice = hby.makeHab(name="alice")
        bob = hby.makeHab(name="bob")
        alice_pre = alice.pre
        bob_pre = bob.pre

    args = send_cmd.parser.parse_args(
        [
            "--name",
            name,
            "--sender",
            "alice",
            "--recipient",
            bob_pre,
            "--route",
            "/challenge/response",
            "--data",
            '{"words":["red","blue"]}',
        ]
    )
    assert args.handler is not None

    doers = args.handler(args)
    assert len(doers) == 1

    runController(doers=doers)

    assert len(calls) == 1
    call = calls[0]
    assert call["src"] == alice_pre
    assert call["dest"] == bob_pre
    assert call["topic"] == "challenge"
    assert call["serder"].ked["r"] == "/challenge/response"
    assert call["serder"].ked["a"] == {"words": ["red", "blue"]}

    assert len(cues) == 1
    assert cues[0]["said"] == call["serder"].said

    out = capsys.readouterr().out
    assert "Sent EXN message" in out


def test_exn_send_with_data_items(monkeypatch, capsys, isolated_store_roots):
    calls, cues = patch_poster(monkeypatch)

    name = f"test-exn-send-{os.urandom(4).hex()}"

    with openHby(name=name, temp=False) as hby:
        # W-71: the non-temp stores live under this test's isolated roots
        assert _under(hby.db.path, isolated_store_roots[0])
        assert _under(hby.ks.path, isolated_store_roots[0])
        assert _under(hby.cf.path, isolated_store_roots[0])
        alice = hby.makeHab(name="alice")
        bob = hby.makeHab(name="bob")
        alice_pre = alice.pre
        bob_pre = bob.pre

    args = send_cmd.parser.parse_args(
        [
            "--name",
            name,
            "--sender",
            "alice",
            "--recipient",
            bob_pre,
            "--route",
            "/challenge/response",
            "--data",
            'words=["red","blue"]',
            "--data",
            "number=42",
        ]
    )
    assert args.handler is not None

    doers = args.handler(args)
    assert len(doers) == 1

    runController(doers=doers)

    assert len(calls) == 1
    call = calls[0]
    assert call["src"] == alice_pre
    assert call["dest"] == bob_pre
    assert call["topic"] == "challenge"
    assert call["serder"].ked["r"] == "/challenge/response"
    assert call["serder"].ked["a"] == {"words": ["red", "blue"], "number": 42}

    assert len(cues) == 1
    assert cues[0]["said"] == call["serder"].said

    out = capsys.readouterr().out
    assert "Sent EXN message" in out


def test_exn_send_invalid_sender(monkeypatch, isolated_store_roots):
    patch_poster(monkeypatch)

    name = f"test-exn-send-{os.urandom(4).hex()}"

    with openHby(name=name, temp=False) as hby:
        # W-71: the non-temp stores live under this test's isolated roots
        assert _under(hby.db.path, isolated_store_roots[0])
        assert _under(hby.ks.path, isolated_store_roots[0])
        assert _under(hby.cf.path, isolated_store_roots[0])
        bob = hby.makeHab(name="bob")
        bob_pre = bob.pre

    args = send_cmd.parser.parse_args(
        [
            "--name",
            name,
            "--sender",
            "alice",  # Alice does not exist
            "--recipient",
            bob_pre,
            "--route",
            "/challenge/response",
            "--data",
            'words=["red","blue"]',
        ]
    )
    assert args.handler is not None

    doers = args.handler(args)
    assert len(doers) == 1

    with pytest.raises(ValueError, match="invalid sender alias"):
        runController(doers=doers)


def test_exn_send_invalid_recipient(monkeypatch, capsys, isolated_store_roots):
    patch_poster(monkeypatch)

    name = f"test-exn-send-{os.urandom(4).hex()}"

    with openHby(name=name, temp=False) as hby:
        # W-71: the non-temp stores live under this test's isolated roots
        assert _under(hby.db.path, isolated_store_roots[0])
        assert _under(hby.ks.path, isolated_store_roots[0])
        assert _under(hby.cf.path, isolated_store_roots[0])
        hby.makeHab(name="alice")

    args = send_cmd.parser.parse_args(
        [
            "--name",
            name,
            "--sender",
            "alice",
            "--recipient",
            "invalid_recipient",  # Invalid recipient
            "--route",
            "/challenge/response",
            "--data",
            'words=["red","blue"]',
        ]
    )
    assert args.handler is not None

    doers = args.handler(args)
    assert len(doers) == 1

    with pytest.raises(ValueError, match="no contact found with alias"):
        runController(doers=doers)
