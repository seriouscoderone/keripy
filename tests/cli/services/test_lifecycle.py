# -*- encoding: utf-8 -*-
"""
W-24 / P2-T1-mutations: direct-service tests for keri.cli.services.lifecycle.

Every store, lock root and output destination lives under pytest's tmp_path
(the ``scratch`` fixture patches every head before first construction).
Generated secrets are test-local values read back from the published file;
they are never printed or logged.
"""
import os
import stat

import pytest

from keri.cli.services import lifecycle, runtime
from keri.cli.services.types import RunPolicy
from tests.cli.services.test_identifiers_read import scratch, thaw   # noqa: F401  (fixture)


def execute(operation):
    return runtime.execute(operation, policy=RunPolicy(timeout_s=30.0))


def published(outcome):
    assert outcome.failure is None, outcome.failure
    return thaw(outcome.value)


def refused(outcome, code, kind, *, local="unchanged"):
    assert outcome.value is None
    assert outcome.failure.code == code and outcome.failure.kind == kind, outcome.failure
    assert outcome.observation.local == local
    return outcome


def gen(kind, destination, scratch):
    return lifecycle.generate_operation(lifecycle.GenerateRequest(kind=kind, destination=str(destination)),
                                        lock_root=scratch.lock_root)


# ---------------------------------------------------------------------------
# Secret generation (ADR-003 §4, H-3 #211, architect #1596)
# ---------------------------------------------------------------------------

def test_generate_request_validation():
    for bad in ("", "dir/", "a\nb", "a\x00b", "a\x7fb", None, 3):
        with pytest.raises((ValueError, TypeError)):
            lifecycle.GenerateRequest(kind="salt", destination=bad)
    with pytest.raises(ValueError):
        lifecycle.GenerateRequest(kind="seed", destination="x")
    with pytest.raises(TypeError):
        lifecycle.generate_operation(object(), lock_root="/x")


def test_failure_kinds_mirror_the_publisher(tmp_path):
    """The mapped codes keep the publisher's own kind (architect #1596): never relabelled."""
    from keri.cli.services import secrets
    observed = {}
    for path in (str(tmp_path / "missing" / "f"), ""):
        try:
            secrets.publish_secret_file(path, "x")
        except secrets.SecretSourceError as error:
            observed[error.code] = error.kind
    os.chmod(tmp_path, 0o777)
    try:
        secrets.publish_secret_file(str(tmp_path / "f"), "x")
    except secrets.SecretSourceError as error:
        observed[error.code] = error.kind
    os.chmod(tmp_path, 0o700)
    (tmp_path / "exists").write_text("")
    try:
        secrets.publish_secret_file(str(tmp_path / "exists"), "x")
    except secrets.SecretSourceError as error:
        observed[error.code] = error.kind
    assert observed == {code: lifecycle.FAILURE_KINDS[code] for code in observed}
    assert set(observed) == {"DESTINATION_DIR_NOT_FOUND", "DESTINATION_INVALID", "DESTINATION_DIR_UNSAFE",
                             "DESTINATION_EXISTS"}


@pytest.mark.parametrize("kind", ["salt", "passcode"])
def test_generate_publishes_0600_and_returns_metadata_only(scratch, tmp_path, kind):
    dest = tmp_path / "out" / "secret"
    dest.parent.mkdir(mode=0o700)
    outcome = execute(gen(kind, dest, scratch))
    value = published(outcome)
    assert value == {"kind": kind, "path": str(dest), "mode": "0600", "written": True}
    assert stat.S_IMODE(os.stat(dest).st_mode) == 0o600
    secret = dest.read_text()
    assert secret.endswith("\n") and secret.count("\n") == 1
    secret = secret[:-1]
    assert secret not in repr(outcome)
    assert outcome.observation.local == "changed" and outcome.observation.cleanup == "complete"
    assert os.listdir(dest.parent) == ["secret"]                 # no staging file left


def test_generator_algorithms_are_the_legacy_ones(scratch, tmp_path):
    from keri.core import Salter
    from keri.core.coring import MtrDex
    execute(gen("salt", tmp_path / "s", scratch))
    salt = (tmp_path / "s").read_text().strip()
    assert Salter(qb64=salt).code == MtrDex.Salt_128 and len(salt) == 24
    execute(gen("passcode", tmp_path / "p", scratch))
    code = (tmp_path / "p").read_text().strip()
    assert len(code) == lifecycle.PASSCODE_SIZE and set(code) <= set(lifecycle.PASSCODE_CHARS)
    assert lifecycle.PASSCODE_CHARS == ("abcdefghijklmnopqrstuvwxyz" "ABCDEFGHIJKLMNOPQRSTUVWXYZ" "123456789")


def test_existing_destination_is_never_clobbered(scratch, tmp_path):
    dest = tmp_path / "taken"
    dest.write_text("keep\n")
    refused(execute(gen("salt", dest, scratch)), "DESTINATION_EXISTS", "invalid_state")
    assert dest.read_text() == "keep\n"
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "nowhere")
    refused(execute(gen("salt", link, scratch)), "DESTINATION_EXISTS", "invalid_state")
    assert not (tmp_path / "nowhere").exists()
    assert sorted(n for n in os.listdir(tmp_path) if n not in ("primary", "alt")) == ["link", "taken"]


def test_unsafe_or_missing_directory(scratch, tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    os.chmod(shared, 0o777)
    refused(execute(gen("salt", shared / "f", scratch)), "DESTINATION_DIR_UNSAFE", "authentication")
    assert os.listdir(shared) == []
    refused(execute(gen("salt", tmp_path / "absent" / "f", scratch)), "DESTINATION_DIR_NOT_FOUND",
            "missing_resource")
    assert not (tmp_path / "absent").exists()


@pytest.mark.parametrize("step", ["unlink", "fsync"])
def test_post_link_cleanup_failure_is_internal_and_keeps_the_file(scratch, tmp_path, monkeypatch, step):
    """Once linked the file stays published; incomplete cleanup is internal/1
    with local changed and cleanup failed, never warnings-only success."""
    from keri.cli.services import secrets
    real_unlink, real_fsync = os.unlink, os.fsync
    dest = tmp_path / "secret"

    def unlink(path, *a, dir_fd=None, **kw):
        if step == "unlink" and str(path).startswith(".secret."):
            raise OSError("injected")
        return real_unlink(path, *a, dir_fd=dir_fd, **kw) if dir_fd is not None else real_unlink(path, *a, **kw)

    def fsync(fd):
        if step == "fsync" and stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError("injected")
        return real_fsync(fd)

    monkeypatch.setattr(secrets.os, "unlink", unlink)
    monkeypatch.setattr(secrets.os, "fsync", fsync)
    outcome = execute(gen("passcode", dest, scratch))
    refused(outcome, "PUBLICATION_INCOMPLETE", "internal", local="changed")
    assert outcome.observation.cleanup == "failed"
    assert thaw(outcome.failure.public_details)["written"] is True
    assert dest.exists() and stat.S_IMODE(os.stat(dest).st_mode) == 0o600
    assert dest.read_text().strip() not in repr(outcome)


def test_failure_before_link_removes_staging_and_reports_cleanup(scratch, tmp_path, monkeypatch):
    from keri.cli.services import secrets
    monkeypatch.setattr(secrets.os, "link", lambda *a, **kw: (_ for _ in ()).throw(OSError("injected")))
    outcome = execute(gen("salt", tmp_path / "secret", scratch))
    refused(outcome, "PUBLICATION_FAILED", "internal")
    assert outcome.observation.cleanup == "complete"
    assert not (tmp_path / "secret").exists()
    assert [n for n in os.listdir(tmp_path) if n.startswith(".secret.")] == []


def test_output_claim_is_exclusive_and_canonical(scratch, tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(real)
    a = lifecycle.output_claim(str(real / "f"))
    b = lifecycle.output_claim(str(alias / "f"))
    assert a.mode.value == "write" and a.kind == "out"
    assert a.identity == b.identity and a.path == b.path
    assert lifecycle.output_claim(str(real / "g")).identity != a.identity
    op = gen("salt", real / "f", scratch)
    assert [c.identity for c in op.access.claims] == [a.identity]
    assert op.access.lock_root == scratch.lock_root


def test_a_held_destination_lease_makes_generation_busy_before_the_rng(scratch, tmp_path, monkeypatch):
    from keri.cli.services.locking import Lease
    dest = tmp_path / "secret"
    claim = lifecycle.output_claim(str(dest))
    lease = Lease(scratch.lock_root, (claim,))
    lease.acquire(deadline=None, once=True)
    try:
        monkeypatch.setattr(lifecycle, "generate_secret",
                            lambda kind: (_ for _ in ()).throw(AssertionError("RNG reached under contention")))
        outcome = runtime.execute(gen("salt", dest, scratch), policy=RunPolicy(timeout_s=5.0, lock_timeout_s=0.0))
        assert outcome is None or outcome.failure is not None
    finally:
        lease.release()
    assert not dest.exists()


def test_service_import_adds_no_cli_app_or_crypto_modules():
    """Importing the service adds nothing beyond its shared service siblings
    (locking/types already load hio/lmdb deps): no common/commands, no app
    module and no store is opened (delta measured as in W-23)."""
    import subprocess
    import sys
    code = ("import sys; import keri.cli.services.locking, keri.cli.services.types; before=set(sys.modules); "
            "import keri.cli.services.lifecycle; "
            "print(sorted(m for m in set(sys.modules)-before if m!='keri.cli.services.lifecycle'))")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout.strip()
    assert out == "[]"
    code = ("import sys; import keri.cli.services.lifecycle; "
            "print(sorted(m for m in sys.modules if m.startswith(('keri.cli.common','keri.cli.commands'))))")
    assert subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                          check=True).stdout.strip() == "[]"


# ---------------------------------------------------------------------------
# oobi generate (advisor W-24/Q1 A-Q2, F-25: HTTPS wins when both exist)
# ---------------------------------------------------------------------------

from keri.cli.services import identifiers as ids                       # noqa: E402
from tests.cli.services.test_identifiers_read import PASSCODE, SALT, ok, failed   # noqa: E402,F401


def nontrans(seed):
    from keri.core import Salter
    return Salter(raw=seed.encode().ljust(16, b"0")[:16]).signer(transferable=False).verfer.qb64


def build_endpoints(name, *, bran=None, wit_locs=None, ctrl_locs=None, mailboxes=()):
    """A persistent store under scratch with 'w' (two witnesses, toad 1) and
    'm' (no witnesses). ``wit_locs``/``ctrl_locs``: {eid-or-'ctrl': [(scheme, url)]};
    ``mailboxes``: [(eid, allowed, enabled, [(scheme, url)])] in insertion order."""
    from keri.app import habbing
    from keri.recording import EndpointRecord, LocationRecord
    w1, w2 = nontrans("wit-one"), nontrans("wit-two")
    hby = habbing.Habery(name=name, temp=False, bran=bran, salt=SALT, free=True)
    try:
        w = hby.makeHab(name="w", transferable=True, wits=[w1, w2], toad=1)
        m = hby.makeHab(name="m", transferable=True)
        locs = dict(wit_locs or {})
        if ctrl_locs:
            locs[w.pre] = ctrl_locs
        for eid, allowed, enabled, rows in mailboxes:
            hby.db.ends.put(keys=(w.pre, "mailbox", eid), val=EndpointRecord(allowed=allowed, enabled=enabled))
            locs.setdefault(eid, rows)
        for eid, rows in locs.items():
            eid = {"w1": w1, "w2": w2}.get(eid, eid)
            for scheme, url in rows:
                hby.db.locs.put(keys=(eid, scheme), val=LocationRecord(url=url))
        return {"w": w.pre, "m": m.pre, "w1": w1, "w2": w2}
    finally:
        hby.close()


def oobis(name, alias, role, credential=None, scratch=None):
    req = lifecycle.OobiGenerateRequest(keystore=ids.KeystoreSelector(name=name), alias=alias, role=role)
    return execute(lifecycle.oobi_generate_operation(req, credential=credential, lock_root=scratch.lock_root))


def test_oobi_generate_request_validation():
    sel = ids.KeystoreSelector(name="t")
    for kw in ({"role": "watcher"}, {"role": "witness", "alias": ""}):
        with pytest.raises(ValueError):
            lifecycle.OobiGenerateRequest(keystore=sel, **kw)
    with pytest.raises(TypeError):
        lifecycle.OobiGenerateRequest(keystore="t", role="witness")


def test_witness_oobis_prefer_https_when_both_rows_exist(scratch):
    pres = build_endpoints("e", wit_locs={"w1": [("http", "http://w1:5642/"), ("https", "https://w1:5643")],
                                          "w2": [("http", "http://w2:5644")]})
    before = scratch.snapshot("e")
    value = ok(oobis("e", "w", "witness", scratch=scratch))
    assert value["oobis"] == [{"eid": pres["w1"], "url": f"https://w1:5643/oobi/{pres['w']}/witness"},
                              {"eid": pres["w2"], "url": f"http://w2:5644/oobi/{pres['w']}/witness"}]
    assert value["complete"] is True and value["prefix"] == pres["w"] and value["alias"] == "w"
    assert scratch.snapshot("e") == before


def test_https_only_and_unknown_http_prefixed_scheme(scratch):
    pres = build_endpoints("e", wit_locs={"w1": [("https", "https://w1")], "w2": [("httpsx", "x://w2")]})
    failed(oobis("e", "w", "witness", scratch=scratch), "ENDPOINT_INVALID", "invalid_state")
    pres = build_endpoints("f", wit_locs={"w1": [("https", "https://w1")], "w2": [("http", "http://w2")]})
    urls = [o["url"] for o in ok(oobis("f", "w", "witness", scratch=scratch))["oobis"]]
    assert urls == [f"https://w1/oobi/{pres['w']}/witness", f"http://w2/oobi/{pres['w']}/witness"]


def test_witness_failures(scratch):
    build_endpoints("e", wit_locs={"w1": [("http", "http://w1")]})
    failed(oobis("e", "w", "witness", scratch=scratch), "ENDPOINT_NOT_FOUND", "missing_resource")
    failed(oobis("e", "m", "witness", scratch=scratch), "NO_WITNESSES", "missing_resource")
    failed(oobis("e", None, "witness", scratch=scratch), "ALIAS_REQUIRED", "needs_input")
    failed(oobis("e", "zz", "witness", scratch=scratch), "ALIAS_NOT_FOUND", "missing_resource")


def test_controller_oobi_and_missing_endpoint(scratch):
    pres = build_endpoints("e", ctrl_locs=[("http", "http://c"), ("https", "https://c/")])
    value = ok(oobis("e", "w", "controller", scratch=scratch))
    assert value["oobis"] == [{"eid": pres["w"], "url": f"https://c/oobi/{pres['w']}/controller"}]
    value = ok(oobis("e", "m", "controller", scratch=scratch))
    assert value["oobis"] == [] and value["complete"] is False and value["missing_endpoint"] == pres["m"]


def test_mailbox_oobis_skip_disabled_and_stop_at_the_first_missing_endpoint(scratch):
    eids = sorted(nontrans(f"mbx-{i}") for i in range(5))
    a, disabled, unallowed, nourl, after = eids
    pres = build_endpoints("e", mailboxes=[(a, True, None, [("http", "http://a")]),
                                           (disabled, True, False, [("http", "http://d")]),
                                           (unallowed, False, None, [("http", "http://u")]),
                                           (nourl, True, True, []),
                                           (after, True, None, [("http", "http://z")])])
    value = ok(oobis("e", "w", "mailbox", scratch=scratch))
    assert value["oobis"] == [{"eid": a, "url": f"http://a/oobi/{pres['w']}/mailbox/{a}"}]
    assert value["complete"] is False and value["missing_endpoint"] == nourl


def test_oobi_generate_on_an_encrypted_store_admits_like_w23(scratch):
    build_endpoints("e", bran=PASSCODE, ctrl_locs=[("http", "http://c")])
    failed(oobis("e", "w", "controller", scratch=scratch), "INPUT_REQUIRED", "needs_input")
    failed(oobis("e", "w", "controller", credential=ids.Credential("X" + PASSCODE[1:]), scratch=scratch),
           "KEYSTORE_AUTH_FAILED", "authentication")
    assert ok(oobis("e", "w", "controller", credential=ids.Credential(PASSCODE), scratch=scratch))["oobis"]


def test_fetch_urls_matches_the_library_hab(scratch):
    """The readonly fetch is the library's own expression on the same rows."""
    from keri.app import habbing
    build_endpoints("e", ctrl_locs=[("http", "http://c"), ("https", "https://c"), ("httpsx", "x://c")])
    hby = habbing.Habery(name="e", temp=False, salt=SALT, free=True)
    try:
        hab = hby.habByName("w")
        for scheme in ("http", "https", ""):
            assert dict(lifecycle.fetch_urls(hby.db, hab.pre, scheme)) == dict(hab.fetchUrls(hab.pre, scheme))
    finally:
        hby.close()


# ---------------------------------------------------------------------------
# sign (advisor W-24/Q1 B-Q1: readonly Keeper + decrypter, byte-identical)
# ---------------------------------------------------------------------------

from tests.cli.services.test_identifiers_read import build, FAKE_GROUP   # noqa: E402

PAYLOAD = "payload \u00e9 under test\n".encode("utf-8")


def build_signers(name, *, bran=None):
    """'a1' salty, 'r1' randy, both rotated once (a multi-key state is not
    needed: the index loop is exercised by the parity check)."""
    from keri.app import habbing
    from keri.app.keeping import Algos
    hby = habbing.Habery(name=name, temp=False, bran=bran, salt=SALT, free=True)
    try:
        a = hby.makeHab(name="a1", transferable=True)
        r = hby.makeHab(name="r1", transferable=True, algo=Algos.randy)
        a.rotate()
        return {"a1": a.pre, "r1": r.pre}
    finally:
        hby.close()


def legacy_signatures(name, alias, payload, bran=None):
    """The legacy path, run after the readonly assertions (it opens writably)."""
    from keri.app import habbing
    hby = habbing.Habery(name=name, temp=False, bran=bran, free=True)
    try:
        hab = hby.habByName(alias)
        return [s.qb64 for s in hab.sign(ser=payload, verfers=hab.kever.verfers, indexed=True)]
    finally:
        hby.close()


def signed(name, alias, payload=PAYLOAD, credential=None, scratch=None):
    req = lifecycle.SignRequest(keystore=ids.KeystoreSelector(name=name), alias=alias, payload=payload)
    return execute(lifecycle.sign_operation(req, credential=credential, lock_root=scratch.lock_root))


@pytest.mark.parametrize("bran", [None, PASSCODE])
@pytest.mark.parametrize("alias", ["a1", "r1"])
def test_sign_is_byte_identical_to_legacy_and_writes_nothing(scratch, bran, alias):
    pres = build_signers("s", bran=bran)
    before = scratch.snapshot("s")
    cred = ids.Credential(bran) if bran else None
    outcome = signed("s", alias, credential=cred, scratch=scratch)
    value = ok(outcome)
    assert scratch.snapshot("s") == before
    assert value["prefix"] == pres[alias] and value["alias"] == alias
    assert PAYLOAD.decode() not in repr(outcome) and (bran is None or bran not in repr(outcome))
    assert value["signatures"] == legacy_signatures("s", alias, PAYLOAD, bran=bran)


def test_signatures_verify_against_the_current_keys(scratch):
    from keri.core import Siger
    from keri.app import habbing
    pres = build_signers("s")
    sigs = ok(signed("s", "a1", scratch=scratch))["signatures"]
    hby = habbing.Habery(name="s", temp=False, free=True)
    try:
        verfers = hby.kevers[pres["a1"]].verfers
        for qb64 in sigs:
            siger = Siger(qb64=qb64)
            assert verfers[siger.index].verify(siger.raw, PAYLOAD)
        assert hby.kevers[pres["a1"]].sn == 1                    # no KEL event was added by signing
    finally:
        hby.close()


def test_sign_refuses_group_records_and_missing_keys(scratch):
    from keri.app import keeping
    build("g", aliases=("a1",), group=True)
    failed(signed("g", "grp", scratch=scratch), "SIGNING_UNSUPPORTED", "invalid_input")
    pres = build_signers("s")
    from keri.app import habbing
    hby = habbing.Habery(name="s", temp=False, free=True)
    try:
        pub = hby.kevers[pres["r1"]].verfers[0].qb64
    finally:
        hby.close()
    ks = keeping.Keeper(name="s", temp=False, reopen=True)
    try:
        ks.pris.rem(pub)
    finally:
        ks.close()
    outcome = signed("s", "r1", scratch=scratch)
    failed(outcome, "SIGNING_KEY_MISSING", "invalid_state")
    assert ok(signed("s", "a1", scratch=scratch))["signatures"]


def test_sign_request_redacts_its_payload():
    req = lifecycle.SignRequest(keystore=ids.KeystoreSelector(name="t"), alias="a", payload=b"secret-ish text")
    assert "secret-ish" not in repr(req) and "15 bytes" in repr(req)
    with pytest.raises(ValueError):
        lifecycle.SignRequest(keystore=ids.KeystoreSelector(name="t"), alias="a",
                              payload=b"x" * (lifecycle.MAX_PAYLOAD_BYTES + 1))
    with pytest.raises(TypeError):
        lifecycle.SignRequest(keystore=ids.KeystoreSelector(name="t"), alias="a", payload="text")


# ---------------------------------------------------------------------------
# verify (advisor W-24/Q1 A-Q1: current keys, each signature on its own)
# ---------------------------------------------------------------------------

def verified(name, prefix, signatures, payload=PAYLOAD, credential=None, scratch=None):
    req = lifecycle.VerifyRequest(keystore=ids.KeystoreSelector(name=name), prefix=prefix, payload=payload,
                                  signatures=tuple(signatures))
    return execute(lifecycle.verify_operation(req, credential=credential, lock_root=scratch.lock_root))


def test_verify_accepts_current_key_signatures_and_writes_nothing(scratch):
    pres = build_signers("s")
    sigs = legacy_signatures("s", "a1", PAYLOAD)
    before = scratch.snapshot("s")
    value = ok(verified("s", pres["a1"], sigs, scratch=scratch))
    assert value["signatures"] == [{"index": 0, "valid": True}] and value["scope"] == "current-keys"
    assert value["sn"] == 1
    assert scratch.snapshot("s") == before


def test_verify_refuses_a_pre_rotation_signature(scratch):
    from keri.app import habbing
    pres = build_signers("s")
    old = legacy_signatures("s", "r1", PAYLOAD)
    hby = habbing.Habery(name="s", temp=False, free=True)
    try:
        hby.habByName("r1").rotate()
    finally:
        hby.close()
    failed(verified("s", pres["r1"], old, scratch=scratch), "SIGNATURE_INVALID", "verification")
    assert ok(verified("s", pres["r1"], legacy_signatures("s", "r1", PAYLOAD), scratch=scratch))


def test_verify_failures(scratch):
    from keri.core import Siger
    from keri.core.indexing import IdrDex
    pres = build_signers("s")
    good = legacy_signatures("s", "a1", PAYLOAD)[0]
    failed(verified("s", pres["a1"], [good], payload=b"other", scratch=scratch), "SIGNATURE_INVALID",
           "verification")
    failed(verified("s", pres["a1"], ["not-a-signature"], scratch=scratch), "SIGNATURE_MALFORMED",
           "invalid_input")
    raw = Siger(qb64=good).raw
    high = Siger(raw=raw, code=IdrDex.Ed25519_Sig, index=5).qb64
    failed(verified("s", pres["a1"], [high], scratch=scratch), "SIGNATURE_INDEX_INVALID", "invalid_input")
    failed(verified("s", "E" + "Z" * 43, [good], scratch=scratch), "PREFIX_NOT_FOUND", "missing_resource")


def test_verify_parses_every_signature_before_opening(scratch, monkeypatch):
    build_signers("s")
    monkeypatch.setattr(ids, "open_readonly_keystore",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("opened")))
    failed(verified("s", "E" + "A" * 43, ["bad"], scratch=scratch), "SIGNATURE_MALFORMED", "invalid_input")


def test_verify_request_validation_and_redaction():
    sel = ids.KeystoreSelector(name="t")
    req = lifecycle.VerifyRequest(keystore=sel, prefix="E", payload=b"private words", signatures=("a",))
    assert "private" not in repr(req)
    for kw in ({"signatures": ()}, {"signatures": ["a"]}, {"signatures": ("",)}, {"prefix": ""}):
        args = {"keystore": sel, "prefix": "E", "payload": b"x", "signatures": ("a",), **kw}
        with pytest.raises(ValueError):
            lifecycle.VerifyRequest(**args)


# ---------------------------------------------------------------------------
# oobi clean: the pending OOBI resolution queue (db.oobis), not a KERI
# event-validation escrow (advisor #1686, architect #1688)
# ---------------------------------------------------------------------------

from keri.app import habbing          # noqa: E402
from keri.db import basing            # noqa: E402

Q1, Q2 = "http://127.0.0.1:5642/oobi/EA/controller", "http://127.0.0.1:5643/oobi/EB/witness"


def build_queue(name, urls=(Q1, Q2), *, bran=None):
    from keri.recording import OobiRecord
    hby = habbing.Habery(name=name, temp=False, bran=bran, salt=SALT, free=True)
    try:
        hby.makeHab(name="a1", transferable=True)
        for i, url in enumerate(urls):
            hby.db.oobis.put(keys=(url,), val=OobiRecord(date="2026-12-18T00:00:0%d+00:00" % i, state="queued"))
    finally:
        hby.close()


def logical(name):
    """Every named LMDB database's key/value set in the Baser (advisor #1677:
    data.mdb bytes move with the txnid on any writable open)."""
    import lmdb
    from keri.cli.services.storage import resolve_store_path
    env = lmdb.open(resolve_store_path(basing.Baser, name=name).path, readonly=True, lock=False, max_dbs=1000)
    try:
        with env.begin() as txn:
            main = sorted(txn.cursor())
        out, plain = {}, []
        for dbname, value in main:
            sub = None
            for flags in ({}, {"dupsort": True}):          # keripy's dupsort (Dup/IoDup) databases
                try:
                    sub = env.open_db(dbname, create=False, **flags)
                    break
                except lmdb.IncompatibleError:
                    continue
            if sub is None:                                # a plain main-database value (__version__)
                plain.append((dbname, value))
                continue
            with env.begin(db=sub) as txn:                 # (a named db's main record is LMDB metadata)
                out[dbname] = sorted(txn.cursor())
        out[b""] = plain
        return out
    finally:
        env.close()


def ks_snapshot(scratch, name):
    return {k: v for k, v in scratch.snapshot(name).items() if os.sep + "ks" + os.sep in k}


def cleaned(name, url=Q1, *, approval="plan", token=None, credential=None, scratch=None):
    req = lifecycle.OobiCleanRequest(keystore=ids.KeystoreSelector(name=name), oobi=url, approval=approval,
                                     token=token)
    return execute(lifecycle.oobi_clean_operation(req, credential=credential, lock_root=scratch.lock_root))


def test_oobi_inventory_lists_the_queue_readonly(scratch):
    build_queue("q")
    before = scratch.snapshot("q")
    req = lifecycle.OobiInventoryRequest(keystore=ids.KeystoreSelector(name="q"))
    value = ok(execute(lifecycle.oobi_inventory_operation(req, lock_root=scratch.lock_root)))
    assert sorted(value["oobis"]) == sorted([Q1, Q2])
    assert scratch.snapshot("q") == before


def test_oobi_clean_plan_is_readonly_and_escrow_category(scratch):
    from keri.cli.services import planning
    build_queue("q")
    before = scratch.snapshot("q")
    plan = ok(cleaned("q", scratch=scratch))
    assert scratch.snapshot("q") == before
    assert plan["operation"] == "oobi.clean" and plan["parameters"] == {"oobi": Q1}
    assert plan["planned_effects"] == ["read", "local-write"]
    (anchor,) = plan["anchors"]
    assert anchor["store"] == "escrow" and anchor["exists"] is True
    assert anchor["aid"] is None and anchor["sn"] is None and anchor["said"] is None
    assert plan == ok(cleaned("q", scratch=scratch))                      # deterministic
    assert planning.confirmation_token(plan).startswith("v1.")


def test_oobi_clean_yes_removes_exactly_one_queue_row(scratch):
    build_queue("q")
    before, ks_before = logical("q"), ks_snapshot(scratch, "q")
    assert ok(cleaned("q", approval="yes", scratch=scratch)) == {"oobi": Q1, "deleted": True}
    after = logical("q")
    assert len(before) > 100
    assert {k: v for k, v in after.items() if k != b"oobis."} == {k: v for k, v in before.items() if k != b"oobis."}
    assert [k for k, _ in before[b"oobis."]] == sorted([Q1.encode(), Q2.encode()])
    assert [k for k, _ in after[b"oobis."]] == [Q2.encode()]
    assert ks_snapshot(scratch, "q") == ks_before                          # the Keeper is never written


def test_oobi_clean_token_matches_fresh_plan_or_is_stale(scratch):
    from keri.cli.services import planning
    from keri.recording import OobiRecord
    build_queue("q")
    token = planning.confirmation_token(ok(cleaned("q", scratch=scratch)))
    before = scratch.snapshot("q")
    failed(cleaned("q", approval="token", token="v1." + "0" * 64, scratch=scratch), "STALE_CONFIRMATION",
           "invalid_state")
    hby = habbing.Habery(name="q", temp=False, free=True)
    try:
        hby.db.oobis.pin(keys=(Q1,), val=OobiRecord(date="2026-12-18T01:00:00+00:00", state="queued"))
    finally:
        hby.close()
    before = scratch.snapshot("q")
    outcome = cleaned("q", approval="token", token=token, scratch=scratch)
    failed(outcome, "STALE_CONFIRMATION", "invalid_state")
    assert outcome.observation.local == "unchanged" and scratch.snapshot("q") == before
    token = planning.confirmation_token(ok(cleaned("q", scratch=scratch)))
    assert ok(cleaned("q", approval="token", token=token, scratch=scratch))["deleted"] is True
    failed(cleaned("q", approval="token", token=token, scratch=scratch), "STALE_CONFIRMATION", "invalid_state")


def test_oobi_clean_absent_row_and_other_refusals_change_nothing(scratch):
    build_queue("q")
    before = scratch.snapshot("q")
    failed(cleaned("q", "http://absent/oobi", approval="yes", scratch=scratch), "OOBI_NOT_FOUND", "missing_resource")
    failed(cleaned("q", "http://absent/oobi", scratch=scratch), "OOBI_NOT_FOUND", "missing_resource")
    failed(cleaned("ghost", approval="yes", scratch=scratch), "KEYSTORE_NOT_FOUND", "missing_resource")
    assert scratch.snapshot("q") == before


def test_oobi_clean_refuses_an_orphan_store_before_any_writable_open(scratch):
    """advisor #1677: the readonly admission is the predicate; a writable
    reopen would delete the orphan habitat."""
    build_queue("q")
    hby = habbing.Habery(name="q", temp=False, free=True)
    try:
        pre = hby.habByName("a1").pre
        hby.db.states.rem(keys=pre)
    finally:
        hby.close()
    before = scratch.snapshot("q")
    outcome = cleaned("q", approval="yes", scratch=scratch)
    assert outcome.failure is not None and outcome.failure.code in ("KEYSTORE_UNREADABLE", "STATE_INVALID")
    assert outcome.observation.local == "unchanged" and scratch.snapshot("q") == before


def test_oobi_clean_encrypted_store_needs_the_passcode(scratch):
    build_queue("e", bran=PASSCODE)
    failed(cleaned("e", approval="yes", scratch=scratch), "INPUT_REQUIRED", "needs_input")
    assert ok(cleaned("e", approval="yes", credential=ids.Credential(PASSCODE), scratch=scratch))["deleted"]


def test_oobi_clean_readonly_close_failure_aborts_before_writable_setup(scratch, monkeypatch):
    from keri.cli.services import storage
    build_queue("q")
    real_close = storage.ReadSession.close
    real_reopen = basing.Baser.reopen
    reopened = []

    def recording_reopen(self, *args, **kwa):
        reopened.append(bool(kwa.get("readonly", False)))
        return real_reopen(self, *args, **kwa)

    monkeypatch.setattr(basing.Baser, "reopen", recording_reopen)

    def failing_close(self):
        real_close(self)
        raise storage.CloseFailed([])

    monkeypatch.setattr(storage.ReadSession, "close", failing_close)
    outcome = cleaned("q", approval="yes", scratch=scratch)
    failed(outcome, "READONLY_CLOSE_FAILED", "internal")
    assert outcome.observation.local == "unchanged" and outcome.observation.cleanup == "failed"
    assert reopened and all(reopened)                                     # no writable open happened


def test_oobi_clean_rem_false_is_not_pending_and_local_unknown(scratch, monkeypatch):
    from keri.db import koming
    build_queue("q")
    monkeypatch.setattr(koming.Komer, "rem", lambda self, keys: False)
    outcome = cleaned("q", approval="yes", scratch=scratch)
    assert outcome.failure.code == "OOBI_NOT_PENDING" and outcome.failure.kind == "invalid_state"
    assert outcome.observation.local == "unknown"                         # after the writable open


def test_oobi_clean_request_validation():
    sel = ids.KeystoreSelector(name="t")
    for kw in ({"oobi": ""}, {"oobi": "http://a>b"}, {"oobi": "http://a\n"}, {"approval": "maybe"},
               {"approval": "token"}, {"approval": "yes", "token": "v1.x"}, {"approval": "token", "token": ""}):
        with pytest.raises(ValueError):
            lifecycle.OobiCleanRequest(**{"keystore": sel, "oobi": Q1, **kw})


# ---------------------------------------------------------------------------
# W-29: explicit pre-effect Configer selection, frozen read and view (W-34)
# ---------------------------------------------------------------------------

import copy
import json
import pickle


class Owner:
    """A minimal scope stand-in: owns resources, closes them in reverse."""

    def __init__(self):
        self.owned = []

    def own(self, resource, closer="close"):
        self.owned.append((resource, closer))
        return resource

    def close(self):
        while self.owned:
            resource, closer = self.owned.pop()
            getattr(resource, closer)()


@pytest.fixture
def cfheads(scratch, monkeypatch):
    """Configer primary/alternate heads beneath scratch (the scratch fixture
    already patches Configer); returns (primary_root, alt_root)."""
    from keri.app.configing import Configer
    return Configer.HeadDirPath, Configer.AltHeadDirPath


def cfpath(root, tail, base, fname):
    return os.path.join(root, *tail.split("/"), *((base,) if base else ()), fname)


def readonly_dir(path, monkeypatch=None):
    os.makedirs(path, exist_ok=True)
    os.chmod(path, 0o500)


def test_config_selection_f2_default_and_f1_existing(cfheads):
    primary_root, alt_root = cfheads
    sel = lifecycle.select_config(name="ks", base="b")
    assert sel.branch == "F2" and sel.presence == "absent"
    assert sel.logical_path == cfpath(primary_root, "keri/cf", "b", "ks.json")
    assert not os.path.exists(sel.logical_path)                       # nothing created
    os.makedirs(os.path.dirname(sel.logical_path))
    with open(sel.logical_path, "w") as f:
        f.write("{}")
    sel = lifecycle.select_config(name="ks", base="b")
    assert (sel.branch, sel.presence) == ("F1", "present")
    # an existing alternate never overrides a creatable primary (F2)
    alt = cfpath(alt_root, ".keri/cf", "", "other.json")
    os.makedirs(os.path.dirname(alt))
    with open(alt, "w") as f:
        f.write("{}")
    assert lifecycle.select_config(name="other").branch == "F2"


def test_config_selection_f3_f4_when_primary_not_creatable(cfheads):
    primary_root, alt_root = cfheads
    readonly_dir(primary_root)
    try:
        sel = lifecycle.select_config(name="ks")
        assert (sel.branch, sel.presence) == ("F4", "absent")
        assert sel.logical_path == cfpath(alt_root, ".keri/cf", "", "ks.json")
        os.makedirs(os.path.dirname(sel.logical_path))
        with open(sel.logical_path, "w") as f:
            f.write("")
        sel = lifecycle.select_config(name="ks")
        assert (sel.branch, sel.presence) == ("F3", "present")
        os.chmod(sel.logical_path, 0o400)                              # inaccessible alternate: refused
        with pytest.raises(lifecycle.ConfigRefused) as e:
            lifecycle.select_config(name="ks")
        assert e.value.code == "CONFIG_UNSUPPORTED"
        os.chmod(sel.logical_path, 0o600)
    finally:
        os.chmod(primary_root, 0o700)


def test_config_selection_refuses_f5_f6_and_dangling_links(cfheads):
    primary_root, alt_root = cfheads
    path = cfpath(primary_root, "keri/cf", "", "ks.json")
    os.makedirs(os.path.dirname(path))
    with open(path, "w") as f:
        f.write("{}")
    os.chmod(path, 0o400)
    with pytest.raises(lifecycle.ConfigRefused) as e:
        lifecycle.select_config(name="ks")
    assert e.value.code == "CONFIG_UNSUPPORTED"
    os.chmod(path, 0o600)
    os.remove(path)
    os.symlink(os.path.join(primary_root, "nowhere.json"), path)
    with pytest.raises(lifecycle.ConfigRefused):
        lifecycle.select_config(name="ks")
    os.remove(path)
    os.makedirs(path)                                                 # a directory is not a config file
    with pytest.raises(lifecycle.ConfigRefused):
        lifecycle.select_config(name="ks")


def test_config_selection_custom_head_empty_head_and_extension(cfheads, tmp_path, monkeypatch):
    primary_root, alt_root = cfheads
    custom = str(tmp_path / "custom")
    sel = lifecycle.select_config(name="ks", base="", head=custom)
    assert sel.logical_path == cfpath(custom, "keri/cf", "", "ks.json") and sel.branch == "F2"
    work = tmp_path / "cwd"
    work.mkdir()
    monkeypatch.chdir(work)
    sel = lifecycle.select_config(name="ks", head="")                 # empty head: CWD-relative, never the default
    assert sel.logical_path == os.path.abspath(os.path.join("keri", "cf", "ks.json"))
    assert lifecycle.select_config(name="ks.mgpk", head=custom).logical_path.endswith("ks.mgpk")
    assert lifecycle.config_filename("a.b") == "a.b" and lifecycle.config_filename("ab") == "ab.json"
    # a custom head that cannot be created falls to the class alternate (W-34: even for custom heads)
    readonly_dir(custom)
    try:
        sel = lifecycle.select_config(name="ks", head=os.path.join(custom, "deeper"))
        assert sel.branch == "F4" and sel.logical_path == cfpath(alt_root, ".keri/cf", "", "ks.json")
    finally:
        os.chmod(custom, 0o700)


def write_cf(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


@pytest.mark.parametrize("fname,raw,interp,expected", [
    ("a.json", b"", "empty", {}),
    ("a.weird", b"", "empty", {}),
    ("a.json", b"# comment\n{dt: '2021-01-01T00:00:00.000000+00:00'}", "hjson",
     {"dt": "2021-01-01T00:00:00.000000+00:00"}),
])
def test_config_snapshot_decodes_like_configer(cfheads, fname, raw, interp, expected):
    primary_root, _ = cfheads
    write_cf(cfpath(primary_root, "keri/cf", "", fname), raw)
    snap = lifecycle.snapshot_config(lifecycle.select_config(name=fname))
    assert snap.interpretation == interp and dict(snap.decoded()) == expected
    assert snap.raw == raw


def test_config_snapshot_msgpack_cbor_and_refusals(cfheads):
    import cbor2
    import msgpack
    primary_root, _ = cfheads
    write_cf(cfpath(primary_root, "keri/cf", "", "m.mgpk"), msgpack.dumps({"k": 1}))
    write_cf(cfpath(primary_root, "keri/cf", "", "c.cbor"), cbor2.dumps({"k": 2}))
    assert lifecycle.snapshot_config(lifecycle.select_config(name="m.mgpk")).decoded() == {"k": 1}
    assert lifecycle.snapshot_config(lifecycle.select_config(name="c.cbor")).decoded() == {"k": 2}
    cases = {"u.txt": (b"{}", "CONFIG_UNSUPPORTED"), "bad.json": (b"{", "CONFIG_INVALID"),
             "list.json": (b"[1, 2]", "CONFIG_INVALID"),
             "dt.json": (b'{"dt": "not a date"}', "CONFIG_INVALID"),
             "urls.json": (b'{"dt": "2021-01-01T00:00:00.000000+00:00", "iurls": "tcp://x"}', "CONFIG_INVALID"),
             "sec.json": (b'{"nested": {"Passcode": "secret-value"}}', "CONFIG_SECRET_FORBIDDEN")}
    for fname, (raw, code) in cases.items():
        write_cf(cfpath(primary_root, "keri/cf", "", fname), raw)
        with pytest.raises(lifecycle.ConfigRefused) as e:
            lifecycle.snapshot_config(lifecycle.select_config(name=fname))
        assert e.value.code == code, fname
        assert "secret-value" not in repr(e.value) and "not a date" not in repr(e.value)


def test_config_effects_global_urls_and_named_section(cfheads):
    dt = "2021-01-01T00:00:00.000000+00:00"
    assert lifecycle.config_effects({}) == (False, False)
    assert lifecycle.config_effects({"dt": dt, "iurls": [], "durls": [], "wurls": []}) == (False, False)
    assert lifecycle.config_effects({"iurls": ["tcp://x"]}) == (False, False)        # undated: not reached
    assert lifecycle.config_effects({"dt": dt, "wurls": ["http://x"]}) == (True, False)
    assert lifecycle.config_effects({"me": {"dt": dt}}, alias="me") == (False, True)  # no curls still replies
    assert lifecycle.config_effects({"me": {"curls": ["http://x"]}}, alias="me") == (False, False)
    assert lifecycle.config_effects({"other": {"dt": dt}}, alias="me") == (False, False)
    with pytest.raises(lifecycle.ConfigRefused):
        lifecycle.config_effects({"me": "dt"}, alias="me")
    with pytest.raises(lifecycle.ConfigRefused):
        lifecycle.config_effects({"me": {"dt": "x"}}, alias="me")


def test_config_snapshot_is_private_and_the_view_is_a_frozen_copy(cfheads):
    primary_root, _ = cfheads
    write_cf(cfpath(primary_root, "keri/cf", "", "p.json"), b'{"private": "sentinel-value", "n": [1]}')
    snap = lifecycle.snapshot_config(lifecycle.select_config(name="p"))
    assert "sentinel-value" not in repr(snap)
    for attack in (lambda: pickle.dumps(snap), lambda: copy.copy(snap), lambda: copy.deepcopy(snap)):
        with pytest.raises(TypeError):
            attack()
    with pytest.raises(AttributeError):
        snap.selection = None
    proj = snap.projection()
    assert proj == {"logical_path": snap.selection.logical_path, "physical_path": snap.selection.physical_path,
                    "branch": "F1", "presence": "present", "interpretation": "hjson",
                    "global_urls_effect": False, "named_endpoint_effect": False}
    assert "sentinel-value" not in json.dumps(proj)
    view = lifecycle.FrozenConfigView(snap)
    got = view.get()
    got["n"].append(2)
    assert view.get()["n"] == [1]                                      # defensive copy every time
    assert view and view.opened is True and view.temp is False and view.close(clear=True) is True
    assert "sentinel-value" not in repr(view)
    with pytest.raises(TypeError):
        pickle.dumps(view)
    rebuilt = lifecycle.snapshot_from_carrier(snap.carrier())
    assert rebuilt.decoded() == snap.decoded() and rebuilt.raw == snap.raw


def test_config_symlink_logical_extension_and_physical_claim(cfheads, tmp_path):
    primary_root, _ = cfheads
    target = tmp_path / "elsewhere" / "target.txt"
    target.parent.mkdir()
    target.write_bytes(b"{a: 1}")
    logical = cfpath(primary_root, "keri/cf", "", "s.json")
    os.makedirs(os.path.dirname(logical))
    os.symlink(target, logical)
    sel = lifecycle.select_config(name="s")
    assert sel.logical_path == logical and sel.physical_path == os.path.realpath(target)
    snap = lifecycle.snapshot_config(sel)
    assert snap.interpretation == "hjson" and snap.decoded() == {"a": 1}   # the logical .json spelling decides


def test_config_revalidation_detects_content_and_identity_drift(cfheads):
    primary_root, _ = cfheads
    path = cfpath(primary_root, "keri/cf", "", "d.json")
    write_cf(path, b"{a: 1}")
    snap = lifecycle.snapshot_config(lifecycle.select_config(name="d"))
    assert lifecycle.revalidate_config(snap).raw == snap.raw
    write_cf(path, b"{a: 2}")
    with pytest.raises(lifecycle.ConfigRefused) as e:
        lifecycle.revalidate_config(snap)
    assert e.value.code == "STALE_CONFIRMATION"
    os.remove(path)
    write_cf(path, b"{a: 1}")                                          # same bytes, replaced file
    with pytest.raises(lifecycle.ConfigRefused):
        lifecycle.revalidate_config(snap)
    absent = lifecycle.snapshot_config(lifecycle.select_config(name="fresh"))
    write_cf(absent.selection.logical_path, b"")
    with pytest.raises(lifecycle.ConfigRefused):
        lifecycle.revalidate_config(absent)


def test_open_config_resource_existing_is_preset_reuse_without_chmod(cfheads):
    primary_root, _ = cfheads
    path = cfpath(primary_root, "keri/cf", "", "e.json")
    write_cf(path, b"{a: 1}")
    os.chmod(path, 0o644)
    snap = lifecycle.snapshot_config(lifecycle.select_config(name="e"))
    owner = Owner()
    cf = lifecycle.open_config_resource(owner, snap, name="e")
    assert cf.opened and cf.path == path
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o644                # no remake chmod
    owner.close()
    assert not cf.opened


def test_open_config_resource_creates_exactly_the_selected_target(cfheads):
    from keri.app.configing import Configer
    primary_root, alt_root = cfheads
    snap = lifecycle.snapshot_config(lifecycle.select_config(name="n"))
    owner = Owner()
    cf = lifecycle.open_config_resource(owner, snap, name="n")
    assert cf.path == snap.selection.logical_path and os.path.getsize(cf.path) == 0
    assert stat.S_IMODE(os.stat(cf.path).st_mode) == stat.S_IMODE(Configer.Perm)
    assert not os.path.exists(cfpath(alt_root, ".keri/cf", "", "n.json"))
    owner.close()
    # the target appearing after the snapshot is stale (EEXIST), never consumed
    snap = lifecycle.snapshot_config(lifecycle.select_config(name="race"))
    write_cf(snap.selection.physical_path, b"{a: 1}")
    owner = Owner()
    with pytest.raises(lifecycle.ConfigRefused) as e:
        lifecycle.open_config_resource(owner, snap, name="race")
    assert e.value.code == "STALE_CONFIRMATION"
    owner.close()


def test_open_config_resource_f4_never_touches_the_primary(cfheads, monkeypatch):
    primary_root, alt_root = cfheads
    readonly_dir(primary_root)
    try:
        snap = lifecycle.snapshot_config(lifecycle.select_config(name="f4"))
        assert snap.selection.branch == "F4"
        real_open = os.open
        touched = []

        def guarded(path, *args, **kwargs):
            if str(path).startswith(primary_root):
                touched.append(path)
            return real_open(path, *args, **kwargs)
        monkeypatch.setattr(os, "open", guarded)
        owner = Owner()
        cf = lifecycle.open_config_resource(owner, snap, name="f4")
        owner.close()
        assert cf.path == cfpath(alt_root, ".keri/cf", "", "f4.json") and touched == []
    finally:
        os.chmod(primary_root, 0o700)


# ---------------------------------------------------------------------------
# W-29: local kel.incept / kel.rotate / kel.interact (W-34 T1–T5, Q5, H5)
# ---------------------------------------------------------------------------

from keri.cli.services import planning as _planning          # noqa: E402
from keri.app import keeping                                  # noqa: E402
from tests.cli.services.test_identifiers_read import writable_db   # noqa: E402

INCEPT = dict(transferable=True, icount=1, isith="1", ncount=1, nsith="1", toad=0, wits=[], delpre=None,
              est_only=False, data=None, version=None)


def incept_intent(**kw):
    return lifecycle.incept_intent(**{**INCEPT, **kw})


def rotate_intent(**kw):
    base = dict(isith=None, nsith="1", ncount=1, toad=None, wits=None, cuts=None, adds=None, data=None,
                version=None)
    return lifecycle.rotate_intent(**{**base, **kw})


def kel(kind, name, alias, intent, *, approval="plan", token=None, credential=None, scratch=None, config=None):
    snapshot = config or lifecycle.snapshot_config(lifecycle.select_config(name=name))
    req = lifecycle.LifecycleRequest(kind=kind, keystore=ids.KeystoreSelector(name=name), alias=alias,
                                     intent=intent, config=snapshot, approval=approval, token=token)
    cred = ids.Credential(credential) if credential is not None else None
    return execute(lifecycle.lifecycle_operation(req, credential=cred, lock_root=scratch.lock_root))


def changed(outcome):
    assert outcome.failure is None, outcome.failure
    assert outcome.observation.local == "changed"
    return thaw(outcome.value)


def test_kel_plan_is_readonly_deterministic_and_tokens_commit_exactly_it(scratch):
    build("k")
    before = scratch.snapshot("k")
    plan = ok(kel("incept", "k", "n1", incept_intent(), scratch=scratch))
    assert plan == ok(kel("incept", "k", "n1", incept_intent(), scratch=scratch))
    assert scratch.snapshot("k") == before
    assert plan["operation"] == "kel.incept" and plan["planned_effects"] == ["read", "local-write", "kel-irreversible"]
    paths = lifecycle.store_paths(ids.KeystoreSelector(name="k"))
    assert plan["keystore_ref"] == _planning.keystore_ref(state="unencrypted", aeid=None,
                                                          paths={"ks": paths["ks"], "db": paths["db"], "reg": None})
    (anchor,) = plan["anchors"]
    assert anchor["store"] == "keeper" and anchor["aid"] is None and anchor["exists"] is True
    token = _planning.confirmation_token(plan)
    failed(kel("incept", "k", "n1", incept_intent(), approval="token", token="v1." + "0" * 64, scratch=scratch),
           "STALE_CONFIRMATION", "invalid_state")
    assert scratch.snapshot("k") == before
    value = changed(kel("incept", "k", "n1", incept_intent(), approval="token", token=token, scratch=scratch))
    assert value["sn"] == 0 and value["ilk"] == "icp" and value["aid"] == value["said"] and value["alias"] == "n1"
    failed(kel("incept", "k", "n1", incept_intent(), scratch=scratch), "ALIAS_EXISTS", "invalid_state")


def test_kel_readback_matches_the_library_rows(scratch):
    pres = build("k")
    rot = changed(kel("rotate", "k", "a1", rotate_intent(), approval="yes", scratch=scratch))
    ixn = changed(kel("interact", "k", "a1", lifecycle.interact_intent(data=[{"x": 1}], version=None),
                      approval="yes", scratch=scratch))
    hby = habbing.Habery(name="k", temp=False, free=True)
    try:
        hab = hby.habByName("a1")
        assert hab.pre == pres["a1"] == rot["aid"] == ixn["aid"]
        assert (rot["sn"], rot["ilk"], ixn["sn"], ixn["ilk"]) == (1, "rot", 2, "ixn")
        assert hab.kever.serder.said == ixn["said"] and hby.db.kels.getLast(keys=hab.pre, on=2) == ixn["said"]
        assert ixn["public_keys"] == [v.qb64 for v in hab.kever.verfers]
        assert hab.kever.serder.ked["a"] == [{"x": 1}]
    finally:
        hby.close()


def test_kel_typed_path_emits_only_v2_and_explicit_v1_is_not_local(scratch):
    """W-34:31 / W-39: explicit v1 stays the human legacy mode; never a
    silent downgrade or a typed v1 emitter."""
    assert lifecycle.TYPED_VERSION == lifecycle.default_version()
    build("k")
    before = scratch.snapshot("k")
    _, details = failed(kel("incept", "k", "v1", incept_intent(version=(1, 0)), approval="yes", scratch=scratch),
                        "MODE_NOT_LOCAL", "invalid_input")
    assert "protocol-version" in details["reasons"]
    failed(kel("interact", "k", "a1", lifecycle.interact_intent(data=None, version=(1, 0)), approval="yes",
               scratch=scratch), "MODE_NOT_LOCAL", "invalid_input")
    assert scratch.snapshot("k") == before
    value = changed(kel("incept", "k", "v2", incept_intent(version=(2, 0)), approval="yes", scratch=scratch))
    hby = habbing.Habery(name="k", temp=False, free=True)
    try:
        assert tuple(hby.db.evts.get(keys=(value["aid"], value["said"])).pvrsn) == (2, 0)
    finally:
        hby.close()


@pytest.mark.parametrize("kind,intent", [
    ("incept", lambda: incept_intent(toad=1, wits=["B" + "A" * 43])),
    ("incept", lambda: incept_intent(delpre="E" + "D" * 43)),
    ("rotate", lambda: rotate_intent(adds=["B" + "A" * 43], toad=1)),
])
def test_kel_non_local_intents_refuse_before_effects(scratch, kind, intent):
    build("k")
    before = scratch.snapshot("k")
    alias = "n1" if kind == "incept" else "a1"
    _, details = failed(kel(kind, "k", alias, intent(), approval="yes", scratch=scratch), "MODE_NOT_LOCAL",
                        "invalid_input")
    assert details.get("reasons")
    assert scratch.snapshot("k") == before


def test_kel_group_target_is_not_local(scratch):
    build("k", group=True)
    failed(kel("interact", "k", "grp", lifecycle.interact_intent(data=None, version=None), approval="yes",
               scratch=scratch), "MODE_NOT_LOCAL", "invalid_input")


def test_kel_config_oobis_and_pending_queue_are_not_local(scratch):
    from keri.recording import OobiRecord
    build("k")
    hby = habbing.Habery(name="k", temp=False, free=True)
    try:
        hby.db.oobis.pin(keys=("http://x/oobi",), val=OobiRecord(date="2026-12-18T01:00:00+00:00", state="q"))
    finally:
        hby.close()
    before = scratch.snapshot("k")
    _, details = failed(kel("incept", "k", "n1", incept_intent(), approval="yes", scratch=scratch),
                        "MODE_NOT_LOCAL", "invalid_input")
    assert "pending-oobis" in details["reasons"]
    assert scratch.snapshot("k") == before


def test_kel_establishment_only_and_missing_signing_keys(scratch):
    build("k", aliases=())
    changed(kel("incept", "k", "eo", incept_intent(est_only=True), approval="yes", scratch=scratch))
    failed(kel("interact", "k", "eo", lifecycle.interact_intent(data=None, version=None), approval="yes",
               scratch=scratch), "ESTABLISHMENT_ONLY", "invalid_state")
    pres = build("k", aliases=("a1",))
    ks = keeping.Keeper(name="k", temp=False, reopen=True)
    db = writable_db("k")
    try:
        state = db.states.get(keys=pres["a1"])
        ks.pris.rem(keys=state.k[0])
    finally:
        ks.close()
        db.close()
    before = scratch.snapshot("k")
    failed(kel("interact", "k", "a1", lifecycle.interact_intent(data=None, version=None), approval="yes",
               scratch=scratch), "KEYSTORE_INCOMPLETE", "invalid_state")
    assert scratch.snapshot("k") == before


def test_kel_rotation_q5_mismatch_refuses_and_residue_only_warns(scratch):
    pres = build("k", aliases=("a1", "a2"))
    ks = keeping.Keeper(name="k", temp=False, reopen=True)
    try:
        sit = ks.sits.get(keys=pres["a1"])
        other = ks.sits.get(keys=pres["a2"])
        sit.nxt = other.nxt                                 # next keys no longer match the KEL digests
        ks.sits.pin(keys=pres["a1"], val=sit)
    finally:
        ks.close()
    before = scratch.snapshot("k")
    failed(kel("rotate", "k", "a1", rotate_intent(), approval="yes", scratch=scratch), "NEXT_KEYS_MISMATCH",
           "invalid_state")
    assert scratch.snapshot("k") == before
    # H5: a replay row left at the next rotation index is only a public warning
    ks = keeping.Keeper(name="k", temp=False, reopen=True)
    try:
        sit = ks.sits.get(keys=pres["a2"])
        from keri.app.keeping import riKey
        ks.pubs.pin(keys=riKey(pres["a2"], sit.nxt.ridx + 1), val=keeping.PubSet(pubs=list(sit.nxt.pubs)))
    finally:
        ks.close()
    outcome = kel("rotate", "k", "a2", rotate_intent(), scratch=scratch)
    assert [w["code"] for w in outcome.public_warnings] == ["REPLAY_RESIDUE"]


def test_kel_threshold_and_keystore_refusals(scratch):
    build("k")
    failed(kel("incept", "k", "n1", incept_intent(isith="3"), scratch=scratch), "THRESHOLD_INVALID",
           "invalid_input")
    failed(kel("incept", "ghost", "n1", incept_intent(), scratch=scratch), "KEYSTORE_NOT_FOUND", "missing_resource")
    failed(kel("rotate", "k", "nobody", rotate_intent(), scratch=scratch), "ALIAS_NOT_FOUND", "missing_resource")


def test_kel_missing_signator_or_globals_refuse_before_effects(scratch):
    build("k")
    db = writable_db("k")
    try:
        db.hbys.rem(keys=lifecycle.SIGNER_MARKER)
    finally:
        db.close()
    before = scratch.snapshot("k")
    failed(kel("incept", "k", "n1", incept_intent(), approval="yes", scratch=scratch), "SIGNATOR_INVALID",
           "invalid_state")
    assert scratch.snapshot("k") == before
    build("g")
    ks = keeping.Keeper(name="g", temp=False, reopen=True)
    try:
        ks.gbls.rem("tier")
    finally:
        ks.close()
    before = scratch.snapshot("g")
    failed(kel("incept", "g", "n1", incept_intent(), approval="yes", scratch=scratch), "KEYSTORE_INCOMPLETE",
           "invalid_state")
    assert scratch.snapshot("g") == before


def test_config_carrier_keeps_the_file_identity_so_a_same_bytes_replacement_is_stale(cfheads):
    """D-W29-INODE-MINOR (W-61): the legacy delegation carrier keeps the
    selected file's (st_dev, st_ino), so the rebuilt snapshot refuses a
    same-bytes replacement exactly as the typed snapshot does; an absent
    selection still carries no identity."""
    primary_root, _ = cfheads
    path = cfpath(primary_root, "keri/cf", "", "i.json")
    write_cf(path, b"{a: 1}")
    snap = lifecycle.snapshot_config(lifecycle.select_config(name="i"))
    st = os.stat(path)
    assert snap.identity == (st.st_dev, st.st_ino)
    rebuilt = lifecycle.snapshot_from_carrier(snap.carrier())
    assert rebuilt.identity == snap.identity and rebuilt.same_meaning(snap)
    assert lifecycle.revalidate_config(rebuilt).raw == snap.raw
    os.remove(path)
    write_cf(path, b"{a: 1}")                                          # same bytes, replaced file
    with pytest.raises(lifecycle.ConfigRefused) as e:
        lifecycle.revalidate_config(rebuilt)
    assert e.value.code == "STALE_CONFIRMATION"
    absent = lifecycle.snapshot_config(lifecycle.select_config(name="nothing-here"))
    assert absent.identity is None and lifecycle.snapshot_from_carrier(absent.carrier()).identity is None


def test_kel_config_drift_between_admission_and_commit_is_stale(scratch, monkeypatch):
    build("k")
    snapshot = lifecycle.snapshot_config(lifecycle.select_config(name="k"))
    real = lifecycle.revalidate_config

    def drift(snap, *, budget):
        with open(snap.selection.physical_path, "a") as f:
            f.write(" ")
        return real(snap, budget=budget)
    monkeypatch.setattr(lifecycle, "revalidate_config", drift)
    before = {k: v for k, v in scratch.snapshot("k").items()}
    outcome = kel("incept", "k", "n1", incept_intent(), approval="yes", scratch=scratch, config=snapshot)
    assert outcome.failure.code == "STALE_CONFIRMATION" and outcome.observation.local == "unchanged"
    assert {k: v for k, v in scratch.snapshot("k").items() if "/cf/" not in k} == \
        {k: v for k, v in before.items() if "/cf/" not in k}


@pytest.mark.parametrize("exc,code,kind", [(ValueError("x"), "EVENT_REJECTED", "invalid_state"),
                                           (RuntimeError("x"), "INTERNAL_ERROR", "internal")])
def test_kel_failures_after_the_writable_open_are_local_unknown(scratch, monkeypatch, exc, code, kind):
    build("k")

    def boom(self, *a, **kw):
        raise exc
    monkeypatch.setattr(habbing.Habery, "makeHab", boom)
    outcome = kel("incept", "k", "n1", incept_intent(), approval="yes", scratch=scratch)
    assert outcome.failure.code == code and outcome.failure.kind == kind
    assert outcome.observation.local == "unknown"
    assert "x" not in str(outcome.failure.public_details)


def test_kel_encrypted_keystore_needs_its_passcode(scratch):
    build("e", bran=PASSCODE)
    failed(kel("incept", "e", "n1", incept_intent(), approval="yes", scratch=scratch), "INPUT_REQUIRED",
           "needs_input")
    value = changed(kel("incept", "e", "n1", incept_intent(), approval="yes", credential=PASSCODE, scratch=scratch))
    assert value["sn"] == 0


def test_kel_habery_is_constructed_closed_and_set_up_once(scratch, monkeypatch):
    """architect #2097: closed injection -> owned -> same stores reopened ->
    one public setup."""
    build("k")
    calls = []
    real_init, real_setup = habbing.Habery.__init__, habbing.Habery.setup

    def init(self, *a, **kw):
        calls.append(("init", kw["ks"].opened, kw["db"].opened))
        real_init(self, *a, **kw)

    def setup(self, *a, **kw):
        calls.append(("setup", self.ks.opened, self.db.opened))
        return real_setup(self, *a, **kw)
    monkeypatch.setattr(habbing.Habery, "__init__", init)
    monkeypatch.setattr(habbing.Habery, "setup", setup)
    changed(kel("incept", "k", "n1", incept_intent(), approval="yes", scratch=scratch))
    assert calls == [("init", False, False), ("setup", True, True)]


def test_kel_request_redacts_and_rejects_unknown_kinds(scratch):
    snapshot = lifecycle.snapshot_config(lifecycle.select_config(name="k"))
    with pytest.raises((TypeError, ValueError)):
        lifecycle.LifecycleRequest(kind="delete", keystore=ids.KeystoreSelector(name="k"), alias="a",
                                   intent=incept_intent(), config=snapshot)
    req = lifecycle.LifecycleRequest(kind="interact", keystore=ids.KeystoreSelector(name="k"), alias="a",
                                     intent=lifecycle.interact_intent(data=[{"secretish": "zz"}], version=None),
                                     config=snapshot)
    assert "zz" not in repr(req)


def test_kel_preview_never_opens_writable_stores_or_reopens_configer(scratch, monkeypatch):
    """T4: poison every writable constructor/reopen and Configer reopen while
    planning; the preview still completes from the readonly session."""
    from keri.app import configing
    from keri.db import dbing
    build("k")
    snapshot = lifecycle.snapshot_config(lifecycle.select_config(name="k"))
    real_reopen = dbing.LMDBer.reopen

    def readonly_only(self, *a, **kw):
        assert kw.get("readonly", getattr(self, "readonly", False)), "writable reopen during preview"
        return real_reopen(self, *a, **kw)
    monkeypatch.setattr(dbing.LMDBer, "reopen", readonly_only)
    monkeypatch.setattr(configing.Configer, "reopen",
                        lambda self, *a, **kw: (_ for _ in ()).throw(AssertionError("Configer reopen")))
    before = scratch.snapshot("k")
    for kind, alias, intent in (("incept", "n1", incept_intent()), ("rotate", "a1", rotate_intent()),
                                ("interact", "a1", lifecycle.interact_intent(data=None, version=None))):
        ok(kel(kind, "k", alias, intent, scratch=scratch, config=snapshot))
    assert scratch.snapshot("k") == before


def test_kel_commit_never_constructs_reger_temp_or_fresh_stores(scratch, monkeypatch):
    """T6: no Reger, no temp store and no fresh LMDB on the local route."""
    from keri.vdr import eventing as vdr
    from keri.db import dbing
    build("k")
    monkeypatch.setattr(vdr.Reger, "__init__",
                        lambda self, *a, **kw: (_ for _ in ()).throw(AssertionError("Reger constructed")))
    real_init = dbing.LMDBer.__init__

    def no_temp(self, *a, **kw):
        assert not kw.get("temp"), "temp store constructed"
        return real_init(self, *a, **kw)
    monkeypatch.setattr(dbing.LMDBer, "__init__", no_temp)
    changed(kel("incept", "k", "n1", incept_intent(), approval="yes", scratch=scratch))
    changed(kel("rotate", "k", "n1", rotate_intent(), approval="yes", scratch=scratch))
    changed(kel("interact", "k", "n1", lifecycle.interact_intent(data=None, version=None), approval="yes",
                scratch=scratch))


def test_kel_plan_exposes_no_private_sentinels(scratch):
    """T5: ignored configuration fields, HJSON comments and next-key public
    material never appear in the public plan or its token preimage."""
    pres = build("k")
    path = lifecycle.select_config(name="k").physical_path
    with open(path, "w") as f:
        f.write('{\n  # zzcommentsentinel\n  "zzignoredsentinel": 1\n}\n')
    plan = ok(kel("rotate", "k", "a1", rotate_intent(), scratch=scratch))
    ks = keeping.Keeper(name="k", temp=False, reopen=True)
    try:
        nxt = list(ks.sits.get(keys=pres["a1"]).nxt.pubs)
    finally:
        ks.close()
    text = repr(plan) + _planning.confirmation_token(plan)
    for sentinel in ("zzcommentsentinel", "zzignoredsentinel", *nxt):
        assert sentinel not in text


def test_kel_dt_only_named_section_is_not_local(scratch):
    """T7: a dated named block for the new alias makes setup emit a reply,
    even without curls; it must not slip into local mode."""
    build("k")
    path = lifecycle.select_config(name="k").physical_path
    with open(path, "w") as f:
        f.write('{"n1": {"dt": "2021-01-01T00:00:00.000000+00:00"}}')
    before = scratch.snapshot("k")
    _, details = failed(kel("incept", "k", "n1", incept_intent(), approval="yes", scratch=scratch),
                        "MODE_NOT_LOCAL", "invalid_input")
    assert "configuration-endpoint" in details["reasons"]
    ok(kel("incept", "k", "other", incept_intent(), scratch=scratch))     # another alias does not reach it
    assert scratch.snapshot("k") == before


@pytest.mark.parametrize("kind", ["incept", "interact"])
def test_kel_orphan_habitat_is_refused_before_any_writable_open(scratch, kind):
    """advisor #2101 B3: a readonly reopen over an orphan habs row raises;
    a writable reopen would silently delete it. Refused, nothing changed."""
    build("k", aliases=("a1", "a2"))
    hby = habbing.Habery(name="k", temp=False, free=True)
    try:
        hby.db.states.rem(keys=hby.habByName("a2").pre)
    finally:
        hby.close()
    before = scratch.snapshot("k")
    intent = incept_intent() if kind == "incept" else lifecycle.interact_intent(data=None, version=None)
    outcome = kel(kind, "k", "n1" if kind == "incept" else "a1", intent, approval="yes", scratch=scratch)
    assert outcome.failure is not None and outcome.failure.code in ("KEYSTORE_UNREADABLE", "STATE_INVALID")
    assert outcome.observation.local == "unchanged" and scratch.snapshot("k") == before
