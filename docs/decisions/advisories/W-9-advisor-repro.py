"""W-9/Q1 repro (advisor-keri). keri @ c8c1870c. Test constants only, no outbound network.
BOTH store roots (primary HeadDirPath and fallback AltHeadDirPath) are forced into a scratch folder, and any open outside it aborts."""
import os, subprocess, sys, tempfile, warnings
warnings.filterwarnings("ignore")
ROOT = os.environ.get("W9ROOT") or os.path.realpath(tempfile.mkdtemp(prefix="w9q.")); os.environ["W9ROOT"] = os.environ["HOME"] = ROOT; os.environ.pop("KLI_KEYSTORE_PASSCODE", None)
from hio.base import filing
from keri.db.dbing import LMDBer
PRIMARY, ALT = ROOT + "/primary", ROOT + "/home"
if not os.environ.get("W9FALLBACK"): os.makedirs(PRIMARY, exist_ok=True)
else: PRIMARY = "/dev/null/never"      # cannot be created: forces the fallback root
os.makedirs(ALT, exist_ok=True)
for k in (filing.Filer, LMDBer): k.HeadDirPath, k.AltHeadDirPath = PRIMARY, ALT
_remake = filing.Filer.remake
def remake(self, *, name="", base="", temp=None, headDirPath=None, **k):
    if not temp and not os.path.abspath(headDirPath or self.HeadDirPath).startswith((ROOT, "/dev/null")): sys.exit("refusing: store root outside scratch")
    r = _remake(self, name=name, base=base, temp=temp, headDirPath=headDirPath, **k)
    if not temp:
        assert os.path.realpath(r[0]).startswith(ROOT), r[0]
        with open(ROOT + "/log", "a") as f: f.write(type(self).__name__ + " " + r[0].replace(ROOT + "/", "") + "\n")
    return r
filing.Filer.remake = remake
if len(sys.argv) > 1 and sys.argv[1] == "cli":
    from keri.cli.kli import main
    if os.environ.get("W9NORUN"):
        from keri.app import directing; directing.runController = lambda **k: None
    sys.argv = ["kli"] + sys.argv[2:]; sys.exit(main())

import json
from keri.app import Habery, Notifier
from keri.app.notifying import Noter
from keri.db import Baser
from keri.kering import ValidationError
from keri.vdr.eventing import Reger
FAILS = []; BRAN = "0123456789abcdefghijk"
def check(n, ok, seen=""): print("PASS" if ok else "FAIL", n, "|", str(seen)[:420]); ok or FAILS.append(n)
def rel(x): return x.path.replace(ROOT + "/", "")
def hby(name="same", base="", **k): return Habery(name=name, base=base, temp=False, bran=BRAN, **k)
def fixed(h, root=False): return Noter(name=h.name, base=h.base, temp=h.temp, **(dict(headDirPath=h.db.headDirPath) if root else {}))
def use(h, noter=None, add=None):
    """open a Notifier, optionally add a note, list, return (path, result)"""
    n = Notifier(h, noter=noter); p = rel(n.noter)
    if add: n.add(attrs=dict(r="/x", frm=add))
    try: r = [x.attrs["frm"] for x in n.getNotes(0, 50)]
    except ValidationError: r = "ValidationError"
    n.noter.close(); return p, r
def done(h): h.close()
if os.environ.get("W9FALLBACK"):
    h = hby(name="fb", base="b"); a, b = use(h, fixed(h)), use(h, fixed(h, True)); print(rel(h.ks), a[0], b[0]); done(h); sys.exit(a[0] != b[0] or not a[0].startswith("home/.keri/not/b/"))
p = subprocess.run([sys.executable, __file__], env={**os.environ, "W9FALLBACK": "1"}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
check("N0 fallback root: both candidates resolve beside the keystore under ~/.keri", p.returncode == 0, p.stdout.strip()[-200:])
# --- 2: collision
out = {}
for b in ("teamA", "teamB"): h = hby(base=b); out[b] = (rel(h.ks), *use(h, add=b)); done(h)
check("N1 same name, different base: one shared store, second keystore cannot list", out["teamA"][1] == out["teamB"][1] and out["teamB"][2] == "ValidationError", out)
# --- 1: candidates and roots
h = hby(base="teamA"); a = use(h, fixed(h), add="A2"); done(h); h = hby(base="teamB"); b = use(h, fixed(h), add="B2"); done(h)
check("N2 base-only candidate separates bases", a[0] != b[0] and a[1] == ["A2"] and b[1] == ["B2"], (a, b))
h = hby(name="plain"); p0 = use(h, add="p")[0]; p1 = use(h, fixed(h)); p2 = use(h, fixed(h, True)); done(h)
check("N3 default base: candidates keep today's path and notes", p0 == p1[0] == p2[0] and p1[1] == p2[1] == ["p"], p0)
r = {}
for root in ("r1", "r2"):
    h = hby(name="rooted", base="b", headDirPath=f"{ROOT}/{root}"); r[root] = (rel(h.ks), rel(h.cf), use(h)[0], use(h, fixed(h), add=root), use(h, fixed(h, True), add=root)); done(h)
check("N4 base-only still aliases same name+base across custom roots; adding headDirPath separates them", r["r1"][3][0] == r["r2"][3][0] and r["r2"][3][1] == "ValidationError" and r["r1"][4][0] != r["r2"][4][0] and r["r2"][4][1] == ["r2"], r)
check("N5 the config file also ignores a custom root", r["r1"][1] == r["r2"][1], r["r1"][1])
d = Baser(name="inj", base="other", reopen=True); h = Habery(name="inj", temp=False, bran=BRAN, db=d); p = use(h, fixed(h, True)); check("N6 injected db with another base: the candidate follows hby.base, not db.base", "other" in rel(d) and "other" not in p[0], (rel(d), p[0])); h.close(); d.close()
h = Habery(name="tmp", base="b", temp=True, headDirPath=f"{ROOT}/r3"); n = fixed(h, True); check("N7 temp Habery: candidate store is still temporary", n.temp and "/r3/" not in n.path); n.close(clear=True); h.close(clear=True)
# --- 3: existing notes
h = hby(); e1 = use(h, fixed(h, True)); done(h); check("N8 after the fix, the DEFAULT-base keystore still owns the mixed store and still cannot list", e1[1] == "ValidationError", e1)
h = hby(base="teamA"); e2 = use(h, fixed(h, True)); done(h); check("N9 after the fix, a based keystore no longer sees its old notes; they stay in the shared store", "teamA" not in e2[1], e2)
sig = {}; store = Noter(name="same"); raw = store.getNotes(0, 50); store.close()
for b in ("", "teamA", "teamB"):
    h = hby(base=b); sig[b or "default"] = sorted(x.attrs["frm"] for x, c in raw if h.signator.verify(ser=x.raw, cigar=c)); done(h)
check("N10 each note verifies only with the keystore that signed it, so ownership can be shown without guessing", sig == {"default": [], "teamA": ["teamA"], "teamB": ["teamB"]}, sig)
h = hby(base="teamB"); n = Notifier(h); rid = [x.rid for x, _ in raw if x.attrs["frm"] == "teamA"][0]; cnt = n.getNoteCnt()
m, rm, left = n.mar(rid), n.rem(rid), n.getNoteCnt(); check("N11 a foreign note cannot be marked read, but remove deletes it before verifying", not m and rm and left == cnt - 1, (m, rm, cnt, left)); own = n.add(attrs=dict(r="/x", frm="own")); ownid = [x.rid for x, _ in n.noter.getNotes(0, 50) if x.attrs["frm"] == "own"][0]
print("INFO own new note: mark ->", n.mar(ownid), " remove ->", n.rem(ownid)); n.noter.close(); done(h)
# --- 6: escrow registry
h = hby(base="teamA"); g = Reger(name=h.name, base=h.base, db=h.db, temp=False); right = rel(g); g.close(); miss = not os.path.exists(f"{PRIMARY}/keri/reg/same"); g = Reger(name=h.name, db=h.db, temp=False); wrong = rel(g); g.close()
g = Reger(name=h.name, base=h.base, db=h.db, temp=False, reopen=False); g.reopen(readonly=True); ro = (rel(g), g.readonly); g.close(); done(h)
check("E1 escrow's Reger opens (and creates) the wrong store; adding base opens the right one; read-only works when it exists", right != wrong and miss and ro == (right, True), (wrong, right, ro))
try: Reger(name="absent", base="teamA", temp=False, reopen=False).reopen(readonly=True); r = "opened"
except Exception as e: r = type(e).__name__
check("E2 read-only open of a missing registry fails, and still leaves a directory behind", r != "opened" and os.path.isdir(f"{PRIMARY}/keri/reg/teamA/absent"), r)
# --- CLI traces
def cli(*a, wait=25, answer="", **env):
    log = ROOT + "/log"; os.path.exists(log) and os.remove(log)
    p = subprocess.Popen([sys.executable, __file__, "cli", *a], env={**os.environ, **env}, cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try: out = p.communicate(answer, timeout=wait)[0]; rc = p.returncode
    except subprocess.TimeoutExpired: p.kill(); out = p.communicate()[0]; rc = "killed"
    return rc, sorted(set(open(log).read().split("\n")) - {""}) if os.path.exists(log) else [], out.strip()[-120:]
def inc(n, base): cli("init", "--name", n, "--base", base, "--nopasscode"); cli("incept", "--name", n, "--base", base, "--alias", "a", "--transferable", "--icount", "1", "--isith", "1", "--ncount", "1", "--nsith", "1", "--toad", "0", "--version", "1.0")
inc("ks1", "teamA"); B = ("--name", "ks1", "--base", "teamA"); res = {}
for c, x in (("status", ("--alias", "a")), ("vc registry list", ()), ("vc list", ("--alias", "a")), ("vc registry incept", ("--alias", "a", "--registry-name", "r")), ("ipex list", ("--alias", "a")), ("notifications list", ("--alias", "a")), ("escrow list", ())):
    rc, p, o = cli(*c.split(), *B, *x, wait=12); res[c] = [q.replace("primary/keri/", "") for q in p if "teamA" not in q]; print(f"  {c:20} exit={rc} outside base: {res[c] or '-'}")
check("C1 CLI: notification users open not/ks1, escrow list opens reg/ks1, others stay under the base", res["status"] == res["vc registry list"] == res["vc list"] == [] and all(res[k] == ["Noter not/ks1"] for k in ("vc registry incept", "ipex list", "notifications list")) and res["escrow list"] == ["Reger reg/ks1"])
rc, p, o = cli("status", *B, "--alias", "a", W9FALLBACK="1"); check("C2 fallback root: the same command resolves to ~/.keri when the primary cannot be created", p and all(q.split()[1].startswith("home/.keri/") for q in p), p[:2])
inc("ks1", "teamB"); seen = {}
for b in ("teamA", "teamB"):
    h = Habery(name="ks1", base=b, temp=False); n = Notifier(h); n.add(attrs=dict(r="/from/" + b)); n.noter.close(); done(h)
for b in ("teamA", "teamB"): seen[b] = cli("notifications", "list", "--name", "ks1", "--base", b, "--alias", "a", wait=12)[2]
check("C4 real CLI: notifications list does NOT fail; each keystore is shown the other's notes, unverified", all(f"/from/{t}" in seen[b] for b in seen for t in seen), seen)
rc, p, o = cli("notifications", "mark", "--name", "ks1", "--base", "teamB", "--alias", "a", "--all", wait=12, answer="y\n"); check("C5 real CLI: notifications mark --all fails on the mixed store", "valid signature" in o, (rc, o))
rc, p, o = cli("witness", "start", "--name", "wks", "--base", "teamA", "--alias", "wit", "--http", "58741", "--tcp", "58742", wait=8); p = [q.replace("primary/keri/", "") for q in p]
check("C3 witness start: registry store is named after the ALIAS and ignores base; mailbox uses base + alias", "Reger reg/wit" in p and "Mailboxer mbx/teamA/wit" in p, p)
# --- 5: demos
for i in "123": inc("multisig" + i, "teamA")
json.dump(dict(base="teamA", alias="a", bran=None, wait=False, aids=[], isith="1", nsith="1", toad=0, wits=[]), open(ROOT + "/o.json", "w"))
rc, p, o = cli("multisig", "demo", "--file", ROOT + "/o.json", wait=10); p = [q.replace("primary/keri/", "") for q in p]
want = {f"{c} {d}/{b}multisig{i}{s}" for i in "123" for c, d, b, s in (("Keeper", "ks", "teamA/", ""), ("Baser", "db", "teamA/", ""), ("Configer", "cf", "teamA/", ".json"), ("Noter", "not", "", ""))}
check("D1 multisig demo opens 12 stores: ks, db, cf under the file's base and an unbased notification store, for each of 3 names", set(p) == want, (rc, len(p), sorted(set(p) ^ want)))
rc, p, o = cli("witness", "demo", "--base", "teamA", W9NORUN="1"); p = [q.replace("primary/keri/", "") for q in p]; names = ("wan", "wil", "wes", "wit", "wub", "wyz")
check("D2 witness demo opens ks and db for 6 names before its event loop starts", all(f"{c} {d}/teamA/{n}" in p for n in names for c, d in (("Keeper", "ks"), ("Baser", "db"))), (rc, len(p), [q for q in p if "wan" in q], o[-80:]))
print("sandbox", ROOT); print("FAILED" if FAILS else "ALL PASS", FAILS or ""); sys.exit(bool(FAILS))
