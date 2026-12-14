#!/usr/bin/env python3
"""Tests for session-keeper.py — fixtures only, no real profiles touched."""
import json, os, shutil, sqlite3, subprocess, sys, tempfile
from datetime import datetime, timezone, timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import importlib.util
spec = importlib.util.spec_from_file_location("sk", os.path.join(os.path.dirname(os.path.abspath(__file__)), "session-keeper.py"))
sk = importlib.util.module_from_spec(spec); spec.loader.exec_module(sk)

PASS = FAIL = 0
def check(name, ok, extra=""):
    global PASS, FAIL
    if ok: PASS += 1; print(f"PASS {name}")
    else: FAIL += 1; print(f"FAIL {name} {extra}")

def chrome_us(dt):
    return int((dt - sk.CHROME_EPOCH).total_seconds() * 1_000_000)

def make_profile(root, cookies, markers=None):
    """cookies: list of (host, name, expires_dt|None, persistent)"""
    os.makedirs(root, exist_ok=True)
    db = sqlite3.connect(os.path.join(root, "Cookies"))
    db.execute("CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT, encrypted_value BLOB, expires_utc INTEGER, is_persistent INTEGER)")
    for h, n, exp, p in cookies:
        db.execute("INSERT INTO cookies VALUES (?,?,?,?,?,?)", (h, n, "", b"x", chrome_us(exp) if exp else 0, 1 if p else 0))
    db.commit(); db.close()
    ls = os.path.join(root, "Local Storage", "leveldb")
    os.makedirs(ls, exist_ok=True)
    with open(os.path.join(ls, "000003.log"), "wb") as f:
        f.write(b"leveldb-fixture " + (markers or b""))
    ss = os.path.join(root, "Session Storage")
    os.makedirs(ss, exist_ok=True)
    with open(os.path.join(ss, "CURRENT"), "wb") as f:
        f.write(b"MANIFEST-000001\n")

TMP = tempfile.mkdtemp(prefix="sk-test-")
now = datetime.now(timezone.utc)
far = now + timedelta(days=300)
soon = now + timedelta(days=3)
past = now - timedelta(days=1)

# Fixture profile: google OK (far), x EXPIRING (soon), telegram marker present
prof = os.path.join(TMP, "udd", "Profile 1")
make_profile(prof, [(".google.com", "SID", far, True), (".x.com", "auth_token", soon, True)],
             markers=b"dc2_auth_key=fixture")
cfg = {"backup_dir": os.path.join(TMP, "backups"), "keep_snapshots": 2,
       "profiles": [{"name": "t1", "user_data_dir": os.path.join(TMP, "udd"), "profile_dir": "Profile 1",
                     "sites": ["google", "x", "telegram-web", "github"]}],
       "_sites": dict(sk.BUILTIN_SITES)}

r = sk.check_profile("t1", prof, cfg["profiles"][0], cfg)
v = {s["site"]: s["verdict"] for s in r["sites"]}
check("T1 google OK", v["google"] == "OK", str(v))
check("T2 x EXPIRING", v["x"] == "EXPIRING", str(v))
check("T3 telegram marker OK", v["telegram-web"] == "OK", str(v))
check("T4 github LOGGED_OUT (no cookie)", v["github"] == "LOGGED_OUT", str(v))

# expired key cookie -> LOGGED_OUT
prof2 = os.path.join(TMP, "udd", "Profile 2")
make_profile(prof2, [(".google.com", "SID", past, True)])
r2 = sk.check_profile("t2", prof2, {"sites": ["google"]}, cfg)
check("T5 expired cookie LOGGED_OUT", r2["sites"][0]["verdict"] == "LOGGED_OUT", str(r2))

# missing DB -> NO_DB for cookie sites
prof3 = os.path.join(TMP, "udd", "Profile 3"); os.makedirs(prof3)
r3 = sk.check_profile("t3", prof3, {"sites": ["google"]}, cfg)
check("T6 missing DB NO_DB", r3["sites"][0]["verdict"] == "NO_DB", str(r3))

# snapshot + restore roundtrip
m = sk.snapshot_profile("t1", prof, cfg, cfg["profiles"][0])
check("T7 snapshot manifest has Cookies", "Cookies" in m["files"], str(list(m["files"])))
check("T8 snapshot manifest has leveldb", any("leveldb" in k for k in m["files"]), str(list(m["files"])))
orig = open(os.path.join(prof, "Cookies"), "rb").read()
with open(os.path.join(prof, "Cookies"), "wb") as f: f.write(b"CORRUPTED")
res = sk.restore_profile("t1", prof, cfg)
check("T9 restore ok", res["ok"], str(res))
check("T10 restore byte-identical", open(os.path.join(prof, "Cookies"), "rb").read() == orig)
check("T11 pre-restore copy kept", os.path.isdir(res.get("pre_restore", "")))

# prune keeps last N=2
for _ in range(3):
    sk.snapshot_profile("t1", prof, cfg, cfg["profiles"][0])
snaps = sk.list_snapshots(cfg, "t1")
check("T12 prune keeps 2 snapshots", len([s for s in snaps if not s.startswith("pre-")]) == 2, str(snaps))

# discover mode
cfg2 = dict(cfg); cfg2["profiles"] = [{"name": "disc", "user_data_dir": os.path.join(TMP, "udd"), "discover": True, "sites": ["google"]}]
names = [n for n, _, _ in sk.discover_profiles(cfg2)]
check("T13 discover finds profiles with Cookies", "disc/Profile 1" in names and "disc/Profile 3" not in names, str(names))

# safe-restart: restart cmd corrupts Cookies -> auto-restore must fire
cfgpath = os.path.join(TMP, "cfg.json")
json.dump({"backup_dir": cfg["backup_dir"], "keep_snapshots": 5,
           "profiles": [{"name": "t1", "user_data_dir": os.path.join(TMP, "udd"), "profile_dir": "Profile 1",
                         "sites": ["google"]}]}, open(cfgpath, "w"))
corrupt = os.path.join(TMP, "corrupt.sh")
open(corrupt, "w").write(f"#!/bin/bash\nprintf CORRUPT > '{prof}/Cookies'\n")
os.chmod(corrupt, 0o755)
out = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "session-keeper.py"),
                      "--config", cfgpath, "safe-restart", "--profile", "t1", "--settle", "0.2", "--", corrupt],
                     capture_output=True, text=True)
check("T14 safe-restart detects degradation", "DEGRADED" in out.stdout, out.stdout[-400:])
check("T15 safe-restart restored Cookies", open(os.path.join(prof, "Cookies"), "rb").read() == orig)

# safe-restart healthy: restart cmd does nothing -> sessions intact
out = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "session-keeper.py"),
                      "--config", cfgpath, "safe-restart", "--profile", "t1", "--settle", "0.2", "--", "true"],
                     capture_output=True, text=True)
check("T16 safe-restart healthy intact", "sessions intact" in out.stdout, out.stdout[-300:])

# watch --once: transition OK -> LOGGED_OUT writes alert
out = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "session-keeper.py"),
                      "--config", cfgpath, "watch", "--once"], capture_output=True, text=True)
check("T17 watch first run no alert rc0", out.returncode == 0, out.stdout[-200:])
with open(os.path.join(prof, "Cookies"), "wb") as f: f.write(b"GONE")
out = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "session-keeper.py"),
                      "--config", cfgpath, "watch", "--once"], capture_output=True, text=True)
alerts = open(os.path.join(cfg["backup_dir"], "alerts.jsonl")).read()
check("T18 watch alerts on logout transition", out.returncode == 1 and "LOGGED_OUT" in alerts, out.stdout[-300:])

# chrome_running_for: no chrome in fixture -> False (and no self-match)
check("T19 chrome_running_for false on fixture", sk.chrome_running_for(prof, os.path.join(TMP, "udd")) is False)

shutil.rmtree(TMP, ignore_errors=True)
print(f"RESULT: {PASS} PASS, {FAIL} FAIL")
sys.exit(0 if FAIL == 0 else 1)
