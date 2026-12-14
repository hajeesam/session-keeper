#!/usr/bin/env python3
"""session-keeper — keep browser logins alive across restarts, migrations, and VM replacements.

Why logins die (the preventable kind):
  * Chrome killed uncleanly (VM replacement, kill -9, suspend) -> cookie DB /
    Local Storage leveldb left inconsistent -> next start drops sessions.
  * Profile copied while Chrome running, or copied incompletely (missing
    leveldb .log files) -> sessions silently gone.
  * Browser restarted for maintenance (profile moves, Telegram session
    moves) with no backup -> one bad restart logs everything out.
  * Nobody notices until the daily job fails hours later.

What this tool does:
  check        Per profile + site verdict from the cookie DB (key session
               cookie present? expiring soon?) and storage markers.
               Read-only, safe while Chrome runs.
  snapshot     Copy session-critical files (Cookies, Local Storage,
               Session Storage) with a manifest + checksums. Keep last N.
  restore      Put a snapshot back (refuses while that profile's Chrome
               runs, unless --force). Keeps a pre-restore copy.
  safe-restart Snapshot -> graceful close (CDP Browser.close, else SIGTERM
               to the profile's main process) -> your restart command ->
               re-check -> auto-restore if a session that was OK is now
               logged out.
  watch        Loop check on an interval; log transitions, snapshot while
               healthy, write an alert file + optional alert command when
               a session drops.

What it cannot do: stop a server from force-signing you out (Google
security sign-outs on IP/device change, password changes, bans). Those
need a human login. This tool eliminates the self-inflicted logouts and
detects the rest within one watch interval instead of at job-failure time.

Config (JSON):
{
  "backup_dir": "~/session-keeper-backups",
  "keep_snapshots": 5,
  "profiles": [
    {"name": "vm-profile-1",
     "user_data_dir": "~/chrome-profiles/chrome-user",
     "profile_dir": "Profile 1",
     "cdp_port": 9333,
     "sites": ["google", "x", "telegram-web"]},
    {"name": "box-main",
     "user_data_dir": "~/.config/chromium",
     "discover": true,
     "sites": ["google", "x"]}
  ],
  "sites": {
    "mysite": {"hosts": [".example.com"], "cookies": ["session_id"],
               "storage_markers": ["auth_token"], "keepalive_url": "https://example.com/"}
  }
}

Built-in sites: google, x, telegram-web, github, discord.
A profile entry either names profile_dir or sets "discover": true to
snapshot/check every subdir that contains a Cookies DB.

Exit codes: 0 ok, 1 a session is logged out / action failed, 2 usage/config error.
"""
import argparse, hashlib, json, os, shutil, signal, sqlite3, subprocess, sys, tempfile, time
from datetime import datetime, timezone, timedelta

CHROME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

BUILTIN_SITES = {
    "google": {"hosts": [".google.com"], "cookies": ["SID", "HSID", "SSID", "APISID", "SAPISID", "__Secure-1PSID", "__Secure-3PSID", "GMAIL_AT", "__Secure-OSID", "OSID"]},
    "x": {"hosts": [".x.com", ".twitter.com"], "cookies": ["auth_token"]},
    "telegram-web": {"hosts": [".telegram.org"], "cookies": [],
                     "storage_markers": ["auth_key", "dc2_auth_key", "dc4_auth_key", "dc5_auth_key"]},
    "github": {"hosts": [".github.com"], "cookies": ["user_session"]},
    "discord": {"hosts": [".discord.com"], "cookies": ["__dcfduid"],
                "storage_markers": ["token"]},
}

SESSION_FILES = ["Cookies", "Cookies-journal", "Cookies-wal", "Cookies-shm",
                 "Network/Cookies", "Network/Cookies-journal", "Network/Cookies-wal", "Network/Cookies-shm"]
SESSION_DIRS = ["Local Storage/leveldb", "Session Storage", "Network/Network Persistent State"]


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def expand(p):
    return os.path.expanduser(os.path.expandvars(p))


def chrome_ts_to_dt(us):
    if not us:
        return None
    try:
        return CHROME_EPOCH + timedelta(microseconds=int(us))
    except Exception:
        return None


def load_config(path):
    with open(path) as f:
        cfg = json.load(f)
    cfg.setdefault("backup_dir", "~/session-keeper-backups")
    cfg.setdefault("keep_snapshots", 5)
    cfg["backup_dir"] = expand(cfg["backup_dir"])
    sites = dict(BUILTIN_SITES)
    sites.update(cfg.get("sites", {}))
    cfg["_sites"] = sites
    return cfg


def discover_profiles(cfg):
    """Yield (profile_name, profile_path, entry) for every concrete profile."""
    out = []
    for entry in cfg.get("profiles", []):
        udd = expand(entry["user_data_dir"])
        if entry.get("discover"):
            subs = []
            if os.path.isdir(udd):
                for name in sorted(os.listdir(udd)):
                    p = os.path.join(udd, name)
                    if not os.path.isdir(p):
                        continue
                    if os.path.exists(os.path.join(p, "Cookies")) or os.path.exists(os.path.join(p, "Network", "Cookies")):
                        subs.append(name)
                    elif os.path.exists(os.path.join(p, "Default", "Cookies")) or os.path.exists(os.path.join(p, "Default", "Network", "Cookies")):
                        subs.append(os.path.join(name, "Default"))  # nested instance dirs (e.g. chromium-telegram/<Name>/Default)
            for name in subs:
                out.append((f"{entry['name']}/{name}", os.path.join(udd, name), entry))
        else:
            pd = entry.get("profile_dir", "Default")
            out.append((entry["name"], os.path.join(udd, pd), entry))
    return out


def cookies_db_path(profile_path):
    for rel in ("Network/Cookies", "Cookies"):
        p = os.path.join(profile_path, rel)
        if os.path.exists(p):
            return p
    return None


def read_cookies(profile_path):
    """Return list of (host_key, name, expires_dt|None, is_persistent) or None if no DB.
    Copies DB (+wal/journal) to a temp dir first: safe while Chrome runs."""
    db = cookies_db_path(profile_path)
    if not db:
        return None
    tmp = tempfile.mkdtemp(prefix="sk-cookies-")
    try:
        base = os.path.join(tmp, "Cookies")
        shutil.copy2(db, base)
        for suf in ("-wal", "-journal", "-shm"):
            if os.path.exists(db + suf):
                shutil.copy2(db + suf, base + suf)
        con = sqlite3.connect(f"file:{base}?mode=ro", uri=True)
        try:
            rows = con.execute("SELECT host_key, name, expires_utc, is_persistent FROM cookies").fetchall()
        except sqlite3.Error:
            return []  # corrupted DB: no readable session cookies -> LOGGED_OUT verdicts
        finally:
            con.close()
        return [(h, n, chrome_ts_to_dt(e), bool(p)) for h, n, e, p in rows]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def storage_has_marker(profile_path, markers):
    """Scan Local Storage leveldb files for any marker substring (bytes)."""
    if not markers:
        return None
    ls = os.path.join(profile_path, "Local Storage", "leveldb")
    if not os.path.isdir(ls):
        return False
    needles = [m.encode() for m in markers]
    for fn in os.listdir(ls):
        if not (fn.endswith(".ldb") or fn.endswith(".log")):
            continue
        try:
            with open(os.path.join(ls, fn), "rb") as f:
                data = f.read()
        except OSError:
            continue
        if any(n in data for n in needles):
            return True
    return False


def check_site(profile_path, site_name, site, cookies, warn_days=7):
    """Verdict: OK / EXPIRING / LOGGED_OUT / NO_DB. Returns dict."""
    hosts = site.get("hosts", [])
    want = site.get("cookies", [])
    markers = site.get("storage_markers", [])
    now = datetime.now(timezone.utc)
    if cookies is None and not markers:
        return {"site": site_name, "verdict": "NO_DB", "detail": "no Cookies DB"}
    found = []
    if cookies:
        for h, n, exp, persistent in cookies:
            if any(h == hh or h.endswith(hh) for hh in hosts) and (not want or n in want):
                found.append((n, exp, persistent))
    marker_ok = storage_has_marker(profile_path, markers) if markers else None
    if want and not found:
        if marker_ok:
            return {"site": site_name, "verdict": "OK", "detail": "storage marker present (no key cookie)"}
        return {"site": site_name, "verdict": "LOGGED_OUT",
                "detail": f"key cookie missing (want any of {want})"}
    if not want and markers:
        if marker_ok:
            return {"site": site_name, "verdict": "OK", "detail": "storage marker present"}
        return {"site": site_name, "verdict": "LOGGED_OUT", "detail": "storage marker missing"}
    # key cookie(s) found: check expiry of persistent ones
    exps = [e for _, e, p in found if p and e]
    if exps:
        soonest = min(exps)
        if soonest < now:
            return {"site": site_name, "verdict": "LOGGED_OUT", "detail": f"key cookie expired {soonest.date()}"}
        if soonest < now + timedelta(days=warn_days):
            return {"site": site_name, "verdict": "EXPIRING", "detail": f"expires {soonest.date()}"}
        return {"site": site_name, "verdict": "OK", "detail": f"expires {soonest.date()}"}
    return {"site": site_name, "verdict": "OK", "detail": "session cookie present"}


def check_profile(name, path, entry, cfg):
    sites = entry.get("sites", ["google", "x"])
    cookies = read_cookies(path) if os.path.isdir(path) else None
    results = []
    for s in sites:
        site = cfg["_sites"].get(s)
        if site is None:
            results.append({"site": s, "verdict": "ERROR", "detail": "unknown site in config"})
            continue
        results.append(check_site(path, s, site, cookies, cfg.get("warn_days", 7)))
    return {"profile": name, "path": path, "checked_at": now_iso(), "sites": results}


def verdict_rank(v):
    return {"OK": 3, "EXPIRING": 2, "NO_DB": 1, "LOGGED_OUT": 0, "ERROR": 0}.get(v, 0)


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def snapshot_profile(name, path, cfg, entry=None):
    """Copy session files to backup_dir/<name>/<ts>/ with manifest. Returns manifest dict."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    safe = name.replace("/", "__")
    dest = os.path.join(cfg["backup_dir"], safe, ts)
    os.makedirs(dest, exist_ok=True)
    files = {}
    for rel in SESSION_FILES:
        src = os.path.join(path, rel)
        if os.path.isfile(src):
            d = os.path.join(dest, rel)
            os.makedirs(os.path.dirname(d), exist_ok=True)
            shutil.copy2(src, d)
            files[rel] = {"sha256": sha256_file(d), "size": os.path.getsize(d)}
    for rel in SESSION_DIRS:
        src = os.path.join(path, rel)
        if os.path.isdir(src):
            d = os.path.join(dest, rel)
            shutil.copytree(src, d)
            for root, _, fns in os.walk(d):
                for fn in fns:
                    fp = os.path.join(root, fn)
                    files[os.path.relpath(fp, dest)] = {"sha256": sha256_file(fp), "size": os.path.getsize(fp)}
        elif os.path.isfile(src):
            d = os.path.join(dest, rel)
            os.makedirs(os.path.dirname(d), exist_ok=True)
            shutil.copy2(src, d)
            files[rel] = {"sha256": sha256_file(d), "size": os.path.getsize(d)}
    manifest = {"profile": name, "path": path, "snapshot_at": now_iso(), "files": files}
    if entry is not None:
        manifest["check"] = check_profile(name, path, entry, cfg)
    with open(os.path.join(dest, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)
    # prune old snapshots (timestamp dirs only; pre-restore copies are kept)
    keep = cfg.get("keep_snapshots", 5)
    parent = os.path.join(cfg["backup_dir"], safe)
    snaps = sorted(d for d in os.listdir(parent)
                   if os.path.isdir(os.path.join(parent, d)) and d[:1].isdigit())
    for old in snaps[:-keep] if keep > 0 else []:
        shutil.rmtree(os.path.join(parent, old), ignore_errors=True)
    return manifest


def list_snapshots(cfg, name):
    safe = name.replace("/", "__")
    parent = os.path.join(cfg["backup_dir"], safe)
    if not os.path.isdir(parent):
        return []
    return sorted(d for d in os.listdir(parent)
                  if os.path.isdir(os.path.join(parent, d)) and d[:1].isdigit())


def chrome_running_for(profile_path, user_data_dir=None):
    """True if a real Chrome/Chromium main process uses this profile's user-data-dir.
    Filters to Chrome binaries by argv0 basename (never matches grep pipelines)."""
    udd = user_data_dir or os.path.dirname(profile_path)
    try:
        out = subprocess.run(["pgrep", "-af", "chrom[e]"], capture_output=True, text=True, timeout=10).stdout
    except Exception:
        return False
    for line in out.splitlines():
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        argv0 = parts[1].split(None, 1)[0]
        base = os.path.basename(argv0)
        if base not in ("google-chrome", "google-chrome-stable", "chrome", "chromium", "chromium-browser"):
            continue
        if f"--user-data-dir={udd}" in parts[1] and "--type=" not in parts[1]:
            return True
    return False


def restore_profile(name, path, cfg, at=None, force=False):
    snaps = list_snapshots(cfg, name)
    if not snaps:
        return {"ok": False, "detail": f"no snapshots for {name}"}
    ts = at or snaps[-1]
    if ts not in snaps:
        return {"ok": False, "detail": f"snapshot {ts} not found (have {snaps})"}
    if not force and chrome_running_for(path):
        return {"ok": False, "detail": "Chrome is running for this profile; close it first or use --force"}
    safe = name.replace("/", "__")
    src_root = os.path.join(cfg["backup_dir"], safe, ts)
    # pre-restore copy of current state
    pre = os.path.join(cfg["backup_dir"], safe, "pre-restore-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ"))
    os.makedirs(pre, exist_ok=True)
    for rel in SESSION_FILES + SESSION_DIRS:
        src = os.path.join(path, rel)
        if os.path.isfile(src):
            d = os.path.join(pre, rel); os.makedirs(os.path.dirname(d), exist_ok=True); shutil.copy2(src, d)
        elif os.path.isdir(src):
            shutil.copytree(src, os.path.join(pre, rel))
    restored = []
    for root, _, fns in os.walk(src_root):
        for fn in fns:
            if fn == "manifest.json":
                continue
            fp = os.path.join(root, fn)
            rel = os.path.relpath(fp, src_root)
            d = os.path.join(path, rel)
            os.makedirs(os.path.dirname(d), exist_ok=True)
            shutil.copy2(fp, d)
            restored.append(rel)
    return {"ok": True, "detail": f"restored {len(restored)} files from {ts}", "pre_restore": pre}


def cdp_close(port, timeout=10):
    """Graceful Browser.close via CDP websocket (minimal WS client, stdlib only)."""
    import base64, socket as sock
    try:
        import urllib.request
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=5) as r:
            info = json.load(r)
        ws_url = info.get("webSocketDebuggerUrl", "")
        if not ws_url:
            return False
        # parse ws://127.0.0.1:PORT/path
        rest = ws_url[5:]
        hostport, _, path = rest.partition("/")
        host, _, prt = hostport.partition(":")
        s = sock.create_connection((host, int(prt)), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (f"GET /{path} HTTP/1.1\r\nHost: {hostport}\r\nUpgrade: websocket\r\n"
               f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n")
        s.sendall(req.encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = s.recv(4096)
            if not chunk:
                return False
            resp += chunk
        if b" 101" not in resp.split(b"\r\n")[0]:
            return False
        payload = json.dumps({"id": 1, "method": "Browser.close"}).encode()
        mask = os.urandom(4)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        ln = len(payload)
        header = bytes([0x81, 0x80 | ln]) if ln < 126 else bytes([0x81, 0x80 | 126]) + ln.to_bytes(2, "big")
        s.sendall(header + mask + masked)
        time.sleep(0.5)
        s.close()
        return True
    except Exception:
        return False


def sigterm_profile_chrome(profile_path, user_data_dir=None):
    udd = user_data_dir or os.path.dirname(profile_path)
    try:
        out = subprocess.run(["pgrep", "-af", "chrom[e]"], capture_output=True, text=True, timeout=10).stdout
    except Exception:
        return False
    sent = False
    for line in out.splitlines():
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        argv0 = parts[1].split(None, 1)[0]
        if os.path.basename(argv0) not in ("google-chrome", "google-chrome-stable", "chrome", "chromium", "chromium-browser"):
            continue
        if f"--user-data-dir={udd}" in parts[1] and "--type=" not in parts[1]:
            try:
                os.kill(int(parts[0]), signal.SIGTERM)
                sent = True
            except Exception:
                pass
    return sent


def cmd_check(cfg, args):
    results = [check_profile(n, p, e, cfg) for n, p, e in discover_profiles(cfg)]
    if args.json:
        print(json.dumps({"checked_at": now_iso(), "profiles": results}, indent=2))
    else:
        for r in results:
            for s in r["sites"]:
                print(f"{r['profile']:<28} {s['site']:<14} {s['verdict']:<11} {s['detail']}")
    bad = any(s["verdict"] in ("LOGGED_OUT", "NO_DB", "ERROR") for r in results for s in r["sites"])
    return 1 if bad else 0


def cmd_snapshot(cfg, args):
    n = 0
    for name, path, entry in discover_profiles(cfg):
        if args.profile and args.profile not in (name, entry["name"]):
            continue
        if not os.path.isdir(path):
            print(f"SKIP {name}: profile dir missing ({path})")
            continue
        m = snapshot_profile(name, path, cfg, entry)
        verdicts = ",".join(f"{s['site']}={s['verdict']}" for s in m.get("check", {}).get("sites", []))
        print(f"SNAPSHOT {name} files={len(m['files'])} [{verdicts}]")
        n += 1
    return 0 if n else 1


def cmd_restore(cfg, args):
    for name, path, entry in discover_profiles(cfg):
        if args.profile in (name, entry["name"]):
            r = restore_profile(name, path, cfg, at=args.at, force=args.force)
            print(("OK " if r["ok"] else "FAIL ") + f"{name}: {r['detail']}")
            return 0 if r["ok"] else 1
    print(f"profile not found: {args.profile}")
    return 2


def cmd_safe_restart(cfg, args):
    target = None
    for name, path, entry in discover_profiles(cfg):
        if args.profile in (name, entry["name"]):
            target = (name, path, entry)
            break
    if not target:
        print(f"profile not found: {args.profile}")
        return 2
    name, path, entry = target
    pre = check_profile(name, path, entry, cfg)
    pre_rank = {s["site"]: verdict_rank(s["verdict"]) for s in pre["sites"]}
    m = snapshot_profile(name, path, cfg, entry)
    print(f"snapshot taken ({len(m['files'])} files)")
    port = entry.get("cdp_port")
    closed = False
    if port:
        closed = cdp_close(port)
        print(f"CDP Browser.close on :{port}: {'sent' if closed else 'failed'}")
    if not closed:
        sent = sigterm_profile_chrome(path, expand(entry["user_data_dir"]))
        print(f"SIGTERM to profile Chrome: {'sent' if sent else 'no process found'}")
    for _ in range(20):
        if not chrome_running_for(path, expand(entry["user_data_dir"])):
            break
        time.sleep(0.5)
    if args.cmd:
        print(f"running restart command: {' '.join(args.cmd)}")
        rc = subprocess.run(args.cmd).returncode
        print(f"restart command exit={rc}")
    time.sleep(args.settle)
    post = check_profile(name, path, entry, cfg)
    degraded = [s for s in post["sites"] if verdict_rank(s["verdict"]) < pre_rank.get(s["site"], 0)
                and s["verdict"] in ("LOGGED_OUT", "NO_DB")]
    for s in post["sites"]:
        print(f"{name} {s['site']} {s['verdict']} {s['detail']}")
    if degraded:
        print(f"DEGRADED after restart: {[s['site'] for s in degraded]} — restoring snapshot")
        # Chrome may be running again after restart; close before restore.
        if port:
            cdp_close(port)
        sigterm_profile_chrome(path, expand(entry["user_data_dir"]))
        for _ in range(20):
            if not chrome_running_for(path, expand(entry["user_data_dir"])):
                break
            time.sleep(0.5)
        r = restore_profile(name, path, cfg)
        print(("OK " if r["ok"] else "FAIL ") + r["detail"])
        print("NOTE: snapshot restored; relaunch Chrome to verify the session.")
        return 0 if r["ok"] else 1
    print("sessions intact after restart")
    return 0


def cmd_watch(cfg, args):
    state_file = os.path.join(cfg["backup_dir"], "watch-state.json")
    os.makedirs(cfg["backup_dir"], exist_ok=True)
    prev = {}
    if os.path.exists(state_file):
        try:
            prev = json.load(open(state_file))
        except Exception:
            prev = {}
    print(f"watch: interval={args.interval}s profiles={len(discover_profiles(cfg))}")
    while True:
        results = [check_profile(n, p, e, cfg) for n, p, e in discover_profiles(cfg)]
        cur = {}
        alerts = []
        for r in results:
            for s in r["sites"]:
                key = f"{r['profile']}|{s['site']}"
                cur[key] = s["verdict"]
                old = prev.get(key)
                if old and verdict_rank(s["verdict"]) < verdict_rank(old) and s["verdict"] in ("LOGGED_OUT", "NO_DB"):
                    alerts.append({"at": now_iso(), "profile": r["profile"], "site": s["site"],
                                   "from": old, "to": s["verdict"], "detail": s["detail"]})
                    print(f"ALERT {r['profile']} {s['site']}: {old} -> {s['verdict']} ({s['detail']})")
                elif old != s["verdict"]:
                    print(f"{r['profile']} {s['site']}: {old or '-'} -> {s['verdict']}")
        if alerts:
            with open(os.path.join(cfg["backup_dir"], "alerts.jsonl"), "a") as f:
                for a in alerts:
                    f.write(json.dumps(a) + "\n")
            if args.alert_cmd:
                subprocess.run(args.alert_cmd + [json.dumps(alerts)], timeout=60)
        # daily healthy snapshot
        today = datetime.now(timezone.utc).strftime("%Y%m%d")
        if prev.get("_snapshot_day") != today:
            healthy = all(s["verdict"] in ("OK", "EXPIRING") for r in results for s in r["sites"])
            if healthy:
                for n, p, e in discover_profiles(cfg):
                    if os.path.isdir(p):
                        snapshot_profile(n, p, cfg, e)
                cur["_snapshot_day"] = today
                print("daily healthy snapshot taken")
        prev = cur
        with open(state_file, "w") as f:
            json.dump(prev, f, indent=2)
        if args.once:
            return 1 if alerts else 0
        time.sleep(args.interval)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="session-keeper", description="Keep browser logins alive: check, snapshot, restore, safe-restart, watch.")
    ap.add_argument("--config", required=True, help="JSON config path")
    sub = ap.add_subparsers(dest="command", required=True)
    c = sub.add_parser("check"); c.add_argument("--json", action="store_true")
    s = sub.add_parser("snapshot"); s.add_argument("--profile")
    r = sub.add_parser("restore"); r.add_argument("--profile", required=True); r.add_argument("--at"); r.add_argument("--force", action="store_true")
    sr = sub.add_parser("safe-restart"); sr.add_argument("--profile", required=True); sr.add_argument("--settle", type=float, default=5.0); sr.add_argument("cmd", nargs=argparse.REMAINDER)
    w = sub.add_parser("watch"); w.add_argument("--interval", type=int, default=900); w.add_argument("--once", action="store_true"); w.add_argument("--alert-cmd", nargs=argparse.REMAINDER)
    args = ap.parse_args(argv)
    if getattr(args, "cmd", None) and args.cmd and args.cmd[0] == "--":
        args.cmd = args.cmd[1:]
    if getattr(args, "alert_cmd", None) and args.alert_cmd and args.alert_cmd[0] == "--":
        args.alert_cmd = args.alert_cmd[1:]
    try:
        cfg = load_config(args.config)
    except Exception as e:
        print(f"config error: {e}", file=sys.stderr)
        return 2
    return {"check": cmd_check, "snapshot": cmd_snapshot, "restore": cmd_restore,
            "safe-restart": cmd_safe_restart, "watch": cmd_watch}[args.command](cfg, args)


if __name__ == "__main__":
    sys.exit(main())
