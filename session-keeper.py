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
    "google": {"hosts": [".google.com"], "cookies": ["SID", "HSID", "SSID", "APISID", "SAPISID", "__Secure-1PSID", "__Secure-3PSID", "GMAIL_AT", "__Secure-OSID", "OSID"],
               "deep_url": "https://accounts.google.com/ServiceLogin?passive=1209600&continue=https://mail.google.com/mail/u/0/&followup=https://mail.google.com/mail/u/0/&service=mail",
               "deep_js": "(function(){var h=location.href;if(h.indexOf('mail.google.com/mail/')>-1)return JSON.stringify({s:1,d:'mail inbox'});if(h.indexOf('accounts.google.com')>-1)return JSON.stringify({s:0,d:'signin page'});return JSON.stringify({s:-1,d:h});})()",
               "warmup_url": "https://mail.google.com/mail/u/0/",
               "login_url": "https://accounts.google.com/ServiceLogin?continue=https://mail.google.com/mail/u/0/&service=mail"},
    "x": {"hosts": [".x.com", ".twitter.com"], "cookies": ["auth_token"],
          "deep_url": "https://x.com/home",
          "deep_js": "(function(){if(document.querySelector('[data-testid=\"SideNav_AccountSwitcher_Button\"]'))return JSON.stringify({s:1,d:'home timeline'});if(location.href.indexOf('/i/flow/login')>-1)return JSON.stringify({s:0,d:'login flow'});return JSON.stringify({s:-1,d:location.href});})()",
          "warmup_url": "https://x.com/home",
          "login_url": "https://x.com/i/flow/login"},
    "telegram-web": {"hosts": [".telegram.org"], "cookies": [],
                     "storage_markers": ["auth_key", "dc2_auth_key", "dc4_auth_key", "dc5_auth_key"],
                     "deep_url": "https://web.telegram.org/k/",
                     "deep_js": "(function(){try{var k=Object.keys(localStorage).filter(function(x){return x.indexOf('auth_key')>-1;});if(k.length)return JSON.stringify({s:1,d:'auth_key present'});}catch(e){}return JSON.stringify({s:-1,d:location.href});})()",
                     "warmup_url": "https://web.telegram.org/k/",
                     "login_url": "https://web.telegram.org/k/"},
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



# ------------------------------------------------------------- CDP deep check
# Cookie checks prove session material exists locally. Deep checks ask the
# server: navigate a background tab (in the right profile's browser
# context) to the service and read the verdict from the live page. This
# catches server-side sign-outs (e.g. Google IP/device security sign-out)
# that cookie checks cannot see.

import base64 as _b64
import socket as _sock
import struct as _struct
import urllib.request as _urlreq


class CDPError(Exception):
    pass


class CDPClient:
    """Minimal CDP client over websocket (stdlib only, flatten sessions)."""

    def __init__(self, port, timeout=30):
        self.port = port
        self.timeout = timeout
        self._id = 0
        self._buf = b""
        with _urlreq.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=5) as r:
            info = json.load(r)
        ws_url = info.get("webSocketDebuggerUrl", "")
        if not ws_url:
            raise CDPError("no webSocketDebuggerUrl")
        rest = ws_url[5:] if ws_url.startswith("ws://") else ws_url
        hostport, _, path = rest.partition("/")
        host, _, prt = hostport.partition(":")
        self.sock = _sock.create_connection((host, int(prt)), timeout=timeout)
        key = _b64.b64encode(os.urandom(16)).decode()
        req = (f"GET /{path} HTTP/1.1\r\nHost: {hostport}\r\nUpgrade: websocket\r\n"
               f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n")
        self.sock.sendall(req.encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise CDPError("ws handshake closed")
            resp += chunk
        if b" 101" not in resp.split(b"\r\n")[0]:
            raise CDPError("ws handshake failed")
        self._buf = resp.split(b"\r\n\r\n", 1)[1]

    def _send_frame(self, payload):
        mask = os.urandom(4)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        ln = len(payload)
        if ln < 126:
            header = bytes([0x81, 0x80 | ln])
        elif ln < 65536:
            header = bytes([0x81, 0x80 | 126]) + ln.to_bytes(2, "big")
        else:
            header = bytes([0x81, 0x80 | 127]) + ln.to_bytes(8, "big")
        self.sock.sendall(header + mask + masked)

    def _recv_exact(self, n):
        while len(self._buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise CDPError("ws closed")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def _recv_msg(self):
        payload = b""
        while True:
            h = self._recv_exact(2)
            fin = h[0] & 0x80
            op = h[0] & 0x0F
            ln = h[1] & 0x7F
            if ln == 126:
                ln = int.from_bytes(self._recv_exact(2), "big")
            elif ln == 127:
                ln = int.from_bytes(self._recv_exact(8), "big")
            data = self._recv_exact(ln) if ln else b""
            if op == 9:  # ping -> pong
                mask = os.urandom(4)
                masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
                self.sock.sendall(bytes([0x8A, 0x80 | len(data)]) + mask + masked)
                continue
            if op == 8:
                raise CDPError("ws close frame")
            payload += data
            if fin:
                return payload.decode("utf-8", "replace")

    def call(self, method, params=None, session_id=None):
        self._id += 1
        mid = self._id
        msg = {"id": mid, "method": method, "params": params or {}}
        if session_id:
            msg["sessionId"] = session_id
        self._send_frame(json.dumps(msg).encode())
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            raw = self._recv_msg()
            try:
                obj = json.loads(raw)
            except Exception:
                continue
            if obj.get("id") == mid:
                if "error" in obj:
                    raise CDPError(f"{method}: {obj['error']}")
                return obj.get("result", {})
        raise CDPError(f"{method}: timeout")

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


def _cdp_evaluate(cdp, session_id, expr):
    r = cdp.call("Runtime.evaluate", {"expression": expr, "returnByValue": True}, session_id)
    res = r.get("result", {})
    if r.get("exceptionDetails"):
        return None
    return res.get("value")


def _cdp_open(cdp, url, context_id=None):
    params = {"url": url, "background": True}
    if context_id:
        params["browserContextId"] = context_id
    r = cdp.call("Target.createTarget", params)
    tid = r["targetId"]
    att = cdp.call("Target.attachToTarget", {"targetId": tid, "flatten": True})
    sid = att["sessionId"]
    cdp.call("Page.enable", {}, sid)
    return tid, sid


def _cdp_profile_context(cdp, profile_path):
    """Map browser contexts to profile dirs via chrome://version; return context id for profile_path."""
    r = cdp.call("Target.getTargets")
    contexts = []
    for t in r.get("targetInfos", []):
        ctx = t.get("browserContextId")
        if ctx and ctx not in contexts:
            contexts.append(ctx)
    want = os.path.basename(profile_path.rstrip("/"))
    for ctx in contexts:
        tid = sid = None
        try:
            tid, sid = _cdp_open(cdp, "chrome://version", ctx)
            value = None
            for _ in range(24):
                txt = _cdp_evaluate(cdp, sid, "document.body ? document.body.innerText : ''") or ""
                for line in txt.splitlines():
                    if line.startswith("Profile Path"):
                        parts = line.split("\t", 1)
                        if len(parts) > 1 and parts[1].strip():
                            value = parts[1].strip()
                if value:
                    break
                time.sleep(0.5)
            if value and os.path.basename(value.rstrip("/")) == want:
                return ctx
        except Exception:
            pass
        finally:
            if tid:
                try:
                    cdp.call("Target.closeTarget", {"targetId": tid})
                except Exception:
                    pass
    return None


def deep_check_profile(name, path, entry, cfg, sites=None, timeout=25):
    """Server-side session verdicts via CDP. Verdicts: SIGNED_IN / SIGNED_OUT / NOT_RUNNING / ERROR."""
    port = entry.get("cdp_port")
    sites = sites or entry.get("sites", [])
    out = []
    if not port:
        return [{"site": s, "verdict": "ERROR", "detail": "no cdp_port in config"} for s in sites]
    try:
        cdp = CDPClient(port)
    except Exception as e:
        return [{"site": s, "verdict": "NOT_RUNNING", "detail": f"CDP unreachable: {e}"} for s in sites]
    try:
        ctx = _cdp_profile_context(cdp, path)
        if ctx is None:
            return [{"site": s, "verdict": "NOT_RUNNING", "detail": "profile window not open in this browser"} for s in sites]
        for sname in sites:
            site = cfg["_sites"].get(sname, {})
            url, js = site.get("deep_url"), site.get("deep_js")
            if not url or not js:
                out.append({"site": sname, "verdict": "ERROR", "detail": "no deep probe defined"})
                continue
            tid = sid = None
            verdict, detail = "ERROR", "probe timeout"
            try:
                tid, sid = _cdp_open(cdp, url, ctx)
                deadline = time.time() + timeout
                while time.time() < deadline:
                    val = _cdp_evaluate(cdp, sid, js)
                    if val:
                        try:
                            obj = json.loads(val)
                        except Exception:
                            obj = {}
                        if obj.get("s") == 1:
                            verdict, detail = "SIGNED_IN", obj.get("d", "")
                            break
                        if obj.get("s") == 0:
                            verdict, detail = "SIGNED_OUT", obj.get("d", "")
                            break
                    time.sleep(1)
            except Exception as e:
                verdict, detail = "ERROR", str(e)[:120]
            finally:
                if tid:
                    try:
                        cdp.call("Target.closeTarget", {"targetId": tid})
                    except Exception:
                        pass
            out.append({"site": sname, "verdict": verdict, "detail": detail})
        return out
    finally:
        cdp.close()


def warmup_profile(name, path, entry, cfg, settle=4):
    """Visit each site's warmup URL in a background tab: triggers cookie
    rotation while Chrome is alive so snapshots capture fresh cookies
    (stale on-disk cookies after an unclean kill are a top cause of
    'signed out after restart')."""
    port = entry.get("cdp_port")
    if not port:
        return {"ok": False, "detail": "no cdp_port"}
    try:
        cdp = CDPClient(port)
    except Exception as e:
        return {"ok": False, "detail": f"CDP unreachable: {e}"}
    visited = []
    try:
        ctx = _cdp_profile_context(cdp, path)
        if ctx is None:
            return {"ok": False, "detail": "profile window not open"}
        for sname in entry.get("sites", []):
            site = cfg["_sites"].get(sname, {})
            url = site.get("warmup_url") or site.get("deep_url")
            if not url:
                continue
            tid = sid = None
            try:
                tid, sid = _cdp_open(cdp, url, ctx)
                time.sleep(settle)
                visited.append(sname)
            except Exception:
                pass
            finally:
                if tid:
                    try:
                        cdp.call("Target.closeTarget", {"targetId": tid})
                    except Exception:
                        pass
        time.sleep(2)  # let cookie writes commit
        return {"ok": True, "detail": f"warmed: {','.join(visited)}"}
    finally:
        cdp.close()


def capture_chrome_cmdline(user_data_dir):
    """Main Chrome process cmdline for a user-data-dir (for relaunch after restore)."""
    try:
        out = subprocess.run(["pgrep", "-af", "chrom[e]"], capture_output=True, text=True, timeout=10).stdout
    except Exception:
        return None
    for line in out.splitlines():
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        argv0 = parts[1].split(None, 1)[0]
        if os.path.basename(argv0) not in ("google-chrome", "google-chrome-stable", "chrome", "chromium", "chromium-browser"):
            continue
        if f"--user-data-dir={user_data_dir}" in parts[1] and "--type=" not in parts[1]:
            return parts[1]
    return None


def latest_good_snapshot(cfg, name, site):
    """Latest snapshot whose manifest check had site OK/EXPIRING (or SIGNED_IN)."""
    safe = name.replace("/", "__")
    for ts in reversed(list_snapshots(cfg, name)):
        mf = os.path.join(cfg["backup_dir"], safe, ts, "manifest.json")
        try:
            m = json.load(open(mf))
        except Exception:
            continue
        for s in m.get("check", {}).get("sites", []):
            if s["site"] == site and s["verdict"] in ("OK", "EXPIRING", "SIGNED_IN"):
                return ts
    return None


def close_profile_chrome(path, entry):
    port = entry.get("cdp_port")
    if port:
        cdp_close(port)
    sigterm_profile_chrome(path, expand(entry["user_data_dir"]))
    for _ in range(30):
        if not chrome_running_for(path, expand(entry["user_data_dir"])):
            return True
        time.sleep(0.5)
    return False


def relaunch_profile(entry, captured_cmdline=None):
    cmd = entry.get("launch_cmd")
    if cmd:
        subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        return "launch_cmd"
    if captured_cmdline:
        subprocess.Popen(captured_cmdline, shell=True, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
        return "captured cmdline"
    return None


def recover_profile(name, path, entry, cfg):
    """Recovery ladder for a signed-out session:
    1) restore latest good snapshot (fixes local corruption / stale cookies)
    2) relaunch + deep-check again
    3) still out -> server-side sign-out: open the login page, alert for manual login
    Returns dict with outcome: RECOVERED / NEEDS_MANUAL_LOGIN / NOT_RUNNING / ERROR."""
    deep = deep_check_profile(name, path, entry, cfg)
    bad = [d for d in deep if d["verdict"] == "SIGNED_OUT"]
    if not bad:
        return {"outcome": "OK", "detail": "no signed-out sites", "deep": deep}
    if all(d["verdict"] == "NOT_RUNNING" for d in deep):
        return {"outcome": "NOT_RUNNING", "detail": "profile not running; launch it first", "deep": deep}
    captured = capture_chrome_cmdline(expand(entry["user_data_dir"]))
    results = []
    for d in bad:
        site = d["site"]
        ts = latest_good_snapshot(cfg, name, site)
        if not ts:
            results.append({"site": site, "step": "no-good-snapshot"})
            continue
        close_profile_chrome(path, entry)
        r = restore_profile(name, path, cfg, at=ts)
        results.append({"site": site, "step": f"restored {ts}", "ok": r["ok"]})
        relaunch_profile(entry, captured)
        time.sleep(6)
        deep2 = deep_check_profile(name, path, entry, cfg, sites=[site])
        v = deep2[0]["verdict"] if deep2 else "ERROR"
        results.append({"site": site, "step": f"deep-check after restore: {v}"})
        if v == "SIGNED_IN":
            snapshot_profile(name, path, cfg, entry)
            results.append({"site": site, "step": "recovered; fresh snapshot taken"})
        else:
            # server-side sign-out: prepare manual login page
            login_url = cfg["_sites"].get(site, {}).get("login_url")
            port = entry.get("cdp_port")
            if login_url and port:
                try:
                    cdp = CDPClient(port)
                    ctx = _cdp_profile_context(cdp, path)
                    if ctx:
                        cdp.call("Target.createTarget", {"url": login_url, "browserContextId": ctx})
                    cdp.close()
                except Exception:
                    pass
            results.append({"site": site, "step": "login page opened; manual login needed",
                            "account": entry.get("account", "")})
    still_bad = any(r.get("step", "").startswith("login page") or r.get("step") == "no-good-snapshot" for r in results)
    return {"outcome": "NEEDS_MANUAL_LOGIN" if still_bad else "RECOVERED", "steps": results, "deep": deep}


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
    port = entry.get("cdp_port")
    if port:
        w = warmup_profile(name, path, entry, cfg)
        print(f"warmup: {w['detail']}")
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
    # Snapshot AFTER graceful close: cookie DB is flushed, rotated cookies included.
    m = snapshot_profile(name, path, cfg, entry)
    print(f"snapshot taken after close ({len(m['files'])} files)")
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
        # Deep (server-side) verdicts for running profiles with CDP: catches
        # Google-style server sign-outs that cookie checks cannot see.
        deep_map = {}
        for n, p, e in discover_profiles(cfg):
            if e.get("cdp_port") and chrome_running_for(p, expand(e["user_data_dir"])):
                for d in deep_check_profile(n, p, e, cfg):
                    if d["verdict"] in ("SIGNED_IN", "SIGNED_OUT"):
                        deep_map[f"{n}|{d['site']}"] = d
        cur = {}
        alerts = []
        for r in results:
            for s in r["sites"]:
                key = f"{r['profile']}|{s['site']}"
                deep = deep_map.get(key)
                eff = s["verdict"]
                if deep:
                    eff = "OK" if deep["verdict"] == "SIGNED_IN" else "LOGGED_OUT"
                    s = dict(s, detail=f"deep: {deep['detail']}")
                cur[key] = eff
                old = prev.get(key)
                if old and verdict_rank(eff) < verdict_rank(old) and eff in ("LOGGED_OUT", "NO_DB"):
                    alerts.append({"at": now_iso(), "profile": r["profile"], "site": s["site"],
                                   "from": old, "to": eff, "detail": s["detail"]})
                    print(f"ALERT {r['profile']} {s['site']}: {old} -> {eff} ({s['detail']})")
                    # Recovery ladder, once per transition.
                    for n2, p2, e2 in discover_profiles(cfg):
                        if n2 == r["profile"]:
                            rec = recover_profile(n2, p2, e2, cfg)
                            print(f"RECOVER {n2}: {rec['outcome']}")
                            if rec["outcome"] == "RECOVERED":
                                cur[key] = "OK"
                            elif rec["outcome"] == "NEEDS_MANUAL_LOGIN":
                                alerts.append({"at": now_iso(), "profile": n2, "site": s["site"],
                                               "kind": "needs-manual-login", "account": e2.get("account", "")})
                            break
                elif old != eff:
                    print(f"{r['profile']} {s['site']}: {old or '-'} -> {eff}")
                    if eff == "OK" and old in ("LOGGED_OUT", "NO_DB"):
                        for n2, p2, e2 in discover_profiles(cfg):
                            if n2 == r["profile"] and os.path.isdir(p2):
                                snapshot_profile(n2, p2, cfg, e2)
                                print(f"RECOVERED {n2} {s['site']}: fresh snapshot taken")
                                break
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



def cmd_deep_check(cfg, args):
    results = []
    for name, path, entry in discover_profiles(cfg):
        if args.profile and args.profile not in (name, entry["name"]):
            continue
        deep = deep_check_profile(name, path, entry, cfg)
        results.append({"profile": name, "deep": deep})
        if not args.json:
            for d in deep:
                print(f"{name:<28} {d['site']:<14} {d['verdict']:<12} {d['detail']}")
    if args.json:
        print(json.dumps({"checked_at": now_iso(), "profiles": results}, indent=2))
    bad = any(d["verdict"] == "SIGNED_OUT" for r in results for d in r["deep"])
    return 1 if bad else 0


def cmd_warmup(cfg, args):
    n = 0
    for name, path, entry in discover_profiles(cfg):
        if args.profile and args.profile not in (name, entry["name"]):
            continue
        w = warmup_profile(name, path, entry, cfg)
        print(f"{name}: {w['detail']}")
        if w["ok"]:
            n += 1
            if args.snapshot:
                m = snapshot_profile(name, path, cfg, entry)
                print(f"  snapshot after warmup ({len(m['files'])} files)")
    return 0 if n else 1


def cmd_recover(cfg, args):
    for name, path, entry in discover_profiles(cfg):
        if args.profile in (name, entry["name"]):
            r = recover_profile(name, path, entry, cfg)
            print(f"{name}: {r['outcome']}")
            for st in r.get("steps", []):
                print(f"  {st.get('site')}: {st.get('step')}" + (f" (account: {st['account']})" if st.get("account") else ""))
            if r["outcome"] == "NEEDS_MANUAL_LOGIN":
                with open(os.path.join(cfg["backup_dir"], "alerts.jsonl"), "a") as f:
                    f.write(json.dumps({"at": now_iso(), "profile": name, "kind": "needs-manual-login",
                                        "account": entry.get("account", ""), "steps": r.get("steps", [])}) + "\n")
            return 0 if r["outcome"] in ("OK", "RECOVERED") else 1
    print(f"profile not found: {args.profile}")
    return 2

def main(argv=None):
    ap = argparse.ArgumentParser(prog="session-keeper", description="Keep browser logins alive: check, snapshot, restore, safe-restart, watch.")
    ap.add_argument("--config", required=True, help="JSON config path")
    sub = ap.add_subparsers(dest="command", required=True)
    c = sub.add_parser("check"); c.add_argument("--json", action="store_true")
    s = sub.add_parser("snapshot"); s.add_argument("--profile")
    r = sub.add_parser("restore"); r.add_argument("--profile", required=True); r.add_argument("--at"); r.add_argument("--force", action="store_true")
    sr = sub.add_parser("safe-restart"); sr.add_argument("--profile", required=True); sr.add_argument("--settle", type=float, default=5.0); sr.add_argument("cmd", nargs=argparse.REMAINDER)
    w = sub.add_parser("watch"); w.add_argument("--interval", type=int, default=900); w.add_argument("--once", action="store_true"); w.add_argument("--alert-cmd", nargs=argparse.REMAINDER)
    dc = sub.add_parser("deep-check"); dc.add_argument("--profile"); dc.add_argument("--json", action="store_true")
    wu = sub.add_parser("warmup"); wu.add_argument("--profile"); wu.add_argument("--snapshot", action="store_true")
    rc = sub.add_parser("recover"); rc.add_argument("--profile", required=True)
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
            "safe-restart": cmd_safe_restart, "watch": cmd_watch,
            "deep-check": cmd_deep_check, "warmup": cmd_warmup, "recover": cmd_recover}[args.command](cfg, args)


if __name__ == "__main__":
    sys.exit(main())
