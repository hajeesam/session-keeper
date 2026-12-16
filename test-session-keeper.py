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


# ---- Mock CDP server for deep-check / warmup / recover tests ----
import base64, hashlib, socket, threading

class MockCDP:
    """Scenario: dict site->1/0/-1, or callable(site)->s. Records created targets."""
    def __init__(self, scenario, profile_dir_name="Profile 1"):
        self.scenario = scenario
        self.profile_dir_name = profile_dir_name
        self.created = []
        self.targets = {}
        self._tid = 0
        self.sock = socket.socket(); self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0)); self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True); self.thread.start()

    def _serve(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except Exception:
                return
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, c):
        try:
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = c.recv(4096)
                if not chunk: return
                data += chunk
            head = data.split(b"\r\n\r\n")[0].decode("latin1")
            if "Upgrade: websocket" in head:
                key = [l.split(":", 1)[1].strip() for l in head.split("\r\n") if l.lower().startswith("sec-websocket-key")][0]
                accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
                c.sendall(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n".encode())
                buf = data.split(b"\r\n\r\n", 1)[1]
                self._ws_loop(c, buf)
            else:
                body = json.dumps({"webSocketDebuggerUrl": f"ws://127.0.0.1:{self.port}/devtools/browser/mock"}).encode()
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
        except Exception:
            pass
        finally:
            try: c.close()
            except Exception: pass

    def _read_frame(self, c, buf):
        while len(buf) < 2:
            chunk = c.recv(65536)
            if not chunk: raise ConnectionError
            buf += chunk
        ln = buf[1] & 0x7F; off = 2
        if ln == 126:
            while len(buf) < off + 2: buf += c.recv(65536)
            ln = int.from_bytes(buf[off:off+2], "big"); off += 2
        elif ln == 127:
            while len(buf) < off + 8: buf += c.recv(65536)
            ln = int.from_bytes(buf[off:off+8], "big"); off += 8
        masked = buf[1] & 0x80
        mask = b""
        if masked:
            while len(buf) < off + 4: buf += c.recv(65536)
            mask = buf[off:off+4]; off += 4
        while len(buf) < off + ln: buf += c.recv(65536)
        payload = buf[off:off+ln]; buf = buf[off+ln:]
        if masked:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return payload, buf

    def _send(self, c, obj):
        payload = json.dumps(obj).encode()
        ln = len(payload)
        if ln < 126: header = bytes([0x81, ln])
        elif ln < 65536: header = bytes([0x81, 126]) + ln.to_bytes(2, "big")
        else: header = bytes([0x81, 127]) + ln.to_bytes(8, "big")
        c.sendall(header + payload)

    def _site_of(self, url):
        if "google" in url or "mail" in url: return "google"
        if "x.com" in url: return "x"
        if "telegram" in url: return "telegram-web"
        return "?"

    def _ws_loop(self, c, buf):
        sessions = {}
        while True:
            payload, buf = self._read_frame(c, buf)
            msg = json.loads(payload)
            mid, method, params = msg.get("id"), msg.get("method"), msg.get("params", {})
            sid = msg.get("sessionId")
            result = {}
            if method == "Target.getTargets":
                result = {"targetInfos": [{"targetId": "t0", "type": "page", "url": "about:blank", "browserContextId": "ctx1"}]}
            elif method == "Target.createTarget":
                self._tid += 1
                tid = f"t{self._tid}"
                self.targets[tid] = params.get("url", "")
                self.created.append(params.get("url", ""))
                result = {"targetId": tid}
            elif method == "Target.attachToTarget":
                sessions[params["targetId"]] = f"s-{params['targetId']}"
                result = {"sessionId": sessions[params["targetId"]]}
            elif method == "Target.closeTarget":
                result = {"success": True}
            elif method == "Page.enable":
                result = {}
            elif method == "Browser.close":
                result = {}
            elif method == "Runtime.evaluate":
                tid = (sid or "").replace("s-", "")
                url = self.targets.get(tid, "")
                expr = params.get("expression", "")
                if "innerText" in expr and "version" in url:
                    val = f"Google Chrome\t159\nProfile Path\t/fixture/{self.profile_dir_name}\n"
                else:
                    site = self._site_of(url)
                    sc = self.scenario(site) if callable(self.scenario) else self.scenario.get(site, -1)
                    val = json.dumps({"s": sc, "d": "mock"})
                result = {"result": {"type": "string", "value": val}}
            resp = {"id": mid, "result": result}
            if sid: resp["sessionId"] = sid
            self._send(c, resp)

# T20-T22: deep-check verdicts
mock = MockCDP({"google": 1, "x": 0, "telegram-web": 1})
entry = {"name": "t1", "user_data_dir": os.path.join(TMP, "udd"), "profile_dir": "Profile 1",
         "cdp_port": mock.port, "sites": ["google", "x", "telegram-web"]}
deep = sk.deep_check_profile("t1", prof, entry, cfg)
dv = {d["site"]: d["verdict"] for d in deep}
check("T20 deep google SIGNED_IN", dv["google"] == "SIGNED_IN", str(dv))
check("T21 deep x SIGNED_OUT", dv["x"] == "SIGNED_OUT", str(dv))
check("T22 deep telegram SIGNED_IN", dv["telegram-web"] == "SIGNED_IN", str(dv))

# T23: profile window not open -> NOT_RUNNING (gate disabled: verdict must not depend on host memory)
mock2 = MockCDP({"google": 1}, profile_dir_name="Profile 9")
deep = sk.deep_check_profile("t1", prof, dict(entry, cdp_port=mock2.port), dict(cfg, min_mem_mb=0))
check("T23 deep NOT_RUNNING for other profile", all(d["verdict"] == "NOT_RUNNING" for d in deep), str(deep))
check("T23b gate-blocked window -> DEFERRED_LOW_MEM", all(d["verdict"] == "DEFERRED_LOW_MEM" for d in sk.deep_check_profile("t1", "/nope/Profile 9", dict(entry, cdp_port=mock.port), dict(cfg, min_mem_mb=10**9))), "gate verdict")
check("T23c string launch_cmd relaunches via shell", sk.relaunch_profile({"launch_cmd": "true --flag"}) == "launch_cmd")

# T24: warmup visits sites
w = sk.warmup_profile("t1", prof, entry, cfg, settle=0.1)
check("T24 warmup ok + visited", w["ok"] and "google" in w["detail"], str(w))

# T25: recover restores good snapshot when cookies corrupted (server session still valid)
def google_by_cookie(site):
    if site != "google": return 1
    data = open(os.path.join(prof, "Cookies"), "rb").read()
    return 1 if data.startswith(b"SQLite") else 0
mock3 = MockCDP(google_by_cookie)
entry3 = dict(entry, cdp_port=mock3.port, launch_cmd=["true"], account="user@example.com")
sk.snapshot_profile("t1", prof, cfg, cfg["profiles"][0])  # good snapshot (google OK)
with open(os.path.join(prof, "Cookies"), "wb") as f: f.write(b"STALE")
rec = sk.recover_profile("t1", prof, entry3, cfg)
check("T25 recover RECOVERED via snapshot", rec["outcome"] == "RECOVERED", str(rec))
check("T26 recover restored good cookies", open(os.path.join(prof, "Cookies"), "rb").read().startswith(b"SQLite"))

# T27: server-side sign-out (cookies good, server says out) -> NEEDS_MANUAL_LOGIN + login page opened
mock4 = MockCDP({"google": 0, "x": 1, "telegram-web": 1})
entry4 = dict(entry, cdp_port=mock4.port, launch_cmd=["true"], account="user@example.com")
rec = sk.recover_profile("t1", prof, entry4, cfg)
check("T27 recover NEEDS_MANUAL_LOGIN", rec["outcome"] == "NEEDS_MANUAL_LOGIN", str(rec))
check("T28 login page opened", any("ServiceLogin" in u for u in mock4.created), str(mock4.created))


shutil.rmtree(TMP, ignore_errors=True)

# --- v1.2.0: ledger, AT_RISK, launch -------------------------------------------------
def test_ledger_at_risk_and_death():
    cfg = {"backup_dir": tempfile.mkdtemp(), "risk_age_h": {"google": 20}}
    t0 = sk.datetime(2026, 12, 14, 12, 30, tzinfo=sk.timezone.utc)
    d = sk.update_ledger(cfg, "pamannasi", [{"site": "google", "verdict": "SIGNED_IN", "detail": "mail inbox", "ip": "1.2.3.4"}], now=t0)
    assert "risk" not in d[0], d
    # 26h later, IP changed -> AT_RISK (the pamannasi pattern)
    t1 = t0 + sk.timedelta(hours=26)
    d = sk.update_ledger(cfg, "pamannasi", [{"site": "google", "verdict": "SIGNED_IN", "detail": "mail inbox", "ip": "5.6.7.8"}], now=t1)
    assert d[0].get("risk") == "AT_RISK", d
    assert "egress IP changed" in d[0]["detail"] and "session age 26h" in d[0]["detail"], d
    # death recorded with age + ip_changed
    t2 = t1 + sk.timedelta(hours=2)
    sk.update_ledger(cfg, "pamannasi", [{"site": "google", "verdict": "SIGNED_OUT", "detail": "signin page", "ip": "5.6.7.8"}], now=t2)
    led = sk.load_ledger(cfg)["pamannasi|google"]
    assert led["deaths"][-1]["age_h"] == 28.0 and led["deaths"][-1]["ip_changed"] is True, led
    assert led["signed_in_since"] is None
    # fresh sign-in resets clock + login_ip
    d = sk.update_ledger(cfg, "pamannasi", [{"site": "google", "verdict": "SIGNED_IN", "detail": "mail inbox", "ip": "5.6.7.8"}], now=t2)
    assert "risk" not in d[0], d
    check("T29 ledger at-risk/death", True)

def test_ledger_age_only_risk():
    cfg = {"backup_dir": tempfile.mkdtemp(), "risk_age_h": {"google": 20}}
    t0 = sk.datetime(2026, 12, 14, 0, 0, tzinfo=sk.timezone.utc)
    sk.update_ledger(cfg, "p", [{"site": "google", "verdict": "SIGNED_IN", "detail": "", "ip": "1.1.1.1"}], now=t0)
    d = sk.update_ledger(cfg, "p", [{"site": "google", "verdict": "SIGNED_IN", "detail": "", "ip": "1.1.1.1"}], now=t0 + sk.timedelta(hours=21))
    assert d[0].get("risk") == "AT_RISK" and "IP changed" not in d[0]["detail"], d
    check("T30 ledger age-only risk", True)

def test_ensure_browser_launch_failure():
    cfg = {"backup_dir": tempfile.mkdtemp()}
    entry = {"cdp_port": 59999, "launch_cmd": "true", "user_data_dir": "/nonexistent-sk-test", "profile_dir": "Profile 99"}  # exits instantly, CDP never comes up
    cdp, launched, err = sk.ensure_browser(entry, cfg, wait_s=3)
    assert cdp is None and launched is True and "still unreachable" in err, (cdp, launched, err)
    entry2 = {"cdp_port": 59998, "user_data_dir": "/nonexistent-sk-test", "profile_dir": "Profile 99"}
    cdp, launched, err = sk.ensure_browser(entry2, cfg, wait_s=1)
    assert cdp is None and launched is False and "no launch_cmd" in err, (cdp, launched, err)
    check("T31 ensure_browser launch failure", True)

def test_verdict_rank_at_risk():
    assert sk.verdict_rank("OK") > sk.verdict_rank("AT_RISK") > sk.verdict_rank("LOGGED_OUT")
    check("T32 verdict rank at-risk", True)

test_ledger_at_risk_and_death()
test_ledger_age_only_risk()
test_ensure_browser_launch_failure()
test_verdict_rank_at_risk()


# --- v1.2.2: watch lock + DISPLAY fallback + ws-closed degradation ---------------
def test_watch_lock_single_instance():
    cfg = {"backup_dir": tempfile.mkdtemp()}
    first = sk.acquire_watch_lock(cfg)
    assert first is not None
    second = sk.acquire_watch_lock(cfg)
    assert second is None, "second lock must be refused"
    first.close()
    third = sk.acquire_watch_lock(cfg)
    assert third is not None
    third.close()
    check("T33 watch lock single-instance", True)

def test_launch_env_display_fallback():
    cfg = {}
    old = os.environ.pop("DISPLAY", None)
    try:
        env = sk.launch_env(cfg)
        if os.path.exists("/tmp/.X11-unix/X1"):
            assert env.get("DISPLAY") == ":1", env.get("DISPLAY")
        env2 = sk.launch_env({"display": ""})
        assert "DISPLAY" not in env2
    finally:
        if old is not None:
            os.environ["DISPLAY"] = old
    check("T34 launch_env DISPLAY fallback", True)

def test_profile_context_ws_closed():
    class DeadCDP:
        port = 1
        def call(self, *a, **k):
            raise sk.CDPError("ws closed")
    assert sk._cdp_profile_context(DeadCDP(), "/x/Profile 1") is None
    check("T35 profile context degrades on ws closed", True)

test_watch_lock_single_instance()
test_launch_env_display_fallback()
test_profile_context_ws_closed()

# T36 memory gate: low memory defers instead of opening a window
import importlib.util as _ilu
_spec = _ilu.spec_from_file_location("sk", os.path.join(os.path.dirname(os.path.abspath(__file__)), "session-keeper.py"))
sk = _ilu.module_from_spec(_spec); _spec.loader.exec_module(sk)
class _FakeCDP:
    def __init__(self): self.closed = []
    def call(self, method, params=None, session_id=None):
        if method == "Target.getTargets":
            return {"targetInfos": [
                {"targetId": "b1", "type": "page", "url": "about:blank", "browserContextId": "ctxX"},
                {"targetId": "b2", "type": "page", "url": "https://x.com/home", "browserContextId": "ctxY"}]}
        if method == "Target.closeTarget":
            self.closed.append(params["targetId"]); return {}
        return {}
fc = _FakeCDP()
low = {"mem_available_mb_override": 800, "min_mem_mb": 1500}
check("T36 memory gate blocks under pressure", sk.memory_gate(fc, low) is False and fc.closed == ["b1"], str(fc.closed))
check("T37 memory gate passes when healthy", sk.memory_gate(fc, {"mem_available_mb_override": 4000}) is True)
check("T38 open_profile_window defers under pressure", sk.open_profile_window(fc, "/p", {}, low) == "DEFERRED")

print(f"RESULT: {PASS} PASS, {FAIL} FAIL")
sys.exit(0 if FAIL == 0 else 1)
