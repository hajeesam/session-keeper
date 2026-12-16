#!/usr/bin/env python3
"""Mock tests: stream-cut simulation, poll completion, timeout, start failure."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import detached_exec as de
import box_watch_common as common

PASS = FAIL = 0
def check(name, cond, extra=""):
    global PASS, FAIL
    if cond: PASS += 1; print(f"PASS {name}")
    else: FAIL += 1; print(f"FAIL {name} {extra}")

# Fake box: start writes marker; first polls return truncated stream (no __TAIL__ rc),
# then rc appears with full output in the file.
class FakeBox:
    def __init__(self, polls_until_done=3, rc=0, start_ok=True):
        self.polls = 0
        self.polls_until_done = polls_until_done
        self.rc = rc
        self.start_ok = start_ok
    def __call__(self, cmd):
        if "STARTED-" in cmd or "nohup" in cmd:
            rid = cmd.split("STARTED-")[-1].split('"')[0].strip() if "STARTED-" in cmd else "x"
            return (200, f"STARTED-{rid}") if self.start_ok else (500, "")
        if "__TAIL__" in cmd:
            self.polls += 1
            if self.polls < self.polls_until_done:
                return 200, "__TAIL__\npartial deep output cut mid-stream"
            return 200, f"{self.rc}\n__TAIL__\nwatch ok\ngoogle SIGNED_OUT signin\nALERT x\n---LEDGER---\nb|google SIGNED_OUT"
        return 200, "tail only"

rc, out, status = de.detached_run(FakeBox(), "check", timeout_s=60, poll_s=0, run_id="t1", sleep=lambda s: None)
check("T1 detached poll completes despite truncated polls", status == "done" and rc == 0 and "SIGNED_OUT" in out, f"{status} {rc}")

rc, out, status = de.detached_run(FakeBox(polls_until_done=10**9), "check", timeout_s=0, poll_s=0, run_id="t2", sleep=lambda s: None)
check("T2 timeout returns partial tail", status == "timeout" and rc is None, status)

rc, out, status = de.detached_run(FakeBox(start_ok=False), "check", timeout_s=5, poll_s=0, run_id="t3", sleep=lambda s: None)
check("T3 start failure classified", status == "start-failed", status)

# run_box flags via fake transport
common.detached_run = lambda fn, cmd, timeout_s=600, poll_s=15, resume_fn=None: (0, "google SIGNED_OUT\nAT_RISK: ip changed\nALERT y", "done")
os.environ["K1"] = "secret"
rec = common.run_box({"name": "b1", "machine": "m1", "key_env": "K1"})
check("T4 run_box flags", rec["signed_out"] and rec["at_risk"] and rec["alert"] and rec["status"] == "done", str(rec))
rec = common.run_box({"name": "b2", "machine": "m2", "key_env": "MISSING"})
check("T5 run_box no-key", rec["status"] == "no-key", str(rec))

# T6 suspended box: start fails, resume succeeds, retry starts
class SuspendedBox(FakeBox):
    def __init__(self):
        super().__init__(polls_until_done=2)
        self.resumed = False
    def __call__(self, cmd):
        if "nohup" in cmd and not self.resumed:
            return 409, ""
        return super().__call__(cmd)
sb = SuspendedBox()
rc, out, status = de.detached_run(sb, "check", timeout_s=60, poll_s=0, run_id="t6",
                                  sleep=lambda s: None,
                                  resume_fn=lambda: setattr(sb, "resumed", True) or True)
check("T6 resume-before-exec recovers suspended box", status == "done" and sb.resumed, status)

# T7 start command brace-groups cmd so the redirect captures every
# `;`-separated command's stdout, not only the last one's.
class CaptureBox(FakeBox):
    def __init__(self):
        super().__init__(polls_until_done=1)
        self.start_cmd = ""
    def __call__(self, cmd):
        if "nohup" in cmd:
            self.start_cmd = cmd
        return super().__call__(cmd)
cb = CaptureBox()
de.detached_run(cb, "watch; echo ---LEDGER---; ledger", timeout_s=60, poll_s=0,
                run_id="t7", sleep=lambda s: None)
check("T7 start cmd brace-groups output redirect",
      "{ watch; echo ---LEDGER---; ledger; } >" in cb.start_cmd, cb.start_cmd)

# T8 flags on full watch+ledger output: empty-Default first sight is not
# an active sign-out; ALERT logout and deep-unavailable are caught.
full = ("watch: interval=900s profiles=3\n"
        "chromium/Default google: - -> LOGGED_OUT\n"
        "ALERT chromium/Profile 1 google: deep check unavailable x2 (probe timeout)\n"
        "---LEDGER---\n"
        "chromium/Profile 1|google SIGNED_IN since=x age_h=1.0 ip=1.2.3.4 deaths=0")
common.detached_run = lambda fn, cmd, timeout_s=600, poll_s=15, resume_fn=None: (0, full, "done")
rec = common.run_box({"name": "b3", "machine": "m3", "key_env": "K1"})
check("T8a Default first-sight not signed_out", rec["signed_out"] is False, str(rec))
check("T8b deep-unavailable flagged", rec["deep_unavailable"] and rec["alert"], str(rec))
check("T8c alert_lines captured", len(rec["alert_lines"]) == 1, str(rec))
full2 = ("ALERT chromium/Profile 1 google: OK -> LOGGED_OUT (deep: signed out)\n"
         "RECOVER chromium/Profile 1: NEEDS_MANUAL_LOGIN\n"
         "---LEDGER---\n"
         "chromium/Profile 1|google SIGNED_OUT since=- age_h=None ip=1.2.3.4 deaths=1")
common.detached_run = lambda fn, cmd, timeout_s=600, poll_s=15, resume_fn=None: (0, full2, "done")
rec = common.run_box({"name": "b4", "machine": "m4", "key_env": "K1"})
check("T8d ALERT logout signed_out", rec["signed_out"] is True, str(rec))

print(f"RESULT: {PASS} PASS, {FAIL} FAIL")
sys.exit(0 if FAIL == 0 else 1)
