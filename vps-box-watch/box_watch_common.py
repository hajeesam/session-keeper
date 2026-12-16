"""Shared box-watch cycle: detached deep-check + ledger per box."""
import json, os, time

from detached_exec import api_exec_fn, helper_exec_fn, api_resume_fn, helper_resume_fn, detached_run

CHECK_CMD = ("cd /data/home/session-keeper && timeout 420 python3 session-keeper.py "
             "--config box.json watch --once; echo ---LEDGER---; "
             "timeout 60 python3 session-keeper.py --config box.json ledger")


def exec_fn_for(box):
    if box.get("helper"):
        return helper_exec_fn(box["helper"], box["machine"])
    key = os.environ.get(box.get("key_env", ""), "")
    if not key:
        return None
    return api_exec_fn(box["machine"], key)


def resume_fn_for(box):
    if box.get("helper"):
        return helper_resume_fn(box["helper"], box["machine"])
    key = os.environ.get(box.get("key_env", ""), "")
    if not key:
        return None
    return api_resume_fn(box["machine"], key)


def run_box(box, timeout_s=600, poll_s=15):
    rec = {"box": box["name"], "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    fn = exec_fn_for(box)
    if fn is None:
        rec["status"] = "no-key"
        return rec
    rc, out, status = detached_run(fn, CHECK_CMD, timeout_s=timeout_s, poll_s=poll_s,
                                   resume_fn=resume_fn_for(box))
    rec["status"] = status
    rec["exit_code"] = rc
    # Flags read the full captured output (watch + ledger). signed_out
    # keys on the ledger verdict or an ALERT logout transition, so a
    # first-sight "- -> LOGGED_OUT" line for an empty Default profile
    # does not masquerade as an active-profile sign-out.
    ledger_part = out.split("---LEDGER---")[-1] if "---LEDGER---" in out else out
    alert_lines = [ln for ln in out.splitlines()
                   if ln.startswith(("ALERT", "RECOVER"))]
    rec["alert"] = "ALERT" in out
    rec["signed_out"] = ("SIGNED_OUT" in ledger_part
                         or any("LOGGED_OUT" in ln or "SIGNED_OUT" in ln
                                for ln in alert_lines))
    rec["at_risk"] = "AT_RISK" in out
    rec["deep_unavailable"] = ("deep check unavailable" in out
                               or "deep-unavailable" in out)
    rec["alert_lines"] = alert_lines
    rec["tail"] = out[-1500:]
    return rec


def run_once(boxes, out_path, timeout_s=600, poll_s=15):
    results = []
    for b in boxes:
        rec = run_box(b, timeout_s=timeout_s, poll_s=poll_s)
        results.append(rec)
        print(f"{b['name']:<12} status={rec['status']} rc={rec.get('exit_code')} "
              f"alert={rec.get('alert')} signed_out={rec.get('signed_out')} at_risk={rec.get('at_risk')}")
    with open(out_path, "a") as f:
        for rec in results:
            f.write(json.dumps(rec) + "\n")
    return results
