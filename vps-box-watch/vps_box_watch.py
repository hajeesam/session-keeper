#!/usr/bin/env python3
"""Run Session Keeper box checks from a host with direct internet (e.g. a VPS).

Why: the VM's only egress is a single platform proxy; when it wedges
(sometimes for an hour), VM-originated box monitoring goes blind exactly
when it matters. A VPS reaches the InstaBox API directly, so deep checks,
ledger updates, and box-local recovery keep running on schedule. Results
are written to a local JSONL file; reporting back to the owner can lag
until VM egress recovers, but the checks themselves do not.

Usage:
  INSTABOX_KEY_BANTARUTA=... ... python3 vps_box_watch.py --config boxes.json [--once]

boxes.json: [{"name": "bantaruta", "machine": "m_...", "key_env": "INSTABOX_KEY_BANTARUTA"}, ...]
API keys come from the environment only (provision them in a chmod-600
env file on the VPS); they are never written to disk by this tool.
"""
import argparse, json, os, sys, time, urllib.request, urllib.error

API = "https://api.instabox.sh"
CHECK_CMD = ("cd /data/home/session-keeper && timeout 240 python3 session-keeper.py "
             "--config box.json watch --once 2>&1 | tail -30; echo ---LEDGER---; "
             "timeout 30 python3 session-keeper.py --config box.json ledger 2>&1 | tail -12")


def box_exec(machine, key, cmd, timeout=300):
    body = json.dumps({"cmd": cmd}).encode()
    req = urllib.request.Request(
        f"{API}/v1/machines/{machine}/exec", data=body, method="POST",
        headers={"X-API-Key": key, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read().decode(errors="replace")[:300]}
    except Exception as e:
        return 0, {"error": str(e)[:300]}


def run_once(boxes, out_path):
    results = []
    for b in boxes:
        key = os.environ.get(b["key_env"], "")
        rec = {"box": b["name"], "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        if not key:
            rec["status"] = "no-key"
            results.append(rec)
            continue
        status, payload = box_exec(b["machine"], key, CHECK_CMD)
        rec["http"] = status
        out = (payload.get("stdout") or "") if isinstance(payload, dict) else ""
        rec["alert"] = "ALERT" in out
        rec["signed_out"] = "SIGNED_OUT" in out or "LOGGED_OUT" in out
        rec["at_risk"] = "AT_RISK" in out
        rec["tail"] = out[-1200:]
        rec["status"] = "ok" if status == 200 else "api-error"
        results.append(rec)
        print(f"{b['name']:<12} http={status} alert={rec['alert']} signed_out={rec['signed_out']} at_risk={rec['at_risk']}")
    with open(out_path, "a") as f:
        for rec in results:
            f.write(json.dumps(rec) + "\n")
    return results


def main(argv=None):
    ap = argparse.ArgumentParser(description="Session Keeper box watch from a direct-internet host")
    ap.add_argument("--config", required=True, help="boxes.json path")
    ap.add_argument("--out", default="vps-box-watch.jsonl")
    ap.add_argument("--interval", type=int, default=3600)
    ap.add_argument("--once", action="store_true")
    args = ap.parse_args(argv)
    boxes = json.load(open(args.config))
    while True:
        run_once(boxes, args.out)
        if args.once:
            return 0
        time.sleep(args.interval)


if __name__ == "__main__":
    sys.exit(main())
