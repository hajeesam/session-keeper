#!/usr/bin/env python3
"""VM-side box watch: same detached+poll cycle via connector CLI helpers.

Use this on the VM (keys stay in the Secure Vault, reached through the
connector helper scripts). On a direct-internet host use
vps_box_watch.py instead. Both share box_watch_common + detached_exec,
so a deep-check result survives the exec API's mid-stream output cut
either way.

boxes.json: [{"name": "bantaruta", "machine": "m_...",
              "helper": "/path/to/instabox_api.py"}, ...]
"""
import argparse, json, sys

from box_watch_common import run_once


def main(argv=None):
    ap = argparse.ArgumentParser(description="Session Keeper box watch via connector helpers")
    ap.add_argument("--config", required=True, help="boxes.json path (helper mode)")
    ap.add_argument("--out", default="box-watch.jsonl")
    ap.add_argument("--box-timeout", type=int, default=600)
    args = ap.parse_args(argv)
    boxes = json.load(open(args.config))
    results = run_once(boxes, args.out, timeout_s=args.box_timeout)
    bad = any(r["status"] != "done" or r.get("signed_out") for r in results)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
