#!/usr/bin/env python3
"""Run Session Keeper box checks from a host with direct internet (e.g. a VPS).

Why: the VM's only egress is a single platform proxy; when it wedges
(sometimes for an hour), VM-originated box monitoring goes blind exactly
when it matters. A VPS reaches the InstaBox API directly, so deep checks,
ledger updates, and box-local recovery keep running on schedule. Results
are written to a local JSONL file; reporting back to the owner can lag
until VM egress recovers, but the checks themselves do not.

Long checks run detached on the box with file polling (detached_exec):
the exec API stream cuts multi-minute output mid-way, so a single
blocking request cannot carry a deep-check result.

Usage:
  INSTABOX_KEY_BANTARUTA=... ... python3 vps_box_watch.py --config boxes.json [--once]

boxes.json: [{"name": "bantaruta", "machine": "m_...", "key_env": "INSTABOX_KEY_BANTARUTA"}, ...]
API keys come from the environment only (provision them in a chmod-600
env file on the VPS); they are never written to disk by this tool.
"""
import argparse, json, sys, time

from box_watch_common import run_once


def main(argv=None):
    ap = argparse.ArgumentParser(description="Session Keeper box watch from a direct-internet host")
    ap.add_argument("--config", required=True, help="boxes.json path")
    ap.add_argument("--out", default="vps-box-watch.jsonl")
    ap.add_argument("--interval", type=int, default=3600)
    ap.add_argument("--box-timeout", type=int, default=600, help="per-box detached run timeout seconds")
    ap.add_argument("--once", action="store_true")
    args = ap.parse_args(argv)
    boxes = json.load(open(args.config))
    while True:
        run_once(boxes, args.out, timeout_s=args.box_timeout)
        if args.once:
            return 0
        time.sleep(args.interval)


if __name__ == "__main__":
    sys.exit(main())
