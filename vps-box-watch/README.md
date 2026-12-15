# VPS box-watch runner

Runs Session Keeper's per-box `watch --once` from a host with direct
internet (a small VPS), so box session monitoring survives VM egress
wedges. The VM reaches the internet through a single platform proxy;
when that proxy wedges (episodes of 50–75 minutes observed), every
VM-originated box check fails with it. The VPS talks to the InstaBox
API directly, so deep checks, ledger updates, AT_RISK alerts, and
box-local recovery keep happening on schedule. Only the report back
to the owner may lag until VM egress recovers.

## Setup (VPS)

1. Copy `vps_box_watch.py` + a real `boxes.json` (machine IDs) to the VPS.
2. Provision one InstaBox API key per box account in a chmod-600 env
   file, e.g. `INSTABOX_KEY_BANTARUTA=...`. Keys are read from the
   environment only and never written by this tool.
3. Ensure each box has Session Keeper installed at
   `/data/home/session-keeper/` (session-keeper.py + box.json).
4. Cron hourly:

   ```
   17 * * * * cd /opt/vps-box-watch && set -a && . ./keys.env && set +a && python3 vps_box_watch.py --config boxes.json --once >> watch.log 2>&1
   ```

5. Results append to `vps-box-watch.jsonl` (per box: http status,
   alert/signed_out/at_risk flags, output tail). Ship that file back to
   the VM whenever egress is healthy, or alert from the VPS directly.

Stdlib-only Python 3. No credentials in the repo.
