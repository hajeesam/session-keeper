# session-keeper

![session-keeper](docs/assets/hero.svg)

[![Tests](https://img.shields.io/badge/tests-19%2F19-brightgreen.svg)](test-session-keeper.py)
[![Python](https://img.shields.io/badge/python-3.8%2B%20stdlib%20only-blue.svg)](session-keeper.py)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Your browser logins keep dying — after VM replacements, profile migrations, browser restarts for maintenance, cloud-box suspends. session-keeper makes them survive.**

It checks every profile's sessions from the cookie database, snapshots the session-critical files with checksums, wraps browser restarts in a snapshot → graceful-close → verify → auto-restore sequence, and watches for logouts so you hear about them in minutes — not when tomorrow's job fails.

```console
$ session-keeper --config config.json check
main-chrome  google        OK          expires 2027-12-28
main-chrome  x             OK          expires 2027-11-22
main-chrome  telegram-web  OK          storage marker present
work         google        LOGGED_OUT  key cookie missing
```

## Why logins actually die

| Cause | Preventable? | How session-keeper helps |
|---|---|---|
| Chrome killed uncleanly (VM replaced, `kill -9`, suspend mid-write) → cookie DB / leveldb inconsistent | Yes | Graceful CDP `Browser.close` in `safe-restart`; snapshots to restore from |
| Profile copied while Chrome running, or copied incompletely (leveldb `.log` missing) | Yes | Snapshot/restore copies the complete session file set, verified by sha256 manifest |
| Browser restarted for maintenance (profile moves, session moves) with no backup | Yes | `safe-restart` snapshots first and auto-restores if a session degrades |
| Cookie silently expires | Detectable | `check` reports `EXPIRING` days ahead (default 7) |
| Server force-signs you out (Google security sign-out on IP/device change, password change, ban) | **No** | Detected within one watch interval; a human still has to log in again |

That last row is the honest limit: no tool can stop Google from signing you out when it decides your IP or device changed. What session-keeper eliminates is every *self-inflicted* logout — and it turns the rest from "discovered at job-failure time" into "alerted within minutes, with a restore point ready".

## Commands

```bash
session-keeper --config config.json check [--json]     # per profile+site verdicts, read-only
session-keeper --config config.json snapshot [--profile NAME]
session-keeper --config config.json restore --profile NAME [--at TS] [--force]
session-keeper --config config.json safe-restart --profile NAME -- <restart command...>
session-keeper --config config.json watch [--interval 900] [--once] [--alert-cmd CMD...]
```

- **check** — reads each profile's `Cookies` DB (copied to temp first, safe while Chrome runs) and Local Storage markers. Verdicts: `OK`, `EXPIRING`, `LOGGED_OUT`, `NO_DB`. Built-in sites: `google`, `x`, `telegram-web`, `github`, `discord`; add your own in config. Note: this is a cookie/storage-level check — it proves the session material exists and is unexpired, not that the server still honors it.
- **snapshot** — copies `Cookies` (+journal/wal), `Local Storage/leveldb`, `Session Storage` into `backup_dir/<profile>/<timestamp>/` with a `manifest.json` (sha256 + sizes + the check verdicts at snapshot time). Keeps the last N (default 5).
- **restore** — puts a snapshot back. Refuses while that profile's Chrome is running (detected by user-data-dir + real Chrome binary, never matches grep pipelines), keeps a `pre-restore-*` copy of the current state.
- **safe-restart** — the maintenance wrapper: snapshot → graceful close via CDP `Browser.close` (minimal stdlib WebSocket client; falls back to SIGTERM to the profile's main process) → run your restart command → re-check → **auto-restore the snapshot if any session that was OK is now logged out**.
- **watch** — loop: detect `OK → LOGGED_OUT` transitions, append to `alerts.jsonl`, run an optional alert command, and take a daily snapshot while everything is healthy. `--once` for cron.

## How safe-restart works

```mermaid
flowchart TD
    A[snapshot + record verdicts] --> B[graceful close: CDP Browser.close]
    B --> C[run your restart command]
    C --> D[re-check sessions]
    D -->|all intact| E[done]
    D -->|a session degraded| F[close Chrome, restore snapshot]
    F --> G[report: relaunch + verify]
```

## Configuration

```json
{
  "backup_dir": "~/session-keeper-backups",
  "keep_snapshots": 7,
  "warn_days": 7,
  "profiles": [
    {"name": "main-chrome", "user_data_dir": "~/.config/google-chrome",
     "profile_dir": "Default", "cdp_port": 9333,
     "sites": ["google", "x", "telegram-web"]},
    {"name": "all-chromium", "user_data_dir": "~/.config/chromium",
     "discover": true, "sites": ["google", "x"]}
  ],
  "sites": {
    "mysite": {"hosts": [".example.com"], "cookies": ["session_id"],
               "storage_markers": ["auth_token"]}
  }
}
```

- `profile_dir` names one profile; `"discover": true` finds every subdir containing a Cookies DB (including nested instance dirs like `chromium-telegram/<Name>/Default`).
- A site is `OK` when any listed key cookie exists on a matching host and is unexpired, or when a storage marker is found in Local Storage leveldb (for token-in-localStorage sites like Telegram Web).
- Google's current scheme is covered: `SID` family **and** `GMAIL_AT` / `__Secure-OSID` / `OSID` (newer Google sessions may have no `SID` at all — checking only `SID` produces false `LOGGED_OUT`).

## Remote/cloud browsers

The tool is a single stdlib-only Python file, so it runs anywhere Python 3 does — including inside cloud desktops/boxes. Copy `session-keeper.py` + a config into the box, run `check`/`snapshot` there, and collect the JSON. Snapshots stay inside the box next to the profile they protect.

## Real-world verification

Deployed against 10 VM Chrome profiles and 10 cloud-box Chromium fleets (each with nested Telegram instances):

- VM: 10/10 profiles `google=OK, x=OK, telegram-web=OK`; snapshots taken (4 MB total).
- Boxes: 10/10 active profiles `google=OK, x=OK, telegram-web=OK` after calibrating Google's OSID/GMAIL_AT scheme (the first run false-reported `LOGGED_OUT` for 7 boxes — the tool's own check caught the calibration bug before any restore decision was based on it).
- Test suite: **19 PASS, 0 FAIL** — verdicts (OK/EXPIRING/LOGGED_OUT/NO_DB), snapshot/restore byte-identical roundtrip, prune, discover, safe-restart auto-restore on simulated corruption, watch alert transitions, no self-matching process detection.

## Safety rules

- `check` and `snapshot` never modify profiles; cookie DBs are read from temp copies.
- `restore` refuses while the profile's Chrome runs and always keeps a pre-restore copy.
- Snapshots contain live session cookies — treat `backup_dir` like a password vault (it is gitignored in this repo; keep it out of shared storage).
- No credentials are ever printed; cookie *values* are never read (only host, name, expiry).

## FAQ

**Can this stop Google signing me out after a profile migration?**
No — that sign-out is server-side (IP/device change). What it does: snapshot before the migration, detect the sign-out immediately after, and restore if the cause was local corruption rather than Google's decision.

**Does `check` prove I'm really logged in?**
It proves unexpired session material exists locally. A server can still reject it. Pair `watch` alerts with your own job-level verification for full certainty.

**Why not just copy the whole profile?**
You can, but session files are a few MB versus gigabytes of cache — and copying a live profile is exactly how sessions get corrupted. Snapshot takes the small, complete, checksummed set that matters.

## Layout

```
session-keeper.py        the tool (stdlib only)
test-session-keeper.py   fixture tests (19 checks, no real profiles)
examples/config.json     example configuration
docs/assets/hero.svg
```

## Changelog

### v1.2.2 — crash-proof watch, DISPLAY fallback, single-instance lock

Production watch crashed three times in one run when the browser died
mid-check (`CDPError: ws closed` at an unguarded `Target.getTargets`).
All CDP calls on the deep-check path now degrade to
relaunch/NOT_RUNNING instead of killing the watch. Browser launches
fall back to `DISPLAY=:1` when cron provides none (configurable via
`display`), and watch takes a single-instance flock so overlapping
runs cannot close the browser under each other. The egress-IP probe
validates IP shape so error pages cannot pose as addresses. 35/35
tests pass.

### v1.2.1 — CDP timeout bound + context cache

`CDPClient.call` could hang indefinitely waiting on a `Runtime.evaluate`
response; socket timeouts now surface as a bounded `CDPError`. Browser
context → profile mappings are cached per port, so watch cycles stop
rescanning every open profile context for every profile (minutes →
seconds per profile once the cache is warm). Found and patched during
the first production watch cycle; 32/32 tests pass.

### v1.2.0 — deep checks that actually run, AT_RISK early warning

Field failure that drove this release: Google cancelled migrated box
sessions server-side ~26 h after a verified relogin, while cookie checks
kept reporting OK. Root causes found in v1.1.0's deep check:

- It only ran when a profile window was already open (`NOT_RUNNING`
  otherwise) — on idle boxes it silently never ran.
- It probed only the configured CDP port; boxes run Chromium on their own
  port (e.g. 9227) and several instances at once.
- Secondary regular-profile contexts reject `Target.createTarget` with a
  `browserContextId`, so second profiles were unreachable.

v1.2.0 fixes all three and adds a session ledger:

- **Launch + discovery**: missing browsers are started via `launch_cmd`;
  running instances are discovered from the process table (all ports,
  filtered by user-data-dir tree); missing profile windows are opened.
- **Context fallback**: when `createTarget` rejects a secondary profile
  context, an existing page in that context is borrowed, navigated, and
  restored to its original URL afterwards.
- **Session ledger** (`ledger` command): per profile/site sign-in time,
  login egress IP, current IP, and a death log (age + whether the IP had
  changed). Verdicts gain **AT_RISK** — still signed in, but the egress IP
  changed since sign-in or the session passed its risk-age threshold
  (`risk_age_h`, default google 20 h) — so a relogin can be planned
  before a job fails silently. A server-cancelled session still needs
  the owner's password; AT_RISK never promises otherwise.
- **Watch**: deep checks run for every CDP profile every cycle; AT_RISK
  transitions alert once; a deep check that cannot run alerts after two
  consecutive failures instead of passing silently.

Verified live: VM profile and two cloud boxes (multi-instance, multi-
profile) return real server-side verdicts with egress IPs recorded;
32/32 tests pass.

### v1.1.0 — server-side truth + recovery ladder
- `deep-check`: CDP background-tab probes (Google/X/Telegram) mapped to the right profile via `chrome://version`; catches server-side sign-outs cookie checks miss.
- `warmup`: triggers cookie rotation while Chrome lives; snapshot-after-warmup captures fresh cookies (kills the stale-cookie sign-out).
- `recover`: restore latest good snapshot → relaunch → deep-check; server-invalidated sessions get a prepared login page + `needs-manual-login` alert.
- `watch` uses deep verdicts for running CDP profiles, runs recovery once per logout transition, snapshots on recovery.
- `safe-restart`: warmup first, snapshot after graceful close.
- Real-world: VM profile deep-verified `SIGNED_IN` on Google/X/Telegram; cloud boxes deep-verified where the browser was running (2/10 at deploy time, rest cookie-verified + deep-check engages when their browser is up).

### v1.0.0
- check / snapshot / restore / safe-restart / watch; Google cookie calibration (GMAIL_AT/OSID) from live deployment.

## License

MIT
