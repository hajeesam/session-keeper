"""Detached exec + poll for the InstaBox exec API.

The exec API streams stdout and cuts long-running output mid-way
(observed: stdout truncated at ~1 KB after minutes of deep-check work,
so the result JSON never arrived for 10/10 boxes). Long box jobs must
therefore run detached on the box, writing results to a file; the
runner polls that file with short execs until the exit-code marker
appears. Short execs are immune to the stream cut.

Transport is pluggable: any callable `exec_fn(cmd) -> (status, stdout)`
works — direct API with an env key (VPS), or a connector CLI helper
subprocess (VM). This module is shared by vps_box_watch.py and
box_watch_vm.py.
"""
import json, os, subprocess, time, urllib.request, urllib.error

API = "https://api.instabox.sh"
RUN_DIR = "/data/home/session-keeper/runs"


def api_exec_fn(machine, key, timeout=60):
    def _exec(cmd):
        body = json.dumps({"cmd": cmd}).encode()
        req = urllib.request.Request(
            f"{API}/v1/machines/{machine}/exec", data=body, method="POST",
            headers={"X-API-Key": key, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                payload = json.loads(r.read().decode())
                return r.status, payload.get("stdout") or ""
        except urllib.error.HTTPError as e:
            return e.code, ""
        except Exception:
            return 0, ""
    return _exec


def helper_exec_fn(helper_path, machine, timeout=90):
    """Exec via a Muse connector CLI helper (keys stay in the vault)."""
    def _exec(cmd):
        try:
            r = subprocess.run(
                ["python3", helper_path, "POST", f"/v1/machines/{machine}/exec",
                 "--body", json.dumps({"cmd": cmd}), "--timeout", str(timeout)],
                capture_output=True, text=True, timeout=timeout + 30)
            for line in r.stdout.splitlines():
                line = line.strip()
                if line.startswith("{"):
                    return 200, json.loads(line).get("stdout") or ""
            return 0, ""
        except Exception:
            return 0, ""
    return _exec


def api_resume_fn(machine, key, timeout=60):
    def _resume():
        body = json.dumps({}).encode()
        req = urllib.request.Request(
            f"{API}/v1/machines/{machine}/resume", data=body, method="POST",
            headers={"X-API-Key": key, "Content-Type": "application/json",
                     "Idempotency-Key": f"resume-{machine}-{int(time.time())}"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status in (200, 201, 202, 409)
        except urllib.error.HTTPError as e:
            return e.code in (200, 201, 202, 409)
        except Exception:
            return False
    return _resume


def helper_resume_fn(helper_path, machine, timeout=90):
    def _resume():
        try:
            r = subprocess.run(
                ["python3", helper_path, "POST", f"/v1/machines/{machine}/resume",
                 "--body", "{}", "--timeout", str(timeout)],
                capture_output=True, text=True, timeout=timeout + 30)
            return r.returncode == 0
        except Exception:
            return False
    return _resume


def detached_run(exec_fn, cmd, timeout_s=600, poll_s=15, run_id=None, sleep=time.sleep, resume_fn=None):
    """Run `cmd` detached on the box; poll its result file.

    Returns (exit_code_or_None, output_tail, status) where status is
    "done" | "timeout" | "start-failed".
    """
    run_id = run_id or time.strftime("%Y%m%d%H%M%S", time.gmtime()) + f"-{os.getpid()}"
    out_f = f"{RUN_DIR}/{run_id}.out"
    rc_f = f"{RUN_DIR}/{run_id}.rc"
    # Brace-group the whole cmd before redirecting: without it, `> out`
    # binds only to the last `;`-separated command, so earlier commands'
    # stdout (e.g. the watch output before the ledger) is silently lost.
    start_cmd = (
        f"mkdir -p {RUN_DIR} && "
        f"nohup bash -c '{{ {cmd}; }} > {out_f} 2>&1; echo $? > {rc_f}' >/dev/null 2>&1 & "
        f"echo STARTED-{run_id}")
    started = False
    for attempt in range(3):
        status, out = exec_fn(start_cmd)
        if f"STARTED-{run_id}" in (out or ""):
            started = True
            break
        sleep(10)
    if not started and resume_fn is not None:
        # A suspended box fails exec start permanently; resume it and
        # retry once. Resume is idempotent-keyed server-side.
        if resume_fn():
            sleep(25)
            status, out = exec_fn(start_cmd)
            started = f"STARTED-{run_id}" in (out or "")
    if not started:
        return None, "", "start-failed"
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        sleep(poll_s)
        status, out = exec_fn(f"cat {rc_f} 2>/dev/null; echo __TAIL__; tail -c 20000 {out_f} 2>/dev/null")
        if "__TAIL__" not in (out or ""):
            continue
        rc_part, _, tail = out.partition("__TAIL__")
        rc_txt = rc_part.strip().splitlines()[-1].strip() if rc_part.strip() else ""
        if rc_txt.isdigit():
            return int(rc_txt), tail.strip(), "done"
    status, out = exec_fn(f"tail -c 20000 {out_f} 2>/dev/null")
    return None, (out or "").strip(), "timeout"
