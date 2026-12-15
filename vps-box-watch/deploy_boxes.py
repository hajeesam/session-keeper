#!/usr/bin/env python3
"""Deploy Session Keeper files to all boxes (helper mode, chunked writes).

Short execs only: file content moves in 40 KB base64 chunks, then a
sha256 verify exec. Immune to the exec API's long-stream output cut.
Usage: python3 deploy_boxes.py --config boxes.json
boxes.json entries need "helper" (VM) — see boxes.example.json.
"""
import argparse, base64, gzip, hashlib, json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from detached_exec import helper_exec_fn

HERE = os.path.dirname(os.path.abspath(__file__))
SK_DIR = os.path.dirname(HERE)
FILES = {
    "/data/home/session-keeper/session-keeper.py": os.path.join(SK_DIR, "session-keeper.py"),
    "/data/home/session-keeper/box.json": os.path.join(SK_DIR, "config", "box.json"),
    "/data/home/session-keeper/detached_exec.py": os.path.join(HERE, "detached_exec.py"),
    "/data/home/session-keeper/box_watch_common.py": os.path.join(HERE, "box_watch_common.py"),
}


def deploy_box(box):
    fn = helper_exec_fn(box["helper"], box["machine"])
    status, out = fn("mkdir -p /data/home/session-keeper && echo READY")
    if "READY" not in (out or ""):
        return "unreachable"
    for remote, local in FILES.items():
        data = gzip.compress(open(local, "rb").read())
        b64 = base64.b64encode(data).decode()
        sha = hashlib.sha256(open(local, "rb").read()).hexdigest()
        tmp = remote + ".b64"
        fn(f"rm -f {tmp}")
        for i in range(0, len(b64), 40000):
            status, out = fn(f"printf '%s' '{b64[i:i+40000]}' >> {tmp}")
            if status != 200:
                return f"chunk-fail {remote}"
        status, out = fn(f"base64 -d {tmp} | gunzip > {remote} && sha256sum {remote}")
        if sha not in (out or ""):
            return f"sha-mismatch {remote}"
    status, out = fn("python3 -c \"import ast; ast.parse(open('/data/home/session-keeper/session-keeper.py').read()); print('DEPLOY-OK')\"")
    return "DEPLOY-OK" if "DEPLOY-OK" in (out or "") else "verify-fail"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    args = ap.parse_args(argv)
    boxes = json.load(open(args.config))
    rc = 0
    for b in boxes:
        res = deploy_box(b)
        print(f"{b['name']:<12} {res}")
        if res != "DEPLOY-OK":
            rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
