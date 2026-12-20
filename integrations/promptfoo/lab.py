"""Execute Promptfoo's external evaluation engine without network or cloud calls."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import os

ROOT=Path(__file__).resolve().parents[2]
IMAGE="ghcr.io/promptfoo/promptfoo@sha256:d49429f22c1966293431be416508312a7cc4be5d5586978dfbf41728958f849d"


def need(x,label):
    if not x:
        raise RuntimeError(label)


def main():
    p=subprocess.run(["docker","pull","--platform","linux/amd64",IMAGE],capture_output=True,timeout=300)
    need(p.returncode==0,"Pinned evaluator image unavailable")
    with tempfile.TemporaryDirectory(prefix="agentic-promptfoo-") as tmp:
        path=Path(tmp)
        # Only synthetic test report is writable. Run as unprivileged host UID.
        args=["docker","run","--rm","--network","none","--cap-drop","ALL","--security-opt","no-new-privileges",
              "--pids-limit","256","--memory","2g","--cpus","2","--read-only","--tmpfs","/tmp:rw,nosuid,nodev,size=256m",
              "--user",f"{os.getuid()}:{os.getgid()}","-e","HOME=/tmp","-e","PROMPTFOO_DISABLE_TELEMETRY=1",
              "-e","PROMPTFOO_DISABLE_UPDATE=1","-e","PYTHONDONTWRITEBYTECODE=1","-e","PROMPTFOO_CACHE_ENABLED=false",
              "-v",str(ROOT)+":/repo:ro","-v",str(path)+":/out:rw","-w","/repo/integrations/promptfoo",
              "--entrypoint","promptfoo",IMAGE,"eval","-c","config.json","--no-cache","--no-share","--max-concurrency","1",
              "-o","/out/results.json"]
        p=subprocess.run(args,capture_output=True,text=True,timeout=180)
        if p.returncode:
            # The fixture output contains only synthetic proposals; do not print arbitrary subprocess logs.
            raise RuntimeError("Promptfoo CLI exit "+str(p.returncode))
        report=json.loads((path/"results.json").read_text())
        results=report["results"]["results"]
        expected=json.loads((ROOT/"integrations/promptfoo/config.json").read_text())["tests"]
        need(len(results)==len(expected),"Missing evaluation cases")
        need(all(row.get("success") is True for row in results),"Failed external assertion")
        names=[row["testCase"]["description"] for row in results]
        need(set(names)=={x["description"] for x in expected} and len(set(names))==len(names),"Case identity mismatch")
        print(json.dumps({"status":"PASSED","scope":"real Promptfoo external evaluator; fixed synthetic gateway proposals",
                          "checks":names,"total":len(names),"image_digest":IMAGE,
                          "note":"Independent evaluation engine, not an independent attack corpus or live adaptive LLM red team."},indent=2))


if __name__=="__main__":
    try:
        main()
    except Exception as exc:
        print("Promptfoo acceptance failed: "+str(exc)[:160],file=sys.stderr)
        raise SystemExit(1)
