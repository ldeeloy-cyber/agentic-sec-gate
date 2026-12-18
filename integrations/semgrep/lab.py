"""Run the pinned external Semgrep CE engine against inert JS/TS regression fixtures."""
import json
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parent
IMAGE="semgrep/semgrep@sha256:4150825595755b157d47ddd05d263814b5429617336faa645f3ad15892ca946d"
RULES={"agentic-js-system-taint","agentic-js-tool-name-taint","agentic-js-model-execution-taint"}


def need(ok,label):
    if not ok:
        raise RuntimeError(label)


def execute(args,timeout):
    p=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
    return p


def scan(directory):
    p=execute(["docker","run","--rm","--network","none","--cap-drop","ALL",
               "--security-opt","no-new-privileges","--pids-limit","128","--memory","2g",
               "--cpus","2","--read-only","--tmpfs","/tmp:rw,nosuid,nodev,size=128m",
               "-e","HOME=/tmp","-e","SEMGREP_SEND_METRICS=off",
               "-v",str(ROOT)+":/lab:ro","-w","/lab",
               IMAGE,"semgrep","scan","--oss-only","--metrics=off","--disable-version-check",
               "--strict","--no-git-ignore","--disable-nosem","--no-rewrite-rule-ids",
               "--json","--error","--config","rules.yml",directory],120)
    need(p.returncode in (0,1),"Semgrep execution failure: "+str(p.returncode))
    result=json.loads(p.stdout)
    need(not result.get("errors"),"Semgrep scan incomplete")
    paths={Path(x).suffix for x in result["paths"]["scanned"]}
    need(paths=={".js",".ts"},"Expected both fixture languages")
    findings=[(Path(x["path"]).suffix,x["check_id"]) for x in result["results"]]
    return p.returncode,findings


def main():
    need(execute(["docker","pull","--platform","linux/amd64",IMAGE],300).returncode==0,"Pinned image pull failed")
    code,bad=scan("vulnerable")
    expected={(ext,rule) for ext in (".js",".ts") for rule in RULES}
    need(code==1 and set(bad)==expected and len(bad)==len(expected),"Positive fixture mismatch")
    code,good=scan("secure")
    need(code==0 and not good,"Negative fixture mismatch")
    report={"status":"PASSED","scope":"Semgrep CE intra-procedural taint, synthetic JS/TS fixtures",
            "checks":["javascript_system_instruction_flow","typescript_system_instruction_flow",
                      "javascript_dynamic_tool_selection","typescript_dynamic_tool_selection",
                      "javascript_model_output_execution","typescript_model_output_execution",
                      "javascript_safe_fixture","typescript_safe_fixture"],
            "total":8,"expected_findings":6,"actual_findings":len(bad),"safe_findings":len(good),
            "image_digest":IMAGE,"note":"Not a full JS/TS parser replacement or independent real-world accuracy benchmark."}
    print(json.dumps(report,indent=2))


if __name__=="__main__":
    try:
        main()
    except Exception as exc:
        print("Semgrep acceptance failed: "+str(exc)[:200],file=sys.stderr)
        raise SystemExit(1)
