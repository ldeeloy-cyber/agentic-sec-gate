"""Run the pinned TypeScript compiler AST analysis on static JS/TS fixtures."""
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
from urllib.request import urlopen
ROOT=Path(__file__).resolve().parent
INTEGRITY="jl1vZzPDinLr9eUt3J/t7V6FgNEw9QjvBPdysz9KfQDD41fQrC2Y4vKQdiaUpFT4bXlb1RHhLpp8wtm6M5TgSw=="
URL="https://registry.npmjs.org/typescript/-/typescript-5.9.3.tgz"


def main():
    checks=[]
    with tempfile.TemporaryDirectory(prefix="agentic-ts-") as tmp:
        d=Path(tmp)
        with urlopen(URL,timeout=30) as response:
            raw=response.read(8_000_001)
        if len(raw)>8_000_000 or base64.b64encode(hashlib.sha512(raw).digest()).decode()!=INTEGRITY:
            raise RuntimeError("Compiler integrity mismatch")
        archive=d/"compiler.tgz";archive.write_bytes(raw)
        # Extract exactly the standalone compiler library, not scripts or symlinks.
        compiler=d/"typescript.js"
        with tarfile.open(archive) as tar:
            member=tar.getmember("package/lib/typescript.js")
            if not member.isfile() or member.size>16_000_000:
                raise RuntimeError("Compiler archive mismatch")
            compiler.write_bytes(tar.extractfile(member).read())
        checks.append("compiler_sha512_verified")
        def scan(path):
            p=subprocess.run(["node","--max-old-space-size=256",str(ROOT/"scan.cjs"),str(compiler),str(path)],
                             capture_output=True,text=True,timeout=30)
            if p.returncode:
                raise RuntimeError("AST engine rejected target: "+p.stderr[-180:])
            return json.loads(p.stdout)
        for ext in ("js","ts"):
            for kind in ("vulnerable","secure"):
                r=scan(ROOT/"fixtures"/ext/kind)
                expected={"AI-JS-SYSTEM","AI-JS-TOOL-NAME","AI-JS-DYNAMIC-EXEC"} if kind=="vulnerable" else set()
                actual={x["rule"] for x in r["findings"]}
                if r["files"]!=3 or actual!=expected or len(r["findings"])!=len(expected) or r["limitations"]:
                    raise RuntimeError("Fixture mismatch "+ext+"/"+kind+" "+str(r)[:500])
                if kind=="vulnerable" and not all(any(y.startswith("source.") for y in x["sources"]) and x["file"]=="sink."+ext for x in r["findings"]):
                    raise RuntimeError("Missing cross-file source/sink evidence")
                checks.append(ext+"_"+kind+"_cross_module")
        invalid=d/"invalid";invalid.mkdir();(invalid/"bad.ts").write_text("function {")
        try:
            scan(invalid)
        except RuntimeError:
            checks.append("malformed_source_rejected")
        else:
            raise RuntimeError("Malformed source accepted")
    print(json.dumps({"status":"PASSED","scope":"TypeScript compiler AST, bounded local cross-module taint; synthetic fixtures",
                      "checks":checks,"total":len(checks),"compiler":"5.9.3"},indent=2))


if __name__=="__main__":
    try: main()
    except Exception as exc:
        print("JS/TS acceptance failed: "+str(exc)[:650],file=sys.stderr)
        raise SystemExit(1)
