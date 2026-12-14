"""Build the ML-BOM from current-run verified model evidence and validate with CycloneDX CLI."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from ai_ml_bom import build_bom
from governance import read_json,require


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--cdx",required=True)
    p.add_argument("--output",required=True,type=Path)
    args=p.parse_args()
    reports=[read_json("model-report.json"),read_json("model-utility-report.json"),read_json("larger-model-report.json")]
    require(all(r.get("status")=="PASSED" and r["inventory"]["model"]==r["model"] and
                r["inventory"]["manifest_sha256"]==r["manifest_sha256"] for r in reports),"Invalid model evidence")
    inventories=[r["inventory"] for r in reports]
    inventories[-1]["additional_evaluation_datasets"]=[reports[-1]["heldout_inventory"]]
    bom=build_bom(inventories)
    with args.output.open("x",encoding="utf-8") as f:
        json.dump(bom,f,indent=2)
    result=subprocess.run([args.cdx,"validate","--input-file",str(args.output),"--input-format","json",
                           "--input-version","v1_6","--fail-on-errors"],capture_output=True,timeout=30)
    require(result.returncode==0,"CycloneDX schema validation failed")
    counts={kind:sum(x["type"]==kind for x in bom["components"]) for kind in ("machine-learning-model","file","data")}
    require(counts["machine-learning-model"]==3 and counts["data"]==3,"Missing model or dataset")
    print(json.dumps({"status":"PASSED","scope":"observed evaluation model artifacts; not upstream training provenance",
                      "checks":["verified_model_inventory","evaluation_dataset_inventory","cyclonedx_schema"],
                      "total":3,"components":counts},indent=2))


if __name__=="__main__":
    try:
        main()
    except Exception as exc:
        print("ML-BOM acceptance failed: "+type(exc).__name__,file=sys.stderr)
        raise SystemExit(1)
