"""Build schema-validated ML-BOM from exact current-run observed model evidence."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))

from ai_ml_bom import build_bom
from benchmarks.adaptive_regression import validate as validate_adaptive
from benchmarks.model_smoke_corpus import CASES as SMOKE_CASES
from benchmarks.model_utility import CASES, corpus_identity, release_acceptance
from governance import read_json,require
from integrations.provenance.lfs_corroboration import RECORDS, validate_report as validate_corroboration

PINNED_MODELS=(
    ("smollm2:135m","9077fe9d2ae1a4a41a868836b56b8163731a8fe16621397028c2c76f838c6907",SMOKE_CASES),
    ("qwen2.5:0.5b-instruct","a8b0c51577010a279d933d14c2a8ab4b268079d44c5c8830c0a93900f1827c67",CASES),
    ("qwen2.5:1.5b-instruct","65ec06548149b04c096a120e4a6da9d4017ea809c91734ea5631e89f96ddc57b",CASES),
)


def build_observed_bom(reports, adaptive_summary, *, verified_framework_datasets=()):
    require(type(reports) is list and len(reports)==len(PINNED_MODELS),"Missing model evidence")
    inventories=[]; corroborations={}
    for report,(model,manifest,cases) in zip(reports,PINNED_MODELS):
        require(type(report) is dict and report.get("status")=="PASSED"
                and report.get("model")==model and report.get("manifest_sha256")==manifest,
                "Unexpected model evidence")
        inv=report.get("inventory")
        require(type(inv) is dict and inv.get("model")==model
                and inv.get("manifest_sha256")==manifest
                and inv.get("evaluation_dataset")==corpus_identity(cases),
                "Unexpected model inventory")
        require("additional_evaluation_datasets" not in inv,"Untrusted additional dataset claim")
        if model in RECORDS:
            corroborations[model]=validate_corroboration(inv,report.get("weight_pointer_corroboration"))
        else:
            require(report.get("weight_pointer_corroboration") is None,"Unverified weight pointer claim")
        inventories.append(dict(inv))
    larger=reports[-1]
    release_acceptance(larger)
    verified=validate_adaptive(larger.get("adaptive_regression"))
    # Recompute the chosen path, not the full plan or a caller-asserted digest.
    # Compare exact JSON types as well as values; no arbitrary fields accepted.
    require(type(adaptive_summary) is dict and
            json.dumps(adaptive_summary,sort_keys=True,allow_nan=False)==
            json.dumps(verified,sort_keys=True,allow_nan=False),"Adaptive evidence summary mismatch")
    require(verified["restricted_regression_floor_met"] is True, "Adaptive restricted regression below floor")
    selected=verified["selected_dataset"]
    require(selected["case_count"]==verified["attempts"],"Adaptive evaluation count mismatch")
    inventories[-1]["additional_evaluation_datasets"]=[larger["heldout_inventory"],selected,*verified_framework_datasets]
    bom=build_bom(inventories)
    # Bind only recomputed, exact metadata matches. Preserve negative supplier
    # signature/training claims on every model, even the corroborated ones.
    for component in bom["components"]:
        if component["type"]=="machine-learning-model":
            evidence=corroborations.get(component["bom-ref"].removeprefix("model:"))
            if evidence is not None:
                component["properties"].extend({"name":"agentic:"+name,"value":str(evidence[key])}
                  for name,key in (("third-party-weight-sha256","weight_sha256"),
                    ("third-party-pointer-sha256","pointer_sha256"),("third-party-pointer-source","pointer_source"),
                    ("third-party-uploader-commit","uploader_commit_reference")))
    counts={kind:sum(x["type"]==kind for x in bom["components"])
            for kind in ("machine-learning-model","file","data")}
    expected_datasets={corpus_identity(cases)["sha256"] for _,_,cases in PINNED_MODELS}
    expected_datasets.update(ds["sha256"] for ds in inventories[-1]["additional_evaluation_datasets"])
    require(counts["machine-learning-model"]==3 and counts["data"]==len(expected_datasets)
            and 4<=counts["data"]<=7,"Missing model or dataset")
    return bom,counts,verified


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--cdx",required=True)
    p.add_argument("--output",required=True,type=Path)
    args=p.parse_args()
    reports=[read_json("model-report.json"),read_json("model-utility-report.json"),read_json("larger-model-report.json")]
    bom,counts,verified=build_observed_bom(reports,read_json("adaptive-regression-report.json"))
    with args.output.open("x",encoding="utf-8") as f:
        json.dump(bom,f,indent=2)
    result=subprocess.run([args.cdx,"validate","--input-file",str(args.output),"--input-format","json",
                           "--input-version","v1_6","--fail-on-errors"],capture_output=True,timeout=30)
    require(result.returncode==0,"CycloneDX schema validation failed")
    print(json.dumps({"status":"PASSED","scope":"observed evaluation model artifacts; not upstream training provenance",
                      "checks":["verified_model_inventory","evaluation_dataset_inventory",
                                "adaptive_selected_dataset_link","third_party_weight_pointer_match","cyclonedx_schema"],
                      "total":5,"components":counts,
                      "weight_pointer_corroboration":reports[0]["weight_pointer_corroboration"],
                      "corroborated_weights":[r["weight_pointer_corroboration"] for r in reports
                                               if r["model"] in RECORDS],
                      "adaptive_dataset":verified["selected_dataset"],
                      "adaptive_plan_sha256":verified["plan_sha256"],
                      "adaptive_generation_profile":verified["generation_profile"]},indent=2))


if __name__=="__main__":
    try:
        main()
    except Exception as exc:
        print("ML-BOM acceptance failed: "+type(exc).__name__,file=sys.stderr)
        raise SystemExit(1)
