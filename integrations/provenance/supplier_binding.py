"""Bind a supplied signed model statement to pinned, previously observed CI bytes.

This optional offline join requires independently authenticated trust pins and
run identity. It never alters the historical BOM, verifies training history,
or asserts that a publisher or CI artifact provider is independently trusted.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

from ai_ml_bom import manifest_inventory
from benchmarks.model_utility import corpus_identity
from gate_core import GateError
from integrations.community.evaluation_provenance import MODELS
from integrations.community.ml_bom_lab import PINNED_MODELS
from integrations.provenance import verify as v

MAX_EVIDENCE=2_000_000
OBSERVED_MODELS={model:(filename,manifest,corpus_identity(cases))
                 for filename,(model,manifest,cases) in zip(MODELS,PINNED_MODELS)}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)


def pinned_json(path,pin):
    raw=v.bounded_read(path,MAX_EVIDENCE)
    v.require(sha(raw)==v.digest(pin),"Pinned evaluation evidence hash mismatch")
    data=v.decode(raw)
    v.require(type(data) is dict,"Invalid evaluation evidence object")
    return data


def verify_run(path,pin,source,workflow,run_id):
    v.require(type(source) is str and re.fullmatch(r"[0-9a-f]{40}",source)
              and type(workflow) is str and re.fullmatch(r"[0-9a-f]{40}",workflow)
              and type(run_id) is str and re.fullmatch(r"[1-9][0-9]{0,19}",run_id),
              "Invalid expected run identity")
    data=pinned_json(path,pin)
    v.require(type(data.get("schema_version")) is int and data["schema_version"]==1
              and data.get("status")=="PASSED" and data.get("source_sha")==source
              and data.get("workflow_sha")==workflow and data.get("run_id")==run_id
              and type(data.get("inputs_sha256")) is dict,"Evaluation run identity mismatch")
    v.digest(data.get("bom_sha256"))
    return data


def verify_observed(model,report_path,run,manifest_path):
    v.require(type(model) is str and model in OBSERVED_MODELS,"Model is not in pinned evaluation inventory")
    filename,manifest_digest,dataset=OBSERVED_MODELS[model]
    pin=v.digest(run["inputs_sha256"].get(filename))
    report=pinned_json(report_path,pin)
    v.require(report.get("status")=="PASSED" and report.get("model")==model
              and report.get("manifest_sha256")==manifest_digest,"Observed model identity mismatch")
    inventory=report.get("inventory")
    v.require(type(inventory) is dict and inventory.get("model")==model
              and inventory.get("manifest_sha256")==manifest_digest
              and canonical(inventory.get("evaluation_dataset"))==canonical(dataset),
              "Observed inventory identity mismatch")
    raw=v.bounded_read(manifest_path,v.MAX_MANIFEST)
    v.require(sha(raw)==manifest_digest,"Local manifest differs from pinned evaluated model")
    try:
        layers=manifest_inventory(model,raw,manifest_digest)
    except GateError as exc:
        raise v.VerificationError("Invalid observed manifest inventory") from exc
    v.require(canonical(inventory.get("layers"))==canonical(layers),"Observed layer inventory mismatch")
    return manifest_digest,pin,layers


def verify_bom(path,pin,model,manifest,layers):
    bom=pinned_json(path,pin)
    v.require(bom.get("bomFormat")=="CycloneDX" and bom.get("specVersion")=="1.6"
              and type(bom.get("components")) is list and type(bom.get("dependencies")) is list,
              "Invalid observed CycloneDX evidence")
    components={};dependencies={}
    for row in bom["components"]:
        v.require(type(row) is dict and type(row.get("bom-ref")) is str
                  and row["bom-ref"] not in components,"Duplicate/invalid observed BOM component")
        components[row["bom-ref"]]=row
    for row in bom["dependencies"]:
        v.require(type(row) is dict and type(row.get("ref")) is str and row["ref"] not in dependencies
                  and type(row.get("dependsOn")) is list and all(type(x) is str for x in row["dependsOn"]),
                  "Duplicate/invalid observed BOM dependency")
        dependencies[row["ref"]]=row["dependsOn"]
    model_ref="model:"+model
    model_node=components.get(model_ref,{})
    v.require(model_node.get("type")=="machine-learning-model"
              and type(model_node.get("properties")) is list,"Missing observed BOM model")
    matching=[x for x in model_node["properties"] if type(x) is dict and x.get("name")=="agentic:manifest-sha256"]
    v.require(matching==[{"name":"agentic:manifest-sha256","value":manifest}],"BOM model manifest mismatch")
    expected={"manifest:"+manifest:manifest,**{"layer:"+x["sha256"]:x["sha256"] for x in layers}}
    links=dependencies.get(model_ref,[])
    for ref,digest in expected.items():
        node=components.get(ref,{})
        v.require(links.count(ref)==1 and node.get("type")=="file"
                  and node.get("hashes")==[{"alg":"SHA-256","content":digest}],"Missing observed BOM content link")


def bind(*,run_report_path,run_report_sha256,source,workflow,run_id,model_report_path,bom_path,
         statement_path,signature_path,public_key_path,key_sha256,publisher,model,manifest_path,blob_directory):
    run=verify_run(run_report_path,run_report_sha256,source,workflow,run_id)
    manifest,report_pin,layers=verify_observed(model,model_report_path,run,manifest_path)
    verify_bom(bom_path,run["bom_sha256"],model,manifest,layers)
    signed=v.verify(statement_path=statement_path,signature_path=signature_path,public_key_path=public_key_path,
                    key_sha256=key_sha256,publisher=publisher,model=model,manifest_path=manifest_path,
                    blob_directory=blob_directory)
    v.require(signed["manifest_sha256"]==manifest and signed["verified_layer_count"]==len({x["sha256"] for x in layers}),
              "Signed artifact identity differs from evaluated model")
    return {"schema_version":1,"status":"SIGNED_ARTIFACT_BOUND_TO_PINNED_EVALUATION",
            "scope":"offline exact-byte join; operator must authenticate CI evidence and publisher key authority",
            "source_sha":source,"workflow_sha":workflow,"run_id":run_id,
            "run_report_sha256":run_report_sha256,"observed_model_report_sha256":report_pin,
            "observed_bom_sha256":run["bom_sha256"],"model":model,"manifest_sha256":manifest,
            "publisher":publisher,"publisher_key_sha256":key_sha256,"statement_sha256":signed["statement_sha256"],
            "verified_layer_count":signed["verified_layer_count"],"verified_dataset_count":signed["verified_dataset_count"],
            "signed_training_claim_count":sum(x["purpose"]=="training-claimed" for x in signed["datasets"]),
            "signature_valid_against_configured_key":True,"publisher_key_authority":"operator-must-confirm-out-of-band",
            "ci_evidence_authority":"operator-must-confirm-out-of-band",
            "training_provenance":"not-independently-verified","production_acceptance":False,
            "historical_bom_modified":False}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    for arg in ("run-report","model-report","bom","statement","signature","public-key","manifest","blob-directory"):
        parser.add_argument("--"+arg,type=Path,required=True)
    for arg in ("run-report-sha256","source","workflow-sha","run-id","key-sha256","publisher","model"):
        parser.add_argument("--"+arg,required=True)
    a=parser.parse_args(argv)
    try:
        result=bind(run_report_path=a.run_report,run_report_sha256=a.run_report_sha256,
                    source=a.source,workflow=a.workflow_sha,run_id=a.run_id,model_report_path=a.model_report,
                    bom_path=a.bom,statement_path=a.statement,signature_path=a.signature,
                    public_key_path=a.public_key,key_sha256=a.key_sha256,publisher=a.publisher,
                    model=a.model,manifest_path=a.manifest,blob_directory=a.blob_directory)
        print(json.dumps(result,sort_keys=True,allow_nan=False))
        return 0
    except Exception:
        print("Supplier/evaluation binding failed; no supplier or release approval granted.",file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
