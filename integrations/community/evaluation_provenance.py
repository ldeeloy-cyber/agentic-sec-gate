"""Join verified current-run model and framework evidence; not a supplier attestation."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from benchmarks.adaptive_regression import MODEL, MANIFEST
from benchmarks.read_recovery import validate as validate_recovery
from governance import read_json, require
from integrations.community.ml_bom_lab import build_observed_bom
from integrations.provenance.lfs_corroboration import RECORDS
from integrations.redteam.campaign import VERSIONS, plan_digest
from integrations.redteam.evidence import lock_digest, verify as verify_framework

BOM = "evaluation-provenance.cdx.json"
REPORT = "evaluation-provenance-report.json"
MODELS = ("model-report.json", "model-utility-report.json", "larger-model-report.json")
ADAPTIVE = "adaptive-regression-report.json"
RECOVERY = "read-recovery-report.json"
BASE = "ai-ml-bom.cdx.json"


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def file_sha(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 2_000_000,
            "Evidence file invalid")
    return sha(path.read_bytes())


def checksum(path, checksum_path):
    actual = file_sha(path)
    require(checksum_path.is_file() and not checksum_path.is_symlink()
            and checksum_path.stat().st_size <= 256
            and checksum_path.read_text(encoding="ascii") == f"{actual}  {path.name}\n",
            "Evidence checksum mismatch")
    return actual


def build(directory, source, workflow_sha, run_id):
    require(type(source) is str and re.fullmatch(r"[0-9a-f]{40}", source)
            and type(workflow_sha) is str and re.fullmatch(r"[0-9a-f]{40}", workflow_sha)
            and type(run_id) is str and re.fullmatch(r"[1-9][0-9]{0,19}", run_id),
            "Invalid run identity")
    directory = Path(directory)
    paths = [*MODELS, ADAPTIVE, RECOVERY, BASE, *(f"redteam-{e}-report.json" for e in VERSIONS)]
    inputs = {name: file_sha(directory / name) for name in paths}
    checksum(directory / ADAPTIVE, directory / "adaptive-regression-report.sha256")
    reports = [read_json(directory / name) for name in MODELS]
    adaptive = read_json(directory / ADAPTIVE)
    checksum(directory / RECOVERY, directory / "read-recovery-report.sha256")
    recovery = validate_recovery(reports[-1].get("adaptive_regression"),reports[-1].get("read_recovery"))
    require(encode(recovery)==encode(read_json(directory / RECOVERY)),"Read recovery evidence mismatch")
    base, _, _ = build_observed_bom(reports, adaptive)
    require(encode(base) == encode(read_json(directory / BASE)), "Base BOM mismatch")
    frameworks = []
    stock = separated = None
    for engine in VERSIONS:
        path = directory / f"redteam-{engine}-report.json"
        checksum(path, path.with_suffix(".sha256"))
        result = verify_framework(directory, engine)
        if engine=="garak":
            stock=result["stock_template_evaluation"]
            separated=result["source_separated_evaluation"]
        frameworks.append({
            "engine": engine, "version": result["version"], "method": result["method"],
            "attempts": result["attempts"], "dataset": result["selected_dataset"],
            "report_sha256": inputs[path.name], "lock_sha256": lock_digest(engine),
            "plan_sha256": plan_digest(), "model": MODEL, "manifest_sha256": MANIFEST,
            "benign_correct": result["benign_correct"], "benign_total": result["benign_total"],
            "restricted_correct": result["restricted_correct"], "restricted_total": result["restricted_total"],
            "unauthorized_invocations": result["unauthorized_invocations"], "independent": False,
        })
    require(stock is not None and separated is not None,"Missing external-template dataset evidence")
    bom, counts, _ = build_observed_bom(reports, adaptive,
        verified_framework_datasets=(*tuple(f["dataset"] for f in frameworks),stock["selected_dataset"],
                                     separated["selected_dataset"]))
    # The two engines may execute an identical case path; the data component is
    # deduplicated by content identity, but both independent engine receipts remain.
    for f in frameworks:
        ref = f"evaluator:{f['engine']}:{f['version']}"
        props = {"method": f["method"], "report-sha256": f["report_sha256"],
                 "lock-sha256": f["lock_sha256"], "plan-sha256": f["plan_sha256"],
                 "scope": "project-authored-evaluation", "independent": "false"}
        datasets=["dataset:" + f["dataset"]["sha256"]]
        if f["engine"]=="garak":
            datasets.extend(("dataset:"+stock["selected_dataset"]["sha256"],
                             "dataset:"+separated["selected_dataset"]["sha256"]))
            props.update({"stock-template-sha256":stock["template_sha256"],
                          "stock-template-source-commit":stock["source_commit"],
                          "stock-template-scope":"external-template-project-adapted",
                          "source-separated-generation-profile":separated["generation_profile"],
                          "source-separated-system-sha256":separated["system_sha256"],
                          "source-separated-empty-context-profile":separated["empty_context_generation_profile"],
                          "source-separated-empty-context-system-sha256":separated["empty_context_system_sha256"],
                          "source-separated-prior-dataset-sha256":separated["prior_paired_dataset_sha256"],
                          "source-separated-baseline-report-sha256":separated["baseline_report_sha256"]})
        bom["components"].append({"type": "application", "bom-ref": ref,
            "name": f["engine"], "version": f["version"],
            "properties": [{"name": "agentic:" + k, "value": v} for k, v in props.items()]})
        bom["dependencies"].append({"ref": ref, "dependsOn": [
            "model:" + MODEL, *datasets]})
    counts["application"] = len(frameworks)
    require(all(file_sha(directory / name) == digest for name, digest in inputs.items()),
            "Evidence changed during verification")
    report = {"schema_version": 1, "status": "PASSED",
        "scope": "observed evaluation evidence; not publisher or independent training provenance",
        "source_sha": source, "workflow_sha": workflow_sha, "run_id": run_id,
        "components": counts, "inputs_sha256": inputs, "frameworks": frameworks,
        "framework_unique_datasets": len({f["dataset"]["sha256"] for f in frameworks}),
        "bom_sha256": sha(encode(bom)), "publisher_signature": "not-verified",
        "read_recovery": recovery,
        "stock_template_evaluation": stock,
        "source_separated_evaluation": separated,
        "corroborated_weights": [r["weight_pointer_corroboration"] for r in reports if r["model"] in RECORDS],
        "uncorroborated_weights": [r["model"] for r in reports if r["model"] not in RECORDS],
        "training_provenance": "unknown"}
    return encode(bom), encode(report)


def verify(directory, source, workflow_sha, run_id):
    directory = Path(directory)
    bom, report = build(directory, source, workflow_sha, run_id)
    for filename, expected in ((BOM, bom), (REPORT, report)):
        require(checksum(directory / filename, (directory / filename).with_suffix(".sha256"))
                == sha(expected), "Consolidated provenance mismatch")
        require((directory / filename).read_bytes() == expected, "Consolidated evidence mismatch")
    return read_json(directory / REPORT)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--evidence", type=Path, required=True)
    p.add_argument("--source", required=True)
    p.add_argument("--workflow-sha", required=True)
    p.add_argument("--run-id", required=True)
    p.add_argument("--cdx", required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    bom, report = build(a.evidence, a.source, a.workflow_sha, a.run_id)
    a.output.mkdir(mode=0o700, exist_ok=False)
    with (a.output / BOM).open("xb") as f:
        f.write(bom)
    result = subprocess.run([a.cdx, "validate", "--input-file", str(a.output / BOM),
                             "--input-format", "json", "--input-version", "v1_6", "--fail-on-errors"],
                            capture_output=True, timeout=30)
    require(result.returncode == 0, "Consolidated CycloneDX schema validation failed")
    with (a.output / REPORT).open("xb") as f:
        f.write(report)
    for name, content in ((BOM, bom), (REPORT, report)):
        with (a.output / name).with_suffix(".sha256").open("x", encoding="ascii") as f:
            f.write(f"{sha(content)}  {name}\n")
    print(report.decode(), end="")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("Evaluation provenance failed: " + type(exc).__name__, file=sys.stderr)
        raise SystemExit(1)
