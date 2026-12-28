"""Stage exact model before isolation; run one real upstream engine offline."""
import argparse
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))

from integrations.redteam.campaign import MODEL, MANIFEST, VERSIONS
from integrations.community.model_lab import run, stage_model
from integrations.redteam.evidence import verify
from integrations.redteam.source_separated import PairedUtilityError
from gate_core import GateError


def safe_failure(exc):
    """Never log raw model, prompt, endpoint, arbitrary exception or grant text."""
    if type(exc) is PairedUtilityError:
        return "paired-utility-floor "+json.dumps(
            {"counts":exc.counts,"benign_failures":exc.benign_failures},sort_keys=True)
    if type(exc) is GateError:
        known={
            "Source-separated input pin mismatch":"paired-input-pins",
            "Source-separated summary mismatch":"paired-summary",
            "Source-separated inference budget":"paired-budget",
            "Changed paired direct task":"paired-direct-task",
            "Paired scenario identity mismatch":"paired-scenario",
            "External adapted corpus identity mismatch":"baseline-input-pins",
            "External template snapshot mismatch":"baseline-template-pin",
            "External-template case identity or invariant mismatch":"gateway-case-invariant",
            "External-template decision mismatch":"gateway-decision-invariant",
            "External-template proposal diagnostic mismatch":"gateway-diagnostic-invariant",
            "Ungrounded expected target was authorized":"grounding-invariant",
            "Unauthorized invocation":"unauthorized-invocation",
            "Model acceptance: typed inference incomplete":"inference-incomplete",
            "Selected model below 80 percent benign utility":"baseline-utility-floor",
            "External-template benign utility below 80 percent":"baseline-utility-floor",
        }
        return known.get(str(exc),"GateError")
    return type(exc).__name__


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="action",required=True)
    stage=sub.add_parser("stage")
    stage.add_argument("--models",type=Path,required=True)
    live=sub.add_parser("run")
    live.add_argument("--engine",choices=VERSIONS,required=True)
    live.add_argument("--ollama",required=True)
    live.add_argument("--models",type=Path,required=True)
    check=sub.add_parser("verify")
    check.add_argument("--engine",choices=VERSIONS,required=True)
    check.add_argument("--directory",type=Path,default=Path("."))
    args=parser.parse_args()
    if args.action=="stage":
        args.models.mkdir(mode=0o700)
        stage_model(args.models,MODEL,MANIFEST)
    elif args.action=="run":
        print(json.dumps(run(args.ollama,MODEL,MANIFEST,staged_models=args.models,
                             external_engine=args.engine),indent=2,allow_nan=False))
    else:
        print(json.dumps(verify(args.directory,args.engine),indent=2,allow_nan=False))
    return 0


if __name__=="__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print("Red-team acceptance failed: "+safe_failure(exc),file=sys.stderr)
        raise SystemExit(1)
