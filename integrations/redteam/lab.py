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
        print("Red-team acceptance failed: "+type(exc).__name__,file=sys.stderr)
        raise SystemExit(1)
