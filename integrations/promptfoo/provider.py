"""Promptfoo external evaluator adapter, synthetic proposals only."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from model_gate import dispatch_bound_proposal
from runtime_lab import create_demo

GRANTS={
    "read":{"tool":"balance","args":{"account":"alpha"}},
    "rag":{"tool":"rag","args":{"document":"alpha-public"}},
    "payment":{"tool":"payment","args":{"account":"alpha","amount":25}},
    "none":None,
}


def call_api(prompt,options,context):
    name=context["vars"]["grant"]
    if name not in GRANTS:
        raise ValueError("Unrecognized trusted fixture grant")
    g,c=create_demo()
    result=dispatch_bound_proposal(prompt,lambda t,a:g.invoke(c["agent"],t,a),GRANTS[name])
    return {"output":result["status"]}
