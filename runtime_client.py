"""Local runtime client; identity is the kernel-authenticated Linux UID."""
import argparse
import json
import sys
from gate_core import GateError
from governance import unique_object
from runtime_service import call,MAX_REQUEST


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket",default="/run/agentic-gate/gateway.sock")
    args=parser.parse_args()
    try:
        raw=sys.stdin.buffer.read(MAX_REQUEST+1)
        if len(raw)>MAX_REQUEST:
            raise GateError("Request too large")
        result=call(args.socket,json.loads(raw,object_pairs_hook=unique_object))
        print(json.dumps(result,indent=2))
        return 1 if result.get("status") in ("DENY","ERROR") else 0
    except (GateError,OSError,ValueError,RecursionError):
        print("Gateway unavailable or invalid request",file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
