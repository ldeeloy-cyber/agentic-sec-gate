"""Local runtime client; identity is the kernel-authenticated Linux UID."""
import argparse
import json
import pwd
import sys
from gate_core import GateError
from governance import unique_object
from runtime_service import call,MAX_REQUEST


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket",default="/run/agentic-gate/gateway.sock")
    parser.add_argument("--server-uid",type=int,help="Expected trusted service UID; default agentic-gateway user")
    args=parser.parse_args()
    try:
        raw=sys.stdin.buffer.read(MAX_REQUEST+1)
        if len(raw)>MAX_REQUEST:
            raise GateError("Request too large")
        uid=args.server_uid if args.server_uid is not None else pwd.getpwnam('agentic-gateway').pw_uid
        if uid<=0:
            raise GateError('Service UID must be non-root')
        result=call(args.socket,json.loads(raw,object_pairs_hook=unique_object),expected_uid=uid)
        print(json.dumps(result,indent=2))
        return 1 if result.get("status") in ("DENY","ERROR") else 0
    except (GateError,OSError,ValueError,KeyError,RecursionError):
        print("Gateway unavailable or invalid request",file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
