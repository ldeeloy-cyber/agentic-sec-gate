"""Offline governance CLI."""
import argparse
import json
import sys
from pathlib import Path
from governance import assess, cyclone_inventory, read_json
from gate_core import GateError


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--registry", required=True)
    parser.add_argument("--bom")
    args = parser.parse_args()
    try:
        manifest, registry = read_json(args.inventory), read_json(args.registry)
        report = assess(manifest, registry)
        if args.bom:
            Path(args.bom).write_text(json.dumps(cyclone_inventory(manifest, registry), indent=2))
        print(json.dumps(report, indent=2))
        return 1 if report["status"] == "BLOCKED" else 0
    except (GateError, OSError):
        print("INCOMPLETE: governance validation failed", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
