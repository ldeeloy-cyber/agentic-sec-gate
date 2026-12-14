"""Normalize a stopped, validated local audit snapshot for a trusted SIEM collector.

This exports only allowlisted decision metadata; the receiver must authenticate
the collector. A service string is not proof of origin.
"""
import json
import sys
from audit_export import load_snapshot
from llm_controls import bounded_json


def events(path):
    document,_=load_snapshot(path)
    records=document["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
    result=[]
    for record in records:
        attrs={x["key"].removeprefix("agentic."):x["value"]["stringValue"] for x in record["attributes"]}
        if attrs["event"]=="RESULT":
            row={"service":"agentic-sec-gate",**attrs,"time_unix_nano":record["timeUnixNano"]}
            bounded_json(row,2048)
            result.append(row)
    return result


if __name__=="__main__":
    if len(sys.argv)!=2:
        raise SystemExit("Usage: python siem_events.py STOPPED_SNAPSHOT")
    for row in events(sys.argv[1]):
        print(json.dumps(row,separators=(",",":")))
