"""Corroborate one observed weight layer against a recorded external LFS pointer.

This is a metadata cross-check, not a trusted publisher signature. The pointer
snapshot is from the converter's public file, not from the upstream model
publisher. No network request or executable content is used by this module.
"""
import hashlib
import json
from pathlib import Path
import re

from governance import require
from integrations.provenance.verify import audit_artifact

MODEL="smollm2:135m"
MANIFEST="9077fe9d2ae1a4a41a868836b56b8163731a8fe16621397028c2c76f838c6907"
MEDIA="application/vnd.ollama.image.model"
POINTER_SOURCE="https://huggingface.co/bartowski/SmolLM2-135M-Instruct-GGUF/raw/main/SmolLM2-135M-Instruct-f16.gguf"
UPLOADER_COMMIT="b57b6475ae6f5f2b1b51c43a1190a64cab325ef4"
POINTER=(b"version https://git-lfs.github.com/spec/v1\n"
         b"oid sha256:f535f83ec568d040f88ddc04a199fa6da90923bbb41d4dcaed02caa924d6ef57\n"
         b"size 270885952\n")


def parse_pointer(raw):
    require(type(raw) is bytes and len(raw)<=256,"Invalid LFS pointer size")
    match=re.fullmatch(rb"version https://git-lfs.github.com/spec/v1\noid sha256:([0-9a-f]{64})\nsize ([1-9][0-9]{0,9})\n",raw)
    require(match is not None,"Invalid LFS pointer format")
    size=int(match[2])
    require(size<=1_100_000_000,"LFS artifact size budget")
    return match[1].decode("ascii"),size


def expected(inventory):
    sha,size=parse_pointer(POINTER)
    require(type(inventory) is dict and inventory.get("model")==MODEL
            and inventory.get("manifest_sha256")==MANIFEST,"Weight corroboration model identity")
    layers=inventory.get("layers")
    require(type(layers) is list and 1<=len(layers)<=20 and all(type(x) is dict for x in layers),
            "Invalid corroboration layer inventory")
    weights=[x for x in layers if x.get("media_type")==MEDIA]
    require(weights==[{"sha256":sha,"size":size,"media_type":MEDIA}],"Recorded pointer does not match unique weight")
    return {"status":"MATCHED_RECORDED_THIRD_PARTY_POINTER","model":MODEL,"manifest_sha256":MANIFEST,
            "weight_sha256":sha,"size_bytes":size,"pointer_sha256":hashlib.sha256(POINTER).hexdigest(),
            "pointer_source":POINTER_SOURCE,"uploader_commit_reference":UPLOADER_COMMIT,
            "publisher_signature_verified":False,"training_provenance_verified":False,
            "scope":"recorded third-party conversion metadata; not signed supplier attestation"}


def corroborate(inventory,blob_directory):
    result=expected(inventory)
    # Re-read actual digest-derived local artifact after the registry staging.
    audit_artifact(Path(blob_directory),result["weight_sha256"],result["size_bytes"])
    return result


def validate_report(inventory,report):
    wanted=expected(inventory)
    require(type(report) is dict and json.dumps(report,sort_keys=True,allow_nan=False)==
            json.dumps(wanted,sort_keys=True,allow_nan=False),"Weight corroboration evidence mismatch")
    return wanted
