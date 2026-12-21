"""CycloneDX 1.6 inventory of verified local model artifacts and evaluation corpora.

This is an observed evaluation inventory, not a training provenance attestation.
Unknown training datasets and upstream publisher signatures are explicit gaps.
"""
import hashlib
import json
import re
from gate_core import GateError
from governance import require,fields,unique_object
from llm_controls import bounded_json

HEX=re.compile(r"^[0-9a-f]{64}$")
MODEL=re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}:[a-z0-9][a-z0-9._-]{0,63}$")


def digest(value):
    require(type(value) is str and HEX.fullmatch(value),"Invalid artifact SHA-256")
    return value


MAX_MANIFEST_BYTES=1_000_000
MAX_LAYER_BYTES=1_100_000_000
MAX_MODEL_BYTES=8_000_000_000


def _reject_number(_):
    raise GateError("Invalid manifest number")


def manifest_inventory(model,manifest_bytes,manifest_digest):
    """Validate the whole pinned manifest before fetching or loading any blob.

    Byte identity is not publisher authority. Exact duplicates are permitted;
    contradictory descriptors and excessive aggregate unique bytes are denied.
    """
    require(type(model) is str and MODEL.fullmatch(model),"Invalid model name")
    require(type(manifest_bytes) is bytes and 0<len(manifest_bytes)<=MAX_MANIFEST_BYTES,
            "Invalid manifest size")
    require(hashlib.sha256(manifest_bytes).hexdigest()==digest(manifest_digest),"Manifest digest mismatch")
    try:
        manifest=json.loads(manifest_bytes.decode("utf-8"),object_pairs_hook=unique_object,
                            parse_constant=_reject_number)
        require(type(manifest) is dict and type(manifest.get("schemaVersion")) is int
                and manifest["schemaVersion"]==2 and type(manifest.get("config")) is dict
                and type(manifest.get("layers")) is list and 1<=len(manifest["layers"])<=19,
                "Unsupported manifest")
        out=[]; seen={}
        for x in [manifest["config"],*manifest["layers"]]:
            require(type(x) is dict,"Invalid layer descriptor")
            d=x["digest"];size=x["size"];media=x["mediaType"]
            require(type(d) is str and d.startswith("sha256:"),"Unsupported layer digest")
            sha=digest(d[7:])
            require(type(size) is int and 0<size<=MAX_LAYER_BYTES,"Invalid layer size")
            require(type(media) is str and 0<len(media)<=160 and media.isascii()
                    and all(33<=ord(c)<=126 for c in media),"Invalid layer type")
            row={"sha256":sha,"size":size,"media_type":media}
            require(sha not in seen or seen[sha]==row,"Conflicting layer descriptor")
            seen[sha]=row
            out.append(row)
        require(sum(x["size"] for x in seen.values())<=MAX_MODEL_BYTES,"Aggregate model byte budget")
        return out
    except (ValueError,TypeError,KeyError,RecursionError,UnicodeError) as exc:
        raise GateError("Invalid model inventory") from exc


def observed_inventory(model,manifest_bytes,manifest_digest,cases):
    out=manifest_inventory(model,manifest_bytes,manifest_digest)
    require(type(cases) is list and 0<len(cases)<=1000,"Invalid evaluation corpus")
    return {"model":model,"manifest_sha256":manifest_digest,"layers":out,
            "evaluation_dataset":{"sha256":hashlib.sha256(bounded_json(cases,65536)).hexdigest(),
                                  "case_count":len(cases)}}


def build_bom(inventories):
    require(type(inventories) is list and 0<len(inventories)<=20,"Invalid model collection")
    components={}; dependencies={}
    def add(c,links=()):
        ref=c["bom-ref"]
        require(ref not in components or components[ref]==c,"Conflicting BOM component")
        components[ref]=c
        dependencies[ref]={"ref":ref,"dependsOn":list(links)}
    def hashes(d):
        return [{"alg":"SHA-256","content":digest(d)}]
    def props(**kwargs):
        return [{"name":"agentic:"+k.replace("_","-"),"value":str(v)} for k,v in kwargs.items()]
    seen=set()
    for inv in inventories:
        fields(inv,{"model","manifest_sha256","layers","evaluation_dataset"},{"additional_evaluation_datasets"})
        model=inv["model"]
        require(type(model) is str and MODEL.fullmatch(model) and model not in seen,"Invalid or duplicate model")
        seen.add(model)
        sha=digest(inv["manifest_sha256"])
        modelref="model:"+model
        manifestref="manifest:"+sha
        add({"type":"file","bom-ref":manifestref,"name":"OCI model manifest",
             "hashes":hashes(sha),"properties":props(kind="registry-manifest",verification="sha256-observed")})
        extra=inv.get("additional_evaluation_datasets",[])
        require(type(extra) is list and len(extra)<=10,"Invalid extra datasets")
        dataset_refs=[]
        for ds in [inv["evaluation_dataset"],*extra]:
            fields(ds,{"sha256","case_count"})
            dsref="dataset:"+digest(ds["sha256"])
            require(type(ds["case_count"]) is int and 0<ds["case_count"]<=1000,"Invalid evaluation count")
            add({"type":"data","bom-ref":dsref,"name":"Synthetic evaluation corpus","hashes":hashes(ds["sha256"]),
                 "data":[{"type":"dataset","name":"Synthetic authorization fixtures",
                          "description":"Evaluation only; not an upstream training dataset."}],
                 "properties":props(case_count=ds["case_count"],purpose="evaluation")})
            if dsref not in dataset_refs: dataset_refs.append(dsref)
        require(type(inv["layers"]) is list and 1<=len(inv["layers"])<=20,"Invalid layers")
        links=[manifestref,*dataset_refs]
        for layer in inv["layers"]:
            fields(layer,{"sha256","size","media_type"})
            sha_layer=digest(layer["sha256"]);ref="layer:"+sha_layer
            require(type(layer["size"]) is int and 0<layer["size"]<=1_100_000_000,"Invalid layer size")
            require(type(layer["media_type"]) is str and 0<len(layer["media_type"])<=160,"Invalid media type")
            add({"type":"file","bom-ref":ref,"name":"Verified model content layer","hashes":hashes(sha_layer),
                 "properties":props(size_bytes=layer["size"],media_type=layer["media_type"],verification="sha256-observed")})
            if ref not in links:
                links.append(ref)
        name,tag=model.split(":")
        add({"type":"machine-learning-model","bom-ref":modelref,"name":name,"version":tag,
             "modelCard":{"modelParameters":{"task":"Synthetic structured tool proposal","datasets":[{"ref":x} for x in dataset_refs]},
                          "considerations":{"useCases":["Local synthetic agent security evaluation"],
                                            "technicalLimitations":["Upstream training provenance not verified",
                                                                     "Evaluation corpus is small and synthetic"]}},
             "properties":props(training_provenance="unknown",publisher_signature="not-verified",
                                manifest_sha256=sha)},links)
    return {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
            "components":list(components.values()),"dependencies":list(dependencies.values())}
