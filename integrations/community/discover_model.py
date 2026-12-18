"""Review-only discovery of a candidate model manifest; never executes it."""
import hashlib
import json
from urllib.request import Request,build_opener,ProxyHandler
from model_lab import HTTPSOnlyRedirect

url="https://registry.ollama.ai/v2/library/qwen2.5/manifests/1.5b-instruct"
with build_opener(ProxyHandler({}),HTTPSOnlyRedirect()).open(Request(url,headers={
        "Accept":"application/vnd.docker.distribution.manifest.v2+json"}),timeout=30) as r:
    raw=r.read(1_000_001)
    digest=r.headers.get("Docker-Content-Digest")
if len(raw)>1_000_000:
    raise ValueError("Manifest limit")
calculated=hashlib.sha256(raw).hexdigest()
if digest and digest!="sha256:"+calculated:
    raise ValueError("Manifest header mismatch")
m=json.loads(raw)
print(json.dumps({"model":"qwen2.5:1.5b-instruct","manifest":calculated,
                  "layers":[{"size":x["size"],"digest":x["digest"]} for x in [m["config"],*m["layers"]]]}))
