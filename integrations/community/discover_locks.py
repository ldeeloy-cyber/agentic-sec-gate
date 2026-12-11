"""Resolve public registry references for review; never execute downloaded images/models."""
import hashlib
import json
from urllib.request import Request,urlopen
from urllib.parse import urlencode

def read(url,headers=None):
    with urlopen(Request(url,headers=headers or {}),timeout=30) as response:
        raw=response.read(4_000_001)
        if len(raw)>4_000_000:
            raise ValueError("Registry response too large")
        return raw,response.headers.get("Docker-Content-Digest")

def docker(repo,tag):
    query=urlencode({"service":"registry.docker.io","scope":"repository:"+repo+":pull"})
    raw,_=read("https://auth.docker.io/token?"+query)
    credential=json.loads(raw)["token"]
    hdr={"Authorization":"Bearer "+credential,"Accept":", ".join(["application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json","application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json"])}
    raw,digest=read("https://registry-1.docker.io/v2/"+repo+"/manifests/"+tag,hdr)
    calculated="sha256:"+hashlib.sha256(raw).hexdigest()
    if digest!=calculated:
        raise ValueError("Registry digest mismatch")
    return {"image":repo,"tag":tag,"digest":calculated}

if __name__=="__main__":
    for repo,tag in [("cyberark/conjur","1.27.0"),("library/postgres","15"),("library/nginx","1.28-alpine")]:
        print(json.dumps(docker(repo,tag)))
    raw,digest=read("https://registry.ollama.ai/v2/library/smollm2/manifests/135m",
                    {"Accept":"application/vnd.docker.distribution.manifest.v2+json"})
    calculated="sha256:"+hashlib.sha256(raw).hexdigest()
    if digest and digest!=calculated:
        raise ValueError("Model registry digest mismatch")
    print(json.dumps({"model":"smollm2:135m","digest":calculated,"layers":json.loads(raw)["layers"]}))
