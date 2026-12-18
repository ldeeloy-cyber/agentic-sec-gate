"""Trusted RAG adapter: Qdrant proposes IDs; a separate approved catalog supplies bytes.

Tenant is supplied by the authenticated gateway, never by a model proposal.
A read-only database credential is not a tenant boundary by itself.
"""
import re
import json
import math
import ssl
from urllib.request import Request,build_opener,ProxyHandler,HTTPSHandler
from urllib.error import URLError
from gate_core import GateError
from governance import identifier,origin,require,unique_object
from llm_controls import Document,EvidenceStore,bounded_json
from providers import NoRedirect,safe_token
from runtime_guard import Tool

# Matches llm_controls.output_guard; full JSON escaping counts toward the limit.
RAG_OUTPUT_BYTES=16384


def vector(value,dimension):
    require(type(value) is list and len(value)==dimension,"Invalid vector dimension")
    require(all(type(x) in (float,int) and abs(x)<=1e6 and math.isfinite(x) for x in value)
            and any(x!=0 for x in value),"Invalid vector")
    return value


class QdrantSearch:
    def __init__(self,base,collection,credential,*,ca_file=None):
        require(type(collection) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,128}",collection),"Invalid collection")
        self.url=origin(base)+"/collections/"+collection+"/points/query"
        self.credential=safe_token(credential)
        ctx=ssl.create_default_context(cafile=ca_file)
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        self.opener=build_opener(ProxyHandler({}),NoRedirect(),HTTPSHandler(context=ctx))

    def __call__(self,query):
        try:
            req=Request(self.url,data=bounded_json(query,16384),method="POST",
                        headers={"api-key":self.credential,"Content-Type":"application/json"})
            with self.opener.open(req,timeout=5) as resp:
                raw=resp.read(65537)
            require(len(raw)<=65536,"Qdrant response budget")
            data=json.loads(raw,object_pairs_hook=unique_object)
            require(type(data) is dict and data.get("status")=="ok" and
                    type(data.get("result")) is dict,"Invalid Qdrant response")
            return data["result"]["points"]
        except (URLError,OSError,ValueError,KeyError,TypeError,RecursionError) as exc:
            raise GateError("RAG search unavailable") from exc


class RagGuard:
    def __init__(self,catalog,search,dimension=3):
        require(type(dimension) is int and 1<=dimension<=64,"Invalid configured dimension")
        require(type(catalog) is dict and 0<len(catalog)<=1000,"Invalid approved catalog")
        require(all(type(k) is int and 0<k<2**63 and type(v) is Document for k,v in catalog.items()),
                "Invalid catalog entry")
        self.catalog=dict(catalog)
        self.store=EvidenceStore(list(catalog.values()))
        self.search=search
        self.dimension=dimension

    def validate(self,args,tenant):
        require(type(args) is dict and set(args)=={"vector","limit"},"Invalid search arguments")
        identifier(tenant)
        vector(args["vector"],self.dimension)
        require(type(args["limit"]) is int and 1<=args["limit"]<=3,"Invalid result limit")
        return True

    def retrieve(self,args,tenant):
        self.validate(args,tenant)
        hits=self.search({"query":args["vector"],"limit":args["limit"],"with_vector":False,
                          "with_payload":["tenant","document","sha256"],
                          "filter":{"must":[{"key":"tenant","match":{"value":tenant}}]}})
        require(type(hits) is list and len(hits)<=args["limit"],"Invalid result count")
        result=[]; seen=set()
        for hit in hits:
            require(type(hit) is dict and type(hit.get("id")) is int,"Invalid result ID")
            point=hit["id"]
            require(point not in seen and point in self.catalog,"Unknown or duplicate result")
            seen.add(point)
            doc=self.catalog[point]
            require(doc.tenant==tenant and hit.get("payload")=={
                "tenant":tenant,"document":doc.name,"sha256":doc.sha256},"Result authorization mismatch")
            result.append(self.store.retrieve(tenant,doc.name))
        # Validate ALL hits before omission, including any result outside the budget.
        # Preserve rank and complete approved documents; never silently cut bytes.
        # A truncated response explicitly signals that the caller must narrow the query.
        complete={"documents":result}
        try:
            bounded_json(complete,RAG_OUTPUT_BYTES)
            return complete
        except GateError:
            while result:
                result.pop()
                limited={"documents":result,"truncated":True}
                try:
                    bounded_json(limited,RAG_OUTPUT_BYTES)
                    return limited
                except GateError:
                    continue
            return {"documents":[],"truncated":True}

    def output_policy(self,value,tenant):
        try:
            require(type(value) is dict and set(value) in ({"documents"},{"documents","truncated"})
                    and ("truncated" not in value or value["truncated"] is True) and type(value["documents"]) is list
                    and len(value["documents"])<=3,"Invalid document output")
            bounded_json(value,RAG_OUTPUT_BYTES)
            names=set()
            for row in value["documents"]:
                require(type(row) is dict and row.get("document") not in names and
                        row==self.store.retrieve(tenant,row["document"]),"Unapproved output")
                names.add(row["document"])
            return True
        except (GateError,KeyError,TypeError):
            return False

    def tool(self):
        return Tool("rag-search","rag:read",False,self.validate,self.retrieve,output_policy=self.output_policy)
