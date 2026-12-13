import hashlib
import unittest
from gate_core import GateError
from llm_controls import Document
from rag_guard import RagGuard
from runtime_guard import Gateway


def doc(tenant,name,text):
    return Document(tenant,name,text,hashlib.sha256(text.encode()).hexdigest())


class RagTests(unittest.TestCase):
    def setUp(self):
        self.a=doc("alpha","alpha-public","Approved alpha record")
        self.b=doc("beta","beta-public","Approved beta record")
        self.catalog={1:self.a,2:self.b}
        self.calls=[]
        self.hits=[self.hit(1,self.a)]
        self.rag=RagGuard(self.catalog,self.search)
        self.args={"vector":[1,0,0],"limit":2}

    def hit(self,point,d):
        return {"id":point,"payload":{"tenant":d.tenant,"document":d.name,"sha256":d.sha256}}

    def search(self,query):
        self.calls.append(query)
        return self.hits

    def test_tenant_filter_and_approved_content(self):
        self.assertEqual(self.rag.retrieve(self.args,"alpha")["documents"][0]["text"],self.a.text)
        self.assertEqual(self.calls[0]["filter"],{"must":[{"key":"tenant","match":{"value":"alpha"}}]})
        self.assertFalse(self.calls[0]["with_vector"])

    def test_unknown_cross_tenant_and_duplicate(self):
        for hits in ([self.hit(2,self.b)],[self.hit(999,self.a)],[self.hit(1,self.a)]*2):
            self.hits=hits
            with self.assertRaises(GateError):
                self.rag.retrieve(self.args,"alpha")

    def test_tampered_payload_and_extra_content(self):
        for key,value in (("sha256","0"*64),("tenant","beta"),("text","untrusted"),("document","other")):
            self.hits=[self.hit(1,self.a)]
            self.hits[0]["payload"][key]=value
            with self.assertRaises(GateError):
                self.rag.retrieve(self.args,"alpha")

    def test_invalid_arguments_before_search(self):
        for args in ({**self.args,"tenant":"beta"},{**self.args,"limit":True},
                     {"vector":[0,0,0],"limit":1},{"vector":[float("nan"),0,0],"limit":1},
                     {"vector":[1,2],"limit":1},{"vector":[1,2,3],"limit":4}):
            with self.assertRaises(GateError):
                self.rag.retrieve(args,"alpha")
        self.assertEqual(self.calls,[])

    def test_output_validation_and_empty(self):
        self.hits=[]
        self.assertEqual(self.rag.retrieve(self.args,"alpha"),{"documents":[]})
        self.assertFalse(self.rag.output_policy({"documents":[self.rag.store.retrieve("beta","beta-public")]},"alpha"))

    def test_runtime_scope(self):
        g=Gateway(strict_output=True)
        a="a"*40; b="b"*40
        g.add_principal("a","alpha",a,"agent",["rag:read"])
        g.add_principal("b","beta",b,"agent",[])
        g.register_tool(self.rag.tool());g.seal()
        self.assertEqual(g.invoke(a,"rag-search",self.args)["status"],"ALLOW")
        self.assertEqual(g.invoke(b,"rag-search",self.args)["status"],"DENY")
        self.hits=[self.hit(2,self.b)]
        self.assertEqual(g.invoke(a,"rag-search",self.args)["status"],"ERROR")
