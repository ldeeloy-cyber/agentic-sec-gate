"""Recorded external pointer cross-check; actual weight bytes verified in model CI."""
import copy
from pathlib import Path
import unittest
from unittest.mock import patch

from gate_core import GateError
from integrations.provenance import lfs_corroboration as c


def inventory():
    sha,size=c.parse_pointer(c.POINTER)
    return {"model":c.MODEL,"manifest_sha256":c.MANIFEST,
            "layers":[{"media_type":c.MEDIA,"sha256":sha,"size":size}]}


class CorroborationTests(unittest.TestCase):
    def test_exact_pointer_and_rehash(self):
        with patch.object(c,"audit_artifact") as check:
            result=c.corroborate(inventory(),Path("/fixture/blobs"))
        check.assert_called_once_with(Path("/fixture/blobs"),result["weight_sha256"],270885952)
        self.assertEqual(c.validate_report(inventory(),result),result)
        self.assertIs(result["publisher_signature_verified"],False)
        self.assertIs(result["training_provenance_verified"],False)

    def test_strict_pointer_format(self):
        variants=(c.POINTER+b"extra\n",c.POINTER.replace(b"270885952",b"0270885952"),
                  c.POINTER.replace(b"270885952",b"9999999999"),
                  c.POINTER.replace(b"sha256:",b"sha512:"),c.POINTER.replace(b"\n",b"\r\n"))
        for pointer in variants:
            with self.subTest(pointer=pointer),self.assertRaises(GateError):c.parse_pointer(pointer)

    def test_mismatched_inventory_denied_before_rehash(self):
        for mutate in ("model","manifest","duplicate","size","digest","type"):
            v=inventory()
            if mutate=="model":v["model"]="another:1"
            elif mutate=="manifest":v["manifest_sha256"]="0"*64
            elif mutate=="duplicate":v["layers"]*=2
            elif mutate=="size":v["layers"][0]["size"]+=1
            elif mutate=="digest":v["layers"][0]["sha256"]="0"*64
            else:v["layers"][0]["media_type"]="application/test"
            with self.subTest(mutate=mutate),patch.object(c,"audit_artifact") as check,self.assertRaises(GateError):
                c.corroborate(v,Path("/fixture"))
            check.assert_not_called()

    def test_no_upgrade_from_metadata_to_signature(self):
        report=c.expected(inventory())
        for field,value in (("publisher_signature_verified",True),("training_provenance_verified",True),
                            ("size_bytes",True),("pointer_source","https://wrong.invalid")):
            altered=copy.deepcopy(report);altered[field]=value
            with self.subTest(field=field),self.assertRaises(GateError):c.validate_report(inventory(),altered)
