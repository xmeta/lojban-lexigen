"""Portable synthetic checks; never load local evidence, download, or run pip."""
import hashlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import native_runtime_closure_v2 as closure
import native_runtime_supply_v2 as supply
import native_runtime_acquire as acquire


class Tests(unittest.TestCase):
    def test_parser_pin_and_tags(self):
        with patch.object(closure.n,"digest",return_value=("0"*64,b"")):
            with self.assertRaisesRegex(ValueError,"bootstrap parser pin mismatch"):
                closure.parser()
        tag="torch-2.11.0+cpu-cp312-cp312-manylinux_2_28_x86_64.whl"
        self.assertTrue(closure.tags_for(tag,"torch","2.11.0+cpu"))
        with self.assertRaises(ValueError):
            closure.tags_for(tag.replace("manylinux_2_28_x86_64","win_amd64"),"torch","2.11.0+cpu")

    def test_public_index(self):
        supply.Tests("test_exact").test_exact()

    def test_acquisition_fixture(self):
        data=b"synthetic wheel bytes, not an installable package"
        f="psutil-1.0-py3-none-any.whl"
        url="https://files.pythonhosted.org/packages/aa/bb/"+"c"*60+"/"+f
        row=dict(name="psutil",filename=f,url=url,size=len(data),sha256=hashlib.sha256(data).hexdigest())
        class Response(io.BytesIO):
            status=200
            headers={"Content-Length":str(len(data))}
            def geturl(self): return url
        class Opener:
            def open(self,req,timeout):
                if req.full_url!=url: raise AssertionError("unexpected URL")
                return Response(data)
        for bad in ("https://evil.test/"+f,url+"?x=1",url+".metadata"):
            with self.assertRaises(ValueError): acquire.url_check(dict(row,url=bad))
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);r={"received_bytes":0,"verified":False}
            acquire.download(row,root,r,Opener())
            self.assertTrue(r["verified"])
            self.assertEqual((root/f).read_bytes(),data)
            with self.assertRaises(ValueError): acquire.download(row,root,{"received_bytes":0},Opener())
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);r={"received_bytes":0,"verified":False}
            with self.assertRaisesRegex(ValueError,"SHA mismatch"):
                acquire.download(dict(row,sha256="0"*64),root,r,Opener())
            self.assertFalse((root/f).exists())
            self.assertFalse(r["verified"])


if __name__=="__main__":
    unittest.main()
