import json
import tempfile
import unittest
from pathlib import Path
import pqc_guard as g

class DiscoveryTests(unittest.TestCase):
    def test_rsa_signature(self):
        f = g.scan_text('Signature.getInstance("SHA256withRSA");', 'A.java')[0]
        self.assertEqual((f.family,f.classification), ("RSA","quantum-vulnerable"))
    def test_pqc(self):
        self.assertEqual(g.scan_text('KEM.getInstance("ML-KEM-768");', 'A.java')[0].family,"ML-KEM")
    def test_comments_and_strings(self):
        source = '// Cipher.getInstance("RSA");\n/* Signature.getInstance("RSA"); */\nString x = "Cipher.getInstance(\\\"RSA\\\")";'
        self.assertEqual(g.scan_text(source, 'A.java'), [])
    def test_dynamic(self):
        for source in ['Cipher.getInstance(name);','Cipher.getInstance("R" + "SA");']:
            f = g.scan_text(source, 'A.java')[0]
            self.assertIsNone(f.algorithm)
            self.assertEqual(f.classification,"unresolved")
    def test_multiline_provider(self):
        f = g.scan_text('java.security.Signature\n.getInstance(\n"SHA256withECDSA", provider);', 'A.java')[0]
        self.assertEqual((f.family,f.line),("ECC",1))
    def test_policy(self):
        fs = g.scan_text('Signature.getInstance("SHA256withRSA"); KEM.getInstance("ML-KEM-768"); Cipher.getInstance(x);', 'A.java')
        policy = {"blocked_families":["RSA"],"block_unresolved":True}
        self.assertEqual([f.family for f in g.violations(fs,policy)], ["RSA","UNKNOWN"])
    def test_cbom(self):
        fs = g.scan_text('KEM.getInstance("ML-KEM-768"); KEM.getInstance(name);', 'A.java')
        b = g.cbom(fs)
        self.assertEqual(b["specVersion"],"1.6")
        self.assertEqual(len(b["components"]),1)
        self.assertEqual(b["components"][0]["cryptoProperties"]["assetType"],"algorithm")
    def test_fixtures(self):
        root = Path(__file__).resolve().parents[1]
        policy = g.load_policy(root/"policy.json")
        clean, n = g.scan(root/"examples/clean")
        legacy, m = g.scan(root/"examples/legacy")
        self.assertEqual((n,m),(1,1))
        self.assertEqual(len(g.violations(clean,policy)),0)
        self.assertEqual(len(g.violations(legacy,policy)),2)
    def test_unknown_policy(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"policy.json"
            p.write_text(json.dumps({"blocked_families":["INVALID"],"block_unresolved":True}))
            with self.assertRaises(ValueError):
                g.load_policy(p)
    def test_missing_files(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(g.scan(Path(d)),([],0))

if __name__ == "__main__":
    unittest.main()
