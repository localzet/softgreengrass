"""Negative tests of assurance evidence structure, not security proofs."""
import copy
import json
from pathlib import Path
import unittest
from assurance_dossier import validate, report, markdown

BASE=Path(__file__).parent
DATA=json.loads((BASE/"assurance_claims.json").read_bytes())
CATALOG=json.loads((BASE/"crypto_catalog.json").read_bytes())
TRACKED={p:{"sha256":"00"*32,"git_blob":"11"*32,"bytes":1,"mode":"100644"}
         for c in DATA["claims"] for p in c["paths"]}

class DossierTests(unittest.TestCase):
    def setUp(self):
        self.data=copy.deepcopy(DATA)

    def test_valid(self):
        validate(self.data,CATALOG,TRACKED)
        r=report(self.data,"12"*32,TRACKED)
        self.assertFalse(r["independent_audit"])
        self.assertFalse(r["release_authorized"])
        self.assertIn(b"Historical CI runs",markdown(r))

    def test_missing_asset(self):
        self.data["claims"][0]["assets"].pop()
        with self.assertRaisesRegex(ValueError,"coverage"):
            validate(self.data,CATALOG,TRACKED)

    def test_unsafe_path(self):
        self.data["claims"][0]["paths"].append("../outside")
        with self.assertRaisesRegex(ValueError,"evidence path"):
            validate(self.data,CATALOG,TRACKED)

    def test_no_assumptions(self):
        self.data["claims"][0]["assumptions"]=""
        with self.assertRaisesRegex(ValueError,"assumptions"):
            validate(self.data,CATALOG,TRACKED)

    def test_false_risk_closure(self):
        self.data["risks"][0]["status"]="closed"
        with self.assertRaisesRegex(ValueError,"closure"):
            validate(self.data,CATALOG,TRACKED)

    def test_non_rust_evidence(self):
        rows = [c for c in self.data["claims"] if not any(p.endswith(".rs") for p in c["paths"])]
        self.assertTrue(rows)
        validate(self.data,CATALOG,TRACKED)
        rows[0]["paths"] = [p for p in rows[0]["paths"] if p.endswith(".md")]
        with self.assertRaisesRegex(ValueError,"implementation or documentation"):
            validate(self.data,CATALOG,TRACKED)

    def test_bad_evidence_commit(self):
        self.data["historical"][0]["commit"]="main"
        with self.assertRaisesRegex(ValueError,"historical"):
            validate(self.data,CATALOG,TRACKED)

    def test_duplicate_run(self):
        self.data["historical"].append(self.data["historical"][0])
        with self.assertRaisesRegex(ValueError,"run IDs"):
            validate(self.data,CATALOG,TRACKED)

if __name__=="__main__":
    unittest.main()
