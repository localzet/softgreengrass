"""Synthetic tests of notice collection and graph selection."""
from pathlib import Path
import tempfile
import unittest
from license_inventory import collect_package, packages_for, digest

class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.crate = self.root / "crate"
        self.crate.mkdir()
        self.pkg = {"name": "example", "version": "1.0.0",
                    "source": "registry+https://example.invalid",
                    "manifest_path": str(self.crate / "Cargo.toml"),
                    "license": "MIT OR Apache-2.0", "license_file": None}
        self.dest = self.root / "out"

    def collect(self):
        return collect_package(self.pkg, self.root, self.dest)

    def test_exact_bytes_and_expression(self):
        data = b"example notice\r\n"
        (self.crate / "LICENSE-MIT").write_bytes(data)
        (self.crate / "LICENSES").mkdir()
        (self.crate / "LICENSES" / "Apache-2.0.txt").write_bytes(b"second")
        r = self.collect()
        self.assertEqual(r["license_expression"], "MIT OR Apache-2.0")
        self.assertEqual(r["review_flags"], [])
        self.assertEqual(len(r["notices"]), 2)
        self.assertEqual((self.dest / r["notice_directory"] / "LICENSE-MIT").read_bytes(), data)
        self.assertIn(digest(data), [n["sha256"] for n in r["notices"]])
        self.assertEqual(r["review_status"], "pending_manual_review")

    def test_missing_declaration_and_notice(self):
        self.pkg["license"] = None
        r = self.collect()
        self.assertEqual(r["review_flags"], ["missing_license_declaration", "no_candidate_license_text", "no_candidate_notice_file"])

    def test_missing_declared_file(self):
        self.pkg["license"] = None
        self.pkg["license_file"] = "CUSTOM"
        self.assertIn("declared_license_file_missing", self.collect()["review_flags"])

    def test_outside_notice_not_copied(self):
        outside = self.root / "outside"
        outside.write_text("not a crate notice")
        (self.crate / "LICENSE").symlink_to(outside)
        r = self.collect()
        self.assertIn("notice_outside_allowed_tree", r["review_flags"])
        self.assertEqual(r["notices"], [])

    def test_nested_vendor_notice(self):
        nested = self.crate / "vendor" / "library"
        nested.mkdir(parents=True)
        (nested / "LICENSE.TXT").write_bytes(b"vendor terms")
        self.pkg["license"] = "(MIT OR Apache-2.0) AND NCSA"
        r = self.collect()
        self.assertIn("compound_or_exception_expression_review", r["review_flags"])
        self.assertEqual(r["notices"][0]["file"], "vendor/library/LICENSE.TXT")
        self.assertNotIn("no_candidate_license_text", r["review_flags"])

    def test_authors_is_not_a_license_text(self):
        (self.crate / "AUTHORS").write_bytes(b"names")
        r = self.collect()
        self.assertIn("no_candidate_license_text", r["review_flags"])
        self.assertNotIn("no_candidate_notice_file", r["review_flags"])

    def test_resolved_only(self):
        m = {"resolve": {"nodes": [{"id": "a"}]}, "packages": [{"id": "a"}, {"id": "b"}]}
        self.assertEqual(packages_for(m), [{"id": "a"}])

if __name__ == "__main__":
    unittest.main()
