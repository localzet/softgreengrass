"""Synthetic archive cases, independent of actual runner artifacts."""
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from verify_candidate import verify, VERSION, STATUS, REQUIRED, LICENSE_ID, GENERATED_FILES
from notice_bundle import canonical, render, SCOPE, STATUS as REVIEW_STATUS
from sbom import document, ref, ROOT
from cbom import document as crypto_document

COMMIT = "12" * 32
TARGET = "aarch64-apple-darwin"
BASE = f"softgreengrass-{VERSION}-research-{TARGET}-{COMMIT[:12]}"

def digest(data, alg="sha256"):
    return hashlib.new(alg, data).hexdigest()

class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.p = Path(self.temp.name)
        self.archive = self.p / (BASE + ".tar.gz")
        self.files = {name: b"fixture" for name in REQUIRED}
        self.files["Cargo.lock"] = b'version = 4\n[[package]]\nname = "fixture"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "abababababababababababababababababababababababababababababababab"\n'
        text = "fixture license\n"
        self.bundle = {"schema": 1, "status": REVIEW_STATUS, "scope": SCOPE,
                       "commit": COMMIT, "target": TARGET,
                       "lock_sha256": digest(self.files["Cargo.lock"]), "notice_count": 1,
                       "packages": [{"name": "fixture", "version": "1.0.0",
                                     "source": "registry+https://github.com/rust-lang/crates.io-index",
                                     "license_expression": "MIT", "declared_license_file": None,
                                     "in_target_view": True, "review_flags": [], "review_status": REVIEW_STATUS,
                                     "notices": [{"file": "LICENSE", "text": text,
                                                  "sha256": digest(text.encode()), "bytes": len(text.encode())}]}]}
        self.files["THIRD-PARTY-NOTICES.json"] = canonical(self.bundle)
        self.files["THIRD-PARTY-NOTICES.txt"] = render(self.bundle)
        dep = ref(("fixture", "1.0.0", "registry+https://github.com/rust-lang/crates.io-index"))
        self.sbom = document(self.files["Cargo.lock"], self.bundle, self.files["sgg4"], COMMIT,
                             TARGET, VERSION, {ROOT: {dep}, dep: set()})
        self.files["SBOM.cdx.json"] = canonical(self.sbom)
        self.catalog = json.loads((Path(__file__).parent / "crypto_catalog.json").read_bytes())
        self.crypto_paths = {p for row in self.catalog["primitives"] + self.catalog["profiles"] +
                             self.catalog["extensions"] + self.catalog["excluded"] for p in row["sources"]}
        self.crypto_hashes = {p: digest(self.files.get(p, b"fixture")) for p in self.crypto_paths}
        self.cbom = crypto_document(self.catalog, self.files["sgg4"], COMMIT, TARGET, VERSION, self.crypto_hashes)
        self.files["CRYPTO-CATALOG.json"] = canonical(self.catalog)
        self.files["CBOM.cdx.json"] = canonical(self.cbom)
        self.meta = {"version": VERSION, "status": STATUS, "commit": COMMIT, "target": TARGET,
                     "rustc": f"rustc 1.100.1 (fixture)\nhost: {TARGET}\n",
                     "binary_sha256": digest(self.files["sgg4"]),
                     "binary_sha512": digest(self.files["sgg4"], "sha512"),
                     "cargo_lock_sha256": digest(self.files["Cargo.lock"]),
                     "third_party_review": REVIEW_STATUS,
                     "cbom_format": "CycloneDX 1.6",
                     "cbom_sha256": digest(self.files["CBOM.cdx.json"]),
                     "crypto_catalog_sha256": digest(self.files["CRYPTO-CATALOG.json"]),
                     "sbom_format": "CycloneDX 1.6",
                     "sbom_sha256": digest(self.files["SBOM.cdx.json"]),
                     "third_party_notices_sha256": digest(self.files["THIRD-PARTY-NOTICES.json"]),
                     "third_party_notices_text_sha256": digest(self.files["THIRD-PARTY-NOTICES.txt"]),
                     "license_id": LICENSE_ID,
                     "license_sha256": digest(self.files["LICENSE"])}
        self.files["BUILD.json"] = json.dumps(self.meta).encode()

    def pack(self, extra=None, duplicate=False):
        with tarfile.open(self.archive, "w:gz") as tar:
            for name, data in self.files.items():
                entry = tarfile.TarInfo(BASE + "/" + name)
                entry.mode = 0o755 if name == "sgg4" else 0o644
                entry.size = len(data)
                tar.addfile(entry, io.BytesIO(data))
                if duplicate and name == "sgg4":
                    tar.addfile(entry, io.BytesIO(data))
            if extra is not None:
                tar.addfile(extra)
        data = self.archive.read_bytes()
        for alg in ("sha256", "sha512"):
            (self.p / (BASE + "." + alg)).write_text(f"{digest(data, alg)}  {self.archive.name}\n")

    def verify(self):
        return verify(self.archive, COMMIT, TARGET)

    def test_valid(self):
        self.pack()
        self.assertEqual(self.verify()["commit"], COMMIT)

    def test_bad_checksum(self):
        self.pack()
        with self.archive.open("ab") as f:
            f.write(b"x")
        with self.assertRaises(ValueError):
            self.verify()

    def test_wrong_commit_even_with_recomputed_checksums(self):
        self.meta["commit"] = "ab" * 32
        self.files["BUILD.json"] = json.dumps(self.meta).encode()
        self.pack()
        with self.assertRaises(ValueError):
            self.verify()

    def test_wrong_binary_even_with_recomputed_checksums(self):
        self.files["sgg4"] = b"changed"
        self.pack()
        with self.assertRaises(ValueError):
            self.verify()

    def test_missing(self):
        del self.files["SECURITY.md"]
        self.pack()
        with self.assertRaises(ValueError):
            self.verify()

    def test_duplicate(self):
        self.pack(duplicate=True)
        with self.assertRaises(ValueError):
            self.verify()

    def test_traversal(self):
        self.pack(tarfile.TarInfo(BASE + "/docs/../../outside"))
        with self.assertRaises(ValueError):
            self.verify()

    def test_symlink(self):
        entry = tarfile.TarInfo(BASE + "/docs/extra.md")
        entry.type = tarfile.SYMTYPE
        entry.linkname = "/etc/passwd"
        self.pack(entry)
        with self.assertRaises(ValueError):
            self.verify()

    def test_wrong_target(self):
        self.meta["target"] = "x86_64-unknown-linux-gnu"
        self.files["BUILD.json"] = json.dumps(self.meta).encode()
        self.pack()
        with self.assertRaises(ValueError):
            self.verify()

    def test_decompressed_limit(self):
        self.files["docs/large.md"] = bytes(20000)
        self.pack()
        with patch("verify_candidate.LIMIT", 16384):
            with self.assertRaisesRegex(ValueError, "decompressed archive size"):
                self.verify()

    def test_missing_license(self):
        del self.files["LICENSE"]
        self.pack()
        with self.assertRaisesRegex(ValueError, "missing required"):
            self.verify()

    def test_changed_license(self):
        self.files["LICENSE"] = b"unrelated license"
        self.pack()
        with self.assertRaisesRegex(ValueError, "license hash mismatch"):
            self.verify()

    def test_wrong_license_identifier(self):
        self.meta["license_id"] = "MIT"
        self.files["BUILD.json"] = json.dumps(self.meta).encode()
        self.pack()
        with self.assertRaisesRegex(ValueError, "wrong project license"):
            self.verify()

    def test_changed_license_with_recomputed_hash_and_trusted_tree(self):
        source = self.p / "trusted"
        for name, data in self.files.items():
            if name not in ("sgg4", "BUILD.json") and name not in GENERATED_FILES:
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
        self.files["LICENSE"] = b"substituted terms"
        self.meta["license_sha256"] = digest(self.files["LICENSE"])
        self.files["BUILD.json"] = json.dumps(self.meta).encode()
        self.pack()
        # Internal hashes alone are not authorization for different terms.
        self.verify()
        with self.assertRaisesRegex(ValueError, "source mismatch: LICENSE"):
            verify(self.archive, COMMIT, TARGET, source)

    def refresh_notices(self):
        self.files["THIRD-PARTY-NOTICES.json"] = canonical(self.bundle)
        self.files["THIRD-PARTY-NOTICES.txt"] = render(self.bundle)
        self.meta["third_party_notices_sha256"] = digest(self.files["THIRD-PARTY-NOTICES.json"])
        self.meta["third_party_notices_text_sha256"] = digest(self.files["THIRD-PARTY-NOTICES.txt"])
        self.files["BUILD.json"] = json.dumps(self.meta).encode()

    def test_notice_omission(self):
        del self.files["THIRD-PARTY-NOTICES.txt"]
        self.pack()
        with self.assertRaisesRegex(ValueError, "missing required"):
            self.verify()

    def test_notice_hash_mismatch(self):
        self.files["THIRD-PARTY-NOTICES.json"] += b"x"
        self.pack()
        with self.assertRaisesRegex(ValueError, "notice bundle hash mismatch"):
            self.verify()

    def test_notice_omitted_package_even_with_updated_hashes(self):
        self.bundle["packages"] = []
        self.bundle["notice_count"] = 0
        self.refresh_notices()
        self.pack()
        with self.assertRaisesRegex(ValueError, "package coverage mismatch"):
            self.verify()

    def test_notice_modified_text_even_with_updated_bundle_hash(self):
        self.bundle["packages"][0]["notices"][0]["text"] = "modified"
        self.refresh_notices()
        self.pack()
        with self.assertRaisesRegex(ValueError, "notice byte/hash mismatch"):
            self.verify()

    def test_notice_wrong_target(self):
        self.bundle["target"] = "x86_64-unknown-linux-gnu"
        self.refresh_notices()
        self.pack()
        with self.assertRaisesRegex(ValueError, "notice commit/target mismatch"):
            self.verify()

    def test_notice_false_approval(self):
        self.bundle["status"] = "approved"
        self.refresh_notices()
        self.pack()
        with self.assertRaisesRegex(ValueError, "unexpected notice schema/status"):
            self.verify()

    def refresh_sbom(self):
        self.files["SBOM.cdx.json"] = canonical(self.sbom)
        self.meta["sbom_sha256"] = digest(self.files["SBOM.cdx.json"])
        self.files["BUILD.json"] = json.dumps(self.meta).encode()

    def test_sbom_missing(self):
        del self.files["SBOM.cdx.json"]
        self.pack()
        with self.assertRaisesRegex(ValueError, "missing required"):
            self.verify()

    def test_sbom_modified(self):
        self.files["SBOM.cdx.json"] += b"x"
        self.pack()
        with self.assertRaisesRegex(ValueError, "SBOM hash mismatch"):
            self.verify()

    def test_sbom_wrong_version_with_updated_hash(self):
        self.sbom["components"][0]["version"] = "2.0.0"
        self.refresh_sbom()
        self.pack()
        with self.assertRaisesRegex(ValueError, "SBOM component or build metadata mismatch"):
            self.verify()

    def test_sbom_unknown_dependency(self):
        self.sbom["dependencies"][0]["dependsOn"] = ["unknown"]
        self.refresh_sbom()
        self.pack()
        with self.assertRaisesRegex(ValueError, "SBOM unknown"):
            self.verify()

    def test_sbom_unreachable(self):
        for d in self.sbom["dependencies"]:
            d["dependsOn"] = []
        self.refresh_sbom()
        self.pack()
        with self.assertRaisesRegex(ValueError, "SBOM unreachable"):
            self.verify()

    def test_sbom_wrong_binary(self):
        self.sbom["metadata"]["component"]["hashes"][0]["content"] = "00" * 32
        self.refresh_sbom()
        self.pack()
        with self.assertRaisesRegex(ValueError, "SBOM component or build metadata mismatch"):
            self.verify()

    def refresh_cbom(self):
        self.files["CBOM.cdx.json"] = canonical(self.cbom)
        self.meta["cbom_sha256"] = digest(self.files["CBOM.cdx.json"])
        self.files["BUILD.json"] = json.dumps(self.meta).encode()

    def test_cbom_missing(self):
        del self.files["CBOM.cdx.json"]
        self.pack()
        with self.assertRaisesRegex(ValueError, "missing required"):
            self.verify()

    def test_cbom_tampered(self):
        self.files["CBOM.cdx.json"] += b"x"
        self.pack()
        with self.assertRaisesRegex(ValueError, "CBOM hash mismatch"):
            self.verify()

    def test_cbom_asset_removed_with_new_hash(self):
        self.cbom["components"].pop()
        self.refresh_cbom()
        self.pack()
        with self.assertRaisesRegex(ValueError, "CBOM asset/build mismatch"):
            self.verify()

    def test_cbom_wrong_binary(self):
        self.cbom["metadata"]["component"]["hashes"][0]["content"] = "00"*32
        self.refresh_cbom()
        self.pack()
        with self.assertRaisesRegex(ValueError, "CBOM asset/build mismatch"):
            self.verify()

    def test_cbom_missing_suite(self):
        self.catalog["profiles"].pop()
        self.files["CRYPTO-CATALOG.json"] = canonical(self.catalog)
        self.meta["crypto_catalog_sha256"] = digest(self.files["CRYPTO-CATALOG.json"])
        self.files["BUILD.json"] = json.dumps(self.meta).encode()
        self.pack()
        with self.assertRaisesRegex(ValueError, "SGG4 suite coverage mismatch"):
            self.verify()

    def test_duplicate_json_key(self):
        self.files["BUILD.json"] = b'{"commit":"x","commit":"y"}'
        self.pack()
        with self.assertRaises(ValueError):
            self.verify()

if __name__ == "__main__":
    unittest.main()
