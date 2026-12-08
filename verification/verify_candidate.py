"""Read-only, bounded research archive inspection. Checksums are NOT provenance."""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile
from notice_bundle import inspect as inspect_notices
from sbom import inspect as inspect_sbom
from cbom import inspect as inspect_cbom

VERSION = "1.0.0-rc.1"
TARGETS = {"x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "aarch64-apple-darwin"}
LICENSE_ID = "LicenseRef-SOFTGREENGRASS-Research-1.0"
NOTICE_FILES = {"THIRD-PARTY-NOTICES.json", "THIRD-PARTY-NOTICES.txt"}
GENERATED_FILES = NOTICE_FILES | {"SBOM.cdx.json", "CBOM.cdx.json", "CRYPTO-CATALOG.json"}
REQUIRED = GENERATED_FILES | {"sgg4", "BUILD.json", "Cargo.lock", "README.md", "SECURITY.md", "LICENSE",
            "docs/FORMAT.md", "docs/RESEARCH-CANDIDATE.md", "docs/RELEASE-GATES.md", "docs/LICENSING.md"}
LIMIT = 64 * 1024 * 1024
STATUS = "research-only, not independently audited"

def require(condition, message):
    if not condition:
        raise ValueError(message)

def sha(data, algorithm):
    return hashlib.new(algorithm, data).hexdigest()

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def verify(archive, commit, target, source_tree=None):
    require(re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", commit), "expected full commit SHA")
    require(target in TARGETS, "unsupported candidate target")
    base = f"softgreengrass-{VERSION}-research-{target}-{commit[:12]}"
    require(archive.name == base + ".tar.gz", "archive name does not bind expected target and commit")
    with archive.open("rb") as f:
        compressed = f.read(LIMIT + 1)
    require(0 < len(compressed) <= LIMIT, "compressed archive size out of bounds")
    for algorithm in ("sha256", "sha512"):
        side = archive.with_name(base + "." + algorithm)
        with side.open("rb") as f:
            checksum = f.read(1025)
        require(len(checksum) <= 1024, "oversized checksum sidecar")
        require(checksum == f"{sha(compressed, algorithm)}  {archive.name}\n".encode(),
                "archive checksum mismatch: " + algorithm)

    # Bound the entire decompressed stream, including tar metadata and padding,
    # before passing it to tarfile. No path extraction or executable invocation.
    with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as gz:
        plain = gz.read(LIMIT + 1)
    require(len(plain) <= LIMIT, "decompressed archive size exceeds limit")
    contents = {}
    total = 0
    with tarfile.open(fileobj=io.BytesIO(plain), mode="r:") as tar:
        for member in tar:
            require(member.isfile() and not member.issparse(), "nonregular member")
            prefix = base + "/"
            require(member.name.startswith(prefix), "unexpected root")
            name = member.name[len(prefix):]
            require(name in REQUIRED or re.fullmatch(r"docs/[A-Za-z0-9_-]+\.md", name),
                    "unexpected member: " + name)
            require(name not in contents and len(contents) < 128, "duplicate or excessive members")
            require(0 <= member.size <= LIMIT-total, "uncompressed size exceeds limit")
            require(member.mode == (0o755 if name == "sgg4" else 0o644), "unexpected mode")
            require(member.uid == member.gid == 0, "unexpected owner")
            data = tar.extractfile(member).read()
            require(len(data) == member.size, "truncated member")
            contents[name] = data
            total += len(data)
    require(REQUIRED <= contents.keys(), "missing required package files")
    require(len(contents["BUILD.json"]) <= 16384, "oversized BUILD.json")
    metadata = json.loads(contents["BUILD.json"], object_pairs_hook=unique_object)
    require(isinstance(metadata, dict), "BUILD.json must be an object")
    require(metadata.get("version") == VERSION and metadata.get("status") == STATUS,
            "unexpected version/status")
    require(metadata.get("commit") == commit and metadata.get("target") == target,
            "metadata does not match expected commit/target")
    require(f"host: {target}" in metadata.get("rustc", "").splitlines()
            and "rustc 1.100.1 " in metadata.get("rustc", ""), "unexpected compiler")
    for alg in ("sha256", "sha512"):
        require(metadata.get("binary_" + alg) == sha(contents["sgg4"], alg), "binary hash mismatch")
    require(metadata.get("cargo_lock_sha256") == sha(contents["Cargo.lock"], "sha256"),
            "embedded lockfile hash mismatch")
    require(metadata.get("license_id") == LICENSE_ID, "wrong project license identifier")
    require(metadata.get("license_sha256") == sha(contents["LICENSE"], "sha256"),
            "embedded license hash mismatch")
    require(metadata.get("third_party_review") == "pending_manual_review", "unexpected third-party review status")
    require(metadata.get("third_party_notices_sha256") == sha(contents["THIRD-PARTY-NOTICES.json"], "sha256"),
            "notice bundle hash mismatch")
    require(metadata.get("third_party_notices_text_sha256") == sha(contents["THIRD-PARTY-NOTICES.txt"], "sha256"),
            "notice text hash mismatch")
    notices = inspect_notices(contents["THIRD-PARTY-NOTICES.json"], contents["THIRD-PARTY-NOTICES.txt"],
                              contents["Cargo.lock"], commit, target)
    require(metadata.get("sbom_format") == "CycloneDX 1.6", "unexpected SBOM format")
    require(metadata.get("sbom_sha256") == sha(contents["SBOM.cdx.json"], "sha256"), "SBOM hash mismatch")
    inspect_sbom(contents["SBOM.cdx.json"], contents["Cargo.lock"], notices, contents["sgg4"],
                 commit, target, VERSION)
    require(metadata.get("cbom_format") == "CycloneDX 1.6", "unexpected CBOM format")
    require(metadata.get("cbom_sha256") == sha(contents["CBOM.cdx.json"], "sha256"), "CBOM hash mismatch")
    require(metadata.get("crypto_catalog_sha256") == sha(contents["CRYPTO-CATALOG.json"], "sha256"), "crypto catalog hash mismatch")
    if source_tree is not None:
        expected = {"README.md", "SECURITY.md", "LICENSE", "Cargo.lock"}
        expected.update(p.relative_to(source_tree).as_posix()
                        for p in (source_tree / "docs").glob("*.md"))
        require(set(contents) == expected | GENERATED_FILES | {"sgg4", "BUILD.json"}, "source file set mismatch")
        for name in expected:
            require(contents[name] == (source_tree / name).read_bytes(), "source mismatch: " + name)
    inspect_cbom(contents["CBOM.cdx.json"], contents["CRYPTO-CATALOG.json"], contents["sgg4"],
                 commit, target, VERSION, source_tree)
    return metadata

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--commit", required=True, help="independently obtained full source SHA")
    parser.add_argument("--target", required=True, choices=sorted(TARGETS))
    parser.add_argument("--source-tree", type=Path, help="optional trusted exact source checkout")
    args = parser.parse_args()
    result = verify(args.archive, args.commit, args.target, args.source_tree)
    print(json.dumps(result, sort_keys=True))
    print("PASS: archive structure, expected metadata and checksums; provenance not checked")

if __name__ == "__main__":
    main()
