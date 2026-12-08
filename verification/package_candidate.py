"""Package only tested research binaries; no signing or public release."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
from notice_bundle import generate
from sbom import generate as generate_sbom
from cbom import generate as generate_cbom

def sha(path, name):
    return hashlib.new(name, path.read_bytes()).hexdigest()

def main():
    binary, target, outdir, epoch = Path(sys.argv[1]).resolve(), sys.argv[2], Path(sys.argv[3]), int(sys.argv[4])
    if not re.fullmatch(r"[a-z0-9_-]+", target):
        raise ValueError("invalid target")
    version = subprocess.check_output([binary, "--version"], text=True).strip()
    assert version == "sgg4 1.0.0-rc.1", version
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    assert re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit)
    base = f"softgreengrass-1.0.0-rc.1-research-{target}-{commit[:12]}"
    outdir.mkdir(parents=True, exist_ok=True)
    archive = outdir / f"{base}.tar.gz"
    notice_json, notice_text = generate(Path.cwd().resolve(), commit, target)
    binary_bytes = binary.read_bytes()
    sbom = generate_sbom(Path.cwd().resolve(), Path("Cargo.lock").read_bytes(),
                         json.loads(notice_json), binary_bytes, commit, target, version.split()[1])
    crypto_catalog, cbom = generate_cbom(Path.cwd().resolve(), binary_bytes, commit, target, version.split()[1])
    metadata = {
        "version": version.split()[1], "status": "research-only, not independently audited",
        "target": target, "commit": commit, "source_date_epoch": epoch,
        "rustc": subprocess.check_output(["rustc", "+1.100.1", "-vV"], text=True),
        "cargo_lock_sha256": sha(Path("Cargo.lock"), "sha256"),
        "license_id": "LicenseRef-SOFTGREENGRASS-Research-1.0",
        "license_sha256": sha(Path("LICENSE"), "sha256"),
        "third_party_notices_sha256": hashlib.sha256(notice_json).hexdigest(),
        "third_party_notices_text_sha256": hashlib.sha256(notice_text).hexdigest(),
        "third_party_review": "pending_manual_review",
        "cbom_format": "CycloneDX 1.6",
        "cbom_sha256": hashlib.sha256(cbom).hexdigest(),
        "crypto_catalog_sha256": hashlib.sha256(crypto_catalog).hexdigest(),
        "sbom_format": "CycloneDX 1.6",
        "sbom_sha256": hashlib.sha256(sbom).hexdigest(),
        "binary_sha256": sha(binary, "sha256"), "binary_sha512": sha(binary, "sha512"),
    }
    contents = {"sgg4": (binary_bytes, 0o755),
                "SBOM.cdx.json": (sbom, 0o644),
                "CBOM.cdx.json": (cbom, 0o644),
                "CRYPTO-CATALOG.json": (crypto_catalog, 0o644),
                "THIRD-PARTY-NOTICES.json": (notice_json, 0o644),
                "THIRD-PARTY-NOTICES.txt": (notice_text, 0o644),
                "BUILD.json": ((json.dumps(metadata, indent=2, sort_keys=True) + "\n").encode(), 0o644)}
    for path in [Path("README.md"), Path("SECURITY.md"), Path("LICENSE"), Path("Cargo.lock"), *sorted(Path("docs").glob("*.md"))]:
        contents[path.as_posix()] = (path.read_bytes(), 0o644)
    with archive.open("xb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=epoch) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for name, (data, mode) in sorted(contents.items()):
                entry = tarfile.TarInfo(f"{base}/{name}")
                entry.size, entry.mode, entry.mtime = len(data), mode, epoch
                entry.uid = entry.gid = 0
                entry.uname = entry.gname = ""
                tar.addfile(entry, io.BytesIO(data))
    # Check exact package contents and execute extracted binary, not a second
    # unrelated build. Extract only the expected regular binary member.
    with tempfile.TemporaryDirectory() as temp, tarfile.open(archive, "r:gz") as tar:
        assert tar.getnames() == [f"{base}/{name}" for name in sorted(contents)]
        for name, (data, _) in contents.items():
            entry = tar.getmember(f"{base}/{name}")
            assert entry.isfile()
            assert tar.extractfile(entry).read() == data
        p = Path(temp)
        executable = p / "sgg4"
        executable.write_bytes(tar.extractfile(f"{base}/sgg4").read())
        executable.chmod(0o700)
        assert subprocess.check_output([executable, "--version"], text=True).strip() == version
        (p / "input").write_bytes(b"research candidate package smoke")
        for args in [
            ["seal", "input", "object", "--suite", "core-siv", "--key", "key"],
            ["verify", "object", "--key", "key"],
            ["open", "object", "restored", "--key", "key"],
        ]:
            subprocess.run([executable, *args], cwd=p, check=True)
        assert (p / "input").read_bytes() == (p / "restored").read_bytes()
    for name in ("sha256", "sha512"):
        (outdir / f"{base}.{name}").write_text(f"{sha(archive, name)}  {archive.name}\n")
    print(json.dumps(metadata, sort_keys=True), flush=True)
    print(f"PASS: archive and extracted binary verified: {archive.name}", flush=True)

if __name__ == "__main__":
    main()
