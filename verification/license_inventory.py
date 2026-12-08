"""Collect actual Cargo license declarations and shipped notice files for review.

Not an SPDX expression evaluator, legal clearance, SBOM, or linker analysis.
No build scripts are executed. Output is evidence, not redistribution approval.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tomllib

GRAPHS = {
    "core": "Cargo.toml",
    "fuzz": "fuzz/Cargo.toml",
    "hqc": "research/hybrid-pq-hqc/Cargo.toml",
}
TARGETS = (
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "aarch64-apple-darwin",
)
NOTICE = re.compile(r"^(licen[cs]e|copying|copyright|notice|authors|unlicense|patents)(?:$|[._-])", re.I)
MAX_NOTICE = 4 * 1024 * 1024
MAX_FILES = 20000
MAX_NOTICE_TOTAL = 32 * 1024 * 1024
LICENSE_NAME = re.compile(r"^(licen[cs]e|copying|unlicense)(?:$|[._-])", re.I)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")

def collect_package(pkg, project, dest):
    root = Path(pkg["manifest_path"]).resolve().parent
    local = pkg["source"] is None
    if local and not root.is_relative_to(project):
        raise ValueError("unexpected external path package")
    name, version = pkg["name"], pkg["version"]
    if not re.fullmatch(r"[A-Za-z0-9_-]+", name):
        raise ValueError("invalid package name")
    if not re.fullmatch(r"[A-Za-z0-9.+-]+", version):
        raise ValueError("invalid package version")
    source = pkg["source"] or "project"
    package_dir = f"{name}-{version}-{digest(source.encode())[:12]}"
    dest = dest / package_dir
    candidates = set()
    for path in root.iterdir():
        if NOTICE.match(path.name) and path.is_file():
            candidates.add(path)
        if path.name.lower() in ("licenses", "licences") and path.is_dir() and not path.is_symlink():
            for child in path.rglob("*"):
                if child.is_file():
                    candidates.add(child)
    # Registry packages can contain separately licensed vendored source
    # (e.g. libFuzzer). Do not recurse into the local project/build tree.
    if not local:
        count = 0
        for directory, dirs, names in os.walk(root, followlinks=False):
            dirs[:] = sorted(d for d in dirs if not (Path(directory) / d).is_symlink())
            for filename in sorted(names):
                count += 1
                if count > MAX_FILES:
                    raise ValueError(f"{name}: notice scan exceeds file count limit")
                if NOTICE.match(filename):
                    path = Path(directory) / filename
                    if path.is_file():
                        candidates.add(path)
    declared = pkg.get("license_file")
    missing = False
    if declared:
        path = root / declared
        if not path.is_file():
            missing = True
        else:
            candidates.add(path)
    entries = []
    flags = []
    if not pkg.get("license") and not declared:
        flags.append("missing_license_declaration")
    if missing:
        flags.append("declared_license_file_missing")
    total = 0
    license_candidate = False
    for path in sorted(candidates):
        resolved = path.resolve()
        allowed = project if local else root
        if not resolved.is_relative_to(allowed):
            flags.append("notice_outside_allowed_tree")
            continue
        rel = resolved.relative_to(allowed)
        with resolved.open("rb") as stream:
            data = stream.read(MAX_NOTICE + 1)
        if len(data) > MAX_NOTICE:
            flags.append("oversized_notice")
            continue
        total += len(data)
        if total > MAX_NOTICE_TOTAL:
            raise ValueError(f"{name}: notice bytes exceed total limit")
        if LICENSE_NAME.match(path.name) or (declared and path == root / declared) or "licenses" in [x.lower() for x in rel.parts[:-1]]:
            license_candidate = True
        # Keep raw upstream bytes, and never write upstream paths outside output.
        out = dest / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
        entries.append({"file": rel.as_posix(), "sha256": digest(data), "bytes": len(data)})
    if not entries:
        flags.append("no_candidate_notice_file")
    if not license_candidate:
        flags.append("no_candidate_license_text")
    expression = pkg.get("license") or ""
    if " AND " in expression or " WITH " in expression:
        flags.append("compound_or_exception_expression_review")
    if "/" in expression:
        flags.append("legacy_license_expression_review")
    return {
        "name": name, "version": version, "source": source, "project_package": local,
        "license_expression": pkg.get("license"), "declared_license_file": declared,
        "repository": pkg.get("repository"), "notice_directory": package_dir,
        "notices": entries, "review_flags": sorted(set(flags)),
        "review_status": "pending_manual_review",
    }

def metadata(project, manifest, target=None):
    cmd = ["cargo", "+1.100.1", "metadata", "--locked", "--format-version", "1",
           "--manifest-path", manifest]
    if target:
        cmd += ["--filter-platform", target]
    return json.loads(subprocess.check_output(cmd, cwd=project))

def packages_for(meta):
    ids = {node["id"] for node in meta["resolve"]["nodes"]}
    packages = {p["id"]: p for p in meta["packages"]}
    if not ids <= packages.keys():
        raise ValueError("incomplete resolution metadata")
    return [packages[i] for i in sorted(ids)]

def lock_registry_pairs(lock):
    raw = tomllib.loads(lock.read_text())
    return {(p["name"], p["version"], p["source"]) for p in raw["package"] if "source" in p}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    project = Path(__file__).resolve().parents[1]
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=project, text=True).strip()
    summary = {"commit": commit, "review_status": "pending_manual_review", "graphs": {}}
    for graph, manifest in GRAPHS.items():
        lock = project / Path(manifest).with_name("Cargo.lock")
        lock_digest = digest(lock.read_bytes())
        meta = metadata(project, manifest)
        packages = packages_for(meta)
        resolved = {(p["name"], p["version"], p["source"]) for p in packages if p["source"]}
        locked = lock_registry_pairs(lock)
        if not resolved <= locked:
            raise ValueError(f"{graph}: metadata includes packages outside lockfile")
        rows = [collect_package(p, project, out / graph / "notices") for p in packages]
        rows.sort(key=lambda r: (r["name"], r["version"], r["source"]))
        third = [r for r in rows if not r["project_package"]]
        expressions = Counter(r["license_expression"] or "(license-file or missing)" for r in third)
        flags = Counter(flag for r in third for flag in r["review_flags"])
        target_views = {}
        if graph == "core":
            for target in TARGETS:
                view = packages_for(metadata(project, manifest, target))
                target_views[target] = sorted(
                    f'{p["name"]}@{p["version"]} [{p["source"] or "project"}]' for p in view)
        # Lockfile may include optional/inactive packages; do not silently
        # interpret those as shipped binaries or fully reviewed packages.
        absent = sorted(locked - resolved)
        report = {"graph": graph, "commit": commit, "manifest": manifest,
                  "lock_sha256": lock_digest, "packages": rows,
                  "locked_but_not_resolved": absent, "target_views": target_views,
                  "review_status": "pending_manual_review"}
        write_json(out / graph / "inventory.json", report)
        if digest(lock.read_bytes()) != lock_digest:
            raise ValueError(f"{graph}: lockfile changed")
        summary["graphs"][graph] = {"resolved_packages": len(rows),
            "third_party_packages": len(third), "license_expressions": dict(expressions),
            "review_flags": dict(flags), "locked_but_not_resolved": len(absent),
            "flagged_packages": [{"name": r["name"], "version": r["version"],
                                  "license_expression": r["license_expression"],
                                  "flags": r["review_flags"]}
                                 for r in third if r["review_flags"]],
            "target_view_counts": {k: len(v) for k,v in target_views.items()}}
    write_json(out / "summary.json", summary)
    print(json.dumps(summary, sort_keys=True), flush=True)

if __name__ == "__main__":
    main()
