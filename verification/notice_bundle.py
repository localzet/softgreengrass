"""Generate/validate conservative third-party notice evidence, not clearance."""
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tempfile
import tomllib

STATUS = "pending_manual_review"
SCOPE = "all locked core registry packages; target view is metadata, not linked binary inventory"
LIMIT = 16 * 1024 * 1024

def require(test, message):
    if not test:
        raise ValueError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def canonical(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()

def identity(row):
    return (row["name"], row["version"], row["source"])

def lock_ids(lock):
    return {(p["name"], p["version"], p["source"])
            for p in tomllib.loads(lock.decode())["package"] if "source" in p}

def label(row):
    return f'{row["name"]}@{row["version"]} [{row["source"]}]'

def safe_relative(name):
    p = PurePosixPath(name)
    return bool(p.parts) and not p.is_absolute() and ".." not in p.parts and p.as_posix() == name

def render(bundle):
    parts = [
        "SOFTGREENGRASS — THIRD-PARTY NOTICES (REVIEW EVIDENCE)\n",
        "Not a complete legal clearance or a linked-binary inventory.\n",
        "Independent third-party licenses remain applicable.\n",
        f"Commit: {bundle['commit']}\nTarget: {bundle['target']}\n",
        f"Scope: {SCOPE}\nStatus: {STATUS}\n",
    ]
    for row in bundle["packages"]:
        parts += ["\n" + "=" * 72 + "\n", label(row) + "\n",
                  "Declared license: " + str(row["license_expression"]) + "\n",
                  "Target metadata view: " + str(row["in_target_view"]) + "\n",
                  "Review flags: " + (", ".join(row["review_flags"]) or "none identified by collector") + "\n"]
        for notice in row["notices"]:
            parts += ["\n--- " + notice["file"] + " (SHA-256 " + notice["sha256"] + ") ---\n",
                      notice["text"], "\n"]
    return "".join(parts).encode("utf-8")

def validate(bundle, lock, commit, target):
    require(bundle["schema"] == 1 and bundle["status"] == STATUS and bundle["scope"] == SCOPE,
            "unexpected notice schema/status")
    require(bundle["commit"] == commit and bundle["target"] == target, "notice commit/target mismatch")
    require(bundle["lock_sha256"] == sha(lock), "notice lockfile mismatch")
    rows = bundle["packages"]
    keys = [identity(r) for r in rows]
    require(keys == sorted(set(keys)) and set(keys) == lock_ids(lock), "notice package coverage mismatch")
    count = 0
    for row in rows:
        require(type(row["in_target_view"]) is bool, "invalid target flag")
        require(row["review_status"] == STATUS, "unsupported notice review status")
        flags = row["review_flags"]
        require(flags == sorted(set(flags)), "invalid review flags")
        require(bool(row["license_expression"] or row["declared_license_file"]) or
                "missing_license_declaration" in flags, "missing license declaration flag")
        seen = set()
        for notice in row["notices"]:
            name = notice["file"]
            require(safe_relative(name) and name not in seen, "invalid or duplicate notice path")
            seen.add(name)
            data = notice["text"].encode("utf-8")
            require(len(data) == notice["bytes"] and sha(data) == notice["sha256"], "notice byte/hash mismatch")
            count += 1
        require(bool(seen) or "no_candidate_notice_file" in flags, "missing notice flag")
    require(bundle["notice_count"] == count, "notice count mismatch")

def generate(project, commit, target):
    from license_inventory import collect_package, metadata, packages_for
    lock = (project / "Cargo.lock").read_bytes()
    rows = []
    view = {p["id"] for p in packages_for(metadata(project, "Cargo.toml", target))}
    with tempfile.TemporaryDirectory() as temp:
        dest = Path(temp)
        for pkg in packages_for(metadata(project, "Cargo.toml")):
            if pkg["source"] is None:
                continue
            row = collect_package(pkg, project, dest)
            row["in_target_view"] = pkg["id"] in view
            for n in row["notices"]:
                data = (dest / row["notice_directory"] / n["file"]).read_bytes()
                n["text"] = data.decode("utf-8", errors="strict")
            del row["notice_directory"]
            del row["project_package"]
            rows.append(row)
    rows.sort(key=identity)
    bundle = {"schema": 1, "status": STATUS, "scope": SCOPE,
              "commit": commit, "target": target, "lock_sha256": sha(lock),
              "packages": rows, "notice_count": sum(len(r["notices"]) for r in rows)}
    validate(bundle, lock, commit, target)
    require((project / "Cargo.lock").read_bytes() == lock, "lock changed during collection")
    raw, human = canonical(bundle), render(bundle)
    require(len(raw) <= LIMIT and len(human) <= LIMIT, "notice bundle too large")
    return raw, human

def inspect(raw, human, lock, commit, target):
    require(len(raw) <= LIMIT and len(human) <= LIMIT, "notice bundle too large")
    bundle = json.loads(raw)
    require(canonical(bundle) == raw, "noncanonical notice JSON")
    validate(bundle, lock, commit, target)
    require(render(bundle) == human, "human-readable notices mismatch")
    return bundle
