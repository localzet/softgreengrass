"""CycloneDX 1.6 conservative Cargo resolution SBOM, not a linker inventory."""
import hashlib
import json
import re
import tomllib
from urllib.parse import quote
from notice_bundle import canonical, identity, require, sha

ROOT = "sgg4:application"
SCOPE = "unfiltered locked Cargo resolution; includes build/dev/other-target dependencies; not linked binary inventory"
SCHEMA = "http://cyclonedx.org/schema/bom-1.6.schema.json"

def properties(**values):
    return [{"name": "localzet:sgg:" + k, "value": str(v)} for k,v in sorted(values.items())]

def ref(key):
    return "cargo:" + sha(canonical(list(key)))

def lock_rows(lock):
    rows = tomllib.loads(lock.decode())["package"]
    return {(r["name"], r["version"], r["source"]): r for r in rows if "source" in r}

def hashes(data):
    return [{"alg": "SHA-256", "content": sha(data)},
            {"alg": "SHA-512", "content": hashlib.sha512(data).hexdigest()}]

def component(row, locked):
    key = identity(row)
    checksum = locked.get("checksum", "")
    require(re.fullmatch(r"[a-f0-9]{64}", checksum), "missing registry crate checksum")
    require(row["source"] == "registry+https://github.com/rust-lang/crates.io-index",
            "unsupported registry for cargo purl")
    # Cargo declarations are preserved verbatim as properties: legacy slash
    # syntax and OR/AND choices are not normalized or legally adjudicated.
    return {"type": "library", "bom-ref": ref(key), "name": row["name"],
            "version": row["version"],
            "purl": "pkg:cargo/" + quote(row["name"], safe="") + "@" + quote(row["version"], safe=""),
            "hashes": [{"alg": "SHA-256", "content": checksum}],
            "properties": properties(source=row["source"], hash_scope="registry crate archive",
                                     declared_license=row["license_expression"] or "",
                                     declared_license_file=row["declared_license_file"] or "",
                                     target_metadata=str(row["in_target_view"]).lower(),
                                     review_status=row["review_status"])}

def document(lock, notices, binary, commit, target, version, edges):
    locked = lock_rows(lock)
    components = [component(row, locked[identity(row)]) for row in notices["packages"]]
    components.sort(key=lambda c: c["bom-ref"])
    return {"$schema": SCHEMA, "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "application", "bom-ref": ROOT,
                "name": "softgreengrass", "version": version, "hashes": hashes(binary),
                "licenses": [{"license": {"name": "SOFTGREENGRASS Research License 1.0 (proposed)"}}],
                "properties": properties(source_commit=commit, target=target, lock_sha256=sha(lock),
                                         scope=SCOPE, license_status="pending_manual_review")}},
            "components": components,
            "dependencies": [{"ref": key, "dependsOn": sorted(edges[key])} for key in sorted(edges)]}

def generate(project, lock, notices, binary, commit, target, version):
    from license_inventory import metadata
    meta = metadata(project, "Cargo.toml")
    ids = {}
    for p in meta["packages"]:
        if p["source"] is None:
            require(p["id"] == meta["resolve"]["root"] and p["name"] == "softgreengrass",
                    "unexpected local package in core graph")
            ids[p["id"]] = ROOT
        else:
            ids[p["id"]] = ref((p["name"], p["version"], p["source"]))
    edges = {}
    for n in meta["resolve"]["nodes"]:
        edges[ids[n["id"]]] = {ids[d] for d in n["dependencies"]}
    bom = document(lock, notices, binary, commit, target, version, edges)
    raw = canonical(bom)
    inspect(raw, lock, notices, binary, commit, target, version)
    require((project / "Cargo.lock").read_bytes() == lock, "lock changed during SBOM generation")
    return raw

def inspect(raw, lock, notices, binary, commit, target, version):
    require(len(raw) <= 4 * 1024 * 1024, "SBOM too large")
    bom = json.loads(raw)
    require(canonical(bom) == raw, "noncanonical SBOM")
    expected = {ROOT} | {ref(k) for k in lock_rows(lock)}
    edges = {}
    for d in bom["dependencies"]:
        key, deps = d["ref"], d["dependsOn"]
        require(key in expected and key not in edges, "SBOM duplicate/unknown graph node")
        require(deps == sorted(set(deps)) and set(deps) <= expected and key not in deps,
                "SBOM unknown/duplicate/self dependency")
        edges[key] = set(deps)
    require(set(edges) == expected, "SBOM graph node coverage mismatch")
    reached = {ROOT}
    todo = [ROOT]
    while todo:
        for dep in edges[todo.pop()] - reached:
            reached.add(dep)
            todo.append(dep)
    require(reached == expected, "SBOM unreachable component")
    # Check every component, checksum, root binary identity, scope and
    # declarations independently of the untrusted metadata in the BOM.
    require(bom == document(lock, notices, binary, commit, target, version, edges),
            "SBOM component or build metadata mismatch")
    return bom
