"""CycloneDX 1.6 cryptographic asset inventory from an explicit source catalog."""
import json
from pathlib import Path
import re
from notice_bundle import canonical, require, sha
from sbom import hashes, properties, SCHEMA

ROOT = "sgg4:crypto-application"
STATUS = "manually reviewed source inventory; not security certification"

def catalog_check(c):
    require(c["schema"] == 1 and c["status"] == STATUS, "invalid crypto catalog status")
    prim, profiles, ext = c["primitives"], c["profiles"], c["extensions"]
    rows = prim + profiles + ext
    ids = {x["id"] for x in rows}
    require(len(ids) == len(rows) and all(re.fullmatch(r"[a-z0-9-]+", x) for x in ids), "invalid crypto asset ids")
    require(sorted(x["suite"] for x in profiles) == list(range(1,10)), "SGG4 suite coverage mismatch")
    for row in rows:
        deps = row.get("uses", [])
        require(len(deps) == len(set(deps)) and set(deps) <= ids and row["id"] not in deps,
                "invalid crypto asset reference")
        require(bool(row["sources"]) and all(re.fullmatch(r"(?:src|docs)/[A-Za-z0-9_-]+\.(?:rs|md)", p)
                                             for p in row["sources"]), "invalid crypto source path")
    return rows

def document(catalog, binary, commit, target, version, source_hashes):
    rows = catalog_check(catalog)
    paths = {p for row in rows for p in row["sources"]} | {p for x in catalog["excluded"] for p in x["sources"]}
    require(set(source_hashes) == paths and all(re.fullmatch(r"[a-f0-9]{64}", x) for x in source_hashes.values()),
            "crypto source hash coverage mismatch")
    comps = []
    for row in rows:
        params = {}
        if row.get("primitive"):
            params["primitive"] = row["primitive"]
        # parameterSetIdentifier is reserved for an actual parameter set,
        # not a synthetic security-strength estimate.
        props = {"catalog_id": row["id"], "source_files": json.dumps({p: source_hashes[p] for p in row["sources"]}, sort_keys=True),
                 "kind": "standard_or_underlying_primitive" if "reference" in row else "experimental_composition"}
        for k in ("reference", "parameters", "suite", "key_bytes", "overhead_bytes", "limits"):
            if k in row:
                props[k] = row[k]
        asset_type = "protocol" if row in catalog["extensions"] else "algorithm"
        crypto = {"assetType": asset_type}
        if asset_type == "algorithm" and params:
            crypto["algorithmProperties"] = params
        comps.append({"type": "cryptographic-asset", "bom-ref": "crypto:"+row["id"],
                      "name": row["name"], "cryptoProperties": crypto, "properties": properties(**props)})
    comps.sort(key=lambda c: c["bom-ref"])
    edges = [{"ref": ROOT, "dependsOn": sorted("crypto:"+x["id"] for x in rows)}]
    edges += [{"ref": "crypto:"+x["id"], "dependsOn": sorted("crypto:"+d for d in x.get("uses", []))} for x in rows]
    return {"$schema": SCHEMA, "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "application", "bom-ref": ROOT, "name": "softgreengrass",
                "version": version, "hashes": hashes(binary),
                "properties": properties(source_commit=commit, target=target, catalog_status=STATUS,
                    catalog_sha256=sha(canonical(catalog)), excluded=json.dumps(catalog["excluded"], sort_keys=True),
                    source_hashes=json.dumps(source_hashes, sort_keys=True))}},
            "components": comps, "dependencies": sorted(edges, key=lambda x:x["ref"])}

def generate(project, binary, commit, target, version):
    c = json.loads((project / "verification/crypto_catalog.json").read_bytes())
    rows = catalog_check(c)
    paths = {p for row in rows for p in row["sources"]} | {p for x in c["excluded"] for p in x["sources"]}
    source_hashes = {p: sha((project / p).read_bytes()) for p in paths}
    return canonical(c), canonical(document(c, binary, commit, target, version, source_hashes))

def inspect(raw, catalog_raw, binary, commit, target, version, source_tree=None):
    require(len(raw) <= 4*1024*1024 and len(catalog_raw) <= 1024*1024, "CBOM/catalog too large")
    c, bom = json.loads(catalog_raw), json.loads(raw)
    require(canonical(c) == catalog_raw and canonical(bom) == raw, "noncanonical crypto JSON")
    p = {x["name"]: x["value"] for x in bom["metadata"]["component"]["properties"]}
    source_hashes = json.loads(p["localzet:sgg:source_hashes"])
    require(bom == document(c, binary, commit, target, version, source_hashes), "CBOM asset/build mismatch")
    if source_tree is not None:
        require(canonical(json.loads((source_tree / "verification/crypto_catalog.json").read_bytes())) == catalog_raw,
                "crypto catalog mismatch against trusted source")
        for path, digest in source_hashes.items():
            require(sha((source_tree / path).read_bytes()) == digest, "crypto source hash mismatch: "+path)
    return bom
