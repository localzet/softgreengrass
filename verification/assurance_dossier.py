"""Generate traceable internal audit evidence from the exact clean source tree."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess

STATUS = "internal review evidence; independent audit not performed"
KINDS = {"standard-primitive", "conditional-argument", "ideal-information-theoretic",
         "model-checked", "tested", "experimental-only"}

def require(ok, message):
    if not ok:
        raise ValueError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def canonical(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()

def safe_path(name):
    p = PurePosixPath(name)
    return bool(p.parts) and not p.is_absolute() and ".." not in p.parts and p.as_posix() == name

def validate(data, catalog, tracked):
    require(data["schema"] == 1 and data["status"] == STATUS, "invalid assurance status")
    claims, risks = data["claims"], data["risks"]
    ids = [r["id"] for r in claims]
    require(ids == [f"SAD-{i:02}" for i in range(1,len(ids)+1)] and bool(ids), "invalid claim IDs")
    assets = [x["id"] for x in catalog["profiles"]+catalog["extensions"]]
    linked = [a for c in claims for a in c["assets"]]
    require(sorted(linked) == sorted(assets), "crypto composition coverage mismatch")
    for row in claims:
        require(row["kind"] in KINDS, "unknown evidence classification")
        require(all(isinstance(row[k],str) and row[k].strip() for k in ("claim","assumptions","limits")),
                "empty claim, assumptions or limits")
        paths = row["paths"]
        require(bool(paths) and len(paths)==len(set(paths)) and
                all(safe_path(p) and p in tracked for p in paths), "missing or unsafe evidence path")
        require(any(p.endswith((".rs", ".py", ".toml")) for p in paths) and any(p.endswith(".md") for p in paths),
                "claim missing implementation or documentation reference")
    require([r["id"] for r in risks] == [f"R-{i:02}" for i in range(1,len(risks)+1)] and bool(risks),
            "invalid risk IDs")
    require(all(r["status"]=="open" and all(r[k].strip() for k in ("area","issue","exit")) for r in risks),
            "unsupported closure of unresolved risk")
    runs = [r["run"] for r in data["historical"]]
    require(len(runs)==len(set(runs)) and all(type(x) is int and x>0 for x in runs), "invalid evidence run IDs")
    for r in data["historical"]:
        require(re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", r["commit"]) and r["scope"].strip(),
                "invalid historical run identity")
    return claims, risks

def git(project, *args):
    return subprocess.check_output(["git",*args], cwd=project)

def snapshot(project):
    commit = git(project,"rev-parse","HEAD").decode().strip()
    require(re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",commit), "invalid commit")
    tracked = {}
    for entry in git(project,"ls-tree","-r","-z","HEAD").split(b"\x00"):
        if not entry:
            continue
        meta, name = entry.split(b"\t",1)
        mode, kind, oid = meta.decode().split()
        path = name.decode("utf-8")
        require(safe_path(path) and kind=="blob" and mode in ("100644","100755"), "unexpected tracked object")
        expected = git(project,"cat-file","blob",oid)
        actual = project / path
        require(not actual.is_symlink() and actual.read_bytes()==expected, "worktree differs: "+path)
        tracked[path] = {"sha256":sha(expected),"git_blob":oid,"bytes":len(expected),"mode":mode}
    return commit,tracked

def report(data, commit, tracked):
    return {"schema":1,"status":STATUS,"commit":commit,
            "source_manifest_sha256":sha(canonical(tracked)),
            "claims":[dict(c,evidence=[{"path":p,**tracked[p]} for p in c["paths"]]) for c in data["claims"]],
            "risks":data["risks"],"historical_runs":data["historical"],
            "release_authorized":False,"independent_audit":False}

def markdown(r):
    lines=["# SOFTGREENGRASS — Security Assurance Dossier",
           "",r["status"],"",f"Source commit: {r['commit']}",
           f"Source manifest SHA-256: {r['source_manifest_sha256']}",
           "", "This is an internal evidence index, not an audit or security certification.",
           "Historical CI runs refer to their own commits, not automatically to this snapshot.",
           "", "## Claims and limitations"]
    for c in r["claims"]:
        lines += ["",f"### {c['id']} — {c['kind']}","",
                  c["claim"],"", "Assumptions: "+c["assumptions"],"",
                  "Limits: "+c["limits"],"", "Evidence:"]
        lines += [f"- {p['path']} — SHA-256 {p['sha256']}" for p in c["evidence"]]
    lines += ["","## Open risks"]
    for risk in r["risks"]:
        lines += ["",f"### {risk['id']} — {risk['area']}",risk["issue"],"",
                  "Exit criterion: "+risk["exit"]]
    lines += ["","## Historical CI evidence (not current authorization)"]
    for run in r["historical_runs"]:
        lines += ["",f"- https://github.com/localzet/softgreengrass/actions/runs/{run['run']}",
                  f"  Commit: {run['commit']}. Scope: {run['scope']}."]
    return ("\n".join(lines)+"\n").encode()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out",type=Path,required=True)
    args=parser.parse_args()
    project=Path(__file__).resolve().parents[1]
    commit,tracked=snapshot(project)
    data=json.loads((project/"verification/assurance_claims.json").read_bytes())
    catalog=json.loads((project/"verification/crypto_catalog.json").read_bytes())
    validate(data,catalog,tracked)
    r=report(data,commit,tracked)
    out=args.out
    out.mkdir(parents=True,exist_ok=False)
    for name,value in [("source-manifest.json",canonical(tracked)),
                       ("assurance.json",canonical(r)),("ASSURANCE.md",markdown(r))]:
        (out/name).write_bytes(value)
    print(f"PASS: {len(r['claims'])} claims, {len(r['risks'])} open risks, {len(tracked)} tracked source files; no audit or release authorization",flush=True)

if __name__=="__main__":
    main()
