"""End-to-end CLI benchmarks on public disposable fixtures. No security claim."""
import hashlib
import json
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

SUITES = (
    "core-siv", "core-stream", "fortress-2", "fortress-3", "fortress-c",
    "fortress-siv", "fortress-c-siv", "absolute-255", "absolute-521",
)
PAYLOAD_BYTES = (1 << 20) + 17
REPEATS = 3

def run(binary, cwd, *args):
    start = time.perf_counter_ns()
    result = subprocess.run([binary, *args], cwd=cwd, capture_output=True, text=True)
    elapsed = time.perf_counter_ns() - start
    if result.returncode:
        raise RuntimeError(f"{args}: {result.stderr}")
    return elapsed

def check_output(path, expected):
    assert hashlib.sha256(path.read_bytes()).digest() == expected

def measure(binary, root, suite, block, slots=None):
    rows = []
    data = bytes(range(256)) * (PAYLOAD_BYTES // 256) + bytes(range(PAYLOAD_BYTES % 256))
    expected = hashlib.sha256(data).digest()
    blocks = (len(data) + block - 1) // block
    for i in range(REPEATS):
        p = root / f"{suite}-{block}-{slots}-{i}"
        p.mkdir(mode=0o700)
        (p / "input").write_bytes(data)
        prep = None
        if suite.startswith("absolute-"):
            (p / "ledger").mkdir(mode=0o700)
            prep = run(binary, p, "prepare-absolute", "--suite", suite, "--key", "key",
                       "--block", str(block), "--blocks", str(blocks), "--os-random-demo")
            seal = run(binary, p, "seal-prepared", "input", "object", "--key", "key",
                       "--registry", "ledger")
        elif slots is not None:
            seal = run(binary, p, "mv-seal", "object", "--source", "input", "--key", "key",
                       "--slots", str(slots), "--block", str(block), "--blocks", str(blocks))
        else:
            seal = run(binary, p, "seal", "input", "object", "--key", "key",
                       "--suite", suite, "--block", str(block))
        prefix = "mv-" if slots is not None else ""
        verify = run(binary, p, prefix + "verify", "object", "--key", "key")
        opened = run(binary, p, prefix + "open", "object", "restored", "--key", "key")
        check_output(p / "restored", expected)
        rows.append({"prepare_ns": prep, "seal_ns": seal, "verify_ns": verify,
                     "open_ns": opened, "object_bytes": (p / "object").stat().st_size,
                     "key_bytes": (p / "key").stat().st_size})
    med = {k: statistics.median(r[k] for r in rows) for k in ("seal_ns", "verify_ns", "open_ns")}
    if rows[0]["prepare_ns"] is not None:
        med["prepare_ns"] = statistics.median(r["prepare_ns"] for r in rows)
    rates = {k.removesuffix("_ns") + "_mib_s": (PAYLOAD_BYTES / 2**20) / (v / 1e9)
             for k, v in med.items()}
    result = {"suite": suite, "block": block, "slots": slots,
              "payload_bytes": PAYLOAD_BYTES, "blocks": blocks, "samples": rows,
              "median_ns": med, "payload_rates": rates}
    print(json.dumps(result, sort_keys=True), flush=True)
    return result

def main():
    binary = str(Path(sys.argv[1]).resolve())
    output = Path(sys.argv[2])
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        results = [measure(binary, root, suite, b)
                   for suite in SUITES for b in (4096, 65536, 1048576)]
        results += [measure(binary, root, "multiverse", 65536, slots) for slots in (1, 4)]
    assert len(results) == 29
    output.write_text(json.dumps({"repeats": REPEATS, "results": results}, indent=2) + "\n")

if __name__ == "__main__":
    main()
