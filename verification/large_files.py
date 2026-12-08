"""Streaming stress and late-failure regressions using public disposable data."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

B = 1 << 20
SIZE = 64 * B + 17
N = (SIZE + B - 1) // B
SUITES = {
    "core-siv": (16, 32), "core-stream": (16, 32),
    "fortress-2": (128, 256), "fortress-3": (144, 320),
    "fortress-c": (272, 320), "fortress-siv": (80, 288),
    "fortress-c-siv": (208, 288),
    "absolute-255": (32, None), "absolute-521": (66, None),
}

def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(B), b""):
            h.update(chunk)
    return h.hexdigest()

def run(binary, cwd, *args, ok=True):
    start = time.perf_counter()
    p = subprocess.run([binary, *args], cwd=cwd, capture_output=True, text=True)
    assert (p.returncode == 0) == ok, (args, p.returncode, p.stdout, p.stderr)
    return time.perf_counter() - start

def fixture(path):
    with path.open("wb") as f:
        left = SIZE
        for i in range(N):
            n = min(left, B)
            f.write(hashlib.shake_256(b"public SGG stress fixture" + i.to_bytes(8, "big")).digest(n))
            left -= n
    assert path.stat().st_size == SIZE

def flip(path, offset):
    with path.open("r+b") as f:
        f.seek(offset)
        b = f.read(1)
        assert len(b) == 1
        f.seek(offset)
        f.write(bytes([b[0] ^ 1]))

def no_output(binary, cwd, *args):
    run(binary, cwd, *args, ok=False)
    assert not (cwd / "rejected").exists()

def signed(binary, p, expected):
    run(binary, p, "pq-keygen", "--secret", "recipient.sk", "--public", "recipient.pk")
    run(binary, p, "pq-wrap", "--key", "key", "--public", "recipient.pk",
        "--output", "packet", "--trusted-recipient")
    run(binary, p, "sig-keygen", "--secret", "sender.sk", "--public", "sender.pk")
    run(binary, p, "sig-sign", "object", "--packet", "packet", "--secret", "sender.sk",
        "--signature", "sig")
    args = ["--packet", "packet", "--signature", "sig", "--sender-public", "sender.pk",
            "--trusted-sender", "--secret", "recipient.sk"]
    run(binary, p, "pq-open-signed", "object", "signed-out", *args)
    assert digest(p / "signed-out") == expected
    series = "42" * 32
    run(binary, p, "vg-init", "--state", "guard", "--public", "sender.pk",
        "--series", series, "--trusted-anchor")
    run(binary, p, "vg-sign", "object", "--secret", "sender.sk", "--series", series,
        "--manifest", "manifest")
    run(binary, p, "vg-accept", "object", "--state", "guard", "--manifest", "manifest")
    run(binary, p, "vg-open", "object", "guard-out", "--state", "guard", "--key", "key")
    assert digest(p / "guard-out") == expected
    flip(p / "object", (p / "object").stat().st_size - 1)
    no_output(binary, p, "pq-open-signed", "object", "rejected", *args)
    no_output(binary, p, "vg-open", "object", "rejected", "--state", "guard", "--key", "key")
    flip(p / "object", (p / "object").stat().st_size - 1)

def sgg4(binary, p, suite, tag, static_key, expected):
    if static_key is None:
        (p / "ledger").mkdir(mode=0o700)
        prep = run(binary, p, "prepare-absolute", "--suite", suite, "--key", "key",
                   "--block", str(B), "--blocks", str(N), "--os-random-demo")
        seal = run(binary, p, "seal-prepared", "input", "object", "--key", "key",
                   "--registry", "ledger")
    else:
        prep = None
        seal = run(binary, p, "seal", "input", "object", "--key", "key",
                   "--suite", suite, "--block", str(B))
    obj = p / "object"
    key = p / "key"
    size = 64 + (N + 1) * (B + tag)
    key_size = 72 + (static_key if static_key is not None else (N+1)*(B+2*tag))
    assert obj.stat().st_size == size and key.stat().st_size == key_size
    verify = run(binary, p, "verify", "object", "--key", "key")
    opened = run(binary, p, "open", "object", "restored", "--key", "key")
    assert digest(p / "restored") == expected
    # A bad final tag must not publish the previously verified plaintext.
    flip(obj, size - 1)
    no_output(binary, p, "open", "object", "rejected", "--key", "key")
    flip(obj, size - 1)
    with obj.open("r+b") as f:
        f.seek(-1, 2)
        last = f.read(1)
        f.truncate(size - 1)
    no_output(binary, p, "open", "object", "rejected", "--key", "key")
    with obj.open("ab") as f:
        f.write(last + b"\x00")
    no_output(binary, p, "open", "object", "rejected", "--key", "key")
    with obj.open("r+b") as f:
        f.truncate(size)
    run(binary, p, "open", "object", "restored", "--key", "key", ok=False)
    assert digest(p / "restored") == expected
    if suite == "core-siv":
        signed(binary, p, expected)
    return {"suite": suite, "payload_bytes": SIZE, "block": B, "object_bytes": size,
            "key_bytes": key_size, "prepare_s": prep, "seal_s": seal, "verify_s": verify,
            "open_s": opened, "late_failure": "rejected without publication"}

def multiverse(binary, p, expected):
    (p / "short").write_bytes(b"second interpretation")
    seal = run(binary, p, "mv-seal", "object", "--source", "input", "--key", "key",
               "--source", "short", "--key", "short.key", "--block", str(B),
               "--blocks", str(N), "--slots", "2", "--context", "large fixture")
    size = 96 + 2 * (320 + N * (B + 128))
    obj = p / "object"
    assert obj.stat().st_size == size
    args = ["--context", "large fixture"]
    verify = run(binary, p, "mv-verify", "object", "--key", "key", *args)
    opened = run(binary, p, "mv-open", "object", "restored", "--key", "key", *args)
    assert digest(p / "restored") == expected
    run(binary, p, "mv-open", "object", "short.out", "--key", "short.key", *args)
    assert (p / "short.out").read_bytes() == b"second interpretation"
    # Both slots occupied: flip both final tags to target either placement.
    slot = (size - 96) // 2
    for end in (96 + slot, size):
        flip(obj, end - 1)
    no_output(binary, p, "mv-open", "object", "rejected", "--key", "key", *args)
    no_output(binary, p, "mv-open", "object", "rejected", "--key", "short.key", *args)
    return {"suite": "multiverse", "payload_bytes": SIZE, "block": B, "slots": 2,
            "object_bytes": size, "seal_s": seal, "verify_s": verify, "open_s": opened,
            "late_failure": "both interpretations rejected without publication"}

def main():
    binary = str(Path(sys.argv[1]).resolve())
    results = []
    for suite, (tag, key) in SUITES.items():
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            fixture(p / "input")
            results.append(sgg4(binary, p, suite, tag, key, digest(p / "input")))
            print(json.dumps(results[-1], sort_keys=True), flush=True)
    with tempfile.TemporaryDirectory() as d:
        p = Path(d)
        fixture(p / "input")
        results.append(multiverse(binary, p, digest(p / "input")))
        print(json.dumps(results[-1], sort_keys=True), flush=True)
    Path(sys.argv[2]).write_text(json.dumps(results, indent=2) + "\n")
    print("PASS: 10 large-file configurations, 64 MiB + 17 bytes each", flush=True)

if __name__ == "__main__":
    main()
