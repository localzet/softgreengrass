"""Generate public deterministic initial inputs, not cryptographic keys."""
from pathlib import Path
import struct

root = Path(__file__).parent / "corpus"
for name in ("headers", "records", "hybrid", "oram", "files"):
    (root / name).mkdir(parents=True, exist_ok=True)
for suite in range(1, 10):
    for block in (4096, 65536, 1048576):
        for n in (1, (1 << 20) - 1):
            h = struct.pack(">8sHHIQ32s8s", b"SGGRASS4", suite, 0, block, n, bytes(32), bytes(8))
            (root / "headers" / f"sgg4-{suite}-{block}-{n}").write_bytes(h)
    (root / "records" / f"suite-{suite}").write_bytes(bytes([suite - 1, 42, 0, 0x23, 0]) + b"abc")
for slots in (1, 16):
    for b in (4096, 4194304):
        h = struct.pack(">8sHHHHIQ64s4s", b"SGGRASS3", 3, 1, slots, 0, b, 1048576, bytes(64), bytes(4))
        (root / "headers" / f"sgg3-{slots}-{b}").write_bytes(h)
for i in (0, 8, 72, 136, 1704, 1736, 1900):
    (root / "hybrid" / f"offset-{i}").write_bytes(i.to_bytes(2, "big") + bytes(3))
(root / "oram" / "mixed").write_bytes(bytes(range(144)))

for i in range(8):
    (root / "files" / f"format-{i}").write_bytes(bytes([i, 0, 0, 0]))
