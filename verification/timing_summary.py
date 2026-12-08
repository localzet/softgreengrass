"""Welch t-statistic for a preliminary fixed-vs-varied field-key experiment."""
import csv
import json
import math
from pathlib import Path
import statistics
import sys

groups = {}
with open(sys.argv[1], newline="") as source:
    for row in csv.DictReader(source):
        groups.setdefault(row["suite"], {0: [], 1: []})[int(row["class"])].append(int(row["elapsed_ns"]))
results = {}
assert set(groups) == {"absolute-255", "absolute-521"}
for suite, pair in groups.items():
    a, b = pair[0], pair[1]
    assert len(a) == len(b) == 2000
    assert min(a + b) > 0
    mean_a, mean_b = statistics.mean(a), statistics.mean(b)
    denom = math.sqrt(statistics.variance(a)/len(a) + statistics.variance(b)/len(b))
    t = (mean_a-mean_b)/denom if denom else None
    result = {"samples_per_class": len(a), "fixed_mean_ns": mean_a,
              "varied_mean_ns": mean_b, "welch_t": t,
              "investigate": t is None or abs(t) >= 4.5}
    results[suite] = result
    print(suite, json.dumps(result, sort_keys=True), flush=True)
Path(sys.argv[2]).write_text(json.dumps(results, indent=2) + "\n")
