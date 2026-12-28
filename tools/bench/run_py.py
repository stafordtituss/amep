"""Time the Python reference verifier on one workload file written by tools/bench/bench.py. Prints one JSON object.

Usage: python3 -I tools/bench/run_py.py WORKLOAD.json
Each item is evaluated from its exact text (evaluate_text: strict parse, then spec 10), as a relying party receives it.
Parsing the workload file and copying state happen outside the timer. Run in a fresh process per workload, so the peak
resident set reported is this workload's.
"""
import json
import os
import platform
import resource
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "packages", "python", "src"))
from amep_protocol.core import evaluate_text, verdict  # noqa: E402


def rss_bytes() -> int:
    r = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return r if platform.system() == "Darwin" else r * 1024   # bytes on macOS, KiB on Linux


def main():
    w = json.load(open(sys.argv[1], encoding="utf-8"))
    keysets, items, reps = w["keysets"], w["items"], w["repeats"]
    texts = [it["text"] for it in items]
    rss_before = rss_bytes()
    times, outcomes = [[] for _ in items], [None] * len(items)
    for rep in range(reps + w.get("warmup", 1)):
        state = json.loads(json.dumps(w["state"])) if w["mode"] == "sequence" else None
        for n, it in enumerate(items):
            if w["mode"] == "sequence" and it.get("reset"):   # a new sequence starts with empty state
                state = {}
            st = state if w["mode"] == "sequence" else (json.loads(json.dumps(it["state"])) if it.get("state") else None)
            t0 = time.perf_counter_ns()
            res = evaluate_text(texts[n], keysets[it["keys"]], state=st)
            dt = time.perf_counter_ns() - t0
            if rep >= w.get("warmup", 1):
                times[n].append(dt)
            outcomes[n] = verdict(res).outcome
    print(json.dumps({"verifier": "python", "times_ns": times, "outcomes": outcomes,
                      "rss_before": rss_before, "rss_peak": rss_bytes(),
                      "state_bytes": len(json.dumps(state)) if w["mode"] == "sequence" else None}))


main()
