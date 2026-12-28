"""Benchmark both reference verifiers (Python core and JavaScript core) on the conformance suite and on synthetic packets.

Run from the repository root:
    python3 -I tools/bench/bench.py                  # the full run recorded in EVALUATION.md (about 10 minutes)
    python3 -I tools/bench/bench.py --quick          # small sizes only, for a smoke test (under a minute)
    python3 -I tools/bench/bench.py --out FILE.json  # also write the summary as JSON

What is timed, per packet: evaluate_text / evaluateText on the packet's exact text, so strict parsing, every signature
check and every rule of spec 10. Workload files, key sets and carried state are prepared outside the timer. Each
workload runs in a fresh process, so the peak resident set (RSS) reported is that workload's alone; it includes the
interpreter and the workload file held in memory, and `rss_before` is the same process before the first evaluation.

Workloads:
  (a) suite:     every single-packet vector of the three suites tools/compare_verifiers.py runs, and the 24 cross-packet
                 sequences of vectors/sequences/operation-state.json replayed with state. Every outcome is checked
                 against the vector's expectation, so a run that times the wrong thing fails.
  (b) records:   one packet with n calls and n receipts, n = 10, 100, 1000, 4096 (tools/bench/workloads.py). 4096 is
                 the most one packet may hold (spec 12.1: no array of more than 4096 elements), so n = 10000 is timed
                 as the rejection both verifiers must give it: every result unresolved (I7).
      depth:     one call at the end of a chain of k delegations, k = 1, 2, 4, 8, 16, 32.
  (c) sequence:  n packets, one call and one receipt each, judged in order with one carried state, n = 10, 100, 1000.

Scaling flags: for (b), the exponent between consecutive sizes, log(t2/t1)/log(n2/n1), over the median times. An
exponent above 1.25 is flagged as super-linear. For (c), the median time of the last tenth of the packets over that
of the first tenth; above 1.5 is flagged, since each packet is the same size and only the carried state grows.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import math
import os
import platform
import statistics
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
import workloads  # noqa: E402
from amep_protocol.core import canon, evaluate_text  # noqa: E402
from amep_protocol.verdicts import statement  # noqa: E402

SUITES = ["vectors", "interop/approval-path-attacks", "interop/w3c-agent-identity/delegation-continuity"]
SEQUENCES = os.path.join(ROOT, "vectors", "sequences", "operation-state.json")


def sh(*cmd) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT, timeout=30).stdout.strip()
    except Exception:  # noqa: BLE001
        return ""


def machine() -> dict:
    cpu = sh("sysctl", "-n", "machdep.cpu.brand_string") or platform.processor()
    if not cpu and os.path.exists("/proc/cpuinfo"):
        cpu = next((ln.split(":", 1)[1].strip() for ln in open("/proc/cpuinfo") if ln.startswith("model name")), "")
    mem = sh("sysctl", "-n", "hw.memsize")
    if not mem and os.path.exists("/proc/meminfo"):
        mem = str(int(open("/proc/meminfo").readline().split()[1]) * 1024)
    try:
        import cryptography
        crypto = cryptography.__version__
    except Exception:  # noqa: BLE001
        crypto = None
    return {"os": f"{platform.system()} {platform.release()} ({platform.machine()})", "cpu": cpu,
            "cores": os.cpu_count(), "memory_bytes": int(mem) if mem.isdigit() else None,
            "python": platform.python_version(), "cryptography": crypto, "node": sh("node", "--version"),
            "commit": sh("git", "rev-parse", "HEAD"), "dirty": bool(sh("git", "status", "--porcelain", "--", "packages"))}


def text_of(packet) -> str:
    return json.dumps(packet, ensure_ascii=False)


def suite_items():
    keysets, single, seq = {}, [], []
    for d in SUITES:
        keysets[d] = json.load(open(os.path.join(ROOT, d, "keys.json"), encoding="utf-8"))
        for sub in ("positive", "must-reject", "from-the-model"):
            path = os.path.join(ROOT, d, sub)
            if not os.path.isdir(path):
                continue
            for f in sorted(x for x in os.listdir(path) if x.endswith(".json")):
                v = json.load(open(os.path.join(path, f), encoding="utf-8"))
                single.append({"name": f"{d}/{sub}/{f}", "keys": d, "expect": v["expect"]["outcome"],
                               "text": v["packet_text"] if "packet_text" in v else text_of(v["packet"]),
                               "state": v.get("state")})
    doc = json.load(open(SEQUENCES, encoding="utf-8"))
    keysets["sequences"] = doc["keys"]
    for s in doc["sequences"]:
        for n, step in enumerate(s["steps"]):
            seq.append({"name": f"{s['name']} #{n + 1}", "keys": "sequences", "expect": step["expect"]["outcome"],
                        "text": text_of(step["packet"]), "reset": n == 0})
    return keysets, single, seq


def run(verifier: str, wl: dict, tmp: str) -> dict:
    path = os.path.join(tmp, "workload.json")
    with open(path, "w", encoding="utf-8", errors="surrogatepass") as fh:
        json.dump(wl, fh, ensure_ascii=False)
    cmd = ([sys.executable, "-I", os.path.join(HERE, "run_py.py"), path] if verifier == "python"
           else ["node", os.path.join(HERE, "run_js.mjs"), path])
    out = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", cwd=ROOT)
    if out.returncode != 0:
        raise SystemExit(f"{verifier} runner failed:\n{out.stderr[-2000:]}")
    return json.loads(out.stdout)


def pct(xs, p):
    xs = sorted(xs)
    if not xs:
        return None
    k = (len(xs) - 1) * p / 100
    lo, hi = math.floor(k), math.ceil(k)
    return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)


def summarize(res: dict, per_packet_samples: list) -> dict:
    ms = [x / 1e6 for x in per_packet_samples]
    return {"n_samples": len(ms), "p50_ms": round(pct(ms, 50), 3), "p95_ms": round(pct(ms, 95), 3),
            "rss_peak_mb": round(res["rss_peak"] / 2**20, 1), "rss_before_mb": round(res["rss_before"] / 2**20, 1),
            **({"state_bytes": res["state_bytes"]} if res.get("state_bytes") is not None else {})}


def check(res, items, expect=None):
    bad = [it["name"] for it, o in zip(items, res["outcomes"]) if o != (expect or it["expect"])]
    if bad:
        raise SystemExit(f"{res['verifier']}: {len(bad)} outcomes differ from the expectation, e.g. {bad[:3]}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--out")
    ap.add_argument("--only", choices=["suite", "records", "depth", "sequence"], action="append")
    a = ap.parse_args()
    q = a.quick
    # 4096 is the most calls one packet may hold: an array of more than 4096 elements makes it malformed (spec 12.1).
    # 10000 is timed as the rejection it must be (every result unresolved, I7), not as an evaluation.
    sizes = {"records": [10, 100] if q else [10, 100, 1000, 4096, 10000], "depth": [1, 4] if q else [1, 2, 4, 8, 16, 32],
             "sequence": [10, 50] if q else [10, 100, 1000]}
    reps_records = {10: 10 if q else 30, 100: 3 if q else 10, 1000: 3, 4096: 1, 10000: 3}
    only = set(a.only or ["suite", "records", "depth", "sequence"])
    keys = workloads.keys()
    report = {"date": datetime.date.today().isoformat(), "machine": machine(), "workloads": [], "sizes": {}, "flags": []}
    tmp = tempfile.mkdtemp(prefix="amep-bench-")

    def go(name, wl, items, expect=None, per_item=True, extra=None):
        row = {"workload": name, **(extra or {})}
        for v in ("python", "javascript"):
            r = run(v, wl, tmp)
            check(r, items, expect)
            samples = [x for ts in r["times_ns"] for x in ts] if per_item else []
            row[v] = summarize(r, samples)
            row[v]["median_by_item_ms"] = [round(statistics.median(ts) / 1e6, 3) for ts in r["times_ns"]]
            print(f"  {name:<28} {v:<10} p50 {row[v]['p50_ms']:>10} ms  p95 {row[v]['p95_ms']:>10} ms  "
                  f"peak RSS {row[v]['rss_peak_mb']} MB", flush=True)
        report["workloads"].append(row)
        return row

    if "suite" in only:
        keysets, single, seq = suite_items()
        print(f"(a) suite: {len(single)} single-packet vectors, {len(seq)} sequence steps", flush=True)
        r = go("suite: single packets", {"mode": "single", "keysets": keysets, "items": single, "repeats": 2 if q else 5},
               single, extra={"packets": len(single)})
        for v in ("python", "javascript"):
            r[v]["total_one_pass_s"] = round(sum(r[v].pop("median_by_item_ms")) / 1e3, 2)
        r = go("suite: sequences", {"mode": "sequence", "keysets": keysets, "items": seq, "state": {},
                                    "repeats": 2 if q else 5}, seq, extra={"packets": len(seq)})
        for v in ("python", "javascript"):
            r[v]["total_one_pass_s"] = round(sum(r[v].pop("median_by_item_ms")) / 1e3, 3)
        report["sizes"]["suite_packet_bytes"] = {"p50": int(pct([len(i["text"].encode("utf-8", "surrogatepass")) for i in single], 50)),
                                                 "max": max(len(i["text"].encode("utf-8", "surrogatepass")) for i in single)}

    ks = {"bench": keys}
    report["sizes"]["bench_keyset_bytes"] = len(canon(keys))
    if "records" in only:
        print("(b) records", flush=True)
        prev = {}
        for n in sizes["records"]:
            p = workloads.records(n)
            t = text_of(p)
            it = [{"name": f"records-{n}", "keys": "bench", "text": t}]
            res = evaluate_text(t, keys)
            stmt_bytes = len(canon(statement(t.encode(), keys, res, {"name": "amep-protocol", "version": "bench"})))
            over = n > 4096
            r = go(f"records n={n}" + (" (over the bound)" if over else ""),
                   {"mode": "single", "keysets": ks, "items": it, "repeats": reps_records[n], "warmup": 0 if n == 4096 else 1},
                   it, "unresolved" if over else "preserved",
                   extra={"n": n, "packet_bytes": len(t.encode()), "verdict_record_bytes": stmt_bytes, "malformed": over})
            for v in ("python", "javascript"):
                r[v].pop("median_by_item_ms")
                if v in prev and not over:
                    n0, t0 = prev[v]
                    e = math.log(r[v]["p50_ms"] / t0) / math.log(n / n0)
                    r[v]["exponent_from_prev"] = round(e, 2)
                    if e > 1.25:
                        report["flags"].append(f"{v}: records {n0} -> {n}: time grows as n^{e:.2f} (p50 {t0} -> {r[v]['p50_ms']} ms)")
                prev[v] = (n, r[v]["p50_ms"])
    if "depth" in only:
        print("(b) delegation depth", flush=True)
        prev = {}
        for k in sizes["depth"]:
            t = text_of(workloads.depth(k))
            it = [{"name": f"depth-{k}", "keys": "bench", "text": t}]
            r = go(f"depth k={k}", {"mode": "single", "keysets": ks, "items": it, "repeats": 10 if q else 30}, it,
                   "preserved", extra={"k": k, "packet_bytes": len(t.encode())})
            for v in ("python", "javascript"):
                r[v].pop("median_by_item_ms")
                if v in prev and k >= 4:
                    k0, t0 = prev[v]
                    e = math.log(r[v]["p50_ms"] / t0) / math.log(k / k0)
                    r[v]["exponent_from_prev"] = round(e, 2)
                    if e > 1.25:
                        report["flags"].append(f"{v}: depth {k0} -> {k}: time grows as k^{e:.2f} (p50 {t0} -> {r[v]['p50_ms']} ms)")
                prev[v] = (k, r[v]["p50_ms"])
    if "sequence" in only:
        print("(c) sequences with carried state", flush=True)
        for n in sizes["sequence"]:
            items = [{"name": f"seq-{n}-{i}", "keys": "bench", "text": text_of(p)} for i, p in enumerate(workloads.sequence(n))]
            r = go(f"sequence n={n}", {"mode": "sequence", "keysets": ks, "items": items, "state": {}, "repeats": 3},
                   items, "preserved", extra={"n": n, "packet_bytes": len(items[0]["text"].encode())})
            for v in ("python", "javascript"):
                med = r[v].pop("median_by_item_ms")
                tenth = max(1, n // 10)
                first, last = statistics.median(med[:tenth]), statistics.median(med[-tenth:])
                r[v]["last_over_first_tenth"] = round(last / first, 2)
                if n >= 100 and last / first > 1.5:
                    report["flags"].append(f"{v}: sequence of {n}: the last tenth of packets takes {last / first:.1f}x the "
                                           f"first tenth (median {first:.3f} -> {last:.3f} ms) with identical packets")
    print("\nflags:" if report["flags"] else "\nno scaling flags", *report["flags"], sep="\n  ")
    if a.out:
        json.dump(report, open(a.out, "w", encoding="utf-8"), indent=1)
        print(f"wrote {a.out}")


if __name__ == "__main__":
    main()
