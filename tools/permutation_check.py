"""Permutation invariance (spec 10.2.1, v0.3.28): a verdict is a function of the evidence, not of how the packet lists it.

For every single-packet vector of the three suites, this shuffles every top-level array of the packet (invocations,
effects, decisions, call statements, closures, revocations and the rest), several times with a fixed seed and once
reversed, and requires both reference verifiers to return the same verdict record (spec 10.8) as for the packet as
stored: the same results, in the same order, with the same outcome, invariant, blame, gaps and (v0.3.32) blame_ref. Only the packet digest
differs, since the bytes do.

Run from the repo root:  python3 -I tools/permutation_check.py [--rounds N]
"""
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))
from amep_protocol.core import evaluate, verdict  # noqa: E402

SUITES = ["vectors", "interop/approval-path-attacks", "interop/w3c-agent-identity/delegation-continuity"]


def record(res):
    """The parts of a verdict record (spec 10.8) that depend on the evaluation: the verdict and every result, in order."""
    def one(r):
        return {"id": r.invocation, "outcome": r.outcome, "invariant": r.invariant, "blame": r.blame, "gaps": r.gaps, "blame_ref": r.blame_ref,
                "attempted": r.attempted, "also": r.also, "contradiction": r.contradiction}   # v0.3.60 (spec 10.5.2)
    v = verdict(res)
    return {"verdict": {k: x for k, x in one(v).items() if k != "id"}, "results": [one(r) for r in res]}


def js_record(rs):
    def one(r):
        return {"id": r["id"], "outcome": r["outcome"], "invariant": r["invariant"], "blame": r["blame"], "gaps": r["gaps"], "blame_ref": r.get("blame_ref"),
                "attempted": r.get("attempted"), "also": r.get("also"), "contradiction": r.get("contradiction")}   # v0.3.60 (spec 10.5.2)
    v = next((r for o in ("violated", "unresolved") for r in rs if r["outcome"] == o), rs[0] if rs else None)
    return {"verdict": {k: x for k, x in one(v).items() if k != "id"} if v else None, "results": [one(r) for r in rs]}


def shuffles(packet, name, rounds):
    """The packet with its top-level arrays shuffled: `rounds` seeded permutations, and every array reversed."""
    arrays = sorted(k for k, v in packet.items() if isinstance(v, list) and len(v) > 1)
    if not arrays:
        return []
    seed = int.from_bytes(hashlib.sha256(name.encode()).digest()[:8], "big")
    rng = random.Random(seed)
    out = [{**packet, **{k: list(reversed(packet[k])) for k in arrays}}]
    for _ in range(rounds):
        p = dict(packet)
        for k in arrays:
            lst = list(packet[k])
            rng.shuffle(lst)
            p[k] = lst
        out.append(p)
    return out


def main():
    rounds = int(sys.argv[sys.argv.index("--rounds") + 1]) if "--rounds" in sys.argv else 4
    tmp = tempfile.mkdtemp(prefix="amep-perm-")
    want, bad, n_vec, n_perm = {}, [], 0, 0
    try:
        for d in SUITES:
            keys = json.load(open(os.path.join(ROOT, d, "keys.json"), encoding="utf-8"))
            out_dir = os.path.join(tmp, d.replace("/", "_"))
            os.makedirs(os.path.join(out_dir, "must-reject"))
            json.dump(keys, open(os.path.join(out_dir, "keys.json"), "w", encoding="utf-8"))
            for sub in ("positive", "must-reject"):
                path = os.path.join(ROOT, d, sub)
                if not os.path.isdir(path):
                    continue
                for f in sorted(x for x in os.listdir(path) if x.endswith(".json")):
                    v = json.load(open(os.path.join(path, f), encoding="utf-8"))
                    if "packet" not in v or not isinstance(v["packet"], dict):
                        continue
                    st = v.get("state")
                    base = record(evaluate(v["packet"], keys, state=json.loads(json.dumps(st)) if st else None))
                    n_vec += 1
                    for k, p in enumerate(shuffles(v["packet"], f"{d}/{f}", rounds)):
                        n_perm += 1
                        name = f"{d}/{sub}/{f}#{k}"
                        got = record(evaluate(p, keys, state=json.loads(json.dumps(st)) if st else None))
                        if got != base:
                            bad.append(("python", name, base, got))
                        fn = f"{len(want):05d}.json"
                        json.dump({"name": name, "packet": p, **({"state": st} if st else {})}, open(os.path.join(out_dir, "must-reject", fn), "w", encoding="utf-8"))
                        want[f"{out_dir}/must-reject/{fn}"] = (name, base)
        dirs = sorted({os.path.dirname(os.path.dirname(k)) for k in want})
        js = json.loads(subprocess.run(["node", os.path.join(ROOT, "tools", "js_results.mjs"), *dirs], cwd=ROOT,
                                       capture_output=True, text=True, encoding="utf-8", check=True).stdout)
        for k, (name, base) in want.items():
            got = js_record(js.get(k, []))
            if got != base:
                bad.append(("javascript", name, base, got))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    for who, name, base, got in bad[:20]:
        print(f"ORDER-DEPENDENT ({who}) {name}\n  as stored: {json.dumps(base)}\n  shuffled:  {json.dumps(got)}")
    print(f"{n_vec} vectors, {n_perm} permutations: "
          + ("every verdict record is identical in both verifiers" if not bad else f"{len(bad)} permutation(s) change a verdict record"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
