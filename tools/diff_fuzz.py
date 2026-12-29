"""Differential fuzzing of the two reference verifiers (Python packages/python, JavaScript packages/js).

Each case takes an existing vector, applies a few random structural changes (seeded, so every case can be replayed),
signs every record that verified before the change again with the deterministic test keys
(verifier/python/amep_verifier.py, patch_packet), so that signature checks don't trivially decide everything, and runs
both verifiers. It compares every result's outcome, deciding invariant, blame, blame_ref, gaps (need, ref, cause and the
ordering members bound, basis, bounds, apparent_order and margin), within_window, ignored, basis and with_notice.

A disagreement is minimized (changes are dropped one at a time while the same member still differs) and saved as a
reproducer in --out: the seed vector, the minimal changes, the patched packet and both verifiers' results. Reproducers
are not vectors: the spec-correct answer has to be worked out before one becomes a vector.

Changes: del (a member or element), set (type swaps, numbers and RFC 3339 times nudged, a value the same member name
has elsewhere in the corpus, a string of the same packet), add (a member that objects of the same kind carry elsewhere
in the corpus), dup and swap (array elements), graft (a record from another vector of the same suite) and sign_as (sign
one record with another key of the key set, a role swap).

Run from the repository root:
  python3 -I tools/diff_fuzz.py --cases 3000 --seed 1            fuzz (or --minutes 10)
  python3 -I tools/diff_fuzz.py --seed 1 --replay 1234          rerun case 1234 of seed 1 and print both results
  (a case is drawn from the suites as they are, so a replay is exact at the same commit; a reproducer file holds the
  patched packet itself)
  --well-typed: only changes that keep records schema-shaped (values a member takes elsewhere in the corpus, nudged
  numbers and times, no deletion of a member every record of its kind carries), to reach past the form checks
options: --out DIR (default diff-fuzz-out/)  --max-ops N (default 3)
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))
sys.path.insert(0, os.path.join(ROOT, "verifier", "python"))

from amep_protocol.core import evaluate, evaluate_text  # noqa: E402
from amep_verifier import patch_packet  # noqa: E402

SUITES = ["vectors", "interop/approval-path-attacks", "interop/w3c-agent-identity/delegation-continuity"]
TYPE_SWAPS = [None, "", 0, -1, 1.5, True, [], {}, "x"]
RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")
FIELDS = ("outcome", "invariant", "blame", "blame_ref", "gaps", "within_window", "ignored", "basis", "with_notice", "reliance", "key_end")
# Disagreements already known and being fixed elsewhere: (label, predicate on the differing field and both results)
KNOWN = [("basis missing on a deferred default-bound ordering hold",
          lambda field, p, j: field == "basis" and any(g.get("need") == "ordering" for g in (p.get("gaps") or []) + (j.get("gaps") or [])))]


def load_corpus():
    corpus = []
    for d in SUITES:
        kp = os.path.join(ROOT, d, "keys.json")
        keys = json.load(open(kp, encoding="utf-8"))
        for sub in ("positive", "must-reject", "from-the-model"):
            path = os.path.join(ROOT, d, sub)
            if not os.path.isdir(path):
                continue
            for f in sorted(x for x in os.listdir(path) if x.endswith(".json")):
                v = json.load(open(os.path.join(path, f), encoding="utf-8"))
                if "packet" in v:
                    corpus.append({"name": f"{d}/{sub}/{f}", "suite": d, "keys_path": kp, "keys": keys, "packet": v["packet"],
                                   "state": v.get("state")})
    return corpus


def walk(x, path=()):
    if isinstance(x, dict):
        for k, v in x.items():
            if k in ("proof", "proofs"):
                continue
            yield path + (k,), v
            yield from walk(v, path + (k,))
    elif isinstance(x, list):
        for i, v in enumerate(x):
            yield path + (i,), v
            yield from walk(v, path + (i,))


def pools(corpus):
    """Values each member name takes across the corpus, and the members objects of each kind carry."""
    values, members, counts, n_kind = {}, {}, {}, {}
    for c in corpus:
        for p, v in walk(c["packet"]):
            if isinstance(p[-1], str):
                s = json.dumps(v, sort_keys=True)
                if len(s) <= 400:
                    values.setdefault(p[-1], {})[s] = None
            if isinstance(v, dict):
                kind = v.get("kind") if isinstance(v.get("kind"), str) else (p[-1] if isinstance(p[-1], str) else "")
                n_kind[kind] = n_kind.get(kind, 0) + 1
                for k in v:
                    if k not in ("proof", "proofs"):
                        members.setdefault(kind, {})[k] = None
                        counts[(kind, k)] = counts.get((kind, k), 0) + 1
    required = {k for k, n in counts.items() if n == n_kind[k[0]]}   # members every object of that kind carries
    return ({k: sorted(v) for k, v in values.items()}, {k: sorted(v) for k, v in members.items()}, required)


def shift_time(s, d):
    from datetime import datetime, timedelta, timezone
    try:   # the corpus holds deliberately impossible dates too
        dt = datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc) + timedelta(seconds=d)
    except ValueError:
        return "2026-01-01T00:00:00Z"
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def kind_at(packet, path):
    """The kind of the object at path (its `kind`, else the member name it sits under)."""
    o = packet
    for x in path:
        o = o[x]
    return o.get("kind") if isinstance(o, dict) and isinstance(o.get("kind"), str) else (path[-1] if path and isinstance(path[-1], str) else "")


def random_op(rng, packet, case, corpus_by_suite, values, members, required=None):
    """required is None: any change. Otherwise well-typed changes only: no type swaps, no strings from other members,
    and no deletion of a member every object of its kind carries in the corpus."""
    ps = list(walk(packet))
    objs = [(p, v) for p, v in ps if isinstance(v, dict)] + [((), packet)]
    kind = rng.choice(["del", "set", "set", "set", "add", "add", "dup", "swap", "graft", "sign_as"])
    if kind == "del" and ps:
        if required is not None:
            ps = [(p, v) for p, v in ps if isinstance(p[-1], int) or (kind_at(packet, p[:-1]), p[-1]) not in required]
            if not ps:
                return None
        return ["del", list(rng.choice(ps)[0])]
    if kind == "set" and ps:
        p, v = rng.choice(ps)
        r = rng.random()
        if required is not None and (isinstance(v, (dict, list)) or not isinstance(p[-1], str)):
            return None
        if isinstance(v, (int, float)) and not isinstance(v, bool) and r < 0.5:
            return ["set", list(p), v + rng.choice([-5, -1, 1, 5, 3600, -v, -2 * v])]
        if isinstance(v, str) and RFC3339.match(v) and r < 0.5:
            return ["set", list(p), shift_time(v, rng.choice([-3600, -5, -1, 1, 5, 3600]))]
        if isinstance(p[-1], str) and p[-1] in values and (r < 0.85 or required is not None):
            return ["set", list(p), json.loads(rng.choice(values[p[-1]]))]
        if required is not None:
            return None
        if r < 0.92:
            strs = [x for _, x in ps if isinstance(x, str)]
            if strs:
                return ["set", list(p), rng.choice(strs)]
        return ["set", list(p), rng.choice(TYPE_SWAPS)]
    if kind == "add":
        p, o = rng.choice(objs)
        k = o.get("kind") if isinstance(o.get("kind"), str) else (p[-1] if p and isinstance(p[-1], str) else "")
        cands = [m for m in members.get(k, []) if m not in o] or [m for m in values if m not in o]
        if cands:
            m = rng.choice(cands)
            if m in values:
                return ["set", list(p) + [m], json.loads(rng.choice(values[m]))]
    if kind == "dup":
        lists = [(p, v) for p, v in ps if isinstance(v, list) and v]
        if lists:
            p, v = rng.choice(lists)
            return ["set", list(p) + [len(v)], v[rng.randrange(len(v))]]
    if kind == "swap":
        lists = [(p, v) for p, v in ps if isinstance(v, list) and len(v) > 1]
        if lists:
            p, v = rng.choice(lists)
            i, j = rng.sample(range(len(v)), 2)
            return ["set", list(p), [v[j] if n == i else v[i] if n == j else x for n, x in enumerate(v)]]
    if kind == "graft":
        other = rng.choice(corpus_by_suite[case["suite"]])["packet"]
        arrays = [k for k, v in other.items() if isinstance(v, list) and v]
        if arrays:
            k = rng.choice(arrays)
            n = len(packet.get(k, [])) if isinstance(packet.get(k), list) else 0
            rec = rng.choice(other[k])
            return ["set", [k, n], rec] if n else ["set", [k], [rec]]
    if kind == "sign_as":
        signed = [(p, o) for p, o in objs if isinstance(o.get("proof"), dict) and o["proof"].get("kid") in case["keys"]]
        kids = sorted(k for k, v in case["keys"].items() if isinstance(v, dict) and "x" in v)
        if signed:
            p, o = rng.choice(signed)
            return ["sign_as", list(p), rng.choice(kids)]
    return None


def apply_ops(case, ops):
    pk = case["packet"]
    for op in ops:   # one at a time, so a path refers to the packet as the earlier changes left it
        pk = patch_packet(pk, [op], case["keys"])
    return pk


def norm(x):
    if isinstance(x, float) and x == int(x):
        return int(x)
    if isinstance(x, dict):
        return {k: norm(v) for k, v in sorted(x.items())}
    if isinstance(x, list):
        return [norm(v) for v in x]
    return x


def py_results(case, packet):
    st = json.loads(json.dumps(case["state"])) if case.get("state") else None
    try:
        res = evaluate(json.loads(json.dumps(packet)), case["keys"], state=st)
    except Exception as e:
        return {"crash": f"{type(e).__name__}: {e}"}
    return {"results": [norm({"id": r.invocation, "outcome": r.outcome, "invariant": r.invariant, "blame": r.blame, "gaps": r.gaps,
                              "within_window": r.within_window, "ignored": r.ignored, "basis": r.basis, "with_notice": r.with_notice,
                              "blame_ref": r.blame_ref, "reliance": r.reliance, "key_end": r.key_end}) for r in res]}


class JS:
    def __init__(self):
        self.p = subprocess.Popen(["node", os.path.join(ROOT, "tools", "diff_fuzz_js.mjs")], cwd=ROOT, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, text=True, encoding="utf-8", errors="surrogatepass")

    def results(self, case, packet):
        self.p.stdin.write(json.dumps({"keys": case["keys_path"], "packet": packet, "state": case.get("state")}, ensure_ascii=True) + "\n")
        self.p.stdin.flush()
        out = json.loads(self.p.stdout.readline())
        return {"results": [norm(r) for r in out["results"]]} if "results" in out else out


def first_difference(py, js):
    """(field, python result, js result) of the first difference, or None."""
    if "crash" in py or "crash" in js:
        return None if py.get("crash") == js.get("crash") else ("crash", py, js)
    a, b = py["results"], js["results"]
    if [r["id"] for r in a] != [r["id"] for r in b]:
        return ("results", {"ids": [r["id"] for r in a]}, {"ids": [r["id"] for r in b]})
    for ra, rb in zip(a, b):
        for f in FIELDS:
            if ra.get(f) != rb.get(f):
                return (f, ra, rb)
    return None


def known(d):
    for label, pred in KNOWN:
        try:
            if pred(*d):
                return label
        except Exception:
            pass
    return None


def make_case(rng, corpus, by_suite, values, members, max_ops, required=None):
    case = rng.choice(corpus)
    ops, pk = [], case["packet"]
    for _ in range(rng.randint(1, max_ops)):
        op = random_op(rng, pk, case, by_suite, values, members, required)
        if op is None:
            continue
        try:
            pk = patch_packet(pk, [op], case["keys"])
        except Exception:
            continue
        ops.append(op)
    return case, ops, pk


def minimize(case, ops, field, js):
    """Drops changes one at a time while the same member still differs."""
    changed = True
    while changed and len(ops) > 1:
        changed = False
        for i in range(len(ops)):
            trial = ops[:i] + ops[i + 1:]
            try:
                pk = apply_ops(case, trial)
            except Exception:
                continue
            d = first_difference(py_results(case, pk), js.results(case, pk))
            if d and d[0] == field:
                ops, changed = trial, True
                break
    return ops


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--cases", type=int, default=0)
    ap.add_argument("--minutes", type=float, default=0)
    ap.add_argument("--max-ops", type=int, default=3)
    ap.add_argument("--out", default=os.path.join(ROOT, "diff-fuzz-out"))
    ap.add_argument("--replay", type=int)
    ap.add_argument("--well-typed", action="store_true", help="only changes that keep each record schema-shaped")
    args = ap.parse_args()
    corpus = load_corpus()
    by_suite = {}
    for c in corpus:
        by_suite.setdefault(c["suite"], []).append(c)
    values, members, required = pools(corpus)
    required = required if args.well_typed else None
    js = JS()
    gen = lambda i: make_case(random.Random(f"{args.seed}:{i}"), corpus, by_suite, values, members, args.max_ops, required)  # noqa: E731
    if args.replay is not None:
        case, ops, pk = gen(args.replay)   # pass the same --well-typed and --max-ops as the run
        print(json.dumps({"seed_vector": case["name"], "ops": ops, "python": py_results(case, pk), "js": js.results(case, pk)}, indent=1))
        return 0
    os.makedirs(args.out, exist_ok=True)
    t0, i, seen, found = time.time(), 0, {}, []
    limit = args.cases or (10 ** 9 if args.minutes else 1000)
    while i < limit and (not args.minutes or time.time() - t0 < args.minutes * 60):
        case, ops, pk = gen(i)
        i += 1
        if not ops:
            continue
        d = first_difference(py_results(case, pk), js.results(case, pk))
        if not d:
            continue
        field, a, b = d
        if field == "crash":   # one entry per pair of crash types: the message names the record, which varies
            sig = (field, str(a.get("crash", "results")).split(":")[0], str(b.get("crash", "results")).split(":")[0])
        else:
            sig = (field, json.dumps(a.get(field), sort_keys=True)[:200], json.dumps(b.get(field), sort_keys=True)[:200],
                   a.get("outcome"), b.get("outcome"))
        seen[sig] = seen.get(sig, 0) + 1
        if seen[sig] > 1:
            continue
        mops = minimize(case, ops, field, js)
        mpk = apply_ops(case, mops)
        pr, jr = py_results(case, mpk), js.results(case, mpk)
        md = first_difference(pr, jr) or d
        rec = {"seed": args.seed, "well_typed": args.well_typed, "case": i - 1, "seed_vector": case["name"], "keys": os.path.relpath(case["keys_path"], ROOT),
               "state": case.get("state"), "field": md[0], "known": known(md), "ops": mops, "ops_before_minimizing": len(ops),
               "python": md[1], "js": md[2], "packet": mpk}
        path = os.path.join(args.out, f"seed{args.seed}-case{i - 1}-{md[0]}.json")
        json.dump(rec, open(path, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
        found.append(rec)
        print(f"DISAGREE case {i - 1} [{md[0]}]{' (known: ' + rec['known'] + ')' if rec['known'] else ''} {case['name']} "
              f"ops={json.dumps(mops)[:200]}\n  python: {json.dumps(md[1])[:300]}\n  js:     {json.dumps(md[2])[:300]}", flush=True)
    dt = time.time() - t0
    print(f"{i} cases in {dt:.0f}s (seed {args.seed}): {len(found)} distinct disagreement(s), "
          f"{sum(seen.values())} disagreeing case(s) in all; reproducers in {os.path.relpath(args.out, ROOT)}/")
    return 1 if any(not r["known"] for r in found) else 0


if __name__ == "__main__":
    sys.exit(main())
