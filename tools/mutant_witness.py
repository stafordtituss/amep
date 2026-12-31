"""Search for a witness for each surviving mutant of paper/eval/mutation.py.

A witness is the smallest change to an existing conformance vector, signed again with the deterministic test keys
(verifier/python/amep_verifier.py, patch_packet), on which the mutant and the unmutated core give different verdicts:
another outcome, invariant or blamed party (the oracle of paper/eval/mutation.py). Vectors that kill the mutant are then
added from the witnesses, with the expected result written from the specification, not from either core's output
(paper/eval/mutant-witnesses.json).

The search is bounded and deterministic. Seeds are the vectors whose evaluation reaches the mutated line (traced on the
unmutated core), smallest first. On each seed it tries one change at a time, in a fixed order:
  del      delete one member or array element
  set      replace one value: type swaps (null, "", 0, -1, true, [], {}), numbers and RFC 3339 times nudged by
           +-1 and +-5 seconds, string literals taken from the mutated line, and the other time values of the same
           packet and of its key set
  add      add a member named by a string literal of the mutated line, to any object, with the same values
  sign_as  sign one record with another key of the packet's key set (a role swap)
then, if no single change is a witness, pairs of an `add` with one other change.

By default the witness is printed without either core's verdict, so that the expectation can be written from the
specification before anyone looks at what the code says. --show-verdicts prints both.

Run from the repository root:
  python3 -I tools/mutant_witness.py                          survivors from a fresh mutation run (about 10 minutes)
  python3 -I tools/mutant_witness.py --survivors out.json     survivors from `paper/eval/mutation.py --json out.json`
  python3 -I tools/mutant_witness.py --line 3040 [--line ...] only the mutants at these lines
  options: --seeds N (default 12)  --pairs N (default 1500)  --out witnesses.json  --show-verdicts
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))
sys.path.insert(0, os.path.join(ROOT, "verifier", "python"))

from amep_verifier import patch_packet  # noqa: E402


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MUT = _load("amep_mutation", os.path.join(ROOT, "paper", "eval", "mutation.py"))
TYPE_SWAPS = [None, "", 0, -1, True, [], {}]
RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")
TIME_NAMES = {"t", "as_of", "since", "exp", "nbf", "at", "ended_at", "expiry", "issued", "issued_at", "until", "not_before",
              "not_after", "effective", "registered", "revoked_at", "spent_at"}


def outcome(mod, case, packet=None):
    """The mutation oracle: (outcome, invariant, blame), or a crash."""
    f, v, keys = case
    try:
        st = json.loads(json.dumps(v.get("state"))) if v.get("state") is not None else None
        if packet is None and "packet_text" in v:
            r = mod.verdict(mod.evaluate_text(v["packet_text"], keys, state=st))
        else:
            r = mod.verdict(mod.evaluate(json.loads(json.dumps(packet if packet is not None else v["packet"])), keys, state=st))
        return (r.outcome, r.invariant, r.blame)
    except Exception as e:   # a crash is a detected difference, as in mutation.py
        return ("crash", type(e).__name__, None)


def coverage(base, suite):
    """For each vector (not text vectors, which can't be patched structurally), the lines of core.py its evaluation
    executes on the unmutated core."""
    cov = {}
    for case in suite:
        if "packet_text" in case[1]:
            continue
        seen = set()

        def tr(frame, event, arg):
            if frame.f_code.co_filename != MUT.CORE:
                return None
            if event == "line":
                seen.add(frame.f_lineno)
            return tr
        sys.settrace(tr)
        try:
            outcome(base, case)
        finally:
            sys.settrace(None)
        cov[case[0]] = seen
    return cov


def paths(x, path=()):
    """(path, value) of every member and element, outside proofs."""
    if isinstance(x, dict):
        for k, v in x.items():
            if k in ("proof", "proofs"):
                continue
            yield path + (k,), v
            yield from paths(v, path + (k,))
    elif isinstance(x, list):
        for i, v in enumerate(x):
            yield path + (i,), v
            yield from paths(v, path + (i,))


def objects(x, path=()):
    if isinstance(x, dict):
        yield path, x
        for k, v in x.items():
            if k not in ("proof", "proofs"):
                yield from objects(v, path + (k,))
    elif isinstance(x, list):
        for i, v in enumerate(x):
            yield from objects(v, path + (i,))


def shift_time(s, d):
    try:   # the corpus holds deliberately impossible dates too
        dt = datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc) + timedelta(seconds=d)
    except ValueError:
        return "2026-01-01T00:00:00Z"
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def literals(src_line):
    return [s for s in re.findall(r'"([^"{}\\]{1,40})"', src_line) if not s.startswith("I") or not s[1:].isdigit()]


def values_for(v, key, lits, times):
    out = list(TYPE_SWAPS)
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        out += [v + d for d in (-1, 1, -5, 5)]
        if key in TIME_NAMES or isinstance(key, int):
            out += [t for t in times if isinstance(t, (int, float))]
    if isinstance(v, str) and RFC3339.match(v):
        out += [shift_time(v, d) for d in (-1, 1, -5, 5)] + [t for t in times if isinstance(t, str)]
    out += lits
    seen, res = [], []
    for c in out:
        if c != v and json.dumps(c) not in seen:
            seen.append(json.dumps(c))
            res.append(c)
    return res


def single_ops(packet, lits, keys):
    times = []
    for p, v in list(paths(packet)) + list(paths(keys)):   # times the key set states (a standing's since) too
        if p and p[-1] in TIME_NAMES and (isinstance(v, (int, float)) and not isinstance(v, bool) or isinstance(v, str) and RFC3339.match(v)):
            if v not in times:
                times.append(v)
    for p, v in paths(packet):
        yield ["del", list(p)]
    for p, v in paths(packet):
        for c in values_for(v, p[-1], lits, times):
            yield ["set", list(p), c]
    names = [s for s in lits if re.match(r"^[a-z_][a-z0-9_]*$", s)]
    for p, o in objects(packet):
        for n in names:
            if n not in o:
                for c in [*TYPE_SWAPS, "x", *lits]:
                    yield ["set", list(p) + [n], c]
    kids = sorted(k for k, v in keys.items() if isinstance(v, dict) and "x" in v)
    used = sorted({o["proof"]["kid"] for _, o in objects(packet) if isinstance(o.get("proof"), dict) and o["proof"].get("kid") in kids})
    for p, o in objects(packet):
        if isinstance(o.get("proof"), dict) and o["proof"].get("kid") in kids:
            for k in used:
                if k != o["proof"]["kid"]:
                    yield ["sign_as", list(p), k]


def search(base, mutant, seeds, lits, max_pairs=1500):
    """First witness over the seeds, single changes before pairs. Returns (seed name, ops) or None."""
    for depth in (1, 2):
        for case in seeds:
            f, v, keys = case
            singles = list(single_ops(v["packet"], lits, keys))
            if depth == 1:
                cands = ([op] for op in singles)
            else:
                adds = [op for op in singles if op[0] == "set" and not _exists(v["packet"], op[1])]
                cands = ([a, b] for a in adds for b in singles if b is not a)
            n = 0
            for ops in cands:
                n += 1
                if depth == 2 and n > max_pairs:
                    break
                try:
                    pk = patch_packet(v["packet"], ops, keys)
                except Exception:
                    continue
                if outcome(base, case, pk) != outcome(mutant, case, pk):
                    return f, ops, pk
    return None


def _exists(x, path):
    try:
        for p in path:
            x = x[p]
        return True
    except (KeyError, IndexError, TypeError):
        return False


def survivors_from(args, src):
    if args.survivors:
        res = json.load(open(args.survivors, encoding="utf-8"))["mutants"]
        return [(r["op"], r["line"], r["label"]) for r in res if not (r["killed_by_core"] or r["killed_by_delegation"])]
    # a fresh run: every mutant, killed or not by the current suites
    suites = {k: MUT.load_suite(d) for k, d in MUT.SUITES.items()}
    lines, out = src.splitlines(keepends=True), []
    for n, (op, ln, label, new) in enumerate(MUT.mutants(src)):
        try:
            mod = MUT.build("".join(lines[:ln - 1] + [new] + lines[ln:]), f"amep_core_s{n}")
        except SyntaxError:
            continue
        if not any(MUT.run(mod, s) for s in suites.values()):
            out.append((op, ln, label))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--survivors")
    ap.add_argument("--line", type=int, action="append")
    ap.add_argument("--seeds", type=int, default=12)
    ap.add_argument("--pairs", type=int, default=1500, help="pairs of changes tried per seed (default 1500)")
    ap.add_argument("--out")
    ap.add_argument("--show-verdicts", action="store_true")
    ap.add_argument("--try", dest="try_", nargs=2, metavar=("SEED", "OPS"),
                    help="check one given change instead of searching: a seed vector (as printed) and its ops as JSON")
    args = ap.parse_args()
    src = open(MUT.CORE, encoding="utf-8").read()
    lines = src.splitlines(keepends=True)
    base = MUT.build(src, "amep_core_base")
    suite = [(f"{k}:{f}", v, keys) for k, d in MUT.SUITES.items() for f, v, keys in MUT.load_suite(d)]
    if args.try_:
        case = next(c for c in suite if c[0] == args.try_[0])
        pk = patch_packet(case[1]["packet"], json.loads(args.try_[1]), case[2])
        for n, (op, ln, label, new) in enumerate(MUT.mutants(src)):
            if args.line and ln not in args.line:
                continue
            mutant = MUT.build("".join(lines[:ln - 1] + [new] + lines[ln:]), f"amep_core_t{n}")
            a, b = outcome(base, case, pk), outcome(mutant, case, pk)
            print(f"{op} line {ln} [{label}]: {'witness' if a != b else 'no difference'}"
                  + (f"  unmutated {a}  mutant {b}" if args.show_verdicts else ""))
        return
    surv = survivors_from(args, src)
    if args.line:
        surv = [s for s in surv if s[1] in args.line]
    by_line = {}
    for n, (op, ln, label, new) in enumerate(MUT.mutants(src)):
        by_line[(op, ln, label)] = new
    cov = coverage(base, suite)
    found = []
    for op, ln, label in surv:
        new = by_line[(op, ln, label)]
        mutant = MUT.build("".join(lines[:ln - 1] + [new] + lines[ln:]), f"amep_core_w{ln}")
        # the mutated line and, for a call that wraps, the next one
        lits = literals(lines[ln - 1] + (lines[ln] if ln < len(lines) else ""))
        seeds = sorted((c for c in suite if ln in cov.get(c[0], ())), key=lambda c: len(json.dumps(c[1]["packet"])))[:args.seeds]
        w = search(base, mutant, seeds, lits, args.pairs) if seeds else None
        rec = {"op": op, "line": ln, "label": label, "src": lines[ln - 1].strip()[:110], "seeds": len(seeds)}
        if w:
            rec.update(seed=w[0], ops=w[1])
            if args.show_verdicts:
                case = next(c for c in suite if c[0] == w[0])
                rec.update(unmutated=outcome(base, case, w[2]), mutant=outcome(mutant, case, w[2]))
        print(json.dumps(rec), flush=True)
        found.append(rec)
    if args.out:
        json.dump(found, open(args.out, "w", encoding="utf-8"), indent=1)
    print(f"{sum('ops' in r for r in found)}/{len(found)} surviving mutants have a witness", file=sys.stderr)


if __name__ == "__main__":
    main()
