"""A checkpoint without its witness quorum shows nothing (spec 5.12.7, v0.3.50).

stafordtituss/amep#254 (Konrad Gruszka, point 5): a revocation proven included in a checkpoint no witness had cosigned still
decided `violated`. The class of that bug is a rule that uses a checkpoint without asking for its quorum. So for every
checkpoint of every vector (the three suites and the SCITT trust-withdrawal kit), this takes away its cosignatures, and
separately leaves it one short of its quorum, and requires both reference verifiers to return what they return with that
checkpoint left out of the packet altogether: the same outcome, invariant, blame and gaps (`need`; a gap's `cause` may then
say `no_quorum`). A rule that counted the unwitnessed checkpoint returns something else. A checkpoint that, with another of
its log at its size, shows the log equivocated is skipped: a log's own signatures are proof of that without witnesses.

Run from the repo root:  python3 -I tools/checkpoint_quorum_check.py
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from variant_runner import ROOT, both, suite_vectors, verdict_of  # noqa: E402

KIT = "interop/scitt/sag-ctr-trust-withdrawal"


def kit_vectors():
    keys = json.load(open(os.path.join(ROOT, KIT, "keys.json"), encoding="utf-8"))
    for f in sorted(os.listdir(os.path.join(ROOT, KIT, "packets"))):
        if f.endswith(".json"):
            yield KIT, f"{KIT}/packets/{f}", {"packet": json.load(open(os.path.join(ROOT, KIT, "packets", f), encoding="utf-8"))}, keys


def quorum(c, keys):
    k = keys.get((c.get("proof") or {}).get("kid")) if isinstance(c.get("proof"), dict) else None
    lg = k.get("log") if isinstance(k, dict) else None
    q = lg.get("quorum") if isinstance(lg, dict) else None
    return int(q) if isinstance(q, (int, float)) and not isinstance(q, bool) and q == int(q) else 0


def main():
    cases, groups = [], []
    for _, name, v, keys in [*suite_vectors(), *kit_vectors()]:
        p = v.get("packet")
        cps = p.get("checkpoints") if isinstance(p, dict) else None
        if not isinstance(cps, list):
            continue
        for k, c in enumerate(cps):
            if not isinstance(c, dict) or not isinstance(c.get("cosignatures"), list) or not c["cosignatures"] or quorum(c, keys) <= 0:
                continue
            if any(isinstance(x, dict) and x is not c and x.get("log") == c.get("log") and x.get("size") == c.get("size") and x.get("root") != c.get("root")
                   for x in cps):
                continue
            base = {"keys": keys, **({"state": v["state"]} if v.get("state") else {})}
            removed = {**base, "name": f"{name} without checkpoint {k}", "packet": {**p, "checkpoints": cps[:k] + cps[k + 1:]}}
            variants = [("no cosignatures", {k_: x for k_, x in c.items() if k_ != "cosignatures"})]
            if quorum(c, keys) >= 2 and len(c["cosignatures"]) >= quorum(c, keys):
                variants.append((f"{quorum(c, keys) - 1} of {quorum(c, keys)} cosignatures", {**c, "cosignatures": c["cosignatures"][:quorum(c, keys) - 1]}))
            for label, cv in variants:
                cases += [removed, {**base, "name": f"{name}, checkpoint {k} with {label}", "packet": {**p, "checkpoints": cps[:k] + [cv] + cps[k + 1:]}}]
                groups.append((name, k, label))
    res = both(cases)
    bad = []
    for n, (name, k, label) in enumerate(groups):
        (py_r, js_r), (py_v, js_v) = res[2 * n], res[2 * n + 1]
        for who, r, v in (("python", py_r, py_v), ("javascript", js_r, js_v)):
            if verdict_of(r) != verdict_of(v):
                bad.append((who, name, k, label, verdict_of(r), verdict_of(v)))
    for who, name, k, label, r, v in bad[:20]:
        print(f"COUNTED ({who}) {name}: checkpoint {k} with {label}\n  left out: {r}\n  as shown: {v}")
    print(f"{len(groups)} checkpoints short of their quorum: "
          + ("each shows what no checkpoint shows, in both verifiers" if not bad else f"{len(bad)} still count"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
