"""Run both AMEP reference verifiers on the interop/adae packets and compare them with ADAE's decisions and expected.json.

Run from the repository root (needs node for the JavaScript verifier):
  python3 -I interop/adae/run.py
Writes results.json next to this file. Exits non-zero if the two verifiers disagree on any packet.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..", "..")
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))

from amep_protocol.core import evaluate_text, verdict  # noqa: E402

SUITE_DIR = {"delegation-v1": "delegation-v1", "revocation-v1 (cascade)": "revocation-v1", "vectors/delegation": "vectors",
             "vectors/attenuation": "vectors", "vectors/revocation": "vectors", "go/revocation-request": "go-revocation-request",
             "go/revocation-event": "go-revocation-event"}


def python_run():
    out = {}
    pdir = os.path.join(HERE, "packets")
    for suite in sorted(os.listdir(pdir)):
        for f in sorted(os.listdir(os.path.join(pdir, suite))):
            if not f.endswith(".json") or f.endswith(".keys.json"):
                continue
            keys = json.load(open(os.path.join(pdir, suite, f[:-5] + ".keys.json"), encoding="utf-8"))
            res = evaluate_text(open(os.path.join(pdir, suite, f), encoding="utf-8").read(), keys)
            v = verdict(res)
            needs = sorted({g.get("need") for r in res for g in (r.gaps or []) if isinstance(g, dict) and g.get("need")})
            out[f"{suite}/{f[:-5]}"] = {"outcome": v.outcome, "invariant": v.invariant, "needs": needs, "blame": v.blame,
                                        "ignored": sorted(f"{x['ref']}:{x['cause']}" for x in (v.ignored or [])), "reason": v.reason}
    return out


def main():
    py = python_run()
    js = json.loads(subprocess.run(["node", os.path.join(HERE, "run.mjs")], capture_output=True, text=True, check=True).stdout)
    exp = json.load(open(os.path.join(HERE, "expected.json"), encoding="utf-8"))
    cmp_fields = ("outcome", "invariant", "needs", "blame", "ignored")
    disagree = [k for k in sorted(set(py) | set(js)) if k not in py or k not in js or any(py[k][m] != js[k][m] for m in cmp_fields)]
    rows, counts, as_expected = [], {"agree": 0, "diverge": 0, "no_amep_input": 0}, 0
    for c in exp["cases"]:
        row = {"suite": c["suite"], "id": c["id"], "adae_expected": c["adae_expected"]}
        if c["amep_expected"] is None:
            row["relation"] = "no_amep_input"
        else:
            key = f"{SUITE_DIR[c['suite']]}/{c['id'].replace('/', '__')}"
            r = py[key]
            dec = "allow" if r["outcome"] == "preserved" else "deny"
            row.update(packet=f"packets/{key}.json", amep=r, amep_decision=dec, adae_decision=c["adae_probe_decision"],
                       relation="agree" if dec == c["adae_probe_decision"] else "diverge",
                       expected_relation=c["expected_relation"], expected_amep=c["amep_expected"])
            row["as_expected"] = (r["outcome"], r["invariant"]) == (c["amep_expected"]["outcome"], c["amep_expected"]["invariant"]) and \
                ("need" not in c["amep_expected"] or c["amep_expected"]["need"] in r["needs"])
            as_expected += row["as_expected"]
        counts[row["relation"]] += 1
        rows.append(row)
    scored = counts["agree"] + counts["diverge"]
    out = {"note": "Both AMEP reference verifiers (packages/python and packages/js) on every packet in packets/. relation compares "
                   "AMEP's decision (preserved is allow; violated and unresolved are deny) with ADAE's published decision, read "
                   "through a probe call for revocation records (TRANSLATION.md, R1). as_expected compares AMEP's outcome and "
                   "invariant with expected.json, which was committed before this run.",
           "adae_commit": exp["source"]["commit"], "verifiers_agree": not disagree, "verifier_disagreements": disagree,
           "counts": counts, "as_expected": f"{as_expected}/{scored}", "cases": rows}
    with open(os.path.join(HERE, "results.json"), "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1, ensure_ascii=False)
        fh.write("\n")
    print(f"verifiers agree on {len(py) - len(disagree)}/{len(py)} packets; {counts}; AMEP outcome as expected on {as_expected}/{scored}")
    for r in rows:
        if r["relation"] != "no_amep_input" and not r["as_expected"]:
            print(f"  NOT AS EXPECTED {r['id']}: got {r['amep']['outcome']}/{r['amep']['invariant']} {r['amep']['needs']} "
                  f"({r['amep']['reason']}); expected {r['expected_amep']}")
    for k in disagree:
        print(f"  VERIFIERS DISAGREE {k}: python {py.get(k)} js {js.get(k)}")
    return 1 if disagree else 0


if __name__ == "__main__":
    sys.exit(main())
