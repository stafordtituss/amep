"""Packets the evidence doesn't order are not ordered by the file (spec 10.7, v0.3.50).

lifst-coder (ap2-evidence, stafordtituss/amep#255): two payments signed at the same second, evaluated one packet each in file
order, gave `preserved` to whichever came first, and swapping them swapped the results. Within one packet, spec 10.2.1 already
makes a verdict independent of the packet's order (tools/permutation_check.py). This is the same property across packets:
for every sequence in vectors/sequences/operation-state.json and every two consecutive packets in it, where some call of one
and some call of the other are not ordered by the evidence, evaluating the two packets in the other order must give every
call the same result, in both reference verifiers, and leave the same state.

"Ordered by the evidence" is taken narrowly here, so that the check errs towards testing a pair: one call is derived from
the other, or its host numbered it later in the same session, or the same key signed both and dated one later. Two different
re-presentations of one call (the same digest) are the same call, and are not compared.

The check also shows it can fail: the suite's sequence whose first packet holds two calls signed at one second is split into
two packets, and the check must find that the order of those two decides (the bug of #255).

Run from the repo root:  python3 -I tools/sequence_order_check.py
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from variant_runner import ROOT  # noqa: E402
from amep_protocol.core import digest, evaluate, to_time  # noqa: E402

SEQUENCES = os.path.join(ROOT, "vectors", "sequences", "operation-state.json")

JS = r"""
import { readFileSync } from "node:fs";
import { createPublicKey, verify as edVerify } from "node:crypto";
import { evaluate, signingInput } from "../packages/js/src/core.mjs";
const sigOk = (obj, key) => edVerify(null, Buffer.from(signingInput(obj), "utf8"),
  createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(key.x, "hex")]), format: "der", type: "spki" }),
  Buffer.from(obj.proof.sig, "hex"));
const { keys, runs } = JSON.parse(readFileSync(0, "utf8"));
console.log(JSON.stringify(runs.map(packets => { const state = {};
  const results = packets.map(p => evaluate(p, keys, sigOk, [], state).map(r => [r.id, r.outcome, r.invariant, r.blame ?? null, (r.gaps ?? []).map(g => g.need).sort()]));
  return { results, state }; })));
"""


def ordered(a, b):
    """a came before b on the evidence, read narrowly (see above)."""
    if isinstance(b.get("derived_from"), list) and a.get("id") in b["derived_from"]:
        return True
    ka, kb = (a.get("proof") or {}).get("kid"), (b.get("proof") or {}).get("kid")
    if ka is not None and ka == kb:
        ca, cb = a.get("correlation"), b.get("correlation")
        if (isinstance(ca, dict) and isinstance(cb, dict) and ca.get("session_ref") == cb.get("session_ref")
                and isinstance(a.get("seq"), int) and isinstance(b.get("seq"), int) and a["seq"] < b["seq"]):
            return True
        try:
            return to_time(a["t"]) < to_time(b["t"])
        except Exception:   # noqa: BLE001
            return False
    return False


def unordered(pa, pb):
    for a in pa.get("invocations", []):
        for b in pb.get("invocations", []):
            if isinstance(a, dict) and isinstance(b, dict) and digest(a) != digest(b) and not ordered(a, b) and not ordered(b, a):
                return True
    return False


def py_run(keys, packets):
    state, results = {}, []
    for p in packets:
        results.append([[r.invocation, r.outcome, r.invariant, r.blame, sorted(g["need"] for g in r.gaps)]
                        for r in evaluate(json.loads(json.dumps(p)), keys, state=state)])
    return {"results": results, "state": json.loads(json.dumps(state))}


def by_call(run, steps):
    return {(r[0], tuple(json.dumps(x) for x in r[1:])) for k in steps for r in run["results"][k]}


SPLIT = "two calls at one signed second are one packet, and the next packet is judged after both"


def main():
    doc = json.load(open(SEQUENCES, encoding="utf-8"))
    one = next(s for s in doc["sequences"] if s["name"] == SPLIT)["steps"][0]["packet"]
    halves = [{**one, "invocations": [i], "effects": [e for e in one["effects"] if e["invocation"] == i["id"]]} for i in one["invocations"]]
    control = {"name": "control: " + SPLIT + ", split into two packets", "steps": [{"packet": h} for h in halves]}
    runs, checks = [], []
    for seq in doc["sequences"] + [control]:
        packets = [s["packet"] for s in seq["steps"]]
        for k in range(len(packets) - 1):
            if not unordered(packets[k], packets[k + 1]):
                continue
            swapped = packets[:k] + [packets[k + 1], packets[k]] + packets[k + 2:]
            checks.append((seq["name"], k, len(runs)))
            runs += [packets, swapped]
    js = json.loads(subprocess.run(["node", "--input-type=module", "-e", JS], cwd=HERE, input=json.dumps({"keys": doc["keys"], "runs": runs}),
                                   capture_output=True, text=True, encoding="utf-8", check=True).stdout) if runs else []
    bad = []
    for name, k, n in checks:
        for who, a, b in (("python", py_run(doc["keys"], runs[n]), py_run(doc["keys"], runs[n + 1])), ("javascript", js[n], js[n + 1])):
            if by_call(a, (k, k + 1)) != by_call(b, (k, k + 1)) or a["state"] != b["state"]:
                bad.append((who, name, k))
    caught = {who for who, name, _ in bad if name == control["name"]}
    bad = [b for b in bad if b[1] != control["name"]]
    for who, name, k in bad:
        print(f"FILE ORDER DECIDES ({who}) {name}: steps {k + 1} and {k + 2}, which the evidence doesn't order")
    if caught != {"python", "javascript"}:
        print(f"the check missed its control, two calls at one second split into two packets (caught by: {sorted(caught) or 'neither'})")
    print(f"{len(doc['sequences'])} sequences, {len(checks) - 1} pair(s) of packets the evidence doesn't order: "
          + ("every result is the same in either order, in both verifiers" if not bad else f"{len(bad)} depend on the order")
          + "; the control, split, is caught in both")
    return 1 if bad or caught != {"python", "javascript"} else 0


if __name__ == "__main__":
    sys.exit(main())
