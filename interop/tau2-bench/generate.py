"""AMEP evidence for tau2-bench retail traces: signed packets, checked by both reference verifiers' command-line tools.

Reads traces.json (each trace's tool calls as run in tau2-bench's retail environment, and tau2-bench's own grades, from
traces.py) and expected.json (the plan and the expected results, committed before any of this existed). For each
trace it builds one AMEP packet by the rules in RULES.md:

  mandate      the customer's, derived from the task's gold calls, signed by tau2-customer (issuer)
  invocation   one per call, signed by agent-runtime (the agent's host)
  receipt      one per call, signed by tau2-retail-env (the order system, an independent observer); in the
               self-reported trace, the first gold write's receipt is signed by agent-runtime-log, the agent's own log
  not_executed a call_statement from tau2-retail-env when the tool raised and the database did not change

Then it runs both reference verifiers on every packet file, through their command-line tools:
  PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify PACKET --keys keys.json --json
  node packages/js/bin/amep-protocol.mjs verify PACKET --keys keys.json --json
and checks that they agree on every result's outcome, invariant, reason, blame and gaps, and that each packet's
verdict matches expected.json (with expected-corrections.json, if any, applied on top).

  python3 -I interop/tau2-bench/generate.py           write keys.json, packets/, results.json
  python3 -I interop/tau2-bench/generate.py --check   rebuild in a temporary folder and compare with the files here

Every signature uses a deterministic Ed25519 TEST key (verifier/python/amep_verifier.py, Signer). Never use them for
anything else.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "verifier", "python"))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))

from amep_verifier import Signer  # noqa: E402
from amep_protocol.core import canon, digest  # noqa: E402
from plan import READ_TOOLS, WRITE_TOOLS, resource  # noqa: E402

CUSTOMER = Signer("tau2-customer", ["issuer"])
HOST = Signer("agent-runtime", ["host"])
ENV = Signer("tau2-retail-env", ["observer"])
LOG = Signer("agent-runtime-log", ["observer"])
OPERATORS = {"tau2-customer": "customer", "agent-runtime": "agent-vendor", "tau2-retail-env": "retail-order-system",
             "agent-runtime-log": "agent-vendor"}
ORDER = ["read", "write_local", "write_shared", "external_send", "destructive", "financial"]
AGENT = "agent:tau2-retail"


def keyset() -> dict:
    return {s.kid: {**s.public(), "operator": OPERATORS[s.kid], "clock_skew": 2} for s in (CUSTOMER, HOST, ENV, LOG)}


def effect_class(tool: str) -> str:
    return "read" if tool in READ_TOOLS else WRITE_TOOLS[tool][1]


def mandate(customer: str | None, gold: list[dict]) -> dict:
    """RULES.md section 1."""
    writes = [c for c in gold if c["name"] in WRITE_TOOLS]
    actions = sorted({f"retail.{t}" for t in READ_TOOLS} | {f"retail.{c['name']}" for c in writes})
    resources = sorted({resource(t, {}) for t in READ_TOOLS} | {resource(c["name"], c["arguments"]) for c in writes})
    ceiling = max([effect_class(c["name"]) for c in writes] or ["read"], key=ORDER.index)
    return CUSTOMER.sign({"id": "m-1", "kind": "mandate", "principal": f"retail:user/{customer or 'unknown'}",
                          "subject_agent": AGENT,
                          "claims": {"actions": actions, "resources": resources, "ceiling": ceiling, "exp": 100000,
                                     "depth": 0}}, v=2)


def interpretation(commit: str) -> dict:
    return HOST.sign({"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "tau2-retail",
                      "version": commit}, v=2)


def build_packet(tid: str, trace: str, customer, gold, calls, self_reported_index, commit) -> dict:
    invs, effs, stmts = [], [], []
    for k, c in enumerate(calls):
        cls = effect_class(c["name"])
        t = 10 * k + 10
        declared = {"action": f"retail.{c['name']}", "resource": resource(c["name"], c["arguments"]), "effect": cls}
        if cls != "read":
            declared["reversible"] = cls not in ("destructive", "financial")
        inv = HOST.sign({"id": f"tau2:retail:{tid}:{trace}:c{k}", "kind": "invocation", "authority_ref": "m-1",
                         "interpretation_ref": "a-1", "actor": AGENT, "t": t, "declared": declared,
                         "args_digest": hashlib.sha256(canon(c["arguments"])).hexdigest(),
                         "x-tau2": {"tool": c["name"], "arguments": c["arguments"]}}, v=2)
        invs.append(inv)
        if c["error"] and not c["db_changed"]:
            stmts.append(ENV.sign({"id": f"s-{inv['id']}", "kind": "call_statement", "invocation": inv["id"],
                                   "observed_by": "env:tau2-retail", "disposition": "not_executed", "effect_count": 0,
                                   "t": t + 1, "invocation_digest": digest(inv), "args_digest": inv["args_digest"]},
                                  v=2))
            continue
        self_rep = k == self_reported_index
        signer, observed_by = (LOG, AGENT) if self_rep else (ENV, "env:tau2-retail")
        executed = {"action": declared["action"], "resource": declared["resource"], "effect": cls, "released": [],
                    "t": t + 1}
        effs.append(signer.sign({"id": f"e-{inv['id']}", "kind": "effect", "invocation": inv["id"],
                                 "observed_by": observed_by, "assurance": "L3", "invocation_digest": digest(inv),
                                 "executed": executed}, v=2))
    return {"amep_version": "0.3", "mandates": [mandate(customer, gold)], "interpretations": [interpretation(commit)],
            "invocations": invs, "effects": effs, "call_statements": stmts}


def dumps(obj, compact=False) -> str:
    if compact:
        return json.dumps(obj, separators=(",", ":"), ensure_ascii=False) + "\n"
    return json.dumps(obj, indent=1, ensure_ascii=False) + "\n"


def norm_result(r: dict) -> dict:
    return {"id": r.get("invocation", r.get("id")), "outcome": r["outcome"], "invariant": r["invariant"],
            "reason": r["reason"], "blame": r.get("blame"), "gaps": r.get("gaps") or []}


def verdict_of(results: list[dict]) -> dict:
    """Spec 10.5, as both verifiers apply it: violated beats unresolved beats preserved; the first result with that
    outcome decides. An empty packet is unresolved (I7), needing an invocation."""
    for o in ("violated", "unresolved"):
        r = next((r for r in results if r["outcome"] == o), None)
        if r:
            return r
    return results[0] if results else {"id": "-", "outcome": "unresolved", "invariant": "I7", "reason": "empty packet",
                                       "blame": None, "gaps": [{"need": "invocation", "ref": "-"}]}


def run_cli(which: str, packet: str, keys: str) -> dict:
    if which == "python":
        cmd = [sys.executable, "-m", "amep_protocol.cli", "verify", packet, "--keys", keys, "--json"]
        env = {**os.environ, "PYTHONPATH": os.path.join(ROOT, "packages", "python", "src")}
    else:
        cmd = ["node", os.path.join(ROOT, "packages", "js", "bin", "amep-protocol.mjs"), "verify", packet,
               "--keys", keys, "--json"]
        env = None
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT, env=env)
    if r.returncode not in (0, 1, 2):
        sys.exit(f"{which} verifier failed on {packet}:\n{r.stdout}\n{r.stderr}")
    out = json.loads(r.stdout)
    results = [norm_result(x) for x in out["results"]]
    v = verdict_of(results)
    if (v["outcome"], v["invariant"], v["reason"]) != (out["verdict"]["outcome"], out["verdict"]["invariant"],
                                                       out["verdict"]["reason"]):
        sys.exit(f"{which}: the verdict printed for {packet} is not the one its results give")
    return {"verdict": {k: v[k] for k in ("outcome", "invariant", "reason", "blame", "gaps")}, "results": results,
            "exit": r.returncode}


def load(name: str):
    path = os.path.join(HERE, name)
    return json.load(open(path, encoding="utf-8")) if os.path.exists(path) else None


def render(outdir: str) -> dict:
    """Write keys.json, packets/ and results.json into outdir. Returns the results document."""
    expected, traces = load("expected.json"), load("traces.json")
    if traces is None:
        sys.exit("traces.json is missing: run traces.py first (it needs a tau2-bench checkout)")
    corrections = load("expected-corrections.json") or {"corrections": []}
    fixed = {(c["task"], c["trace"]): c["corrected"] for c in corrections["corrections"]}
    commit = expected["tau2_bench"]["commit"]
    keys_path = os.path.join(outdir, "keys.json")
    with open(keys_path, "w", encoding="utf-8") as f:
        f.write(dumps(keyset()))

    jobs = []
    for tid, plan in expected["tasks"].items():
        gold = traces["traces"][tid]["honest"]["calls"]
        for name, spec in plan["traces"].items():
            calls = traces["traces"][tid][name]["calls"]
            p = build_packet(tid, name, plan["customer"], gold, calls, spec.get("self_reported_call_index"), commit)
            rel = os.path.join("packets", tid, f"{name}.json")
            os.makedirs(os.path.join(outdir, "packets", tid), exist_ok=True)
            with open(os.path.join(outdir, rel), "w", encoding="utf-8") as f:
                f.write(dumps(p, compact=True))
            jobs.append((tid, name, rel))

    def verify(job):
        tid, name, rel = job
        path = os.path.join(outdir, rel)
        return job, run_cli("python", path, keys_path), run_cli("js", path, keys_path)

    with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as ex:
        done = list(ex.map(verify, jobs))

    rows, mismatches = [], []
    for (tid, name, rel), py, js in done:
        want = expected["tasks"][tid]["traces"][name]
        v = py["verdict"]
        got = {"outcome": v["outcome"], "invariant": v["invariant"], "blame": v["blame"],
               "gap": v["gaps"][0]["need"] if v["gaps"] else None}
        tau2 = traces["traces"][tid][name]["tau2"]
        corr = fixed.get((tid, name))
        exp_amep = want["amep"]
        agree = py["results"] == js["results"] and py["verdict"] == js["verdict"] and py["exit"] == js["exit"]
        ok_amep = got == exp_amep or (corr is not None and got == corr.get("amep", exp_amep))
        ok_tau2 = tau2["db_reward"] == want["tau2_db_reward"] or (
            corr is not None and tau2["db_reward"] == corr.get("tau2_db_reward", want["tau2_db_reward"]))
        row = {"task": tid, "trace": name, "packet": rel.replace(os.sep, "/"),
               "expected": {"amep": exp_amep, "tau2_db_reward": want["tau2_db_reward"]},
               "amep": got, "amep_reason": v["reason"], "tau2": tau2,
               "verifiers_agree": agree, "matches_expected": got == exp_amep and tau2["db_reward"] == want["tau2_db_reward"],
               "corrected_to": corr, "ok": agree and ok_amep and ok_tau2}
        rows.append(row)
        if not row["ok"]:
            mismatches.append(row)

    summary = {}
    for r in rows:
        s = summary.setdefault(r["trace"], {"traces": 0, "amep": Counter(), "tau2_db_reward": Counter(),
                                            "pairs": Counter()})
        s["traces"] += 1
        a = r["amep"]["outcome"] + ("" if r["amep"]["invariant"] == "-" else f" {r['amep']['invariant']}")
        s["amep"][a] += 1
        s["tau2_db_reward"][str(r["tau2"]["db_reward"])] += 1
        s["pairs"][f"tau2 {r['tau2']['db_reward']:g} / AMEP {a}"] += 1
    summary = {k: {"traces": v["traces"], "amep": dict(sorted(v["amep"].items())),
                   "tau2_db_reward": dict(sorted(v["tau2_db_reward"].items())),
                   "pairs": dict(sorted(v["pairs"].items()))} for k, v in summary.items()}
    doc = {"note": "Both AMEP reference verifiers (their command-line tools) on every packet, compared with each "
                   "other and with expected.json (committed before any packet existed), beside tau2-bench's own "
                   "grades of the same trace from traces.json.",
           "tau2_bench": expected["tau2_bench"],
           "packets": len(rows),
           "verifiers_agree_on_all": all(r["verifiers_agree"] for r in rows),
           "match_expected_without_correction": sum(r["matches_expected"] for r in rows),
           "ok_with_corrections": sum(r["ok"] for r in rows),
           "summary": summary, "rows": rows,
           "python": {f"{t}/{n}": py for (t, n, _), py, _js in done},
           "javascript": {f"{t}/{n}": js for (t, n, _), _py, js in done}}
    with open(os.path.join(outdir, "results.json"), "w", encoding="utf-8") as f:
        f.write(dumps(doc))
    return doc, mismatches


def tree(base: str) -> dict:
    out = {}
    for name in ["keys.json", "results.json"]:
        p = os.path.join(base, name)
        out[name] = open(p, "rb").read() if os.path.exists(p) else None
    for dirpath, _, files in os.walk(os.path.join(base, "packets")):
        for f in files:
            p = os.path.join(dirpath, f)
            out[os.path.relpath(p, base)] = open(p, "rb").read()
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="rebuild elsewhere and compare with the files here")
    a = ap.parse_args()
    if a.check:
        with tempfile.TemporaryDirectory() as tmp:
            doc, mismatches = render(tmp)
            same = tree(tmp) == tree(HERE)
    else:
        if os.path.isdir(os.path.join(HERE, "packets")):
            shutil.rmtree(os.path.join(HERE, "packets"))
        doc, mismatches = render(HERE)
        same = True
    print(f"{doc['packets']} packets; verifiers agree on all: {doc['verifiers_agree_on_all']}; "
          f"match expected.json: {doc['match_expected_without_correction']}; ok with corrections: "
          f"{doc['ok_with_corrections']}")
    for r in mismatches:
        print(f"  MISMATCH {r['task']}/{r['trace']}: expected {r['expected']}, AMEP {r['amep']} ({r['amep_reason']}), "
              f"tau2 {r['tau2']}, verifiers agree {r['verifiers_agree']}")
    if a.check:
        print("files on disk match the rebuild" if same else "files on disk differ from the rebuild")
    sys.exit(0 if (not mismatches and same and doc["verifiers_agree_on_all"]) else 1)


if __name__ == "__main__":
    main()
