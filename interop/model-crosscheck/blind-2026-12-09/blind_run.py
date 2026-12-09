import json, os, sys, glob, hashlib, subprocess, shutil
SRC, OUT, AMEP = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, os.path.join(AMEP, "packages/python/src"))
from amep_protocol.core import evaluate
groups = sorted(d for d in os.listdir(SRC) if os.path.isdir(os.path.join(SRC, d)))
inputs = {}
for g in groups:
    os.makedirs(f"{OUT}/in/{g}/positive", exist_ok=True)
    shutil.copy(f"{SRC}/{g}/keys.json", f"{OUT}/in/{g}/keys.json")
    for f in sorted(glob.glob(f"{SRC}/{g}/*/*.json")):
        v = json.load(open(f))
        n = os.path.basename(f)
        json.dump({"name": v["name"], "packet": v["packet"]}, open(f"{OUT}/in/{g}/positive/{n}", "w"), indent=1, sort_keys=True)
        inputs[f"{g}/{n}"] = hashlib.sha256(open(f, "rb").read()).hexdigest()
def norm(x):
    if isinstance(x, float) and x.is_integer(): return int(x)
    if isinstance(x, list): return [norm(i) for i in x]
    if isinstance(x, dict): return {k: norm(v) for k, v in x.items()}
    return x
def slim(r):
    g = (lambda k: r.get(k)) if isinstance(r, dict) else (lambda k: getattr(r, k, None))
    return norm({"id": g("id") or g("invocation"), "outcome": g("outcome"), "invariant": g("invariant"), "blame": g("blame"), "gaps": g("gaps") or []})
py = {}
for g in groups:
    keys = json.load(open(f"{OUT}/in/{g}/keys.json"))
    for f in sorted(glob.glob(f"{OUT}/in/{g}/positive/*.json")):
        py[f"{g}/{os.path.basename(f)}"] = [slim(r) for r in evaluate(json.load(open(f))["packet"], keys)]
js_raw = json.loads(subprocess.check_output(["node", os.path.join(AMEP, "tools/js_results.mjs")] + [f"{OUT}/in/{g}" for g in groups]))
js = {f"{k.split('/in/')[1].split('/')[0]}/{os.path.basename(k)}": [slim(r) for r in v] for k, v in js_raw.items()}
agree = sum(1 for k in py if json.dumps(py[k], sort_keys=True) == json.dumps(js.get(k), sort_keys=True))
json.dump({"source": "mattdfuchs/agent-action-model tag amep-runs-2026-12-09 (2bcf34b), vectors/runs/",
           "method": "each run file reduced to name + packet (expect, model and question removed) before any AMEP verifier saw it; the notes and the PR were not read",
           "amep_commit": subprocess.check_output(["git", "-C", AMEP, "rev-parse", "HEAD"]).decode().strip(),
           "input_sha256": inputs, "python": py, "javascript": js,
           "summary": {"runs": len(py), "verifiers_agree": agree}}, open(f"{OUT}/amep-blind-results.json", "w"), indent=1, sort_keys=True)
print(len(py), "runs;", agree, "agree between Python and JS")
