"""Runs both reference verifiers on every grant-continuity vector, and grades what they return against the expected results.

  python3 -I interop/grant-continuity/probe.py           write probe.json and PROBE.md
  python3 -I interop/grant-continuity/probe.py --check   exit 1 if either file would change, or if either verifier
                                                         departs from any expected result

Python: packages/python (amep_protocol.core.evaluate, verdict). JavaScript: packages/js, through probe.mjs, run with node.
Both use vectors/keys.json, the suite's test keys. The grade compares everything a vector's expect pins: outcome,
invariant, blame, each gap's need, with_notice, the ignored list (ref and cause), and the text the reason must contain.
What both returned before the implementation, at 759602e, is kept in probe-759602e.json and PROBE-759602e.md, which
this script reads and never rewrites.
"""
import glob
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "packages", "python", "src"))

from amep_protocol.core import evaluate, verdict  # noqa: E402

KEYS_PATH = os.path.join(REPO, "vectors", "keys.json")
LAURENT_ORDER = ["strict-approval-under-a", "strict-approval-under-b", "explicit-reselection-from-a-to-b", "missing-effect-selection"]
FILES = sorted(glob.glob(os.path.join(HERE, "proposed", "*.json"))) + [os.path.join(HERE, "shared", "laurent-lemonnier", f"{i}.json") for i in LAURENT_ORDER] + \
    [os.path.join(HERE, "shared", "laurent-lemonnier", "must-reject", "not-named-at-all.json")]
BEFORE = os.path.join(HERE, "probe-759602e.json")


def python_reading(v: dict, keys: dict) -> dict:
    r = verdict(evaluate(json.loads(json.dumps(v["packet"])), keys, state=json.loads(json.dumps(v.get("state") or {}))))
    return {"outcome": r.outcome, "invariant": r.invariant, "blame": r.blame or None,
            "gaps": [{"need": g.get("need"), "ref": g.get("ref")} for g in (r.gaps or [])],
            "with_notice": getattr(r, "with_notice", None), "ignored": r.ignored or None, "basis": r.basis or None, "reason": r.reason}


def js_readings(paths) -> dict:
    out = subprocess.run(["node", os.path.join(HERE, "probe.mjs"), KEYS_PATH, *paths], cwd=REPO, capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def short(r: dict) -> str:
    s = r["outcome"] if r["outcome"] == "preserved" else f"{r['outcome']} {r['invariant']}"
    if r.get("blame"):
        s += f", {r['blame']}"
    if r.get("gaps"):
        s += ", need " + " + ".join(g["need"] for g in r["gaps"])
    if r.get("with_notice"):
        s += ", with notice"
    if r.get("ignored"):
        s += ", ignored " + " + ".join(f"{i.get('ref')} ({i.get('cause')})" for i in r["ignored"])
    return s


def grade(expect: dict, r: dict) -> str:
    """'outcome': the outcome or invariant differs. 'detail': same outcome and invariant, but a pinned blame, need,
    with_notice, ignored list or reason text differs. 'match': everything expect pins matches."""
    if (r["outcome"], r["invariant"]) != (expect["outcome"], expect["invariant"]):
        return "outcome"
    if "blame" in expect and r.get("blame") != expect["blame"]:
        return "detail"
    if "gaps" in expect and [(g["need"], g["ref"]) for g in r.get("gaps") or []] != [(g["need"], g["ref"]) for g in expect["gaps"]]:
        return "detail"
    if "with_notice" in expect and r.get("with_notice") != expect["with_notice"]:
        return "detail"
    if "ignored" in expect and [(i.get("ref"), i.get("cause")) for i in r.get("ignored") or []] != [(i["ref"], i["cause"]) for i in expect["ignored"]]:
        return "detail"
    if "reason_contains" in expect and expect["reason_contains"] not in (r.get("reason") or ""):
        return "detail"
    return "match"


def build():
    keys = json.load(open(KEYS_PATH, encoding="utf-8"))
    vecs = [json.load(open(f, encoding="utf-8")) for f in FILES]
    before = {r["id"]: r for r in json.load(open(BEFORE, encoding="utf-8"))["vectors"]}
    js = js_readings(FILES)
    rows = []
    for f, v in zip(FILES, vecs):
        py = python_reading(v, keys)
        rows.append({"id": v["id"], "file": os.path.relpath(f, HERE), "name": v["name"], "expected": v["expect"], "python": py, "js": js[v["id"]],
                     "python_grade": grade(v["expect"], py), "js_grade": grade(v["expect"], js[v["id"]]),
                     "python_js_agree": py == js[v["id"]], "before": short(before[v["id"]]["python"]) if v["id"] in before else None})
    return rows


LABEL = {"outcome": "no: outcome differs", "detail": "same outcome; blame, need, notice, ignored or reason differs", "match": "yes"}


def render(rows) -> str:
    n = len(rows)
    count = lambda side, g: sum(r[side] == g for r in rows)
    agree = sum(r["python_js_agree"] for r in rows)
    L = ["# Probe: what both reference verifiers return on the grant-continuity vectors", "",
         "Generated by `python3 -I interop/grant-continuity/probe.py` from the vectors in `proposed/` and `shared/laurent-lemonnier/`, "
         "with `vectors/keys.json`. Python is `packages/python` and JavaScript is `packages/js`, both as on this branch, with spec 5.10.7 "
         "(suite v0.3.61) implemented. `probe.json` has the full readings. \"Before\" is what both returned at 759602e, before the "
         "implementation ([PROBE-759602e.md](PROBE-759602e.md)).", "",
         "The grade compares everything a vector's `expect` pins: outcome, invariant, blame, each gap's `need` and `ref`, "
         "`with_notice`, the `ignored` list (ref and cause), and the text the reason must contain (`reason_contains`).", "",
         f"- {n} vectors. Python and JavaScript return the same reading on {agree} of {n}, the reason's text included.",
         f"- Python matches the expected result in full on {count('python_grade', 'match')} of {n}, JavaScript on {count('js_grade', 'match')} of {n}.",
         f"- Before the implementation, {sum(1 for r in rows if r['before'] is not None and r['before'] != short(r['python']))} of {n} read differently.", "",
         "| Vector | Expected | Python | JavaScript | Matches? | Before (759602e) |", "|---|---|---|---|---|---|"]
    for r in rows:
        g = r["python_grade"] if r["python_grade"] == r["js_grade"] else "split"
        L.append(f"| `{r['id']}` | {short(r['expected'])} | {short(r['python'])} | {short(r['js'])} | {LABEL.get(g, 'split')} | {r['before'] or '-'} |")
    L += ["", "## Reasons", "", "The deciding result's `reason`, verbatim, from each verifier, and the chain digest its basis names.", "",
          "| Vector | Python | JavaScript | Basis |", "|---|---|---|---|"]
    esc = lambda s: (s or "").replace("|", "\\|")
    for r in rows:
        basis = ", ".join(f"`{b}`" for b in r["python"].get("basis") or []) or "-"
        L.append(f"| `{r['id']}` | {esc(r['python']['reason'])} | {esc(r['js']['reason'])} | {basis} |")
    return "\n".join(L) + "\n"


def main():
    rows = build()
    outs = {"probe.json": (json.dumps({"_note": "What packages/python and packages/js return for each grant-continuity vector, graded against "
                                                "its expect. Written by probe.py.", "vectors": rows}, indent=1, ensure_ascii=False) + "\n").encode("utf-8"),
            "PROBE.md": render(rows).encode("utf-8")}
    check = "--check" in sys.argv
    stale = [k for k, d in outs.items() if not os.path.exists(os.path.join(HERE, k)) or open(os.path.join(HERE, k), "rb").read() != d]
    off = [r["id"] for r in rows if r["python_grade"] != "match" or r["js_grade"] != "match" or not r["python_js_agree"]]
    if check:
        if stale or off:
            print("out of date:", *stale) if stale else None
            print("departs from the expected results, or the two verifiers differ:", *off) if off else None
            sys.exit(1)
        print(f"probe.json and PROBE.md up to date; both verifiers match all {len(rows)} expected results")
        return
    for k in stale:
        with open(os.path.join(HERE, k), "wb") as fh:
            fh.write(outs[k])
    print(f"{len(rows)} vectors probed; python departs on {sum(r['python_grade'] != 'match' for r in rows)}, "
          f"js departs on {sum(r['js_grade'] != 'match' for r in rows)}, the two differ on {sum(not r['python_js_agree'] for r in rows)}")


if __name__ == "__main__":
    main()
