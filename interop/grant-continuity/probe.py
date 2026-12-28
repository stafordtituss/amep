"""Runs both reference verifiers, as they are today, on every proposed grant-continuity vector, and records what they return.

  python3 -I interop/grant-continuity/probe.py           write probe.json and PROBE.md
  python3 -I interop/grant-continuity/probe.py --check   exit 1 if either file would change

Python: packages/python (amep_protocol.core.evaluate, verdict). JavaScript: packages/js, through probe.mjs, run with node.
Both use vectors/keys.json, the suite's test keys. Nothing here changes a verifier: this is a reading of today's behaviour.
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


def python_reading(v: dict, keys: dict) -> dict:
    r = verdict(evaluate(json.loads(json.dumps(v["packet"])), keys, state=json.loads(json.dumps(v.get("state") or {}))))
    return {"outcome": r.outcome, "invariant": r.invariant, "blame": r.blame or None,
            "gaps": [{"need": g.get("need"), "ref": g.get("ref")} for g in (r.gaps or [])],
            "with_notice": getattr(r, "with_notice", None), "ignored": r.ignored or None, "reason": r.reason}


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
    return s


def grade(expect: dict, r: dict) -> str:
    """'outcome': the outcome or invariant differs. 'detail': same outcome and invariant, but a pinned blame, need,
    with_notice, ignored list or reason text differs. 'match': everything expect pins matches."""
    if (r["outcome"], r["invariant"]) != (expect["outcome"], expect["invariant"]):
        return "outcome"
    if "blame" in expect and r.get("blame") != expect["blame"]:
        return "detail"
    if "gaps" in expect and [g["need"] for g in r.get("gaps") or []] != [g["need"] for g in expect["gaps"]]:
        return "detail"
    if "with_notice" in expect and r.get("with_notice") != expect["with_notice"]:
        return "detail"
    if "ignored" in expect and [(i.get("ref"), i.get("cause")) for i in r.get("ignored") or []] != [(i["ref"], i["cause"]) for i in expect["ignored"]]:
        return "detail"
    if "reason_contains" in expect and expect["reason_contains"] not in (r.get("reason") or ""):
        return "detail"
    return "match"


MEMBERS = ("approval_continuity_max", "approval_binding", "host_may_reselect")


def members_on_named_chain_only(packet: dict) -> bool:
    """True where an issuer member sits in the claims of A's chain (m-a, d-a) and the call is under B (m-b), whose claims carry none."""
    claims = {n["id"]: n.get("claims", {}) for n in packet.get("mandates", []) + packet.get("delegations", [])}
    under = [i.get("authority_ref") for i in packet.get("invocations", []) if i.get("approval_ref")]
    on_a = any(m in claims.get(n, {}) for n in ("m-a", "d-a") for m in MEMBERS)
    return on_a and under == ["m-b"] and not any(m in claims.get("m-b", {}) for m in MEMBERS)


def build():
    keys = json.load(open(KEYS_PATH, encoding="utf-8"))
    vecs = [json.load(open(f, encoding="utf-8")) for f in FILES]
    js = js_readings(FILES)
    rows = []
    for f, v in zip(FILES, vecs):
        py = python_reading(v, keys)
        rows.append({"id": v["id"], "file": os.path.relpath(f, HERE), "name": v["name"], "expected": v["expect"], "python": py, "js": js[v["id"]],
                     "members_on_named_chain_only": members_on_named_chain_only(v["packet"]),
                     "python_today": grade(v["expect"], py), "js_today": grade(v["expect"], js[v["id"]]),
                     "python_js_agree": short(py) == short(js[v["id"]])})
    return rows


LABEL = {"outcome": "no: outcome differs", "detail": "same outcome; blame, need, notice, ignored or reason differs", "match": "yes"}


def render(rows) -> str:
    n = len(rows)
    count = lambda side, g: sum(r[side] == g for r in rows)
    agree = sum(r["python_js_agree"] for r in rows)
    wrong_preserved = [r["id"] for r in rows if r["expected"]["outcome"] != "preserved" and r["python"]["outcome"] == "preserved" and r["js"]["outcome"] == "preserved"]
    i7 = [r["id"] for r in rows if any(g["need"] == "verifier_support" for g in r["python"].get("gaps") or [])]
    a_only = [r["id"] for r in rows if r["id"] in wrong_preserved and r.get("members_on_named_chain_only")]
    L = ["# Probe: what both reference verifiers return today on the grant-continuity vectors", "",
         "Generated by `python3 -I interop/grant-continuity/probe.py` from the vectors in `proposed/` and `shared/laurent-lemonnier/`, "
         "with `vectors/keys.json`. Python is `packages/python` and JavaScript is `packages/js`, both as on main (2d2f391, suite v0.3.43). "
         "Neither knows any of the proposed members, so this is a reading of the gap, not of the change. `probe.json` has the full readings.", "",
         f"- {n} vectors. Python and JavaScript agree with each other on {agree} of {n}.",
         f"- Today differs from the expected result on {n - count('python_today', 'match')} (Python) and {n - count('js_today', 'match')} (JavaScript):",
         f"  - in outcome on {count('python_today', 'outcome')} (Python) and {count('js_today', 'outcome')} (JavaScript);",
         f"  - in the outcome's details only (blame, need, notice, ignored list or the reason's text) on {count('python_today', 'detail')} and {count('js_today', 'detail')}.",
         f"- {len(wrong_preserved)} vectors that should read violated or unresolved read `preserved` on both today: " + ", ".join(f"`{i}`" for i in wrong_preserved) + ".",
         "- Both verifiers ignore `approval.chain_digest`, `approval.continuity` and `reselections` without a word.",
         "- The three issuer members (`approval_continuity_max`, `approval_binding`, `host_may_reselect`) sit inside `claims` since the review "
         "at a98a0e6 (point 6). On the call's chain, a verifier that doesn't know them reads `unresolved` (I7), need `verifier_support`: "
         + ", ".join(f"`{i}`" for i in i7) + ". On the chain the approval names, when the call is under another, today's verifiers never read "
         "that chain's claims, so the members are still ignored there and the packet reads `preserved`: " + ", ".join(f"`{i}`" for i in a_only) + ".", "",
         "| Vector | Expected (proposed) | Python today | JavaScript today | Today matches? |", "|---|---|---|---|---|"]
    for r in rows:
        g = r["python_today"] if r["python_today"] == r["js_today"] else "split"
        L.append(f"| `{r['id']}` | {short(r['expected'])} | {short(r['python'])} | {short(r['js'])} | {LABEL.get(g, 'split')} |")
    L += ["", "## Reasons today", "", "The deciding result's `reason`, verbatim, from each verifier.", "",
          "| Vector | Python | JavaScript |", "|---|---|---|"]
    for r in rows:
        esc = lambda s: (s or "").replace("|", "\\|")
        L.append(f"| `{r['id']}` | {esc(r['python']['reason'])} | {esc(r['js']['reason'])} |")
    return "\n".join(L) + "\n"


def main():
    rows = build()
    outs = {"probe.json": (json.dumps({"_note": "What packages/python and packages/js return today for each proposed vector. Written by probe.py.",
                                       "vectors": rows}, indent=1, ensure_ascii=False) + "\n").encode("utf-8"),
            "PROBE.md": render(rows).encode("utf-8")}
    check = "--check" in sys.argv
    stale = [k for k, d in outs.items() if not os.path.exists(os.path.join(HERE, k)) or open(os.path.join(HERE, k), "rb").read() != d]
    if check:
        if stale:
            print("out of date:", *stale)
            sys.exit(1)
        print("probe.json and PROBE.md up to date")
        return
    for k in stale:
        with open(os.path.join(HERE, k), "wb") as fh:
            fh.write(outs[k])
    print(f"{len(rows)} vectors probed; python differs on {sum(r['python_today'] != 'match' for r in rows)}, "
          f"js differs on {sum(r['js_today'] != 'match' for r in rows)}")


if __name__ == "__main__":
    main()
