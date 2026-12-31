"""Negative controls for the conformance suite: three deliberately lazy verifiers, scored on it (suite v0.3.62).

A suite is only as good as the wrong verifiers it fails. Each reading below is a shortcut a real implementation could take.
Each is the Python reference core with one patch, run over every core vector, and scored the way the suite runners score
(outcome and deciding invariant, and the blamed party where a vector pins it, spec 15.2):

  permit-everything  every call is `preserved`. Xinghua Zhao's baseline: the score a verifier gets for doing nothing.
  root-only          attenuation (I1) checks each hop against the root mandate, not against its own parent. flying-coyote
                     and giskard09 (cosai-oasis/ws4-secure-design-agentic-systems#410) and Daniel Carredano
                     (danielcarredano/ADAE#104): before v0.3.62 the suite could not tell this reading from a correct one.
  own-clock          signed timestamps are taken as they are stated: every clock bound is 0, declared or default (spec 5.12.2).
  last-hop-parent    the last hop is checked against its parent, every earlier hop against the root. nimadflow (SangHyun
                     Hwang) on CoSAI #410: every re-acquisition vector widened on the last hop, so this reading passed all
                     1102 core vectors of v0.3.62 until the interior-hop vectors were added.
  skip-hop-2         the parent comparison is skipped for the second delegation only; skip-hop-3 for the third (Daniel
                     Carredano's two position controls on danielcarredano/ADAE#104, commit 2e1a443).

`caught` is the number of vectors a reading gets wrong: how far the suite tells it apart from a correct verifier. FLOORS
records the counts as of v0.3.62. Adding vectors can only keep or raise them; a change that lowers one has made the suite
less discriminating (a vector removed, or an expectation that no longer turns on the rule), and --check then fails.

  python -I tools/negative_controls.py            print the scores
  python -I tools/negative_controls.py --check    also exit 1 if a reading is caught by fewer vectors than its floor
"""
from __future__ import annotations

import json
import os
import sys
import types

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CORE = os.path.join(ROOT, "packages", "python", "src", "amep_protocol", "core.py")
SUITE = os.path.join(ROOT, "vectors")

# vectors each reading gets wrong, as of suite v0.3.62; a later suite must catch each at least this often
FLOORS = {"permit-everything": 853, "root-only": 35, "own-clock": 52, "last-hop-parent": 15, "skip-hop-2": 51, "skip-hop-3": 28}


def patch(src: str, old: str, new: str) -> str:
    if src.count(old) < 1:
        raise SystemExit(f"negative_controls: the core no longer contains {old.strip()[:80]!r}; update the patch")
    return src.replace(old, new)


def root_only(src: str) -> str:
    for call in ('ok, why = narrower(c["claims"], p["claims"], ctx["v03"])', 'why = limits_narrower(c["claims"], p["claims"])'):
        src = patch(src, call, call.replace('p["claims"]', 'chain[0]["claims"]'))
    return src


def against(src: str, parent: str) -> str:
    """I1 checks each hop c against `parent` (an expression over p, c and chain) instead of its own parent p."""
    for call in ('ok, why = narrower(c["claims"], p["claims"], ctx["v03"])', 'why = limits_narrower(c["claims"], p["claims"])'):
        src = patch(src, call, call.replace('p["claims"]', f'({parent})["claims"]'))
    return src


def own_clock(src: str) -> str:
    src = patch(src, "DEFAULT_CLOCK_SKEW = 5 ", "DEFAULT_CLOCK_SKEW = 0 ")
    return patch(src, "    def clock_skew(o, fallback=0):\n", "    def clock_skew(o, fallback=0):\n        return 0\n")


def build(src: str, name: str):
    mod = types.ModuleType(name)
    mod.__file__ = CORE
    sys.modules[name] = mod
    exec(compile(src, CORE, "exec"), mod.__dict__)
    return mod


def load_suite():
    with open(os.path.join(SUITE, "keys.json"), encoding="utf-8") as f:
        keys = json.load(f)
    out = []
    for sub in ("positive", "must-reject"):
        for name in sorted(os.listdir(os.path.join(SUITE, sub))):
            if name.endswith(".json"):
                with open(os.path.join(SUITE, sub, name), encoding="utf-8") as f:
                    out.append(json.load(f))
    return keys, out


def right(mod, v, keys) -> bool:
    exp = v["expect"]
    want = (exp["outcome"], exp["invariant"]) + ((exp["blame"],) if "blame" in exp else ())
    if mod is None:   # permit-everything
        return want == ("preserved", "-") + ((None,) if "blame" in exp else ())
    try:
        st = json.loads(json.dumps(v["state"])) if v.get("state") is not None else None
        r = mod.verdict(mod.evaluate_text(v["packet_text"], keys, state=st) if "packet_text" in v
                        else mod.evaluate(v["packet"], keys, state=st))
        got = (r.outcome, r.invariant) + ((r.blame,) if "blame" in exp else ())
    except Exception:   # a crash is no result
        return False
    return got == want


def main() -> int:
    with open(CORE, encoding="utf-8") as f:
        src = f.read()
    keys, suite = load_suite()
    base = build(src, "amep_core_control")
    wrong = [v["name"] for v in suite if not right(base, v, keys)]
    if wrong:
        print(f"the unpatched core fails {len(wrong)} vector(s), e.g. {wrong[0]}", file=sys.stderr)
        return 1
    readings = {"permit-everything": None, "root-only": build(root_only(src), "amep_core_root_only"),
                "own-clock": build(own_clock(src), "amep_core_own_clock"),
                "last-hop-parent": build(against(src, "p if c is chain[-1] else chain[0]"), "amep_core_last_hop_parent"),
                "skip-hop-2": build(against(src, "c if len(chain) > 2 and c is chain[2] else p"), "amep_core_skip_hop_2"),
                "skip-hop-3": build(against(src, "c if len(chain) > 3 and c is chain[3] else p"), "amep_core_skip_hop_3")}
    n, low = len(suite), []
    print(f"{'reading':18} {'right':>6} {'caught':>7} {'floor':>6}   ({n} core vectors)")
    for name, mod in readings.items():
        ok = sum(right(mod, v, keys) for v in suite)
        caught = n - ok
        print(f"{name:18} {ok:>6} {caught:>7} {FLOORS[name]:>6}")
        if caught < FLOORS[name]:
            low.append(f"{name} is caught by {caught} vectors, below its floor of {FLOORS[name]}")
    if "--check" in sys.argv and low:
        print("\n" + "\n".join(low) + "\nthe suite is less discriminating than it was: restore the vectors, or explain the change "
              "and lower the floor in tools/negative_controls.py", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
