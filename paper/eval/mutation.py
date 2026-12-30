"""Mutation analysis of the AMEP conformance suites.

Generates mutants of the reference evaluation core (packages/python/src/amep_protocol/core.py) and runs every
conformance vector against each one. A mutant is killed when at least one vector's verdict (outcome and deciding
invariant, and the blamed party where the vector pins one) differs from the expected one. Operators:

  CHECK   delete one evaluation check (a _check call, or a result the procedure appends)
  RULE    delete one rejection rule of the claim algebra (a `return False, ...` in narrower, effect_ok, verify_sig)
  BOUND   flip one boundary comparison (< <-> <=, > <-> >=) in a time, ceiling, depth or budget test
  VERDICT fail-open (checks that yield `unresolved` let evaluation continue) and swapped verdict precedence
  STATE   (v0.3.50) hand one member of verifier state back as it came in: one mutant for every member the core reads or
          writes, found automatically (spec 10.7). Killed by a sequence (vectors/sequences) whose verdicts, or whose
          state_after members, then differ. The full `state` pin of each step is left out, so that every member needs a
          sequence whose outcome turns on it, not only a recorded value. From Kai Karlstrom's #263.
  ROOT    (v0.3.62) check attenuation (I1) against the root mandate only, not against each hop's own parent: one mutant
          for the whole claim set, one per member of spec 7.1 (and audiences and grants, spec 5.3), and one for the
          limits. Killed by the re-acquisition vectors, in which a hop takes back what an earlier hop gave up while
          staying within the root (CoSAI WS4 #410).

Run from the repository root:  python3 paper/eval/mutation.py [--json out.json] [--check] [--only STATE|ROOT|...]
"""
from __future__ import annotations

import io
import json
import os
import re
import sys
import tokenize
import types

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CORE = os.path.join(ROOT, "packages/python/src/amep_protocol/core.py")
SUITES = {"core": os.path.join(ROOT, "vectors"),
          "delegation": os.path.join(ROOT, "interop/w3c-agent-identity/delegation-continuity")}
SEQUENCES = os.path.join(ROOT, "vectors", "sequences", "operation-state.json")


def load_suite(d):
    keys = json.load(open(os.path.join(d, "keys.json")))
    out = []
    for sub in ("positive", "must-reject"):
        for f in sorted(os.listdir(os.path.join(d, sub))):
            if f.endswith(".json"):
                v = json.load(open(os.path.join(d, sub, f)))
                out.append((f"{sub}/{f}", v, keys))
    return out


def build(src, name):
    mod = types.ModuleType(name)
    mod.__file__ = CORE
    sys.modules[name] = mod
    exec(compile(src, CORE, "exec"), mod.__dict__)
    return mod


def run(mod, suite):
    fails = []
    for f, v, keys in suite:
        try:
            st = json.loads(json.dumps(v.get("state"))) if v.get("state") is not None else None
            r = mod.verdict(mod.evaluate_text(v["packet_text"], keys, state=st) if "packet_text" in v
                            else mod.evaluate(v["packet"], keys, state=st))
            # v0.3.31 (spec 15.2): where a vector pins the blamed party, a mutant that blames another is detected too
            got = (r.outcome, r.invariant) + ((r.blame,) if "blame" in v["expect"] else ())
        except Exception as e:  # a crash is a detected difference
            got = ("crash", type(e).__name__)
        if got != (v["expect"]["outcome"], v["expect"]["invariant"]) + ((v["expect"]["blame"],) if "blame" in v["expect"] else ()):
            fails.append(f)
    return fails


def func_ranges(src):
    """Line ranges (1-based, inclusive) of top-level functions."""
    lines = src.splitlines()
    starts = [(i + 1, re.match(r"def (\w+)", l).group(1)) for i, l in enumerate(lines) if l.startswith("def ")]
    out = {}
    for n, (s, name) in enumerate(starts):
        e = starts[n + 1][0] - 1 if n + 1 < len(starts) else len(lines)
        out[name] = (s, e)
    return out


def mutants(src):
    lines = src.splitlines(keepends=True)
    fr = func_ranges(src)
    in_fn = lambda ln, *names: any(fr[n][0] <= ln <= fr[n][1] for n in names)
    eval_fns = ("evaluate", "_evaluate_invocation", "_check_limit")   # _check_limit: spec 7.6, one limit for one effect
    # CHECK: one per _check call and per appended violation/unresolved result in the evaluation procedure
    for i, l in enumerate(lines, 1):
        if in_fn(i, *eval_fns) and "_check(" in l and "def _check" not in l:
            inv = re.search(r'"(I\d+)"', l + (lines[i] if i < len(lines) else ""))
            yield ("CHECK", i, inv.group(1) if inv else "?", l.replace("_check(", "(lambda *a, **k: None)(", 1))
        if in_fn(i, "evaluate") and re.search(r'out\.append\(Result\([^)]*"(violated)"', l):
            # the invariant can sit on the next line when the Result(...) call wraps (found by Mikhail Sergeev, #82)
            inv = re.search(r'"(I\d+)"', l + (lines[i] if i < len(lines) else ""))
            yield ("CHECK", i, inv.group(1) if inv else "?", l.replace("out.append(", "(lambda *a, **k: None)(", 1))
    # RULE: rejection rules of the claim algebra and the signer-role rule
    for i, l in enumerate(lines, 1):
        if in_fn(i, "narrower", "effect_ok") and "return False" in l:
            lab = {"narrower": "I1 (attenuation)", "effect_ok": "I2/I5 (effect)"}["narrower" if in_fn(i, "narrower") else "effect_ok"]
            yield ("RULE", i, lab, re.sub(r"return False, .*$", "pass", l.rstrip("\n")) + "\n")
        if in_fn(i, "verify_sig") and "wrong role" in l:
            yield ("RULE", i, "I7 (signer role)", l.replace("return False", "pass", 1))
    # BOUND: relational operators in time, ceiling, depth, budget and approval-window tests
    flip = {"<": "<=", "<=": "<", ">": ">=", ">=": ">"}
    for i, l in enumerate(lines, 1):
        if not (in_fn(i, "narrower", "effect_ok", *eval_fns)):
            continue
        if not re.search(r"to_time|CEILING\.index|depth|budget|amount_units|r_t", l):
            continue
        try:
            toks = [t for t in tokenize.generate_tokens(io.StringIO(l.lstrip()).readline) if t.type == tokenize.OP and t.string in flip]
        except tokenize.TokenError:   # a line inside a docstring or a bracketed continuation: no comparison to flip
            continue
        indent = len(l) - len(l.lstrip())
        for t in toks:
            c = indent + t.start[1]
            new = l[:c] + flip[t.string] + l[c + len(t.string):]
            yield ("BOUND", i, f"{t.string}->{flip[t.string]}", new)
    # VERDICT: fail-open (a check whose outcome is `unresolved` lets evaluation continue, as a two-valued checker
    # that treats missing evidence as permission would) and swapped verdict precedence
    for i, l in enumerate(lines, 1):
        if l.strip() == "if cond:" and "def _check" in lines[i - 2]:
            yield ("VERDICT", i, "fail-open", l.replace("if cond:", 'if cond and outcome != "unresolved":'))
        if 'for o in ("violated", "unresolved"):' in l:
            yield ("VERDICT", i, "precedence", l.replace('("violated", "unresolved")', '("unresolved", "violated")'))
    # ROOT (v0.3.62): a hop compared with the root mandate instead of its own parent, for the whole claim set, for one
    # member of it at a time (the parent's member replaced by the root's, or dropped where the root has none), and for the
    # limits. A one-hop chain can't tell the two apart. Before v0.3.62 only three multi-hop vectors killed any of these
    # (whole claims, resources, depth); the other twelve survived (flying-coyote and giskard09,
    # cosai-oasis/ws4-secure-design-agentic-systems#410; Daniel Carredano, danielcarredano/ADAE#104).
    for i, l in enumerate(lines, 1):
        if not (in_fn(i, "_evaluate_invocation") and re.search(r'narrower\(c\["claims"\], p\["claims"\]', l)):
            continue
        if "limits_narrower" in l:
            yield ("ROOT", i, "I1 limits against the root only", l.replace('p["claims"]', 'chain[0]["claims"]', 1))
            continue
        yield ("ROOT", i, "I1 claims against the root only", l.replace('p["claims"]', 'chain[0]["claims"]', 1))
        for m in ROOT_MEMBERS:
            parent = (f'{{**{{k: v for k, v in p["claims"].items() if k != "{m}"}}, '
                      f'**{{k: v for k, v in chain[0]["claims"].items() if k == "{m}"}}}}')
            yield ("ROOT", i, f"I1 {m} against the root only", l.replace('p["claims"]', parent, 1))


# the members of a claim set that ⊑ compares (spec 7.1, and audiences and grants, spec 5.3), one ROOT mutant each
ROOT_MEMBERS = ("actions", "resources", "grants", "data", "ceiling", "exp", "nbf", "purpose", "deny_actions",
                "deny_resources", "audiences", "budget", "depth")


def run_sequences(mod, doc):
    """Names of the sequences whose verdicts or state_after members differ (spec 10.7), replayed with carried state."""
    fails = []
    for seq in doc["sequences"]:
        state = {}
        for step in seq["steps"]:
            try:
                r = mod.verdict(mod.evaluate(json.loads(json.dumps(step["packet"])), doc["keys"], state=state))
                got = {k: {o: h["invocation"] for o, h in state.get(k, {}).items()} for k in ("operations_held", "operations_done")}
                if "approvals_used" in step["state_after"]:
                    got["approvals_used"] = {a: u[0] for a, u in state.get("approvals_used", {}).items()}
                if "approvals_withdrawn" in step["state_after"]:
                    got["approvals_withdrawn"] = {a: w["ref"] for a, w in state.get("approvals_withdrawn", {}).items()}
                ok = (r.outcome, r.invariant) == (step["expect"]["outcome"], step["expect"]["invariant"]) and got == step["state_after"]
            except Exception:   # a crash is a detected difference
                ok = False
            if not ok:
                fails.append(seq["name"])
                break
    return fails


def state_members(src, mod, doc):
    """Every member of verifier state: the ones spec 10.7 lists (STATE_MEMBERS), the ones the core assigns, and the ones a
    sequence leaves behind. A member added later is found here without anyone listing it."""
    found = set(getattr(mod, "STATE_MEMBERS", ())) | set(re.findall(r'state\["(\w+)"\]\s*=', src))
    for seq in doc["sequences"]:
        state = {}
        for step in seq["steps"]:
            mod.evaluate(json.loads(json.dumps(step["packet"])), doc["keys"], state=state)
            found |= set(state)
    return sorted(found)


def unchanged(mod, member):
    """The core, except that it hands `member` of verifier state back as it came in."""
    inner = mod.evaluate

    def evaluate(packet, keys, extra_protected=(), state=None):
        had = isinstance(state, dict) and member in state
        old = json.loads(json.dumps(state[member])) if had else None
        r = inner(packet, keys, extra_protected, state)
        if isinstance(state, dict):
            if had:
                state[member] = old
            else:
                state.pop(member, None)
        return r
    return types.SimpleNamespace(evaluate=evaluate, evaluate_text=mod.evaluate_text, verdict=mod.verdict)


def main():
    src = open(CORE).read()
    suites = {k: load_suite(d) for k, d in SUITES.items()}
    base = build(src, "amep_core_base")
    for k, s in suites.items():
        assert not run(base, s), f"unmutated core fails suite {k}"
    lines = src.splitlines(keepends=True)
    results = []
    only = sys.argv[sys.argv.index("--only") + 1] if "--only" in sys.argv else None   # e.g. --only STATE, the CI step
    for n, (op, ln, label, new) in enumerate(mutants(src) if only in (None, "CHECK", "RULE", "BOUND", "VERDICT", "ROOT") else []):
        if only is not None and op != only:
            continue
        mut = "".join(lines[:ln - 1] + [new] + lines[ln:])
        try:
            mod = build(mut, f"amep_core_m{n}")
        except SyntaxError as e:
            print(f"skip invalid mutant at line {ln}: {e}", file=sys.stderr)
            continue
        kills = {k: run(mod, s) for k, s in suites.items()}
        results.append({"op": op, "line": ln, "label": label, "src": lines[ln - 1].strip()[:110],
                        "killed_by_core": kills["core"], "killed_by_delegation": kills["delegation"]})
    # STATE (v0.3.50): one mutant per member of verifier state, killed by the sequences (or a suite vector that carries state)
    seqs = json.load(open(SEQUENCES, encoding="utf-8"))
    assert not run_sequences(base, seqs), "unmutated core fails the sequences"
    for m in (state_members(src, base, seqs) if only in (None, "STATE") else []):
        mut = unchanged(base, m)
        killed = run_sequences(mut, seqs) + run(mut, [x for x in suites["core"] if x[1].get("state")])
        results.append({"op": "STATE", "line": 0, "label": m, "src": f"verifier state member {m} handed back unchanged",
                        "killed_by_core": killed, "killed_by_delegation": []})
    by = {}
    for r in results:
        b = by.setdefault(r["op"], {"n": 0, "core": 0, "deleg": 0, "either": 0})
        b["n"] += 1
        b["core"] += bool(r["killed_by_core"])
        b["deleg"] += bool(r["killed_by_delegation"])
        b["either"] += bool(r["killed_by_core"] or r["killed_by_delegation"])
    tot = {k: sum(b[k] for b in by.values()) for k in ("n", "core", "deleg", "either")}
    nc, nd = len(suites["core"]), len(suites["delegation"])
    print(f"{'operator':8} {'mutants':>7} {f'killed(core {nc})':>16} {f'killed(deleg {nd})':>17} {'killed(either)':>15}")
    for op, b in list(by.items()) + [("total", tot)]:
        print(f"{op:8} {b['n']:>7} {b['core']:>16} {b['deleg']:>17} {b['either']:>15}")
    print("\nsurvivors (no vector in either suite detects them):")
    for r in results:
        if not (r["killed_by_core"] or r["killed_by_delegation"]):
            print(f"  {r['op']:7} line {r['line']:>3} [{r['label']}]  {r['src']}")
    if "--json" in sys.argv:
        json.dump({"by_operator": by, "total": tot, "mutants": results}, open(sys.argv[sys.argv.index("--json") + 1], "w"), indent=1)
    survivors = [r for r in results if not (r["killed_by_core"] or r["killed_by_delegation"])
                 and not any(e in r["src"] for e in EQUIVALENT)]
    if "--check" in sys.argv and survivors:
        print(f"\n{len(survivors)} surviving mutant(s) are not known to be equivalent: add a vector that kills each one, "
              "or document why it is equivalent in EQUIVALENT.", file=sys.stderr)
        return 1
    return 0


# Mutants shown to be equivalent for schema-valid input, identified by the source text of the mutated line.
EQUIVALENT = {
    # Depths are non-negative integers (schemas/v0.2/common.json), so a child of a depth-0 parent always fails the
    # strictly-decreasing rule that follows; deleting this rule changes no verdict on valid evidence.
    'if parent["depth"] == 0: return False, "parent may not be delegated (depth 0)"',
    # v0.3: without these two explicit checks the next statement indexes the missing or non-object value and raises,
    # which evaluate() turns into the same unresolved (I7). Kept for clear reasons; vectors cover both paths.
    '_check(not isinstance(v, dict), "unresolved", "I7", "value must be an object", need="value"',
    '_check(v is None, "unresolved", "I7", f"{n[\'id\']} limits this effect but the receipt records no value"',
    # v0.3: an approval with neither digest. Without this check Python indexes the missing effect_digest and raises,
    # which evaluate() turns into the same unresolved (I7); the check is there so that the JavaScript verifier, which
    # would compare against undefined and return violated (I8), agrees. A vector covers it.
    '_check("effect_digest" not in appr, "unresolved", "I7", "approval has no effect_digest or effect_digests"',
    # v0.3 capped approvals: without this check Python indexes the receipt's missing value and raises, which evaluate()
    # turns into the same unresolved (I7); the check names the gap (value), and keeps the JavaScript verifier, which
    # would raise a TypeError instead, agreeing on the gaps. A vector covers it.
    '_check("value" not in x, "unresolved", "I7", "the approval names a maximum, but the receipt records no value"',
    # v0.3 grants: with no grant matching the action, the next check (no matching grant also permits the resource)
    # fails too, with the same outcome and invariant; this one is kept for the clearer reason.
    'if not act: return False, "action outside claims"',
    # v0.3 holds (spec 7.6 rule 6): without the unknown-amount check, the sum that follows reads the unknown (null)
    # amount and raises, which evaluate() turns into the same unresolved (I7). Kept for the gap it names (held_outcome).
    '_check(bool(unknown), "unresolved", "I7",',
    # v0.3.28 (spec 5.10.2): without this check, the next statement reads the missing checkpoint and raises, which
    # evaluate() turns into the same unresolved (I7). Kept for the gap it names (checkpoint), on which the JavaScript
    # verifier agrees. A vector covers it. (The inclusion check before it was listed here too, but it is not equivalent:
    # an inclusion proof that is present and does not verify reads on without it. Killed by the mutant-witness vector.)
    '_check(pre is None, "unresolved", "I7", f"the call cites no witnessed checkpoint of log {lg}, so the withdrawa',
    # v0.3.50 (spec 5.12.7): a revocation not shown included in an admitted checkpoint. Without this check its index is
    # None, and the comparison with the cited checkpoint's size raises: the same unresolved (I7). Vectors cover it (G1).
    '_check(i is None, "unresolved", "I7", f"revocation of {n[\'id\']} is not shown included in log {lg}"',
    # v0.3.28 (spec 10.2.1): without the form check, the next statement's reason indexes the missing session position
    # and raises: the same unresolved (I7). A vector covers it.
    '_check(session_of(inv, True) is None, "unresolved", "I7", f"{rid}: seq must be a non-negative integer, with co',
    # v0.3.28 (spec 12.4.1): an approval that verifies but lacks proof of existence fails the next check (not verified)
    # with the same unresolved (I7); this one names the gap (proof_of_existence). A vector covers it.
    '_check(isinstance(appr, dict) and ctx["v03"] and ctx["vsig_raw"](appr) and not vsig(appr), "unresolved", "I7",',
    # v0.3.30 (spec 5.12.10): a restoring hop within the clocks' bound of the revocation, not shown to predate it, fails the
    # next check (dated before the revocation, no proof of existence) with the same unresolved (I6). Kept for the gap it
    # names (ordering, not proof_of_existence), on which the JavaScript verifier agrees. A vector covers it.
    '_check(ms(gt) + ms(nr) >= ms(r_t), "unresolved", "I6", f"{g[\'id\']}, which restores authority for operation',   # v0.3.50: exact ms
    # spec 5.12.2 (v0.3.20): `before` only chooses the words "before" or "after" in the reason of the deferred default-bound
    # ordering hold. Outcome, invariant, gaps and order members are the same either way (paper/eval/mutant-witnesses.json).
    'before = T < B',   # v0.3.50: before = t < r_t + w, compared in exact milliseconds
    # v0.3.40: the claim-set presence check and the call-statement observer check. With either deleted, the same malformed
    # input raises a few lines later and evaluate() returns the same unresolved (I7); only the gap moves to the invocation,
    # and this tool compares outcomes, not gaps. Vectors cover both (claims that aren't an object; observed_by not a string).
    '_check(bad is not None, "unresolved", "I7", f"{n[\'id\']}: {bad}", need="well_formed_evidence", ref=n[\'id\'])',
    '_check(not isinstance(c.get("observed_by"), str), "unresolved", "I7", "call statement names no observer"',
}


if __name__ == "__main__":
    sys.exit(main())
