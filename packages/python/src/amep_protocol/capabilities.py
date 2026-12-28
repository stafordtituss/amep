"""Verifier capabilities (spec 16.1, 15.1 and 19.12, v0.3.61): the registry, what each vector needs, and conformance levels.

A capability is a named, versioned set of evaluation rules (`name/major`). A packet names the ones its reading needs in
`requires` (spec 16.1), and a verifier that doesn't implement one of them gives no verdict. The core suite tags every vector
with the capabilities it needs (vectors/capabilities.json), so an implementation can show which rules it implements instead
of one pass rate over the whole suite (spec 15.1). From Sokos Lee's X06 (#238, #279) and Brennan Zambo's rerun of his
independent verifier against suite v0.3.42 (#18).

How a vector's tags are computed (spec 15.1):
  - `core/1` is suite v0.3.12 as it was: a vector still in the suite with the same packet, state and expected result as in
    suite v0.3.12 (release 0.3.5, tools/capabilities/baseline-suite-v0.3.12.json) needs only `core/1`.
  - Any other vector needs every registered capability one of its members engages (`members` below: a record kind and a
    member path, a member of a key the packet's records are signed with, or a member of the verifier state it starts from).
  - A later vector that engages none of them needs `core/2`: the rules of the current suite that no named capability covers.
The registry only grows. A rule that changes the expected result of a vector tagged with a capability gets a new major
version of that capability (spec 15.3).
"""
from __future__ import annotations

import fnmatch
import json
import os
import re

from .core import CAPABILITIES, canon, parse_strict

SUITE = "v0.3.61"

# name -> (suite that introduced it, spec section, what it covers, member patterns that engage it)
REGISTRY = {
    "core/1": ("v0.3.12", "15.1", "The rules of suite v0.3.12 (release 0.3.5): every vector of that suite still in the suite unchanged.", ()),
    "core/2": ("v0.3.61", "15.1", "The rules of the current suite that no named capability covers: corrections since v0.3.12 to rules every packet is under (default clock bounds, canonical order, exact clocks, integral numbers, one id one signer, recorded refusals, the class floors of the registry), and later vectors for older rules.", ()),
    "controllers/1": ("v0.3.13", "5.5, 8.2, 12.5", "Key controllers: who may delegate and act, the payee's own figure, a root mandate's principal, an approver's standing.",
                      ("keyset.controller", "mandates:*.subject_agent", "delegations:*.delegate")),
    "actor_proof/1": ("v0.3.13", "5.8.4", "The acting agent's own signature over its invocation.", ("invocations:*.actor_proof*",)),
    "resolved_names/1": ("v0.3.17", "5.9.3", "A receipt's resolved resource and the name the call used.", ("effects:*.requested", "call_statements:*.requested")),
    "root_standing/1": ("v0.3.18", "5.12.4", "The root grantor's standing, and standing statuses.",
                        ("mandates:mandate.standing*", "statuses:*.standing", "statuses:*.ended_at")),
    "approval_spend/1": ("v0.3.21", "5.10, 5.14", "When an approval is spent, dispatch and an unknown outcome.",
                         ("approvals:*.spent_at", "call_statements:*.dispatched", "call_statements:*.disposition=outcome_unknown")),
    "proof_of_existence/1": ("v0.3.22", "12.4.1", "Issuance times, citations of a parent or a grant, and proof that a record existed before its key's interval ended.",
                             ("mandates:*.issued_at", "delegations:*.issued_at", "delegations:*.parent_digest", "invocations:*.authority_digest",
                              "keyset.revoked_at", "keyset.retirement*", "keyset.suspect_from")),
    "revocation_standing/1": ("v0.3.23", "5.12.5, 12.5.2", "Standing to revoke or to vouch, bodies with thresholds, standing the key set requires.",
                              ("revocations:*.signer", "revocations:*.proofs*", "statuses:*.signer", "statuses:*.proofs*", "keyset.standing*",
                               "keyset.lifecycle*", "*.revocation.by")),
    "revocation_log/1": ("v0.3.24", "5.12.6, 5.12.7", "Status lookups and staples, revocation logs, checkpoints and inclusions.",
                         ("checkpoints:*", "inclusions:*", "keyset.log*", "*.revocation.log*", "*.pre_checkpoint", "*.post_checkpoint",
                          "statuses:*.lookup*", "statuses:*.retry_after", "statuses:*.exp", "*.revocation.staple*", "*.revocation.max_lag")),
    "bound_decisions/1": ("v0.3.24", "5.13.2", "Decisions bound to the call, and gates.",
                          ("decisions:*.invocation_digest", "decisions:*.chain_digest", "decisions:*.policy_digest", "decisions:*.staple*",
                           "mandates:*.gate*", "delegations:*.gate*", "effects:*.decision_ref", "call_statements:*.decision_ref")),
    "attested_independence/1": ("v0.3.24", "12.5.3", "Attested independence of an observer.", ("keyset.attested*",)),
    "time_evidence/1": ("v0.3.25", "5.12.8", "Timestamps, beacons and freshness.", ("timestamps:*", "beacons:*", "*.fresh", "keyset.accuracy")),
    "effect_closure/1": ("v0.3.26", "5.16", "Effect closure and a call's reach.", ("closures:*", "mandates:*.closure*", "delegations:*.closure*", "invocations:*.declared.reach*")),
    "carried_state/1": ("v0.3.26", "10.7.1", "Signed carried state.", ("states:*", "mandates:mandate.state", "mandates:mandate.state.*", "delegations:delegation.state*", "state.state_heads")),
    "closure_window/1": ("v0.3.27", "5.16.1", "Closure over a window, and witnessed carried state.",
                         ("segments:*", "closures:*.segment", "closures:*.sealed*", "*.closure.window", "*.state.log", "state.log_heads")),
    "class_floors/1": ("v0.3.28", "5.1.3.1", "Class floors a grant states.", ("mandates:*.floors*", "delegations:*.floors*")),
    "call_order/1": ("v0.3.28", "10.2.1", "A call's position in its session.", ("invocations:*.seq",)),
    "approval_lifecycle/1": ("v0.3.28", "5.10.1, 5.10.2", "Standing to approve, an approval's issuance time and withdrawing an approval.",
                             ("approvals:*.issued_at", "approvals:*.revocation*", "mandates:*.approval*", "delegations:*.approval*",
                              "invocations:*.approval_digest", "state.approvals_withdrawn", "states:*.approvals_withdrawn")),
    "integrity_lineage/1": ("v0.3.28", "5.9.4", "Integrity through lineage, and influence a grant requires reconciled.",
                            ("mandates:*.influence*", "delegations:*.influence*", "*.executed.integrity*", "*.executed.content_hash")),
    "middle_hop/1": ("v0.3.30", "5.12.9, 5.12.10", "Revoking a middle hop, and re-parenting after a revocation.", ("delegations:*.revocation*",)),
    "requested_value/1": ("v0.3.31", "5.8.5", "What the call asked for against what was executed.", ("invocations:*.declared.value*",)),
    "forwarding/1": ("v0.3.32", "5.14.1", "The signed rewrite chain.", ("forwardings:*", "*.rewrite*")),
    "named_time_bounds/1": ("v0.3.33", "5.12.11, 5.12.7", "Named time bounds, witnessed checkpoint times, and what a citation shows.",
                            ("*.revocation.effective", "revocations:*.precision", "witnessings:*", "*.trust_post_view")),
    "status_source/1": ("v0.3.33", "5.12.12", "Where a status came from.", ("statuses:*.source", "*.revocation.status_source")),
    "results_received/1": ("v0.3.34", "5.14.2", "The results a call acted on.", ("invocations:*.results_received*", "call_statements:*.result_digest")),
    "payee_binding/1": ("v0.3.34", "8.3", "Who was paid.", ("*.payee_binding*", "bindings:*")),
    "retention/1": ("v0.3.34", "10.9", "How long the evidence is kept.", ("*.retention*",)),
    "running_total/1": ("v0.3.42", "5.10.3", "An approval conditioned on the running total.", ("approvals:*.max_total*", "approvals:*.shown_total*")),
    "approval_args/1": ("v0.3.48", "5.10.4", "An approval that binds the arguments.", ("approvals:*.args_digest", "*.args_unbound")),
    "approval_order/1": ("v0.3.49", "5.10.5", "An approval's order shown by someone other than its approver.",
                         ("*.claims.approval_order", "call_statements:*.approval_digest", "effects:*.approval_digest")),
    "issuance_policy/1": ("v0.3.51", "5.4.1", "An organisation's own rule for setting a grant's parameters.",
                          ("issuance_policies:*", "reviews:*", "keyset.issuance_policy*", "mandates:*.reviewed_by*")),
    "attenuation/1": ("v0.3.53", "5.12.13", "Narrowing a live grant without reissuing it: attenuations.",
                      ("attenuations:*", "statuses:*.attenuations*")),
    "requires/1": ("v0.3.61", "16.1", "Required verifier capabilities.", ("packet.requires", "*.claims.requires")),
}

# Members that first appear in a vector after suite v0.3.12 but were defined by then, and so engage nothing new.
DEFINED_BY_V0_3_12 = ("revocations:*.reason", "*.id", "*.proof.v", "*.claims.limits*", "mandates:*.issuer", "invocations:*.correlation*")

# Leaves whose value, not only their presence, engages a capability (an `=value` pattern above).
VALUE_MEMBERS = ("disposition",)

LEVELS = {
    "core-0.3.12": {"capabilities": ["core/1"],
                    "summary": "Suite v0.3.12 as it was (release 0.3.5): what an implementation of that text passes."},
    "core-0.3.61": {"capabilities": ["core/1", "core/2"],
                    "summary": "Every rule of suite v0.3.61 that no named capability covers."},
    "full-0.3.61": {"capabilities": sorted(REGISTRY),
                    "summary": "Every capability of suite v0.3.61."},
}

NAME = re.compile(r"^(?:[a-z][a-z0-9_]{0,63}|x-[a-z0-9][a-z0-9_.-]{0,62}|[a-z0-9-]+(?:\.[a-z0-9-]+)+)/[1-9][0-9]{0,5}$")


def _key(k: str) -> str:
    return k if re.fullmatch(r"[a-z_][a-z0-9_]*", k) else "<k>"


def _walk(x, pre: str, out: set, depth: int = 0):
    if isinstance(x, dict):
        for k, v in x.items():
            if k.startswith("x-") or "." in k:   # an extension member (spec 16) changes no outcome, so it engages nothing
                continue
            p = f"{pre}.{_key(k) if depth <= 6 else '<k>'}"
            out.add(p)
            if k in VALUE_MEMBERS and isinstance(v, str) and re.fullmatch(r"[a-z_]{1,32}", v):
                out.add(f"{p}={v}")
            _walk(v, p, out, depth + 1)
    elif isinstance(x, list):
        for v in x:
            _walk(v, pre + "[]", out, depth + 1)


def _kids(x, acc: set):
    if isinstance(x, dict):
        if isinstance(x.get("kid"), str):
            acc.add(x["kid"])
        for v in x.values():
            _kids(v, acc)
    elif isinstance(x, list):
        for v in x:
            _kids(v, acc)


def member_paths(packet, keys: dict | None = None, state=None) -> set:
    """The member paths a packet engages: `<list>:<kind>.<path>` for a record, `packet.<member>` for a packet member that is
    not a record list, `keyset.<path>` for a member of a key the packet's records name, and `state.<member>` for verifier state."""
    out: set = set()
    if isinstance(packet, dict):
        for k, val in packet.items():
            if isinstance(val, list) and k != "requires":
                for r in val:
                    if isinstance(r, dict):
                        kind = r["kind"] if isinstance(r.get("kind"), str) and re.fullmatch(r"[a-z_]+", r["kind"]) else _key(k)
                        _walk(r, f"{_key(k)}:{kind}", out)
            else:
                out.add(f"packet.{_key(k)}")
        ks: set = set()
        _kids(packet, ks)
        for kid in sorted(ks):
            if isinstance(keys, dict) and isinstance(keys.get(kid), dict):
                _walk(keys[kid], "keyset", out)
    if isinstance(state, dict):
        out |= {f"state.{_key(k)}" for k in state}
    return out


def _matches(path: str, pattern: str) -> bool:
    return fnmatch.fnmatchcase(path, pattern)


def engaged(packet, keys: dict | None = None, state=None) -> list:
    """The registered capabilities (beyond the core) whose members the packet carries, sorted. A relying party can compare
    them with the capabilities a verdict record names (spec 10.8): a verdict from a verifier without one of them was made
    without that capability's rules."""
    paths = member_paths(packet, keys, state)
    return sorted(n for n, (_, _, _, pats) in REGISTRY.items() if any(_matches(p, q) for p in paths for q in pats))


def uncovered(packet, keys: dict | None, state, baseline_paths) -> list:
    """Member paths that were not in suite v0.3.12, match no capability, and aren't listed as defined by v0.3.12."""
    pats = [q for (_, _, _, ps) in REGISTRY.values() for q in ps] + list(DEFINED_BY_V0_3_12)
    return sorted(p for p in member_paths(packet, keys, state) - set(baseline_paths)
                  if not p.startswith("packet.") and not any(_matches(p, q) for q in pats))


def packet_of(doc: dict):
    if "packet" in doc:
        return doc["packet"]
    try:
        return parse_strict(doc.get("packet_text", ""))
    except Exception:   # noqa: BLE001  a packet that doesn't parse carries no members
        return None


def fingerprint(doc: dict) -> dict:
    """What must be unchanged since suite v0.3.12 for a vector to stay `core/1`."""
    import hashlib
    body = doc["packet_text"].encode("utf-8") if "packet_text" in doc else canon(doc["packet"], strict=False)
    st = canon(doc["state"], strict=False) if doc.get("state") is not None else b""
    return {"packet_sha256": hashlib.sha256(body).hexdigest(), "state_sha256": hashlib.sha256(st).hexdigest(),
            "outcome": doc["expect"]["outcome"], "invariant": doc["expect"]["invariant"]}


def tags(path: str, doc: dict, keys: dict, baseline: dict) -> list:
    """The capabilities a vector needs (spec 15.1). `path` is `positive/<slug>` or `must-reject/<slug>`."""
    if baseline["vectors"].get(path) == fingerprint(doc):
        return ["core/1"]
    return engaged(packet_of(doc), keys, doc.get("state")) or ["core/2"]


def build_index(docs: dict, keys: dict, baseline: dict) -> dict:
    """vectors/capabilities.json: the registry, the levels and every vector's tags. docs: {path: vector document}."""
    vec = {p: tags(p, d, keys, baseline) for p, d in sorted(docs.items())}
    count = {n: sum(n in t for t in vec.values()) for n in REGISTRY}
    return {
        "note": "Generated by verifier/python/amep_verifier.py (spec 15.1, 19.12). Each vector lists the capabilities it needs. "
                "A level is a set of capabilities; an implementation claims a level and any capabilities beyond it, "
                "and the claim holds when it passes every vector whose capabilities all fall within it.",
        "suite": SUITE,
        "capabilities": {n: {"introduced": i, "section": s, "summary": d, "members": list(m), "vectors": count[n]}
                         for n, (i, s, d, m) in REGISTRY.items()},
        "levels": LEVELS,
        "vectors": vec,
    }


def load_baseline(root: str) -> dict:
    with open(os.path.join(root, "tools", "capabilities", "baseline-suite-v0.3.12.json"), encoding="utf-8") as f:
        return json.load(f)


def parse_claim(claim: str, index: dict) -> set:
    """`core-0.3.12+approval_order/1` -> the capabilities it covers. Raises ValueError for an unknown level or name."""
    parts = [x for x in claim.split("+") if x]
    if not parts:
        raise ValueError("empty claim")
    caps: set = set()
    for x in parts:
        if x in index["levels"]:
            caps |= set(index["levels"][x]["capabilities"])
        elif x in index["capabilities"]:
            caps.add(x)
        else:
            raise ValueError(f"{x!r} is neither a level nor a capability of suite {index['suite']}")
    return caps


def report(passed: dict, index: dict, claims=()) -> dict:
    """Per-capability and per-level pass rates from {vector path: True/False}. A vector counts for each capability it needs;
    a level (or claim) counts the vectors whose capabilities all fall within it, and holds only at 100%."""
    vec = index["vectors"]
    caps = {}
    for n in index["capabilities"]:
        mine = [p for p, t in vec.items() if n in t and p in passed]
        caps[n] = {"passed": sum(passed[p] for p in mine), "vectors": len(mine)}
    def scope(cs):
        mine = [p for p, t in vec.items() if set(t) <= cs and p in passed]
        ok = sum(passed[p] for p in mine)
        # a capability no vector in scope exercises is untested: its vectors all need something outside the claim, so the
        # claim says nothing about it and doesn't hold
        untested = sorted(c for c in cs if not any(c in vec[p] for p in mine))
        return {"passed": ok, "vectors": len(mine), "holds": bool(mine) and ok == len(mine) and not untested,
                "failed": sorted(p for p in mine if not passed[p]), "untested": untested}
    levels = {n: scope(set(lv["capabilities"])) for n, lv in index["levels"].items()}
    out = {"suite": index["suite"], "capabilities": caps, "levels": levels}
    if claims:
        out["claims"] = {c: scope(parse_claim(c, index)) for c in claims}
    out["missing"] = sorted(set(vec) - set(passed))
    return out


def format_report(r: dict) -> str:
    def pct(a, b):
        return f"{100 * a / b:.1f}%" if b else "-"
    lines = [f"capabilities (suite {r['suite']}): passed / vectors that need it"]
    for n, c in r["capabilities"].items():
        lines.append(f"  {n:26} {c['passed']:4}/{c['vectors']:<4} {pct(c['passed'], c['vectors'])}")
    for title, key in (("levels", "levels"), ("claims", "claims")):
        if key in r:
            lines.append(f"{title}: passed / vectors in scope")
            for n, c in r[key].items():
                why = "" if c["holds"] or not c["untested"] else f" (no vector in scope exercises {', '.join(c['untested'])})"
                lines.append(f"  {n:26} {c['passed']:4}/{c['vectors']:<4} {pct(c['passed'], c['vectors'])}  "
                             f"{'holds' if c['holds'] else 'does not hold'}{why}")
    if r["missing"]:
        lines.append(f"no result for {len(r['missing'])} vectors of the index")
    return "\n".join(lines)


assert set(REGISTRY) == set(CAPABILITIES), "the registry and the capabilities core.py implements differ"
assert all(NAME.match(n) for n in REGISTRY)
