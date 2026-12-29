"""Evidence invariants: properties every AMEP rule must keep, checked suite-wide in both reference verifiers (spec 10.5.1).

Each property changes the packets of the three conformance suites (or, for state continuity, replays the cross-packet
sequences), evaluates every changed packet with the Python and the JavaScript reference verifier, and states what may and
may not move. A rule added later is held to them without anyone writing a vector for it: the suites' existing packets are
the corpus. docs/properties.md states them for citation. The first two together are evidence soundness.

  blame-needs-verified-records
      For each blamed result, and each signed record about its call (the call itself, or a record naming it), the record's
      signature is altered (`sig`), or the record is bound to another call and signed again (`bind`). Where the blame
      survives the change but goes when the record is removed, it rested on a record that doesn't verify or isn't bound to
      the call. From giskard09 (Rama), who found the I11 check of spec 5.14 rule 4 doing this
      (cosai-oasis/ws4-secure-design-agentic-systems#410).
  unverified-decides-nothing
      For each signed record of each packet, its signature is altered. A record that doesn't verify can make a result less
      decided, never decide it otherwise: the changed packet's result for each call must equal its result with the record
      removed, or be unresolved. A violated or preserved result that exists only because an unverified record is present
      fails. (Removal monotonicity: deleting a record that doesn't verify never turns an unresolved result into another
      decided one, and never changes a decided one.)
  no-blame-shift
      For each blamed result, each signed record of the packet that a key of another role than the blamed party's signed is
      removed. Taking away another party's evidence may leave the result less decided, or blame the same party under another
      invariant; it must not blame a third party for it.
  canonicalization-invariance
      Each packet is given as text in other encodings of the same signed canonical value (RFC 8785, spec 12.2): every
      object's members in reverse order, no whitespace, indented with CRLF line ends, and every integer spelled N.0 and Ne0
      (spec 12.1, v0.3.50, with tools/spelling_check.py's respelling). Every result must be the same.
  order-invariance
      Each packet's top-level arrays are shuffled with tools/permutation_check.py's seeded shuffles, and reversed, where the
      records have no order between them but the one spec 10.2.1 establishes from the signed evidence. Who is blamed, for
      what, must not change. (permutation_check.py, also in CI, requires the whole verdict record to be identical.)
  state-continuity
      Each cross-packet sequence (vectors/sequences) is replayed carrying state (spec 10.7). What an earlier packet
      established and a later one can't undo must still be there after every later step: an approval used, an approval
      withdrawn, an operation done, a budget's spent total. (A hold may be released, by evidence that the call didn't run.)

Every finding fails the check unless it is listed, by property, vector, change and record, in OPEN (found, not yet fixed:
the list can only shrink, so one that no longer occurs fails too) or EXEMPT (kept, with the reason). Any changed packet on
which the two verifiers disagree fails.

Run from the repository root:
  python3 -I tools/evidence_invariants.py                 all properties
  python3 -I tools/evidence_invariants.py --only NAME     one property
  python3 -I tools/evidence_invariants.py --verbose       also list the exempt and open findings
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

from importlib import util as _util

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))
sys.path.insert(0, os.path.join(ROOT, "verifier", "python"))

from amep_protocol.core import evaluate, evaluate_text  # noqa: E402
from amep_verifier import _sig_valid, patch_packet  # noqa: E402

SUITES = ["vectors", "interop/approval-path-attacks", "interop/w3c-agent-identity/delegation-continuity"]
FIELDS = ("id", "outcome", "invariant", "blame", "gaps", "blame_ref", "contradiction")
# the roles whose keys sign a blamed party's own records (spec 10.5.1 and 12.5)
PARTY_ROLES = {"server": {"observer"}, "agent": {"host"}, "host": {"host"}, "delegator": {"issuer"}, "issuer": {"issuer"},
               "forwarder": {"forwarder"}, "transport": {"host", "observer", "forwarder"}, "approver": {"approver"}}

_SWAP = ("spec 5.13.2: the decision verifies and is the host's own record. Bound to a different call body under the same id, it is "
         "the evidence of the swap the rule catches (the gate approved one call and another ran), so the blame rests on a record "
         "that verifies and is bound to what it says. Read as no decision, a-bound-decision--and-a-different-call-executed would be "
         "preserved. Kept by the maintainer's decision on interop/blame-needs-verified-records.")
EXEMPT = {("blame-needs-verified-records", f"vectors/must-reject/{v}.json", "bind", "decisions/g-1"): _SWAP for v in (
    "a-bound-decision--and-a-different-call-executed",
    "a-decision-made-over-a-different-grant-chain",
    "gate-required--the-echoed-decision-allowed-a-different-call",
    "gate-required--the-echoed-decision-is-under-another-policy",
    "must-staple--the-staple-expired-before-the-call--and-the-gate-allowed-it",
    "mutant-witness--a-gate-required-call-whose-echoed-decision-was-made-after-execution",
)}
# Found and not yet fixed: (property, vector file, change, record) -> what is open. From the first run of each property
# (suite v0.3.61), reported to the maintainer rather than fixed, since each needs a reading decided first.
_OTHER_CALL = ("a record of another call (an earlier call, its receipt or its statement) that doesn't verify still counts for this "
               "call: its lineage and taint (5.9.1, 5.9.4), the order of a quarantine (5.13), an approval's or an operation's use "
               "(5.10, 5.8.1), a hold or approval released on a dispatch or not_executed statement (5.10, 5.14 rule 8). With it "
               "removed, the call reads differently, usually unresolved on the reference")
_APPROVAL = ("an approval the call cites that doesn't verify reads violated (I2, agent), where the same approval missing reads "
             "unresolved (I7, need approval): whether a forged approval is as good as none is open")
_INTERP = ("spec 5.7's fallback, where the call's interpretation is missing or not approved, blames the agent for what an independent "
           "receipt shows, though with the interpretation the server (an effect above the declared class) or the delegator (a "
           "widened delegation) was blamed")
_APPROVAL_SCOPE = ("without the approval, the request itself is out of scope, so the departure is the agent's, not the server's "
                   "(5.8.5): likely right, to be confirmed")
_STAPLE = ("without the status, the gate allowed the call without a valid staple, blamed on the host (5.12.6), where with it the "
           "status shows the grant revoked, blamed on the agent: likely right, to be confirmed")
OPEN = {
    # found after suites v0.3.53 and v0.3.54 merged in
    ("unverified-decides-nothing", "vectors/must-reject/integer-spelling--a-session-position-spelled-with-a-decimal-point.json", "sig",
     "invocations/i-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/positive/approval-spent-at-dispatch--the-earlier-call-was-never-sent--and-the-retry-reuses-it.json", "sig", "call_statements/c-0"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/positive/approval-spent-at-execution--the-earlier-call-was-not-executed--and-the-retry-reuses-it.json", "sig", "call_statements/c-0"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/positive/derived-data-sent-to-an-allowed-recipient.json", "sig", "invocations/i-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/positive/integrity--a-send-derived-from-an-unlabelled-fetch--where-nothing-requires-a-label.json", "sig", "invocations/i-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/positive/integrity--influence-required--a-fetch-an-independent-observer-labels-trusted.json", "sig", "invocations/i-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/positive/integrity--the-influence-list-names-the-content-through-a-finding--and-the-principal-confirmed-it.json", "sig", "findings/f-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/positive/integrity--untrusted-content-in-lineage--confirmed-by-the-principal-naming-its-receipt.json", "sig", "invocations/i-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/positive/narrowing-by-revoke-and-re-issue--the-continuation-inside-the-narrower-hop.json", "sig", "call_statements/s-0"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/positive/packet-order--a-send-derived-from-an-earlier-read--listed-before-it.json", "sig", "invocations/i-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/positive/re-parenting--the-continuation-under-a-hop-a-live-parent-s-holder-issued-after-the-revocation.json", "sig", "call_statements/s-0"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/positive/re-parenting--the-continuation-under-a-hop-dated-before-the-revocation--cited-by-an-earlier-call.json", "sig", "call_statements/s-0"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/positive/re-parenting--the-continuation-under-a-hop-its-delegate-signed--from-a-path-it-held-before-the-revocation--shown-by-an-earlier-call.json", "sig", "call_statements/s-0"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/positive/results-received--the-host-received-the-result-its-server-signed.json", "sig", "invocations/i-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/must-reject/approval-reused-for-a-second-invocation.json", "sig", "effects/e-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/must-reject/approval-spent-at-dispatch--the-dispatcher-says-the-outcome-is-unknown--and-the-retry-reuses-it.json", "sig", "call_statements/c-0"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/must-reject/approval-spent-at-dispatch--the-earlier-call-was-sent--said-so--and-was-not-executed.json", "sig", "call_statements/c-0"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/must-reject/approval-spent-at-dispatch--the-earlier-call-was-sent-and-not-executed--and-the-retry-reuses-it.json", "sig", "call_statements/c-0"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/must-reject/approval-standing--a-payment-over-the-budget-approved-by-a-key-the-actor-controls--revoked-before-the-call--p4.json", "sig", "approvals/ap-1"): _APPROVAL,
    ("unverified-decides-nothing", "vectors/must-reject/approval-standing--a-payment-over-the-budget-approved-by-a-key-the-actor-controls.json", "sig", "approvals/ap-1"): _APPROVAL,
    ("unverified-decides-nothing", "vectors/must-reject/approval-standing--an-approver-key-the-grant-does-not-name--where-it-names-who-may-approve.json", "sig", "approvals/ap-1"): _APPROVAL,
    ("unverified-decides-nothing", "vectors/must-reject/call-statement-says-a-call-that-executed-was-never-dispatched.json", "sig", "call_statements/c-0"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/must-reject/correct-purpose-declared--derived-data-sent-outside-it.json", "sig", "effects/e-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/must-reject/correct-purpose-declared--derived-data-sent-outside-it.json", "sig", "invocations/i-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/must-reject/data-leaving-after-a-read--a5.json", "sig", "effects/e-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/must-reject/data-leaving-after-a-read--a5.json", "sig", "invocations/i-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/must-reject/fuzz-witness--a-receipt-whose-executed-effect-class-is-outside-the-vocabulary.json", "sig", "invocations/i-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/must-reject/integrity--a-label-in-an-unversioned-packet.json", "sig", "invocations/i-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/must-reject/integrity--a-send-derived-from-a-fetch-an-observer-labels-untrusted--with-no-finding--p3.json", "sig", "invocations/i-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/must-reject/integrity--influence-required--a-send-derived-from-an-unlabelled-fetch.json", "sig", "invocations/i-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/must-reject/integrity--influence-required--a-trusted-label-only-from-the-actor-s-side.json", "sig", "invocations/i-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/must-reject/integrity--the-influence-list-omits-untrusted-content-an-independent-observer-delivered-into-the-session.json", "sig", "invocations/i-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/must-reject/one-operation-executed-twice.json", "sig", "effects/e-0"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/must-reject/operation-approval-spent-again-by-a-retried-invocation.json", "sig", "effects/e-1-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/must-reject/operation-approval-spent-again-by-a-retried-invocation.json", "sig", "effects/e-1-2"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/must-reject/packet-order--one-approval-used-by-two-calls-at-one-second.json", "sig", "effects/e-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/must-reject/packet-order--one-approval-used-by-two-calls-the-session-sequence-orders.json", "sig", "effects/e-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/must-reject/packet-order--quarantined-content-reaches-a-later-read-listed-before-the-quarantine--p2.json", "sig", "invocations/i-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/must-reject/packet-order--the-host-s-session-sequence-orders-the-quarantine-before-the-read.json", "sig", "invocations/i-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/must-reject/quarantined-content-reached-the-agent--a1.json", "sig", "invocations/i-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "vectors/must-reject/results-received--the-host-received-a-result-its-server-never-sent.json", "sig", "invocations/i-1"): _OTHER_CALL,
    ("unverified-decides-nothing", "interop/approval-path-attacks/must-reject/approval-replayed-in-same-run.json", "sig", "effects/e-1"): _OTHER_CALL,
    ("no-blame-shift", "vectors/must-reject/command-effect-above-its-declared-class.json", "remove", "interpretations/a-1"): _INTERP,
    ("no-blame-shift", "vectors/must-reject/command-write-outside-its-declared-scope.json", "remove", "interpretations/a-1"): _INTERP,
    ("no-blame-shift", "vectors/must-reject/delegation-widens-its-parent-s-audiences.json", "remove", "interpretations/a-1"): _INTERP,
    ("no-blame-shift", "vectors/must-reject/grants--delegation-wider-than-every-mandate-grant.json", "remove", "interpretations/a-1"): _INTERP,
    ("no-blame-shift", "vectors/must-reject/must-staple--the-staple-shows-the-grant-revoked-before-the-call.json", "remove", "statuses/[0]"): _STAPLE,
    ("no-blame-shift", "vectors/must-reject/receipt-states-another-purpose-than-the-call-declared.json", "remove", "interpretations/a-1"): _INTERP,
    ("no-blame-shift", "vectors/must-reject/requested-vs-executed--asked-eur-600-under-an-approval-capped-at-eur-650--the-bank-paid-eur-700--blamed-on-the-server.json", "remove", "approvals/ap-1"): _APPROVAL_SCOPE,
    ("no-blame-shift", "vectors/must-reject/requested-vs-executed--asked-eur-600-under-an-approval-of-that-payment--the-bank-paid-eur-700--blamed-on-the-server.json", "remove", "approvals/ap-1"): _APPROVAL_SCOPE,
    ("no-blame-shift", "interop/w3c-agent-identity/delegation-continuity/must-reject/aria-hand-off-widens-scope.json", "remove", "interpretations/a-1"): _INTERP,

}


def results(packet, keys, state):
    st = json.loads(json.dumps(state)) if state else None
    res = evaluate_text(packet["__text__"], keys, state=st) if isinstance(packet, dict) and "__text__" in packet else evaluate(packet, keys, state=st)
    return [{"id": r.invocation, "outcome": r.outcome, "invariant": r.invariant, "blame": r.blame, "gaps": r.gaps,
             "blame_ref": r.blame_ref, "contradiction": r.contradiction} for r in res]


def request(kp, p, state):
    return {"keys": kp, **({"packet_text": p["__text__"]} if "__text__" in p else {"packet": p}), "state": state}


def blamed(rs):
    return {(r["id"], r["outcome"], r["invariant"], r["blame"]) for r in rs if r.get("blame")}


def by_id(rs):
    return {r["id"]: (r["outcome"], r["invariant"], r["blame"]) for r in rs}


def signed(packet):
    for kind in sorted(k for k in packet if isinstance(packet[k], list)):
        for n, o in enumerate(packet[kind]):
            if isinstance(o, dict) and isinstance(o.get("proof"), dict) and isinstance(o["proof"].get("sig"), str) and o["proof"]["sig"]:
                yield kind, n, o


def label(kind, n, o):
    return f"{kind}/{o.get('id', f'[{n}]')}"


def altered(packet, kind, n):
    p = json.loads(json.dumps(packet))
    sig = p[kind][n]["proof"]["sig"]
    p[kind][n]["proof"]["sig"] = ("1" if sig[0] == "0" else "0") + sig[1:]
    return p


def removed(packet, kind, n):
    p = json.loads(json.dumps(packet))
    del p[kind][n]
    return p


def roles(o, keys):
    k = keys.get((o.get("proof") or {}).get("kid"))
    return set(k.get("roles") or []) if isinstance(k, dict) else set()


def about(o, rid):
    return o.get("id") == rid or o.get("invocation") == rid


# Each property yields (change, record, packets to evaluate, judge). judge(evaluated) -> None, or what failed. `evaluated`
# maps each packet's key to the two verifiers' results.
def blame_needs_verified_records(v, keys, base):
    for one in sorted(blamed(base)):
        rid, party = one[0], one[3]
        for kind, n, o in signed(v["packet"]):
            if not about(o, rid) or (kind == "invocations" and party not in ("host", "agent")):
                continue   # the call is the host's record: a blame on another party is indexed by it, not resting on it
            gone = removed(v["packet"], kind, n)
            tries = [("sig", altered(v["packet"], kind, n))]
            if isinstance(o.get("invocation_digest"), str) and _sig_valid(o, keys):
                q = patch_packet(v["packet"], [["set", [kind, n, "invocation_digest"], "0" * 64]], keys)
                if _sig_valid(q[kind][n], keys):   # only where the suite's test key can sign it again
                    tries.append(("bind", q))
            for change, p in tries:
                def judge(ev, one=one):
                    if one in blamed(ev["changed"]) and one not in blamed(ev["removed"]):
                        return f"{one} stands on it, and goes with it removed"
                yield change, label(kind, n, o), {"changed": p, "removed": gone}, judge


def unverified_decides_nothing(v, keys, base):
    for kind, n, o in signed(v["packet"]):
        def judge(ev):
            a, b = by_id(ev["changed"]), by_id(ev["removed"])
            # a result with no counterpart once the record is gone (its call, or the record it is about) can't be compared
            bad = [(i, a[i], b[i]) for i in sorted(a) if i in b and a[i][0] != "unresolved" and a[i] != b[i]]
            if bad:
                i, x, y = bad[0]
                return f"{i}: {x} with it unverified, {y} without it"
        yield "sig", label(kind, n, o), {"changed": altered(v["packet"], kind, n), "removed": removed(v["packet"], kind, n)}, judge


def no_blame_shift(v, keys, base):
    for one in sorted(blamed(base)):
        rid, party = one[0], one[3]
        own = PARTY_ROLES.get(party, set())
        for kind, n, o in signed(v["packet"]):
            if roles(o, keys) & own or not roles(o, keys):
                continue   # any record the blamed party's keys didn't sign, about this call or not
            def judge(ev, rid=rid, party=party):
                moved = [r for r in ev["removed"] if r["id"] == rid and r["blame"] not in (None, party)]
                if moved:
                    r = moved[0]
                    return f"blame on {party} moves to {r['blame']} ({r['outcome']} {r['invariant']}) with it removed"
            yield "remove", label(kind, n, o), {"removed": removed(v["packet"], kind, n)}, judge


def _reversed_members(x):
    if isinstance(x, dict):
        return {k: _reversed_members(x[k]) for k in reversed(list(x))}
    if isinstance(x, list):
        return [_reversed_members(y) for y in x]
    return x


_SPELLING: list = []


def _spelling():
    if not _SPELLING:
        spec = _util.spec_from_file_location("spelling_check", os.path.join(ROOT, "tools", "spelling_check.py"))
        mod = _util.module_from_spec(spec)
        sys.path.insert(0, os.path.join(ROOT, "tools"))
        spec.loader.exec_module(mod)
        _SPELLING.append(mod)
    return _SPELLING[0]


def canonicalization_invariance(v, keys, base):
    texts = {"reversed-members": json.dumps(_reversed_members(v["packet"]), ensure_ascii=False),
             "compact": json.dumps(v["packet"], separators=(",", ":"), ensure_ascii=False),
             "indented-crlf": json.dumps(v["packet"], indent=3, ensure_ascii=True).replace("\n", "\r\n")}
    compact = texts["compact"]
    for form in ("N.0", "Ne0"):
        texts[f"integers-{form}"] = _spelling().respell(compact, form)
    for name, text in texts.items():
        def judge(ev):
            if by_id(ev["changed"]) != by_id(base):
                return f"{by_id(base)} as stored, {by_id(ev['changed'])} re-encoded"
        yield "encode", name, {"changed": {"__text__": text}}, judge


def order_invariance(v, keys, base):
    spec = _util.spec_from_file_location("permutation_check", os.path.join(ROOT, "tools", "permutation_check.py"))
    perm = _util.module_from_spec(spec)
    spec.loader.exec_module(perm)
    for k, p in enumerate(perm.shuffles(v["packet"], v.get("name", "?"), 4)):
        def judge(ev):
            if blamed(ev["changed"]) != blamed(base):
                return f"blamed {sorted(blamed(base))} as stored, {sorted(blamed(ev['changed']))} shuffled"
        yield "shuffle", f"#{k}", {"changed": p}, judge


PROPERTIES = {"blame-needs-verified-records": blame_needs_verified_records,
              "unverified-decides-nothing": unverified_decides_nothing,
              "no-blame-shift": no_blame_shift,
              "canonicalization-invariance": canonicalization_invariance,
              "order-invariance": order_invariance}
LASTING = ("approvals_used", "approvals_withdrawn", "operations_done", "spent")   # what a later packet can't undo (spec 10.7)


def state_continuity():
    """Replays each sequence in both verifiers, carrying state, and checks that what a step established and nothing may
    undo is still there after every later step. Returns (steps checked, findings, disagreements)."""
    path = os.path.join(ROOT, "vectors", "sequences", "operation-state.json")
    doc = json.load(open(path, encoding="utf-8"))
    keys = doc["keys"]
    js = json.loads(subprocess.run(["node", os.path.join(ROOT, "tools", "sequence_states.mjs"), path], capture_output=True, text=True,
                                   encoding="utf-8", cwd=ROOT, check=True).stdout)
    n, findings, disagree = 0, [], []
    for q, jq in zip(doc["sequences"], js):
        state, seen = {}, {k: {} for k in LASTING}
        for k, step in enumerate(q["steps"]):
            evaluate(step["packet"], keys, state=state)
            now = {x: {a: json.dumps(b, sort_keys=True) for a, b in state.get(x, {}).items()} for x in LASTING}
            if json.dumps(now, sort_keys=True) != json.dumps(jq[k], sort_keys=True):
                disagree.append(("state-continuity", q["name"], f"step {k + 1}", "-", "states differ"))
            n += 1
            for x in LASTING:
                # spent is a running total that grows, so only its presence is compared; the rest keep their value
                lost = [a for a in seen[x] if a not in now[x] or (x != "spent" and now[x][a] != seen[x][a])]
                if lost:
                    findings.append((("state-continuity", q["name"], f"step {k + 1}", x), f"{x} {lost[0]} established earlier is gone"))
                seen[x].update(now[x])
    return n, findings, disagree


def main():
    only = sys.argv[sys.argv.index("--only") + 1] if "--only" in sys.argv else None
    verbose = "--verbose" in sys.argv
    props = {k: f for k, f in PROPERTIES.items() if only in (None, k)}
    if not props and only != "state-continuity":
        sys.exit(f"unknown property {only}; one of {', '.join([*PROPERTIES, 'state-continuity'])}")
    jobs, reqs = [], []   # jobs: (property, vector, change, record, {name: request index}, judge, keys, state)
    for d in SUITES:
        kp = os.path.join(ROOT, d, "keys.json")
        keys = json.load(open(kp, encoding="utf-8"))
        for sub in ("positive", "must-reject", "from-the-model"):
            path = os.path.join(ROOT, d, sub)
            if not os.path.isdir(path):
                continue
            for f in sorted(x for x in os.listdir(path) if x.endswith(".json")):
                v = json.load(open(os.path.join(path, f), encoding="utf-8"))
                if "packet" not in v:
                    continue   # packets given as text test the parser
                base = results(v["packet"], keys, v.get("state"))
                for name, prop in props.items():
                    for change, rec, packets, judge in prop(v, keys, base):
                        idx = {}
                        for k, p in packets.items():
                            idx[k] = len(reqs)
                            reqs.append(request(kp, p, v.get("state")))
                        jobs.append((name, f"{d}/{sub}/{f}", change, rec, idx, judge, keys, v.get("state")))
    js = subprocess.run(["node", os.path.join(ROOT, "tools", "diff_fuzz_js.mjs")], input="\n".join(json.dumps(r) for r in reqs) + "\n",
                        capture_output=True, text=True, encoding="utf-8", cwd=ROOT, check=True).stdout.splitlines()
    py_cache: dict = {}
    findings, exempt, known, disagree = [], [], [], []
    counts = {k: 0 for k in props}
    for name, vec, change, rec, idx, judge, keys, state in jobs:
        counts[name] += 1
        verdicts = {"python": {}, "js": {}}
        for k, i in idx.items():
            if i not in py_cache:
                py_cache[i] = results(reqs[i]["packet"] if "packet" in reqs[i] else {"__text__": reqs[i]["packet_text"]}, keys, state)
            jr = json.loads(js[i])
            if "crash" in jr:
                disagree.append((name, vec, change, rec, "js: " + jr["crash"]))
                continue
            jr = [{m: r.get(m) for m in FIELDS} for r in jr["results"]]
            if jr != py_cache[i]:
                disagree.append((name, vec, change, rec, f"results differ ({k})"))
            verdicts["python"][k], verdicts["js"][k] = py_cache[i], jr
        why = next((w for w in (judge(verdicts[x]) for x in ("python", "js") if len(verdicts[x]) == len(idx)) if w), None)
        if why:
            key = (name, vec, change, rec)
            (exempt if key in EXEMPT else known if key in OPEN else findings).append((key, why))
    if only in (None, "state-continuity"):
        n_steps, sfind, sdis = state_continuity()
        props["state-continuity"] = None
        counts["state-continuity"] = n_steps
        for key, why in sfind:
            (exempt if key in EXEMPT else known if key in OPEN else findings).append((key, why))
        disagree += sdis
    seen = {k for k, _ in known}
    gone = sorted(k for k in OPEN if k[0] in props and k not in seen)
    disagree = sorted(set(disagree))
    for name in props:
        f = [x for x in findings if x[0][0] == name]
        print(f"{name}: {counts[name]} {'replayed steps' if name == 'state-continuity' else 'changed packets'}; {len(f)} new finding(s), "
              f"{sum(1 for k, _ in known if k[0] == name)} open, {sum(1 for k, _ in exempt if k[0] == name)} exempt")
        for (p, vec, change, rec), why in f:
            print(f"  FINDING {change} {rec}: {vec}: {why}")
    for k in gone:
        print(f"  no longer found, remove from OPEN: {k}")
    for name, vec, change, rec, why in disagree:
        print(f"  VERIFIERS DISAGREE [{name}] {change} {rec}: {vec} ({why})")
    if verbose:
        for (p, vec, change, rec), why in exempt:
            print(f"  exempt [{p}] {change} {rec}: {vec}: {EXEMPT[(p, vec, change, rec)]}")
        for (p, vec, change, rec), why in known:
            print(f"  open [{p}] {change} {rec}: {vec}: {OPEN[(p, vec, change, rec)]} ({why})")
    print(f"{len(findings)} new finding(s), {len(known)} open, {len(exempt)} exempt, {len(disagree)} disagreement(s) between the verifiers")
    return 1 if findings or gone or disagree else 0


if __name__ == "__main__":
    sys.exit(main())
