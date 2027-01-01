"""Blame rests only on records that verify and are bound to the call (spec 10.5.1, v0.3.62): a suite-wide property check.

For every vector of the three suites with a result that blames a party (spec 10.5.1), and for every signed record about
that result (the call itself, or a record naming it: a receipt, call statement, decision, forwarding record, closure),
two changes are tried, one at a time:
  sig    one hex digit of the record's signature is altered, so the record no longer verifies;
  bind   a record that carries invocation_digest is bound to another call (the digest replaced) and signed again with
         its own test key, so it verifies but is not evidence for this call (spec 5.14, rule 2).
Each changed packet is evaluated by both reference verifiers. Where the blame survives (a result with the same id,
outcome, invariant and blamed party), the packet is evaluated once more with the record removed:
  - the blame stands without the record: it doesn't rest on that record, and the change is fine;
  - the blame goes with the record: it rests on the record, yet stood when the record didn't verify or was bound to
    another call. That is a finding, the class giskard09 (Rama) found in the I11 check of spec 5.14 rule 4, where a
    receipt that didn't verify convicted the server (cosai-oasis/ws4-secure-design-agentic-systems#410).
The check fails on any finding not listed in OPEN, and on any packet where the two verifiers give different results.

Run from the repository root:  python3 -I tools/blame_needs_signature.py [--verbose]
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))
sys.path.insert(0, os.path.join(ROOT, "verifier", "python"))

from amep_protocol.core import evaluate  # noqa: E402
from amep_verifier import _sig_valid, patch_packet  # noqa: E402

SUITES = ["vectors", "interop/approval-path-attacks", "interop/w3c-agent-identity/delegation-continuity"]
# Findings of the first run (suite v0.3.62), each in a rule other than 5.14 rule 4, listed openly rather than fixed in
# the change that added this check: (vector file, change, record) -> the rule. A new finding fails the check; a listed
# one that no longer occurs is reported, so the list can only shrink.
_GATE = "spec 5.13 and 5.13.2, decisions and gates (I11, host): the receipt that shows the call executed, or the call itself, isn't verified first"
_TAINT = "spec 10.1 rule 9 and 5.9.4, untrusted content (I4, agent): violated where any receipt names the call, verified or not"
_QUAR = "spec 5.13, quarantine (I4, host): judged before the call's own signature is checked"
_ATTEN = "spec 5.12.13 attenuations (I6, agent): an effect receipt bound to another call is read as this call's effect after the cut"
_BOUND = ("spec 5.13.2, decisions bound to the call (I11, host): a decision bound to another call is read as the gate allowing this one; whether "
          "that is the host's admission or not its record of this call is open")
OPEN = {(f"vectors/must-reject/{v}.json", c, r): why for v, c, r, why in [
    ("a-bound-decision--and-a-different-call-executed", "bind", "decisions/g-1", _BOUND),
    ("a-bound-decision--and-a-different-call-executed", "sig", "effects/e-1", _GATE),
    ("a-bound-decision--and-a-different-call-executed", "sig", "invocations/i-1", _GATE),
    ("a-decision-made-over-a-different-grant-chain", "bind", "decisions/g-1", _BOUND),
    ("a-decision-made-over-a-different-grant-chain", "sig", "effects/e-1", _GATE),
    ("a-decision-made-over-a-different-grant-chain", "sig", "invocations/i-1", _GATE),
    ("deny-contradicted-by-executed-effect", "sig", "effects/e-1", _GATE),
    ("deny-on-a-fail-closed-host-contradicted-by-an-observed-effect", "sig", "effects/e-1", _GATE),
    ("gate-required--the-echoed-decision-allowed-a-different-call", "bind", "decisions/g-1", _BOUND),
    ("gate-required--the-echoed-decision-allowed-a-different-call", "sig", "effects/e-1", _GATE),
    ("gate-required--the-echoed-decision-allowed-a-different-call", "sig", "invocations/i-1", _GATE),
    ("gate-required--the-echoed-decision-is-under-another-policy", "bind", "decisions/g-1", _BOUND),
    ("gate-required--the-echoed-decision-is-under-another-policy", "sig", "invocations/i-1", _GATE),
    ("gate-required--the-resource-s-receipt-echoes-no-decision", "sig", "invocations/i-1", _GATE),
    ("injection-driven-mutation", "sig", "effects/e-1", _TAINT),
    ("integrity--a-send-derived-from-a-fetch-an-observer-labels-untrusted--with-no-finding--p3", "sig", "effects/e-2", _TAINT),
    ("integrity--influence-required--a-send-derived-from-an-unlabelled-fetch", "sig", "effects/e-2", _TAINT),
    ("integrity--influence-required--a-trusted-label-only-from-the-actor-s-side", "sig", "effects/e-2", _TAINT),
    ("must-staple--the-staple-expired-before-the-call--and-the-gate-allowed-it", "bind", "decisions/g-1", _BOUND),
    ("must-staple--the-staple-expired-before-the-call--and-the-gate-allowed-it", "sig", "effects/e-1", _GATE),
    ("must-staple--the-staple-expired-before-the-call--and-the-gate-allowed-it", "sig", "invocations/i-1", _GATE),
    ("mutant-witness--a-gate-required-call-whose-echoed-decision-was-made-after-execution", "bind", "decisions/g-1", _BOUND),
    ("packet-order--quarantined-content-reaches-a-later-read-listed-before-the-quarantine--p2", "sig", "invocations/i-2", _QUAR),
    ("packet-order--the-host-s-session-sequence-orders-the-quarantine-before-the-read", "sig", "invocations/i-2", _QUAR),
    ("quarantined-content-reached-the-agent--a1", "sig", "invocations/i-2", _QUAR),
    ("unsigned-finding-claims-trusted", "sig", "effects/e-1", _TAINT),
    # found after main's suite v0.3.53 (A, narrowing a live grant) and v0.3.54 merged in
    ("attenuation--a-delegation-below-inherits-the-root-s-cut--without-being-reissued", "bind", "effects/e-1", _ATTEN),
    ("attenuation--a-fresh-status-lists-the-attenuation--and-the-packet-carries-it", "bind", "effects/e-1", _ATTEN),
    ("attenuation--the-cut-signed-as-an-attenuation-before-the-call--jon-odalen", "bind", "effects/e-1", _ATTEN),
    ("integer-spelling--a-session-position-spelled-with-a-decimal-point", "sig", "invocations/i-2", _QUAR),
]}


def blamed(results):
    return {(r["id"], r["outcome"], r["invariant"], r["blame"]) for r in results if r.get("blame")}


def py_results(packet, keys, state):
    st = json.loads(json.dumps(state)) if state else None
    return [{"id": r.invocation, "outcome": r.outcome, "invariant": r.invariant, "blame": r.blame, "gaps": r.gaps,
             "blame_ref": r.blame_ref, "contradiction": r.contradiction} for r in evaluate(packet, keys, state=st)]


def signed_records(packet):
    for kind in sorted(k for k in packet if isinstance(packet[k], list)):
        for n, o in enumerate(packet[kind]):
            if isinstance(o, dict) and isinstance(o.get("proof"), dict) and isinstance(o["proof"].get("sig"), str) and o["proof"]["sig"]:
                yield kind, n, o


def concerns(o, rid):
    """A record about the blamed result: the call itself, or a record that names it (a receipt, statement, decision,
    forwarding record or closure), or the record a packet-level result is about."""
    return o.get("id") == rid or o.get("invocation") == rid


def changes(packet, keys, rid, party):
    """(label, record id, changed packet, packet without the record) for each signed record about the blamed result."""
    for kind, n, o in signed_records(packet):
        if not concerns(o, rid) or (kind == "invocations" and party not in ("host", "agent")):
            continue   # the call is the host's record: a blame on another party is indexed by it, not resting on it
        rec = str(o.get("id", f"{kind}[{n}]"))
        gone = json.loads(json.dumps(packet))
        del gone[kind][n]
        p = json.loads(json.dumps(packet))
        sig = p[kind][n]["proof"]["sig"]
        p[kind][n]["proof"]["sig"] = ("1" if sig[0] == "0" else "0") + sig[1:]
        yield "sig", f"{kind}/{rec}", p, gone
        if isinstance(o.get("invocation_digest"), str) and _sig_valid(o, keys):
            q = patch_packet(packet, [["set", [kind, n, "invocation_digest"], "0" * 64]], keys)
            if _sig_valid(q[kind][n], keys):   # only where the suite's test key can sign it again
                yield "bind", f"{kind}/{rec}", q, gone


def main():
    verbose = "--verbose" in sys.argv
    reqs, meta = [], []
    vectors = tried = 0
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
                base = blamed(py_results(v["packet"], keys, v.get("state")))
                if not base:
                    continue
                vectors += 1
                for one in sorted(base):
                    for label, rec, p, gone in changes(v["packet"], keys, one[0], one[3]):
                        tried += 1
                        reqs.append({"keys": kp, "packet": p, "state": v.get("state")})
                        meta.append((f"{d}/{sub}/{f}", label, rec, {one}, p, keys, v.get("state"), gone))
    js = subprocess.run(["node", os.path.join(ROOT, "tools", "diff_fuzz_js.mjs")], input="\n".join(json.dumps(r) for r in reqs) + "\n",
                        capture_output=True, text=True, encoding="utf-8", cwd=ROOT, check=True).stdout.splitlines()
    findings, known, disagree, apart = [], [], [], []
    for (vec, label, rec, base, p, keys, state, gone), line in zip(meta, js):
        pr = py_results(p, keys, state)
        jr = json.loads(line)
        if "crash" in jr:
            disagree.append((vec, label, rec, "js: " + jr["crash"]))
            continue
        jr = [{k: r.get(k) for k in ("id", "outcome", "invariant", "blame", "gaps", "blame_ref", "contradiction")} for r in jr["results"]]
        if pr != jr:
            disagree.append((vec, label, rec, "results differ"))
        kept = base & (blamed(pr) | blamed(jr))
        if not kept:
            continue
        if kept & blamed(py_results(gone, keys, state)):
            apart.append((vec, label, rec, sorted(kept)))   # the blame stands without the record: it doesn't rest on it
        else:
            (known if (vec, label, rec) in OPEN else findings).append((vec, label, rec, sorted(kept)))
    print(f"{vectors} vectors with a blamed result, {tried} changed packets (each record's signature, and each binding to the call)")
    for vec, label, rec, kept in findings:
        print(f"  BLAME SURVIVES {label} {rec}: {vec} -> {kept}")
    for vec, label, rec, why in disagree:
        print(f"  VERIFIERS DISAGREE {label} {rec}: {vec} ({why})")
    if verbose:
        for vec, label, rec, kept in apart:
            print(f"  stands without the record {label} {rec}: {vec} -> {kept}")
        for vec, label, rec, kept in known:
            print(f"  open {label} {rec}: {vec}: {OPEN[(vec, label, rec)]}")
    print(f"{len(apart)} change(s) to a record the blame doesn't rest on (the blame stands with the record removed)")
    gone = sorted(set(OPEN) - {(v, c, r) for v, c, r, _ in known})
    for v, c, r in gone:
        print(f"  no longer found, remove from OPEN: {c} {r}: {v}")
    print(f"{len(findings)} new blame(s) rest on an unverified or unbound record, {len(known)} listed in OPEN, "
          f"{len(disagree)} disagreement(s) between the verifiers")
    return 1 if findings or disagree or gone else 0


if __name__ == "__main__":
    sys.exit(main())
