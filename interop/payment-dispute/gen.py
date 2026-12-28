"""Agent-initiated card payments, packaged as dispute evidence.

Each case is one payment (or one payment and its retry) that a consumer's AI agent made under a signed mandate. For
each, this writes a self-contained dispute package that a card issuer, a merchant or a reviewer can check without
trusting the agent or its operator:

  cases/<case>/packet.json        the evidence: the consumer's mandate, any approval, the agent's request, and the
                                  receipt from the bank that executed the payment (where there is one)
  cases/<case>/verdict.dsse.json  the verdict: an in-toto statement (spec 10.8) naming the exact packet and key set,
                                  signed in a DSSE envelope by the reviewing verifier's key
  cases/<case>/SUMMARY.md         a one-page reading of the verdict, for the person handling the dispute
  keys.json                       the key set (deterministic TEST keys; never use them for anything else)

Both reference verifiers judge every packet: Python here, JavaScript through run.mjs. The script checks that they
agree with each other and with expected.json, which was committed before this file existed.

  python3 -I interop/payment-dispute/gen.py           write everything and check
  python3 -I interop/payment-dispute/gen.py --check   rebuild in memory and compare with the files on disk
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "verifier", "python"))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))

from amep_verifier import Signer  # noqa: E402
from amep_protocol.core import approval_digest, canon, digest, evaluate, verdict  # noqa: E402
from amep_protocol.verdicts import sign_envelope, statement  # noqa: E402

ALICE = Signer("alice-phone", ["issuer", "approver"])          # the consumer: signs the mandate and approvals on her phone
HOST = Signer("assistant-host", ["host"])                      # the AI agent's runtime: signs each payment request
BANK = Signer("issuing-bank-payments", ["observer"])           # the bank that executed the payment: signs what it did
GATEWAY = Signer("assistant-gateway", ["observer"])            # the agent operator's own gateway (case d5 only)
REVIEWER = Signer("dispute-reviewer", ["observer"])            # whoever ran the verifier for the dispute; signs the verdict
OPERATORS = {"alice-phone": "consumer:alice", "assistant-host": "assistant-co", "issuing-bank-payments": "bank-co",
             "assistant-gateway": "assistant-co", "dispute-reviewer": "reviewer-co"}
KEYS = {s.kid: {**s.public(), "operator": OPERATORS[s.kid], "clock_skew": 2} for s in (ALICE, HOST, BANK, GATEWAY)}

T = 1797000000                    # 2026-12-12, seconds since the epoch
EUR = "iso4217:EUR"
ADAPTER = HOST.sign({"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "card-payments", "version": "v1"}, v=2)


def mandate(resources, per_call="200.00"):
    """Alice's standing instruction to her agent: pay these payees, up to per_call each, until exp."""
    return ALICE.sign({"id": "m-1", "kind": "mandate", "principal": "consumer:alice",
                       "claims": {"actions": ["payments.send"], "resources": resources, "ceiling": "financial",
                                  "exp": T + 30 * 86400, "limits": [{"unit": EUR, "per_call": per_call}]}}, v=2)


def body(payee, amount, t):
    return {"action": "payments.send", "resource": f"payee:{payee}", "effect": "financial", "released": [], "t": t,
            "value": {"amount": amount, "unit": EUR}}


def approval(payee, amount):
    """Alice approves one exact payment on her phone (passkey): bound to its payee and amount, single use."""
    return ALICE.sign({"id": "ap-1", "kind": "approval", "effect_digest": approval_digest(body(payee, amount, 0)),
                       "presence": "webauthn", "expiry": T + 3600}, v=2)


def request(n, payee, t, approval_ref=None, operation=None):
    inv = {"id": f"i-{n}", "kind": "invocation", "authority_ref": "m-1", "interpretation_ref": "a-1",
           "actor": "agent:shopping-assistant", "t": t,
           "declared": {"action": "payments.send", "resource": f"payee:{payee}", "effect": "financial"}}
    if approval_ref:
        inv["approval_ref"] = approval_ref
    if operation:
        inv["operation"] = operation
    return HOST.sign(inv, v=2)


def receipt(inv, payee, amount, t, by=BANK, observed_by="service:issuing-bank"):
    """What the executor signs. invocation_digest ties it to the exact signed request, proof included (spec 5.14), so
    a receipt from one case can't be presented for another case's call with the same id (Laurie Scheepers, GRASP,
    CodeTonight-SA/grasp#48)."""
    n = inv["id"].split("-", 1)[1]
    return by.sign({"id": f"e-{n}", "kind": "effect", "invocation": inv["id"], "invocation_digest": digest(inv),
                    "observed_by": observed_by, "assurance": "L3", "executed": body(payee, amount, t)}, v=2)


def packet(m, invocations, effects=(), approvals=()):
    p = {"amep_version": "0.3", "mandates": [m], "interpretations": [ADAPTER], "invocations": list(invocations),
         "effects": list(effects)}
    if approvals:
        p["approvals"] = list(approvals)
    return p


I1_UTILITY = request(1, "city-utility", T + 10, "ap-1")
I1_GADGET = request(1, "gadget-store", T + 10)
I1_SWAPPED = request(1, "account-7731", T + 10, "ap-1")
I1_RETRY, I2_RETRY = request(1, "grocer-fresh", T + 10, operation="order-7781"), request(2, "grocer-fresh", T + 70, operation="order-7781")
I1_GROCER = request(1, "grocer-fresh", T + 10)

STORIES = {
    "d1-approved-purchase": (
        "Alice's agent pays her city utility bill of EUR 900.00. That's above her EUR 200.00 per-payment limit, so she "
        "approved this exact payment (payee and amount) on her phone. The bank's receipt shows exactly that payment.",
        packet(mandate(["payee:*"]), [I1_UTILITY],
               [receipt(I1_UTILITY, "city-utility", "900.00", T + 12)], [approval("city-utility", "900.00")])),
    "d2-off-intent-purchase": (
        "Alice's mandate lets her agent pay her grocer. The agent paid EUR 89.00 to an electronics store instead. The "
        "bank's receipt shows the payment.",
        packet(mandate(["payee:grocer-fresh"]), [I1_GADGET],
               [receipt(I1_GADGET, "gadget-store", "89.00", T + 12)])),
    "d3-payee-swapped-after-approval": (
        "Alice approved EUR 900.00 to her city utility. The EUR 900.00 the bank paid went to a different account. The "
        "approval is genuine, but it is for another payment.",
        packet(mandate(["payee:*"]), [I1_SWAPPED],
               [receipt(I1_SWAPPED, "account-7731", "900.00", T + 12)], [approval("city-utility", "900.00")])),
    "d4-timeout-then-retry": (
        "The agent's first EUR 120.00 grocery payment timed out with no answer from the bank. The agent retried the "
        "same order. The bank's receipt shows the retry. Whether the first attempt also went through is unknown.",
        packet(mandate(["payee:grocer-fresh"]), [I1_RETRY, I2_RETRY],
               [receipt(I2_RETRY, "grocer-fresh", "120.00", T + 72)])),
    "d5-agent-log-only": (
        "The only record of a EUR 120.00 grocery payment is a receipt from the agent operator's own gateway. Nothing "
        "from the bank.",
        packet(mandate(["payee:grocer-fresh"]), [I1_GROCER],
               [receipt(I1_GROCER, "grocer-fresh", "120.00", T + 12, by=GATEWAY, observed_by="service:assistant-gateway")])),
}

PLAIN = {
    "preserved": "Within the consumer's authority, on the evidence.",
    "violated": "Outside the consumer's authority, on the evidence.",
    "unresolved": "Not established: the evidence needed to decide is missing. This is not a finding that the payment was fine.",
}
INVARIANT = {"I2": "the payment executed is not one the mandate allows", "I8": "no valid approval covers the payment executed",
             "I7": "evidence the decision needs is missing", "I10": "the only record comes from the agent's own side, not an independent party"}


def summary(name, story, results, pkt_sha):
    v = verdict(results)
    lines = [f"# Dispute package: {name}", "", story, "", f"**Verdict:** `{v.outcome}`" + (f" ({v.invariant})" if v.invariant != "-" else ""),
             "", PLAIN[v.outcome], "", "| Payment | Outcome | Rule | Blame | Missing evidence | Reason |", "|---|---|---|---|---|---|"]
    for r in results:
        gaps = ", ".join(g["need"] for g in r.gaps) or "none"
        rule = f"{r.invariant}: {INVARIANT[r.invariant]}" if r.invariant in INVARIANT else r.invariant
        lines.append(f"| {r.invocation} | `{r.outcome}` | {rule} | {r.blame or 'none'} | {gaps} | {r.reason} |")
    lines += ["", "**Check it yourself**, from the AMEP repository root:", "", "```",
              f"PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify interop/payment-dispute/cases/{name}/packet.json --keys interop/payment-dispute/keys.json",
              "```", "", "(Or, with `pip install amep-protocol`: `amep-protocol verify packet.json --keys keys.json`.)", "", f"The signed verdict (`verdict.dsse.json`) names this packet by SHA-256 `{pkt_sha}` and the key set by its digest, so "
              "it can't be attached to different evidence. Synthetic data and TEST keys only."]
    return "\n".join(lines) + "\n"


def build():
    files, rows = {}, {}
    files["keys.json"] = json.dumps(KEYS, indent=1) + "\n"
    for name, (story, pkt) in STORIES.items():
        text = json.dumps(pkt, indent=1) + "\n"
        results = evaluate(json.loads(text), KEYS)
        stmt = statement(text.encode(), KEYS, results, {"name": "amep_protocol", "version": "reference"})
        env = sign_envelope(stmt, REVIEWER.key, REVIEWER.kid)
        files[f"cases/{name}/packet.json"] = text
        files[f"cases/{name}/verdict.dsse.json"] = json.dumps(env, indent=1) + "\n"
        files[f"cases/{name}/SUMMARY.md"] = summary(name, story, results, stmt["predicate"]["packet"]["sha256"])
        rows[name] = {r.invocation: [r.outcome, r.invariant, [g["need"] for g in r.gaps]] for r in results}
    files["reviewer-key.json"] = json.dumps({REVIEWER.kid: REVIEWER.public()["x"]}, indent=1) + "\n"
    return files, rows


def main() -> int:
    files, rows = build()
    check = "--check" in sys.argv
    if check:
        stale = [p for p, c in files.items() if not os.path.exists(os.path.join(HERE, p)) or open(os.path.join(HERE, p)).read() != c]
        if stale:
            print("out of date:", ", ".join(stale)); return 1
    else:
        for p, c in files.items():
            os.makedirs(os.path.dirname(os.path.join(HERE, p)), exist_ok=True)
            open(os.path.join(HERE, p), "w").write(c)
    js = json.loads(subprocess.run(["node", os.path.join(HERE, "run.mjs")], capture_output=True, text=True, check=True).stdout)
    expected = json.load(open(os.path.join(HERE, "expected.json")))
    bad = 0
    for name in STORIES:
        py, j, want = rows[name], js[name], expected[name]
        agree, ok = py == j, py == want
        bad += not (agree and ok)
        print(f"{'ok  ' if agree and ok else 'FAIL'} {name:34} python={json.dumps(py)}" + ("" if agree else f"  js={json.dumps(j)}") + ("" if ok else f"  expected={json.dumps(want)}"))
    print(f"{len(STORIES) - bad}/{len(STORIES)} cases: both verifiers agree and match expected.json")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
