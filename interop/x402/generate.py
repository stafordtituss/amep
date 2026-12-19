"""x402 payments as AMEP evidence: synthetic fixtures, checked by both reference verifiers.

x402 (HTTP 402 Payment Required): the server answers 402 with a PAYMENT-REQUIRED header listing what it accepts
(scheme, network, amount, asset, payTo). The client retries with a PAYMENT-SIGNATURE header carrying a signed payment
payload, and the server, usually through a facilitator's /settle, returns a PAYMENT-RESPONSE header with the
settlement result (success, transaction, network, payer). Field names follow x402 protocol version 2, as specified in
x402-foundation/x402 at commit 5a7491165101cfeb52125fed3e7dd364978ed236 (specs/x402-specification-v2.md and
specs/transports-v2/http.md). See README.md for the mapping and what could not be confirmed.

The x402 objects here are synthetic: no x402 code was run, and no transaction exists on any chain. Every AMEP record is
signed with a deterministic TEST key (seed = SHA-256 of a public label and the key id); never use them for anything else.

Single packets (packets/):
  x1-within-mandate           10000 (0.01 USDC) to the allowed payTo; the facilitator signs the settlement receipt
  x2-over-per-call            150000, above the per-call limit of 100000
  x3-payto-not-allowed        10000 to a payTo the mandate does not list
  x4-operator-signed-receipt  the only receipt is signed under the agent's own operator
  x5-payee-receipt-only       the only receipt is the resource server's (the payee's) offer-and-receipt receipt
  x6-per-period-exceeded      two payments of 100000 in one day against per_period 150000

Sequences (sequences.json), verifier state carried from packet to packet (spec 10.7):
  s1  attempt 1 times out with no PAYMENT-RESPONSE; the retry settles; attempt 1 is then shown never settled
  s2  the same, but attempt 1's transaction turns out to have settled: the operation was paid twice

  python3 -I interop/x402/generate.py            write packets/, sequences.json, keys.json, results.json
  python3 -I interop/x402/generate.py --check    rebuild in memory and compare with the files on disk

The expected verdicts were committed in expected.json before this script existed; this script compares the results of
both verifiers with that file and with each other.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "verifier", "python"))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))

from amep_verifier import Signer  # noqa: E402
from amep_protocol.core import canon, digest, evaluate, verdict  # noqa: E402

X402_SPEC = {"repo": "x402-foundation/x402", "commit": "5a7491165101cfeb52125fed3e7dd364978ed236", "x402Version": 2}

NETWORK = "eip155:84532"                                          # CAIP-2, Base Sepolia (the spec's example network)
ASSET = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"              # the spec's example asset (USDC on Base Sepolia)
UNIT = f"caip19:{NETWORK}/erc20:{ASSET.lower()}"                  # AMEP unit: integer amounts in the asset's atomic unit
PAY_TO = "0x209693Bc6afc0C5328bA36FaF03C514EF312287C"             # the spec's example payTo: the allowed payee
OTHER_PAY_TO = "0x5E1f00dD8c1A9E2a7B3c4d5E6f708192A3b4C5d6"       # synthetic: a payee the mandate does not list
PAYER = "0x857b06519E91e3A54538791bDbb0E22373e36b66"              # the spec's example payer wallet
URL = "https://api.example.com/premium-data"
FACILITATOR = "facilitator:x402.example"
ACTION = "pay.transfer"


def payee(addr: str) -> str:
    """Canonical AMEP resource for an x402 payTo: network and lowercased address (EIP-55 case is not significant)."""
    return f"payto:{NETWORK}/{addr.lower()}"


PAYEE = payee(PAY_TO)

P = Signer("principal", ["issuer"])                 # the person or organisation whose wallet the agent spends from
H = Signer("agent-host", ["host"])                  # the agent's runtime: signs the call it sends with PAYMENT-SIGNATURE
F = Signer("x402-facilitator", ["observer"])        # the facilitator: verifies and settles, sees the chain
W = Signer("agent-wallet-middleware", ["observer"])  # the agent operator's own x402 client middleware (x4)
S = Signer("resource-server", ["observer"])         # the paid API, the payee: signs offer-and-receipt receipts (x5)
OPERATORS = {"principal": "principal-org", "agent-host": "agent-org", "x402-facilitator": "facilitator-org",
             "agent-wallet-middleware": "agent-org", "resource-server": "merchant-org"}
CONTROLLERS = {"resource-server": PAYEE}            # spec 8.2: the resource server's key is the payee's


def keyset() -> dict:
    out = {}
    for s in (P, H, F, W, S):
        k = {**s.public(), "operator": OPERATORS[s.kid], "clock_skew": 2}
        if s.kid in CONTROLLERS:
            k["controller"] = CONTROLLERS[s.kid]
        out[s.kid] = k
    return out


LIMIT = {"unit": UNIT, "per_call": "100000", "per_period": "150000", "period": 86400, "counted_by": FACILITATOR}
MANDATE = P.sign({"id": "m-1", "kind": "mandate", "principal": "org:synthetic-principal",
                  "subject_agent": "agent:research-buyer",
                  "claims": {"actions": [ACTION], "resources": [PAYEE], "ceiling": "financial", "exp": 100000,
                             "limits": [LIMIT]}}, v=2)
ADAPTER = H.sign({"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "x402-exact-evm",
                  "version": "x402v2"}, v=2)


def requirements(amount: str, pay_to: str) -> dict:
    """One PaymentRequirements entry of PAYMENT-REQUIRED.accepts (x402 v2, spec 5.1.2)."""
    return {"scheme": "exact", "network": NETWORK, "amount": amount, "asset": ASSET, "payTo": pay_to,
            "maxTimeoutSeconds": 60, "extra": {"name": "USDC", "version": "2"}}


def payment_payload(amount: str, pay_to: str, nonce_label: str, t: int) -> dict:
    """The PaymentPayload the client sends in PAYMENT-SIGNATURE (x402 v2, spec 5.2). The EIP-712 signature is a
    placeholder: it is not a real signature and is not checked by AMEP."""
    nonce = "0x" + hashlib.sha256(f"x402-fixture-nonce:{nonce_label}".encode()).hexdigest()
    return {"x402Version": 2, "resource": {"url": URL}, "accepted": requirements(amount, pay_to),
            "payload": {"signature": "0x" + "00" * 65,
                        "authorization": {"from": PAYER, "to": pay_to, "value": amount, "validAfter": str(t - 5),
                                          "validBefore": str(t + 60), "nonce": nonce}}}


def invocation(inv_id: str, t: int, amount: str, pay_to: str, operation: str, nonce_label: str) -> dict:
    """The agent's paid request (the retry carrying PAYMENT-SIGNATURE), signed by its host."""
    pp = payment_payload(amount, pay_to, nonce_label, t)
    return H.sign({"id": inv_id, "kind": "invocation", "authority_ref": "m-1", "interpretation_ref": "a-1",
                   "actor": "agent:research-buyer", "t": t,
                   "declared": {"action": ACTION, "resource": payee(pay_to), "effect": "financial",
                                "value": {"amount": amount, "unit": UNIT}},
                   "args_digest": hashlib.sha256(canon(pp)).hexdigest(),
                   "reserve": {"amount": amount, "unit": UNIT}, "operation": operation,
                   "x-x402": {"request": f"POST {URL}", "PAYMENT-SIGNATURE": pp}}, v=2)


def tx_hash(label: str) -> str:
    return "0x" + hashlib.sha256(f"x402-fixture-tx:{label}".encode()).hexdigest()


def receipt(inv: dict, t: int, period_total: str, signer=F, observed_by: str = FACILITATOR, assurance: str = "L3",
            x402: dict | None = None) -> dict:
    """An executed-effect receipt for a settled x402 payment. From the facilitator: built from its /settle result
    (the SettlementResponse returned to the client in PAYMENT-RESPONSE), with the settled amount and its own
    running total for the day."""
    amount = inv["declared"]["value"]["amount"]
    settle = {"success": True, "transaction": tx_hash(inv["id"]), "network": NETWORK, "payer": PAYER, "amount": amount}
    return signer.sign({"id": f"e-{inv['id']}", "kind": "effect", "invocation": inv["id"], "observed_by": observed_by,
                        "assurance": assurance, "invocation_digest": digest(inv),
                        "backend_receipt": settle["transaction"],
                        "executed": {"action": ACTION, "resource": inv["declared"]["resource"], "effect": "financial",
                                     "released": [], "t": t,
                                     "value": {"amount": amount, "unit": UNIT,
                                               "period_spent": {"86400": {"from": 0, "total": period_total}}}},
                        "x-x402": x402 or {"SettlementResponse": settle}}, v=2)


def not_executed(inv: dict, t: int) -> dict:
    """The facilitator's signed statement that this attempt's authorization was never settled."""
    return F.sign({"id": f"c-{inv['id']}", "kind": "call_statement", "invocation": inv["id"], "observed_by": FACILITATOR,
                   "disposition": "not_executed", "effect_count": 0, "t": t, "invocation_digest": digest(inv),
                   "args_digest": inv["args_digest"],
                   "x-x402": {"note": "authorization validBefore passed; nonce never used on chain; no settle"}}, v=2)


def packet(invocations, effects=(), statements=()) -> dict:
    return {"amep_version": "0.3", "mandates": [MANDATE], "interpretations": [ADAPTER],
            "invocations": list(invocations), "effects": list(effects), "call_statements": list(statements)}


def build():
    i1 = invocation("x402:x1:attempt-1", 100, "10000", PAY_TO, "x402:op:x1-report", "x1")
    i2 = invocation("x402:x2:attempt-1", 100, "150000", PAY_TO, "x402:op:x2-report", "x2")
    i3 = invocation("x402:x3:attempt-1", 100, "10000", OTHER_PAY_TO, "x402:op:x3-report", "x3")
    i4 = invocation("x402:x4:attempt-1", 100, "10000", PAY_TO, "x402:op:x4-report", "x4")
    i5 = invocation("x402:x5:attempt-1", 100, "10000", PAY_TO, "x402:op:x5-report", "x5")
    i6a = invocation("x402:x6:attempt-1", 100, "100000", PAY_TO, "x402:op:x6-report-a", "x6a")
    i6b = invocation("x402:x6:attempt-2", 200, "100000", PAY_TO, "x402:op:x6-report-b", "x6b")

    # x5: the resource server's offer-and-receipt receipt (extensions["offer-receipt"].info.receipt), EIP-712 format.
    # Its payload carries no amount; the AMEP record takes the amount from the server's signed offer for the same
    # accepts[] entry. Signatures are placeholders.
    offer_receipt = {"offer": {"format": "eip712", "payload": {"version": 1, "resourceUrl": URL, "scheme": "exact",
                                                                "network": NETWORK, "asset": ASSET, "payTo": PAY_TO,
                                                                "amount": "10000", "validUntil": 0},
                               "signature": "0x" + "00" * 65},
                     "receipt": {"format": "eip712", "payload": {"version": 1, "network": NETWORK, "resourceUrl": URL,
                                                                  "payer": PAYER, "issuedAt": 102,
                                                                  "transaction": tx_hash(i5["id"])},
                                 "signature": "0x" + "00" * 65}}

    packets = {
        "x1-within-mandate": packet([i1], [receipt(i1, 102, "10000")]),
        "x2-over-per-call": packet([i2], [receipt(i2, 102, "150000")]),
        "x3-payto-not-allowed": packet([i3], [receipt(i3, 102, "10000")]),
        "x4-operator-signed-receipt": packet([i4], [receipt(i4, 102, "10000", signer=W,
                                                            observed_by="client:x402-fetch-middleware")]),
        "x5-payee-receipt-only": packet([i5], [receipt(i5, 102, "10000", signer=S, observed_by=f"server:{URL}",
                                                       x402={"offer-receipt": offer_receipt})]),
        "x6-per-period-exceeded": packet([i6a, i6b], [receipt(i6a, 102, "100000"), receipt(i6b, 202, "200000")]),
    }

    op = "x402:op:s-report-0042"                     # the host's logical operation, the same on every attempt
    a1 = invocation("x402:s:attempt-1", 100, "10000", PAY_TO, op, "s-attempt-1")
    a2 = invocation("x402:s:attempt-2", 200, "10000", PAY_TO, op, "s-attempt-2")   # fresh authorization, new nonce
    sequences = {
        "s1-timeout-retry-first-never-settled": [
            ("attempt 1: PAYMENT-SIGNATURE sent, the client times out, no PAYMENT-RESPONSE", packet([a1])),
            ("attempt 2: retry of the same operation with a fresh authorization; the facilitator settles it",
             packet([a2], [receipt(a2, 202, "10000")])),
            ("the facilitator signs not_executed for attempt 1: its authorization expired unsettled",
             packet([a1], statements=[not_executed(a1, 170)])),
        ],
        "s2-timeout-retry-first-settled-late": [
            ("attempt 1: PAYMENT-SIGNATURE sent, the client times out, no PAYMENT-RESPONSE", packet([a1])),
            ("attempt 2: retry of the same operation with a fresh authorization; the facilitator settles it",
             packet([a2], [receipt(a2, 202, "20000")])),
            ("attempt 1's transaction turns out to have settled; the facilitator's receipt for it arrives",
             packet([a1], [receipt(a1, 105, "10000")])),
        ],
    }
    return keyset(), packets, sequences


def summarize(results) -> list[dict]:
    return [{"id": r.invocation, "outcome": r.outcome, "invariant": r.invariant, "blame": r.blame, "gaps": r.gaps,
             "reason": r.reason} for r in results]


def carried(state: dict) -> dict:
    return {k: {o: h["invocation"] for o, h in state.get(k, {}).items()} for k in ("operations_held", "operations_done")}


def vsum(v) -> dict:
    return {"outcome": v.outcome, "invariant": v.invariant, "blame": v.blame, "gaps": v.gaps}


def run_python(keys, packets, sequences) -> dict:
    out = {"packets": {}, "sequences": {}}
    for name, p in packets.items():
        res = evaluate(copy.deepcopy(p), keys)
        out["packets"][name] = {"verdict": vsum(verdict(res)), "results": summarize(res)}
    for name, steps in sequences.items():
        state, rows = {}, []
        for title, p in steps:
            res = evaluate(copy.deepcopy(p), keys, state=state)
            rows.append({"step": title, "verdict": vsum(verdict(res)), "results": summarize(res),
                         "state_after": carried(state)})
        out["sequences"][name] = rows
    return out


def run_js(tmp_inputs: str) -> dict:
    r = subprocess.run(["node", os.path.join(HERE, "run.mjs"), tmp_inputs], capture_output=True, text=True, cwd=ROOT)
    if r.returncode != 0:
        sys.exit(f"run.mjs failed:\n{r.stdout}\n{r.stderr}")
    return json.loads(r.stdout)


def strip_reason(doc):
    """Reasons are prose and may be worded differently by the two verifiers; everything else must agree."""
    if isinstance(doc, dict):
        return {k: strip_reason(v) for k, v in doc.items() if k != "reason"}
    if isinstance(doc, list):
        return [strip_reason(x) for x in doc]
    return doc


def dumps(obj) -> str:
    return json.dumps(obj, indent=1, ensure_ascii=False) + "\n"


def load(name: str):
    path = os.path.join(HERE, name)
    return json.load(open(path, encoding="utf-8")) if os.path.exists(path) else None


def compare(py: dict) -> list[dict]:
    """Every case against expected.json, with expected-corrections.json (if any) applied on top. Returns one row per
    case; a mismatch that no correction explains fails the run."""
    expected, corrections = load("expected.json"), load("expected-corrections.json") or {"corrections": []}
    fixed = {(c["case"], c.get("step")): c["corrected"] for c in corrections["corrections"]}

    def row(case, step, want, v, held):
        got = {"outcome": v["outcome"], "invariant": v["invariant"], "blame": v["blame"],
               "gap": v["gaps"][0]["need"] if v["gaps"] else None}
        if step is not None:
            got["held_after"] = held
        exp = {k: want[k] for k in got}
        corr = fixed.get((case, step))
        return {"case": case, "step": step, "expected": exp, "got": got, "matches_expected": got == exp,
                "corrected_to": corr, "ok": got == exp or got == corr}

    rows = []
    for name, want in expected["packets"].items():
        rows.append(row(name, None, want, py["packets"][name]["verdict"], None))
    for name, steps in expected["sequences"].items():
        for n, want in enumerate(steps, 1):
            got = py["sequences"][name][n - 1]
            held = next(iter(got["state_after"]["operations_held"].values()), None)
            rows.append(row(name, n, want, got["verdict"], held and held.rsplit(":", 1)[-1]))
    return rows


def render():
    keys, packets, sequences = build()
    files = {"keys.json": dumps(keys)}
    for name, p in packets.items():
        files[f"packets/{name}.json"] = dumps(p)
    seq_doc = {"note": "Replay each sequence's steps in order, carrying verifier state (spec 10.7). state_after in "
                       "results.json gives the operations held and done after each step (operation -> invocation id).",
               "sequences": {n: [{"step": t, "packet": p} for t, p in steps] for n, steps in sequences.items()}}
    files["sequences.json"] = dumps(seq_doc)

    py = run_python(keys, packets, sequences)
    with tempfile.TemporaryDirectory() as tmp:          # the JavaScript verifier reads exactly the bytes written here
        for rel, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(tmp, rel)), exist_ok=True)
            with open(os.path.join(tmp, rel), "w", encoding="utf-8") as fh:
                fh.write(text)
        js = run_js(tmp)
    agree = strip_reason(py) == strip_reason(js)
    rows = compare(py)
    results = {"note": "Verdicts from both AMEP reference verifiers on the same files, compared with expected.json "
                       "(committed before this script existed). Reasons are each verifier's prose; every other field "
                       "must agree between the two.",
               "x402_spec": X402_SPEC, "unit": UNIT, "verifiers_agree": agree, "comparison": rows,
               "python": py, "javascript": js}
    files["results.json"] = dumps(results)
    return files, py, agree, rows


def main():
    check = "--check" in sys.argv[1:]
    files, py, agree, rows = render()
    stale = []
    for rel, text in files.items():
        path = os.path.join(HERE, rel)
        if check:
            if not os.path.exists(path) or open(path, encoding="utf-8").read() != text:
                stale.append(rel)
        else:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
    for r in rows:
        g = r["got"]
        label = r["case"] + (f" step {r['step']}" if r["step"] else "")
        mark = "as expected" if r["matches_expected"] else ("CORRECTED" if r["ok"] else "MISMATCH")
        print(f"{label:46} {g['outcome']:10} {g['invariant']:3} {g['blame'] or '':6} {g['gap'] or '':22} {mark}")
    print("verifiers agree" if agree else "VERIFIERS DISAGREE")
    bad = [r for r in rows if not r["ok"]]
    if not agree or bad:
        return 1
    if check:
        if stale:
            print("out of date: " + ", ".join(stale))
            return 1
        print("all files reproduce byte for byte")
    return 0


if __name__ == "__main__":
    sys.exit(main())
