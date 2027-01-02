"""The AuthZEN London set: did the agent's authority still stand when the bank paid?

Ten signed packets, one per row of expected.json (committed before this file). A company's payments agent asks at
10:00:00 for an invoice to be paid; the bank pays at 10:07:00 and signs a receipt, issued at 10:08:00. The company's
status answer, given at 10:08:00, says how far its records go (data_through: 09:59:00, 10:06:55, 10:07:00 or 10:07:05),
or gives no cutoff. The grant requires the cutoff (revocation.status_watermark: "required", spec 5.12 rule 3). The
company's status source and the bank each declare a clock skew of 2 s.

Run A: the CFO withdrew the agent's authority at 10:05:00. An answer whose records reach past that shows it
(revoked_at). The 09:59:00 answer and the answer with no cutoff were built on a copy of the records from before the
withdrawal, so they don't show it, and their packets are byte for byte the ones of run B.
Run B: nobody withdrew anything.

Each packet is written as a vector ({name, expect, packet}) under positive/ or must-reject/, with expect taken from
expected.json, so both reference verifiers' CLIs check the folder as they check the core suite. Keys are
deterministic TEST keys (verifier/python Signer); never use them for anything else. No network.

  python3 -I interop/authzen-london/generate.py           write keys.json and the 10 packets
  python3 -I interop/authzen-london/generate.py --check   rebuild in memory and compare with the files on disk
  python3 -I interop/authzen-london/check.py              run both verifiers over the 10 packets (see README.md)
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "verifier", "python"))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))

from amep_verifier import Signer  # noqa: E402
from amep_protocol.core import digest  # noqa: E402

DAY = "2027-01-14"   # an arbitrary date; all times UTC


def t(hms: str) -> str:
    return f"{DAY}T{hms}Z"


COMPANY = Signer("company-status", ["issuer"])        # the company: signs its grant to the agent and its status answers
HOST = Signer("company-agent-host", ["host"])         # the company's agent runtime: signs the agent's request
BANK = Signer("bank-payments", ["observer"])          # the bank: signs what it paid
KEYS = {
    COMPANY.kid: {**COMPANY.public(), "operator": "op:company.example", "clock_skew": 2},
    HOST.kid: {**HOST.public(), "operator": "op:company.example", "clock_skew": 2},
    BANK.kid: {**BANK.public(), "operator": "op:bank.example", "clock_skew": 2},
}
EUR = "iso4217:EUR"

GRANT = COMPANY.sign({
    "id": "m-1", "kind": "mandate", "principal": "org:company",
    "claims": {"actions": ["payment.*"], "resources": ["payee:*"], "data": [], "ceiling": "financial",
               "exp": t("23:59:59"), "depth": 1, "limits": [{"unit": EUR, "per_effect": "50000.00"}]},
    "revocation": {"status_ref": "https://company.example/status/m-1", "status_watermark": "required"},
}, v=2)
INTERPRETATION = HOST.sign({"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "ap-payments",
                            "version": "r1"}, v=2)
REQUEST = HOST.sign({
    "id": "i-1", "kind": "invocation", "authority_ref": "m-1", "interpretation_ref": "a-1", "t": t("10:00:00"),
    "actor": "agent:payments-1", "operation": "invoice:INV-7",
    "declared": {"action": "payment.release", "resource": "payee:acc-1", "effect": "financial"},
}, v=2)
PAYMENT = BANK.sign({
    "id": "e-1", "kind": "effect", "invocation": "i-1", "invocation_digest": digest(REQUEST),
    "observed_by": "service:bank", "assurance": "L3",
    "executed": {"action": "payment.release", "resource": "payee:acc-1", "effect": "financial", "released": [],
                 "value": {"amount": "1200.00", "unit": EUR}, "t": t("10:07:00")},
    # The bank's own receipt, opaque to AMEP: issued at 10:08:00, it says when the bank paid, not how far the
    # company's records go.
    "backend_receipt": {"receipt": "PAY-2027-0114-0007", "issued": t("10:08:00"), "paid": t("10:07:00")},
}, v=2)


def answer(data_through: str | None, withdrawn_at: str | None) -> dict:
    """The company's signed status answer, given at 10:08:00."""
    cut = data_through[11:19].replace(":", "") if data_through else "no-cutoff"
    s = {"kind": "status", "id": f"answer-{cut}", "target": "m-1", "as_of": t("10:08:00")}
    if data_through:
        s["data_through"] = data_through
    # Records that reach past the withdrawal show it; records that stop before it (or don't say where they stop,
    # built on the same pre-withdrawal copy) don't.
    if withdrawn_at and data_through and data_through > withdrawn_at:
        s["revoked_at"] = withdrawn_at
    return COMPANY.sign(s, v=2)


def packet(row: dict) -> dict:
    return {"amep_version": "0.3", "mandates": [GRANT], "interpretations": [INTERPRETATION], "invocations": [REQUEST],
            "effects": [PAYMENT], "statuses": [answer(row["data_through"], row["withdrawn_at"])]}


def name(row: dict) -> str:
    cut = f"records through {row['data_through'][11:19]}" if row["data_through"] else "no cutoff given"
    who = "the CFO withdrew at 10:05" if row["run"] == "A" else "nobody withdrew"
    return f"AuthZEN London, run {row['run']} ({who}): the bank paid at 10:07, the company's answer {cut}"


def path(row: dict) -> str:
    sub = "positive" if row["expect"]["outcome"] == "preserved" else "must-reject"
    return os.path.join(sub, f"run-{row['case']}.json")


def build() -> dict:
    expected = json.load(open(os.path.join(HERE, "expected.json"), encoding="utf-8"))
    files = {"keys.json": json.dumps(KEYS, indent=1) + "\n"}
    for row in expected["cases"]:
        files[path(row)] = json.dumps({"name": name(row), "expect": row["expect"], "packet": packet(row)},
                                      indent=1, ensure_ascii=False) + "\n"
    return files


def main() -> int:
    files = build()
    if "--check" in sys.argv:
        stale = [p for p, c in files.items()
                 if not os.path.exists(os.path.join(HERE, p)) or open(os.path.join(HERE, p), encoding="utf-8").read() != c]
        extra = [os.path.join(s, f) for s in ("positive", "must-reject") if os.path.isdir(os.path.join(HERE, s))
                 for f in os.listdir(os.path.join(HERE, s)) if os.path.join(s, f) not in files]
        if stale or extra:
            print("out of date:", ", ".join(stale + extra))
            return 1
        print(f"{len(files) - 1} packets and keys.json match the generator")
        return 0
    for p, c in files.items():
        os.makedirs(os.path.dirname(os.path.join(HERE, p)) or HERE, exist_ok=True)
        open(os.path.join(HERE, p), "w", encoding="utf-8").write(c)
    print(f"wrote keys.json and {len(files) - 1} packets")
    return 0


if __name__ == "__main__":
    sys.exit(main())
