"""Generate the four interoperability receipts AMEP asked for.

Each receipt is produced by the same builder the gate uses
(integrations/agentic-datacenter/nti_receipt.py) and signed with a fresh
ML-DSA-87 key whose public half is published beside it.

The four cases differ only in what the engine established about the status of
the grant, and in who operated the sidecar that signed:

  receipt-revoked          check attempted, grant found Revoked
  receipt-unknown          check attempted, nothing to consult, status Unknown
  receipt-never-attempted  check never attempted
  receipt-same-operator    sound step, signed by a sidecar under the agent's operator

Run from the repository root:

    python interop/amep/generate.py
"""

from __future__ import annotations

import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "integrations" / "agentic-datacenter"))

import nti_receipt  # noqa: E402
from ube_foundation import PqcKeyPair  # noqa: E402

OPERATOR = "org:example-lab"
ASSESSOR = "org:external-assessor"
AGENT = "agent:browser-01"
CONTRACT = "contract:expense-approval"


def link(token_id: str, status: str | None, attempted: bool, source: str) -> dict:
    return {
        "token_id": token_id,
        "status": status,
        "status_check_attempted": attempted,
        "status_source": source,
    }


def receipt(
    *,
    name: str,
    verdict: str,
    reasons: list[str],
    links: list[dict],
    signer_operator: str,
    recorded_at: str,
) -> dict:
    request = {
        "step": "submit_purchase_order",
        "principal": f"{AGENT}@{OPERATOR}",
        "contract": CONTRACT,
        "params": {"amount": 2400, "currency": "USD", "vendor": "acme"},
        "operator": OPERATOR,
        # Who ran the sidecar that signs. Equality with `operator` is the case
        # this set exists to expose, so it is inside the signed leaves.
        "signer": {"operator": signer_operator, "role": "sidecar"},
    }
    nti_request = {
        "token": "del-7f3a91",
        "contract": CONTRACT,
        "action": {"kind": "submit_purchase_order", "amount": 2400, "currency": "USD"},
    }
    nti_response = {"verdict": verdict, "chain": {"links": links}}
    decision = {
        "verdict": verdict,
        "reasons": reasons,
        "policy": {"id": "nti-interop", "version": 1},
    }

    key = PqcKeyPair()
    built = nti_receipt.build(
        request=request,
        nti_request=nti_request,
        nti_response=nti_response,
        decision=decision,
        signing_key=key,
        correlation_id=f"amep-interop-{name}",
        recorded_at=recorded_at,
    )

    (HERE / "receipts").mkdir(exist_ok=True)
    (HERE / "keys").mkdir(exist_ok=True)
    (HERE / "receipts" / f"{name}.json").write_text(json.dumps(built, indent=2, sort_keys=True) + "\n")
    (HERE / "keys" / f"{name}.pub").write_text(key.public_key_hex() + "\n")
    return {
        "receipt": f"{name}.json",
        "key": f"{name}.pub",
        "key_id": built["signature"]["key_id"],
        "public_key_bytes": len(key.get_public_key_bytes()),
        "verdict": verdict,
        "signer_operator": signer_operator,
        "status": [
            {
                "token_id": item["token_id"],
                "status": item["status"],
                "attempted": item["status_check_attempted"],
                "source": item["status_source"],
            }
            for item in links
        ],
    }


def main() -> int:
    cases = [
        receipt(
            name="receipt-revoked",
            verdict="Deny",
            reasons=["grant revoked"],
            links=[link("parent-grant", "revoked", True, "policy_constant")],
            signer_operator=ASSESSOR,
            recorded_at="2026-12-07T09:00:00Z",
        ),
        receipt(
            name="receipt-unknown",
            verdict="Deny",
            reasons=["parent status unknown"],
            links=[link("parent-grant", None, True, "none")],
            signer_operator=ASSESSOR,
            recorded_at="2026-12-07T09:05:00Z",
        ),
        receipt(
            name="receipt-never-attempted",
            verdict="Deny",
            reasons=["parent status not checked"],
            links=[link("parent-grant", None, False, "not_attempted")],
            signer_operator=ASSESSOR,
            recorded_at="2026-12-07T09:10:00Z",
        ),
        receipt(
            name="receipt-same-operator",
            verdict="Allow",
            reasons=["granted"],
            links=[link("parent-grant", "active", True, "policy_constant")],
            signer_operator=OPERATOR,
            recorded_at="2026-12-07T09:15:00Z",
        ),
    ]

    manifest = {
        "case_set": "amep-interop-2026-12",
        "specification": "nti.receipt.pq/3",
        "generated_by": "interop/amep/generate.py",
        "note": (
            "The three status cases differ only in the diagnostics link. The fourth is the "
            "same-operator case: request.signer.operator equals request.operator, and both are "
            "inside the signed leaves."
        ),
        "cases": cases,
    }
    (HERE / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    for case in cases:
        print(
            f'{case["receipt"]:32s} {case["verdict"]:5s} '
            f'signer={case["signer_operator"]:24s} key_id={case["key_id"][:16]}...'
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
