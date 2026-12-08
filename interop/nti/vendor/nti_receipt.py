"""PQ-signed, Merkle-rooted receipts for gate decisions.

The Rust core has the two primitives this needs but no receipt type that joins
them: ML-DSA-87 sign/verify on `PqcKeyPair`/`PqcVerifier`, and the RFC 6962
audit tree in `ube_foundation::merkle`. This module fixes a receipt shape that
binds a decision's inputs to its verdict and makes it checkable by a third
party holding only the issuer's public key.

The tree is RFC 6962 in shape (ordered leaves, odd node promoted unchanged,
never duplicated) but uses this project's domain prefixes, `nti-s5-leaf-v1:`
and `nti-s5-node-v1:`, not RFC 6962's `0x00`/`0x01`. That is what the Rust
implementation does, so a verifier using the raw RFC prefixes would reject
roots this project produces. The prefixes are written into the receipt and a
verifier refuses a receipt naming any other pair.
"""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone
from typing import Any

import nti_algorithms
import rfc3161

SCHEMA = "nti.receipt.pq/3"
LEGACY_SCHEMAS = frozenset({"nti.receipt.pq/2"})
LEAF_PREFIX = "nti-s5-leaf-v1:"
NODE_PREFIX = "nti-s5-node-v1:"
ALGORITHM = nti_algorithms.DEFAULT


def canonical_bytes(value: Any) -> bytes:
    """UTF-8 JSON with sorted keys and no whitespace: what gets signed."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _leaf_digest(event_hash_hex: str) -> bytes:
    if len(event_hash_hex) != 64:
        raise ValueError(f"leaf must be a 32-byte hex digest, got {len(event_hash_hex)} chars")
    return hashlib.sha256(LEAF_PREFIX.encode() + bytes.fromhex(event_hash_hex)).digest()


def _node_digest(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX.encode() + left + right).digest()


def merkle_root(leaves: list[str]) -> str:
    """Root over ordered leaf digests, matching `ube_foundation::merkle`."""
    if not leaves:
        raise ValueError("no leaves: an empty tree has no root")
    level = [_leaf_digest(leaf) for leaf in leaves]
    while len(level) > 1:
        nxt = [_node_digest(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0].hex()


def receipt_leaves(
    request: dict[str, Any],
    nti_request: dict[str, Any],
    nti_response: dict[str, Any],
    decision: dict[str, Any],
) -> list[str]:
    """What the root commits to: the gate's input, the engine's input and answer, the verdict."""
    return [
        sha256_hex(canonical_bytes(request)),
        sha256_hex(canonical_bytes(nti_request)),
        sha256_hex(canonical_bytes(nti_response)),
        sha256_hex(canonical_bytes(decision)),
    ]


def build(
    *,
    request: dict[str, Any],
    nti_request: dict[str, Any],
    nti_response: dict[str, Any],
    decision: dict[str, Any],
    signing_key: Any,
    correlation_id: str | None = None,
    recorded_at: str | None = None,
    anchor_token: bytes | None = None,
    algorithm: str | None = None,
) -> dict[str, Any]:
    """Return a signed receipt.

    `signing_key` is an `ube_foundation.PqcKeyPair` (ML-DSA-87, the default) or
    an `ube_foundation.Ed25519KeyPair`. `algorithm` names which, and must agree
    with the key: the receipt records the name it was signed under, and a
    verifier refuses a receipt whose name it cannot check.

    Version 2 adds `diagnostics`: what the engine established about each link of
    the delegation chain, including whether a status check was attempted. A
    verdict alone cannot show that a check took place, and a check never
    attempted produces the same verdict as one that could not establish status.

    `correlation_id` names the step this receipt answers, inside the signature,
    so a bundle can match receipts to what happened without trusting the file
    they arrived in.

    `anchor_token` is a DER RFC 3161 timestamp over the body, from a timestamp
    authority the issuer does not control. It closes what `recorded_at` cannot:
    the issuer can backdate its own timestamp, and cannot backdate a token the
    TSA signed. The imprint covers the body before the anchor is added, and the
    anchor is inside the signature, so neither can be swapped without breaking
    the other.

    Version 3 adds `recorded_at` inside the signed body. Without it a receipt
    says a decision was made but not when, which leaves the reporting window to
    whoever holds the file. It defaults to now, in UTC, and a caller replaying a
    recorded session can pass the time that session simulated.
    """
    leaves = receipt_leaves(request, nti_request, nti_response, decision)
    body: dict[str, Any] = {
        "schema": SCHEMA,
        "recorded_at": recorded_at or datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        # Inside the signed body: a receipt a caller can re-label belongs to no
        # particular step, and their verify-receipts matches by correlation_id.
        "correlation_id": correlation_id,
        "merkle_domain": {"leaf_prefix": LEAF_PREFIX, "node_prefix": NODE_PREFIX},
        "leaves": leaves,
        "merkle_root": merkle_root(leaves),
        "decision": decision,
        "diagnostics": nti_response.get("chain"),
    }
    if anchor_token is not None:
        parsed = rfc3161.parse_token(anchor_token)
        body["anchor"] = {
            "kind": "rfc3161",
            "imprint": rfc3161.imprint(body),
            "gen_time": parsed["gen_time"],
            "token_b64": base64.b64encode(anchor_token).decode("ascii"),
        }

    signer = nti_algorithms.signer(signing_key, algorithm)
    body["signature"] = {
        "alg": signer.algorithm,
        "key_id": signer.key_id(),
        "value": signer.sign(canonical_bytes(body)),
    }
    return body


def _valid_timestamp(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def verify(
    receipt: dict[str, Any],
    verifier: Any,
    tsa_certificate_pem: bytes | str | None = None,
) -> list[str]:
    """Check a receipt against a public key. Returns failures; empty means valid.

    `verifier` is an `ube_foundation.PqcVerifier` (ML-DSA-87) or
    `nti_algorithms.verifier(...)` for another algorithm; neither needs a secret
    key. The algorithm comes from the receipt, so a receipt naming an algorithm
    this build cannot check is refused, never half-checked.
    """
    failures: list[str] = []

    schema = receipt.get("schema")
    if schema != SCHEMA and schema not in LEGACY_SCHEMAS:
        failures.append(f"schema is {schema!r}, expected {SCHEMA!r}")
        return failures
    if schema == SCHEMA and not _valid_timestamp(receipt.get("recorded_at")):
        failures.append(f"recorded_at is {receipt.get('recorded_at')!r}, expected an RFC 3339 UTC timestamp")
        return failures

    domain = receipt.get("merkle_domain") or {}
    if domain.get("leaf_prefix") != LEAF_PREFIX or domain.get("node_prefix") != NODE_PREFIX:
        failures.append("merkle_domain does not name this project's prefixes")
        return failures

    leaves = receipt.get("leaves")
    if not isinstance(leaves, list) or not leaves:
        failures.append("receipt carries no leaves")
        return failures
    try:
        expected_root = merkle_root(leaves)
    except ValueError as error:
        failures.append(f"leaves are malformed: {error}")
        return failures
    if receipt.get("merkle_root") != expected_root:
        failures.append(f"merkle root is {receipt.get('merkle_root')}, recomputed {expected_root}")

    signature = receipt.get("signature") or {}
    try:
        named = nti_algorithms.resolve(signature.get("alg"))
        checker = nti_algorithms.adapt(verifier)
    except (nti_algorithms.UnknownAlgorithm, TypeError) as error:
        failures.append(str(error))
        return failures
    if checker.algorithm != named.name:
        failures.append(f"receipt is signed with {named.name}, verifier implements {checker.algorithm}")
        return failures
    if not named.implemented:
        failures.append(
            f"{named.name} is registered but this build cannot verify it; "
            "a receipt naming it is refused rather than half-checked"
        )
        return failures
    if signature.get("key_id") != checker.key_id():
        failures.append("receipt was signed by a key other than the one supplied")

    body = {key: value for key, value in receipt.items() if key != "signature"}
    if not checker.verify(canonical_bytes(body), signature.get("value", "")):
        failures.append(f"{named.name} signature does not verify over the receipt body")

    if "anchor" in receipt:
        without_anchor = {key: value for key, value in body.items() if key != "anchor"}
        failures.extend(rfc3161.verify_anchor(receipt, without_anchor, tsa_certificate_pem))

    return failures
