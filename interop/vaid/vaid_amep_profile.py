"""VAID profile for AMEP: the VAID -> AMEP mapping (the adapter) and its rules.

Two kinds of conformance live here, and they sit at different layers:

  1. Authority and revocation semantics. A VAID badge chain is translated to
     AMEP mandate / delegation / revocation / status objects. Those objects ARE
     the evidence, and AMEP's own Section 10 evaluation decides the verdict
     (attenuation I1, effect-within-authority I2, liveness I6, evidence I7).
     A plain AMEP verifier, with no VAID code, reaches the verdict. The
     revocation evidence record (requirement 1) is AMEP's `status` object: VAID
     emits no recomputable revocation record today, so the adapter must produce
     one, mapping VAID's three-valued RevocationCheck onto it:
         NotRevoked  -> status answered, as_of >= invocation, no revoked_at
         Revoked     -> revocation (or status with revoked_at) at/before call
         Unavailable -> status lookup "unavailable" (never NotRevoked) -> I7

  2. Translation totality (requirement 2). The map is total and fails closed.
     A VAID capability with no AMEP mapping, or an unknown scope_boundary kind,
     is NEVER dropped: the adapter refuses to emit a (misleadingly clean) AMEP
     packet and yields `unresolved` (I7) instead. This check is at the adapter,
     before AMEP, because a dropped element would simply be absent from the AMEP
     objects and a plain AMEP verifier could then wrongly preserve. It mirrors
     the token/envelope profiles' "unmappable token -> unresolved (I7)"
     (spec/profiles/ucan.md).

VAID's `token` format is not yet registered in AMEP (the enum is biscuit /
macaroon / ucan), so these vectors do not carry the VAID badge inside an AMEP
packet. The authority/revocation vectors are pure AMEP packets; the totality
vectors take a VAID chain as input to the adapter. Registering a `vaid` token
format (Section 14.1 / 19) would let a profile-aware AMEP verifier check
totality on-packet too; that is noted as an open item for Staford.
"""
from __future__ import annotations

# The total VAID-capability -> (AMEP action, AMEP ceiling) map. A capability not
# in this table is untranslatable (requirement 2); it is never dropped.
CAPABILITY_MAP: dict[str, tuple[str, str]] = {
    "data.read":   ("data.read",   "read"),
    "data.write":  ("data.write",  "write_local"),
    "data.delete": ("data.delete", "destructive"),
}

KNOWN_SCOPE_KINDS = {"prefix"}   # VAID v4 defines only "prefix"

_CEILING_ORDER = ["read", "write_local", "write_shared", "external_send", "destructive", "financial"]


class Untranslatable(Exception):
    """A VAID element has no AMEP mapping. Carries the AMEP gap to report."""
    def __init__(self, reason, need, ref):
        super().__init__(reason)
        self.reason, self.need, self.ref = reason, need, ref


def map_capabilities(caps):
    """VAID capability_set -> (AMEP actions, ceiling). Raises Untranslatable on
    the first unmapped capability. Total: fail closed, never drop."""
    actions, ceil_idx = [], 0
    for c in caps:
        if c not in CAPABILITY_MAP:
            raise Untranslatable(f"VAID capability {c!r} has no AMEP mapping; not dropped in translation",
                                 "complete_mapping", c)
        act, ceil = CAPABILITY_MAP[c]
        actions.append(act)
        ceil_idx = max(ceil_idx, _CEILING_ORDER.index(ceil))
    return actions, _CEILING_ORDER[ceil_idx]


def map_scope(scope_boundary):
    """VAID scope_boundary -> AMEP resource patterns. A prefix value P becomes
    `P*`. Raises Untranslatable on an unknown kind (fail closed)."""
    resources = []
    for entry in scope_boundary:
        kind = entry.get("kind")
        if kind not in KNOWN_SCOPE_KINDS:
            raise Untranslatable(f"scope_boundary kind {kind!r} is not defined by this profile; fail closed",
                                 "known_scope_kind", kind)
        resources.append(entry["value"] + "*")
    return resources


def adapter_verdict(vaid_chain):
    """Run the totality / known-kind checks over a VAID chain (list of VAID
    documents, root first). Returns None when every element maps, else an
    (outcome, invariant, reason, need, ref) tuple. This is the adapter's own
    fail-closed guarantee, decided before AMEP evaluation."""
    for doc in vaid_chain:
        try:
            map_scope(doc.get("scope_boundary", []))
            map_capabilities(doc.get("capability_set", []))
        except Untranslatable as u:
            return ("unresolved", "I7", u.reason, u.need, u.ref)
    return None
