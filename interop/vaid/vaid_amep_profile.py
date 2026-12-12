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

`vaid` is a registered AMEP token format (Section 14.1 / 19.11): a mandate or
delegation MAY carry `token: {format: "vaid", digest, value}`, `value` being
the canonical JSON of the VAID document that backs it. A profile-aware
verifier decodes that document and runs the same totality check the adapter
runs, directly on the packet, so a translation step that silently dropped an
untranslatable capability or scope kind from the emitted AMEP claims cannot
hide it: the full original VAID document still travels with the packet. The
totality vectors (N7, N8) are AMEP-packet vectors for exactly this reason: the
embedded `claims` only reflect the capabilities/scope that DO map (what a
real translator would emit), while the embedded VAID token carries the one
that does not, and the profile check below is what catches the gap. The
authority/revocation vectors (N1-N6, N9) carry no VAID token; a plain AMEP
verifier with no VAID or profile code reaches their verdict from Section 10
alone.
"""
from __future__ import annotations

import hashlib
import json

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


# ---- vaid token format (Section 14.1 / 19.11) --------------------------------
def vaid_token(vaid_doc):
    """Build an AMEP `token` member (common.json `source-token`) carrying the
    raw VAID document that backs a mandate or delegation. `value` is the
    document's canonical JSON; `digest` is its sha256, as the schema requires."""
    value = json.dumps(vaid_doc, sort_keys=True, separators=(",", ":"))
    return {"format": "vaid", "digest": hashlib.sha256(value.encode()).hexdigest(), "value": value}


def decode_vaid_token(token):
    """Recover the VAID document from a `token` member, or None if it is not
    a vaid-format token (or carries no value, e.g. an expired/holder-absent
    reference). Fails closed on a digest mismatch, the same as an unmappable
    capability: the token is not trusted if it does not match its own digest."""
    if not token or token.get("format") != "vaid" or "value" not in token:
        return None
    value = token["value"]
    if hashlib.sha256(value.encode()).hexdigest() != token["digest"]:
        raise Untranslatable("vaid token digest does not match its value; fail closed",
                             "token_integrity", token.get("digest"))
    return json.loads(value)


def profile_verdict(packet):
    """The profile's own packet-level check (Section 14.1 / 19.11): for every
    mandate/delegation that carries a `vaid` token, run the totality check
    directly on the embedded VAID document. Returns an (outcome, invariant)
    override, or None to defer to AMEP's own Section 10 verdict. This is what
    lets a profile-aware verifier catch a VAID capability or scope kind that a
    translation step mapped away before it ever reached the AMEP claims."""
    for member in ("mandates", "delegations"):
        for obj in packet.get(member, []):
            try:
                doc = decode_vaid_token(obj.get("token"))
            except Untranslatable:
                return ("unresolved", "I7")
            if doc is None:
                continue
            try:
                map_scope(doc.get("scope_boundary", []))
                map_capabilities(doc.get("capability_set", []))
            except Untranslatable:
                return ("unresolved", "I7")
    return None


def packet_verdict(packet, keys):
    """The profile-aware packet verdict: the profile's own override (totality
    on any embedded vaid token) takes precedence, fail-closed, over AMEP's
    Section 10 evaluation; otherwise AMEP's own verdict stands unchanged."""
    from amep_protocol.core import evaluate, verdict
    override = profile_verdict(packet)
    if override is not None:
        return override
    r = verdict(evaluate(packet, keys))
    return (r.outcome, r.invariant)
