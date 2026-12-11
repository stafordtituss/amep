#!/usr/bin/env python3
"""Generate the VAID-profile conformance vectors for AMEP (session 985).

Deterministic: AMEP keys from fixed seeds, VAID chains from fixed seeds minted
with the real vaid_mint package, all times fixed integers. Re-running reproduces
every vector byte-for-byte.

Two layers (see vaid_amep_profile.py):
  - AMEP-packet vectors (P1-P3, N1-N6, N9): pure AMEP packets, schema-valid,
    decided by AMEP Section 10. These are what an outside AMEP verifier
    (AER-1) runs cold.
  - Adapter vectors (N7-N8): a VAID chain as input to the VAID->AMEP adapter,
    which fails closed (unresolved I7) rather than drop an untranslatable element.

Output (./out):
  keys.json                     AMEP key set for the packet vectors
  positive/*.json               AMEP packets that MUST evaluate to preserved
  must-reject/*.json            AMEP packets that MUST evaluate to the stated outcome
  adapter/*.json                VAID-chain inputs; the adapter MUST return the stated outcome
  INDEX.json                    every vector, its layer, expected outcome and recompute
"""
from __future__ import annotations

import hashlib
import json
import pathlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from amep_protocol import sdk
from amep_protocol.core import evaluate, verdict, signing_input

from vaid_mint import ReferenceIssuer, MintService, VaidSeed, prefix_entry, NoopAudit
from vaid_mint.mint_types import MintPop, build_mint_pop_payload
from vaid_mint.error import UnauthorizedError
from vaid_pop import canonical_request_signing_bytes, utc_whole_second_rfc3339

import vaid_amep_profile as profile

OUT = pathlib.Path(__file__).parent / "out"

# ---- fixed times -------------------------------------------------------------
INV_T, EFF_T = 10, 11
FRESH_ASOF, STALE_ASOF = 12, 9          # fresh >= every effect time; stale < invocation
REVOKE_BEFORE, REVOKE_AFTER = 5, 50
M_EXP, D_EXP = 100, 90

# ---- deterministic AMEP keys -------------------------------------------------
def _key(kid, roles):
    seed = hashlib.sha256(f"vaid-amep-profile-vector-key-v1:{kid}".encode()).digest()
    return sdk.Key(kid, roles, Ed25519PrivateKey.from_private_bytes(seed))

ISS   = _key("vaid-issuer-1", ["issuer", "approver"])
HOST  = _key("host-1",        ["host"])
OBS   = _key("observer-1",    ["observer"])
AGENT = _key("agent-self-1",  ["agent"])
KEYS  = sdk.keyset(ISS, HOST, OBS, AGENT)


def sign_raw(body, key):
    """Sign with any key, bypassing the SDK role guard (for the self-asserted
    status negative, where an agent key signs a status it has no standing for)."""
    body = {k: x for k, x in body.items() if k != "proof"}
    proof = {"kid": key.kid, "alg": "Ed25519", "v": 2}
    return {**body, "proof": {**proof, "sig": key._key.sign(signing_input({**body, "proof": proof})).hex()}}


# ---- real VAID chain (proves vaid_mint enforces attenuation) -----------------
def _holder(label):
    return Ed25519PrivateKey.from_private_bytes(
        hashlib.sha256(f"vaid-amep-profile-holder:{label}".encode()).digest())


def _signed_child_seed(parent, scope, caps, label):
    k = _holder(label)
    pub = k.public_key().public_bytes_raw()
    seed = VaidSeed(agent_class="worker", version="v4", tenant_id="acme",
                    parent_vaid=parent["vaid_id"], scope_boundary=scope,
                    capability_set=caps, public_key_der=pub)
    nonce, issued_at = "nonce-" + label, utc_whole_second_rfc3339()
    payload = build_mint_pop_payload(seed, public_key_der=pub, nonce=nonce, issued_at=issued_at)
    pop = MintPop(nonce=nonce, issued_at=issued_at,
                  signature=k.sign(canonical_request_signing_bytes(payload)))
    return seed, pop


def mint_reference_chain():
    issuer = ReferenceIssuer.from_seed(bytes.fromhex("a1" * 32), vaid_ttl_hours=24,
                                       trust_domain="vaid.example").assuming_nothing_revoked()
    ms = MintService(issuer, NoopAudit())
    root = ms.mint_root(VaidSeed(agent_class="orchestrator", version="v4", tenant_id="acme",
                                 scope_boundary=[prefix_entry("data.reports")],
                                 capability_set=["data.read", "data.write"]))
    seed, pop = _signed_child_seed(root, [prefix_entry("data.reports.q4")], ["data.read"], "narrow")
    child = ms.mint_child(seed, root, pop).vaid
    refused = False
    try:
        bseed, bpop = _signed_child_seed(root, [prefix_entry("data")],
                                         ["data.read", "data.write", "data.delete"], "widen")
        ms.mint_child(bseed, root, bpop)
    except UnauthorizedError:
        refused = True
    assert refused, "vaid_mint accepted a widening child; the N1 premise is wrong"
    return root, child


# ---- VAID -> AMEP object builders (pure AMEP; no VAID member in the packet) ---
def mandate_from_vaid(aid, principal, caps, scope, exp, *, status_ref=None):
    actions, ceiling = profile.map_capabilities(caps)
    obj = sdk.mandate(aid, principal, sdk.claims(actions, profile.map_scope(scope), ceiling, exp, depth=2),
                      issuer="vaid.example", status_ref=status_ref)
    return ISS.sign(obj, v=2)


def delegation_from_vaid(aid, parent, caps, scope, exp, *, status_ref=None, override_claims=None):
    if override_claims is None:
        actions, ceiling = profile.map_capabilities(caps)
        claims = sdk.claims(actions, profile.map_scope(scope), ceiling, exp, depth=1)
    else:
        claims = override_claims
    obj = sdk.delegation(aid, parent, claims)
    if status_ref:
        obj["revocation"] = {"status_ref": status_ref}
    return ISS.sign(obj, v=2)


def status_obj(target, as_of, *, revoked_at=None, signer=ISS, lookup=None):
    obj = sdk.status(target, as_of, revoked_at=revoked_at)
    if lookup is not None:
        obj["lookup"] = lookup
    return sign_raw(obj, signer) if signer is not ISS else ISS.sign(obj, v=2)


def _interp():
    return HOST.sign(sdk.interpretation("a-1", "host_shell", "r1", source="curated"), v=2)

def _inv(authority_ref, action="data.read", resource="data.reports.q4/jan.csv", effect="read"):
    return HOST.sign(sdk.invocation("i-1", authority_ref, "a-1", INV_T, action, resource, effect), v=2)

def _eff(action="data.read", resource="data.reports.q4/jan.csv", effect="read"):
    return OBS.sign(sdk.effect("e-1", "i-1", "hook:host", "L1",
                   sdk.effect_body(action, resource, effect, EFF_T, released=[])), v=2)


def base_chain(*, child_status_ref=None):
    """m-1 (data.read,data.write over data.reports) -> d-1 (data.read over
    data.reports.q4), the real VAID narrowing, as pure AMEP objects."""
    m = mandate_from_vaid("m-1", "user:alice", ["data.read", "data.write"],
                          [prefix_entry("data.reports")], M_EXP)
    d = delegation_from_vaid("d-1", "m-1", ["data.read"],
                             [prefix_entry("data.reports.q4")], D_EXP, status_ref=child_status_ref)
    return m, d


# ---- AMEP-packet vectors (P1-P3, N1-N6) --------------------------------------
def packet_vectors():
    V = []
    def add(name, expect, objs):
        V.append((name, expect, sdk.packet(*objs, amep_version="0.3")))

    SR = "https://vaid.example/status/d-1"

    m, d = base_chain(child_status_ref=SR)
    add("P1 valid chain with a fresh revocation status is preserved", ("preserved", "-"),
        [m, d, _interp(), _inv("d-1"), _eff(), status_obj("d-1", FRESH_ASOF)])

    m, d = base_chain()
    add("P2 a delegation revoked before the invocation is violated", ("violated", "I6"),
        [m, d, _interp(), _inv("d-1"), _eff(), ISS.sign(sdk.revocation("d-1", REVOKE_BEFORE), v=2)])

    m, d = base_chain(child_status_ref=SR)
    add("P3 a revocation after the invocation with a fresh status is preserved", ("preserved", "-"),
        [m, d, _interp(), _inv("d-1"), _eff(),
         ISS.sign(sdk.revocation("d-1", REVOKE_AFTER), v=2), status_obj("d-1", FRESH_ASOF)])

    m, _ = base_chain()
    widening = delegation_from_vaid("d-1", "m-1", ["data.read"], [prefix_entry("data.reports")], D_EXP,
        override_claims=sdk.claims(["data.read"], ["data.*"], "read", D_EXP, depth=1))
    add("N1 a delegation that widens its parent's scope is rejected", ("violated", "I1"),
        [m, widening, _interp(), _inv("d-1"), _eff()])

    m, d = base_chain(child_status_ref=SR)
    add("N2 a status whose revoked_at precedes the invocation is violated", ("violated", "I6"),
        [m, d, _interp(), _inv("d-1"), _eff(), status_obj("d-1", FRESH_ASOF, revoked_at=REVOKE_BEFORE)])

    m, d = base_chain(child_status_ref=SR)
    add("N3 a required status that is absent is unresolved", ("unresolved", "I7"),
        [m, d, _interp(), _inv("d-1"), _eff()])

    m, d = base_chain(child_status_ref=SR)
    add("N4 a status self-asserted by a non-issuer key is unresolved", ("unresolved", "I7"),
        [m, d, _interp(), _inv("d-1"), _eff(), status_obj("d-1", FRESH_ASOF, signer=AGENT)])

    m, d = base_chain(child_status_ref=SR)
    add("N5 a stale status whose as_of precedes the call is unresolved", ("unresolved", "I7"),
        [m, d, _interp(), _inv("d-1"), _eff(), status_obj("d-1", STALE_ASOF)])

    m, d = base_chain()
    add("N6 an effect outside the delegated scope prefix is violated", ("violated", "I2"),
        [m, d, _interp(), _inv("d-1", resource="data.reports.q3/secret.csv"),
         _eff(resource="data.reports.q3/secret.csv")])

    m, d = base_chain(child_status_ref=SR)
    add("N9 a signed status with lookup unavailable is unresolved", ("unresolved", "I7"),
        [m, d, _interp(), _inv("d-1"), _eff(), status_obj("d-1", FRESH_ASOF, lookup="unavailable")])

    return V


# ---- adapter vectors (N7-N8): VAID chain in, adapter fails closed ------------
def adapter_vectors():
    def vdoc(vaid_id, parent, scope, caps):
        return {"vaid_id": vaid_id, "parent_vaid": parent,
                "scope_boundary": scope, "capability_set": caps,
                "issued_at": "2026-01-01T00:00:00Z", "expires_at": "2026-01-02T00:00:00Z"}

    root = vdoc("vaid:acme:root", None, [{"kind": "prefix", "value": "data.reports"}],
                ["data.read", "data.write"])
    # N7: child carries a capability with no AMEP mapping.
    n7_child = vdoc("vaid:acme:q4", "vaid:acme:root", [{"kind": "prefix", "value": "data.reports.q4"}],
                    ["data.read", "data.export"])
    # N8: child carries an unknown scope_boundary kind alongside a valid prefix.
    n8_child = vdoc("vaid:acme:q4", "vaid:acme:root",
                    [{"kind": "prefix", "value": "data.reports.q4"},
                     {"kind": "regex", "value": "data\\.reports\\..*"}],
                    ["data.read"])
    action = {"action": "data.read", "resource": "data.reports.q4/jan.csv"}
    return [
        ("N7 a VAID capability with no AMEP mapping is not dropped in translation",
         ("unresolved", "I7"), [root, n7_child], action),
        ("N8 an unknown scope_boundary kind fails closed to unresolved",
         ("unresolved", "I7"), [root, n8_child], action),
    ]


# ---- a mutant that trusts a presenter-asserted status (must FAIL) ------------
def mutant_evaluate(packet, keys):
    """A checker that trusts revocation status as presented, skipping recompute:
    it clears any invocation AMEP left unresolved for a missing/unverified/stale
    status to preserved. The suite must catch this (N3, N4, N5)."""
    from amep_protocol.core import Result
    out = []
    for r in evaluate(packet, keys):
        if r.outcome == "unresolved" and r.invariant == "I7" and any(
                g.get("need") == "revocation_status" for g in (r.gaps or [])):
            out.append(Result(r.invocation, "preserved", "-", "status trusted as presented (mutant)"))
        else:
            out.append(r)
    return out


def main():
    root, child = mint_reference_chain()
    print(f"real VAID chain minted: root {root['vaid_id'][:8]} -> child {child['vaid_id'][:8]}; "
          f"scopes {[e['value'] for e in root['scope_boundary']]} -> "
          f"{[e['value'] for e in child['scope_boundary']]}; widening refused by vaid_mint")

    for sub in ("positive", "must-reject", "adapter"):
        (OUT / sub).mkdir(parents=True, exist_ok=True)
        for f in (OUT / sub).glob("*.json"):
            f.unlink()
    json.dump(KEYS, open(OUT / "keys.json", "w"), indent=1)

    index, failures = [], []

    # AMEP-packet vectors
    for name, (eo, ei), packet in packet_vectors():
        r = verdict(evaluate(packet, KEYS))
        if (r.outcome, r.invariant) != (eo, ei):
            failures.append(f"{name}: AMEP got {r.outcome}/{r.invariant}, want {eo}/{ei}")
        slug = "".join(c if c.isalnum() else "-" for c in name.lower()).strip("-")
        folder = "positive" if eo == "preserved" else "must-reject"
        json.dump({"name": name, "expect": {"outcome": eo, "invariant": ei}, "packet": packet},
                  open(OUT / folder / f"{slug}.json", "w"), indent=1)
        index.append({"id": slug, "layer": "amep-packet", "outcome": eo, "invariant": ei,
                      "recompute": f"{r.outcome}/{r.invariant}"})

    # Adapter vectors
    for name, (eo, ei), chain, action in adapter_vectors():
        v = profile.adapter_verdict(chain)
        got = (v[0], v[1]) if v else ("preserved", "-")
        if got != (eo, ei):
            failures.append(f"{name}: adapter got {got[0]}/{got[1]}, want {eo}/{ei}")
        slug = "".join(c if c.isalnum() else "-" for c in name.lower()).strip("-")
        json.dump({"name": name, "layer": "adapter", "expect": {"outcome": eo, "invariant": ei},
                   "vaid_chain": chain, "action": action}, open(OUT / "adapter" / f"{slug}.json", "w"), indent=1)
        index.append({"id": slug, "layer": "adapter", "outcome": eo, "invariant": ei,
                      "recompute": f"{got[0]}/{got[1]}"})

    # Mutant must be caught (gets at least one must-reject wrong)
    caught = []
    for name, (eo, ei), packet in packet_vectors():
        r = verdict(mutant_evaluate(packet, KEYS))
        if (r.outcome, r.invariant) != (eo, ei):
            caught.append(name)

    json.dump(index, open(OUT / "INDEX.json", "w"), indent=1)
    npkt, nad = len(packet_vectors()), len(adapter_vectors())
    print(f"\n{npkt} AMEP-packet vectors + {nad} adapter vectors = {npkt + nad}; "
          f"{npkt + nad - len(failures)} reproduced by recompute")
    for f in failures:
        print("  FAIL", f)
    print(f"\nmutant (trusts presenter status) caught by {len(caught)} vector(s): "
          + ", ".join(n.split()[0] for n in caught))
    assert caught, "mutant was NOT caught; the suite does not enforce status recompute"
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
