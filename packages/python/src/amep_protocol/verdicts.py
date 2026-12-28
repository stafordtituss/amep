"""Verdict records (spec 10.8, v0.3): a portable, signable statement of what a verifier concluded about a packet.

A verdict record names the exact packet bytes and key set that were evaluated, and for every result its outcome,
deciding invariant, blame and evidence gaps (spec 10.5.1). Reasons are free text and differ between implementations,
so they are not part of the record. The record is deterministic: two conforming verifiers produce the same bytes.

It is carried as an in-toto Statement v1 with predicate type PREDICATE_TYPE, and signed in a DSSE envelope, so that
in-toto and Sigstore tooling can store and check AMEP verdicts.
"""
from __future__ import annotations

import base64
import datetime
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .core import CAPABILITIES, canon, ed25519_strict_ok, parse_strict, verdict

PREDICATE_TYPE = "https://github.com/stafordtituss/amep/verdict/v0.3"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
SVR_TYPE = "https://in-toto.io/attestation/svr/v0.2"
SVR_PRESERVED = "AMEP_VERDICT_PRESERVED"
RULES_URI = "https://github.com/stafordtituss/amep/blob/main/spec/amep-v0.2.md"


def _result(r) -> dict:
    out = {"id": r.invocation, "outcome": r.outcome, "invariant": r.invariant, "blame": r.blame, "gaps": list(r.gaps)}
    if r.within_window:
        out["within_window"] = dict(r.within_window)
    if r.basis:   # spec 5.12.8 (v0.3.25)
        out["basis"] = list(r.basis)
    if r.with_notice:
        out["with_notice"] = True
    if r.blame_ref:   # spec 5.14.1 (v0.3.32)
        out["blame_ref"] = list(r.blame_ref)
    return out


def verdict_record(packet_bytes: bytes, keys: dict, results: list, verifier: dict | None = None) -> dict:
    """The predicate: the packet (by SHA-256 of the exact bytes evaluated), the key set (by SHA-256 of its JCS form),
    the capabilities the verifier implements (spec 10.8 and 16.1, v0.3.61), the packet verdict and every result.
    `verifier` ({"name", "version"}) is optional and informative."""
    v = verdict(results)
    rec = {
        "packet": {"sha256": hashlib.sha256(packet_bytes).hexdigest()},
        "keyset": {"sha256": hashlib.sha256(canon(keys)).hexdigest()},
        # spec 10.8 (v0.3.61): a relying party can check afterwards that the verifier implemented what the packet uses
        "capabilities": sorted(CAPABILITIES),
        "verdict": {"outcome": v.outcome, "invariant": v.invariant, "blame": v.blame, "gaps": list(v.gaps),
                    **({"blame_ref": list(v.blame_ref)} if v.blame_ref else {})},
        "results": [_result(r) for r in results],
    }
    if verifier:
        rec["verifier"] = dict(verifier)
    return rec


def _hex_digest(d) -> bool:
    return isinstance(d, dict) and bool(d) and \
        all(isinstance(v, str) and v and all(c in "0123456789abcdef" for c in v) for v in d.values())


def _check_subjects(subjects) -> list:
    """in-toto ResourceDescriptors for what a verdict is about: [{name and/or uri, digest: {alg: hex}}], none empty.
    An artifact is usually named (a commit); a stored record such as an APE session log is located by its uri."""
    if not isinstance(subjects, list) or not subjects:
        raise ValueError("subjects must be a non-empty list")
    out = []
    for s in subjects:
        if not isinstance(s, dict) or not _hex_digest(s.get("digest")) or \
                not any(isinstance(s.get(k), str) for k in ("name", "uri")) or \
                any(k in s and not isinstance(s[k], str) for k in ("name", "uri")):
            raise ValueError("each subject needs a name or a uri, and a digest of lowercase hex values")
        out.append({**{k: s[k] for k in ("name", "uri") if k in s}, "digest": dict(s["digest"])})
    return out


def _check_mandate(m) -> dict:
    """The mandate a verdict was judged against: {name, uri?, digest: {sha256: hex}}, the digest over the stored bytes."""
    if not isinstance(m, dict) or not isinstance(m.get("name"), str) or not m["name"] or \
            ("uri" in m and not isinstance(m["uri"], str)) or not _hex_digest(m.get("digest")) or \
            "sha256" not in m["digest"]:
        raise ValueError("mandate needs a name, an optional uri and a sha256 digest")
    return {**{k: m[k] for k in ("name", "uri") if k in m}, "digest": dict(m["digest"])}


def statement(packet_bytes: bytes, keys: dict, results: list, verifier: dict | None = None, subjects: list | None = None,
              mandate: dict | None = None) -> dict:
    """The in-toto Statement v1 for a verdict. Its subject is what the evaluated actions are about, when the caller
    names it (a commit, a release, a payment, or the session log an integration such as JFrog APE stores), with the
    packet's digest in the predicate as an input; otherwise the evaluated packet itself. Pass
    subjects=[{"name" or "uri": ..., "digest": {"sha256": hex}}] to name it. `mandate` ({name, uri, digest: {sha256}})
    names the mandate the packet was judged against; it is placed in the predicate, outside the verdict record."""
    rec = verdict_record(packet_bytes, keys, results, verifier)
    if mandate is not None:
        rec = {"mandate": _check_mandate(mandate), **rec}
    subject = [{"name": "amep-packet", "digest": {"sha256": rec["packet"]["sha256"]}}] if subjects is None else _check_subjects(subjects)
    return {"_type": STATEMENT_TYPE, "subject": subject, "predicateType": PREDICATE_TYPE, "predicate": rec}


def svr_statement(packet_bytes: bytes, keys: dict, results: list, verifier_id: str, time_created: str | None = None) -> dict:
    """The same verdict as an in-toto Simple Verification Result (SVR v0.2), for policy engines that consume SVRs.

    An SVR lists the properties that passed. The only AMEP property is AMEP_VERDICT_PRESERVED, present when the packet
    verdict is preserved; a violated or unresolved packet gets an SVR with no properties, and the AMEP verdict record
    (statement()) carries the outcome, blame and gaps. The policies are the key set and the AMEP evaluation rules.
    Unlike the verdict record, an SVR is not deterministic: it names its verifier and the time of verification."""
    if time_created is None:
        time_created = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    from . import SPEC_VERSION
    passed = verdict(results).outcome == "preserved"
    return {"_type": STATEMENT_TYPE,
            "subject": [{"name": "amep-packet", "digest": {"sha256": hashlib.sha256(packet_bytes).hexdigest()}}],
            "predicateType": SVR_TYPE,
            "predicate": {
                "verifier": {"id": verifier_id, "policies": [
                    {"name": "amep-keyset", "digest": {"sha256": hashlib.sha256(canon(keys)).hexdigest()}},
                    {"name": f"amep-{SPEC_VERSION}", "uri": RULES_URI},
                    # spec 10.8 (v0.3.61): the capabilities applied, by the SHA-256 of the JCS form of their sorted list
                    {"name": "amep-capabilities", "digest": {"sha256": hashlib.sha256(canon(sorted(CAPABILITIES))).hexdigest()}}]},
                "timeCreated": time_created,
                "properties": [SVR_PRESERVED] if passed else []}}


def _pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE pre-authentication encoding: "DSSEv1" SP len(type) SP type SP len(body) SP body."""
    t = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(payload), payload)


def sign_envelope(stmt: dict, signer, keyid: str) -> dict:
    """A DSSE envelope over the statement's JCS form. `signer` is an Ed25519 signing key object (it has .sign)."""
    payload = canon(stmt)
    sig = signer.sign(_pae(PAYLOAD_TYPE, payload))
    return {"payloadType": PAYLOAD_TYPE, "payload": base64.b64encode(payload).decode(),
            "signatures": [{"keyid": keyid, "sig": base64.b64encode(sig).decode()}]}


def verify_envelope(env: dict, public_keys: dict, predicate_types: tuple = (PREDICATE_TYPE,)) -> dict:
    """Check a DSSE envelope against {keyid: public key hex}; returns the statement. Raises ValueError otherwise.
    Only AMEP verdict statements are accepted unless `predicate_types` says otherwise, e.g. (PREDICATE_TYPE, SVR_TYPE).
    The same exact Ed25519 acceptance rule as for AMEP objects applies (spec 12.2)."""
    if env.get("payloadType") != PAYLOAD_TYPE:
        raise ValueError("not an in-toto payload")
    payload = base64.b64decode(env["payload"], validate=True)
    for s in env.get("signatures", []):
        x = public_keys.get(s.get("keyid"))
        if not x:
            continue
        sig = base64.b64decode(s["sig"], validate=True)
        pub = bytes.fromhex(x)
        if not ed25519_strict_ok(pub, sig):
            continue
        try:
            Ed25519PublicKey.from_public_bytes(pub).verify(sig, _pae(PAYLOAD_TYPE, payload))
        except InvalidSignature:
            continue
        stmt = parse_strict(payload.decode("utf-8"))
        if stmt.get("_type") != STATEMENT_TYPE or stmt.get("predicateType") not in predicate_types:
            raise ValueError(f"predicate type {stmt.get('predicateType')!r} is not one of {list(predicate_types)}")
        return stmt
    raise ValueError("no signature verifies with the given keys")


def capabilities_not_applied(record: dict, packet, keys: dict) -> list:
    """spec 10.8 and 16.1 (v0.3.61): the capabilities the packet requires or engages (by the members the registry gives,
    spec 19.12) that the verdict record doesn't list, sorted. Non-empty means the reading didn't apply those rules, so its
    `preserved` says nothing about them. A record from before v0.3.61 lists none, so everything the packet engages is named."""
    from .capabilities import engaged
    from .core import required_capabilities
    listed = set(record.get("capabilities") or [])
    wanted = set(engaged(packet, keys))
    if isinstance(packet, dict):
        req, bad = required_capabilities(packet)
        wanted |= set(req or ())
    return sorted(wanted - listed)
