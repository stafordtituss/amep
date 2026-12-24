"""Build AMEP packets from ADAE's published delegation and revocation cases (rules T1 to T11 in TRANSLATION.md).

Run from the repository root, with a checkout of https://github.com/danielcarredano/ADAE at the pinned commit:
  python3 -I interop/adae/adapter.py PATH-TO-ADAE
Writes packets/<suite>/<case>.json (the packet, as text) and <case>.keys.json (its key set) next to this file, for every
case expected.json gives an AMEP reading. Runs no verifier. Keys are deterministic TEST keys; never use them for anything else.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..", "..")
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey  # noqa: E402

from amep_protocol.core import canon, digest, signing_input  # noqa: E402

PIN = "25b2abe82653c729d410923aba31396ae247e5e2574c3997805d1ae4c77e8c83"
ADAE_FIELDS = {"version", "id", "root_id", "parent_digest", "hop", "issuer", "issuer_key_id", "delegatee", "audience", "actions",
               "resources", "not_before", "expires_at", "max_hops", "max_calls", "max_spend_minor", "currency", "delegatee_signing_key"}
OBSERVER = "service:payments-api"
# T12, added after the first run: ADAE's cases are judged on one frozen, verifier-controlled clock, so every key declares
# a clock bound of 0 (spec 5.12.2). Without it AMEP applies its default bound between operators' clocks (results-first-run.json).
CLOCK_SKEW = 0


# ---------------- keys and signing (T3, T4, T11) ----------------
def ub(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def jcs(obj) -> bytes:
    c = canon(obj, strict=False)
    return c if isinstance(c, bytes) else c.encode()


class Key:
    """An AMEP test key. From an ADAE JWK it is derived from the JWK's public key (T3); otherwise from a label."""

    def __init__(self, label: str):
        seed = hashlib.sha256(f"adae-cross-reading/1:{label}".encode()).digest()
        self.sk = Ed25519PrivateKey.from_private_bytes(seed)
        self.x = self.sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

    def sign(self, body: dict, kid: str, alg: str = "Ed25519", valid: bool = True) -> dict:
        body = {k: v for k, v in body.items() if k != "proof"}
        proof = {"kid": kid, "alg": alg, "v": 2}
        try:
            sig = self.sk.sign(signing_input({**body, "proof": proof})).hex()
        except Exception:                       # a body AMEP can't canonicalize (an unsafe integer): no valid signature exists
            sig, valid = "00" * 64, True
        if not valid:
            sig = ("1" if sig[0] != "1" else "2") + sig[1:]
        return {**body, "proof": {**proof, "sig": sig}}


def is_ed25519(jwk) -> bool:
    try:
        return isinstance(jwk, dict) and jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519" and len(ub(jwk["x"])) == 32
    except Exception:
        return False


def amep_key(jwk) -> Key:
    return Key("x:" + jwk["x"])


def entry(jwk, roles, controller) -> dict:
    """A key-set entry for an ADAE JWK (T3). A JWK that isn't an Ed25519 OKP key keeps its kty as alg."""
    e = {"kid": jwk["kid"], "roles": roles, "controller": controller, "operator": controller, "clock_skew": CLOCK_SKEW}
    if is_ed25519(jwk):
        return {**e, "alg": "Ed25519", "x": amep_key(jwk).x}
    return {**e, "alg": str(jwk.get("kty")), "x": amep_key(jwk).x if isinstance(jwk.get("x"), str) else ""}


def label_entry(k: Key, kid, roles, controller, **extra) -> dict:
    return {"kid": kid, "alg": "Ed25519", "x": k.x, "roles": roles, "controller": controller, "operator": controller,
            "clock_skew": CLOCK_SKEW, **extra}


def verifies(jwk, message: bytes, sig: bytes) -> bool:
    if not is_ed25519(jwk):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(ub(jwk["x"])).verify(sig, message)
        return True
    except Exception:
        return False


def actual_signer(candidates: dict, message: bytes, sig_b64: str):
    """The ADAE key in the case that verifies the signature, if any (T4, T8)."""
    try:
        sig = ub(sig_b64)
    except Exception:
        return None
    for jwk in candidates.values():
        if verifies(jwk, message, sig):
            return jwk
    return None


# ---------------- times (T2) ----------------
def iso(t) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_exp(expires_at) -> str:
    """ADAE's window excludes expires_at, so AMEP's last instant is 1 ms before it (spec 7.4)."""
    return datetime.fromtimestamp(expires_at - 1, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + ".999Z"


def money(minor) -> str:
    return f"{minor // 100}.{minor % 100:02d}"


# ---------------- delegation chains (T1, T2, T5, T6) ----------------
def env_digest(env) -> str:
    return hashlib.sha256(jcs(env)).hexdigest()


def claims(p) -> dict:
    return {
        "actions": [a.replace(":", ".", 1) for a in p["actions"]],
        "resources": list(p["resources"]),
        "audiences": list(p["audience"]),
        "nbf": iso(p["not_before"]),
        "exp": iso_exp(p["expires_at"]),
        "depth": p["max_hops"] - p["hop"],
        "ceiling": "financial",
        "limits": [{"unit": f"iso4217:{p['currency']}", "per_call": money(p["max_spend_minor"])}],
    }


def chain_packet(chain, trusted_root_keys, action, resource, audience, now, revocations=(), extra_keys=None):
    """A packet for a call under an ADAE chain, and its key set."""
    root_issuer = chain[0]["payload"]["issuer"] if chain else "-"
    keys = {kid: entry(jwk, ["issuer"], root_issuer) for kid, jwk in trusted_root_keys.items()}
    candidates = dict(trusted_root_keys)
    for env in chain:
        k = env["payload"].get("delegatee_signing_key")
        if isinstance(k, dict) and "kid" in k:
            keys.setdefault(k["kid"], entry(k, ["issuer", "host"], env["payload"]["delegatee"]))
            candidates.setdefault(k["kid"], k)
    keys.update(extra_keys or {})
    by_digest = {env_digest(env): env["payload"]["id"] for env in chain}
    mandates, delegations = [], []
    for n, env in enumerate(chain):
        p = env["payload"]
        unknown = {k: v for k, v in p.items() if k not in ADAE_FIELDS}
        if n == 0:
            body = {"id": p["id"], "kind": "mandate", "principal": p["issuer"], "issuer": p["issuer"], "subject_agent": p["delegatee"]}
        else:
            pd = p.get("parent_digest")
            body = {"id": p["id"], "kind": "delegation", "parent": by_digest.get(pd, f"adae-digest:{pd}"), "delegate": p["delegatee"]}
        body = {**body, "claims": claims(p), **unknown, "x-adae": env}
        signer = actual_signer(candidates, jcs(p), env["signature"])
        key = amep_key(signer) if signer else Key("unsigned:" + p["id"])
        (mandates if n == 0 else delegations).append(key.sign(body, kid=p["issuer_key_id"], valid=signer is not None))
    last = chain[-1]["payload"]
    holder_key = last.get("delegatee_signing_key") or {}
    host = amep_key(holder_key) if is_ed25519(holder_key) else Key("unusable:" + str(holder_key.get("kid")))
    host_kid = holder_key.get("kid", "-")
    act = action.replace(":", ".", 1)
    cls = "financial" if act == "payment.create" else "read"
    interp = host.sign({"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "adae_request", "version": "1"}, kid=host_kid)
    inv = host.sign({"id": "i-1", "kind": "invocation", "authority_ref": last["id"], "interpretation_ref": "a-1", "actor": last["delegatee"],
                     "t": iso(now), "declared": {"action": act, "resource": resource, "effect": cls}}, kid=host_kid)
    executed = {"action": act, "resource": resource, "effect": cls, "audience": audience, "released": [], "t": iso(now)}
    if cls == "financial":
        executed["value"] = {"amount": "0.01", "unit": f"iso4217:{last['currency']}"}
    obs = Key("observer:" + OBSERVER)
    keys[OBSERVER] = label_entry(obs, OBSERVER, ["observer"], OBSERVER)
    eff = obs.sign({"id": "e-1", "kind": "effect", "invocation": "i-1", "observed_by": OBSERVER, "assurance": "L3",
                    "invocation_digest": digest(inv), "executed": executed}, kid=OBSERVER)
    packet = {"amep_version": "0.3", "mandates": mandates, "delegations": delegations, "interpretations": [interp],
              "invocations": [inv], "effects": [eff]}
    if revocations:
        packet["revocations"] = list(revocations)
    return packet, keys, candidates, by_digest


def text(packet) -> str:
    return json.dumps(packet, indent=1, ensure_ascii=False)


# ---------------- revocation requests (T8) ----------------
def request_packet(req_jws, chain, trusted_root_keys, now):
    h64, p64, s64 = req_jws.split(".")
    header, payload = json.loads(ub(h64)), json.loads(ub(p64))
    last = chain[-1]["payload"]
    probe = ("payment:read" if "payment:read" in last["actions"] else last["actions"][0], last["resources"][0], last["audience"][0])
    packet, keys, candidates, by_digest = chain_packet(chain, trusted_root_keys, *probe, now)
    signer = actual_signer(candidates, f"{h64}.{p64}".encode(), s64)
    rev = {"id": "r-1", "kind": "revocation", "target": by_digest.get(payload["subject_digest"], payload["subject_digest"]),
           "t": iso(payload["effective_at"]), "reason": payload["reason_code"]}
    alg = "Ed25519" if header.get("alg") == "EdDSA" else str(header.get("alg"))
    key = amep_key(signer) if signer else Key("unsigned:r-1")
    packet["revocations"] = [key.sign(rev, kid=header.get("kid", "-"), alg=alg, valid=signer is not None)]
    return text(packet), keys


# ---------------- revocation events (T9) ----------------
EV_NOW = 1796242741                       # 2026-12-02T20:19:01Z, the fixed `now` of the Go request suite


def event_packet(mutation):
    root, a, b = Key("event:root"), Key("event:agent-a"), Key("event:agent-b")
    auth, other = Key("event:revocation-authority-1"), Key("event:other-authority")
    keys = {"root-key": label_entry(root, "root-key", ["issuer"], "org:acme"),
            "agent-a-key": label_entry(a, "agent-a-key", ["issuer", "host"], "agent:a",
                                       lifecycle={"by": ["revocation-authority-1"]}),
            "agent-b-key": label_entry(b, "agent-b-key", ["issuer", "host"], "agent:b"),
            "revocation-authority-1": label_entry(auth, "revocation-authority-1", ["issuer"], "urn:example:revocation-authority"),
            OBSERVER: label_entry(Key("observer:" + OBSERVER), OBSERVER, ["observer"], OBSERVER)}
    grant = {"actions": ["payment.read"], "resources": ["account:123"], "audiences": ["payments-api"],
             "nbf": iso(EV_NOW - 3600), "exp": iso(EV_NOW + 3600), "ceiling": "financial"}
    m = root.sign({"id": "m-1", "kind": "mandate", "principal": "org:acme", "issuer": "org:acme", "subject_agent": "agent:a",
                   "claims": {**grant, "depth": 1}}, kid="root-key")
    d = a.sign({"id": "d-1", "kind": "delegation", "parent": "m-1", "delegate": "agent:b", "claims": {**grant, "depth": 0}}, kid="agent-a-key")
    interp = b.sign({"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "adae_request", "version": "1"}, kid="agent-b-key")
    inv = b.sign({"id": "i-1", "kind": "invocation", "authority_ref": "d-1", "interpretation_ref": "a-1", "actor": "agent:b",
                  "t": iso(EV_NOW), "declared": {"action": "payment.read", "resource": "account:123", "effect": "read"}}, kid="agent-b-key")
    eff = Key("observer:" + OBSERVER).sign({"id": "e-1", "kind": "effect", "invocation": "i-1", "observed_by": OBSERVER, "assurance": "L3",
                                            "invocation_digest": digest(inv), "executed": {"action": "payment.read", "resource": "account:123",
                                            "effect": "read", "audience": "payments-api", "released": [], "t": iso(EV_NOW)}}, kid=OBSERVER)
    rev = {"id": "r-1", "kind": "revocation", "target": "d-1", "t": iso(EV_NOW - 1), "reason": "authority_withdrawn"}
    kid, alg, signer, valid = "revocation-authority-1", "Ed25519", auth, True
    if mutation == "forged_signature":
        valid = False
    elif mutation == "untrusted_authority_key":
        signer = other
    elif mutation == "wrong_algorithm":
        alg = "HS256"
    elif mutation == "authority_key_id_mismatch":
        kid = "unregistered-authority"
    elif mutation == "subject_digest_substitution":
        rev["target"] = "sha256:" + "b" * 64
    elif mutation == "future_effective_at":
        rev["t"] = iso(EV_NOW + 60)
    elif mutation == "invalid_subject_digest":
        rev["target"] = "bad"
    elif mutation == "invalid_reason_code":
        rev["reason"] = "Bad Reason"
    elif mutation == "unknown_payload_extension":
        rev["x-test-extension"] = {"version": 1}
    r = signer.sign(rev, kid=kid, alg=alg, valid=valid)
    if mutation == "short_signature":
        r["proof"]["sig"] = "00"
    packet = {"amep_version": "0.3", "mandates": [m], "delegations": [d], "interpretations": [interp], "invocations": [inv],
              "effects": [eff], "revocations": [r]}
    t = text(packet)
    if mutation == "duplicate_payload_member":
        t = t.replace('"kind": "revocation",', '"kind": "revocation",\n   "kind": "revocation",', 1)
        assert t.count('"kind": "revocation"') == 2
    return t, keys


# ---------------- the cascade profile (T10) ----------------
def cascade_packet(case):
    parents, deps, revs = case["delegation_parents"], case["dependency_index"], case["verified_revocations"]
    target, now = case["target"], case["now_epoch"]
    signed_by = {g: kid for kid, gs in deps.items() for g in gs}           # grant -> the issuer key (digest) that signed it
    holder = {g: f"agent:holder-{g[:4]}" for g in parents}
    keys, kobj = {}, {}

    def key_for(kid, controller, roles):
        kobj.setdefault(kid, Key("cascade:" + kid))
        keys.setdefault(kid, label_entry(kobj[kid], kid, roles, controller))
        return kobj[kid]

    for kid in deps:
        key_for(f"issuer-key-{kid[:4]}", f"org:root-{kid[:4]}", ["issuer"])
    auth = key_for("authority", "authority", ["issuer"])
    grant = {"actions": ["payment.read"], "resources": ["account:123"], "ceiling": "financial", "exp": iso(4102444800)}
    mandates, delegations = [], []
    for g, parent in parents.items():
        if parent is None:
            kid = f"issuer-key-{signed_by[g][:4]}" if g in signed_by else f"root-key-{g[:4]}"
            principal = keys[kid]["controller"] if kid in keys else f"org:root-{g[:4]}"
            k = key_for(kid, principal, ["issuer"])
            mandates.append(k.sign({"id": g, "kind": "mandate", "principal": principal, "subject_agent": holder[g], "claims": grant}, kid=kid))
        else:
            kid = f"holder-key-{parent[:4]}"
            k = key_for(kid, holder[parent], ["issuer", "host"])
            delegations.append(k.sign({"id": g, "kind": "delegation", "parent": parent, "delegate": holder[g], "claims": grant}, kid=kid))
    revocations = []
    for r in revs:
        if r["subject_type"] == "issuer_key":
            keys[f"issuer-key-{r['subject_digest'][:4]}"]["revoked_at"] = iso(r["effective_at"])
        elif r["subject_type"] == "delegation":
            g = r["subject_digest"]
            signer_kid = f"holder-key-{parents[g][:4]}" if parents.get(g) else f"root-key-{g[:4]}"
            if signer_kid in keys:
                keys[signer_kid]["lifecycle"] = {"by": ["authority"]}
            revocations.append(auth.sign({"id": r["jti"], "kind": "revocation", "target": g, "t": iso(r["effective_at"]),
                                          "reason": r["reason_code"]}, kid="authority"))
        else:
            raise ValueError(r["subject_type"])
    hk = key_for(f"holder-key-{target[:4]}", holder[target], ["issuer", "host"])
    hkid = f"holder-key-{target[:4]}"
    interp = hk.sign({"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "adae_request", "version": "1"}, kid=hkid)
    inv = hk.sign({"id": "i-1", "kind": "invocation", "authority_ref": target, "interpretation_ref": "a-1", "actor": holder[target],
                   "t": iso(now), "declared": {"action": "payment.read", "resource": "account:123", "effect": "read"}}, kid=hkid)
    obs = key_for(OBSERVER, OBSERVER, ["observer"])
    eff = obs.sign({"id": "e-1", "kind": "effect", "invocation": "i-1", "observed_by": OBSERVER, "assurance": "L3",
                    "invocation_digest": digest(inv), "executed": {"action": "payment.read", "resource": "account:123", "effect": "read",
                                                                   "released": [], "t": iso(now)}}, kid=OBSERVER)
    packet = {"amep_version": "0.3", "mandates": mandates, "delegations": delegations, "interpretations": [interp],
              "invocations": [inv], "effects": [eff]}
    if revocations:
        packet["revocations"] = revocations
    return text(packet), keys


# ---------------- the cases ----------------
def slug(cid: str) -> str:
    return cid.replace("/", "__")


def build(adae: str):
    exp = json.load(open(os.path.join(HERE, "expected.json"), encoding="utf-8"))
    wanted = {(c["file"], c["id"]) for c in exp["cases"] if c["amep_expected"] is not None}
    load = lambda f: json.load(open(os.path.join(adae, f), encoding="utf-8"))  # noqa: E731
    out = {}

    f = "conformance/delegation-v1.json"
    d = load(f)
    for c in d["cases"]:
        if (f, c["id"]) in wanted:
            i = {**d["defaults"], **c["input"]}
            p, k, _, _ = chain_packet(i["chain"], i["trusted_root_keys"], i["required_action"], i["required_resource"],
                                      i["expected_audience"], i["now"])
            out[("delegation-v1", c["id"])] = (text(p), k)

    f = "conformance/revocation-v1.json"
    d = load(f)
    for c in d["cases"]:
        if (f, c["id"]) in wanted:
            out[("revocation-v1", c["id"])] = cascade_packet({**d["defaults"], **c["input"]})

    for f, suite in (("conformance/vectors/delegation.json", "vectors"), ("conformance/vectors/attenuation.json", "vectors")):
        for c in load(f):
            if (f, c["id"]) in wanted:
                i = c["input"]
                p, k, _, _ = chain_packet(i["chain"], i["trusted_root_keys"], i["action"], i["resource"], i["audience"], c["now"])
                out[(suite, c["id"])] = (text(p), k)

    f = "conformance/vectors/revocation.json"
    for c in load(f):
        if (f, c["id"]) in wanted:
            i = c["input"]
            out[("vectors", c["id"])] = request_packet(i["request"], i["scope_chain"], i["trusted_root_keys"], c["now"])

    f = "interop/go/testdata/revocation_request_v1.json"
    for c in load(f)["cases"]:
        if (f, c["id"]) in wanted:
            i = c["input"]
            now = int(datetime.fromisoformat(i["now"]).timestamp())
            out[("go-revocation-request", c["id"])] = request_packet(i["compact_jws"], i["scope_chain"], i["trusted_root_keys"], now)

    f = "interop/go/testdata/revocation_event_v1.json"
    mutations = {c["id"]: c["mutation"] for c in load(f)["cases"]}
    for cid, mut in mutations.items():
        if (f, cid) in wanted:
            out[("go-revocation-event", cid)] = event_packet(mut)

    missing = {cid for _, cid in wanted} - {cid for _, cid in out}
    assert not missing, missing
    return out


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    adae = sys.argv[1]
    head = subprocess.run(["git", "-C", adae, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if head != PIN:
        print(f"ADAE checkout is at {head or '?'}, not the pinned {PIN}")
        return 1
    out = build(adae)
    pdir = os.path.join(HERE, "packets")
    for sub in (os.listdir(pdir) if os.path.isdir(pdir) else []):          # remove earlier packets, file by file
        for f in os.listdir(os.path.join(pdir, sub)):
            if f.endswith(".json"):
                os.remove(os.path.join(pdir, sub, f))
    for (suite, cid), (t, keys) in sorted(out.items()):
        os.makedirs(os.path.join(pdir, suite), exist_ok=True)
        with open(os.path.join(pdir, suite, slug(cid) + ".json"), "w", encoding="utf-8") as fh:
            fh.write(t + "\n")
        with open(os.path.join(pdir, suite, slug(cid) + ".keys.json"), "w", encoding="utf-8") as fh:
            json.dump(keys, fh, indent=1)
    print(f"{len(out)} packets written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
