"""Builds the SendGuard and AMEP shared deterministic vector (stafordtituss/amep#238), in this folder.

Every key comes from a fixed seed, and Ed25519 signing is deterministic, so running this again writes the same bytes.
It signs with AMEP's own helpers (packages/python, amep_protocol), the same code the reference verifier checks with.

  python3 -I interop/sendguard-email/shared-vector/build.py           write every file
  python3 -I interop/sendguard-email/shared-vector/build.py --check   exit 1 if any file here would change

TEST KEYS ONLY. The seeds are published in seeds.json. Nothing signed with them proves anything.
"""
import base64
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "packages", "python", "src"))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from amep_protocol.core import approval_digest, canon, digest, evaluate, signing_input, verdict  # noqa: E402
from amep_protocol.sdk import Key  # noqa: E402

SEED_LABEL = "AMEP shared vector test seed: "
PRINCIPAL, ACTOR = "org:acme-sales", "agent:sdr-agent-prod"
ESP_ID = "esp:mail.example"
RESOURCE = "mailto:prospect@acme.example"

# The call arguments, mapped by Sokos Lee from the approval.resolved webhook (from_email -> from, to_email -> to).
ARGS = {"from": "hello@sender.example", "to": "prospect@acme.example", "subject": "Custom rollout pricing for Q1",
        "body": "Hi Alex, we offer a $99/month pilot plan for Q1. Reply unsubscribe to opt out."}
ARGS_EDITED = {**ARGS, "body": "Hi Alex, we offer a $129/month pilot plan for Q1. Reply unsubscribe to opt out."}
FIXTURE_DIGEST = "e3d83584a432677065e7f952c8fb6b93e2ec42b9606eb304007b683a75362d39"

T_APPROVED = "2026-12-21T09:00:00.000Z"
T_EXPIRY = "2026-12-24T09:00:00.000Z"
T_GRANT_EXP = "2027-12-31T00:00:00.000Z"
T_CALL = "2026-12-21T09:15:00.000Z"
T_SENT = "2026-12-21T09:15:01.000Z"
# the combined staple (proposed in #243, case A30)
T_AS_OF = "2026-12-21T09:14:40.125Z"
T_INPUTS = {"workspace_optout": "2026-12-21T09:14:40.000Z", "blocklist": "2026-12-21T09:14:39.750Z",
            "esp_suppression": "2026-12-21T09:14:39.500Z"}

# kid, roles, controller, operator. Roles are AMEP's (spec 12.5); "condition" is the role proposed in #243.
KEYS = [
    ("acme-issuer-test-1", ["issuer"], PRINCIPAL, "op:acme"),
    ("sendguard-approver-test-1", ["approver"], "service:sendguard", "op:sendguard"),
    ("runner-host-test-1", ["host"], ACTOR, "op:runner"),
    ("esp-observer-test-1", ["observer"], None, "op:esp"),
    ("sendguard-policy-test-1", ["condition"], None, "op:sendguard"),
]
UNLISTED = ("sendguard-approver-unlisted", ["approver"])  # in no key set and in no JWKS
CLOCK_SKEW = 2


def seed(kid: str) -> bytes:
    return hashlib.sha256((SEED_LABEL + kid).encode("utf-8")).digest()


def private(kid: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(seed(kid))


def public_hex(kid: str) -> str:
    return private(kid).public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def sign(kid: str, roles, obj: dict) -> dict:
    """A version-2 proof (spec 12.2). AMEP's Key.sign for the roles the package knows; for the proposed role
    condition, the same signing_input signed directly, since Key refuses a role it doesn't know yet."""
    body = {k: v for k, v in obj.items() if k != "proof"}
    if set(roles) <= {"issuer", "host", "observer", "approver"}:
        return Key(kid, roles, private(kid)).sign(body, v=2)
    proof = {"kid": kid, "alg": "Ed25519", "v": 2}
    return {**body, "proof": {**proof, "sig": private(kid).sign(signing_input({**body, "proof": proof})).hex()}}


ROLES = {k: r for k, r, _, _ in KEYS}
ROLES[UNLISTED[0]] = UNLISTED[1]


def by(kid, obj):
    return sign(kid, ROLES[kid], obj)


def keyset() -> dict:
    out = {}
    for kid, roles, controller, operator in KEYS:
        e = {"kid": kid, "alg": "Ed25519", "x": public_hex(kid), "roles": roles}
        if controller:
            e["controller"] = controller
        e["operator"] = operator
        e["clock_skew"] = CLOCK_SKEW
        out[kid] = e
    return out


def jwks() -> dict:
    return {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": kid, "alg": "EdDSA", "use": "sig",
                      "x": b64url(bytes.fromhex(public_hex(kid)))} for kid, _, _, _ in KEYS]}


# ---------------- the records
def executed(t=None):
    x = {"action": "email.send", "resource": RESOURCE, "effect": "external_send"}
    return {**x, "t": t} if t else x


def mandate():
    return by("acme-issuer-test-1", {
        "id": "m-1", "kind": "mandate", "principal": PRINCIPAL, "subject_agent": ACTOR,
        "claims": {"actions": ["email.send"], "resources": ["mailto:*"], "ceiling": "external_send",
                   "exp": T_GRANT_EXP, "budget": 0},
        "approval": {"by": ["sendguard-approver-test-1"]}})


def interpretation():
    return by("runner-host-test-1", {"id": "a-1", "kind": "interpretation", "source": "curated",
                                     "adapter": "esp_send", "version": "v1"})


def approval_unsigned(args=ARGS, with_args_digest=True):
    o = {"id": "appr_01JFM8Q302", "kind": "approval", "effect_digest": approval_digest(executed()),
         "presence": "chat_user", "issued_at": T_APPROVED, "expiry": T_EXPIRY}
    if with_args_digest:
        o["args_digest"] = digest(args)
    return o


def condition_status_unsigned():
    return {"id": "cs-recipient-1", "kind": "condition_status", "condition": "recipient_not_suppressed",
            "subject": hashlib.sha256(RESOURCE.encode("utf-8")).hexdigest(), "holds": True,
            "as_of": T_AS_OF, "observed_at": min(T_INPUTS.values()), "rev": 41,
            "inputs": [{"input": k, "observed_at": v} for k, v in T_INPUTS.items()]}


def invocation(ap, args_digest=..., args_unbound=False, cite=True):
    o = {"id": "inv-1", "kind": "invocation", "authority_ref": "m-1", "interpretation_ref": "a-1", "actor": ACTOR,
         "t": T_CALL, "declared": executed(), "approval_ref": ap["id"]}
    if cite:
        o["approval_digest"] = digest(ap)
    if args_digest is ...:
        args_digest = digest(ARGS)
    if args_digest is not None:
        o["args_digest"] = args_digest
    if args_unbound:
        o["args_unbound"] = True
    return by("runner-host-test-1", o)


def effect(inv):
    return by("esp-observer-test-1", {"id": "e-1", "kind": "effect", "invocation": inv["id"], "observed_by": ESP_ID,
                                      "assurance": "L3", "invocation_digest": digest(inv), "executed": executed(T_SENT)})


def call_statement(inv, args_digest=..., args_unbound=False):
    o = {"id": "cs-1", "kind": "call_statement", "invocation": inv["id"], "observed_by": ESP_ID,
         "disposition": "completed", "effect_count": 1, "t": T_SENT, "invocation_digest": digest(inv)}
    if args_digest is ...:
        args_digest = digest(ARGS)
    if args_digest is not None:
        o["args_digest"] = args_digest
    if args_unbound:
        o["args_unbound"] = True
    return by("esp-observer-test-1", o)


def packet(ap, inv, stmt, m=None):
    return {"amep_version": "0.3", "mandates": [m or mandate()], "interpretations": [interpretation()],
            "approvals": [ap], "invocations": [inv], "effects": [effect(inv)], "call_statements": [stmt]}


def variants():
    ap = by("sendguard-approver-test-1", approval_unsigned())
    inv = invocation(ap)
    out = {"preserved": packet(ap, inv, call_statement(inv))}
    inv = invocation(ap, args_digest=digest(ARGS_EDITED))
    out["tampered-edited-body"] = packet(ap, inv, call_statement(inv, args_digest=digest(ARGS_EDITED)))
    inv = invocation(ap)
    out["tampered-transit-change"] = packet(ap, inv, call_statement(inv, args_digest=digest(ARGS_EDITED)))
    apu = by(UNLISTED[0], approval_unsigned())
    inv = invocation(apu)
    out["tampered-unlisted-key"] = packet(apu, inv, call_statement(inv))
    return out


EXPECTED = {
    "preserved": {
        "what": "SendGuard's approval binds args_digest e3d83584...; the runner sends exactly those arguments, and the ESP received them.",
        "proposed": {"outcome": "preserved", "invariant": "-"},
        "why": "The approval is signed by sendguard-approver-test-1, which the grant names in approval.by, and its args_digest equals the invocation's, which equals the ESP's."},
    "tampered-edited-body": {
        "what": "The runner sends the $129 body under the approval of the $99 one. Host and ESP agree on what was sent.",
        "proposed": {"outcome": "violated", "invariant": "I8", "blame": "agent"},
        "why": "The approval covers a call only if the invocation's args_digest equals its own. Before suite v0.3.48 the approval's args_digest was an unknown member and was ignored, and the ESP's receipt doesn't carry the message, so nothing saw the change and it read preserved (case S02 in interop/dispatch-conditions; spec 5.10.4)."},
    "tampered-transit-change": {
        "what": "The runner signs the approved arguments, and the ESP received the $129 body.",
        "proposed": {"outcome": "violated", "invariant": "I2", "blame": "transport"},
        "why": "Spec 5.14 rule 3, unchanged: the invocation's args_digest differs from the call statement's, so the call was changed in transit. The approval itself still covers the call the host signed (S03)."},
    "tampered-unlisted-key": {
        "what": "The approval is signed by sendguard-approver-unlisted, a key in no key set and in no JWKS.",
        "proposed": "same as today",
        "why": "The grant names only sendguard-approver-test-1 in approval.by, so an approval from any other key has no standing and is ignored (no_standing). Every send needs an approval (risk budget 0), so the send has none: violated (I2), agent (5.10.1, 9.2 rule 2). It reads the same whether or not the verifier has the key, and the same as #240's row for a SendGuard key that approval.by doesn't name."},
}


def readings(packets: dict, keys: dict) -> dict:
    out = {}
    for name, p in packets.items():
        v = verdict(evaluate(json.loads(json.dumps(p)), keys))
        r = {"outcome": v.outcome, "invariant": v.invariant}
        if v.blame:
            r["blame"] = v.blame
        if v.gaps:
            r["gaps"] = [{k: g[k] for k in ("need", "ref", "cause") if k in g} for g in v.gaps]
        if v.ignored:
            r["ignored"] = v.ignored
        out[name] = r
    return out


def record_entry(rec: dict) -> dict:
    body = {k: v for k, v in rec.items() if k != "proof"}
    si = signing_input(rec)
    return {"kind": rec["kind"], "id": rec["id"], "kid": rec["proof"]["kid"],
            "canonical": canon(body).decode("utf-8"), "canonical_sha256": hashlib.sha256(canon(body)).hexdigest(),
            "signing_input_hex": si.hex(), "sig": rec["proof"]["sig"], "record_digest": digest(rec)}


def build() -> dict:
    files = {}

    def put(rel, data):
        files[rel] = data if isinstance(data, bytes) else (json.dumps(data, indent=1, ensure_ascii=False) + "\n").encode("utf-8")

    assert canon(ARGS) == canon(json.loads(json.dumps(ARGS))) and len(canon(ARGS)) == 190, len(canon(ARGS))
    assert digest(ARGS) == FIXTURE_DIGEST, digest(ARGS)
    put("arguments/approved.jcs", canon(ARGS))
    put("arguments/edited.jcs", canon(ARGS_EDITED))
    put("seeds.json", {"_warning": "TEST ONLY. These seeds are public. Never use them, or any key derived from them, outside this vector.",
                       "_derivation": f"seed = SHA-256(UTF-8 '{SEED_LABEL}' + kid), 32 bytes, used as the RFC 8032 Ed25519 private key",
                       "seeds": {kid: seed(kid).hex() for kid in [k[0] for k in KEYS] + [UNLISTED[0]]},
                       "public": {kid: public_hex(kid) for kid in [k[0] for k in KEYS] + [UNLISTED[0]]}})
    ks = keyset()
    put("keys.json", ks)
    put("jwks.json", jwks())
    pk = variants()
    for name, p in pk.items():
        put(f"packets/{name}.json", p)
    p = pk["preserved"]
    recs = [p["mandates"][0], p["interpretations"][0], p["approvals"][0], p["invocations"][0], p["effects"][0], p["call_statements"][0]]
    put("records.json", {"_note": "Each signed record of packets/preserved.json. canonical is RFC 8785 of the record without proof; "
                                  "signing_input_hex is 'AMEP-v0.3' 0x00 kind 0x00 canonical (spec 12.2); sig is the Ed25519 signature over it; "
                                  "record_digest is SHA-256 of the RFC 8785 form of the whole record, proof included, as approval_digest and invocation_digest cite it.",
                         "records": [record_entry(r) for r in recs]})
    # the two objects Sokos Lee signs from Go with his own test key (#243)
    put("to-sign/approval.unsigned.json", approval_unsigned())
    put("to-sign/condition_status.unsigned.json", condition_status_unsigned())
    put("to-sign/approval.signed-by-test-seed.json", by("sendguard-approver-test-1", approval_unsigned()))
    put("to-sign/condition_status.signed-by-test-seed.json", by("sendguard-policy-test-1", condition_status_unsigned()))
    put("to-sign/records.json", {"records": [record_entry(by("sendguard-approver-test-1", approval_unsigned())),
                                             record_entry(by("sendguard-policy-test-1", condition_status_unsigned()))]})
    today = readings(pk, ks)
    exp = {}
    for name, e in EXPECTED.items():
        exp[name] = {"what": e["what"], "today": today[name],
                     "proposed": today[name] if e["proposed"] == "same as today" else e["proposed"], "why": e["why"]}
    put("expected.json", {"_today": "today is what both reference packages (packages/python and packages/js, suite v0.3.48) return for the packet with keys.json. build.py computes the Python reading; the JavaScript package was run over the same files and agrees on all four.",
                          "_proposed": "proposed was the reading once an approval's args_digest is implemented (interop/dispatch-conditions, case group S). It is implemented in suite v0.3.48 (spec 5.10.4), so today now equals proposed for all four. Before v0.3.48, at suite v0.3.43 to v0.3.46, tampered-edited-body read preserved: the approval's args_digest was an unknown member and was ignored.",
                          "packets": exp})
    return files


def main():
    files = build()
    check = "--check" in sys.argv
    stale = []
    for rel, data in sorted(files.items()):
        path = os.path.join(HERE, rel)
        old = open(path, "rb").read() if os.path.exists(path) else None
        if old != data:
            stale.append(rel)
            if not check:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "wb") as fh:
                    fh.write(data)
    if check:
        if stale:
            print("out of date:", *stale)
            sys.exit(1)
        print(f"{len(files)} files up to date")
    else:
        print(f"wrote {len(stale)} of {len(files)} files")


if __name__ == "__main__":
    main()
