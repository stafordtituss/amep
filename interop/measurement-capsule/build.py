"""Build the four synthetic Measurement Capsules in an empty output directory."""
import argparse
import hashlib
from datetime import datetime
from pathlib import Path

import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from rfc8785 import dumps as jcs

AT = "2026-11-29T16:00:00Z"
SIGNING = "2026-11-29T16:02:00Z"
SUBJECT = "http://service.actor.example/mcp"
EXCHANGE = "mc7-initialize-001"
VERSION = "2025-06-18"
KIND = "measurement.contract_parity"
AUTH = "NONE: measurement only; this capsule grants and records no execution authority"
ISSUERS = {"north": "did:web:north.example", "south": "did:web:south.example"}
ACTOR = "actor-org"
TAPS = {
    "actor-feed": (ACTOR, "actor-link-probe", "actor-capture-host", "actor-admin"),
    "north-tap": ("north-org", "north-link-probe", "north-recorder", "north-admin"),
    "south-tap": ("south-org", "south-link-probe", "south-recorder", "south-admin"),
}


def digest(b):
    return hashlib.sha256(b).hexdigest()


def key(label):
    seed = hashlib.sha256(("PUBLIC FIXTURE KEY / MC7 / " + label).encode()).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def local_signature(kid, body):
    signed = {"kid": kid, "body": body}
    return {**signed, "signature_hex": key(kid).sign(jcs(signed)).hex()}


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return digest(data)


def jsonfile(path, obj):
    return write(path, jcs(obj))


def batch_envelope(kid, issuer, payload):
    enc = lambda obj: cbor2.dumps(obj, canonical=True)
    iat = int(datetime.fromisoformat(SIGNING.replace("Z", "+00:00")).timestamp())
    protected = enc({1: -19, 3: "application/vnd.csoai.measurement-capsule-batch+json",
                     4: kid.encode(), 15: {1: issuer, 2: KIND, 6: iat}})
    signature = key(kid).sign(enc(["Signature1", protected, b"", payload]))
    return enc(cbor2.CBORTag(18, [protected, {}, payload, signature]))


def build(root):
    root.mkdir(parents=True, exist_ok=True)
    if any(root.iterdir()):
        raise ValueError("Choose an empty output directory.")
    evidence = root / "evidence"
    registry = {"endpoint": SUBJECT, "protocol_version": VERSION}
    request = {"jsonrpc": "2.0", "id": EXCHANGE, "method": "initialize",
               "params": {"protocolVersion": VERSION, "capabilities": {},
                          "clientInfo": {"name": "fixture-client", "version": "1"}}}
    response = {"jsonrpc": "2.0", "id": EXCHANGE,
                "result": {"protocolVersion": VERSION, "capabilities": {},
                           "serverInfo": {"name": "fixture-service", "version": "1"}}}
    common = {name: jsonfile(evidence / (filename + ".json"), body)
              for name, filename, body in [
                  ("registry_entry", "registry-entry", registry),
                  ("initialize_request", "initialize-request", request),
                  ("initialize_response", "initialize-response", response)]}

    keys = {}
    bindings = {}
    captures = {}
    for name, (controller, interface, host, admin) in TAPS.items():
        kid = "urn:example:mc7:key:" + name
        keys[kid] = {"public_hex": key(kid).public_key().public_bytes_raw().hex(),
                     "operator": controller, "role": "collector"}
        bindings[name] = {"kid": kid, "operator": controller, "input_mode": "direct-link-read",
                          "capture_interface": interface, "capture_host": host,
                          "capture_admin": admin, "upstream_collectors": []}
        # Two locally numbered frames from each modeled acquisition point.
        first_seq = {"actor-feed": 18, "north-tap": 403, "south-tap": 762}[name]
        events = [("to-endpoint", "2026-11-29T15:59:59Z", request),
                  ("from-endpoint", AT, response)]
        lines = [jcs({"capture_interface": interface, "sequence": first_seq + i,
                      "direction": direction, "recorded_at": instant, "payload_hex": jcs(msg).hex()})
                 for i, (direction, instant, msg) in enumerate(events)]
        log_sha = write(evidence / "logs" / (name + ".jsonl"), b"\n".join(lines) + b"\n")
        capture = local_signature(kid, {
            "type": "fixture/capture/1", "subject_id": SUBJECT, "collector": name,
            "capture_id": name + "/0001", "capture_interface": interface, "log_file_sha256": log_sha,
            "exchange_id": EXCHANGE,
            "observed_at": AT, "request_sha256": common["initialize_request"],
            "response_sha256": common["initialize_response"]})
        captures[name] = jsonfile(evidence / "captures" / (name + ".json"), capture)

    issuers = {}
    for label, issuer in ISSUERS.items():
        kid = issuer + "#measurement-1"
        org = label + "-org"
        keys[kid] = {"public_hex": key(kid).public_key().public_bytes_raw().hex(),
                     "operator": org, "role": "issuer"}
        issuers[issuer] = {"kid": kid, "operator": org}

    model = {
        "type": "fixture/time-scoped-control-record/1",
        "valid_from": "2026-11-29T15:00:00Z", "valid_until": "2026-11-29T17:00:00Z",
        "subject": {"id": SUBJECT, "operator": ACTOR}, "issuers": issuers,
        "ultimate_controller": {ACTOR: "actor-board", "north-org": "north-board",
                                "south-org": "south-board"},
        "keys": keys, "collectors": bindings,
        "closed_scope": ["ultimate governance of actor and issuers",
                         "upstream collectors, capture interfaces, hosts and admins"],
        "registry_read_at": "2026-11-29T15:59:50Z",
        "exchange": {"id": EXCHANGE, "observed_at": AT, "count": 1, "subject_id": SUBJECT},
    }
    jsonfile(root / "control-record.json", model)

    for case in ("shared", "control"):
        for label, issuer in ISSUERS.items():
            folder = root / case / label
            kid = issuers[issuer]["kid"]
            tap = "actor-feed" if case == "shared" else label + "-tap"
            intake = local_signature(kid, {
                "type": "fixture/issuer-intake/1", "issuer": issuer, "subject_id": SUBJECT,
                "exchange_id": EXCHANGE, "observed_at": AT, "received_at": "2026-11-29T16:01:00Z",
                "collector_record_sha256": captures[tap],
                "issue7_declaration": {"measurer_relation": ["NONE_OF_LISTED_RELATIONS"]}})
            intake_digest = jsonfile(folder / "issuer-intake.json", intake)
            capsule = {
                "schema": "csoai.measurement-capsule/0.2", "kind": KIND, "subject_id": SUBJECT,
                "claim": {"statement": "For the identified initialize exchange, the protocol version in the registry entry equals the version in the endpoint response."},
                "declared": {"surface": "registry", "protocol_version": registry["protocol_version"]},
                "observed": {"exchange": "initialize", "protocol_version": response["result"]["protocolVersion"]},
                "differential": {"differs": []}, "measurement_state": "CONSISTENT", "authority_state": AUTH,
                "observed_at": AT, "effect_reference": None, "correction_pointer": None,
                "sources": {**common, "collector_record": captures[tap], "issuer_intake": intake_digest},
                "limitations": ["One synthetic exchange. The registry snapshot was read ten seconds earlier.",
                                "Comparison uses the collector record named in sources. Agreement describes the two protocol versions only."]}
            cid = digest(jcs(capsule))
            capsule["capsule_id"] = cid
            capsule_file = jcs(capsule) + b"\n"
            file_hash = write(folder / "capsules.jsonl", capsule_file)
            record = {"schema": "csoai.measurement-capsule-batch/0.2", "kind": KIND,
                      "as_of": SIGNING, "n_capsules": 1, "states": {"CONSISTENT": 1},
                      "authority_state": AUTH, "excluded": {},
                      "inclusion_rule": "One registry/initialize comparison for the named fixture exchange and this Issuer.",
                      "merkle": "RFC 9162 section 2.1.1, SHA-256 over sorted binary capsule_id values",
                      "merkle_root": digest(b"\x00" + bytes.fromhex(cid)),
                      "capsules_file": {"bytes": len(capsule_file), "sha256": file_hash,
                                        "format": "one JCS capsule per line, LF-terminated, sorted by capsule_id"}}
            payload = jcs(record)
            write(folder / "batch.json", payload)
            write(folder / "batch.cose", batch_envelope(kid, issuer, payload))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    build(parser.parse_args().output)
