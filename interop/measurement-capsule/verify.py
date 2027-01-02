"""Replay these fixtures using public keys and the time-scoped control record."""
import argparse
import hashlib
import json
import sys
from datetime import datetime
from itertools import combinations
from pathlib import Path

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from rfc8785 import dumps as jcs

TOP = set("""schema kind subject_id claim declared observed differential sources
measurement_state authority_state effect_reference observed_at correction_pointer limitations capsule_id""".split())
KIND = "measurement.contract_parity"
AUTH = "NONE: measurement only; this capsule grants and records no execution authority"
CAPTURE_SCOPE = "upstream collectors, capture interfaces, hosts and admins"
GOV_SCOPE = "ultimate governance of actor and issuers"
NONE = ["NONE_OF_LISTED_RELATIONS"]


def check(condition, detail):
    if not condition:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def decode_json(data):
    obj = json.loads(data)
    check(jcs(obj) == data, "expected exact JCS bytes")
    return obj


def at(s):
    t = datetime.fromisoformat(s.replace("Z", "+00:00"))
    check(t.utcoffset() is not None, "time requires an offset")
    return t


def public_key(model, kid, role):
    item = model["keys"][kid]
    check(item["role"] == role, "unexpected signer role")
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(item["public_hex"]))


def attestation(data, model, role, expected_type):
    doc = decode_json(data)
    check(set(doc) == {"kid", "body", "signature_hex"}, "local envelope shape")
    kid = doc["kid"]
    public_key(model, kid, role).verify(bytes.fromhex(doc["signature_hex"]),
                                        jcs({"kid": kid, "body": doc["body"]}))
    check(doc["body"]["type"] == expected_type, "wrong local evidence type")
    return kid, doc["body"]


def read_batch(folder, model):
    encoded = (folder / "batch.cose").read_bytes()
    msg = cbor2.loads(encoded)
    check(isinstance(msg, cbor2.CBORTag) and msg.tag == 18 and
          cbor2.dumps(msg, canonical=True) == encoded, "COSE_Sign1 encoding")
    protected, unprotected, payload, sig = msg.value
    headers = cbor2.loads(protected)
    check(cbor2.dumps(headers, canonical=True) == protected, "protected header encoding")
    check(set(headers) == {1, 3, 4, 15} and headers[1] == -19 and
          headers[3] == "application/vnd.csoai.measurement-capsule-batch+json" and not unprotected,
          "attached batch header")
    claims = headers[15]
    check(set(claims) == {1, 2, 6} and claims[2] == KIND, "CWT claims")
    issuer = claims[1]
    kid = headers[4].decode("utf-8")
    check(model["issuers"][issuer]["kid"] == kid, "Issuer verification method binding")
    check(model["issuers"][issuer]["operator"] == model["keys"][kid]["operator"], "key operator binding")
    public_key(model, kid, "issuer").verify(sig, cbor2.dumps(["Signature1", protected, b"", payload]))
    check(payload == (folder / "batch.json").read_bytes(), "attached payload differs from record")
    batch = decode_json(payload)
    check(batch["schema"] == "csoai.measurement-capsule-batch/0.2" and
          batch["kind"] == KIND and batch["authority_state"] == AUTH, "batch profile")
    check(at(batch["as_of"]).timestamp() == claims[6] and
          at(model["valid_from"]) <= at(batch["as_of"]) < at(model["valid_until"]), "batch time")
    data = (folder / "capsules.jsonl").read_bytes()
    check(data.count(b"\n") == 1 and data.endswith(b"\n"), "expected a single LF-terminated capsule")
    capsule = decode_json(data[:-1])
    check(set(capsule) == TOP, "unexpected /0.2 capsule shape")
    check(capsule["schema"] == "csoai.measurement-capsule/0.2" and capsule["kind"] == KIND and
          capsule["authority_state"] == AUTH and capsule["effect_reference"] is None and
          capsule["correction_pointer"] is None, "capsule profile")
    check(set(capsule["claim"]) == {"statement"} and isinstance(capsule["claim"]["statement"], str)
          and isinstance(capsule["limitations"], list) and capsule["limitations"]
          and all(isinstance(s, str) for s in capsule["limitations"]),
          "claim and limitations")
    cid = sha(jcs({k: v for k, v in capsule.items() if k != "capsule_id"}))
    check(cid == capsule["capsule_id"], "capsule_id")
    check(sha(data) == batch["capsules_file"]["sha256"] and len(data) == batch["capsules_file"]["bytes"],
          "capsule file size or hash")
    check(batch["n_capsules"] == 1 and batch["states"] == {capsule["measurement_state"]: 1} and
          batch["merkle_root"] == sha(b"\x00" + bytes.fromhex(cid)), "singleton root or counts")
    return issuer, kid, batch, capsule


def trace(folder, model, blobs):
    issuer, issuer_kid, batch, cap = read_batch(folder, model)
    src = cap["sources"]
    check(set(src) == {"collector_record", "issuer_intake", "registry_entry",
                       "initialize_request", "initialize_response"}, "unexpected source set")
    # Look up by hash of actual file bytes, never by scenario name.
    evidence = {k: blobs[h] for k, h in src.items()}
    check(evidence["issuer_intake"] == (folder / "issuer-intake.json").read_bytes(), "wrong intake file")
    ik, intake = attestation(evidence["issuer_intake"], model, "issuer", "fixture/issuer-intake/1")
    ck, capture = attestation(evidence["collector_record"], model, "collector", "fixture/capture/1")
    check(ik == issuer_kid and intake["issuer"] == issuer, "intake signer must equal batch Issuer")
    check(intake["collector_record_sha256"] == src["collector_record"], "intake to capture link")
    check(capture["request_sha256"] == src["initialize_request"] and
          capture["response_sha256"] == src["initialize_response"], "capture to message bytes link")
    name = capture["collector"]
    binding = model["collectors"][name]
    check(binding["kid"] == ck and binding["operator"] == model["keys"][ck]["operator"] and
          binding["capture_interface"] == capture["capture_interface"], "collector binding")
    log_bytes = blobs[capture["log_file_sha256"]]
    check(log_bytes.endswith(b"\n"), "capture log line termination")
    frames = [decode_json(line) for line in log_bytes[:-1].split(b"\n")]
    check(len(frames) == 2 and frames[1]["sequence"] == frames[0]["sequence"] + 1, "capture framing")
    for frame, direction, ref in zip(frames, ("to-endpoint", "from-endpoint"),
                                     ("initialize_request", "initialize_response")):
        check(frame["direction"] == direction and frame["capture_interface"] == binding["capture_interface"]
              and bytes.fromhex(frame["payload_hex"]) == evidence[ref], "capture bytes or interface")
    check(at(frames[0]["recorded_at"]) < at(frames[1]["recorded_at"]) == at(capture["observed_at"]),
          "capture frame time")
    req, res, reg = [decode_json(evidence[key]) for key in
                     ("initialize_request", "initialize_response", "registry_entry")]
    ex = model["exchange"]
    check(req["method"] == "initialize" and req["id"] == res["id"] == capture["exchange_id"] ==
          intake["exchange_id"] == ex["id"] and ex["count"] == 1, "exchange binding")
    check(cap["subject_id"] == capture["subject_id"] == intake["subject_id"] == reg["endpoint"] ==
          ex["subject_id"] == model["subject"]["id"], "subject binding")
    when = cap["observed_at"]
    check(when == capture["observed_at"] == intake["observed_at"] == ex["observed_at"], "observation time")
    check(at(model["valid_from"]) <= at(when) <= at(intake["received_at"]) <= at(batch["as_of"]) <
          at(model["valid_until"]), "control validity and time order")
    check((at(when) - at(model["registry_read_at"])).total_seconds() == 10, "registry read interval")
    dv, ov = reg["protocol_version"], res["result"]["protocolVersion"]
    check(cap["declared"] == {"surface": "registry", "protocol_version": dv} and
          cap["observed"] == {"exchange": "initialize", "protocol_version": ov}, "versions from evidence")
    check(cap["differential"] == {"differs": [] if dv == ov else ["protocol_version"]} and
          cap["measurement_state"] == ("CONSISTENT" if dv == ov else "INCONSISTENT"), "differential")
    check(intake["issue7_declaration"] == {"measurer_relation": NONE}, "issue 7 fixture declaration")
    return {"issuer": issuer, "kid": issuer_kid, "capture": name, "capture_sha256": src["collector_record"],
            "issuer_key": model["keys"][issuer_kid]["public_hex"], "capsule_id": cap["capsule_id"],
            "log_sha256": capture["log_file_sha256"],
            "exchange": ex["id"], "intake_sha256": src["issuer_intake"], "capsule": cap}


def assess(rows, model):
    a, b = rows
    check(a["exchange"] == b["exchange"] and a["capsule"]["claim"] == b["capsule"]["claim"], "different claims")
    if a["capture_sha256"] == b["capture_sha256"]:
        return "one signed capture"
    if a["log_sha256"] == b["log_sha256"]:
        return "one capture log"
    if not model or CAPTURE_SCOPE not in model["closed_scope"]:
        return "source separation unresolved"
    obs = [model["collectors"][r["capture"]] for r in rows]
    if any(o["input_mode"] != "direct-link-read" or o["upstream_collectors"] for o in obs):
        return "source separation unresolved"
    if a["capture"] == b["capture"] or any(obs[0][k] == obs[1][k] for k in
            ("kid", "capture_interface", "capture_host", "capture_admin")):
        return "shared acquisition dependency"
    if model["keys"][obs[0]["kid"]]["public_hex"] == model["keys"][obs[1]["kid"]]["public_hex"]:
        return "shared acquisition dependency"
    ultimate = model["ultimate_controller"]
    controllers = [ultimate[o["operator"]] for o in obs] + [ultimate[model["subject"]["operator"]]]
    if len(set(controllers)) != 3:
        return "shared control dependency"
    return "two direct capture paths within the fixture scope"


def run(root):
    model = decode_json((root / "control-record.json").read_bytes())
    check(GOV_SCOPE in model["closed_scope"], "fixture governance scope")
    paths = [p for p in (root / "evidence").rglob("*") if p.is_file()] + list(root.glob("*/*/issuer-intake.json"))
    blobs = {sha(data): data for data in (p.read_bytes() for p in paths)}
    all_rows = []
    for case in ("shared", "control"):
        rows = [trace(root / case / side, model, blobs) for side in ("north", "south")]
        all_rows += rows
        orgs = [model["issuers"][r["issuer"]]["operator"] for r in rows] + [model["subject"]["operator"]]
        boards = [model["ultimate_controller"][org] for org in orgs]
        check(len(set(boards)) == 3 and rows[0]["issuer_key"] != rows[1]["issuer_key"],
              "distinct Issuer keys and three governance domains in the model")
        result = assess(rows, model)
        print(case.upper(), "|", result)
        for r in rows:
            binding = model["collectors"][r["capture"]]
            print(" ", r["issuer"], "|", r["capture"], "| operator", binding["operator"],
                  "| signed capture SHA-256", r["capture_sha256"])
        if case == "shared":
            check(result == "one signed capture" and
                  model["collectors"][rows[0]["capture"]]["operator"] == model["subject"]["operator"],
                  "expected a common actor-controlled capture")
        else:
            check(result == "two direct capture paths within the fixture scope", "control paths")
            check(assess(rows, None) == "source separation unresolved", "without topology, separation is unresolved")
    fixed_fields = TOP - {"capsule_id", "sources"}
    for a, b in combinations(all_rows, 2):
        check(all(a["capsule"][k] == b["capsule"][k] for k in fixed_fields), "controlled capsule fields changed")
        check(all(a["capsule"]["sources"][k] == b["capsule"]["sources"][k] for k in
                  ("initialize_request", "initialize_response", "registry_entry")), "controlled inputs changed")
    check([r["issuer_key"] for r in all_rows[:2]] == [r["issuer_key"] for r in all_rows[2:]],
          "same two Issuers in both conditions")
    check(len({r["capsule_id"] for r in all_rows}) == 4 and
          len({r["intake_sha256"] for r in all_rows}) == 4, "four distinct capsules and intakes")
    expected = json.loads((Path(__file__).resolve().parent / "cases.json").read_bytes())
    check(sha((root / "control-record.json").read_bytes()) == expected["control_record"]["sha256"],
          "pinned control record")
    entries = [item for pair in expected["cases"] for item in pair["inputs"]]
    check(len(entries) == len(all_rows), "case inventory")
    for row, item in zip(all_rows, entries):
        check((row["issuer"], row["capsule_id"], row["capture_sha256"], row["intake_sha256"]) ==
              (item["issuer"], item["capsule_id"], item["signed_capture_sha256"], item["signed_intake_sha256"]),
              "case inventory does not match verified bytes")
        check(row["capsule"]["sources"]["initialize_response"] == expected["constant"]["response_sha256"],
              "controlled response digest")
    print("PASS | 4 capsules, 4 batch signatures, 4 signed intakes, 3 distinct signed captures.")
    print("Control with acquisition topology withheld: source separation unresolved.")
    return all_rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data", type=Path, nargs="?", default=Path(__file__).resolve().parent / "data")
    try:
        run(parser.parse_args().data)
    except (ValueError, TypeError, KeyError, InvalidSignature, OSError, cbor2.CBORDecodeError) as exc:
        sys.exit("FAIL | " + type(exc).__name__ + " " + str(exc))
