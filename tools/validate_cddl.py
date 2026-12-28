"""Validates every conformance vector packet, and vectors/keys.json, against schemas/amep-v0.2.cddl using the
`cddl` tool (Ruby gem: gem install cddl). Run from the repo root: python3 -I tools/validate_cddl.py [path-to-cddl-tool]
"""
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SCHEMA = os.path.join(ROOT, "schemas", "amep-v0.2.cddl")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__))))
from validate_schemas import EXPECTED_INVALID  # noqa: E402  (one list: both schema languages must agree)


def json_number_model(v):
    """JSON has one number type, and JCS (RFC 8785), which every signature covers, writes 1.0 as 1. The cddl tool
    reads a JSON 1.0 as a float, so `uint` would refuse it while JSON Schema's "integer" and both verifiers accept
    it. Integral floats are written as integers before validation, so CDDL sees the value the signature covers.
    Negative zero (so -0 keeps its sign) and values beyond 2**53 are left as they are, for the JCS edge-case vectors.
    v0.3.50: so is the key set, and 0.0 is 0 (spec 12.1: an integer member is any number with an integral value)."""
    if isinstance(v, float) and v.is_integer() and abs(v) <= 2 ** 53 and not (v == 0 and str(v) == "-0.0"):
        return int(v)
    if isinstance(v, dict):
        return {k: json_number_model(x) for k, x in v.items()}
    if isinstance(v, list):
        return [json_number_model(x) for x in v]
    return v


def find_tool():
    if len(sys.argv) > 1:
        return sys.argv[1]
    found = shutil.which("cddl") or next(iter(sorted(glob.glob(os.path.expanduser("~/.gem/ruby/*/bin/cddl")))), None)
    if not found:
        sys.exit("cddl tool not found: gem install cddl, or pass its path")
    return found


# Invalid only by a rule CDDL has no operator for: distinct entries of an array (requires, spec 16.1, v0.3.61). The JSON
# Schema (uniqueItems) and both verifiers refuse it; the CDDL check accepts either answer.
CDDL_CANNOT_SAY = {"must-reject/requires--that-names-a-capability-twice.json"}


def valid(tool, schema, instance) -> tuple[bool, str]:
    r = subprocess.run([tool, schema, "validate", instance], capture_output=True, text=True, encoding="utf-8")
    return r.returncode == 0, (r.stdout + r.stderr).strip()


def main():
    tool, bad, n = find_tool(), 0, 0
    with tempfile.TemporaryDirectory() as tmp:
        # keys.json is validated against the keyset rule, which must be the first rule for the tool
        keyset_schema = os.path.join(tmp, "keyset.cddl")
        with open(keyset_schema, "w", encoding="utf-8") as f:
            f.write("root = keyset\n" + open(SCHEMA, encoding="utf-8").read())
        keys_model = os.path.join(tmp, "keys.json")
        with open(keys_model, "w", encoding="utf-8") as out:
            json.dump(json_number_model(json.load(open(os.path.join(ROOT, "vectors", "keys.json"), encoding="utf-8"))), out, ensure_ascii=False)
        ok, msg = valid(tool, keyset_schema, keys_model)
        if not ok:
            bad += 1; print("keys.json:", msg[:400])
        for sub in ("positive", "must-reject"):
            for f in sorted(os.listdir(os.path.join(ROOT, "vectors", sub))):
                if not f.endswith(".json"):
                    continue
                n += 1
                name = f"{sub}/{f}"
                doc = json.load(open(os.path.join(ROOT, "vectors", sub, f), encoding="utf-8"))
                if "packet_text" in doc:   # text vectors test the parser, not the data model
                    n -= 1
                    continue
                packet = os.path.join(tmp, "packet.json")
                with open(packet, "w", encoding="utf-8") as out:
                    json.dump(json_number_model(doc["packet"]), out, ensure_ascii=False)
                ok, msg = valid(tool, SCHEMA, packet)
                if name in EXPECTED_INVALID:
                    if ok and name not in CDDL_CANNOT_SAY:
                        bad += 1; print(f"{name}: expected CDDL errors, found none")
                elif not ok:
                    bad += 1; print(f"{name}: {msg[:400]}")
    print(f"CDDL check: {n - bad}/{n} vectors as expected ({len(EXPECTED_INVALID)} deliberately invalid), keys.json checked")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
