"""Section 7 policy decisions for fixtures 10a/10b, in two engines.

    python3 -I check_policy.py                 # OPA (`opa` on PATH) and Cedar (`pip install cedarpy`)
    python3 -I check_policy.py --skip-missing  # run whichever engines are installed

For each case it:
  1. derives the input document from the fixture (the redacting signer's keyid, its declared class, the redaction
     entry's field) and requires it to equal inputs/<case>.json;
  2. requires the case's outcome in policy/expected.json to agree with the folder's ../expected.json;
  3. evaluates <case>/aauth_<case>.rego with `opa eval` and <case>/aauth_<case>.cedar with cedarpy, and compares
     each engine's decision, and the rules that decided it, with policy/expected.json.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
FOLDER = os.path.dirname(HERE)
CASES = {"10a": "10a-redaction-policy-field-authorized", "10b": "10b-redaction-policy-other-field-only"}


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def header(fixture, name):
    values = [v for k, v in fixture["response"]["headers"] if k.lower() == name]
    if len(values) != 1:
        raise SystemExit(f"{name}: expected one header, found {len(values)}")
    return values[0]


def derive_input(fixture):
    """The policy input the fixture implies: who redacted (by keyid), what class they declared, which field."""
    label = fixture["redaction"]["signer"]
    sig_input = header(fixture, "signature-input")
    keyid = re.search(rf'(?:^|,\s*){re.escape(label)}=\([^)]*\)[^,]*?;keyid="([^"]+)"', sig_input)
    received = header(fixture, "aauth-received-digest")
    mod = re.search(rf'(?:^|,\s*){re.escape(label)}="[^"]*";mod=([a-z]+)', received)
    if not keyid or not mod:
        raise SystemExit(f"cannot find keyid and mod for signer label {label!r}")
    return {"subject": {"id": keyid.group(1)}, "action": mod.group(1), "resource": {"field": fixture["redaction"]["field"]}}


def opa_decision(case, doc):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(doc, f)
    try:
        out = subprocess.run(
            ["opa", "eval", "-f", "json", "-d", os.path.join(HERE, case, f"aauth_{case}.rego"), "-i", f.name,
             f"data.raivana.aauth_{case}"],
            capture_output=True, text=True, timeout=60, check=True,
        ).stdout
    finally:
        os.unlink(f.name)
    value = json.loads(out)["result"][0]["expressions"][0]["value"]
    return {"decision": value["decision"], "reasons": value["reasons"]}


def cedar_decision(cedarpy, case, doc):
    with open(os.path.join(HERE, case, f"aauth_{case}.cedar"), encoding="utf-8") as f:
        policies = f.read()
    ids = re.findall(r'^@id\("([^"]+)"\)', policies, re.M)  # cedarpy names policies policy0, policy1, ... in order
    principal = {"type": "Intermediary", "id": doc["subject"]["id"]}
    resource = {"type": "Field", "id": doc["resource"]["field"]}
    entities = [
        {"uid": principal, "attrs": {"id": doc["subject"]["id"]}, "parents": []},
        {"uid": resource, "attrs": {"field": doc["resource"]["field"]}, "parents": []},
    ]
    request = {
        "principal": f'Intermediary::"{doc["subject"]["id"]}"',
        "action": f'Action::"{doc["action"]}"',
        "resource": f'Field::"{doc["resource"]["field"]}"',
        "context": {},
    }
    result = cedarpy.is_authorized(request, policies, entities)
    if result.diagnostics.errors:
        raise SystemExit(f"{case}: cedar errors {result.diagnostics.errors}")
    determining = sorted(ids[int(r.removeprefix("policy"))] for r in result.diagnostics.reasons)
    return {"decision": "Allow" if result.allowed else "Deny", "determining": determining}


def main():
    skip_missing = "--skip-missing" in sys.argv[1:]
    expected = load(os.path.join(HERE, "expected.json"))
    folder_expected = load(os.path.join(FOLDER, "expected.json"))
    have_opa = shutil.which("opa") is not None
    try:
        import cedarpy
    except ImportError:
        cedarpy = None
    missing = [name for name, ok in (("opa", have_opa), ("cedarpy", cedarpy is not None)) if not ok]
    if missing and not skip_missing:
        raise SystemExit(f"missing: {', '.join(missing)} (install it, or run with --skip-missing)")

    failures = 0
    for case, name in CASES.items():
        fixture = load(os.path.join(FOLDER, "fixtures", f"{name}.json"))
        committed = load(os.path.join(HERE, "inputs", f"{case}.json"))
        want = expected[name]
        checks = [
            ("input derived from fixture", derive_input(fixture), committed["input"]),
            ("outcome agrees with ../expected.json", {k: v for k, v in want["policy"].items() if k != "refusal"},
             folder_expected[name]["policy"]),
        ]
        if have_opa:
            checks.append(("opa", opa_decision(case, committed["input"]), want["opa"]))
        if cedarpy is not None:
            checks.append(("cedar", cedar_decision(cedarpy, case, committed["input"]), want["cedar"]))
        for label, got, exp in checks:
            ok = got == exp
            failures += not ok
            print(f"{'ok  ' if ok else 'FAIL'} {case} {label}: {json.dumps(got, sort_keys=True)}"
                  + ("" if ok else f" (expected {json.dumps(exp, sort_keys=True)})"))
    for name in missing:
        print(f"SKIP {name} not installed")
    print(f"{'all checks passed' if not failures else f'{failures} check(s) failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
