"""Is everything needed to re-verify a verdict still here? If so, re-verify it (docs/retention.md).

Usage:
    python3 -I tools/retention_check.py VERDICT.json FOLDER [--signer-keys KEYS.json] [--json]
    python3 -I tools/retention_check.py --selftest

VERDICT.json is a verdict record (spec 10.8): an in-toto statement, a DSSE envelope around one, or the bare predicate.
FOLDER is searched, recursively, for what the record names by digest:
  - the packet:   a file whose exact bytes have the record's packet.sha256 (required);
  - the key set:  a JSON file whose JCS form has the record's keyset.sha256 (required), i.e. the key set as of the time
                  the verdict was given, not today's;
  - the mandate:  where the statement names one (10.8, `mandate`), a file whose bytes have its digest;
  - the state:    where the verifier used carried state (10.7), which the record does not cover. The record has no pointer
                  to it, so this tool looks for a file `<packet sha256>.state.json`, a convention of this tool only, and
                  re-verifies without state when there is none (reported).
With --signer-keys ({"keyid": "<64 hex>"}) the envelope's signature is checked first (spec 10.8: before parsing).

Then the packet is evaluated again with the reference Python verifier, and the record it gives is compared, member by
member, with the stored one, `verifier` excepted (the only member two conforming verifiers may fill differently).

Exit status: 0 everything present and the record reproduces; 1 the record does not reproduce (a different verdict, or a
different build that changed a rule: both are reported with the differing members); 2 something needed is missing, so
the check is held, not a pass (spec 10.9); 3 the record itself can't be read or its signature doesn't verify.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))
from amep_protocol import __version__  # noqa: E402
from amep_protocol.core import canon, evaluate_text  # noqa: E402
from amep_protocol.verdicts import PREDICATE_TYPE, statement, verdict_record, verify_envelope  # noqa: E402

MAX_FILE = 64 * 2**20


def load_record(path, signer_keys=None):
    """(predicate, statement or None, signature note)."""
    doc = json.load(open(path, encoding="utf-8"))
    if isinstance(doc, dict) and "payloadType" in doc:
        if signer_keys:
            stmt = verify_envelope(doc, signer_keys)
            note = "envelope signature verified"
        else:
            stmt = json.loads(base64.b64decode(doc["payload"], validate=True))
            note = "envelope signature not checked (no --signer-keys)"
        return stmt["predicate"], stmt, note
    if isinstance(doc, dict) and doc.get("predicateType") == PREDICATE_TYPE:
        return doc["predicate"], doc, "unsigned statement"
    if isinstance(doc, dict) and "packet" in doc and "keyset" in doc:
        return doc, None, "bare verdict record"
    raise ValueError("not a verdict record, statement or DSSE envelope")


def index(folder):
    """sha256 of the bytes -> path, and sha256 of the JCS form -> path, for every file of the folder."""
    by_bytes, by_jcs = {}, {}
    for d, _, fs in os.walk(folder):
        for f in sorted(fs):
            p = os.path.join(d, f)
            try:
                if os.path.getsize(p) > MAX_FILE:
                    continue
                b = open(p, "rb").read()
            except OSError:
                continue
            by_bytes.setdefault(hashlib.sha256(b).hexdigest(), p)
            if f.endswith(".json"):
                try:
                    by_jcs.setdefault(hashlib.sha256(canon(json.loads(b.decode("utf-8")))).hexdigest(), p)
                except Exception:  # noqa: BLE001
                    pass
    return by_bytes, by_jcs


def diff(a, b, path="") -> list:
    if isinstance(a, dict) and isinstance(b, dict):
        out = []
        for k in sorted(set(a) | set(b)):
            out += diff(a.get(k, "<absent>"), b.get(k, "<absent>"), f"{path}.{k}" if path else k)
        return out
    if isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        return [x for n, (p, q) in enumerate(zip(a, b)) for x in diff(p, q, f"{path}[{n}]")]
    return [] if a == b else [(path, a, b)]


def check(record_path, folder, signer_keys=None) -> tuple[int, dict]:
    try:
        pred, stmt, note = load_record(record_path, signer_keys)
        want_packet, want_keys = pred["packet"]["sha256"], pred["keyset"]["sha256"]
    except Exception as e:  # noqa: BLE001
        return 3, {"error": f"record not usable: {e}"}
    by_bytes, by_jcs = index(folder)
    items = {"packet": by_bytes.get(want_packet), "keyset": by_jcs.get(want_keys)}
    if isinstance(pred.get("mandate"), dict):
        items["mandate"] = by_bytes.get(pred["mandate"].get("digest", {}).get("sha256"))
    state_path = next((p for p in by_bytes.values() if os.path.basename(p) == f"{want_packet}.state.json"), None)
    report = {"record": note, "verifier_recorded": pred.get("verifier"),
              "verifier_now": {"name": "amep-protocol", "version": __version__},
              "present": {k: v for k, v in items.items() if v}, "missing": [k for k, v in items.items() if not v],
              "state": state_path or "none found: re-verified without carried state"}
    if report["missing"]:
        report["result"] = "held: evidence needed to re-verify is missing (spec 10.9)"
        return 2, report
    data = open(items["packet"], "rb").read()
    keys = json.load(open(items["keyset"], encoding="utf-8"))
    state = json.load(open(state_path, encoding="utf-8")) if state_path else None
    res = evaluate_text(data.decode("utf-8", "surrogatepass"), keys, state=state)
    again = verdict_record(data, keys, res)
    stored = {k: v for k, v in pred.items() if k not in ("verifier", "mandate")}
    d = diff(stored, again)
    report["verdict"] = again["verdict"]
    if d:
        report["result"] = "does not reproduce"
        report["differences"] = [{"member": p, "stored": a, "now": b} for p, a, b in d[:20]]
        return 1, report
    report["result"] = "reproduced: the same record, member for member"
    return 0, report


def selftest() -> int:
    """Builds bundles from interop/key-lifecycle (as-of/case-1) and checks the three outcomes."""
    case = json.load(open(os.path.join(ROOT, "interop", "key-lifecycle", "as-of", "case-1.json"), encoding="utf-8"))
    k950 = json.load(open(os.path.join(ROOT, "interop", "key-lifecycle", "history", "keys-0950.json"), encoding="utf-8"))
    now = json.load(open(os.path.join(ROOT, "interop", "key-lifecycle", "keys.json"), encoding="utf-8"))
    tmp = tempfile.mkdtemp(prefix="amep-retention-")
    data = json.dumps(case["packet"]).encode()
    ok = True

    def bundle(name, files, record_keys):
        d = os.path.join(tmp, name)
        os.makedirs(d)
        for f, b in files.items():
            open(os.path.join(d, f), "wb").write(b)
        rec = statement(data, record_keys, evaluate_text(data.decode(), record_keys), {"name": "amep-protocol", "version": __version__})
        rp = os.path.join(tmp, f"{name}.verdict.json")
        json.dump(rec, open(rp, "w", encoding="utf-8"))
        return rp, d

    for name, files, rk, want in [
        ("complete", {"packet.json": data, "keys-0950.json": json.dumps(k950).encode()}, k950, 0),
        ("only-todays-keys", {"packet.json": data, "keys.json": json.dumps(now).encode()}, k950, 2),
        ("no-packet", {"keys-0950.json": json.dumps(k950).encode()}, k950, 2)]:
        rp, d = bundle(name, files, rk)
        code, rep = check(rp, d)
        print(f"{'ok  ' if code == want else 'FAIL'} {name}: exit {code} ({rep['result']})")
        ok &= code == want
    # a stored record that the evidence doesn't reproduce: the record claims preserved under today's key set
    rp, d = bundle("tampered", {"packet.json": data, "keys.json": json.dumps(now).encode()}, now)
    rec = json.load(open(rp, encoding="utf-8"))
    rec["predicate"]["verdict"] = {"outcome": "preserved", "invariant": "-", "blame": None, "gaps": []}
    json.dump(rec, open(rp, "w", encoding="utf-8"))
    code, rep = check(rp, d)
    print(f"{'ok  ' if code == 1 else 'FAIL'} tampered: exit {code} ({rep['result']})")
    ok &= code == 1
    return 0 if ok else 1


def main():
    a = sys.argv[1:]
    if a == ["--selftest"]:
        sys.exit(selftest())
    as_json = "--json" in a
    a = [x for x in a if x != "--json"]
    keys = None
    if "--signer-keys" in a:
        i = a.index("--signer-keys")
        keys = json.load(open(a[i + 1], encoding="utf-8"))
        del a[i:i + 2]
    if len(a) != 2:
        print(__doc__)
        sys.exit(3)
    code, rep = check(a[0], a[1], keys)
    if as_json:
        print(json.dumps(rep, indent=1))
    else:
        for k, v in rep.items():
            print(f"{k}: {json.dumps(v) if not isinstance(v, str) else v}")
    sys.exit(code)


if __name__ == "__main__":
    main()
