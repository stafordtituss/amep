"""Receipt custody: a statement that points to its receipt by URI and digest (a2aproject/A2A#2585, undone0603).

undone0603's point on the A2A extension proposal: authority, the executor's statement, the effect receipt, and custody
of the referenced bytes are different claims, and one passing check must not stand in for the others. Their two
negative vectors, plus three controls, on the same Task as ../ (attempt 2, under the fresh grant d-2):

  e1-completed-no-receipt         the gate signs `completed` with effect_count 1, and no receipt is given
  e2-reference-bytes-unavailable  the statement points to its receipt by URI and SHA-256, and the bytes can't be fetched
  e3-reference-bytes-match        control: the bytes are fetched and match, so the receipt joins the packet
  e4-reference-bytes-differ       the bytes are fetched but are another signed receipt from the same gate
  e5-reference-null               the reference member is present and null

The reference rides inside the gate's signed statement as `x-a2a-effect-receipts: [{"uri", "sha256"}]`. AMEP core
ignores x- members, so it never changes the native verdict by itself. The custody check, reported separately:
  - absent: no reference member;
  - unresolved (reference_null): the member is null;
  - unresolved (bytes_unavailable): the URI gives no bytes;
  - contradicted (digest_mismatch): the bytes hash to something else;
  - verified: SHA-256 over RFC 8785 JCS of the whole receipt, proof included, matches.
Fetched bytes join the packet only when verified, so a missing or wrong pointer can't add evidence. Then both reference
verifiers judge the packet as it stands. The "fetch" is a lookup in store/, which stands in for the URI.

  python3 -I interop/a2a-open-task/receipt-custody/generate.py           write presented/, packets/, store/, results.json
  python3 -I interop/a2a-open-task/receipt-custody/generate.py --check   rebuild in memory and compare with the files

Keys are the deterministic TEST keys of ../generate.py.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PARENT = os.path.dirname(HERE)
_spec = importlib.util.spec_from_file_location("a2a_open_task", os.path.join(PARENT, "generate.py"))
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
digest, evaluate, verdict = base.digest, base.evaluate, base.verdict

REF = "x-a2a-effect-receipts"
URI = "https://receipts.example/gate/{}.json"
MISSING = object()


def statement(inv: dict, ref=MISSING) -> dict:
    """The gate's signed `completed` statement for the attempt, optionally pointing to its receipt."""
    body = {"id": f"c-{inv['id']}", "kind": "call_statement", "invocation": inv["id"], "observed_by": "gate:sanction-gate",
            "disposition": "completed", "effect_count": 1, "t": 220, "invocation_digest": digest(inv),
            "args_digest": base.ARGS_DIGEST,
            "x-a2a": {"taskId": base.TASK, "attempt": inv["x-a2a"]["attempt"], "status": {"state": "TASK_STATE_COMPLETED"}}}
    if ref is not MISSING:
        body[REF] = ref
    return base.G.sign(body, v=2)


def build():
    i2, d2 = base.attempt(2, 200), base.grant(2)
    rec = base.receipt(i2, 210)                 # the gate's receipt for attempt 2
    other = base.receipt(i2, 211)               # another signed receipt from the same gate, other bytes
    store = {"e3": rec, "e4": other}            # what each URI returns; e2's URI returns nothing
    ref = lambda name, target: [{"uri": URI.format(name), "sha256": digest(target)}]
    pk = lambda st: base.packet([d2], [i2], statements=[st], revocations=[])
    presented = {
        "e1-completed-no-receipt": pk(statement(i2)),
        "e2-reference-bytes-unavailable": pk(statement(i2, ref("e2", rec))),
        "e3-reference-bytes-match": pk(statement(i2, ref("e3", rec))),
        "e4-reference-bytes-differ": pk(statement(i2, ref("e4", rec))),
        "e5-reference-null": pk(statement(i2, None)),
    }
    return base.keyset(), presented, {URI.format(k): v for k, v in store.items()}


def custody(packet: dict, store: dict):
    """Report the reference apart from AMEP's verdict, and return the packet with only verified bytes added."""
    out = copy.deepcopy(packet)
    report = {"status": "absent"}
    for st in packet.get("call_statements", []):
        if REF not in st:
            continue
        refs = st[REF]
        if refs is None:
            return out, {"status": "unresolved", "cause": "reference_null"}
        for r in refs:
            got = store.get(r["uri"])
            if got is None:
                return out, {"status": "unresolved", "cause": "bytes_unavailable"}
            if digest(got) != r["sha256"]:
                return out, {"status": "contradicted", "cause": "digest_mismatch"}
            out["effects"].append(copy.deepcopy(got))
        report = {"status": "verified"}
    return out, report


def native(results, inv_id):
    r = next(x for x in results if x["id"] == inv_id)
    return {k: r[k] for k in ("outcome", "invariant", "blame", "gaps")}


def render():
    keys, presented, store = build()
    resolved, reports = {}, {}
    for name, p in presented.items():
        resolved[name], reports[name] = custody(p, store)
    py = base.run_python(keys, resolved, {})
    with tempfile.TemporaryDirectory() as tmp:
        os.makedirs(os.path.join(tmp, "packets"))
        for name, p in resolved.items():
            with open(os.path.join(tmp, "packets", name + ".json"), "w") as fh:
                json.dump(p, fh)
        with open(os.path.join(tmp, "keys.json"), "w") as fh:
            json.dump(keys, fh)
        with open(os.path.join(tmp, "sequences.json"), "w") as fh:
            json.dump({"sequences": {}}, fh)
        js = base.run_js(tmp)
    if base.strip_reason(py["packets"]) != base.strip_reason(js["packets"]):
        sys.exit("the Python and JavaScript verifiers disagree")
    inv = f"a2a:{base.TASK}:attempt-2"
    results = {name: {"native": native(py["packets"][name]["results"], inv), "custody": reports[name]} for name in presented}
    dump = lambda o: json.dumps(o, indent=1, ensure_ascii=False) + "\n"
    files = {"results.json": dump({"verifiers_agree": True, "cases": results})}
    for name, p in presented.items():
        files[f"presented/{name}.json"] = dump(p)
        files[f"packets/{name}.json"] = dump(resolved[name])
    for uri, rec in store.items():
        files["store/" + uri.rsplit("/", 1)[-1]] = dump(rec)
    files["keys.json"] = dump(keys)
    return files, results


def main():
    check = "--check" in sys.argv[1:]
    files, results = render()
    expected = json.load(open(os.path.join(HERE, "expected.json")))
    bad = 0
    for name, got in results.items():
        want = {k: expected[name][k] for k in ("native", "custody")}
        ok = got == want
        bad += not ok
        n = got["native"]
        print(f"{'ok  ' if ok else 'FAIL'} {name:32} native {n['outcome']} {n['invariant']}"
              f"{' ' + ','.join(g['need'] for g in n['gaps']) if n['gaps'] else ''}  custody {got['custody']}")
        if not ok:
            print("     expected", json.dumps(want), "\n     got     ", json.dumps(got))
    stale = []
    for rel, text in files.items():
        path = os.path.join(HERE, rel)
        if check:
            if not os.path.exists(path) or open(path, encoding="utf-8").read() != text:
                stale.append(rel)
        else:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
    print(f"{len(results) - bad}/{len(results)} as pre-committed in expected.json; both verifiers agree")
    if check and stale:
        print("out of date: " + ", ".join(stale))
        return 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
