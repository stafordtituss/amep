"""Verdict records (draft-wright-verdict-record, kind check-run) for every single-packet AMEP conformance vector:
the core suite, the 23-vector W3C delegation-continuity suite and the 16-vector approval-path suite.

    python3 -I interop/verdict-record/suite.py                 # writes suite/records.jsonl and suite/expected.json
    python3 -I interop/verdict-record/suite.py --emit DIR      # also writes DIR/*.json in the reference vector format

The records and the expected results are published before any outside checker runs them. Each record states the
verdict AMEP's Python reference verifier gives for one vector, cites the vector file and its suite's key set by the
SHA-256 of their exact bytes, and names the verifier build by the digest of its sources (the same rule as gen.py).
Every record is expected to be released, the re-run giving the stated verdict (PASS). The script refuses to write a
record whose verdict differs from the vector's own expectation.
"""
import base64
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
from gen import ACT, KEYSET_FORMAT, UPPER, VECTOR_FORMAT, canon, core_digest, record_numbers, sha  # noqa: E402

SUITES = [  # (suite id, folder holding keys.json, positive/ and must-reject/)
    ("core", "vectors"),
    ("delegation-continuity", "interop/w3c-agent-identity/delegation-continuity"),
    ("approval-path", "interop/approval-path-attacks"),
]
POLICY = {"citation_depth": 1, "formats": [KEYSET_FORMAT, VECTOR_FORMAT], "inputs_from_evidence_only": True,
          "judgement_kinds": []}


def main(argv):
    emit = Path(argv[argv.index("--emit") + 1]) if "--emit" in argv else None
    cd = core_digest()
    sys.path.insert(0, str(ROOT / "packages" / "python" / "src"))
    from amep_protocol import __version__
    from amep_protocol.core import evaluate, evaluate_text, verdict
    rule = "urn:amep:rule:evaluate:core-sha256:" + cd

    records, expected = [], []
    for suite, folder in SUITES:
        keys_path = f"{folder}/keys.json"
        keys_bytes = (ROOT / keys_path).read_bytes()
        keys = json.loads(keys_bytes)
        for sub in ("positive", "must-reject"):
            for f in sorted((ROOT / folder / sub).glob("*.json")):
                vbytes = f.read_bytes()
                vec = json.loads(vbytes)
                v = verdict(evaluate_text(vec["packet_text"], keys, state=vec.get("state")) if "packet_text" in vec
                            else evaluate(vec["packet"], keys, state=vec.get("state")))
                if (v.outcome, v.invariant) != (vec["expect"]["outcome"], vec["expect"]["invariant"]):
                    raise SystemExit(f"{f}: the verifier disagrees with the vector's own expectation")
                res = {"outcome": v.outcome, "invariant": v.invariant, "blame": v.blame, "gaps": list(v.gaps)}
                if getattr(v, "within_window", None):
                    res["within_window"] = dict(v.within_window)
                if getattr(v, "basis", None):
                    res["basis"] = list(v.basis)
                if getattr(v, "with_notice", None):
                    res["with_notice"] = True
                res = record_numbers(res)
                src = f.relative_to(ROOT).as_posix()
                stated = res["outcome"] + (f" ({res['invariant']})" if res["invariant"] != "-" else "")
                rec = {"v": "verdict-record/1", "kind": "check-run", "key": f"amep-{suite}-{f.stem}", "version": 1,
                       "supersedes": None, "writer": "AMEP reference verifier (test vectors)",
                       "actor": {"type": "system", "id": "amep-protocol", "model": "amep-protocol",
                                 "model_version": f"{__version__}+core-sha256:{cd}"},
                       "act_time": ACT,
                       "evidence": [{"format": VECTOR_FORMAT, "sha256": sha(vbytes)},
                                    {"format": KEYSET_FORMAT, "sha256": sha(keys_bytes)}],
                       "check": {"rule": rule, "inputs": {"keys": {"evidence": 1}, "vector": {"evidence": 0}},
                                 "result": res},
                       "body": {"claim": {"text": f"AMEP conformance vector {vec['name']!r} ({src}) evaluates to {stated}"}}}
                rb = canon(rec)
                records.append(rb)
                name = f"{suite}--{sub}--{f.stem}"[:120]
                expected.append({"name": name, "suite": suite, "source": src, "keys": keys_path,
                                 "record_sha256": sha(rb), "stated": res,
                                 "expected": {"state": "released", "named": "PASS"}})
                if emit:
                    emit.mkdir(parents=True, exist_ok=True)
                    doc = {"name": name, "section": "2.1, 4.3", "description": f"released: the re-run gives the stated verdict, {stated}",
                           "source": src, "record_b64": base64.b64encode(rb).decode(), "record_sha256": sha(rb),
                           "evidence_items": [{"b64": base64.b64encode(vbytes).decode()},
                                              {"b64": base64.b64encode(keys_bytes).decode()}],
                           "upper_time_bound": UPPER, "policy": POLICY, "policy_sha256": sha(canon(POLICY)),
                           "expected": {"state": "released", "named": "PASS"}}
                    (emit / f"{name}.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")

    out = HERE / "suite"
    out.mkdir(exist_ok=True)
    (out / "records.jsonl").write_bytes(b"".join(r + b"\n" for r in records))
    counts = {s: sum(1 for e in expected if e["suite"] == s) for s, _ in SUITES}
    (out / "expected.json").write_text(json.dumps({
        "rule": rule, "core_sha256": cd, "amep_protocol": __version__, "counts": counts, "total": len(expected),
        "outcomes": {o: sum(1 for e in expected if e["stated"]["outcome"] == o) for o in ("preserved", "violated", "unresolved")},
        "records_jsonl_sha256": sha((out / "records.jsonl").read_bytes()),
        "vectors": expected}, indent=1) + "\n", encoding="utf-8")
    print(f"core sha256 {cd}; {len(expected)} records {counts}")


if __name__ == "__main__":
    main(sys.argv[1:])
