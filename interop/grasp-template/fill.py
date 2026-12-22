"""Self-check for the GRASP packet template: fill it with TEST keys and check both reference verifiers.

Fills packet.template.json and keys.template.json with example values and the repository's deterministic TEST keys,
signs every object with a version-2 proof (spec 12.2), and writes:

  example.filled.json   the filled, signed packet
  example.keys.json     its key set

Then it runs both reference verifiers' command-line tools on the result, exactly as README.md tells a reader to, and
compares them with expected.json, which was committed before this file existed.

  python3 -I interop/grasp-template/fill.py           write the example and check
  python3 -I interop/grasp-template/fill.py --check   rebuild in memory, compare with the files, and check

The TEST keys are derived from public labels. They protect nothing; never use them for a real packet.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "verifier", "python"))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))

from amep_verifier import Signer  # noqa: E402
from amep_protocol.core import approval_digest, digest  # noqa: E402

T = 1797000000   # 2026-12-12, seconds since the epoch

# What a reader puts in place of each FILL placeholder. A placeholder that appears in several places gets the same
# value in each. These are fictional; GRASP's own packet replaces every one of them.
EXAMPLE = {
    "FILL principal": "person:example-owner",
    "FILL principal operator": "org:example-owner",
    "FILL observer operator": "org:example-forge",
    "FILL action": "repo.pull_request.open",
    "FILL resource": "repo:example-org/example-repo",
    "FILL effect class": "write_shared",
    "FILL mandate expiry": T + 30 * 86400,
    "FILL adapter": "example-forge-api",
    "FILL adapter version": "v1",
    "FILL actor": "agent:grasp-example",
    "FILL call time": T + 10,
    "FILL observer": "service:example-forge",
    "FILL assurance": "L3",
    "FILL execution time": T + 12,
    "FILL presence": "webauthn",
    "FILL approval expiry": T + 3600,
}


def fill(o):
    if isinstance(o, dict):
        return {k: fill(v) for k, v in o.items()}
    if isinstance(o, list):
        return [fill(v) for v in o]
    if isinstance(o, str) and o.startswith("FILL "):
        if o in EXAMPLE:
            return EXAMPLE[o]
        raise KeyError(f"no example value for {o!r}")
    return o


def build():
    keys_t = json.load(open(os.path.join(HERE, "keys.template.json")))
    signers = {kid: Signer(kid, entry["roles"]) for kid, entry in keys_t.items()}
    keys = {kid: {**fill({k: v for k, v in entry.items() if k != "x"}), "x": signers[kid].public()["x"]}
            for kid, entry in keys_t.items()}
    keys = {kid: {k: e[k] for k in ("kid", "alg", "x", "roles", "operator", "clock_skew")} for kid, e in keys.items()}

    p = fill(json.load(open(os.path.join(HERE, "packet.template.json"))))

    def sign(obj):   # the proof placeholder names the key: "SIGN <kid>"
        kid = obj["proof"].split(" ", 1)[1]
        return signers[kid].sign({k: v for k, v in obj.items() if k != "proof"}, v=2)

    p["mandates"] = [sign(m) for m in p["mandates"]]
    p["interpretations"] = [sign(a) for a in p["interpretations"]]
    p["invocations"] = [sign(i) for i in p["invocations"]]
    by_id = {i["id"]: i for i in p["invocations"]}
    for e in p["effects"]:   # spec 5.14: the digest of the exact signed invocation, proof included
        e["invocation_digest"] = digest(by_id[e["invocation"]])
    p["effects"] = [sign(e) for e in p["effects"]]
    for ap in p.get("approvals", []):   # spec 5.10: the executed body without its time
        ap["effect_digest"] = approval_digest(p["effects"][0]["executed"])
    if "approvals" in p:
        p["approvals"] = [sign(ap) for ap in p["approvals"]]
    left = [s for s in json.dumps(p).split('"') if s.startswith(("FILL ", "SIGN ", "COMPUTE "))]
    if left:
        raise ValueError(f"placeholders left: {left}")
    return {"example.filled.json": json.dumps(p, indent=1) + "\n", "example.keys.json": json.dumps(keys, indent=1) + "\n"}


def run(cmd):
    out = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if out.returncode == 3:
        raise RuntimeError(f"{' '.join(cmd)}: {out.stderr.strip()}")
    return json.loads(out.stdout)


def rows(results, id_key):
    return {r[id_key]: [r["outcome"], r["invariant"], [g["need"] for g in (r.get("gaps") or [])]] for r in results}


def main() -> int:
    files = build()
    if "--check" in sys.argv:
        stale = [n for n, c in files.items() if not os.path.exists(os.path.join(HERE, n)) or open(os.path.join(HERE, n)).read() != c]
        if stale:
            print("out of date:", ", ".join(stale))
            return 1
    else:
        for n, c in files.items():
            open(os.path.join(HERE, n), "w").write(c)
    pkt, keys = "interop/grasp-template/example.filled.json", "interop/grasp-template/example.keys.json"
    env = {**os.environ, "PYTHONPATH": os.path.join(ROOT, "packages", "python", "src")}
    py = json.loads(subprocess.run([sys.executable, "-I", "-c",
                                    "import sys; sys.path.insert(0, sys.argv[1]); from amep_protocol.cli import main; sys.exit(main(sys.argv[2:]))",
                                    env["PYTHONPATH"], "verify", pkt, "--keys", keys, "--json"],
                                   cwd=ROOT, capture_output=True, text=True).stdout)
    js = run(["node", "packages/js/bin/amep-protocol.mjs", "verify", pkt, "--keys", keys, "--json"])
    want = json.load(open(os.path.join(HERE, "expected.json")))["example.filled.json"]
    got_py, got_js = rows(py["results"], "invocation"), rows(js["results"], "id")
    ok = got_py == want and got_js == want
    print(f"{'ok  ' if ok else 'FAIL'} example.filled.json python={json.dumps(got_py)} js={json.dumps(got_js)} expected={json.dumps(want)}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
