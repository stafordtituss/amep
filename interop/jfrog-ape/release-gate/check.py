"""Run every check for the APE release gate against the committed files and expected.json.

  python3 -I interop/jfrog-ape/release-gate/check.py        (from the repository root)

It uses this repository's reference verifiers (packages/python and packages/js); set AMEP_DIR to use another AMEP
checkout. The checks:
  1. the Python reference verifier is the version in expected.json, the one the committed verdicts name, or an
     unreleased development build after it (main between releases), which must then reproduce them byte for byte;
  2. generate.py is deterministic: two runs are byte-identical, and both equal the committed fixtures and examples;
  3. both AMEP reference verifiers (Python and JavaScript CLIs) give each packet the verdict in expected.json;
  4. gate.py gives each case the decision and exit code in expected.json, including the wrong-subject case, the
     multi-session cases (every session the process declares, and every session the orchestrator requires, must have
     exactly one verdict under an accepted mandate, or the gate refuses) and the mandate cases (a verdict under a
     mandate the receiver doesn't accept is set aside; one whose packet holds another mandate is refused);
  5. ../upstream/check.py: the verdicts JFrog's APE repository publishes for its AMEP examples still reproduce.
Needs Python 3.10+ with `cryptography`, Node.js and git.
"""
from __future__ import annotations

import filecmp
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
FX = os.path.join(HERE, "fixtures")
REPO = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
EXPECTED = json.load(open(os.path.join(HERE, "expected.json")))
failures = []


def check(ok: bool, what: str):
    print(("ok    " if ok else "FAIL  ") + what)
    if not ok:
        failures.append(what)


def run(cmd, env):
    p = subprocess.run(cmd, capture_output=True, text=True, env=env)
    return p.returncode, p.stdout + p.stderr


def same_tree(a: str, b: str) -> bool:
    c = filecmp.dircmp(a, b)
    if c.left_only or c.right_only or c.funny_files:
        return False
    _, mismatch, errors = filecmp.cmpfiles(a, b, c.common_files, shallow=False)
    return not mismatch and not errors and all(same_tree(os.path.join(a, d), os.path.join(b, d)) for d in c.common_dirs)


def main() -> int:
    amep = os.environ.get("AMEP_DIR", REPO)
    env = {**os.environ, "PYTHONPATH": os.path.join(amep, "packages", "python", "src")}
    py, gen = sys.executable, os.path.join(HERE, "generate.py")
    _, out = run([py, "-c", "import amep_protocol as a; print(a.__version__, getattr(a, 'LAST_RELEASE', a.__version__))"], env)
    version, last = (out.split() + ["?", "?"])[:2]
    want = EXPECTED["amep"]["package"]
    if f"amep-protocol {version}" == want:
        check(True, f"reference verifier is {want}")
    else:
        # The statements name the release that produced them, so they stay at the pin; a build from main between
        # releases is checked against them (generate.py --check below) rather than renaming them.
        check(".dev" in version and f"amep-protocol {last}" == want,
              f"reference verifier is {want} or an unreleased build after it (found amep-protocol {version}, "
              f"last release {last})")

    with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
        run([py, gen, "--out", t1], env)
        run([py, gen, "--out", t2], env)
        check(same_tree(t1, t2), "generate.py: two runs are byte-identical")
    code, out = run([py, gen, "--check"], env)
    check(code == 0, "generate.py --check: committed fixtures and statements reproduce byte for byte (" + out.strip().splitlines()[-1] + ")")

    keys = os.path.join(FX, "keys.json")

    def verify_packet(name: str, packet: str, exp: dict):
        for label, cmd in (("python", [py, "-m", "amep_protocol.cli", "verify", packet, "--keys", keys, "--json"]),
                           ("js", ["node", os.path.join(amep, "packages", "js", "bin", "amep-protocol.mjs"), "verify", packet,
                                   "--keys", keys, "--json"])):
            _, out = run(cmd, env)
            got = json.loads(out)
            v = got["verdict"]
            # the Python CLI names a call "invocation", the JavaScript CLI "id"
            bad = [{**r, "invocation": r.get("invocation", r.get("id"))} for r in got["results"] if r["outcome"] != "preserved"]
            ok = v["outcome"] == exp["outcome"] and v["invariant"] == exp["invariant"]
            if "invocation" in exp:
                ok = ok and [r["invocation"] for r in bad] == [exp["invocation"]]
            if "blame" in exp:
                ok = ok and bad[0]["blame"] == exp["blame"]
            if "gap" in exp:
                ok = ok and [g["need"] for g in bad[0]["gaps"]] == [exp["gap"]]
            check(ok, f"{name}: AMEP {label} verifier says {v['outcome']} {v['invariant']}"
                      + (f" on {', '.join(r['invocation'] for r in bad)}" if bad else ""))

    for name, exp in EXPECTED.get("packets", {}).items():
        verify_packet(name, os.path.join(FX, name, "amep-packet.json"), exp)

    for name, case in EXPECTED["cases"].items():
        if case.get("amepVerdict"):
            verify_packet(name, os.path.join(FX, case["amep"], "amep-packet.json"), case["amepVerdict"])
        cmd = [py, os.path.join(HERE, "gate.py"),
               "--ape-evidence", os.path.join(FX, case["ape"], "ape-process-evidence.json"),
               "--verifier-keys", os.path.join(FX, "verifier-key.json"), "--keys", keys]
        for m in case.get("mandates", EXPECTED["mandates"]["default"]):
            cmd += ["--accepted-mandate", os.path.join(FX, m)]
        for d in case.get("assessments", [case.get("amep")]):
            cmd += ["--amep-verdict", os.path.join(FX, d, "amep-verdict.dsse.json"),
                    "--packet", os.path.join(FX, d, "amep-packet.json")]
        if case.get("required"):
            cmd += ["--required-sessions", os.path.join(FX, case["required"])]
        code, out = run(cmd, env)
        last = out.strip().splitlines()[-1] if out.strip() else "(no output)"
        g = case["gate"]
        ok = code == g["exit"] and last.startswith(g["decision"]) and ("reason" not in g or g["reason"] in last)
        check(ok, f"{name}: gate exit {code}, {last}")

    # The verdicts JFrog's APE repository publishes for its AMEP examples, pinned in ../upstream/: this verifier must
    # still give each of them, so a change to AMEP that would alter a published verdict fails here first.
    code, out = run([py, "-I", os.path.join(HERE, "..", "upstream", "check.py")], {**env, "AMEP_DIR": amep})
    for line in out.strip().splitlines():
        if line.startswith("FAIL"):
            print("      " + line)
    check(code == 0, "upstream/check.py: APE's published AMEP examples still reproduce (" + (out.strip().splitlines() or ["(no output)"])[-1] + ")")

    print(f"\n{'all checks passed' if not failures else str(len(failures)) + ' check(s) failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
