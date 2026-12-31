"""Check that AMEP still gives the verdicts JFrog's APE repository publishes for its AMEP examples.

  python3 -I interop/jfrog-ape/upstream/check.py              (from the repository root)
  python3 -I interop/jfrog-ape/upstream/check.py --upstream   (also ask GitHub whether upstream's files moved)

jfrog/agentic-process-evidence carries AMEP verdicts as in-toto statements in
integrations/amep/Evidence_Predicate/examples/example_{1,2,3}.json. Copies from one pinned commit are vendored, byte
for byte, in the folder PINNED.json describes. This script:
  1. checks the vendored bytes against the sha256 values in PINNED.json;
  2. for each example, finds the AMEP packet in this repository whose sha256 (of the exact bytes) is the predicate's
     packet digest, the key set whose sha256 of its JCS form is the keyset digest, and the delegation scope whose
     sha256 is the mandate digest, as verdicts.verdict_record and release-gate/generate.py compute them;
  3. re-runs this repository's Python reference verifier on that packet and compares outcome, invariant, blame and
     gaps of the packet verdict and of every per-call result with the upstream predicate.
Any difference, or a digest with no file behind it, fails with a message naming the example and the field. The
verifier version the upstream statement names is reported, not compared: it is informative in a verdict record.

--upstream fetches the same paths from upstream's default branch with `gh api` and reports whether they still match
the pin. It never fails the check: upstream is free to move, and the pin is what AMEP's CI holds itself to.

Set AMEP_DIR to use another AMEP checkout's Python package. Needs Python 3.10+ with `cryptography`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
PIN_DIR = os.path.join(HERE, "2d13bcc")
SEARCH = [os.path.join(REPO, "interop", "jfrog-ape"), os.path.join(REPO, "interop", "in-toto")]
FIELDS = ("outcome", "invariant", "blame", "gaps")

sys.path.insert(0, os.path.join(os.environ.get("AMEP_DIR", REPO), "packages", "python", "src"))
import amep_protocol  # noqa: E402
from amep_protocol.core import canon, evaluate_text  # noqa: E402
from amep_protocol.verdicts import verdict_record  # noqa: E402

failures = []


def check(ok: bool, what: str):
    print(("ok    " if ok else "FAIL  ") + what)
    if not ok:
        failures.append(what)


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def json_files():
    """Every committed .json under the folders the examples can come from, except the vendored copies themselves."""
    for root in SEARCH:
        for d, dirs, files in os.walk(root):
            dirs[:] = sorted(x for x in dirs if os.path.join(d, x) != HERE)
            for f in sorted(files):
                if f.endswith(".json"):
                    yield os.path.join(d, f)


def index():
    """({sha256 of bytes: path}, {sha256 of JCS form: path}) over the candidate files."""
    by_bytes, by_jcs = {}, {}
    for p in json_files():
        b = open(p, "rb").read()
        by_bytes.setdefault(sha(b), p)
        try:
            obj = json.loads(b)
        except ValueError:
            continue
        if isinstance(obj, dict):
            try:
                by_jcs.setdefault(sha(canon(obj)), p)
            except (TypeError, ValueError):
                pass
    return by_bytes, by_jcs


def rel(p: str) -> str:
    return os.path.relpath(p, REPO)


def compare(name: str, where: str, want: dict, got: dict):
    for f in FIELDS:
        if want.get(f) != got.get(f):
            check(False, f"{name}: {where} {f}: upstream says {json.dumps(want.get(f))}, "
                         f"AMEP {amep_protocol.__version__} says {json.dumps(got.get(f))}")
            return False
    return True


def check_example(name: str, st: dict, by_bytes: dict, by_jcs: dict):
    pred = st.get("predicate", {})
    pk, ks, md = pred.get("packet", {}).get("sha256"), pred.get("keyset", {}).get("sha256"), \
        pred.get("mandate", {}).get("digest", {}).get("sha256")
    packet, keys, scope = by_bytes.get(pk), by_jcs.get(ks), by_bytes.get(md)
    check(packet is not None, f"{name}: predicate.packet.sha256 {pk} is " + (rel(packet) if packet else "not any file in this repository"))
    check(keys is not None, f"{name}: predicate.keyset.sha256 {ks} is " + (f"the JCS form of {rel(keys)}" if keys else "not any key set in this repository"))
    if md is not None:
        check(scope is not None, f"{name}: predicate.mandate.digest.sha256 {md} is " + (rel(scope) if scope else "not any file in this repository"))
    if packet is None or keys is None:
        return
    packet_bytes = open(packet, "rb").read()
    key_set = json.loads(open(keys, "rb").read())
    rec = verdict_record(packet_bytes, key_set, evaluate_text(packet_bytes.decode("utf-8"), key_set))
    ok = compare(name, "packet verdict", pred.get("verdict", {}), rec["verdict"])
    want_ids = [r.get("id") for r in pred.get("results", [])]
    got = {r["id"]: r for r in rec["results"]}
    if want_ids != [r["id"] for r in rec["results"]]:
        check(False, f"{name}: results: upstream lists calls {want_ids}, AMEP {amep_protocol.__version__} gives "
                     f"{[r['id'] for r in rec['results']]}")
        ok = False
    for r in pred.get("results", []):
        if r.get("id") in got:
            ok = compare(name, f"result {r['id']}", r, got[r["id"]]) and ok
    v = pred.get("verdict", {})
    upstream_ver = pred.get("verifier", {}).get("version", "?")
    if ok:
        check(True, f"{name}: AMEP {amep_protocol.__version__} reproduces the packet verdict ({v.get('outcome')} "
                    f"{v.get('invariant')}) and all {len(want_ids)} per-call results (upstream verdict computed with amep-protocol {upstream_ver})")


def upstream_report(pin: dict):
    """Report, never fail: do upstream's files on the default branch still match the pin?"""
    owner_repo = pin["repo"].split("github.com/", 1)[1]
    print(f"\nupstream: comparing {owner_repo} default branch with the pin {pin['commit'][:7]}")
    for f, want in pin["files"].items():
        p = subprocess.run(["gh", "api", f"repos/{owner_repo}/contents/{pin['path']}/{f}",
                            "-H", "Accept: application/vnd.github.raw"], capture_output=True)
        if p.returncode != 0:
            print(f"note  {f}: could not fetch ({(p.stderr.decode(errors='replace').strip() or 'gh api failed')[:200]})")
        elif sha(p.stdout) == want:
            print(f"same  {f}: upstream still matches the pin")
        else:
            print(f"moved {f}: upstream sha256 is now {sha(p.stdout)}; re-vendor it to check the new verdicts")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--upstream", action="store_true", help="also report whether upstream's files moved from the pin")
    a = ap.parse_args(argv)
    pin_path = os.path.join(PIN_DIR, "PINNED.json")
    if not os.path.exists(pin_path):
        print(f"FAIL  {rel(pin_path)} is missing: nothing says which upstream files are pinned\n\n1 check(s) failed")
        return 1
    pin = json.load(open(pin_path, encoding="utf-8"))
    print(f"APE examples pinned at {pin['repo']}@{pin['commit'][:7]} ({pin['path']}); AMEP verifier amep-protocol "
          f"{amep_protocol.__version__}")
    by_bytes, by_jcs = index()
    for f, want in pin["files"].items():
        path = os.path.join(PIN_DIR, f)
        b = open(path, "rb").read() if os.path.exists(path) else None
        check(b is not None and sha(b) == want, f"{f}: vendored bytes match PINNED.json"
              + ("" if b is None or sha(b) == want else f" (found {sha(b)})") + ("" if b is not None else " (file missing)"))
        if b is None or sha(b) != want:
            continue
        check_example(f, json.loads(b), by_bytes, by_jcs)
    if a.upstream:
        upstream_report(pin)
    print(f"\n{'all checks passed' if not failures else str(len(failures)) + ' check(s) failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
