"""Did a release change the result for any of my packets? For adopters: runs no verifier and needs nothing installed.

Hashes every .json file under SET_DIR (SHA-256 of the file's bytes) and looks each hash up in every release file in
verdict-changes/. A file matches when it is the packet itself (packet_sha256) or a suite vector that wraps it
(file_sha256). Your packets never leave your machine.

  python3 -I tools/check_changes.py SET_DIR [--changes DIR]

Exit 0 when none of your packets changed, 1 when some did. Stdlib only.
"""
import argparse
import hashlib
import json
import os
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))


def fmt(v):
    s = f"{v['outcome']} {v['invariant']}"
    if v.get("blame"):
        s += f", blame {v['blame']}"
    if v.get("first_gap_need"):
        s += f", need {v['first_gap_need']}"
    return s


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("set_dir")
    ap.add_argument("--changes", default=os.path.join(ROOT, "verdict-changes"), help="folder of release files")
    a = ap.parse_args()

    index = {}
    for f in sorted(os.listdir(a.changes)):
        if not f.endswith(".json"):
            continue
        with open(os.path.join(a.changes, f), "rb") as fh:
            rel = json.loads(fh.read().decode("utf-8"))
        for c in rel.get("changes", []):
            for h in {c.get("packet_sha256"), c.get("file_sha256")} - {None}:
                index.setdefault(h, []).append((f, rel, c))

    files = hits = 0
    for d, _, names in os.walk(a.set_dir):
        for n in sorted(names):
            if not n.endswith(".json"):
                continue
            path = os.path.join(d, n)
            with open(path, "rb") as fh:
                h = hashlib.sha256(fh.read()).hexdigest()
            files += 1
            for f, rel, c in index.get(h, []):
                hits += 1
                state = " (with a carried state, or as a step of a sequence: compare in that context)" \
                    if c.get("state_sha256") or "step" in c.get("where", "") else ""
                pr = f"#{c['pr']}" if c.get("pr") else c.get("commit", "?")
                print(f"{os.path.relpath(path, a.set_dir)}: {fmt(c['old'])} -> {fmt(c['new'])}  [{f}, "
                      f"{rel.get('from')}..{rel.get('to')}, {pr}: {c.get('reason', '')}]{state}")
    print(f"{files} files hashed; {hits} changes found for your packets")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
