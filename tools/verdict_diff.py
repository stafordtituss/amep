"""Which packets get a different verdict at git ref B than at ref A? Writes the release file verdict-changes/NAME.json.

Runs the whole suite (vectors/positive, vectors/must-reject and vectors/sequences, each ref's own) and every set in
downstream/registry.json (this checkout's registry and packets) through both reference CLIs at both refs, with verifier
state carried through sequences. A packet is compared only when the same bytes, with the same state, exist at both
refs. For every change it records the packet's sha256, the old and new {outcome, invariant, blame, first_gap_need},
and the first-parent commit (and PR) between A and B that changed it.

  python3 -I tools/verdict_diff.py A B [--name NAME] [--private DIR]

Each ref is checked out with `git worktree add --detach` in a temporary folder and removed with `git worktree remove`.
Hash-only sets are run only with --private (see tools/downstream_check.py); their entries carry no packet path or row
name. Stdlib only. Exit 0 when written, 2 when the CLIs disagree at a ref or a packet can't be run.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import downstream_check as D  # noqa: E402

ROOT = D.ROOT


def git(*args):
    return subprocess.run(["git", "-C", ROOT, *args], capture_output=True, text=True, encoding="utf-8", check=True).stdout.strip()


def sha_bytes(b):
    return hashlib.sha256(b).hexdigest()


def write(tmp, name, data):
    path = os.path.join(tmp, name)
    with open(path, "wb") as fh:
        fh.write(data)
    return path


def suite_groups(tree, tmp):
    """The suite at one checkout, copied into tmp so it outlives the worktree. Each item gets an identity `key`."""
    groups = []
    keys = write(tmp, "suite-keys.json", open(os.path.join(tree, "vectors", "keys.json"), "rb").read())
    for sub in ("positive", "must-reject"):
        d = os.path.join(tree, "vectors", sub)
        for f in sorted(x for x in os.listdir(d) if x.endswith(".json")):
            raw = open(os.path.join(d, f), "rb").read()
            v = json.loads(raw.decode("utf-8"))
            text = v["packet_text"] if "packet_text" in v else json.dumps(v["packet"], ensure_ascii=False)
            pb = text.encode("utf-8", "surrogatepass")
            ps = sha_bytes(pb)
            it = {"packet": write(tmp, f"v-{ps}.json", pb), "keys": keys, "where": f"vectors/{sub}/{f}",
                  "sha256": ps, "file_sha256": sha_bytes(raw)}
            if v.get("state"):
                sb = json.dumps(v["state"], ensure_ascii=False, sort_keys=True).encode("utf-8")
                it["state_sha256"] = sha_bytes(sb)
                it["state_in"] = write(tmp, f"s-{ps}-{it['state_sha256']}.json", sb)
            it["key"] = ("vector", it["where"], ps, it.get("state_sha256"))
            groups.append([it])
    sd = os.path.join(tree, "vectors", "sequences")
    for f in sorted(x for x in os.listdir(sd) if x.endswith(".json")):
        doc = json.load(open(os.path.join(sd, f), encoding="utf-8"))
        kb = json.dumps(doc["keys"], ensure_ascii=False, sort_keys=True).encode("utf-8")
        kf = write(tmp, f"k-{sha_bytes(kb)}.json", kb)
        for seq in doc["sequences"]:
            g, prefix = [], ""
            for n, step in enumerate(seq["steps"], 1):
                pb = json.dumps(step["packet"], ensure_ascii=False).encode("utf-8")
                ps = sha_bytes(pb)
                prefix = sha_bytes((prefix + ps).encode())   # the step's packet and every packet before it
                g.append({"packet": write(tmp, f"q-{ps}.json", pb), "keys": kf, "sha256": ps,
                          "where": f"vectors/sequences/{f} \"{seq['name']}\" step {n}",
                          "key": ("sequence", f, seq["name"], n, prefix)})
            groups.append(g)
    return groups


def registry_groups(private):
    groups, skipped, errors = D.registry_groups(os.path.join(ROOT, "downstream", "registry.json"), private)
    for g in groups:
        for it in g:
            it["key"] = ("set", it["set"], it.get("sequence"), it.get("step"), it["label"], it["sha256"])
    return groups, skipped, errors


def at_ref(ref, groups, wt_parent):
    """Runs groups with the CLIs of `ref`, in a detached worktree that is removed afterwards."""
    path = os.path.join(wt_parent, "ref-" + re.sub(r"[^A-Za-z0-9._-]", "_", ref))
    git("worktree", "add", "--detach", path, ref)
    try:
        return D.run_groups(path, groups(path) if callable(groups) else groups)
    finally:
        try:
            git("worktree", "remove", path)
        except subprocess.CalledProcessError:   # only files the run itself left behind; the checkout is never edited
            git("worktree", "remove", "--force", path)


def results_by_key(rows, errors):
    out = {}
    for it, res in rows:
        py, js = res["py"], res["js"]
        if "error" in py or "error" in js:
            errors.append(f"{it['where'] if 'where' in it else it['set']}: {py.get('error') or js.get('error')}")
        elif py != js:
            errors.append(f"CLIs disagree on {it.get('where') or it['set'] + ' ' + it['sha256']}: python {py}, js {js}")
        else:
            out[it["key"]] = (it, py)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("a")
    ap.add_argument("b")
    ap.add_argument("--name", help="release file name, without .json (default: A..B)")
    ap.add_argument("--private", help="folder with the packets of the hash-only sets")
    ap.add_argument("--out", help="write here instead of verdict-changes/NAME.json")
    a = ap.parse_args()
    ra, rb = git("rev-parse", a.a + "^{commit}"), git("rev-parse", a.b + "^{commit}")
    tmp = tempfile.mkdtemp(prefix="amep-verdict-diff-")
    wt = os.path.join(tmp, "worktrees")
    os.makedirs(wt)
    errors = []

    reg, skipped, rerr = registry_groups(a.private)
    errors += rerr
    res = {}
    groups_at = {}
    for side, ref in (("a", ra), ("b", rb)):
        st = os.path.join(tmp, side)
        os.makedirs(st)
        captured = {}

        def groups(path, st=st, captured=captured):
            captured["suite"] = suite_groups(path, st)
            return captured["suite"] + reg
        print(f"running the suite and {len(reg)} registered groups at {ref[:7]} ...", file=sys.stderr)
        res[side] = results_by_key(at_ref(ref, groups, wt), errors)
        groups_at[side] = captured["suite"] + reg

    common = [k for k in res["b"] if k in res["a"]]
    changed = [k for k in common if res["a"][k][1] != res["b"][k][1]]

    # attribute each change to the first first-parent commit after A whose CLIs give the new verdict
    commits = git("rev-list", "--first-parent", "--reverse", f"{ra}..{rb}").split()
    by_group = {}
    for g in groups_at["b"]:
        for it in g:
            by_group[it["key"]] = g
    need = {}
    for k in changed:
        need[id(by_group[k])] = by_group[k]
    cache = {}

    def verdicts_at(c):
        if c not in cache:
            cache[c] = {it["key"]: r["py"] for it, r in at_ref(c, list(need.values()), wt)}
        return cache[c]
    attrib = {}
    for k in changed:
        lo, hi = 0, len(commits) - 1   # commits[hi] == B gives the new verdict
        while lo < hi:
            mid = (lo + hi) // 2
            if verdicts_at(commits[mid]).get(k) == res["b"][k][1]:
                hi = mid
            else:
                lo = mid + 1
        attrib[k] = commits[lo]

    entries, merged = [], {}
    for k in changed:
        it, new = res["b"][k]
        old = res["a"][k][1]
        c = attrib[k]
        subj = git("log", "-1", "--format=%s", c)
        m = re.match(r"Merge pull request #(\d+)", subj)
        pr = int(m.group(1)) if m else None
        reason = (git("log", "-1", "--format=%b", c).strip().splitlines() or [subj])[0] if m else subj
        e = {"packet_sha256": it["sha256"]}
        if it.get("file_sha256"):
            e["file_sha256"] = it["file_sha256"]
        if it.get("state_sha256"):
            e["state_sha256"] = it["state_sha256"]
        if "set" in it:
            e["set"] = it["set"]
            if it["visibility"] == "public":
                e["where"] = f"{it['set']}: {it['label']}"
            else:
                e["where"] = "hash-only"
        else:
            e["where"] = it["where"]
        e.update({"old": old, "new": new, "commit": c[:7], "pr": pr, "reason": reason, "adopters_notified": False})
        if "set" in it and it["visibility"] != "public":
            # one entry per distinct packet and change; no path, row name or sequence name
            mk = (it["set"], it["sha256"], json.dumps(old), json.dumps(new))
            if mk in merged:
                merged[mk]["occurrences"] += 1
                continue
            e["occurrences"] = 1
            merged[mk] = e
        entries.append(e)

    suite_a = {it["key"] for g in groups_at["a"] for it in g if "set" not in it}
    suite_b = {it["key"] for g in groups_at["b"] for it in g if "set" not in it}
    out = {"format": "amep-verdict-changes-1", "from": a.a, "from_commit": ra[:7], "to": a.b, "to_commit": rb[:7],
           "note": "Every packet whose verdict (outcome, deciding invariant, blame, first gap's need) differs between the two refs, on both reference CLIs. Packets are named by the SHA-256 of their bytes (file_sha256 is the suite vector file that wraps the packet). Check your own packets with: python3 -I tools/check_changes.py YOUR_FOLDER",
           "compared": {"suite_packets": len([k for k in common if k[0] != "set"]),
                        "registered_packets": len([k for k in common if k[0] == "set"]),
                        "suite_only_at_from": len(suite_a - suite_b), "suite_only_at_to": len(suite_b - suite_a),
                        "hash_only_sets_not_run": skipped},
           "changes": entries}
    path = a.out or os.path.join(ROOT, "verdict-changes", f"{a.name or (a.a + '..' + a.b).replace('/', '_')}.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1, ensure_ascii=False)
        fh.write("\n")
    n_suite = sum(1 for e in entries if "set" not in e)
    print(f"{len(entries)} changes ({n_suite} suite, {len(entries) - n_suite} registered) between {ra[:7]} and {rb[:7]}; "
          f"{out['compared']['suite_packets']} suite and {out['compared']['registered_packets']} registered packets compared -> {path}")
    for e in entries:
        print(f"  {e['where']} {e['packet_sha256'][:12]}: {D.fmt(e['old'])} -> {D.fmt(e['new'])} ({e['commit']}, #{e['pr']})")
    if skipped:
        print(f"not run (private): {len(skipped)} sets")
    for e in errors:
        print(f"ERROR {e}")
    return 2 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
