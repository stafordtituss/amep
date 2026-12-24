"""Downstream canary: does any adopter's registered packet get a different result than the one they acknowledged?

Runs both reference CLIs (packages/python and packages/js) on every packet in downstream/registry.json, carrying
verifier state through sequences (spec 10.7), and compares each packet's verdict (outcome, deciding invariant, blame,
first gap's need) to the `acknowledged` value in the registry. A difference fails unless verdict-changes/unreleased.json
lists it (same packet sha256, same old and new). The two CLIs disagreeing always fails.

Hash-only sets keep their packets off this repo. Their entries live in downstream/private/ (not committed) and the
maintainer runs them locally before each release, with --private pointing at the adopter's packets. Each packet's
sha256 is checked before it is run.

  python3 -I tools/downstream_check.py [--private DIR] [--amep DIR] [--json OUT]

--amep runs the CLIs from another checkout (for example an older commit), with this checkout's registry and packets.
Exit codes: 0 clean, 1 an unacknowledged change, 2 the CLIs disagree, or an error. Stdlib only.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
FIELDS = ("outcome", "invariant", "blame", "first_gap_need")


def load(path):
    with open(path, "rb") as fh:
        return json.loads(fh.read().decode("utf-8"))


def sha256_file(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


class CLIError(Exception):
    pass


def norm(v):
    g = v.get("gaps") or []
    return {"outcome": v.get("outcome"), "invariant": v.get("invariant"), "blame": v.get("blame"),
            "first_gap_need": g[0].get("need") if g else None}


def py_verdict(results):
    # the packet verdict exactly as amep_protocol.core.verdict picks it (spec 10.5): the first violated result, else the
    # first unresolved one, else the first result; an empty packet is unresolved I7 with an `invocation` gap
    for o in ("violated", "unresolved"):
        r = next((r for r in results if r["outcome"] == o), None)
        if r:
            return r
    return results[0] if results else {"outcome": "unresolved", "invariant": "I7", "blame": None,
                                       "gaps": [{"need": "invocation", "ref": "-"}]}


def run_cli(amep, which, packet, keys, state_in, state_out):
    """One CLI on one packet. Returns the normalized verdict; raises CLIError if the CLI gives no JSON."""
    if which == "py":
        argv = ["amep-protocol", "verify", packet, "--keys", keys, "--json", "--state-out", state_out]
        if state_in:
            argv += ["--state", state_in]
        code = ("import sys, runpy; sys.dont_write_bytecode = True; sys.path.insert(0, %r); sys.argv = %r; runpy.run_module('amep_protocol.cli', run_name='__main__')"
                % (os.path.join(amep, "packages", "python", "src"), argv))
        cmd = [sys.executable, "-I", "-c", code]
    else:
        cmd = ["node", os.path.join(amep, "packages", "js", "bin", "amep-protocol.mjs"), "verify", packet, "--keys", keys,
               "--json", "--state-out", state_out] + (["--state", state_in] if state_in else [])
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
    try:
        j = json.loads(r.stdout)
    except ValueError:
        raise CLIError(f"{which} CLI gave no JSON for {packet} (exit {r.returncode}): {(r.stderr or r.stdout).strip()[:300]}")
    return norm(j["verdict"] if which == "js" else py_verdict(j["results"]))


def vector_input(path, tmp):
    """A suite vector wraps its packet ({"packet": ...} or {"packet_text": ...}, with an optional "state"). Writes the
    packet, and the state if any, to files the CLIs can read. Returns (packet_file, state_file or None)."""
    v = load(path)
    fd, pf = tempfile.mkstemp(dir=tmp, suffix="-packet.json")
    with os.fdopen(fd, "w", encoding="utf-8", errors="surrogatepass", newline="") as fh:
        fh.write(v["packet_text"] if "packet_text" in v else json.dumps(v["packet"], ensure_ascii=False))
    sf = None
    if v.get("state"):
        fd, sf = tempfile.mkstemp(dir=tmp, suffix="-state.json")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(v["state"], fh, ensure_ascii=False)
    return pf, sf


def run_group(amep, items, tmp):
    """Runs one group of items in order on both CLIs. An item is a dict with packet, keys, and optionally state_in
    (a state file for the first step); each later item in the group gets the state the item before it wrote."""
    out = []
    prev = {"py": None, "js": None}
    for n, it in enumerate(items):
        res = {}
        if it.get("vector"):
            pf, sf = vector_input(it["vector"], tmp)
            it = {**it, "packet": pf, **({"state_in": sf} if sf and n == 0 else {})}
        for which in ("py", "js"):
            fd, so = tempfile.mkstemp(dir=tmp, suffix=f"-{which}.json")
            os.close(fd)
            os.unlink(so)
            si = it.get("state_in") if n == 0 else prev[which]
            try:
                res[which] = run_cli(amep, which, it["packet"], it["keys"], si, so)
            except CLIError as e:
                res[which] = {"error": str(e)}
            prev[which] = so if os.path.exists(so) else None
        out.append((it, res))
    return out


def run_groups(amep, groups, jobs=None):
    """groups: list of item lists. Returns [(item, {"py": verdict, "js": verdict})] in input order."""
    tmp = tempfile.mkdtemp(prefix="amep-downstream-")
    with ThreadPoolExecutor(max_workers=jobs or min(8, os.cpu_count() or 4)) as ex:
        done = list(ex.map(lambda g: run_group(amep, g, tmp), groups))
    return [x for g in done for x in g]


def registry_groups(registry_path, private_dir=None, private_entries=None):
    """Reads the registry and turns each packet into an item. Hash-only sets are read from private_entries (a folder of
    entry files, downstream/private/) and run only when private_dir is given. Returns (groups, skipped_private, errors)."""
    reg = load(registry_path)
    base = os.path.dirname(os.path.abspath(registry_path))
    root = os.path.normpath(os.path.join(base, ".."))
    groups, skipped, errors = [], [], []
    for s in reg["sets"]:
        if s["visibility"] == "hash-only":
            if not private_dir:
                skipped.append(s["id"])
                continue
            ef = os.path.join(private_entries or os.path.join(base, "private"), f"{s['id']}.json")
            if not os.path.exists(ef):
                errors.append(f"{s['id']}: no local entry file {ef}")
                continue
            entry, pbase = load(ef), private_dir
            # a hash-only set may publish its packet hashes (and its key set's) in the registry; the local entry must
            # then name exactly those packets, so the published list is the set that is actually run
            pub = s.get("packet_sha256")
            if pub is not None and sorted(pub) != sorted(p["sha256"] for p in entry["packets"]):
                errors.append(f"{s['id']}: the local entry's packets are not the {len(pub)} hashes published in the registry")
                continue
            kf = os.path.join(pbase, entry["keys"])
            if s.get("keys_sha256") and os.path.exists(kf) and sha256_file(kf) != s["keys_sha256"]:
                errors.append(f"{s['id']}: {entry['keys']} has sha256 {sha256_file(kf)}, registered {s['keys_sha256']}")
                continue
        else:
            entry, pbase = s, os.path.join(root, s["root"])
        keys = os.path.join(pbase, entry["keys"])
        seqs = {}
        for p in entry["packets"]:
            path = os.path.join(pbase, p["path"])
            if not os.path.exists(path):
                errors.append(f"{s['id']}: missing packet {p['path']}")
                continue
            got = sha256_file(path)
            if got != p["sha256"]:
                errors.append(f"{s['id']}: {p['path']} has sha256 {got}, registered {p['sha256']}")
                continue
            it = {"set": s["id"], "adopter": s["adopter"], "visibility": s["visibility"], "keys": keys,
                  **({"vector": path} if p.get("vector") else {"packet": path}),
                  "sha256": p["sha256"], "acknowledged": p["acknowledged"], "label": p.get("label") or p["path"],
                  "sequence": p.get("sequence"), "step": p.get("step")}
            if p.get("state_in"):
                it["state_in"] = os.path.join(pbase, p["state_in"])
            if p.get("sequence"):
                seqs.setdefault(p["sequence"], []).append(it)
            else:
                groups.append([it])
        for seq in seqs.values():
            groups.append(sorted(seq, key=lambda x: x["step"]))
    return groups, skipped, errors


def acknowledged_changes(root):
    path = os.path.join(root, "verdict-changes", "unreleased.json")
    return load(path).get("changes", []) if os.path.exists(path) else []


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--private", help="folder with the packets of the hash-only sets (maintainer, before a release)")
    ap.add_argument("--private-entries", help="folder of hash-only entry files (default downstream/private)")
    ap.add_argument("--amep", default=ROOT, help="checkout whose CLIs are run (default: this one)")
    ap.add_argument("--registry", default=os.path.join(ROOT, "downstream", "registry.json"))
    ap.add_argument("--no-unreleased", action="store_true", help="ignore verdict-changes/unreleased.json")
    ap.add_argument("--json", help="write every packet's results here")
    a = ap.parse_args()

    groups, skipped, errors = registry_groups(a.registry, a.private, a.private_entries)
    for e in errors:
        print(f"ERROR {e}")
    known = [] if a.no_unreleased else acknowledged_changes(ROOT)
    rows = run_groups(os.path.abspath(a.amep), groups)
    changed = unack = disagree = 0
    report = []
    for it, res in rows:
        py, js = res["py"], res["js"]
        where = f"{it['set']} {it['label']}" if it["visibility"] == "public" else f"{it['set']} sha256 {it['sha256']}"
        row = {"set": it["set"], "sha256": it["sha256"], "acknowledged": it["acknowledged"], "py": py, "js": js}
        if it["visibility"] == "public":
            row["path"] = it["label"]
        report.append(row)
        if "error" in py or "error" in js:
            errors.append(f"{where}: {py.get('error') or js.get('error')}")
            continue
        if py != js:
            disagree += 1
            print(f"DISAGREE {where}\n  python: {py}\n  js:     {js}")
            continue
        if py != it["acknowledged"]:
            changed += 1
            hit = next((c for c in known if c.get("packet_sha256") == it["sha256"] and c.get("old") == it["acknowledged"]
                        and c.get("new") == py), None)
            state = "acknowledged in unreleased.json" + ("" if not hit or hit.get("adopters_notified") else
                                                         ", adopters not notified yet") if hit else "UNACKNOWLEDGED"
            unack += not hit
            print(f"CHANGED {where}: {fmt(it['acknowledged'])} -> {fmt(py)} ({state})")
    n_sets = len({it["set"] for g in groups for it in g})
    print(f"{len(rows)} packets in {n_sets} sets run on both CLIs: {len(rows) - changed - disagree} as acknowledged, "
          f"{changed} changed ({unack} unacknowledged), {disagree} CLI disagreements, {len(errors)} errors")
    if skipped:
        print(f"not run (private): {len(skipped)} sets ({', '.join(skipped)}); the maintainer runs them with --private")
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump({"amep": a.amep, "rows": report, "not_run_private": skipped}, fh, indent=1)
    if disagree or errors:
        return 2
    return 1 if unack else 0


def fmt(v):
    s = f"{v['outcome']} {v['invariant']}"
    if v.get("blame"):
        s += f", blame {v['blame']}"
    if v.get("first_gap_need"):
        s += f", need {v['first_gap_need']}"
    return s


if __name__ == "__main__":
    sys.exit(main())
