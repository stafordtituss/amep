"""Checks the outside implementations listed in implementations/ against the suites as they are now.

Each entry pins, per case, what the implementer ran: the file and the SHA-256 of its bytes at the commit they ran, the
expected result at that commit, and what they reported. For each pinned case this prints one of:
  current    the case's bytes and expected result are unchanged, and the implementer's result agrees with it
  stale      the case changed since they ran (its bytes or its expected result): their result says nothing about it now
  finding    the implementer's result disagrees with the expected result of the suite they ran
  unchecked  the case isn't available here (another repository or an unmerged branch; see --root)
and, where a run names the suite's index of cases (cases_from), the cases added since the run.

Standard library only. From the repository root:
  python3 -I tools/check_implementations.py
  python3 -I tools/check_implementations.py --root https://github.com/stafordtituss/agent-identity=../agent-identity
  python3 -I tools/check_implementations.py --root https://github.com/stafordtituss/amep@interop-aauth-response=DIR
Options:
  --root REPO[@REF]=DIR  read REPO's files from DIR (for runs on REF only, if given). This repository is read from
                         this checkout by default.
  --strict               exit 1 on stale cases too (by default only findings and malformed entries fail)
  --github               also print GitHub Actions annotations
Exit status: 0 if there are no findings and every entry is well formed (and, with --strict, nothing is stale).
"""
import hashlib
import json
import os
import re
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
THIS_REPO = "https://github.com/stafordtituss/amep"
STATUSES = {"reported"}   # an outside run the implementer reported in public; nobody else has re-run it
REQUIRED = ("id", "implementer", "implementation", "implements", "status", "listing", "runs")
RUN_REQUIRED = ("suite", "repository", "commit", "date", "reported", "sources", "results")
COMMIT = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")


def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


def read_json(path):
    return json.loads(read_bytes(path).decode("utf-8"))


def validate(e, fname):
    problems = []
    for k in REQUIRED:
        if not e.get(k):
            problems.append(f"{fname}: missing {k}")
    if e.get("id") and fname != e["id"] + ".json":
        problems.append(f"{fname}: id {e['id']!r} doesn't match the file name")
    if e.get("status") and e["status"] not in STATUSES:
        problems.append(f"{fname}: status {e['status']!r} is not one of {sorted(STATUSES)}")
    if not isinstance(e.get("implementer"), dict) or not e["implementer"].get("name"):
        problems.append(f"{fname}: implementer.name is required")
    for i, r in enumerate(e.get("runs") or []):
        for k in RUN_REQUIRED:
            if k not in r or (k != "results" and not r[k]):
                problems.append(f"{fname}: runs[{i}] missing {k}")
        if r.get("commit") and not COMMIT.match(r["commit"]):
            problems.append(f"{fname}: runs[{i}].commit must be a full commit hash")
        for j, res in enumerate(r.get("results") or []):
            if not res.get("case") or "expected" not in res or "reported" not in res:
                problems.append(f"{fname}: runs[{i}].results[{j}] needs case, expected and reported")
            if res.get("file") and not res.get("sha256"):
                problems.append(f"{fname}: runs[{i}].results[{j}] names a file but no sha256")
            if not res.get("file") and not res.get("expected_in"):
                problems.append(f"{fname}: runs[{i}].results[{j}] needs a file or expected_in")
    return problems


def root_for(run, roots):
    repo, ref = run["repository"].rstrip("/"), run.get("ref") or ""
    ref = ref.split(" ")[0]
    if f"{repo}@{ref}" in roots:
        return roots[f"{repo}@{ref}"]
    if repo in roots:
        return roots[repo]
    if repo == THIS_REPO:
        return ROOT
    return None


def current_expected(res, base):
    """The case's expected result in the checkout at base, or (None, reason) if it isn't there."""
    src = res.get("expected_in")
    try:
        if src:
            path = os.path.join(base, src["file"])
            if not os.path.exists(path):
                return None, f"{src['file']} is not in {base}"
            d = read_json(path)
            for member in src.get("in", []):   # cases nested under a member, e.g. {"cases": {...}}
                d = d[member]
            if src["key"] not in d:
                return None, f"{src['key']} is no longer in {src['file']}"
            return d[src["key"]], None
        return read_json(os.path.join(base, res["file"]))["expect"], None
    except (ValueError, KeyError, OSError) as e:
        return None, f"can't read the expected result: {e}"


def agrees(reported, expected):
    if reported == "as expected":
        return True
    if isinstance(reported, dict):
        return isinstance(expected, dict) and all(expected.get(k) == v for k, v in reported.items())
    return False


def check_case(res, base):
    """(state, detail) for one pinned case."""
    disagreed = not agrees(res["reported"], res["expected"])
    if base is None:
        return ("finding" if disagreed else "unchecked"), "repository not available here (pass --root)"
    changed = []
    if res.get("file"):
        path = os.path.join(base, res["file"])
        if not os.path.exists(path):
            return ("finding" if disagreed else "unchecked"), "the case's file is not in this checkout (pass --root)"
        if hashlib.sha256(read_bytes(path)).hexdigest() != res["sha256"]:
            changed.append("its bytes changed")
    now, why = current_expected(res, base)
    if why:
        if res.get("file") and not changed:
            return ("finding" if disagreed else "unchecked"), why
        return ("finding" if disagreed else "stale"), why
    if now != res["expected"]:
        changed.append(f"its expected result changed to {json.dumps(now, sort_keys=True)[:200]}")
    if disagreed:
        return "finding", (f"reported {json.dumps(res['reported'], sort_keys=True)[:200]}, expected "
                           f"{json.dumps(res['expected'], sort_keys=True)[:200]}" + ("; since then " + ", ".join(changed) if changed else ""))
    if changed:
        return "stale", ", ".join(changed)
    return "current", ""


def new_cases(run, base):
    src = run.get("cases_from")
    if not src or base is None:
        return None
    path = os.path.join(base, src["file"])
    if not os.path.exists(path):
        return None
    pinned = {r["case"] for r in run["results"]}
    return sorted(k for k in read_json(path) if not k.startswith("_") and k not in pinned)


def main(argv):
    args = list(argv)
    roots, strict, github = {}, False, False
    impl_dir = os.path.join(ROOT, "implementations")
    while args:
        a = args.pop(0)
        if a == "--root" and args:
            spec = args.pop(0)
            if "=" not in spec:
                print(__doc__)
                return 2
            k, v = spec.split("=", 1)
            roots[k.rstrip("/")] = os.path.abspath(v)
        elif a == "--dir" and args:
            impl_dir = os.path.abspath(args.pop(0))
        elif a == "--strict":
            strict = True
        elif a == "--github":
            github = True
        else:
            print(__doc__)
            return 2

    totals = {"current": 0, "stale": 0, "finding": 0, "unchecked": 0}
    malformed = []
    files = sorted(f for f in os.listdir(impl_dir) if f.endswith(".json"))
    for fname in files:
        try:
            e = read_json(os.path.join(impl_dir, fname))
        except ValueError as ex:
            malformed.append(f"{fname}: not JSON ({ex})")
            continue
        problems = validate(e, fname)
        if problems:
            malformed += problems
            continue
        impl = e["implementation"].get("name") or ""
        print(f"{e['id']}: {e['implementer']['name']}, {impl} [{e['status']}; {e['listing']}]")
        for run in e["runs"]:
            base = root_for(run, roots)
            where = f"{run['repository'].rstrip('/').split('github.com/')[-1]}@{run['commit'][:7]}"
            print(f"  run {run['suite']} at {where}, {run['date']}: {len(run['results'])} pinned")
            print(f"    reported: {run['reported']}")
            groups = {}
            for res in run["results"]:
                state, detail = check_case(res, base)
                totals[state] += 1
                groups.setdefault(state, []).append((res["case"], detail))
            for state in ("finding", "stale", "unchecked", "current"):
                items = groups.get(state, [])
                if not items:
                    continue
                details = {d for _, d in items}
                if state in ("current",) or (len(details) == 1 and state == "unchecked"):
                    print(f"    {state:9} {len(items)}" + (f": {items[0][1]}" if items[0][1] else ""))
                    continue
                print(f"    {state:9} {len(items)}")
                for case, d in items:
                    print(f"      {case}: {d}")
                    if github and state in ("finding", "stale"):
                        level = "error" if state == "finding" else "warning"
                        print(f"::{level} file=implementations/{fname}::{e['id']} {case}: {state}, {d}")
            added = new_cases(run, base)
            if added:
                print(f"    new since the run: {len(added)} ({', '.join(added)})")
    for p in malformed:
        print(f"MALFORMED {p}")
        if github:
            print(f"::error::{p}")
    print(f"\n{len(files)} entries: {totals['current']} current, {totals['stale']} stale, {totals['finding']} findings, "
          f"{totals['unchecked']} unchecked" + (f", {len(malformed)} problems in entries" if malformed else ""))
    fail = totals["finding"] or malformed or (strict and totals["stale"])
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
