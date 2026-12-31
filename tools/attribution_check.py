"""Pre-release check: AMEP must not credit any AI product or tool as an author or contributor.

Reports every mention of AI products and tool vendors in the repository's text files, split into:
  - ATTRIBUTION: wording that credits authorship (always a release blocker), and
  - MENTION: other mentions (for example, a host listed in a compatibility table, or a protected
    configuration path), for a person to review.
Read-only. Run from the repo root: python3 -I tools/attribution_check.py

With --commits RANGE (for example origin/main..HEAD) it checks commits instead of files: a commit whose author or
committer is an AI product, or whose message credits one (a Co-authored-by trailer, "Generated with ..."), is a
blocker. CI runs this on every pull request, so a contribution with such a trailer fails before it can be merged.
"""
import os
import re
import subprocess
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SKIP_DIRS = {".git", ".natsar-trash", "node_modules", "__pycache__"}
EXTS = (".md", ".py", ".mjs", ".js", ".json", ".cddl", ".cff", ".html", ".txt")
NAMES = re.compile(r"codex|openai|claude|anthropic|chatgpt|gpt-\d|copilot|gemini", re.I)
CREDIT = re.compile(r"co-authored|generated (by|with)|written (by|with)|authored (by|with)|assisted by|created (by|with)|\bAI[- ]generated", re.I)
# Mentions a person has reviewed and found not to be attribution. They are still checked for ATTRIBUTION wording.
REVIEWED = {
    # the resource is a `.claude/settings.json` path in a guardrail test (I9, Section 8), not attribution
    os.path.join("vectors", "must-reject", "guardrail-write--i9.json"): "guardrail test path",
    os.path.join("vectors", "must-reject", "guardrail-write-via-absolute-path--i9.json"): "guardrail test path",
    os.path.join("vectors", "must-reject", "mediated-into-a-guardrail-path--i9.json"): "guardrail test path",
}


def check_commits(rng: str) -> int:
    """Blockers in the commits of a git range: AI authors or committers, and message lines crediting an AI."""
    sep = "\x1e"
    out = subprocess.run(["git", "log", "--format=%H%x1f%an <%ae>%x1f%cn <%ce>%x1f%B" + sep, rng],
                         cwd=ROOT, capture_output=True, text=True, encoding="utf-8", check=True).stdout
    bad = []
    for entry in filter(str.strip, out.split(sep)):
        sha, author, committer, body = entry.strip().split("\x1f", 3)
        for role, who in (("author", author), ("committer", committer)):
            if NAMES.search(who):
                bad.append(f"{sha[:7]}: {role} is {who}")
        for line in body.splitlines():
            if NAMES.search(line) and (CREDIT.search(line) or re.match(r"\s*[\w-]+-by:", line, re.I)):
                bad.append(f"{sha[:7]}: {line.strip()[:140]}")
    n = len([e for e in out.split(sep) if e.strip()])
    print(f"COMMIT ATTRIBUTION in {rng} ({n} commit(s); must be empty):")
    print("\n".join("  " + b for b in bad) or "  none")
    if bad:
        print("In this repository, commit authors and Co-authored-by trailers are for people. Please disclose any AI "
              "or tool use in the pull request description instead, then reword the commit (for example `git rebase "
              "-i`) and push again.")
    return 1 if bad else 0


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--commits":
        return check_commits(sys.argv[2])
    attribution, mentions = [], {}
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for f in filenames:
            if not (f.endswith(EXTS) or f in ("NOTICE",)):
                continue
            path = os.path.relpath(os.path.join(dirpath, f), ROOT)
            if path == os.path.join("tools", "attribution_check.py"):
                continue
            for n, line in enumerate(open(os.path.join(dirpath, f), encoding="utf-8", errors="replace"), 1):
                if NAMES.search(line):
                    if CREDIT.search(line):
                        attribution.append(f"{path}:{n}: {line.strip()[:140]}")
                    else:
                        for m in NAMES.findall(line):
                            mentions.setdefault(path, set()).add(m.lower())
    print("ATTRIBUTION (must be empty):")
    print("\n".join("  " + a for a in attribution) or "  none")
    print("MENTIONS (review):")
    for path in sorted(p for p in mentions if p not in REVIEWED):
        print(f"  {path}: {', '.join(sorted(mentions[path]))}")
    print("REVIEWED (known mentions, not attribution):")
    for path in sorted(p for p in mentions if p in REVIEWED):
        print(f"  {path}: {', '.join(sorted(mentions[path]))} ({REVIEWED[path]})")
    return 1 if attribution else 0


if __name__ == "__main__":
    sys.exit(main())
