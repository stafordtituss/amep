"""Check that the packages name their version consistently, and never name a release whose code they don't hold.

    python3 -I tools/version_check.py        (from the repository root; needs git)

A build from main must not call itself the last release: a verdict statement signed by it would then name a verifier
that didn't produce it. So between releases main carries a development version after the last release, and only the
released commit carries the release's version. This fails unless:
  1. amep-protocol: packages/python/pyproject.toml and amep_protocol/__init__.py give the same version, and
     @stafordtituss/amep: packages/js/package.json and src/index.mjs give the same version;
  2. the two are the same version in each registry's spelling (PEP 440 0.3.11.dev0 is SemVer 0.3.11-dev.0,
     0.2.0a5 is 0.2.0-alpha.5), and both packages name the same LAST_RELEASE;
  3. that version is either a development version after LAST_RELEASE (and, when the tags are present, tag
     v<LAST_RELEASE> exists), or a release equal to LAST_RELEASE with tag v<version> at HEAD;
  4. amep-mcp: packages/mcp/pyproject.toml, amep_mcp/__init__.py and both versions in packages/mcp/server.json agree,
     and the version is a development version or has tag mcp-v<version> at HEAD.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
failures: list[str] = []


def check(ok: bool, what: str):
    print(("ok    " if ok else "FAIL  ") + what)
    if not ok:
        failures.append(what)


def grab(path: str, pattern: str) -> str | None:
    m = re.search(pattern, (ROOT / path).read_text(encoding="utf-8"), re.M)
    return m.group(1) if m else None


def git(*args: str) -> list[str]:
    p = subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True, encoding="utf-8")
    return p.stdout.split() if p.returncode == 0 else []


PEP440 = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:(a|b|rc)(\d+))?(?:\.dev(\d+))?$")
PRE_NAMES = {"a": "alpha", "b": "beta", "rc": "rc"}


def to_semver(v: str) -> str | None:
    """The npm spelling of a PEP 440 version, as this repository writes it."""
    m = PEP440.match(v)
    if not m:
        return None
    x, y, z, pre, pn, dev = m.groups()
    s = f"{x}.{y}.{z}"
    if pre:
        s += f"-{PRE_NAMES[pre]}.{pn}"
    if dev is not None:
        s += f".dev.{dev}" if pre else f"-dev.{dev}"
    return s


def key(v: str):
    """Sort key for a PEP 440 version of the forms above: a.dev < a < b < rc < final."""
    x, y, z, pre, pn, dev = PEP440.match(v).groups()
    rank = {"a": 0, "b": 1, "rc": 2, None: 3}[pre]
    # a .devN comes before the version it develops towards
    return (int(x), int(y), int(z), rank, int(pn or 0), (0, int(dev)) if dev is not None else (1, 0))


def main() -> int:
    py = grab("packages/python/pyproject.toml", r'^version\s*=\s*"([^"]+)"')
    py_init = grab("packages/python/src/amep_protocol/__init__.py", r'^__version__\s*=\s*"([^"]+)"')
    py_last = grab("packages/python/src/amep_protocol/__init__.py", r'^LAST_RELEASE\s*=\s*"([^"]+)"')
    js = json.loads((ROOT / "packages/js/package.json").read_text(encoding="utf-8"))["version"]
    js_index = grab("packages/js/src/index.mjs", r'^export const VERSION = "([^"]+)"')
    js_last = grab("packages/js/src/index.mjs", r'^export const LAST_RELEASE = "([^"]+)"')

    check(py == py_init, f"amep-protocol: pyproject.toml {py} and __init__.py {py_init} agree")
    check(js == js_index, f"@stafordtituss/amep: package.json {js} and src/index.mjs {js_index} agree")
    check(bool(py) and PEP440.match(py) is not None, f"amep-protocol {py} is a version of the form X.Y.Z[aN|bN|rcN][.devN]")
    if failures:
        return finish()
    check(to_semver(py) == js, f"npm {js} is the SemVer spelling of PyPI {py} (expected {to_semver(py)})")
    check(py_last is not None and py_last == js_last, f"both packages name the same LAST_RELEASE ({py_last}, {js_last})")
    check(py_last is not None and PEP440.match(py_last) is not None and ".dev" not in py_last,
          f"LAST_RELEASE {py_last} is a release version")
    if failures:
        return finish()

    tags = set(git("tag", "-l", "v*"))
    at_head = set(git("tag", "--points-at", "HEAD"))
    if ".dev" in py:
        check(key(py) > key(py_last), f"development version {py} comes after the last release {py_last}")
        released_here = sorted(t for t in at_head if t.startswith("v"))
        check(not released_here, "HEAD carries no release tag while the packages say they are unreleased"
              + (f" (found {', '.join(released_here)})" if released_here else ""))
        if tags:
            check(f"v{py_last}" in tags, f"tag v{py_last} (LAST_RELEASE) exists")
        else:
            print(f"note  no v* tags in this clone (a shallow checkout?): not checking that v{py_last} exists")
    else:
        check(py == py_last, f"release {py}: LAST_RELEASE is the release itself (found {py_last})")
        check(f"v{py}" in at_head, f"release {py}: tag v{py} is at HEAD; otherwise main should carry a .dev version")

    mcp = grab("packages/mcp/pyproject.toml", r'^version\s*=\s*"([^"]+)"')
    mcp_init = grab("packages/mcp/src/amep_mcp/__init__.py", r'^__version__\s*=\s*"([^"]+)"')
    server = json.loads((ROOT / "packages/mcp/server.json").read_text(encoding="utf-8"))
    mcp_server = [server.get("version")] + [p.get("version") for p in server.get("packages", [])]
    check(mcp_init == mcp and all(v == mcp for v in mcp_server),
          f"amep-mcp: pyproject.toml {mcp}, __init__.py {mcp_init} and server.json {', '.join(map(str, mcp_server))} agree")
    if mcp and ".dev" not in mcp:
        check(f"mcp-v{mcp}" in at_head, f"amep-mcp release {mcp}: tag mcp-v{mcp} is at HEAD; otherwise main should carry "
                                        "a .dev version")
    return finish()


def finish() -> int:
    print(f"\n{'all checks passed' if not failures else str(len(failures)) + ' check(s) failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
