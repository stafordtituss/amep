"""AMEP: Agentic Mandate Evidence Protocol.

Verify AMEP evidence packets and produce signed AMEP objects.

    from amep_protocol import evaluate, verdict
    results = evaluate(packet, keys)          # one result per invocation (spec 10)
    print(verdict(results).outcome)           # preserved | violated | unresolved

    from amep_protocol import sdk             # keys, signing and object builders
"""
from . import sdk, verdicts
from .core import (Malformed, Result, approval_digest, canon, capped_digest, digest, evaluate, evaluate_text, is_guardrail,
                   parse_strict, signing_input, to_time, unsafe_number, verdict, verify_sig)

__version__ = "0.3.11.dev0"
# The last published release. Between releases, main carries a development version after it (PEP 440 ".devN"), so a
# build from main never names a release whose code it doesn't contain. At a release, LAST_RELEASE == __version__.
LAST_RELEASE = "0.3.10"
SPEC_VERSION = "0.3.0-draft.1"
REPOSITORY = "https://github.com/stafordtituss/amep"


def is_dev_build(version: str = __version__) -> bool:
    """True for a development version (PEP 440 ".devN"): an unreleased build from the repository, not a PyPI release."""
    return ".dev" in version


def describe() -> str:
    """The `amep-protocol version` line. A development build says it is unreleased and which release it follows, and,
    run from a git checkout of this repository, the commit (with "+dirty" if this package's sources have local changes).
    """
    if not is_dev_build():
        return f"amep-protocol {__version__} (AMEP {SPEC_VERSION})"
    commit = _git_commit()
    return (f"amep-protocol {__version__} (unreleased build after {LAST_RELEASE}" + (f", commit {commit}" if commit else "")
            + f"; AMEP {SPEC_VERSION})")


def _git_commit() -> str | None:
    """The checkout's commit if this package runs from a git checkout of the repository (PYTHONPATH or an editable
    install); None otherwise, or if git isn't there. Never raises."""
    import os
    import subprocess
    here = os.path.dirname(os.path.abspath(__file__))
    try:
        def git(*args):
            return subprocess.run(["git", "-C", here, *args], capture_output=True, text=True, encoding="utf-8", timeout=2)
        top = git("rev-parse", "--show-toplevel")
        # only if this very file is the checkout's own copy, not an installed one that happens to sit in some repository
        mine = os.path.join(top.stdout.strip(), "packages", "python", "src", "amep_protocol")
        if top.returncode or not os.path.isdir(mine) or not os.path.samefile(mine, here):
            return None
        head = git("rev-parse", "--short=12", "HEAD")
        if head.returncode:
            return None
        dirty = git("status", "--porcelain", "--", here)
        return head.stdout.strip() + ("+dirty" if dirty.returncode or dirty.stdout.strip() else "")
    except (OSError, subprocess.SubprocessError):
        return None

__all__ = ["Malformed", "Result", "approval_digest", "canon", "capped_digest", "digest", "evaluate", "evaluate_text", "is_guardrail",
           "signing_input",
           "parse_strict", "sdk", "verdicts", "to_time", "unsafe_number", "verdict", "verify_sig", "__version__",
           "SPEC_VERSION", "LAST_RELEASE", "REPOSITORY", "describe", "is_dev_build"]
