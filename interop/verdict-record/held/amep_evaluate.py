"""Held by a checker of draft-wright-verdict-record: the rule "evaluate an AMEP conformance vector" and the formats
of the two files it reads.

The rule is software, so its name binds the implementation: the SHA-256 over the AMEP Python reference verifier's
source files (packages/python/src/amep_protocol/*.py, sorted by path, each line "<sha256 of file>  <path>\\n").
This module refuses to load when the checkout given in AMEP_REPO (default: this repository) has other sources, so a
re-run always runs the code the record names.

Source: https://github.com/stafordtituss/amep, interop/verdict-record/README.md.
"""
import hashlib
import json
import os
import sys
from pathlib import Path

CORE_SHA256 = "13c30540c1f87558e8a327414a804fc3f2c888274fe2a5dd5d8187d3ae814773"
RULE_NAME = "urn:amep:rule:evaluate:core-sha256:" + CORE_SHA256
VECTOR_FORMAT = "urn:amep:format:conformance-vector"
KEYSET_FORMAT = "urn:amep:format:keyset"

SOURCE = {"url": "https://github.com/stafordtituss/amep/tree/main/interop/verdict-record",
          "rule": RULE_NAME,
          "core_files": "packages/python/src/amep_protocol/*.py"}

ROOT = Path(os.environ.get("AMEP_REPO", Path(__file__).resolve().parents[3]))


def core_digest(root: Path) -> str:
    files = sorted((root / "packages" / "python" / "src" / "amep_protocol").glob("*.py"))
    lines = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(root).as_posix()}\n" for p in files)
    return hashlib.sha256(lines.encode("utf-8")).hexdigest()


if core_digest(ROOT) != CORE_SHA256:
    raise ImportError(f"{ROOT} does not hold the AMEP verifier this rule names ({CORE_SHA256}); refusing to load")

sys.path.insert(0, str(ROOT / "packages" / "python" / "src"))
from amep_protocol.core import evaluate, evaluate_text, verdict  # noqa: E402


DURATIONS = ("bound", "margin", "window")
INSTANTS = ("not_before", "not_after")   # AMEP 5.12.8 (v0.3.25): the bounds of an interval, which may be unbounded (null)


def record_numbers(o):
    """Section 2.1 of the draft allows integers only. AMEP states durations in seconds, and they may be fractional (a
    clock skew declared as 0.1 s). In a record, every duration ("bound", "margin", "window") is therefore stated in
    whole milliseconds, under its name with the suffix "_ms". So is each bound of a time interval ("not_before",
    "not_after", AMEP 5.12.8), or null where nothing bounds it. Nothing else in the verdict changes."""
    if isinstance(o, list):
        return [record_numbers(x) for x in o]
    if not isinstance(o, dict):
        return o
    out = {}
    for k, v in o.items():
        if k in INSTANTS and v is None:
            out[k + "_ms"] = None
        elif k in DURATIONS + INSTANTS and isinstance(v, (int, float)) and not isinstance(v, bool):
            ms = round(v * 1000)
            if abs(v * 1000 - ms) > 1e-6:
                raise ValueError(f"{k} {v} s is not a whole number of milliseconds")
            out[k + "_ms"] = int(ms)
        else:
            out[k] = record_numbers(v)
    return out


class AmepEvaluate:
    """Inputs, exactly: vector and keys, each bound to its evidence item without pointer, so the input is the item's
    digest and the rule reads the exact held bytes. vector is an AMEP conformance vector (a JSON object with
    "packet"); keys is AMEP's key set (vectors/keys.json). Both are read with Python's json module, as the verifier
    reads them. The vector is evaluated exactly as AMEP's own check-suite command does: a vector given as packet_text
    is parsed strictly from that exact text (duplicate member names are caught), and a vector that carries "state"
    (verifier state from earlier packets, Section 10.7) is evaluated with it. The result is the packet verdict of AMEP
    Section 10.5: {"outcome", "invariant", "blame", "gaps"}, plus "within_window" when the verdict carries it
    (Section 5.12.1), and "basis" and "with_notice" when it carries them (Section 5.12.8), with every duration in whole
    milliseconds (record_numbers). An input that is not a held item's
    digest, or bytes that aren't the stated format, FAIL step 3."""
    NAME = RULE_NAME
    INPUTS = ["keys", "vector"]

    @staticmethod
    def input_problems(values, names):
        if names != AmepEvaluate.INPUTS:
            return ["the rule's inputs are exactly " + ", ".join(AmepEvaluate.INPUTS)]
        return [f"input {n} is not the digest of a held item" for n in AmepEvaluate.INPUTS
                if n in values and not isinstance(values[n], str)]

    @staticmethod
    def rerun(values, ctx):
        items = ctx["items"]
        vector = json.loads(items[values["vector"]]["bytes"].decode("utf-8"))
        keys = json.loads(items[values["keys"]]["bytes"].decode("utf-8"))
        if "packet_text" in vector:
            v = verdict(evaluate_text(vector["packet_text"], keys, state=vector.get("state")))
        elif "packet" in vector:
            v = verdict(evaluate(vector["packet"], keys, state=vector.get("state")))
        else:
            raise ValueError("not a single-packet AMEP conformance vector")
        out = {"outcome": v.outcome, "invariant": v.invariant, "blame": v.blame, "gaps": list(v.gaps)}
        if getattr(v, "within_window", None):
            out["within_window"] = dict(v.within_window)
        if getattr(v, "basis", None):
            out["basis"] = list(v.basis)
        if getattr(v, "with_notice", None):
            out["with_notice"] = True
        return record_numbers(out)


def _json_object(b):
    try:
        doc = json.loads(b.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        return None, f"not JSON: {e}"
    return (doc, None) if isinstance(doc, dict) else (None, "not a JSON object")


class ConformanceVector:
    """An AMEP conformance vector: a JSON object with "name", "expect" and "packet" (or "packet_text")."""
    NAME = VECTOR_FORMAT

    def parses(self, b, ctx):
        return _json_object(b)[0] is not None

    def check_item(self, b, ctx):
        doc, why = _json_object(b)
        if doc is None:
            return (False, why, None)
        ok = "name" in doc and "expect" in doc and ("packet" in doc or "packet_text" in doc)
        return (ok, None if ok else "not an AMEP conformance vector", None)


class KeySet:
    """AMEP's key set: a JSON object from key id to an Ed25519 key {"kid", "alg", "x", "roles"} or, since suite v0.3.23
    (Section 12.5.2), to a group of those keys acting as one body: {"kid", "roles", "group": {"members", "threshold"}},
    whose members are Ed25519 keys of the same set and whose threshold is a whole number from 1 to their count."""
    NAME = KEYSET_FORMAT

    def parses(self, b, ctx):
        return _json_object(b)[0] is not None

    def check_item(self, b, ctx):
        doc, why = _json_object(b)
        if doc is None:
            return (False, why, None)
        ok = bool(doc) and all(_key(k) or _group(k, doc) for k in doc.values())
        return (ok, None if ok else "not an AMEP key set", None)


def _key(k):
    return isinstance(k, dict) and k.get("alg") == "Ed25519" and "x" in k


def _group(k, doc):
    g = k.get("group") if isinstance(k, dict) else None
    if not isinstance(g, dict) or "alg" in k or "x" in k:
        return False
    m, t = g.get("members"), g.get("threshold")
    return (isinstance(m, list) and m and len(set(m)) == len(m) and all(isinstance(x, str) and _key(doc.get(x)) for x in m)
            and isinstance(t, int) and not isinstance(t, bool) and 1 <= t <= len(m))


RULES = (AmepEvaluate,)
FORMATS = (ConformanceVector(), KeySet())
