"""The signature-scheme registry with an entry exam, in Python (standard library only).

The same rules as packages/conformance/src/schemes/registry.mjs, so the two print the same exam record for the same
scheme (tools/scheme_check.py compares them). A scheme counts only once its verifier passes every one of its official
test vectors; otherwise it reads `scheme_unsupported`. Plug-ins: create_registry(), then register_scheme(...) with a
verifier and the scheme's official vectors. Nothing is loaded from the network, and nothing is active unless registered.
"""
import hashlib
import os
import re

from bip340 import verify as bip340_verify

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))

BIP340_VECTORS = {
    "source": "https://github.com/bitcoin/bips/blob/79c931ea252c154f3afee2e2ca2c174f329e97cc/bip-0340/test-vectors.csv",
    "sha256": "34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d",
    "path": os.path.join(ROOT, "packages", "conformance", "src", "schemes", "vectors", "bip340", "test-vectors.csv"),
}
BIP340_VERIFIER = {"name": "amep-bip340-py", "version": "1"}
HEADER = "index,secret key,public key,aux_rand,message,signature,verification result,comment"


def vectors_from_file(path, source, sha256, parse):
    with open(path, "rb") as f:
        return {"source": source, "sha256": sha256, "bytes": f.read(), "parse": parse}


def parse_bip340_csv(data):
    lines = [l for l in re.split(r"\r?\n", data.decode("utf-8")) if l]
    if lines[0] != HEADER:
        raise ValueError("not the BIP-340 vector header")
    cases = []
    for l in lines[1:]:
        c = l.split(",")
        if len(c) < 7 or c[6] not in ("TRUE", "FALSE"):
            raise ValueError("vector %s: unreadable row" % c[0])
        cases.append({"id": c[0], "input": {"publicKey": bytes.fromhex(c[2]), "message": bytes.fromhex(c[4]),
                                            "signature": bytes.fromhex(c[5])}, "expect": c[6] == "TRUE"})
    return cases


def bip340_vectors():
    v = BIP340_VECTORS
    return vectors_from_file(v["path"], v["source"], v["sha256"], parse_bip340_csv)


def bip340_scheme():
    return {"name": "nostr-bip340/1", "verifier": BIP340_VERIFIER,
            "verify": lambda i: bip340_verify(i["publicKey"], i["message"], i["signature"]), "vectors": bip340_vectors()}


def run_exam(defn, by):
    """The entry exam; the same record and rules as runExam in registry.mjs."""
    ver = defn.get("verifier") or {}
    rec = {"scheme": defn.get("name"), "status": "failed", "by": by,
           "verifier": {"name": str(ver.get("name", "(unnamed)")), "version": str(ver.get("version", "(none)"))}}

    def fail(why, **extra):
        return {**rec, **extra, "passed": extra.get("passed", 0), "failed": extra.get("failed", []), "why": why}

    verify, vectors = defn.get("verify"), defn.get("vectors") or {}
    if not callable(verify):
        return fail("no verify function")
    if not vectors.get("bytes") or not callable(vectors.get("parse")):
        return fail("no vector file")
    digest = hashlib.sha256(vectors["bytes"]).hexdigest()
    vrec = {"source": str(vectors.get("source", "(none)")), "sha256": digest}
    pinned = str(vectors.get("sha256"))
    if not re.fullmatch(r"[0-9a-f]{64}", pinned) or digest != pinned:
        return fail("the vector file's SHA-256 %s is not the pinned %s" % (digest, vectors.get("sha256")), vectors=vrec)
    try:
        cases = vectors["parse"](vectors["bytes"])
    except Exception as e:  # noqa: BLE001 - any parse failure fails the exam
        return fail("the vector file doesn't parse: %s" % e, vectors=vrec)
    pos = sum(1 for c in cases if c["expect"] is True)
    neg = sum(1 for c in cases if c["expect"] is False)
    vs = {**vrec, "count": len(cases), "positive": pos, "negative": neg}
    if not pos or not neg or pos + neg != len(cases):
        return fail("an exam needs valid and invalid signatures, each case expecting true or false", vectors=vs)
    failed = []
    for c in cases:
        try:
            got = verify(c["input"])
        except Exception:  # noqa: BLE001 - a verifier that throws never passes
            got = "threw"
        if got is not c["expect"]:
            failed.append({"id": c["id"], "expect": c["expect"], "got": got})
    out = {**rec, "vectors": vs, "passed": len(cases) - len(failed), "failed": failed}
    if failed:
        return {**out, "why": "%d of %d official vectors failed" % (len(failed), len(cases))}
    return {**out, "status": "certified"}


class Registry:
    def __init__(self, builtins=True):
        self._schemes = {}
        if builtins:
            self._add(bip340_scheme(), "amep")

    def _add(self, defn, by):
        name = defn.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9.-]*/[0-9]+", name, re.I):
            raise ValueError("a scheme needs a versioned name, such as ml-dsa-65/1")
        if name in self._schemes and self._schemes[name]["exam"]["by"] == "amep":
            raise ValueError("%s is shipped by AMEP on this registry; register a plug-in on create_registry(builtins=False)" % name)
        exam = run_exam(defn, by)
        self._schemes[name] = {"verify": defn["verify"], "exam": exam}
        return exam

    def register_scheme(self, defn):
        return self._add(defn, "plug-in")

    def status(self, name):
        s = self._schemes.get(name)
        if s is None:
            return None
        return "checked" if s["exam"]["status"] == "certified" else "unsupported"

    def exam(self, name):
        s = self._schemes.get(name)
        return s and s["exam"]

    def verify(self, name, inp):
        s = self._schemes.get(name)
        if not s or s["exam"]["status"] != "certified":
            return False
        try:
            return s["verify"](inp) is True
        except Exception:  # noqa: BLE001
            return False


def create_registry(builtins=True):
    return Registry(builtins)
