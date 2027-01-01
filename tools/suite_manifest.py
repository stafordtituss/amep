"""Content-addressed manifests of the core conformance suite (vectors/), so a suite version can be cited by one digest.

A manifest lists every file of the suite with the SHA-256 of its bytes and, for a vector, its `expect`. The leaves form
an RFC 9162 Merkle tree, and the suite's root digest is the SHA-256 of the manifest's canonical head, which holds the
Merkle root. So "suite v0.3.34 = root sha256:H" pins every vector's bytes and expected outcome, and one vector's
inclusion can be shown with a short audit path, without the rest of the suite. The format is in suite/README.md.

Standard library only. Run from anywhere:
  python3 -I tools/suite_manifest.py                      print the manifest of this checkout
  python3 -I tools/suite_manifest.py --write              write suite/manifests/v<version>.json (keeps its anchor)
  python3 -I tools/suite_manifest.py --check              exit 1 unless the current version's manifest matches the checkout
  python3 -I tools/suite_manifest.py --verify MANIFEST    recompute from the checkout and compare with MANIFEST
  python3 -I tools/suite_manifest.py --prove PATH         print an inclusion proof for one suite file (e.g. vectors/positive/x.json)
  python3 -I tools/suite_manifest.py --check-proof PROOF [--file FILE]
                                                          check a proof on its own, and optionally the file's bytes
  python3 -I tools/suite_manifest.py --head               print the canonical head bytes (what an external log would anchor)
Options: --root DIR (the checkout to read; default this one), --manifest MANIFEST (with --prove: prove from a committed
manifest instead of the checkout).
"""
import hashlib
import json
import os
import re
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
FORMAT = "amep-suite-manifest/1"
SUITE = "amep-core"
TREE = "rfc9162-sha256"
SPEC = os.path.join("spec", "amep-v0.2.md")
DECLARED = re.compile(r"Suite v(\d+\.\d+\.\d+) has (\d+) vectors \((\d+) positive, (\d+) must-reject\)")
ANCHOR_PLACEHOLDER = {
    "status": "not anchored",
    "note": "Fill in after anchoring the canonical head (--head) in an external log; see suite/README.md. "
            "Not covered by the root digest.",
    "log": None,
    "entry": None,
    "receipt": None,
}


class ManifestError(Exception):
    pass


# ---------------------------------------------------------------------------------------------------- canonical JSON
def _utf16_key(s):
    return s.encode("utf-16-be")


def _canon_str(s):
    out = ['"']
    for ch in s:
        c = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif c < 0x20:
            out.append("\\u%04x" % c)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def canon(value):
    """RFC 8785 (JCS) restricted to null, booleans, integers, strings, arrays and objects: object members sorted by
    the UTF-16 code units of their names, no whitespace, strings escaped as JCS does, UTF-8. Floats are refused, so
    no number formatting question arises; the suite's `expect` members hold none."""
    return _canon(value).encode("utf-8")


def _canon(v):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, int):
        if abs(v) > 2 ** 53 - 1:
            raise ManifestError(f"integer {v} is outside the I-JSON range")
        return str(v)
    if isinstance(v, float):
        raise ManifestError("floats are not allowed in a canonical manifest value")
    if isinstance(v, str):
        return _canon_str(v)
    if isinstance(v, (list, tuple)):
        return "[" + ",".join(_canon(x) for x in v) + "]"
    if isinstance(v, dict):
        for k in v:
            if not isinstance(k, str):
                raise ManifestError("object member names must be strings")
        return "{" + ",".join(_canon_str(k) + ":" + _canon(v[k]) for k in sorted(v, key=_utf16_key)) + "}"
    raise ManifestError(f"value of type {type(v).__name__} can't be canonicalized")


def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


def sha256_hex(b):
    return hashlib.sha256(b).hexdigest()


# ---------------------------------------------------------------------------------------------------- RFC 9162 tree
def leaf_hash(leaf):
    return hashlib.sha256(b"\x00" + canon(leaf)).digest()


def _node(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n):
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def merkle_root(hashes):
    """MTH (RFC 9162, 2.1.1) over leaf hashes already prefixed with 0x00."""
    n = len(hashes)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return hashes[0]
    k = _split(n)
    return _node(merkle_root(hashes[:k]), merkle_root(hashes[k:]))


def audit_path(index, hashes):
    """PATH(m, D[n]) (RFC 9162, 2.1.3.1): sibling hashes from the leaf up."""
    n = len(hashes)
    if n <= 1:
        return []
    k = _split(n)
    if index < k:
        return audit_path(index, hashes[:k]) + [merkle_root(hashes[k:])]
    return audit_path(index - k, hashes[k:]) + [merkle_root(hashes[:k])]


def root_from_path(index, size, leaf, path):
    """Inclusion verification (RFC 9162, 2.1.3.2). Returns the root, or None if the path doesn't fit the tree."""
    if index >= size:
        return None
    fn, sn, r = index, size - 1, leaf
    for p in path:
        if sn == 0:
            return None
        if (fn & 1) or fn == sn:
            r = _node(p, r)
            if not (fn & 1):
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = _node(r, p)
        fn >>= 1
        sn >>= 1
    return r if sn == 0 else None


# ---------------------------------------------------------------------------------------------------- the suite
def suite_version(root):
    """The version and counts the specification declares for the suite (spec Section 15)."""
    path = os.path.join(root, SPEC)
    try:
        text = read_bytes(path).decode("utf-8")
    except OSError as e:
        raise ManifestError(f"can't read {SPEC}: {e}")
    m = DECLARED.search(text)
    if not m:
        raise ManifestError(f"{SPEC} doesn't declare the suite version (no 'Suite vX.Y.Z has N vectors ...')")
    return "v" + m.group(1), int(m.group(2)), int(m.group(3)), int(m.group(4))


def _kind(rel):
    parts = rel.split("/")
    if parts[1] in ("positive", "must-reject") and len(parts) == 3:
        return parts[1]
    if parts[1] == "sequences":
        return "sequence"
    if rel == "vectors/keys.json":
        return "keys"
    raise ManifestError(f"{rel}: not a recognised suite file; add its kind to tools/suite_manifest.py")


def leaves(root):
    """Every .json file under vectors/, sorted by path. Markdown (CREDITS.md) is credit, not suite content."""
    vec = os.path.join(root, "vectors")
    if not os.path.isdir(vec):
        raise ManifestError(f"no vectors/ directory under {root}")
    out = []
    for dirpath, dirnames, filenames in os.walk(vec):
        dirnames.sort()
        for f in filenames:
            if not f.endswith(".json"):
                continue
            full = os.path.join(dirpath, f)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            data = read_bytes(full)
            kind = _kind(rel)
            expect = None
            if kind in ("positive", "must-reject"):
                try:
                    expect = json.loads(data.decode("utf-8"))["expect"]
                except (ValueError, KeyError) as e:
                    raise ManifestError(f"{rel}: no readable expect member ({e})")
            out.append({"path": rel, "kind": kind, "sha256": sha256_hex(data), "expect": expect})
    out.sort(key=lambda x: x["path"].encode("utf-8"))
    return out


def head_of(version, items):
    counts = {}
    for it in items:
        counts[it["kind"]] = counts.get(it["kind"], 0) + 1
    return {"format": FORMAT, "suite": SUITE, "version": version, "tree": TREE, "leaves": len(items),
            "counts": counts, "merkle_root": merkle_root([leaf_hash(i) for i in items]).hex()}


def root_digest(head):
    return "sha256:" + sha256_hex(canon(head))


def build(root=ROOT):
    version, total, pos, neg = suite_version(root)
    items = leaves(root)
    head = head_of(version, items)
    got = (head["counts"].get("positive", 0), head["counts"].get("must-reject", 0))
    if got != (pos, neg) or pos + neg != total:
        raise ManifestError(f"{SPEC} declares suite {version} with {total} vectors ({pos} positive, {neg} must-reject), "
                            f"but vectors/ holds {got[0]} positive and {got[1]} must-reject")
    return {"head": head, "root": root_digest(head), "vectors": items, "anchor": dict(ANCHOR_PLACEHOLDER)}


def dumps(manifest):
    """The committed file: readable, one vector per line. Only the head's canonical form is hashed."""
    lines = ["{", ' "head": ' + json.dumps(manifest["head"], sort_keys=True, ensure_ascii=False) + ",",
             ' "root": ' + json.dumps(manifest["root"]) + ",", ' "vectors": [']
    vs = manifest["vectors"]
    for i, v in enumerate(vs):
        lines.append("  " + json.dumps(v, sort_keys=True, ensure_ascii=False) + ("," if i < len(vs) - 1 else ""))
    lines += [" ],", ' "anchor": ' + json.dumps(manifest["anchor"], sort_keys=True, ensure_ascii=False), "}"]
    return "\n".join(lines) + "\n"


def manifest_path(root, version):
    return os.path.join(root, "suite", "manifests", version + ".json")


def load(path):
    try:
        return json.loads(read_bytes(path).decode("utf-8"))
    except (OSError, ValueError) as e:
        raise ManifestError(f"can't read manifest {path}: {e}")


# ---------------------------------------------------------------------------------------------------- checks
def self_consistent(m):
    """Problems inside a manifest itself: its root against its head, and its head against its listed leaves."""
    problems = []
    head, items = m.get("head"), m.get("vectors")
    if not isinstance(head, dict) or not isinstance(items, list):
        return ["not a suite manifest (no head or vectors)"]
    if head.get("format") != FORMAT:
        problems.append(f"format is {head.get('format')!r}, expected {FORMAT!r}")
    if m.get("root") != root_digest(head):
        problems.append(f"root {m.get('root')} is not the SHA-256 of the canonical head ({root_digest(head)})")
    recomputed = head_of(head.get("version"), items)
    for k in ("leaves", "counts", "merkle_root"):
        if recomputed[k] != head.get(k):
            problems.append(f"head.{k} is {head.get(k)!r}, but the listed vectors give {recomputed[k]!r}")
    paths = [i["path"] for i in items]
    if paths != sorted(paths, key=lambda p: p.encode("utf-8")) or len(set(paths)) != len(paths):
        problems.append("vectors are not sorted by path, or a path repeats")
    return problems


def compare(committed, current):
    """Differences between a committed manifest and the one computed from a checkout."""
    problems = []
    a = {i["path"]: i for i in committed["vectors"]}
    b = {i["path"]: i for i in current["vectors"]}
    for p in sorted(set(a) - set(b)):
        problems.append(f"missing from the checkout: {p}")
    for p in sorted(set(b) - set(a)):
        problems.append(f"not in the manifest: {p}")
    for p in sorted(set(a) & set(b)):
        if a[p]["sha256"] != b[p]["sha256"]:
            problems.append(f"bytes differ: {p}")
        elif a[p] != b[p]:
            problems.append(f"entry differs: {p}")
    if committed["head"].get("version") != current["head"]["version"]:
        problems.append(f"version: manifest {committed['head'].get('version')}, checkout {current['head']['version']}")
    if committed.get("root") != current["root"] and not problems:
        problems.append(f"root: manifest {committed.get('root')}, checkout {current['root']}")
    return problems


def prove(m, path):
    items = m["vectors"]
    idx = next((i for i, it in enumerate(items) if it["path"] == path), None)
    if idx is None:
        raise ManifestError(f"{path} is not in the suite")
    hashes = [leaf_hash(i) for i in items]
    return {"format": FORMAT + "/inclusion", "root": m["root"], "head": m["head"], "leaf": items[idx], "index": idx,
            "tree_size": len(items), "audit_path": [h.hex() for h in audit_path(idx, hashes)]}


def check_proof(proof, file_bytes=None):
    problems = []
    head = proof.get("head") or {}
    if proof.get("root") != root_digest(head):
        problems.append(f"root {proof.get('root')} is not the SHA-256 of the proof's canonical head")
    if proof.get("tree_size") != head.get("leaves"):
        problems.append("tree_size differs from head.leaves")
    try:
        r = root_from_path(proof["index"], proof["tree_size"], leaf_hash(proof["leaf"]),
                           [bytes.fromhex(h) for h in proof["audit_path"]])
    except (KeyError, ValueError, TypeError) as e:
        return problems + [f"malformed proof: {e}"]
    if r is None or r.hex() != head.get("merkle_root"):
        problems.append("the audit path doesn't lead from the leaf to head.merkle_root")
    if file_bytes is not None:
        if sha256_hex(file_bytes) != proof["leaf"].get("sha256"):
            problems.append("the file's SHA-256 is not the leaf's")
        elif proof["leaf"].get("kind") in ("positive", "must-reject"):
            if json.loads(file_bytes.decode("utf-8")).get("expect") != proof["leaf"].get("expect"):
                problems.append("the file's expect is not the leaf's")
    return problems


# ---------------------------------------------------------------------------------------------------- CLI
def _arg(args, flag):
    if flag not in args:
        return None
    i = args.index(flag)
    if i + 1 >= len(args):
        raise ManifestError(f"{flag} needs a value")
    val = args[i + 1]
    del args[i:i + 2]
    return val


def main(argv):
    args = list(argv)
    root = os.path.abspath(_arg(args, "--root") or ROOT)
    manifest_arg = _arg(args, "--manifest")
    file_arg = _arg(args, "--file")
    verify_arg = _arg(args, "--verify")
    prove_arg = _arg(args, "--prove")
    proof_arg = _arg(args, "--check-proof")
    flags = set(args)
    if flags - {"--write", "--check", "--head"} or len([x for x in (verify_arg, prove_arg, proof_arg) if x]) + len(flags) > 1:
        print(__doc__)
        return 2

    if proof_arg:
        proof = load(proof_arg)
        fb = read_bytes(file_arg) if file_arg else None
        problems = check_proof(proof, fb)
        for p in problems:
            print("FAIL", p)
        if not problems:
            print(f"ok   {proof['leaf']['path']} is leaf {proof['index']} of {proof['tree_size']} under "
                  f"suite {proof['head'].get('version')} = root {proof['root']}"
                  + (" (file bytes match)" if fb is not None else ""))
            print("     compare that root with the one you were given; a proof is only as good as that comparison")
        return 1 if problems else 0

    if prove_arg:
        m = load(manifest_arg) if manifest_arg else build(root)
        if manifest_arg:
            bad = self_consistent(m)
            if bad:
                raise ManifestError("; ".join(bad))
        print(json.dumps(prove(m, prove_arg.replace(os.sep, "/")), indent=1, sort_keys=True, ensure_ascii=False))
        return 0

    current = build(root)
    if "--head" in flags:
        sys.stdout.buffer.write(canon(current["head"]))
        return 0
    if verify_arg or "--check" in flags:
        path = verify_arg or manifest_path(root, current["head"]["version"])
        if not os.path.exists(path):
            print(f"no manifest at {os.path.relpath(path, root)}: run tools/suite_manifest.py --write")
            return 1
        committed = load(path)
        problems = self_consistent(committed) + compare(committed, current)
        for p in problems[:50]:
            print("FAIL", p)
        if len(problems) > 50:
            print(f"FAIL ... and {len(problems) - 50} more")
        if problems:
            print(f"{os.path.relpath(path, root)} does NOT match the checkout at {root}")
            return 1
        print(f"ok   suite {current['head']['version']} = root {current['root']} "
              f"({current['head']['leaves']} files, Merkle root {current['head']['merkle_root']})")
        return 0
    if "--write" in flags:
        path = manifest_path(root, current["head"]["version"])
        if os.path.exists(path):
            old = load(path)
            if isinstance(old.get("anchor"), dict):
                current["anchor"] = old["anchor"]
                if old.get("root") != current["root"] and old["anchor"].get("status") != "not anchored":
                    raise ManifestError(f"{os.path.relpath(path, root)} is anchored under {old.get('root')}; the suite "
                                        "changed without a version change. Bump the suite version instead.")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(dumps(current))
        print(f"wrote {os.path.relpath(path, root)}: suite {current['head']['version']} = root {current['root']}")
        return 0
    sys.stdout.write(dumps(current))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except ManifestError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
