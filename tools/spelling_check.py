"""The spelling of a number decides nothing (spec 12.1, v0.3.50).

stafordtituss/amep#254 (Konrad Gruszka, point 3): a proof signs the RFC 8785 form, which writes 5, 5.0 and 5e0 alike, yet the
Python verifier read 5.0 as not an integer, so the verdict turned on bytes no one signed. For every vector of the three
suites this writes every integer in the packet, the key set and the verifier state as N.0, and again as Ne0, and requires
both reference verifiers to return the same results (outcome, invariant, blame and gaps) as for the vector as stored. No
record is signed again: the canonical form, and so every signature and digest, is unchanged. Integers beyond the I-JSON
range (|n| > 2^53 - 1) are left as written; they are malformed in any spelling.

Run from the repo root:  python3 -I tools/spelling_check.py
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from variant_runner import both, suite_vectors  # noqa: E402

INT = re.compile(r"-?(?:0|[1-9][0-9]*)(?![0-9.eE])")


def respell(text, form):
    """JSON text with every integer outside a string written in the given form ("N.0" or "Ne0")."""
    out, i, n = [], 0, len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            j = i + 1
            while text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
            continue
        m = INT.match(text, i) if (ch == "-" or ch.isdigit()) and (i == 0 or text[i - 1] in " \t\r\n[{:,") else None
        if m:
            tok = m.group(0)
            out.append(tok if abs(int(tok)) > 2 ** 53 - 1 else tok + (".0" if form == "N.0" else "e0"))
            i = m.end()
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def main():
    cases, names = [], []
    for _, name, v, keys in suite_vectors():
        text = v["packet_text"] if "packet_text" in v else json.dumps(v["packet"], ensure_ascii=False)
        st = v.get("state")
        base = {"keys": keys, "packet_text": text, **({"state": st} if st else {})}
        cases.append({**base, "name": name})
        for form in ("N.0", "Ne0"):
            k_text, s_text = respell(json.dumps(keys), form), respell(json.dumps(st), form) if st else None
            body = {"name": name, "packet_text": respell(text, form)}
            raw = '{"name": ' + json.dumps(name) + ', "packet_text": ' + json.dumps(body["packet_text"]) + (', "state": ' + s_text if s_text else "") + "}"
            cases.append({"name": f"{name} ({form})", "keys": json.loads(k_text), "keys_text": k_text, "packet_text": body["packet_text"],
                          **({"state": json.loads(s_text)} if s_text else {}), "raw": raw})
        names.append(name)
    res = both(cases)
    bad = []
    for n, name in enumerate(names):
        (py0, js0), *variants = res[3 * n:3 * n + 3]
        for form, (py, js) in zip(("N.0", "Ne0"), variants):
            for who, a, b in (("python", py0, py), ("javascript", js0, js)):
                if a != b:
                    bad.append((who, name, form, a, b))
    for who, name, form, a, b in bad[:20]:
        print(f"SPELLING DECIDES ({who}) {name}, integers as {form}\n  as stored: {json.dumps(a)[:300]}\n  respelled: {json.dumps(b)[:300]}")
    print(f"{len(names)} vectors, each with its integers written N.0 and Ne0: "
          + ("every result is the same in both verifiers" if not bad else f"{len(bad)} result(s) change with the spelling"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
