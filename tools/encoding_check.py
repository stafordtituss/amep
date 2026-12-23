"""Every text-mode open() in the verifier, the Python package and tools/ names its encoding.

Without one, Python decodes with the locale's encoding, so on a cp936/GBK system the suite
stopped at the first vector with a non-ASCII character (reported by Xinghua Zhao,
aaif/wg-attestation-and-evidence#1). Subprocess calls with text=True are held to the same
rule, since they decode the other tool's output the same way.

    python3 -I tools/encoding_check.py
"""
import ast
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIRS = ("verifier/python", "packages/python/src", "tools")


def problems(path):
    with open(path, encoding="utf-8") as f:
        tree = ast.parse(f.read(), path)
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        kw = {k.arg for k in n.keywords}
        name = n.func.id if isinstance(n.func, ast.Name) else getattr(n.func, "attr", None)
        if name == "open" and isinstance(n.func, ast.Name):
            mode = n.args[1] if len(n.args) > 1 else next((k.value for k in n.keywords if k.arg == "mode"), None)
            if mode is not None and not isinstance(mode, ast.Constant):
                yield n.lineno, "open() with a mode that can't be read statically"
            elif "encoding" not in kw and not (mode is not None and "b" in mode.value):
                yield n.lineno, "text-mode open() without encoding="
        elif name in ("read_text", "write_text") and "encoding" not in kw and not n.args:
            yield n.lineno, f"{name}() without encoding="
        elif name in ("run", "Popen", "check_output") and "encoding" not in kw and any(
                k.arg in ("text", "universal_newlines") and isinstance(k.value, ast.Constant) and k.value.value for k in n.keywords):
            yield n.lineno, f"{name}(text=True) without encoding="


def main():
    bad = 0
    for d in DIRS:
        for dirpath, _, files in os.walk(os.path.join(ROOT, d)):
            for f in sorted(files):
                if f.endswith(".py"):
                    p = os.path.join(dirpath, f)
                    for line, msg in problems(p):
                        print(f"{os.path.relpath(p, ROOT)}:{line}: {msg}")
                        bad += 1
    if bad:
        print(f"{bad} read(s) or write(s) depend on the locale's encoding")
        return 1
    print("every text read and write in verifier/python, packages/python/src and tools/ names its encoding")
    return 0


if __name__ == "__main__":
    sys.exit(main())
