"""Optional cross-check with the original Appendix A checker.

Place check_vectors.py and vectors.json from the draft's Appendix A repository in
a separate directory. Install that checker's additional dependency pycose==1.1.0.
Run: python crosscheck.py /path/to/that/directory
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

CHECKER = "14981419a08c982e5a9f23f2527ffa624b1821e0126d616a5ebf94841ca92205"
VECTORS = "33d1545489f880b6beb84bb0086cc18ec9495f429783216afa9be60df36c6a55"


def main(external):
    checker, vectors = external / "check_vectors.py", external / "vectors.json"
    for source, pin in ((checker, CHECKER), (vectors, VECTORS)):
        if hashlib.sha256(source.read_bytes()).hexdigest() != pin:
            raise ValueError("Source digest mismatch: " + source.name)
    spec = importlib.util.spec_from_file_location("appendix_a_checker", checker)
    author = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(author)
    author.main(str(vectors))
    if not author.results or not all(ok for _, ok, _ in author.results):
        raise ValueError("Published corpus failed")
    base = Path(__file__).resolve().parent / "data"
    world = json.loads((base / "control-record.json").read_bytes())
    for folder in (base / pair / side for pair in ("shared", "control") for side in ("north", "south")):
        cap = json.loads((folder / "capsules.jsonl").read_bytes())
        record = json.loads((folder / "batch.json").read_bytes())
        raw = (folder / "batch.cose").read_bytes()
        protected = author.cbor2.loads(raw).value[0]
        kid = author.cbor2.loads(protected)[4].decode()
        pub = world["keys"][kid]["public_hex"]
        leaf, root = bytes.fromhex(cap["capsule_id"]), bytes.fromhex(record["merkle_root"])
        if author.capsule_rules(cap) or not author.verify_inclusion(leaf, 0, 1, [], root):
            raise ValueError("Capsule or inclusion failed: " + str(folder))
        if not author.cose_verify(raw.hex(), pub)[1]:
            raise ValueError("COSE verification failed: " + str(folder))
        print(folder.relative_to(base), "| capsule rules, inclusion and signature OK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream_directory", type=Path)
    main(parser.parse_args().upstream_directory)
