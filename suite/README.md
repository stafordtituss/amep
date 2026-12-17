# Citing a suite version by its digest

The released packages carry suite v0.3.24, and later suite versions exist only on `main`, so people citing them have had to give a commit. A manifest in `manifests/` gives each suite version a root digest instead. The digest pins the bytes and the expected outcome of every vector, and anyone can recompute it from a checkout.

```
AMEP core conformance suite v0.3.34, root sha256:43b0849430eb48bcfeaada66109cbbfabe88f36a0cade5a2a78b2369c5ccee69
```

That line is the whole citation. A commit or tag can be added for convenience, but the digest is what pins the suite.

## Check a citation

From a checkout of this repository (Python 3, standard library only):

```bash
python3 -I tools/suite_manifest.py --verify suite/manifests/v0.3.34.json
```

It recomputes every file's SHA-256 and `expect`, the Merkle root and the root digest from `vectors/`, and compares them with the manifest. It prints the root on success; compare that with the cited one. Any file added, removed or changed is listed. `--check` does the same for the version the specification currently declares, and fails if its manifest is missing.

## Show that one vector is in a cited suite

```bash
python3 -I tools/suite_manifest.py --prove vectors/must-reject/<name>.json > proof.json
python3 -I tools/suite_manifest.py --check-proof proof.json --file vectors/must-reject/<name>.json
```

A proof holds the manifest's head, the vector's entry (path, SHA-256, expected outcome), its index and an RFC 9162 audit path. `--check-proof` needs nothing but the proof and, optionally, the file. It checks that the path leads to the head's Merkle root, that the head hashes to the root digest, and that the file's bytes and `expect` match the entry. You still have to compare the printed root with the cited one. `--prove PATH --manifest suite/manifests/vX.json` proves from a committed manifest, not the checkout.

## The format (`amep-suite-manifest/1`)

- **Suite files.** Every `.json` file under `vectors/`: the positive and must-reject vectors, `keys.json` and the cross-packet sequences. `CREDITS.md` is credit, not suite content, so it is left out.
- **Entries.** Each file has one entry, `{"path", "kind", "sha256", "expect"}`. `path` is relative to the repository root, with `/` separators. `kind` is `positive`, `must-reject`, `keys` or `sequence`. `sha256` is the lowercase hex SHA-256 of the file's bytes as committed. `expect` is the vector's `expect` member, or `null` for the other kinds (a sequence's expected results are inside its bytes).
- **Order.** Entries are sorted by `path`, compared as UTF-8 bytes.
- **Canonical form.** RFC 8785 (JCS), limited to null, booleans, integers, strings, arrays and objects. Member names are sorted by UTF-16 code units, there is no whitespace, strings are escaped as JCS does, and the result is UTF-8. Floats are refused, and `expect` holds none.
- **Leaf hash.** `SHA-256(0x00 || canonical(entry))`.
- **Merkle root.** The RFC 9162 Merkle Tree Hash over the leaf hashes in order, with interior nodes `SHA-256(0x01 || left || right)`.
- **Head.** `{"format": "amep-suite-manifest/1", "suite": "amep-core", "version", "tree": "rfc9162-sha256", "leaves", "counts", "merkle_root"}`. `version` is the one `spec/amep-v0.2.md` declares ("Suite vX.Y.Z has N vectors ..."), and the tool refuses to build a manifest if the declared counts don't match `vectors/`.
- **Root digest.** `"sha256:" + hex(SHA-256(canonical(head)))`.

The committed file is laid out for reading, with one entry per line. Only the canonical forms above are hashed, so whitespace in the file doesn't matter. The `anchor` member is outside the root digest.

## Keeping it current

The suite is generated, and its manifest is too. A change to `vectors/` comes with a new suite version in the specification and `python3 -I tools/suite_manifest.py --write`, which writes `suite/manifests/v<version>.json`. `--check` fails until it's done. `--write` refuses to rewrite a manifest that has been anchored under a different root: change the version instead.

## Anchoring in a transparency log (not done yet)

The root digest is enough to check a checkout against a citation. A log entry adds a public, timestamped record that this digest was published for this version, so the maintainer can't later swap in a different suite under the same name. That publishing step hasn't been taken, so the `anchor` member of every manifest still reads `"status": "not anchored"`.

The maintainer would anchor v0.3.34 in Sigstore's public Rekor log by signing the canonical head, whose SHA-256 is the root digest:

```bash
python3 -I tools/suite_manifest.py --head > v0.3.34.head.json
shasum -a 256 v0.3.34.head.json        # must print 43b0849430eb48bcfeaada66109cbbfabe88f36a0cade5a2a78b2369c5ccee69
cosign sign-blob --yes --bundle suite/manifests/v0.3.34.sigstore.json v0.3.34.head.json
```

Then they would fill in the manifest's `anchor` member: `"status": "anchored"`, `"log": "rekor.sigstore.dev"`, `"entry"` with the log index from the bundle, and `"receipt": "suite/manifests/v0.3.34.sigstore.json"`. A reader checks it with:

```bash
python3 -I tools/suite_manifest.py --head > v0.3.34.head.json
cosign verify-blob --bundle suite/manifests/v0.3.34.sigstore.json \
  --certificate-identity <the maintainer's signing identity> \
  --certificate-oidc-issuer <its OIDC issuer> v0.3.34.head.json
```

A SCITT transparency service (RFC 9943) would do the same job: register the canonical head as the statement's payload, and keep the receipt in the same `receipt` field.
