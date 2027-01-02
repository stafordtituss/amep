# Key-lifecycle vectors

Rotation with overlap, retirement against compromise, and one packet judged under two versions of a key set. They apply rules the specification already has (Sections 12.4 and 12.4.1, with 5.12.8 for timestamps), and the profile that explains them is [docs/key-lifecycle.md](../../docs/key-lifecycle.md). Nothing in the core suite (`vectors/`) changes.

- `keys.json`: the current key set. `history/keys-0950.json`: the same key set as the relying party held it at 950, before the compromise of `kl-obs-compromised` was recorded.
- `positive/`, `must-reject/`: 15 vectors under `keys.json`, in the suite layout, so the usual commands run them. Each has `why` and `spec` beside `expect`.
- `as-of/`: two packets, each with an expectation under both key sets.

```
python3 -I interop/key-lifecycle/generate.py            # regenerate
python3 -I interop/key-lifecycle/generate.py --check    # unchanged, and 19 of 19 judgements in both verifiers
python3 -I verifier/python/amep_verifier.py --check interop/key-lifecycle
node verifier/typescript/amep_verifier.mjs interop/key-lifecycle
```

Keys are deterministic test keys; never use them for anything else.
