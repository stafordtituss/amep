# VAID profile for AMEP (session 985)

A VAID profile proposal for AMEP (stafordtituss/amep#163) plus conformance
vectors for the AER-1 cold run. The proposal itself lives at
`proposals/AMEP-Proposal-4-vaid-profile.md`, not under `interop/vaid/`.

## Run it
```
pip install -e <amep>/packages/python                   # amep_protocol
pip install -r requirements.txt                          # cryptography
pip install -e <vaid>/python/vaid-mint                  # vaid_mint + vaid_pop
python3 generate_vectors.py     # mints a real VAID chain, writes out/, recomputes all 12
python3 test_profile.py         # reference checks; the mutant that trusts presenter status must fail
```

### Cold run
`run_cold.py` is the entry point an outside AMEP verifier runs: it imports
only `amep_protocol`, `vaid_amep_profile`, and the standard library (no
`generate_vectors`, no `vaid_mint`, no `vaid_pop`), loads the published `out/`
directory, and recomputes every vector's verdict from the JSON alone.
```
pip install -e <amep>/packages/python                   # amep_protocol
pip install -r requirements.txt                          # cryptography
python3 run_cold.py             # all 12 vectors pass, with no VAID code imported
```

## Contents
- `vaid_amep_profile.py`             the VAID -> AMEP mapping and fail-closed adapter rules
- `generate_vectors.py`             deterministic generator
- `run_cold.py`                     from-disk cold runner (amep_protocol + vaid_amep_profile only)
- `test_profile.py`                 reference checks (incl. the mutant test)
- `requirements.txt`                `cryptography`; `amep_protocol` installs from this repo (`pip install -e packages/python`)
- `out/keys.json`                   AMEP key set
- `out/positive`, `out/must-reject` 10 AMEP-packet vectors (run cold by an AMEP verifier)
- `out/adapter`                     2 adapter vectors (VAID chain in)
- `out/INDEX.json`                  every vector, layer, expected outcome, recompute
