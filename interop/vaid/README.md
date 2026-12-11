# VAID profile for AMEP (session 985)

A VAID profile proposal for AMEP (stafordtituss/amep#163) plus conformance
vectors for the AER-1 cold run. HALTED before anything public; see
HANDOFF-s985.md.

## Run it
```
pip install -e <amep>/packages/python cryptography      # amep_protocol
pip install -e <vaid>/python/vaid-mint                  # vaid_mint + vaid_pop
python3 generate_vectors.py     # mints a real VAID chain, writes out/, recomputes all 11
python3 test_profile.py         # reference checks; the mutant that trusts presenter status must fail
```

## Contents
- `AMEP-Proposal-4-vaid-profile.md`  the proposal, in AMEP format
- `vaid_amep_profile.py`             the VAID -> AMEP mapping and fail-closed adapter rules
- `generate_vectors.py`             deterministic generator
- `test_profile.py`                 reference checks (incl. the mutant test)
- `out/keys.json`                   AMEP key set
- `out/positive`, `out/must-reject` 9 AMEP-packet vectors (run cold by an AMEP verifier)
- `out/adapter`                     2 adapter vectors (VAID chain in)
- `out/INDEX.json`                  every vector, layer, expected outcome, recompute
- `HANDOFF-s985.md`                 findings, design, test results, open questions, draft #163 comment
