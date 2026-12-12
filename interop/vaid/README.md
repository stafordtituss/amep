# VAID profile for AMEP (session 985; vaid token format registered, session 1007)

A VAID profile proposal for AMEP (stafordtituss/amep#163) plus conformance
vectors for the AER-1 cold run. The proposal itself lives at
`proposals/AMEP-Proposal-4-vaid-profile.md`, not under `interop/vaid/`. `vaid`
is a registered AMEP token format (spec Section 14.1 / 19.11), so all 12
vectors are AMEP-packet vectors now: N7 and N8 (totality) are checked on the
packet, via the profile's own check of the embedded `vaid` token, the same
way N1-N6 and N9 (authority and revocation) are checked by AMEP's Section 10
alone.

## Run it
```
pip install -e <amep>/packages/python                   # amep_protocol
pip install -r requirements.txt                          # cryptography
pip install -e <vaid>/python/vaid-mint                  # vaid_mint + vaid_pop
python3 generate_vectors.py     # mints a real VAID chain, writes out/, recomputes all 12
python3 test_profile.py         # reference checks; the mutant that trusts presenter status must fail
```

The vectors in `out/` were generated against `solara-associates/vaid` at
commit `0a17c53bcf29ae5f9b049d834ec9b7b6ef3d774a`:
https://github.com/solara-associates/vaid/commit/0a17c53bcf29ae5f9b049d834ec9b7b6ef3d774a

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
- `vaid_amep_profile.py`             the VAID -> AMEP mapping, the `vaid` token format, and the profile-aware (packet-level) verdict
- `generate_vectors.py`             deterministic generator
- `run_cold.py`                     from-disk cold runner (amep_protocol + vaid_amep_profile only)
- `test_profile.py`                 reference checks (incl. the mutant test)
- `requirements.txt`                `cryptography`; `amep_protocol` installs from this repo (`pip install -e packages/python`)
- `out/keys.json`                   AMEP key set
- `out/positive`, `out/must-reject` 12 AMEP-packet vectors (run cold by an AMEP verifier)
- `out/INDEX.json`                  every vector, layer, expected outcome, recompute

## Follow-up (not resolved in this PR)
The adapter's typed scope-boundary reconciliation -- giving each VAID
`scope_boundary` kind (today only `prefix`) a typed AMEP counterpart, rather
than the current string-pattern `map_scope` -- is deliberately left open for
a later PR.
