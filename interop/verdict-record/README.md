# AMEP verdicts as verdict records (draft-wright-verdict-record)

Verdict records of kind `check-run`, each stating AMEP's verdict on one of AMEP's own conformance vectors: eight hand-picked cases in `vectors/`, and **every single-packet vector of AMEP's three suites (782) in `suite/`**. They're in the vector format of [verdict-record-test-vectors](https://github.com/diggertydog/verdict-record-test-vectors), with a held module for its reference checker. They were written for the SCITT list thread "Reviewers wanted: draft-wright-verdict-record", 27 November 2026.

## What a record says

**Claim:** "AMEP conformance vector *name* evaluates to *verdict*".

**Evidence:** two files of this repository, each cited by the SHA-256 of its exact published bytes.

| # | File | Format |
|---|---|---|
| 0 | the vector file, under `vectors/` | `urn:amep:format:conformance-vector` |
| 1 | `vectors/keys.json` | `urn:amep:format:keyset` |

**Rule:** `urn:amep:rule:evaluate:core-sha256:<digest>`.
- The rule is software, so its name binds the implementation: the SHA-256 over the Python reference verifier's source files (`packages/python/src/amep_protocol/*.py`, sorted, one line "`<sha256>  <path>`" each). The held module refuses to load against other sources.
- **Inputs:** both are bound without a pointer, so the rule reads the exact held bytes and parses them as AMEP's verifier does. The checker's own JSON number reading never reaches the rule, so the number question Gravit raised can't arise here.

**Result:** AMEP's packet verdict (Section 10.5): `outcome`, `invariant`, `blame`, `gaps`, plus `within_window` when the verdict carries it, and `basis` and `with_notice` (Section 5.12.8) when it carries them. The draft allows integers only (Section 2.1), and AMEP states durations in seconds, which may be fractional. So in a record every duration is in whole milliseconds, under its name with `_ms`: `bound_ms`, `margin_ms`, `window_ms`. So is each bound of a time interval (Section 5.12.8): `not_before_ms` and `not_after_ms`, null where nothing bounds it. Nothing else in the verdict changes.

## Vectors and results

| Vector | Record | Reference checker |
|---|---|---|
| av01 | `valid-preserved-flow`: preserved | released; PASS PASS PASS |
| av02 | `effect-outside-delegated-scope`: violated (I2), blame agent | released; PASS PASS PASS |
| av03 | `self-reported-high-impact-effect`: unresolved (I10), gap `independent_observer` | released; PASS PASS PASS |
| av04 | `revoked-between-invocation-and-effect--singletary-case-1`: violated (I6) | released; PASS PASS PASS |
| av05 | `revoked-mid-action--inside-the-declared-propagation-window`: preserved, with `within_window` | released; PASS PASS PASS |
| an01 | states preserved for av02's vector | refused; FAIL at step 3 (the re-run gives violated, I2) |
| an02 | names an AMEP verifier build the checker doesn't hold | held; NOT RUN at step 3 |
| an03 | av03's unresolved vector, under a build the checker doesn't hold | held; NOT RUN at step 3 |

The first seven ran on the reference checker `vrcheck.py` at commit `ba9ea21`, 7 of 7 as expected, on 27 November. On 8 December, regenerated for amep-protocol 0.3.9, all eight ran 8 of 8 as expected, both at `ba9ea21` and at the checker's main (`61c4828`); the reports are in `results.json`.

**av03 and an03 side by side** separate two answers a reader could confuse. av03's check ran and found the evidence insufficient: released, PASS, with the result `unresolved`. an03's check did not run: held, NOT RUN. An `unresolved` verdict is a result the re-run reproduces; it is never a NOT RUN. No record was changed to make the checker agree. The records are regenerated, and rerun, whenever AMEP's Python verifier changes, since each one names the exact build.

## The full suite: 826 records, expected results published first

`suite.py` writes one record per single-packet vector of AMEP's three suites: the core suite (785), the W3C delegation-continuity suite (25, in `positive/` and `must-reject/`) and the approval-path suite (16). Each record cites its vector and that suite's own key set by SHA-256, under the same rule as above.

- `suite/records.jsonl`: the 826 records, one canonical record per line.
- `suite/expected.json`: for each, its source, its record digest, the stated result, and the expected checker outcome (released, PASS). The stated results are 212 preserved, 299 violated and 315 unresolved.
- `suite/results.json`: the reference checker's run over the 535 records of suite v0.3.24 at `ba9ea21`, 8 December: 535 of 535 as expected (the same at `61c4828`). The 549 of suite v0.3.25, the 580 of suite v0.3.26, the 597 of suite v0.3.27, the 679 of suite v0.3.28, the 704 of suite v0.3.29, the 751 of suite v0.3.30, the 782 of suite v0.3.31 and the 826 of suite v0.3.32 have not yet been run by it.

These are published before any outside checker runs them. `suite.py --emit DIR` writes them in the reference vector format for `vrcheck.py`, and `run.py` with `VECTORS=DIR` runs them. Locally, the held rule reproduces all 826 stated results from each record's own evidence. That is a consistency check of this repository, not a run of the reference checker.

The multi-packet sequences (`vectors/sequences/`) are outside the rule, which takes one vector and one key set.

## Found by the checker's author, 8 December

Darren Wright ran the reference checker over all 543 records at `36c37a5`, against expected results published first. 39 agreed; the other 504 traced to two faults in this folder, not in the vectors or the verifier. Both are fixed:
1. **Key groups.** Suite v0.3.23 added a group entry to `vectors/keys.json` (`body:board`, Section 12.5.2), but the held module's key-set format still accepted Ed25519 keys only. So it refused AMEP's own key set, and 503 records were held at step 2. The format now also accepts a group whose members are Ed25519 keys of the same set, with a whole-number threshold from 1 to their count.
2. **A fractional number.** One record (`one-operator-declares-a-tight-skew--the-other-none`) stated a bound of 5.1 s and a declared skew of 0.1 s, and the draft allows integers only. Durations are now stated in whole milliseconds (`bound_ms`), as he suggested.

On the records from just before #128, his checker agreed on 492 of 493.

## Two notes for the draft

1. **A rule that runs software can avoid the number question by reading bytes.**
   - Gravit found that a checker parsing an item's numbers as exact decimals, and a kernel reading them as binary floats, can re-run the same rule on the same bytes and disagree.
   - Binding inputs without a pointer, so the rule receives the item's digest and reads the held bytes itself, puts parsing entirely inside the rule's specification.
   - The draft could suggest this for rules that run software, alongside binding the implementation by digest.
2. **Two kinds of verdict record, one layered on the other.** AMEP already has its own signed verdict record: an in-toto statement whose predicate two AMEP implementations produce byte for byte (`interop/in-toto/`). A `check-run` verdict record over it adds what that one doesn't have: a claim, evidence cited by digest, and a rule any checker can re-run. The AMEP predicate's `verdict` object is exactly the `check.result` here.

## Run

    git clone https://github.com/diggertydog/verdict-record-test-vectors vrtv && git -C vrtv checkout ba9ea217610b3960fc5c7d1dfe692e581aeb43e2
    python3 -I interop/verdict-record/gen.py                   # regenerate (pins the verifier digest)
    VRTV=vrtv python3 -I interop/verdict-record/run.py         # the hand set; writes results.json
    python3 -I interop/verdict-record/suite.py --emit /tmp/amep-suite-vectors   # the 782, in the reference format
    VECTORS=/tmp/amep-suite-vectors RESULTS=suite-results.json VRTV=vrtv python3 -I interop/verdict-record/run.py

`gen.py` refuses to write a record whose verdict differs from the vector's own expectation. Changing AMEP's Python verifier changes the digest, so `gen.py` must be rerun, and the old records then name a build the checker no longer holds, as an02 shows. As in the reference vectors, no container is included, and each vector supplies the record's upper time bound directly.
