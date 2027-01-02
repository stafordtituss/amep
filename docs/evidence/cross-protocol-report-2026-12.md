# Cross-protocol conformance report, December 2026

This report pins every run, as of 19 December 2026, in which a party other than the AMEP author ran AMEP's cases, implemented AMEP, or compared its own protocol's results with AMEP's on shared cases. Mappings the AMEP author wrote himself are listed separately, in their own table. They show coverage, but they aren't independent evidence.

**Baseline:** AMEP main at `3ad0bc8`, suite v0.3.41 (883 core vectors), packages 0.3.9.

**How to read it:**
- **A** means agree, **D** means differ, and **BD** means differ by design: the two protocols answer different questions on that case.
- "Expected first" means expected results were committed, or hashed, before the run.
- "Independent" says whether the other party's implementation was written without reading AMEP's code.

## 1. Runs by others

| Party | Implementation, pin | AMEP pin | Cases and result | Expected first | Independent | Public record |
|---|---|---|---|---|---|---|
| Brennan Zambo | zambo-amep-verify 0.2.0, `443a0f7` | v0.3.5 `57124f4` (suite v0.3.12) | 350/350 core. The first pass was 293/350, from rules not yet implemented. Four disagreement vectors became suite v0.3.14 | vectors pre-existed | **yes**: from the spec and vectors only | zambodotdev/zambo-amep-verify `REPORT-0.3.5.md`; stafordtituss/amep#18, #19 |
| Brennan Zambo (AER-1 binding) | AER-1 `rfc8785-jcs-utf8-v1` fixtures | `5f59f88` | 2/2 A, both sides blind | yes | yes, two-sided | `interop/aer1-fixtures/OUR-RUN.md` |
| Matthew Fuchs | Lean model agent-action-model `2bcf34b` (tag `amep-runs-2026-12-09`) | 0.3.9, suite v0.3.28 | 118/118 verdicts and 375/375 invocations on 118 runs. Delegation continuity 7/7. 41 BD | yes (AMEP side blind) | **yes**: a formal model | `EVALUATION.md` §2; `interop/model-crosscheck/blind-2026-12-09` |
| Jason Wang (Omnind US) | Ambit `8a67a26`, results `3ea5f3d` | OpenID AIIM agentic commerce use case rev 3 (`7955776`) | 6/6 A on the comparable cases. Case 6 is out of scope | yes | **yes** | ambit-protocol/ambit `interop/oidf-aiim-agentic-commerce` at `3ea5f3d`; Tejaswi Naidu on openid-aiim-usecases, 19 Dec: three independent receivers agree |
| John Romo Sanchez (FractalAI) | ACR reference verifiers, with his own adapter from ACR to AMEP packets | `86d38886` | Reported in draft-romo-scitt-agentic-commerce-receipts-01, Appendix B: all 24 combined ACR and AMEP rows give the expected outcome, and AMEP's x402 cases reproduce 12/12. **The 24 packets aren't published, so this row is as reported by its author** | yes (hashed before the run, per the author) | yes. AMEP's evaluators were run unmodified | draft-romo-scitt-agentic-commerce-receipts-01; johnInarti/fractalai-lab `0f89799` |
| Faruk Musa | his own mapping, by hand | `8bdc621` (amep#223) | UC-10: 17 cases, 14 A, 3 BD (c01, c14, c15) | AMEP's side yes | yes; he reads AMEP's expected.json | w3c-cg/aikr-trust#21, comment 7852161877 |
| DigiTrans LLC | DigiTrust local check | `bf8e502` (amep#210) | 12/12 A | yes | yes, scoped to 12 examples | a2aproject/A2A#2585 |
| Daniel Carredano | ADAE adapter, ADAE#50 `505b45d` | agent-identity `eeeeacf` | 32 delegation-continuity vectors: 26 A, 0 D, 6 not expressible in ADAE | vectors pre-existed | his own engine. He calls it an author's run, not an independent check | cosai-oasis/ws4-secure-design-agentic-systems#410 |
| Tymofii Pidlisnyi (APS) | reader written from the spec, unpublished | `eeeeacf` | 5/5 commit-record vectors | yes | yes, but not reproducible. AI-assisted, as he disclosed | ws4#410 |
| Chris Hopley (AlgoVoi) | his own cryptographic stack (PyNaCl, JCS, RFC 9162) | `64ef645` | 13/13 packets: 77/77 signatures, 13/13 quorum, 6/6 inclusion proofs, 6/6 mutations rejected. Verdicts came from AMEP's verifiers | results pre-existed | crypto layer only | `interop/scitt/sag-ctr-trust-withdrawal/outsider-run-20261213-chopley.md` |
| Xinghua Zhao (SynomosAI) | AMEP's verifiers, from PyPI 0.3.9 | `19f5c62` | SCITT trust withdrawal: 11/11 packets, controls fail closed | yes | a reproduction, not an implementation | `…/outsider-run-20261213.md` |
| Laurie Scheepers (CodeTonight, GRASP) | GRASP's own AMEP-verdict check, `bccf98e` | `962f932` | AMEP cases d1 (preserved) and d2 (violated I2) both pass. Reproduced the replay of GRASP's decision chain exactly, with an opposite-verdict control added | yes | yes | CodeTonight-SA/grasp#48, #53, #54 (merged) |
| moxclaw | own JavaScript RFC 8785 canonicalizer | ~suite v0.3.12 | 503/503 proofs. 12 of 21 wrong canonicalizer rules broke no signature, which became a new vector (v0.3.13) | n/a | yes, canonicalization only | stafordtituss/amep#3 |
| Carlos Vendrell Felici (Zealynx) | 17 signed packets, then 12 vectors | 0.3.0 | 5 quantity-limit errors found. 3 of 4 weakened verifiers fail only on his vectors | n/a | yes; a review, not a verifier | stafordtituss/amep#10, #30 |

Also reported, not yet pinned here:
- nmatt1's APAF-1 rows on AP2 #402;
- Takao Sato's VATE cases (merged in VATE#138, #139, #142);
- Laziz Kironov's Provenza run, 20/20, which used AMEP's own import code;
- Nicholas Irving's aauth-response-signer, 31/31 (to be listed once he agrees).

## 2. Mappings written by the AMEP author

| Corpus, pin | AMEP pin | Result |
|---|---|---|
| CoSAI WS4 #401 action-bound approval (`dfc7242`) | `d8e52f3` | 8/8 match, plus a v4 variant that differed and was resolved in the RFC's v5 |
| CoSAI WS4 HAP v2 (agent-control-kit `6d4618c`) | expected readings `f9204e6` | 9 cases, 14 steps, expected first. It found three AMEP gaps (`interop/approval-gaps-from-hap`) |
| ADAE (`25b2abe`) | expected first, `4a84d24` | 155 cases: 44 A, 13 D (AMEP's rule decides 10, ADAE's 3), 98 with no AMEP input |
| Agent Receipts grounded tier (`9a7467f`) | | 63/83 A. The corpus author confirmed none of the 20 differences is a bug (obsigna#1243) |
| APS chains (`d9ede57`) | | 18/18 outcomes. Location: 12 A, 4 not reported (an AMEP gap) |
| APS key rotation (`a282797`) | | 2 match, 3 not covered (amep#149) |
| OWASP Agentic Evidence | | 11 scenarios. The scenario author reviewed it and corrected 1 cell (OWASP/Agentic-Evidence#22) |
| AUDIT selective disclosure v2 (`0e1a498`) | | clean-room reader 20/20, plus 9 edge cases (Laurent-Lemonnier/standard#1) |
| MCP call statements (conformance#640) | | the TypeScript reference passes 27/27 on both protocol eras. A Python implementation written from the proposal text cross-checks both ways. **No implementation by another party yet** |

## 3. What this shows, and what it doesn't

- **The parties span several kinds of system.** Independent implementations or readings of AMEP come from a formal model (Lean), a spec-only verifier, a commerce-receipt draft (ACR), an agent payment protocol (Ambit), a causal-replay system (GRASP), a crypto stack (AlgoVoi), and two cross-protocol case sets (UC-10, ADAE).
- **Disagreements are reported, not hidden.** Where results differ, the differences are listed by case, and several changed AMEP: suite v0.3.13 and v0.3.14, and the pending v0.3.42.
- **Not established:**
  - no production deployment;
  - no independent party has run the full v0.3.41 suite (Zambo's last full run was at v0.3.12);
  - ACR's 24 combined rows can't be reproduced until their packets are published.
- **The baseline moves.** Each row is pinned to its commit, so a reader can rerun exactly what was reported. Rows are updated only by adding a new pin.
