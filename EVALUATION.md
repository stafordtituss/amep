# What has been checked, by whom, against what

This page answers a narrow question for each outside party: **what did they check, against which version, and what did they find?** It is not an endorsement list. It separates:
- independent implementations;
- reproductions of AMEP's own outputs;
- reviews that changed AMEP's rules;
- reviews of AMEP's reading of another format.

AMEP's own checks are listed last, because they show consistency, not independence.

Every row links to the public record. The full entries, in the reviewers' own words where they asked for that, are in [REVIEWS.md](REVIEWS.md) and [vectors/CREDITS.md](vectors/CREDITS.md).

## The baseline

**Release 0.3.10** (`amep-protocol` 0.3.10 on PyPI, `@stafordtituss/amep` 0.3.10 on npm), conformance suite v0.3.51. Suite digests are as printed by `amep-conformance verify`, SHA-256 over the key set and every vector file in `positive/` and `must-reject/`:

| Suite | Vectors | Digest |
|---|---|---|
| core (`vectors/`) | 994 (248 positive, 746 must-reject) | `cec66234f85311373b4011c47018662ecc1b1b338432bf1e73989667d4e547c7` |
| approval-path attacks (`interop/approval-path-attacks/`) | 16 | `371db5321167b1f29f72262399d29b0a2f4fd7c2bdd4a3df96dfa314298a3eb9` |
| delegation continuity (`interop/w3c-agent-identity/delegation-continuity/`) | 27 (25 in `positive/` and `must-reject/`, which the digest covers, and 2 in `from-the-model/`) | `046b3ffef779f5dbcd412997669f5144fbffb3049093ac8f181bb0f269650c1d` |
| cross-packet sequences (`vectors/sequences/operation-state.json`) | 11 sequences, 28 steps | file SHA-256 `ee9ef6cdeadf6b8ba9e2abe36645a2bbc414ca704155ff5f4fd69068a43a55b8` |

Earlier results below were against earlier suites. Each row says which, and none of them is a claim about 0.3.10 unless it says so.

## 1. Independent implementations

Written by someone other than the author, without reading the reference verifiers.

| Who | What | Against | Result | Not covered |
|---|---|---|---|---|
| Brennan Zambo, [zambo-amep-verify](https://github.com/zambodotdev/zambo-amep-verify) 0.1.0 | A verifier written from the specification text and the published vectors only (Python, standard library; RFC 8032, RFC 8785) | Core suite at `5f1700c`, rerun at `59d0daf` (24 November, before 0.3.0) | 228 of 228 single-packet vectors on outcome and invariant; 246 of 246 with the cross-packet state supplied. Four unclear passages found and clarified | It does not build cross-packet state itself; the two interop suites. [#18](https://github.com/stafordtituss/amep/issues/18), [#19](https://github.com/stafordtituss/amep/issues/19) |
| Brennan Zambo, zambo-amep-verify, first pass: the November build, unchanged | The same verifier, rerun on the pinned release | **Release 0.3.5** (`v0.3.5`, `57124f4`), core suite v0.3.12. He recomputed the digest `cbd6b1a4…` independently | **293 of 350** on outcome and invariant (positive 83 of 94, must-reject 210 of 256). Of the 57 misses, 55 are on vectors added since his November pin, for rules his verifier doesn't implement yet: capped approvals (9), the record's source (11), clock skew and the default bound (9), principal confirmation and host flags (6), the propagation window (3) and others. The other 2 are older vectors whose expected outcome changed in 0.3.3 (#36: a missing invocation is `unresolved`, not `violated`), and he agrees with the new reading. **No miss traced to an unclear passage.** In his words, the misses are implementation lag | `within_window` isn't compared (the two vectors that pin it missed on outcome anyway); the interop suites. [#18](https://github.com/stafordtituss/amep/issues/18#issuecomment-7261151619) |
| Brennan Zambo, [zambo-amep-verify](https://github.com/zambodotdev/zambo-amep-verify) 0.2.0 (`443a0f7`) | The same verifier, updated from the 0.3.5 specification text, CHANGELOG and vectors only, without opening the reference verifiers | **Release 0.3.5** (`v0.3.5`, `57124f4`), core suite v0.3.12, digest `cbd6b1a4…` | **350 of 350** on outcome and invariant (positive 94 of 94, must-reject 256 of 256). No vector that passed on his first pass regressed. He reports which rule each of the 57 earlier misses needed. He named three passages that he had to read for himself and that no vector separates: `executed.purpose` in an unversioned packet (5.8.3), the last sentence of 5.12.3, and corroboration counting (Section 8, I10). **Rerun here with `amep-conformance verify` on his code at `443a0f7`:** 350 of 350 core, and also 16 of 16 approval-path and 20 of 20 delegation-continuity (386 of 386), which he didn't report | Cross-packet state is supplied by the suite, not built by his verifier. [#18](https://github.com/stafordtituss/amep/issues/18#issuecomment-7261308002), [REPORT-0.3.5.md](https://github.com/zambodotdev/zambo-amep-verify/blob/443a0f7/REPORT-0.3.5.md) |
| nmatt1 (paymnts), APAF-1 | An independent verifier column over AMEP's AP2 payment fixtures. Their own engine and dictionary; AMEP's fixtures and generator | The pinned AP2 fixture sets (22 rows), then the second family with checkouts (33 rows, 24 November) | Matches AMEP's column row by row, including the `held_outcome` gap and the signature gap. Found that the fixtures lacked `payment.reference`; fixed | AMEP's core suite: only the AP2 profile's fixtures. [AP2 #402](https://github.com/google-agentic-commerce/AP2/issues/402) |

## 2. A formal model checked against the verifiers

A formal model written by someone other than the author, whose verdicts are compared with the reference verifiers'. It is not an implementation of AMEP: it decodes AMEP's vectors into its own model, for the fragment it covers.

| Who | What | Against | Result | Recorded disagreements |
|---|---|---|---|---|
| Matthew Fuchs, [agent-action-model](https://github.com/mattdfuchs/agent-action-model) (Lean), tag [`amep-runs-2026-12-09`](https://github.com/mattdfuchs/agent-action-model/tree/amep-runs-2026-12-09) (`2bcf34b`) | A formal model of the delegation-continuity hiring case. It decodes AMEP's vectors into its revocation model and compares each verdict with the vector's `expect`. It also writes its runs of the case as 118 signed AMEP packets (`vectors/runs/`) | **Release 0.3.9**, core suite and the delegation-continuity folder. The runs at 0.3.7, 0.3.8 and 0.3.9 | **96 of the core suite's vectors decoded and agreeing (154 in scope, 165 partly, 177 out of 496), plus 7 of 7 in scope from the delegation-continuity folder.** On the runs, Python and JavaScript agree on every invocation of every run at 0.3.7, 0.3.8 and 0.3.9, differing only where 0.3.9 added standing to revoke. The window bound and the PEP's ordering property are **proved in the model and checked against the verifiers**, not proved for AMEP | **The stricter signer rule:** the model admits a delegation's signer only if its key resolves to the parent's holder or the root principal; AMEP 0.3.9 §5.5 also admits the root issuer. Also recorded: a refused call that a gate records is still judged on its authority; a gate's own record isn't independent (I10); a swap that changes only an argument is `preserved`; no declared skews across operators leaves the order `unresolved` (I6) |

**AMEP's blind check of the 118 runs** was committed before the model's expectations were read ([`interop/model-crosscheck/blind-2026-12-09/`](interop/model-crosscheck/blind-2026-12-09/)). It ran at `main` (suite v0.3.28) and is compared in [`interop/model-crosscheck/comparison-2026-12-09/`](interop/model-crosscheck/comparison-2026-12-09/):
- **Agreement:** 118 of 118 runs on the overall verdict, and 375 of 375 invocations on outcome and invariant.
- **Disagreements:** all 41 runs the model marks as disagreeing with AMEP differ by design. None is an encoding issue or an AMEP bug.
- **Changes since 0.3.9:** none on these runs. The results at suite v0.3.28 are identical to 0.3.9's.

## 3. Reproductions of AMEP's own outputs

These re-run AMEP's published results with AMEP's code, or check them by hand. They confirm the results reproduce; they are not independent implementations.

| Who | What | Against | Result |
|---|---|---|---|
| Andrii Akhtanin (Radiolaria) | Reran the six carried-state sequences in both reference verifiers | Release 0.3.0 (`87c0dfb`), 26 November | All 17 steps passed their verdict and carried-state assertions. Asked for the restoration transition, now the seventh sequence ([#40](https://github.com/stafordtituss/amep/pull/40)). [His message on the OpenID AIIM list](https://lists.openid.net/pipermail/openid-aiim/Week-of-Mon-20261123/000275.html) |
| Andrii Akhtanin (Radiolaria) | Reproduced the operation-identity cases of #24 and the producer controls of #22 | The #22 and #24 branches, 25 November | Reproduced, then found that rejected evidence still changed carried state; fixed as spec 5.8.1 rule 5 |
| André Neumann (Bewusst.KI / ALEX Proof) | Reran AMEP's mapping of two ALEX evidence bundles (demo-pr-41, network-egress-deny-canary-14) after reviewing the verifier code | AMEP `main` (release 0.3.3), 27 November 2026 | Results byte-identical (`c9e10949…`): the same four packets and verdicts |
| Xinghua Zhao (independent researcher) | Ran AMEP's schema validation (`tools/validate_schemas.py`) on a fresh clone, linux-x86_64, with the built-in validator only (jsonschema not installed, as stated in the record) | `main` at `acb2e3f`, 8 December 2026 | 496 of 496 vectors as expected (27 deliberately invalid), `keys.json` checked, exit 0. A schema check only: no verdicts were re-run. [Run report](https://github.com/SynomosAI/open-review-bench/issues/31) |
| Takao Sato (VATE) | Reproduced AMEP's verdicts on three reference cases and checked their signatures, then merged them into the Verifiable Agent Trust Envelope comparison | AMEP reference cases 1 to 3 | Merged upstream: [#138](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/pull/138) (case 1), [#139](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/pull/139) (case 2) and [#142](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/pull/142) (case 3) in Poke-nushi/Verifiable-Agent-Trust-Envelope |

## 4. Reviews that changed AMEP's rules

Each led to a specification change, vectors that pin it, and a release.

| Who | Findings | Fixed in | Reviewer's check of the fix |
|---|---|---|---|
| tclancy (Tom Clancy) | A host-signed `principal_confirmed` cleared an injection finding; `unresolved` inside a propagation window with nothing missing; a missing invocation read as proof of a bypass ([#34](https://github.com/stafordtituss/amep/issues/34), [#35](https://github.com/stafordtituss/amep/issues/35), [#36](https://github.com/stafordtituss/amep/issues/36)) | 0.3.1 | Reviewed the fixes ("LGTM", [#39](https://github.com/stafordtituss/amep/pull/39)). One follow-up is in 0.3.1; two are tracked in [#41](https://github.com/stafordtituss/amep/issues/41) |
| Carlos Vendrell Felici (Zealynx Security) | Five quantity-limit errors, found with 17 signed packets ([#10](https://github.com/stafordtituss/amep/issues/10)); then 12 vectors of his own ([#30](https://github.com/stafordtituss/amep/pull/30)). He also ran weakened copies of the core: three of four passed every earlier vector and fail only on his new ones | 0.3.0 | His rerun of 23 November: [reviews/amep-10-payments-review.md](reviews/amep-10-payments-review.md) |
| Andrii Akhtanin (Radiolaria) | Key status ([#22](https://github.com/stafordtituss/amep/pull/22)); retries under fresh authorization ([#24](https://github.com/stafordtituss/amep/pull/24)); rejected evidence changing carried state | 0.3.0 | The sequence rerun above |
| Brennan Zambo | Call statements and binding; a host's own `fail_mode` never settling "nothing executed" ([#15](https://github.com/stafordtituss/amep/issues/15)); what may release a hold (review of #24) | 0.3.0 | Agreed the expected answers on #24 |
| Cliff Singletary (Cerydora) | Revocation between an invocation and its effect, and between two effects of one call | 0.3.0 | IETF audit list, 19 November |

## 5. Reviews of AMEP's reading of another format

These check whether an AMEP import profile reads the other project's records correctly. They are not reviews of AMEP itself.

| Who | What | Status |
|---|---|---|
| Agent Receipts maintainers | Reviewed the Agent Receipts profile and report at `1700014` against their spec; three wording changes made | Done. [agent-receipts/obsigna#1204](https://github.com/agent-receipts/obsigna/issues/1204), [#37](https://github.com/stafordtituss/amep/pull/37) |
| Tom Farley (ScopeBlind) | Checked the protect-mcp fixtures against the published issuer key; requested binding and phase changes | Changes made; re-review pending. [#20](https://github.com/stafordtituss/amep/pull/20) |
| OWASP Agentic Evidence: syedDS (maintainer) and AngeYobo (scenario author) | Reviewed AMEP's reading of authorization-to-outcome scenarios A to E. The scenario author checked the expected outcomes against #2 and #21 and corrected one cell | Merged into the project as [`docs/research/authorization-to-outcome-with-an-external-verifier.md`](https://github.com/OWASP/Agentic-Evidence/blob/main/docs/research/authorization-to-outcome-with-an-external-verifier.md), 28 November 2026 ([OWASP/Agentic-Evidence#22](https://github.com/OWASP/Agentic-Evidence/pull/22)) |
| Provenza maintainer (kironovlaziz-del) | Confirmed both inferences AMEP's second verifier had to make from Provenza's samples, and adopted all six points from the review in Provenza v0.7.0, credited in its release notes. The verifier reaches Provenza's verdict on 40 of 40 vectors at v0.7.0, with all 31 failure reasons | Done. [kironovlaziz-del/provenza#249](https://github.com/kironovlaziz-del/provenza/issues/249), [v0.7.0](https://github.com/kironovlaziz-del/provenza/releases/tag/v0.7.0), [`interop/provenza/`](interop/provenza/) |
| yuzhou (Teleport) | Checked two readings of the Teleport mapping against pinned Teleport source | Mapping corrected. [gravitational/teleport#70011](https://github.com/gravitational/teleport/discussions/70011) |

## 6. AMEP's own checks (not independent)

| What | Result at 0.3.5 |
|---|---|
| Python and JavaScript reference verifiers. Same author, so agreement shows consistency, not independence | Both agree with every expected outcome, including `within_window` where a vector pins it: 350 core, 16 approval-path, 20 delegation, and all 7 sequences |
| The offline browser page (the JavaScript core with WebCrypto) | 350 of 350 |
| The vector index, JSON Schemas and CDDL | Every vector as expected (25 deliberately invalid) |

## 7. AMEP's rules adopted in another specification

### Agent Receipts (obsigna): grant validity and scope in the grounded tier

Agent Receipts is an open format for signed receipts of agent actions, with SDKs in Go, TypeScript and Python. Its maintainer, Otto Jongerius, made each decision below and wrote each document cited; this records the sequence and what it changed.

1. **The question (#1204, 24 to 26 November).** AMEP's profile was run over Agent Receipts' own test receipts, as an independent coverage report: what a receipt establishes about authority. The maintainers reviewed AMEP's reading against their spec and closed the issue as done.
2. **The gap their maintainer found (#1207, 25 November).** The grounded-principal tier resolved a receipt's grant and checked only that its subject matched. It didn't compare the grant's scopes or validity window with the receipt. So a high or critical receipt could pass while claiming scopes the grant never conferred, or describing an action dated before the grant was issued or after it expired. The issue also asked when authority should be judged: at verification, when a grant may since have expired, or at the action.
3. **AMEP's input (#1207, 26 November).** How AMEP settled that question, with the test vectors for each case:
   - validity at the action's own time;
   - revocation as a signed record with its own time, ordered against the action;
   - "never valid" as a different outcome from "expired since";
   - an ordering that can't be settled within declared clock skew left unresolved.
4. **The decision ([ADR-0041](https://github.com/agent-receipts/obsigna/blob/main/docs/adr/0041-grant-validity-and-scope-in-grounded-tier.md), [#1219](https://github.com/agent-receipts/obsigna/pull/1219)).**
   - It cites AMEP as prior art and adopts those time semantics, and says the citation is not an endorsement.
   - It does not adopt AMEP's carrier, the grant inside the signed record. The grant stays behind `grant_ref` and a resolver, which now returns historical grant state.
   - It adds three-valued revocation (`not_revoked`, `revoked`, `unknown`) and reports results "at the issuer-asserted action time".
5. **In their specification and SDKs.** ADR-0041 is Accepted, and spec 0.7.0 §7.9 states the checks ([#1221](https://github.com/agent-receipts/obsigna/pull/1221)). 0.7.0 is released, and the three SDKs implement it ([#1231](https://github.com/agent-receipts/obsigna/pull/1231), 28 November):
   - validity at the action's time, with a clock-skew bound;
   - scope containment;
   - the outcomes `GRANT_NOT_VALID_AT_ACTION_TIME`, `GRANT_VALIDITY_UNRESOLVED` and `GRANT_SCOPE_EXCEEDED`.

**Before:** a grounded-tier receipt showed that a real grant existed for the named principal. **After:** it shows that the action fell inside that grant's scopes and validity window, or says why that can't be established.

**What this does and doesn't show:**
- The change is in Agent Receipts' released specification (0.7.0) and its Go, TypeScript and Python SDKs (#1231).
- AMEP contributed the time semantics. The scope check, the resolver contract and the carrier decision are the maintainer's own.
- **The maintainer's own corpus:** 83 cases generated from their resolver contract (`cross-sdk-tests/grounded_tier_vectors.json`, at `617c22c`). AMEP's reading is in [`interop/agent-receipts/grounded-tier/`](interop/agent-receipts/grounded-tier/): 63 of 83 give the same class of answer, and 6 are outside AMEP's model. It found one AMEP bug and two AMEP gaps, all fixed:
  - **#64:** times that name no real instant;
  - **#68:** a violation now outranks a missing revocation status;
  - **#67:** clock skew at the validity window. It was posted for the maintainers' review on the terms of #1204 (agent-receipts/obsigna#1207). **The maintainer reviewed it on 29 November:** most of the reading was right, and two mapping errors (the expiry instant, and a revocation status that isn't established) were corrected, taking agreement from 57 to 63. Their review covers whether the profile reads Agent Receipts correctly, not AMEP itself.

## 8. Performance and sizes (AMEP's own measurement, not independent)

**28 December 2026**, `main` at `b8a4c7b` (suite v0.3.54), on one machine: Apple M4 Max (14 cores, 36 GB), macOS (Darwin 24.6.0, arm64), Python 3.11.8 with `cryptography` 48.0.0, Node.js v26.13.1. Reproduce with `python3 -I tools/bench/bench.py --out results.json` (about 10 minutes; `--quick` for a smoke test). The harness and the workloads are in [`tools/bench/`](tools/bench/); the summary of this run is [`tools/bench/results/2026-12-28-b8a4c7b.json`](tools/bench/results/2026-12-28-b8a4c7b.json).

What is timed is one call of `evaluate_text` (Python core) or `evaluateText` (JavaScript core, with the npm package's node:crypto signature check) on a packet's exact text: strict parsing, every signature check and every rule of Section 10. Each workload runs in a fresh process, after one untimed warm-up pass. Memory is the process's peak resident set, interpreter and workload file included. Every outcome is checked, against the vector's expectation for the suite and `preserved` for the synthetic packets, so a run that timed the wrong thing would fail.

| Workload | Packets (samples) | Python p50 / p95 | JavaScript p50 / p95 | Peak RSS, Python / JS |
|---|---|---|---|---|
| (a) Suite, single packets: core, approval-path, delegation-continuity | 1,074 (×5) | 3.35 / 6.22 ms | 1.47 / 2.86 ms | 49 / 146 MB |
| (a) Suite, the 24 sequences replayed with state | 48 (×5) | 2.92 / 4.85 ms | 1.50 / 2.45 ms | 26 / 78 MB |
| (b) One packet, 10 calls and 10 receipts | 1 (×30) | 23.8 / 24.2 ms | 11.8 / 12.6 ms | 26 / 74 MB |
| (b) 100 calls | 1 (×10) | 247 / 254 ms | 118 / 136 ms | 28 / 98 MB |
| (b) 1,000 calls | 1 (×3) | 3.37 / 3.40 s | 1.48 / 1.80 s | 39 / 151 MB |
| (b) 4,096 calls, the most one packet may hold (12.1) | 1 (×1) | 28.7 s | 52.0 s | 62 / 147 MB |
| (b) 10,000 calls: malformed, over the 4,096-element bound, so every result `unresolved` (I7) | 1 (×3) | 4.09 / 4.10 s | 1.48 / 1.59 s | 106 / 217 MB |
| (b) Delegation chain, 1 hop | 1 (×30) | 3.17 / 3.33 ms | 1.76 / 2.30 ms | 25 / 63 MB |
| (b) 4 hops | 1 (×30) | 4.71 / 7.80 ms | 2.56 / 3.81 ms | 25 / 65 MB |
| (b) 8 hops | 1 (×30) | 6.95 / 7.45 ms | 3.49 / 4.61 ms | 25 / 69 MB |
| (b) 16 hops | 1 (×30) | 11.2 / 11.6 ms | 5.82 / 6.76 ms | 25 / 76 MB |
| (b) 32 hops | 1 (×30) | 19.5 / 20.5 ms | 9.60 / 10.8 ms | 26 / 80 MB |
| (c) 10 packets in sequence, one call each, carried state | 10 (×3) | 2.69 / 2.83 ms | 1.39 / 1.67 ms | 25 / 64 MB |
| (c) 100 packets | 100 (×3) | 2.72 / 2.93 ms | 1.20 / 1.66 ms | 27 / 81 MB |
| (c) 1,000 packets | 1,000 (×3) | 3.56 / 4.44 ms | 1.46 / 2.14 ms | 42 / 167 MB |

One pass over the whole single-packet suite takes 3.7 s in Python and 1.6 s in JavaScript. Sizes, for [docs/retention.md](docs/retention.md): about 1.04 KB of packet per call with one receipt, a verdict record of about 0.55 KB plus 75 B per result, carried state of about 115 B per operation done.

**Scaling found** (the harness flags an exponent above 1.25 between sizes, or a sequence whose last tenth is 1.5 times slower than its first):
- **Calls in one packet: super-linear in both verifiers.** Time per call is flat from 10 to 100 calls (exponent 1.0), then grows: 1.14 (Python) and 1.10 (JavaScript) from 100 to 1,000, and **1.52 (Python) and 2.52 (JavaScript) from 1,000 to 4,096**. The cause is the canonical order of Section 10.2.1 (v0.3.28): both cores compare every pair of calls (`ordered_pair` / `orderedPair`, n² comparisons, 4 million at 2,000 calls), then close the order transitively. Python closes it on integer bitsets, and JavaScript on an n × n byte matrix with three nested loops, which is n³ when the calls are totally ordered, as here. Per-call scans of the receipts (`bound_receipts` and the like) add another n² term. Not fixed here: the order is part of what every verdict rests on, and a faster closure belongs in its own change with the differential checks. At the bound, a 4,096-call packet takes 29 s and 52 s.
- **Carried state: the per-packet cost grows with the state.** With one operation per packet (Section 5.8.1), the last tenth of a 1,000-packet sequence takes 1.6 times as long as the first, in both verifiers, though every packet is the same size. The state reached 116 KB. The likely cause: both cores copy the whole state on entry to every packet (`evaluate`, so that it can be restored if evaluation fails, P4 and v0.3.40), which makes a stream's total cost quadratic in its length. Not fixed here.
- **Delegation depth: linear.** 1 to 32 hops, exponent at most 0.8 between sizes.
- **Oversized packets are rejected, slowly.** A 10,000-call packet is malformed (12.1), and both verifiers say so, but it takes them 4.1 s and 1.5 s, and the record lists one `unresolved` result per call (1.2 MB).

**What this doesn't show:** one machine and one run; no production traffic; synthetic packets that exercise one kind of call (a write with one receipt) and no revocations, approvals, logs or time evidence.

## What has not been checked yet

- **A second independent implementation.** Brennan Zambo's verifier is the only one so far that agrees on the whole of suite v0.3.12. The three passages he named (5.8.3, 5.12.3, Section 8) are not yet pinned by a vector.
- **The interop suites** have been run on an independent implementation only by the author, using Brennan Zambo's published code. Nobody outside has reported a run.
- **The 0.3.1 to 0.3.5 rule changes,** apart from tclancy's review of his own findings, and the capped approvals in 0.3.5, which Carlos Vendrell Felici wrote himself (#73). Agent Receipts' maintainer reviewed AMEP's reading of their corpus, which led to #67 and #68, but not the rules themselves. The 0.3.2 changes came from AMEP's own mapping of the OWASP Agentic Evidence scenarios (OWASP/Agentic-Evidence#22). That project's scenario author reviewed the expected outcomes and corrected one cell. Nobody outside has checked AMEP's mapping of the scenarios into packets, or the rule changes that came from it.
- **Production use:** nothing here shows AMEP in a production deployment.

To add a row, run the suites against your implementation (`amep-conformance verify`) and open an [implementation report](https://github.com/stafordtituss/amep/issues/new?template=implementation-report.yml).
