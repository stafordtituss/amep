# Impact log

What other projects changed because of AMEP's work, with links to each step. Each entry says what was true before, what AMEP contributed, what the other project changed, and why it mattered. It sticks to what the linked records show, and keeps each project's own limits on the claim.

Last updated: 1 January 2027.

## Changes in other projects

### Agent Receipts: grant validity and scope checks in the grounded tier

- **Before.** For high- and critical-risk receipts, Agent Receipts' grounded-principal tier resolved the grant a receipt cites and checked that its subject was the receipt's principal. It never checked that the action fell within the grant's scopes or its validity window. The maintainer's own words: "That proves *a* real grant exists for the named principal. It does not check that the action fell within that grant." ([agent-receipts/obsigna#1207](https://github.com/agent-receipts/obsigna/issues/1207))
- **AMEP's contribution.** An independent interop and coverage report, asking what a receipt establishes about authority ([#1204](https://github.com/agent-receipts/obsigna/issues/1204), 24 November 2026). AMEP's rules for judging authority at the time of an action (validity windows, revocation as of the action, and ordering under clock skew) are cited as prior art.
- **What changed.**
  - [#1207](https://github.com/agent-receipts/obsigna/issues/1207), opened the next day: "This came up while answering an external interop review (agent-receipts/obsigna#1204)."
  - [ADR-0041](https://github.com/agent-receipts/obsigna/blob/main/docs/adr/0041-grant-validity-and-scope-in-grounded-tier.md), accepted 27 November 2026. It cites AMEP as prior art and adopts its time semantics.
  - The spec's §7.9 ([#1221](https://github.com/agent-receipts/obsigna/pull/1221)).
  - Grant validity and scope checks in the SDKs ([#1231](https://github.com/agent-receipts/obsigna/pull/1231)), with an 83-case corpus.
  - A standing issue for outside runs of that corpus ([#1243](https://github.com/agent-receipts/obsigna/issues/1243)). AMEP's first run is there, pinned to a corpus commit.
- **Why it matters.** A verifier can now tell whether a high-impact action was inside the grant's scope and validity window at the time it happened, and "cannot tell" is an explicit result, not a pass.
- **Limits, in the project's own terms.** ADR-0041 adopts AMEP's time semantics, not its carrier (AMEP carries the grant inside the evidence; Agent Receipts resolves it), and says that citing AMEP records prior art, not endorsement.

### Provenza: an independently checkable Proof of Authority

- **Before v0.7.0.** Provenza's Proof of Authority files couldn't be fully checked by an outside verifier:
  - nothing in the signed key manifest said which site the passkeys belonged to;
  - the verifier's files had no schemas;
  - the key and passkey fingerprints and the seal hashes weren't defined exactly;
  - the sample files were signed with keys an outsider couldn't reproduce.
- **AMEP's contribution.** A review ([kironovlaziz-del/provenza#249](https://github.com/kironovlaziz-del/provenza/issues/249), from 24 November 2026), and a second verifier for Provenza's files (`pvp-verify.mjs`), which reaches the same verdicts on all 40 published cases.
- **What changed.**
  - [v0.6.0](https://github.com/kironovlaziz-del/provenza/releases/tag/v0.6.0) records the tool definition each call ran under, at call time and at approval time, and names its canonical forms.
  - [v0.7.0](https://github.com/kironovlaziz-del/provenza/releases/tag/v0.7.0) puts the passkeys' relying party in the signed key manifest. It also adds JSON Schemas for the verifier's files, exact definitions of the fingerprints and seal hashes, and samples signed with keys from published seeds. The release notes thank the review in #249.
- **In the maintainer's words** (quoted with permission, on #249): "The review in issue #249 led to the changes in Provenza v0.7.0 … An independent verifier passing all 40 cases is a check of the format I could not have done on my own."
- **Why it matters.** Anyone can now check a Provenza Proof of Authority offline, including every passkey signature against its relying party, without asking the Provenza server.

### HISTOR: the witnessed log binds the tool's annotations too

- **Before MTL/1.3.** HISTOR's witness-cosigned labels bound only the contract digest of an MCP tool set (name, description, schemas), not the extras digest that covers annotations such as `readOnlyHint`. A hint that switched while the definitions held was not in the witnessed log.
- **AMEP's contribution.** A question on the AAIF wg-security-privacy list (4 December 2026): which digest would an AMEP interpretation record need to bind, if a host skipped a confirmation because of `readOnlyHint`?
- **What changed.** HISTOR's profile revision MTL/1.3 ([PROFILE.md, Revision 1.3](https://github.com/alexar76/aicom/blob/main/awr/adoption/mcp-trust-label/PROFILE.md)) adds `toolSet.extras` to every observation and continuity label, `priorExtras` to continuity labels, and a continuity label when a hint moves while the definitions hold. In the maintainer's message to the list (5 December 2026): "Your question made the gap plain, so we closed it."
- **And back.** The case the maintainer then sent (an MCP tool whose `readOnlyHint` switched to true while it still writes) found a gap in AMEP, fixed in suite v0.3.19 ([#104](https://github.com/stafordtituss/amep/pull/104)).

### JFrog's Agentic Process Evidence: an AMEP integration in the repository

- **Before.** JFrog's [agentic-process-evidence](https://github.com/jfrog/agentic-process-evidence) (APE) records an AI agent's work on an artifact as in-toto process evidence, with its own gating checks (provider, tools, process owner, reviewer, intents). Its repository had no integration for a verdict on whether each call stayed within a delegated grant.
- **AMEP's contribution.** An integration folder, `integrations/amep/`, proposed in [jfrog/agentic-process-evidence#18](https://github.com/jfrog/agentic-process-evidence/pull/18): an AMEP verdict as a second in-toto statement on the same subject as the APE evidence (one verdict per session log), and a release gate that reads both, with three predicate examples and four gate examples. It was revised through review by JFrog's maintainers.
- **What changed.** Carmit Hershman merged it on 21 December 2026 ([2d13bcc](https://github.com/jfrog/agentic-process-evidence/commit/2d13bcc90892902ff66dc1e88ce2f0abf9a5739e)). JFrog's maintainers preferred to keep drift checks out of their repository, so AMEP pins JFrog's three published AMEP examples at that commit and re-runs them on every AMEP change ([#305](https://github.com/stafordtituss/amep/pull/305), merged at [cceeea4c](https://github.com/stafordtituss/amep/commit/cceeea4c1273134ad321d99ca1f5bf463d53b950)). If an AMEP change would alter a verdict JFrog has published, AMEP's CI fails first.
- **Why it matters.** A release gate reading APE evidence can also ask whether the agent's calls stayed within its grant, from a verdict anyone can re-check, without trusting the agent.
- **Limits.** The integration was written by AMEP's author and merged into JFrog's repository. It is documentation and examples in an open repository, not a JFrog product feature or an endorsement of AMEP.

## Independent work built on AMEP

| Who | What | Record |
|---|---|---|
| Brennan Zambo | An independent verifier, [zambo-amep-verify](https://github.com/zambodotdev/zambo-amep-verify), written from the specification and vectors alone. It agrees on all 228 single-packet core vectors | [#18](https://github.com/stafordtituss/amep/issues/18), [#19](https://github.com/stafordtituss/amep/issues/19) |
| DarkEdges (Nicholas Irving), an Australian identity and access consultancy | [amep-demo](https://github.com/DarkEdgesAU/amep-demo), "Was the agent still allowed to pay?": a CFO revokes an agent's payment authority at 10:05, and the browser signs each party's records and gives AMEP's verdict. It vendors `@stafordtituss/amep` 0.3.10 unchanged, and says it is an independent demonstration, not endorsed by AMEP | created 30 December 2026 |
| Konrad Gruszka (b7n0de) | A comparison of AMEP's 67 must-reject vectors picked as decided by a signature or key check with b7n0de's own selection of 12, fixed on 23 December 2026. In b7n0de's words: "Using the test vectors at commit f37b45c, version 4 of b7n0de's Python verifier matched 63 of these 67 vectors on all applicable Section 15.2 checks. proofbundle was used separately, only to verify the signatures." Published unchanged with permission | [b7n0de's report (PDF)](evidence/b7n0de-comparison-67-2026-12.pdf), SHA-256 `9716e88ace6c793fcb5d4f6a3baa743b259f750029f6b6fb0e9c8a08ca0ca407` |
| DarkEdges (Nicholas Irving) | [aauth-response-signer](https://github.com/DarkEdgesAU/aauth-response-signer), a response signer for an AI gateway (an Envoy proxy-wasm module). Its CI runs AMEP's shared AAuth response-signing cases: all 25 cases, 31 of 31 results as expected ([TEST-REPORT.md](https://github.com/DarkEdgesAU/aauth-response-signer/blob/main/TEST-REPORT.md)) | December 2026 |

## Outside runs of AMEP's suite

| Who | What | Record |
|---|---|---|
| Jon Odalen and team, Weaveframe | Ran both reference verifiers against the pinned suite (v0.3.16); both agreed on all 377 core vectors. Their words, quoted with permission | reported 4 December 2026 |
| Xinghua Zhao (SynomosAI) | "AMEP Node verifier at commit 003a799e6d66a0fc845a9a9e04b22fa6b8238787 agreed with expected outcomes on 1120/1120 vectors (double-run byte-identical, Linux x86_64, Node v24.22.1, 2026-12-31; negative control 1119/1120, exit 1; Python verifier not run), run by Xinghua Zhao (SynomosAI), receipt in the LGD Lab ledger. No adoption by either side is implied. That run was the pinned suite at that commit, not the signed SR packets and not #310." Their words, quoted with permission | [LGD Lab ledger receipt](https://zhaoxinghua09-lgd-lab-ledger.static.hf.space/#2026-12-31-staford-amep-true-run-1120), run 31 December 2026 |
| Xinghua Zhao (SynomosAI) | "Rerun (Xinghua Zhao, 2027-01-01): AMEP PR #310 at b3de20be, Node and Python verifiers each 1190/1190, double-run byte-identical; per-row preserved 294, violated 386, unresolved 510. Receipt: LGD Lab entry 2027-01-01-staford-pr310-true-run. Listing records the rerun only; it is not adoption." Their words, quoted with permission | [LGD Lab ledger receipt](https://zhaoxinghua09-lgd-lab-ledger.static.hf.space/#2027-01-01-staford-pr310-true-run), run 1 January 2027 |

These are runs of AMEP's own verifiers, not independent implementations.

## AMEP run against other projects' published test files

| Project | Result | Record |
|---|---|---|
| Agent Receipts, grounded-tier corpus | 63 of 83 cases give the same class of answer; every difference is explained | [obsigna#1243](https://github.com/agent-receipts/obsigna/issues/1243) |
| SAG-CTR (Business Cyber Guardian), a live Trust Withdrawal of 5 December 2026 | A joint SCITT test case with Dick Brooks and Steven Mih: 7 cases, where the deployment time decides the verdict, and the instant the registry's answer carries decides it too. Both reference verifiers agree on every case; published with Dick's consent | [interop/scitt/sag-ctr-trust-withdrawal](../interop/scitt/sag-ctr-trust-withdrawal/) |
| Provared, conformance kit | 152 cases compared, all matched; the rest skipped as outside AMEP's import. The first run found 11 cases AMEP's import accepted and the format refuses, now fixed | [#86](https://github.com/stafordtituss/amep/issues/86), [#99](https://github.com/stafordtituss/amep/pull/99) |

## How to add an entry

An entry belongs here only when another project's own record shows the change, and the change can be traced to AMEP's work. Quote the other project's words where they exist, and keep its limits on the claim. Outside reviews that changed AMEP itself are credited in [REVIEWS.md](../REVIEWS.md) and [CHANGELOG.md](../CHANGELOG.md).
