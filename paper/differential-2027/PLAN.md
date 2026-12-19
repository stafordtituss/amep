# Paper plan: a differential evaluation of agent-authority evidence protocols

Status: plan only, written 19 December 2026. Nothing has been submitted, and nothing here should be until Staford says so.

**Inputs.**
- `docs/evidence/cross-protocol-report-2026-12.md`, branch `report-cross-protocol-2026-12` (`c661ee7`). Every number in this plan comes from that report unless it names another source.
- `paper/agent27/amep-agent27.tex` (AGENT'27, IEEEtran) and `paper/eprint/amep-eprint.tex`.
- `EVALUATION.md` at `main` `3ad0bc8`.
- `interop/cosai-hap-v2/README.md`, branch `interop-cosai-hap-v2` (`f9204e6`): AMEP's expected readings for the CoSAI HAP v2 cases.

**Baseline the paper would pin:** AMEP `main` at `3ad0bc8`, suite v0.3.41 (883 core vectors), packages 0.3.9. See "What's missing" for why the final paper should re-pin at one later commit.

## 1. Venues

Checked on each venue's own page on 19 December 2026.

| Venue | Deadline | Decision | Format | Review | Archival | Verified at |
|---|---|---|---|---|---|---|
| **USENIX SAIS '27** (Santa Clara, 7 to 8 June 2027) | **4 Feb 2027, 23:59 AoE** | 16 Mar 2027 | main body at most 13 pp, at most 30 pp with references and appendices; USENIX two-column template | anonymized | yes, SAIS '27 proceedings | https://www.usenix.org/conference/sais27/call-for-papers |
| **Verifiable Agent Safety, ICLR 2027 workshop** | abstract 25 Jan, paper **1 Feb 2027**, 23:59 AoE. The page marks all dates **tentative** and the portal "to be announced" | 26 Feb 2027 | regular 5 to 9 pp, short 2 to 4 pp, references and appendices excluded | double-blind, OpenReview | **no**, non-archival | https://verifiableagentsafety.github.io/cfp.html |
| **AiOfAi 2027, at The ACM Web Conference 2027** (Dublin, 9 May 2027) | **4 Jan 2027** (no time zone stated) | 1 Feb 2027 | full 7 pp, short or demo 4 pp, position 2 to 3 pp, references included; ACM Companion template | single-blind | not stated for 2027 (2026 papers are in the ACM DL) | https://sites.google.com/view/aiofai2027/call-for-papers |

Checked and **not** usable yet:
- AGORA (Web Conference 2027): https://agora.univ-tours.fr/ timed out twice. Re-check before relying on the 4 January date in `publishing-and-peer-review.md`.
- ACM SACMAT 2027: https://www.sacmat.org/ returned an empty page. A third-party aggregator lists 30 Oct 2026, which would have passed. Access control is a strong fit, so it's worth one manual look.
- IEEE S&P 2027 workshops: https://sp2027.ieee-security.org/cfworkshops.html lists only the proposal call. No accepted workshop CfPs yet.
- IEEE EuroS&P 2027: https://eurosp2027.ieee-security.org/ lists no workshops yet.
- ACM CCS 2027: no 2027 cycle dates published.

**Recommendation.**
1. **SAIS '27 for the full paper.** It's the only verified archival venue in the window, and an archival, peer-reviewed systems-security paper is what the O-1A advice asked for.
2. **A short version (4 pp) at Verifiable Agent Safety**, if its final CfP keeps the non-archival wording and allows work under review elsewhere. Check the final text when the portal opens.
3. AiOfAi on 4 January is too close for the full corpus re-run. Only consider it for a 2 to 3 page position paper on the method, and only if its archival status is confirmed and it doesn't block SAIS.

**Conflict to decide first.** `sais27-paper-plan.md` already earmarks SAIS '27 for the evidence-removal paper ("What can you still prove?"). Both can't go to the same deadline as two half-finished papers. My suggestion is that this paper takes SAIS, because its evidence comes from other parties, not only from AMEP's author. The evidence-removal study would then move to a later venue or become one section here (see 3.4). This is Staford's call.

## 2. The paper

**Working title.** *Same Case, Different Verdicts: A Differential Evaluation of Evidence Protocols for AI Agent Authority*

**Question.** When several independently designed protocols judge the same recorded agent action, where do they agree, where do they disagree, and why? What can each one establish: that the action stayed within delegated authority (preserved), that it departed from it (violated), or neither (unresolved)?

**Core contribution.** A shared, version-pinned corpus of cases run across eight protocols, AMEP, ACR, AER-1, Ambit, ADAE, APS, Agent Receipts and CoSAI HAP, with every disagreement classified by cause. AMEP is one subject of the study and the hub that the cases are mapped through. It isn't the contribution.

**Contributions (draft).**
1. **A method for differential evaluation of authority evidence**: expected results committed or hashed before each run, every row pinned to a commit on both sides, and a fixed disagreement vocabulary (agree, differ, differ by design, not expressible).
2. **The corpus and its results**: the cases, pins and per-row outcomes across the eight protocols, released as an artifact.
3. **A taxonomy of disagreement causes**, from the differ and differ-by-design rows (for example clock ordering across operators, unverifiable withdrawals, the question each protocol answers, missing members such as a running approval ceiling).
4. **What differential cases found**: concrete gaps and bugs in AMEP found by other parties' cases, and one change in another protocol (Agent Receipts grounded tier, ADR-0041), with each fix and the suite version that pins it.

### 2.1 Outline, for SAIS (13 pp main body)

| § | Section | Pages | Content |
|---|---|---|---|
| 1 | Introduction | 1.5 | Many protocols now claim to show an agent acted within authority. Nobody has run them on the same cases. Contributions |
| 2 | Background and protocols under study | 1.5 | One paragraph per protocol: what it records, what question it answers, its verdict vocabulary. AMEP gets the same length as the others and cites AGENT'27 for detail |
| 3 | Method | 2 | Case sources; mapping into each protocol; expected-first discipline; pins; independence levels (independent implementation, own engine, author mapping, reproduction); disagreement vocabulary; adjudication rule |
| 4 | Corpus | 1 | Table 1. Where cases came from and who wrote each side |
| 5 | RQ1: agreement and disagreement | 2 | Tables 2 and 4 |
| 6 | RQ2: what each protocol can establish | 1.5 | Table 3, the three-valued coverage matrix |
| 7 | RQ3: what the differential cases found | 1.5 | Table 5. HAP-005 as the worked example |
| 8 | RQ4: how independent is the evidence | 1 | Table 6. The author-mapping asymmetry, stated plainly |
| 9 | Threats to validity | 0.5 | See section 4 of this plan |
| 10 | Related work, conclusion | 0.5 | Differential testing (compilers, TLS, X.509 certificate validation), conformance suites, receipt and delegation formats |

The 4-page workshop version keeps sections 1, 3, 5 and 7, with Tables 2 and 5 only.

## 3. Research questions and evaluation tables

### RQ1. On shared cases, where do the protocols agree and disagree, and is each disagreement a bug, a gap or a difference by design?

**Table 2: agreement by protocol pair.** Today every row pairs one protocol with AMEP, so the table is a star with AMEP at the centre, not a full matrix (see section 4).

| Protocol | Who ran the other side | Cases | A | D | BD | Not expressible / out of scope | Source |
|---|---|---|---|---|---|---|---|
| ACR | John Romo Sanchez (FractalAI) | 24 combined rows; 12 x402 | 24 expected outcomes; 12/12 reproduced | | | | draft-romo-scitt-agentic-commerce-receipts-01, App. B. **As reported by its author; packets unpublished** |
| AER-1 | Brennan Zambo | 2 | 2 | 0 | 0 | | `interop/aer1-fixtures/OUR-RUN.md`, two-sided blind |
| Ambit | Jason Wang (Omnind US) | 6 comparable (7th out of scope) | 6 | 0 | 0 | 1 | ambit-protocol/ambit `3ea5f3d` |
| ADAE, delegation continuity | Daniel Carredano, ADAE adapter | 32 | 26 | 0 | 0 | 6 | ws4#410. His own engine; he calls it an author's run |
| ADAE, full corpus | AMEP author mapping, expected first | 155 | 44 | 13 (AMEP's rule decides 10, ADAE's 3) | | 98 with no AMEP input | `4a84d24` |
| APS, commit records | Tymofii Pidlisnyi | 5 | 5 | | | | ws4#410. Not reproducible: the reader is unpublished |
| APS, chains | AMEP author mapping | 18 outcomes | 18 | | | location: 12 A, 4 not reported (AMEP gap) | `d9ede57` |
| APS, key rotation | AMEP author mapping | 5 | 2 | | | 3 not covered (amep#149) | `a282797` |
| Agent Receipts, grounded tier | AMEP author mapping, reviewed by the maintainer | 83 | 63 | 20, none a bug (obsigna#1243) | | 6 outside AMEP's model (within the 20) | `9a7467f` |
| CoSAI HAP v2 | AMEP expected readings | 9 cases, 14 steps | to run | to run | to run | 1 gap (HAP-005) | `f9204e6`. **Comparison run not done yet** |
| CoSAI WS4 #401 approval | AMEP author mapping | 8 (+ v4 variant) | 8 | v4 variant differed, resolved in v5 | | | `dfc7242` |

Context rows, not in the eight-protocol core but worth one line each: Faruk Musa's UC-10 mapping (17 cases: 14 A, 3 BD), Matthew Fuchs's Lean model (118/118 verdicts, 41 BD; cite only, see section 5), GRASP (Laurie Scheepers, d1 and d2 pass), DigiTrust (12/12 A).

**Table 4: disagreement causes.** One row per D or BD case, columns: case, protocols, each side's answer, cause, resolved how. Expected causes, from the HAP readings and UC-10:
- **cross-operator clock ordering** (HAP-007 step 0, HAP-008 steps 1 and 2): the same answer on one clock, AMEP `unresolved` (I8, `ordering`) across two operators with no declared skew;
- **unverifiable withdrawal** (HAP-007 step 1): HAP ignores a forged withdrawal, AMEP returns `unresolved`;
- **unsigned revocation view** (HAP-006): AMEP asks for the signed record, then agrees (`violated`, I6);
- **different question** (the 41 Lean BD runs, UC-10 c01, c14, c15);
- **missing member** (HAP-005's `max_total_units`).

### RQ2. For each protocol, which of preserved, violated and unresolved can it establish, and on what evidence?

**Table 3: three-valued coverage.** Rows are the eight protocols. Columns are the claims a relying party needs (scope, quantity limits, approval binding, approval ceiling, revocation at action time, delegation continuity, independent effect observation, clock ordering). Each cell is one of: establishes all three verdicts; establishes pass or fail only (no "unresolved"); can't express. This is filled from each protocol's own specification and checked against the cases in Table 2, so every cell cites a case or a spec section. The point the paper should make with it: several protocols return two values, so missing evidence has to land on pass or on fail, and the cases show which way each one falls.

### RQ3. What did other parties' cases find in AMEP, and did the method change any other protocol?

**Table 5: findings and fixes.**

| Found by | Finding | Kind | Fixed in |
|---|---|---|---|
| CoSAI HAP v2, HAP-005 | five approvals of 200000 each pass I8 and Section 7.6 lets each take its effect over the limit: total 1000000 against a ceiling of 370000, all `preserved`. AMEP has no running approval ceiling | gap | **suite v0.3.42, pending.** No branch on origin carries it as of 19 Dec; see section 4 |
| CoSAI HAP v2 | two further gaps, per the report (`interop/approval-gaps-from-hap`) | gap | that folder isn't on any pushed branch yet |
| APS chains | location not reported in 4 of 16 | gap | open |
| APS key rotation | 3 cases not covered | gap | amep#149 |
| Agent Receipts corpus | times that name no real instant; violation vs missing revocation status; clock skew at the validity window | 1 bug, 2 gaps | #64, #68, #67 |
| Brennan Zambo (spec-only verifier) | 4 disagreement vectors | spec ambiguity | suite v0.3.14 |
| moxclaw (own RFC 8785 canonicalizer) | 12 of 21 wrong canonicalizer rules broke no signature | missing vector | suite v0.3.13 |
| Carlos Vendrell Felici | 5 quantity-limit errors | bugs | 0.3.0 |
| UC-10 (Faruk Musa, Xinghua Zhao) | release direction folded into another cause | missing cause | c07c, amep#223, `8bdc621` |
| AMEP's reading, other direction | Agent Receipts grounded tier didn't check grant scope or validity time | change in another protocol | obsigna ADR-0041, spec 0.7.0 §7.9 |

HAP-005 is the worked example in section 7: the case, the readings committed before the run, why it isn't a difference by design, the fix and the vector that pins it.

### RQ4. How much of this evidence is independent of the AMEP author?

**Table 6: independence and reproducibility,** per row of Table 2: expected first (yes/no), who wrote the other side, written without AMEP's code (yes/no), reproducible from public artifacts (yes/no). From the report as it stands: of the eleven core rows above, five have another party running the other side, and six are AMEP-author mappings. The paper has to say that in the abstract, not bury it.

### 3.4 Optional, if SAIS gets this paper

One evidence-removal experiment from `sais27-paper-plan.md`, cut down: take the shared cases, remove one evidence element at a time (approval binding, revocation at action time, one delegation hop), and report how each protocol's verdict moves. That turns RQ2's coverage matrix from a reading of specifications into a measurement.

## 4. What's missing for a credible submission

In rough order of how much a reviewer would care.

1. **No independent full run of the current suite.** Brennan Zambo's last full run was 350/350 at suite v0.3.12. The suite is now v0.3.41 with 883 core vectors. Ask him (or another implementer) for a run at the paper's pin. Without it, the paper can't claim the AMEP side is independently checked at the version it evaluates.
2. **No production dataset.** Every case is synthetic or fixture-derived. Either find one deployment willing to share a redacted trace set (AlgoVoi, GRASP and DigiTrust are the closest) or say plainly that this evaluates protocols on designed cases, and frame the corpus as a conformance corpus, not field data.
3. **The comparison is a star, not a matrix.** Every row pairs one protocol with AMEP. A differential paper needs at least one subset of cases run natively through three or more protocols. UC-10 (AMEP, Faruk Musa, Xinghua Zhao) and the ADAE delegation-continuity vectors are the best starting points. Even 15 to 20 cases through four protocols would change what the paper can claim.
4. **Six of eleven core rows are AMEP-author mappings.** Ask each counterpart to confirm their side of the mapping, as the Agent Receipts maintainer did (obsigna#1243) and the OWASP scenario author did. Each confirmation moves a row from "author mapping" to "reviewed".
5. **The HAP v2 comparison hasn't been run.** Only the expected readings exist (`f9204e6`). The HAP rule's own results must be compared row by row in a separate commit.
6. **The HAP-005 fix isn't published.** The report calls v0.3.42 pending, and no branch on origin has it as of 19 Dec. The paper can only say "fixed in v0.3.42" once that release and its vectors exist. Same for `interop/approval-gaps-from-hap`.
7. **ACR's 24 rows aren't reproducible** until John Romo Sanchez publishes the packets. Until then, keep them in a separate "as reported" column. Same for the APS commit-record reader.
8. **Pins are spread across AMEP versions** (from 0.3.0 to `8bdc621`). Re-run every author-side mapping at one AMEP pin before submission, and keep the original pins in an appendix.
9. **An adjudication rule.** When two protocols differ, who decides which is right? Write the rule down before the re-run (for example, the case author's stated intent, then the specification text), and have one outside reader label a sample blind.
10. **Anonymization.** SAIS is anonymized, and AMEP is a public single-author repository. Refer to AMEP in the third person, anonymize the artifact link, and check SAIS's policy on public preprints of related work (AGENT'27 is on TechRxiv).
11. **Consent and credit.** The paper names about a dozen outside parties. Ask each whether they want to be named, acknowledged, or offered co-authorship (Brennan Zambo, Daniel Carredano, Jason Wang and John Romo Sanchez did the most). Co-authors would also strengthen the independence claim.
12. **The venue's AI-use policy.** Check SAIS's and the ICLR workshop's disclosure rules. As with WISTP, a venue's required declaration overrides the repository's no-attribution rule for that submission.

## 5. How this differs from the other papers

| Paper | Its contribution | What this paper does instead |
|---|---|---|
| **AGENT'27** (`paper/agent27`) | AMEP itself: the evidence model, claim algebra and three-valued evaluation; two verifiers by the same author agreeing on 111 vectors and a 20-vector delegation suite; mutation analysis (53 of 70 faults, then 69 of 70); sub-millisecond cost; an MCP prototype | Eight protocols, not one. No protocol description beyond one paragraph, no mutation analysis, no performance numbers, no MCP prototype: all of those are cited to AGENT'27. The data here is other parties' runs and cross-protocol cases, none of which is in AGENT'27 |
| **ePrint** (`paper/eprint`) | Binding approvals and receipts to executed effects; the limits of canonical-JSON binding | Not about binding or canonicalization. moxclaw's canonicalizer run appears only as one row in Table 5 |
| **WISTP SoK** (`wistp-2027-plan.md`, if submitted) | A question set, a systematization of formats from their specifications, a taxonomy of how verifiers overclaim | Empirical: verdicts on shared cases, not a reading of specifications. Cite the SoK's question set rather than re-deriving it, and don't reuse its overclaim taxonomy as a contribution |
| **Joint Lean paper with Matthew Fuchs** | The formal-model cross-check (118 runs) | Cite only the aggregate (118/118, 41 BD). Don't analyse the BD runs here |
| **SAIS evidence-removal plan** | Which conclusions survive when evidence is removed | Only if Staford folds it in (3.4). Otherwise no removal experiments here |

Rule from `publishing-and-peer-review.md`: each archival venue gets a different paper, and nothing goes to two archival venues at once.

## 6. Timeline to 4 February

| When | What |
|---|---|
| By 23 Dec | Staford decides: this paper or evidence removal for SAIS. Confirm the ICLR workshop's concurrent-submission wording |
| 23 Dec to 5 Jan | Ask Brennan Zambo for a full run at the pin. Ask counterparts to confirm their mappings and whether to be named or co-author. Land v0.3.42 (HAP-005) and run the HAP v2 comparison |
| 5 to 15 Jan | Freeze the AMEP pin. Re-run every author-side mapping at it. Build the N-way subset (UC-10 and ADAE delegation continuity through at least four protocols). Write the adjudication rule first |
| 15 to 25 Jan | Write sections 3 to 8 from the frozen results. Anonymized artifact |
| 25 Jan | ICLR workshop abstract, if going |
| 1 Feb | ICLR workshop short paper, if going |
| 4 Feb | SAIS submission, after Staford's OK |
