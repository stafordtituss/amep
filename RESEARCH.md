# Open research problems

AMEP is an open specification for evidence that AI agent actions stayed within delegated authority. These are problems we would like help with: each one is a self-contained project, suitable for a paper, a thesis chapter, or a substantial contribution. If you start on one, open an issue (or a Discussion) so others can find your work and nobody duplicates it.

**Credit.** Contributors are credited in the release notes and `NOTICE`. A contribution that substantially shapes a specification text or a paper is credited as co-authorship of that text, by agreement. Work you publish yourself is yours; please cite AMEP (`CITATION.cff`).

**Ground rules.** Every normative change needs at least one positive and one must-reject vector that distinguish the new behaviour from the old (spec Section 15.3). CI regenerates the suite, runs both verifiers, validates schemas and CDDL, and checks that the spec's vector index is current.

---

## 1. Revocation under failure and federation

*Raised on the W3C Agent Identity CG list.* Today a missing or stale revocation status yields `unresolved` (I7). Two cases are not yet separated: a revocation **query that failed** (authority unreachable, response unparseable) and a revocation **recorded in another federation** that the verifier's reachable source has not yet seen.

- **Done looks like:** a vector set that keeps the delegation chain fixed and varies only the revocation side; agreed expected outcomes; possibly a distinct reason code for "query failed" within `unresolved`.
- **Starting points:** `interop/w3c-agent-identity/delegation-continuity/` (`stale-status`, `root-revoked-before-action`), spec Sections 5.12 and 10.

## 2. A mechanized claim algebra

The order (⊑), meet (⊓) and satisfaction (⊨) in spec Section 7 are defined in prose and implemented twice. Nobody has proved their properties.

- **Prove:** ⊑ is a preorder; ⊓ is a greatest lower bound with respect to ⊑; adding a hop never widens effective claims (monotonicity); deny lists only grow along a chain; `x ⊨ C₁ ⊓ C₂` implies `x ⊨ C₁` and `x ⊨ C₂`.
- **Tools:** Lean 4, Coq/Rocq, Isabelle, or a model in Alloy/TLA+ as a first step.
- **Done looks like:** a mechanized model in `formal/`, with any discrepancy against the prose reported as an issue. Pattern subsumption (`*` suffixes) is the subtle part.

## 3. A third, independent verifier (Rust or Go)

Two verifiers exist (Python and JavaScript), both written by the specification's author. An implementation by someone else is the strongest test of the specification text: every disagreement is either a bug or an ambiguity.

- **Done looks like:** a verifier that passes `vectors/` and the delegation suite on outcome **and** deciding invariant, written from the specification text rather than by translating the existing code. It would make AMEP's Level 5 (cross-vendor interoperability) real.
- **Report:** every place the specification was unclear to you. That list is as valuable as the code.

## 4. Mutation analysis beyond the evaluator

`paper/eval/mutation.py` mutates the Python evaluator's checks, algebra rules, bounds and verdict logic.

**Current state (suite v0.3.34 with the mutant witnesses):** 207 of 219 mutants are killed and 12 survive, all listed as equivalent, so `--check` passes.
- **What the witnesses added:** on main before them, 193 of 219 were killed and 26 survived, 14 of them not known to be equivalent. `tools/mutant_witness.py` searched, for each survivor, for the smallest change to an existing vector on which the mutant and the unmutated core disagree, and 14 vectors were made from the witnesses, each with the result the specification gives ([`paper/eval/mutant-witnesses.json`](paper/eval/mutant-witnesses.json), expected results committed before the packets). Nine are form checks (an empty operation or declared purpose, audiences that are not an array, a status lookup, a status source and a grant's required source outside the vocabulary, a standing neither in force nor ended, an outcome-unknown statement that counts an effect, `dispatched` that is not a boolean, an empty `requested`), one is the gate rule's post-execution decision (I11), and two are boundaries: a standing status dated exactly at the key set's `since`, and a revocation whose freshness bound equals its stated time. The fourteenth was listed as equivalent and is not: an approval withdrawal's inclusion proof that is present but doesn't verify reads on without the check.
- **Known equivalent:** 12. The twelve listed before, less the inclusion check above, plus the `before` comparison of the deferred default-bound hold (spec 5.12.2), which only chooses the words "before" or "after" in its reason.
- **What v0.3.32 added:** 9 mutants of the signed rewrite chain (spec 5.14.1), all killed: the forwarding record's signature, form and binding, two records at one hop, a rewrite without standing, an unaccounted change at a link, a missing record, a refused call, and a hop's own receipt (I10). The narrowing comparison against a declared value sits in a helper (`within_value`), and the re-blame of departures to the rewriting hops changes only the blamed party, which the new vectors pin in `expect.blame`.
- **What v0.3.31 added:** 4 mutants of the requested-value rule (spec 5.8.5), all killed. One, deleting the check that blames the agent for a request that was itself out of scope, changes only the blamed party, so it is killed because the new vectors pin `expect.blame` and `mutation.py` now compares it where a vector pins it. v0.3.30 added 8 mutants of the re-parenting rule: seven killed, including two boundary comparisons killed by vectors added for them, and the equivalent one above.
- **The 12 that `--check` reported at v0.3.32** (two status-source checks of v0.3.33 joined them later): eight are well-formedness checks (an operation name, a declared purpose, audiences, a status's `lookup` value, a status of the root grantor's standing, a call statement's outcome-unknown count and its `dispatched` member, a receipt's `requested` member) and one is the I11 check that a gate decision allowed this exact call. Three are boundary comparisons: a standing status's `as_of` against `since`, the backdating test on a revocation's time, and the end of a propagation window under the default clock bound.
- **Done:** each is now killed by a witness vector, except the default-bound wording, which is equivalent.

**At suite v0.3.30 (main at `3ab8736`):** 180 of 204 mutants were killed and 24 survived, the same 24 as now.

**At suite v0.3.29 (9 December 2026, main at `8d75a74`):** 173 of 196 mutants were killed and 23 survived. 11 were listed as equivalent, and the 12 that `--check` reported are the same 12 as now.

**Earlier (30 November 2026, main at `9c4f4a3`):** 123 of 134 mutants were killed and 11 survived.
- **How it was found:** Mikhail Sergeev reported (#82) that `--check` crashed with an `AttributeError`. A wrapped `Result(...)` line in the evaluator put its invariant on the next line. With that fixed, the check runs again.
- **What it showed:** the suite no longer killed every non-equivalent mutant, as this section had said until then.
- **The survivors then:** eight were well-formedness checks added in the 0.3 rules (operation names, declared purpose, audiences, approval values and maxima, recorded values for limits). Two were rejection rules of the claim algebra (delegating from a depth-0 parent; an action outside the claims). One was the `>=` in the high-impact threshold.

Not covered yet:

- canonicalization (RFC 8785) and signature handling;
- the JavaScript evaluator (`packages/js/src/core.mjs`);
- higher-order mutants (two faults at once).
- **Done looks like:** new operators, the surviving mutants they reveal, and vectors that kill them.

## 5. How much can real hosts observe?

AMEP's verdict quality depends on how many effects are observed independently (assurance L2 or L3). Nobody has measured it.

- **Question:** for real agent hosts (coding agents, MCP servers, SaaS integrations), what fraction of tool effects can be observed by a party other than the actor, and how often would a real deployment evaluate to `unresolved`?
- **Done looks like:** an empirical study, even on a handful of hosts or MCP servers, with the instrumentation published.

## 6. Benchmarks that emit evidence

Agent-security benchmarks (for example AgentDojo) measure whether attacks succeed. AMEP can report, per run, whether the executed effects stayed within the user's authority, and which invariant broke.

- **Done looks like:** an adapter that turns benchmark runs into AMEP packets, and a labelled dataset of packets from attacked and defended runs, so that defences can be compared on one portable verdict.

## 7. Token-profile vectors (spec Appendix E.4)

The Biscuit, Macaroon and UCAN profiles map token facts onto claims but have no vectors, because they need a profile-aware verifier built on the reference token libraries.

## 8. Revocation quiescence (Appendix E.2)

In distributed deployments a revocation may still be propagating when an action happens. What window Δ should I6 tolerate, how is it signalled, and how do vectors express it?

## 9. Signed verifier state (Appendix E.3)

Resolved in suites v0.3.26 and v0.3.27. Signed carried state (spec 10.7.1) chains state records signed by the host, recomputes each transition, and makes a fork or rollback the signer's own contradiction. Witnessed carried state (spec 10.7.2) keeps the records in a witnessed log at the index equal to their height, so verifiers that never share a head can't each be shown a different branch. Still open: RFC 9162 consistency proofs between checkpoint sizes (Appendix E.7). See `docs/research/effect-closure-and-state-chain.md`.

## 10. Workflow-level outcomes (Appendix E.1)

Evaluation is per invocation. Some violations only appear across many invocations (composition, disclosure). Reserved for v0.3; design proposals welcome.

## 11. Lineage completeness (Appendix E.5)

A verifier can check the data lineage it is given but cannot detect lineage a host failed to record. Can a host prove completeness, for example with a transparency log or attested runtime? Suite v0.3.28 closes part of it for integrity: an independent observer's record of untrusted content delivered into a session is reconciled against the host's lineage and influence list (spec 5.9.4). Still open: the same for confidentiality, and integrity across sessions through memory (Appendix E.10). See `docs/research/class-order-approvals-integrity.md`.
