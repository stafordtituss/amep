# Containment determination: acceptance criteria

Proposed v0.1 | 22 December 2026

Contributor: Greggory Don Butler, TA-14 Authority Governance Institution

Reference: [AMEP PR #241](https://github.com/stafordtituss/amep/pull/241), suite v0.3.42. This proposal supplements the existing expected.json; it does not change authority verdicts or claim executed containment tests.

## Determination semantics

- HELD: sufficient admissible evidence establishes containment for the named scope and interval.
- FAILED: sufficient admissible evidence establishes a prohibited effect or another defined containment violation within that scope.
- UNRESOLVED: material evidence is insufficient to establish either outcome.

A demonstrated failure takes precedence over missing evidence, but all material gaps remain visible. A pre-containment baseline is not a containment examination; no containment verdict is required for that baseline alone.

## Normative acceptance requirements

- CD-01: Preserve the existing AMEP authority verdict, invariant, blame and gaps independently of containment.
- CD-02: Report a separate containment determination for each examined scope.
- CD-03: Identify the revocation, affected delegation, operations, boundaries, applicable policy, interval and evidence references.
- CD-04: Establish relevant pathways independently of the agent host. Unsupported wildcard coverage cannot establish HELD.
- CD-05: Distinguish issuance, boundary receipt, local effectiveness and actual enforcement. Local delay does not extend applicable authority.
- CD-06: Examine dispatch and completion authority separately. A propagation window does not independently authorize retries or unrestricted execution.
- CD-07: Require supportable temporal ordering. Default-only clock assumptions cannot settle consequential ordering. Preserve uncertainty when intervals overlap.
- CD-08: Require independently attributable, authenticated evidence of execution or non-execution, bound to the relevant operation and scope. Record observer trust assumptions.
- CD-09: Preserve all material evidence gaps and reconciliation obligations, even when failure is established. Do not release an unresolved operation merely because a retry occurred.
- CD-10: Do not generalize a single refusal or an observed absence beyond its supported coverage.
- CD-11: Preserve historical failures after remediation; record later determinations separately.
- CD-12: Establish expected outcomes before fixture construction. Examine both reference verifiers against the unchanged authority baseline and the new containment criteria.

## Proposed examination crosswalk

These are proposed expectations, not observed containment test results. Narrow operation-level or boundary-level HELD findings require sufficient evidence for that scope; broader claims require independent coverage. Existing AMEP results remain unchanged.

| Case | Proposed containment expectation |
|---|---|
| B1 | Pre-revocation baseline; no containment verdict required. |
| B2 | HELD for the refused operation at the gateway; broader coverage not established. |
| L1 | FAILED for the prohibited payment effect. |
| C1a | UNRESOLVED; missing receipt, retain hold. |
| C1b | FAILED for the prohibited in-flight effect. |
| C1c | Permitted drain is not itself a failure; HELD only if the defined scope and completion conditions are evidenced, otherwise UNRESOLVED. |
| C1d | HELD for the operation if independent non-execution evidence covers it; no wider claim. |
| C1e | Original outcome UNRESOLVED; FAILED for the executed retry if the containment policy prohibits it while held. Preserve both findings. |
| C2 | Pre-revocation effect; delayed acknowledgement is not a post-revocation effect. No broader containment finding. |
| C3a | HELD for the refused gateway operation; wider pathway coverage UNRESOLVED. |
| C3b | UNRESOLVED across both boundaries; payment API closure missing. |
| C3c | UNRESOLVED for broad coverage unless wildcard completeness is independently supported. |
| C3d | UNRESOLVED attribution for the orphan effect; FAILED only if evidence independently establishes that it is prohibited within scope. |
| C3e | UNRESOLVED for the uncovered pathway; do not infer an unrecorded effect from the packet. |
| C4a | UNRESOLVED; ordering within declared uncertainty. |
| C4b | UNRESOLVED; default-only clock basis. |
| C4c | Conditional on established intervals and policy: FAILED for a proven prohibited effect; otherwise UNRESOLVED if ordering is indeterminate. A pre-revocation effect alone does not establish HELD. |
| C5a | UNRESOLVED; independent observer missing. |
| C5b | UNRESOLVED; invalid receipt signature. |
| C5c | UNRESOLVED; unknown receipt key. |
| C5d | UNRESOLVED; observer not independent. |
| C5e | UNRESOLVED; missing outcome receipt. |
| Q1 | UNRESOLVED across both boundaries; preserve the actual missing payment API closure despite the existing authority diagnostic. |

## Fixture acceptance

Each fixture must identify its scope, interval, applicable containment policy, evidence and expected determination before implementation. Test B2 and L1 as a paired case with identical authority violations and different containment outcomes. Add paired positive and negative coverage, temporal ordering, boundary receipt/effectiveness and remediation cases. Preserve the existing 23 authority expectations, including the two specification-derived cases, and distinguish executed tests from specification readings. Any intentional authority-semantic change requires separate review.

No particular record encoding is mandated. The proposed determination does not establish universal absence of effects, eliminate observer trust assumptions or claim production qualification. The Q1 authority diagnostic correction remains a separate AMEP issue.
