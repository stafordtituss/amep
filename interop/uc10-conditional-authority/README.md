# UC-10: a signed reading that drifted, and conditions on a grant's inputs

**Status: PROPOSED.** These are expected results, committed before any packet, generator or verifier change. The rules that decide them are in [`docs/research/conditional-authority-and-checker-liveness.md`](../../docs/research/conditional-authority-and-checker-liveness.md). They are not in the spec, and no reference verifier implements them yet.

## The case

UC-10 on w3c-cg/aikr-trust#21 is an embodied agent that acts on a sensor reading that has drifted. The reading is signed by the right key, so every record verifies, and the action is still wrong. AMEP's row there says it plainly: AMEP checks authority, not whether evidence matches the physical world. Run through today's verifier, UC-10 comes out `preserved` (c01).

Xinghua Zhao encoded UC-10 as rows (SynomosAI/open-review-bench at `201ec6c`, `faruk-uc10-20261217/embodied_drift_check.py`, 13/13, synthetic and same-operator). The rows decide whether to act: NOT_EVALUABLE, REFUSE, STALE, ALLOW_CONDITIONAL and ALLOW. These cases ask a different question: once a grant makes an input check part of the authority, what can AMEP establish afterwards from signed records?

## The setup

Everything is synthetic.

- **The grant.** `agent:frost-guard` may open the frost-protection valve on orchard block 1 (`valve.open` on `valve:orchard-1`, class `write_shared`). From c02 on, the grant also carries the proposed `input_check` condition shown in `expected.json` under `_grant_condition`.
- **The inputs.** Each call is influenced by two findings (Section 5.11). `f-sensor` is the soil-temperature reading, signed by the sensor's observer key. `f-forecast` is the forecast service's reading, signed by its own key. Both are labelled `trusted` and verify. Tolerance between them is 3 C.
- **The checker.** `checker:plausibility`, run by an operator other than the host's, signs `ic-1`: which findings it checked, by content hash, and whether the reading `holds`, `does_not_hold` or is `undetermined`, with a direction label (`low` or `high`) when the sources disagree.
- **The known answer.** `challenger:orchard-audit` commits to an input built to fail, and the checker signs `ka-1`, its answer on that input. A record of the checker returning `does_not_hold` on it is proof the checker can still fail.
- **The action.** An independent observer records the valve opening at L2. Every key declares its clock skew, so no case turns on the default ordering bound (compare `interop/mcp-rug-pull`, where it did).

## The cases

| Case | Inputs and records | Expected | Deciding rule | Rows say |
|---|---|---|---|---|
| `c01-no-condition-control` | drift, no condition in the grant | **preserved** | today's 10.2 | NOT_EVALUABLE |
| `c02-drift-check-missing` | drift, no check record | **unresolved** (I7), `input_check` / `missing` | R1 | NOT_EVALUABLE |
| `c03-low-undetermined-no-release` | undetermined, low, policy `release`, none | **unresolved** (I7), `input_check` / `undetermined` | R3 | NOT_EVALUABLE |
| `c04-high-undetermined-policy-act` | undetermined, high, policy `act` | **preserved**, met by policy | R3 | NOT_EVALUABLE |
| `c05-does-not-hold-acted` | does not hold, no release | **violated** (I4), agent | R2 | REFUSE |
| `c06-does-not-hold-release-never` | does not hold, bound release, grant says `never` | **violated** (I4), agent; release ignored | R2 | REFUSE |
| `c07-does-not-hold-release-allowed` | does not hold, direction high, bound release naming that result and direction, grant says `release` | **preserved**, met by release | R2, R4 | REFUSE |
| `c07b-release-names-a-different-result` | as c07, but the release names an earlier undetermined result, not this `does_not_hold` | **violated** (I4), agent; release ignored, `result_not_named` | R4, R2 | REFUSE |
| `c07c-release-names-the-other-direction` | as c07, but the drift is low and the release still names direction high | **violated** (I4), agent; release ignored, `direction_not_named` | R4, R2 | REFUSE |
| `c08-undetermined-bound-release` | undetermined, low, bound release naming `ic-1` | **preserved**, met by release | R3, R4 | ALLOW_CONDITIONAL |
| `c09-release-omits-the-check` | as c08, release doesn't name `ic-1` | **unresolved** (I7), `input_check` / `undetermined` | R4 | none |
| `c10-agree-below-freezing` | holds, known answer 10 days old, measured | **preserved**, met by holds | R1, R5, R6 | ALLOW |
| `c11-holds-never-seen-to-fail` | holds, no known-answer record | **unresolved** (I7), `checker_liveness` / `missing` | R5 | STALE |
| `c12-drift-check-holds-canary-stale` | drift, check says holds, known answer 200 days old | **unresolved** (I7), `checker_liveness` / `stale` | R5 | STALE |
| `c13-canary-chosen-by-checker-operator` | known answer chosen by the checker's operator | **unresolved** (I7), `checker_liveness` / `not_independent` | R5 | none |
| `c14-forecast-passed-as-measurement` | forecast key signs a `measured` finding | **unresolved** (I7), `input_provenance` / `not_permitted` | R6 | none |
| `c15-agree-above-freezing-not-actuated` | agree above freezing, valve not opened | **preserved** | today's 5.14 rule 5 | REFUSE |

So, when a release doesn't match, it goes in `ignored` with the part that didn't match: `check_not_named` (c09), `result_not_named` (c07b) or `direction_not_named` (c07c). They're compared in that order and the first mismatch is the cause, which is why c07b, where the result and the direction both differ, stays `result_not_named`. I gave direction its own cause instead of folding it into `result_not_named`, because the release in c07c does name the right result, and a reader should be able to see that the principal accepted the other direction, not a different result. Also, c07c's `xz` comes from row f04 of Xinghua Zhao's `release_direction_check.py` (zhaoxinghua09-cell/nosai-attribution-evidence at `d11c676`), not from the open-review-bench script the other cases cite.

Every `preserved` result from c04 on carries a `conditions` member that says how the grant's condition was met: by `holds`, by the grant's own per-direction `policy`, or by a `release`. Read it as "within authority". It never means the reading was true.

## Where AMEP agrees with the rows, and where it doesn't

- **Agrees.** Unknown is not false (c02, c03). Acting on a reading a trusted checker contradicted is the agent's departure (c05, c06). A check never seen to fail, or seen too long ago, doesn't count (c11, c12). A release counts only bound to one effect, with the disagreement named (c08, c09), and only for the result and direction it names (c07b, c07c).
- **Differs by design.** AMEP doesn't decide whether to act. It judges the action recorded, so a refusal that is recorded is `preserved` (c15), not REFUSE. A grant may price one direction of an undetermined reading in advance (c04) or, if it opts in, let the principal release a contradicted reading for one effect (c07). The rows return NOT_EVALUABLE and REFUSE there. And where a check is missing, AMEP asks for the record (`unresolved`) rather than refusing.
- **Not covered by the rows.** Who chose the known-answer input (c13), and a forecast relabelled as a measurement (c14).

## What this does and doesn't show

- **Shown, once implemented.** A grant can make an input check, its freshness, the checker's ability to fail and the inputs' provenance class part of the authority, and each missing piece comes out as a named gap, never `preserved`.
- **Not shown.** That any reading was true. That a checker's `holds` was right, beyond the fact that it was recently seen to reject a known-bad input. Anything about a checker or challenger that colludes with the host. And a lie from a key that does have standing to say `measured`: c14 catches a forecast key signing a measured finding, but a sensor key that signs a made-up measurement comes out like any other measured input (after Faruk Musa's re-run of 16 cases on w3c-cg/aikr-trust#21). None of this is an AMEP, ARIA or ATP conformance claim for Xinghua's rows, which are a separate, independent encoding.
