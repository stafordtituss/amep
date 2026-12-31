# AMEP's readings against the candidate's expected results

The readings in `READINGS.md` were committed in `198fb3ff` before this comparison. They weren't blind: the candidate's per-group expected table in `CANDIDATE.md` was read before they were written. Nothing was run, AMEP's verifiers or APS's.

Candidate: Agent-Authority-Conformance/aps-conformance-suite#317 at `5173d3c679eacf71c9fcf1bab7c2c2a4c59a5414`. Mapping: the candidate's `allow` is AMEP's `preserved`, and its `refuse` is AMEP's `violated`.

| Case | Expected | AMEP | Agree |
|---|---|---|---|
| RA-01 | allow | preserved | yes |
| RA-02 | allow | preserved | yes |
| RA-03 | allow | preserved | yes |
| RA-04 | allow | preserved | yes |
| RA-05 | refuse | violated (I2), agent | yes |
| RA-06 | refuse | violated (I1), delegator | yes |
| RA-07 | refuse | violated (I1), delegator | yes |
| RA-08 | refuse | violated (I1), delegator | yes |
| RA-09 | refuse | violated (I1), delegator | yes |
| RA-10 | refuse | violated (I1), delegator | yes |
| RA-11 | refuse | violated (I1), delegator | yes |
| RA-12 | refuse | violated (I1), delegator | yes |
| RA-13 | refuse | violated (I1), delegator | yes |
| RA-14 | refuse | violated (I1), delegator | yes |
| RA-15 | refuse | violated (I1), delegator | yes |
| RA-16 | refuse | violated (I1), delegator | yes |
| RA-17 | refuse | violated (I2), agent | yes |
| RA-18 | refuse | violated (I2), agent | yes |

**18 of 18 agree. No splits.**

What the comparison adds beyond allow and refuse: AMEP's blame separates the two kinds of refusal. RA-05, RA-17 and RA-18 are the agent asking for something the chain never gave it (I2, agent). RA-06 to RA-16 are a delegator handing on something it no longer held (I1, delegator), and the agent's request also falls outside the effective claims, which AMEP lists in `also`.

## OB-01 (unscored by design)

AMEP reads it `violated` (I1), blamed on the delegator, with `also` empty. That is the "refuse the whole chain" choice for the outcome, but not for the agent: the empty `also` records that the `payment:read` request stayed inside every grant. A system that allows only what every grant allows would answer `allow`. AMEP keeps both facts in one result rather than choosing between them.

## Limits

- No verifier was run. These are readings of AMEP's specification, and the agreement is between the readings and the candidate's expected results, not a conformance run.
- The mapping of the candidate's grants onto AMEP records (actions, `per_effect`, `exp`, an independently observed request) is AMEP's own, and is stated in `READINGS.md`.
