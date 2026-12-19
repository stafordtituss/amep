# Worked Case 1 under the set-based reading

The case declares the **set-based reading** at the Transact profile (Stephen D. Smith's dispositions, public-adacg,
12 December 2026, point 2). Under it, authority holds if any grant in force covers the attempt. A finding against the
actor needs a completeness statement for the whole set of grants.

AMEP uses the **cited-grant reading**: it judges an attempt against the grant the attempt itself cites. The two readings
part only where the agent held a second covering grant and didn't cite it. That's the two-grant exercise in Section 7.

This folder runs both readings side by side, following Bae's condition for the exercise: one run under the set-based
reading with a complete statement, one with no statement, one under the cited-grant reading, plus a control where
neither grant covers.

```
python3 -I interop/adacg-worked-case-1/set-reading/set_reading.py           # write and compare
python3 -I interop/adacg-worked-case-1/set-reading/set_reading.py --check   # rebuild and compare byte for byte
```

**Pre-commitment.** `expected.json` was committed on its own (ae9fbfb), before any code was written. All 14 runs match.

## Results

| Run | Reading | Result | What it shows |
|---|---|---|---|
| TG-1 | set, complete statement | **preserved**, covered by g-2 | Bae's run 1: the uncited g-2 covers |
| TG-2 | set, no statement | **unresolved**, need `grant_set` | Bae's run 2: the result rests on the statement |
| TG-3 | cited (AMEP, both verifiers) | **violated**, I6 | Bae's run 3: the cited g-1 was revoked |
| TG-4 | set, statement omits g-2 | unresolved, `grant_set` | a "complete" statement the packet contradicts |
| TG-5 | set, statement as of 14:10 | unresolved, `grant_set` | a statement from before the attempt says nothing about it |
| TGc-1 | set, neither grant covers | violated | Bae's dependency: nothing to part on |
| TGc-2 | cited, neither grant covers | violated, I6 | the same packet under AMEP |
| A1 | set, statement enumerates none | **violated** | the row AMEP couldn't express now matches the case |
| A1 | set, no statement | unresolved, `grant_set` | |
| A2, B2 | set, statement enumerates g-1 | violated | single grant: the readings coincide |
| B2x | set, other unit | unresolved, `parameter_representation` | Stephen's point 5: exceedance not established |
| D1 | set, no statement | unresolved, `grant_set` | the case's "need: completeness" |
| P1 | set, statement enumerates g-1 | preserved | |

TG-1 against TG-3 is the reading difference. TG-1 against TG-2 is the statement.

## The completeness statement

It's a sidecar record in `statements/`, signed by the issuing party. As of a stated time, it lists by digest every grant
that party issued to this agent for this action, with each grant's revocation time if there is one.

**It isn't an AMEP record.** AMEP has nothing like it today (see `../expected-corrections.json`, A1). It's kept beside
the packet, so the AMEP packets are unchanged. Its signature is checked the AMEP way (spec 12.2, version 2), with the
issuer role required explicitly. A statement signed by another key, or edited after signing, is refused.

## Limits

- **The statement is an assumption, not evidence (Bae, 12 December).** Each set-based run that uses a statement says so
  in its `basis`. TG-1's Preserved therefore rests on a statement this folder supplied, not on anything a third party
  issued.
- **Who can issue a real one.** If the issuing authority signs the completeness statement, it controls both the set of
  grants and the claim about that set. It could reach Violated at will by leaving a covering grant out of its own set. A
  statement constrains nothing unless it comes from a party other than the issuer, or the set is kept in an append-only,
  single-head record where an omission is visible. This is the same test as for the citation column: the party that
  gains from the finding can't be the one whose word makes it. Any AMEP completeness record has to meet it.

- **Signed times only.** Revocation timing in the set-based run compares the statement's `revoked_at` with the
  attempt's own time, so the Variant C ordering rows aren't re-run here. With a statement listing only the cited grant,
  the two readings coincide on them by construction.
- **Two proposed need values.** `grant_set` and `parameter_representation` aren't in AMEP's need vocabulary. The second
  is the gap Bae flagged on the parameter row.
- **One author.** The evaluator here is the maintainer's. It isn't an independent implementation of the case's reading.
