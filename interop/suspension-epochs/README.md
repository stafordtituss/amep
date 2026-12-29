# Suspension and epochs: expected results first

From nmatt1's OSSF January corpus (paymnts-trail-head-conformance), row `jan27-unseen-suspension`. Two signed statuses, at 09:00 and 09:45, both say the grant is not revoked. Between them the grant was suspended and reinstated, and its epoch changed. AMEP reads the action `preserved`, because a status can only say revoked or not: a suspension, and an approval given before it, leave no trace in what AMEP reads.

`expected.json` gives twelve synthetic cases of the same shape, on the suite's own keys, with what both reference packages return today (suite v0.3.50) and what the proposed rule (in `_proposal`) gives. The rule is additive: a status without `state`, `epoch` or `since`, and an approval without `epoch`, are read as before, so no existing vector moves.
