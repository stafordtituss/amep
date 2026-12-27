# Putting things back after a revocation: expected results first

From Venkata Ramanaiah Chintha's use case for agents that change shared infrastructure (routers, firewalls, DNS), posted to the W3C public-agent-identity list. Revocation is terminal, so a change that was half applied when the change agent's grant was revoked can be left with no one clearly authorized to reverse it. In AMEP today the change agent's own rollback after the revocation reads `violated` (I6), even though putting things back is the safe outcome.

`expected.json` has nine synthetic cases and the proposed rule (`_proposal`): a grant may keep, after a revocation, authority to undo what it did before it, and nothing else, for a bounded window. Each case gives what both reference packages return today (suite v0.3.51) and what is expected. The member is additive and fails closed in older verifiers, so no existing vector moves.
