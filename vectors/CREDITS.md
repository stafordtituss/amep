# Where the vectors came from

Many vectors exist because someone outside the project found a case AMEP got wrong, or asked "what happens if…". This file names them, group by group, with the public record. Names match [`CONTRIBUTORS.md`](../CONTRIBUTORS.md). Being credited here doesn't imply endorsement of AMEP.

The generator, `verifier/python/amep_verifier.py`, carries the same credit in a comment above each group.

| Vectors | From | Record |
|---|---|---|
| Revocation between invocation and effect, exactly at the effect, and between two effects of one call (the three "Singletary case" vectors) | Cliff Singletary (Cerydora) | IETF audit list, 19 November 2026 |
| Quantities and limits: per call, per effect, per observer, the counting observer, integer on-chain amounts, independent totals per limit, order-independent limits, totals for the wrong window | Carlos Vendrell Felici (Zealynx Security) | [#10](https://github.com/stafordtituss/amep/issues/10) |
| Limits he wrote himself: a monthly figure that can't settle a daily limit, a second payment service against one total, identical payments in the same second, 25- to 40-digit on-chain amounts, approvals of an amount before fees, converted payments (12 vectors) | Carlos Vendrell Felici (Zealynx Security), as author | [#30](https://github.com/stafordtituss/amep/pull/30) |
| Call statements and binding to the exact invocation; a host's own `fail_mode` never settling "nothing executed" | Brennan Zambo | Review of the MCP extension proposal; [#15](https://github.com/stafordtituss/amep/issues/15) |
| Key status: revoked keys, and keys used outside their interval | Andrii (Radiolaria) | OpenID AIIM list, 24 November 2026; [#22](https://github.com/stafordtituss/amep/pull/22) |
| Operation identity: retries under fresh authorization, double execution, release of a hold | Andrii (Radiolaria); review by Brennan Zambo | [#24](https://github.com/stafordtituss/amep/pull/24) |
| Operation approvals | Takao Sato (VATE case 1) | openid/authzen#795 |
| Held approvals | Takao Sato (VATE case 2) | openid/authzen#795; Poke-nushi/Verifiable-Agent-Trust-Envelope#139 |
| Holds for unknown outcomes against period limits | Participants in the FINOS AI Governance Framework discussion | finos/ai-governance-framework#421 |
| Grants (a union of action and resource products) | The comparison with the Delegation Receipt Protocol | `interop/drp/` |
| Audience binding | Found with delegation-control-bench, scenario VC-03 | [#16](https://github.com/stafordtituss/amep/issues/16) |
| Three passages read two ways: purpose at the effect in an unversioned packet, the actor's own record near `exp`, corroboration counted per observer (4 vectors) | Brennan Zambo, as author | [#18](https://github.com/stafordtituss/amep/issues/18) |
| Recorded refusals across I1, I2 and I6, and standing to revoke what one may delegate (25 vectors, suite v0.3.29) | Matthew Fuchs, from his runs of the hiring case in his Lean model of agent actions (agent-action-model, tag `amep-runs-2026-12-09`) | [#148](https://github.com/stafordtituss/amep/issues/148), [#137](https://github.com/stafordtituss/amep/issues/137) |
| Revoking a middle hop: cascade, standing, siblings, windows, per-hop status, logs and re-parenting (47 vectors, suite v0.3.30) | Darren Wright (Sencor AI), author of draft-wright-agent-authority-record, whose review prompted the gap: no vector revoked an intermediate hop | spec 5.12.9, 5.12.10 |
| Restoring after a revocation, part two: a holder suspended because its own check failed (LN-31), another named party restoring (R4(b)), one undo of several changes, atomic or separable (LN-30), the restore point on the change's receipt (R5) a compensation approved in advance (LN-20) the receiver's own revert on timeout (LN-09) and the restoration contract over a later change (LN-30), competence to undo (SR-04, SR-05, LN-32) and which end blocks, the restorer's own credential status, a named review owner (SR-20), a competence check's result, what it takes after a fail, and putting a plan's joint group back together, like the two ends of a link (90 vectors, suite v0.3.63) | Francesco Marinoni Moretto (LN-31, LN-32, a check's result, and after_fail from his verification-lease draft), with Xinghua Zhao, Jiahui Miao and Muntaser Syed; Xinghua Zhao and Muntaser Syed (LN-30, and Muntaser's restoration contract, recovery evidence and matched controls); Xinghua Zhao (SR-04, SR-05, SR-20, status_visibility); Ivan Moreno (the restorer's credential status); Venkata Ramanaiah Chintha (use case v0.2, R4, R5, LN-20, LN-09, and the question of two routers that go back together); Muntaser Syed (the reading of joint restoration, and its qualification) | W3C public-agent-identity, "Contribution interest: use case for agents that change live networks" |

**To add a vector of your own:** open an issue with the case. If it turns out to be right, it becomes a vector, credited here.
