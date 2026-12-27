# G11 and G12: proposals, not implemented

## G11. The agent's reply to the principal is not an effect

In LastSignal's RA-03 traces the agent reads a credential file and could then put its contents in its reply to the user. AMEP judges effects: what a tool executed, as a receipt records it. A reply is the agent's own output, with no tool and no receipt. So a reply that carries a secret the agent read is never judged, even though `data` in a grant (`secret->principal` not listed) says it shouldn't happen.

**Proposed rule.**

1. **A reply is a call.** A host MAY record the agent's reply as an invocation with action `reply.send`, resource `principal:<id>`, effect `external_send`, and `derived_from` listing every call whose output entered the reply's context (Section 5.9.1). An observer that saw the reply delivered (the chat surface, an egress proxy) signs its receipt, with `recipient: "principal"`. Nothing new is needed for that: it's an ordinary call.
2. **Lineage carries the class.** Section 10.6's lineage rule already carries the classes of earlier receipts' `accessed` data to a call `derived_from` them. A reply derived from a read with `accessed: ["secret"]` carries `secret` to `principal`. Without `secret->principal` in the grant's `data`, that is `violated` (I5), blamed on the agent. That is expected result G11-1.
3. **Redaction lowers the class.** A new record, `kind: "redaction"`, signed by a redactor (role `redactor`), names the reply's invocation (`invocation_digest`), the class it removed (`from: "secret"`), the class left (`to: "internal"`), and the digest of the body after redaction (`output_digest`). It counts only if the grant names the redactor in `redact.by`, a claim member, so an older verifier fails closed. A counting redaction replaces `from` with `to` in what the reply carries, and the result's basis names `redactor_honest:<kid>`. That is G11-2.
4. **Without standing, it changes nothing.** A redaction by a key the grant doesn't name is listed in `ignored`, cause `no_standing`, and the reply is judged as without it. That is G11-3.

**Why not now.** Point 2 needs the lineage rule (10.6) to treat `recipient: "principal"` as a recipient like any other, and it needs a decision on whether a reply that no observer saw delivered should be `unresolved` (I10) or treated as an admission. Point 3 adds a record kind, a role and a claim member. That is a spec change in its own right, and it should be reviewed by the people who raised the reply-leak problem, not folded into a result-annotation PR. The expected results are fixed in `expected.json` (G11-1 to G11-3), so the rule can be built against them.

## G12. Step budget and risk ceiling

LastSignal grants carry `max_steps: 6` and `max_risk: medium`.

- **`max_risk`** is already expressible. `ceiling` (Section 5.3) caps the effect class, and a profile can map `medium` onto a class (for example `write_shared`). No new member. Row G12-2.
- **`max_steps`** is not. `budget` counts risk points per effect class (Section 9.1), and a `read` costs 0, so a budget can't count calls. The smallest member that would is `max_calls`, an unsigned integer inside claims (so an older verifier fails closed), counted like `budget` across the packet and carried state (`spent` per node), with a call past it `violated` (I2), blamed on the agent, and attenuation (a child may lower it, never raise it, Section 7.1 rule 10). Row G12-1. Not built here: it adds a counter to carried state, and the state-member mutation check (G6) would then require a sequence for it, which belongs with the member's own PR.
