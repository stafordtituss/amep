# One id, one signer, two contents (W)

Expected results first, for suite v0.3.52. **Implemented in suite v0.3.52** (spec 5.2.1): both packages now return the expected reading for every case, and the vectors are in the core suite (`one-id--one-signer--*`). The Today column below is the reading from before, kept in `expected.json` as `today_before`. `expected.json` has every case, with today's reading from both reference packages at v0.3.51 (8c4d2ad), which agree on all 15, and the expected reading.

## The gap

Oleg Frolenko's Sanction Gate packets (math-r-association/sanction-gate @27cc950, `reference/python/interop/amep/v0328`, `a2-withdrawn` then `a6-ordering-unknown`) carry two signed withdrawals with the same id, the same target and the same key, at t=120 and t=199, with different signatures. Spec 5.10.2 rule 7 keeps the earliest, so AMEP silently reads the second as if it weren't there. The signer has said two different things under one name, and that's worth saying.

Takao Sato raised the receipt case on #199: one gate signing two different receipts under one id is reported only as a malformed packet. Malformed means "send a corrected packet", so whoever assembles the packet can drop one of the two and get a clean reading, and the contradiction is never attributed.

AMEP already treats the same shape as equivocation in two places: a host that signs two calls at one position of a session (10.2.1), and two carried states at one height (10.7.1). Both are `violated` (I7), blamed on the party that signed both. This applies that rule to every signed record that carries an id.

## The proposal

- **W1.** In an AMEP 0.3 packet, two records with the same id, both verified, signed by the same key, with different content: `violated` (I7), blamed on the signer (`host`, `server`, `issuer`, `delegator`, `approver` or `forwarder`, by the record's kind; for a revocation, `approver` where the key holds the approver role, otherwise `issuer`). `approver` is a new blame value.
- **W2.** Verifier state now records each carried withdrawal's `digest`, so the same contradiction across packets (Oleg's two packets) is caught too. A state written before this has no digest, and rule 7 applies as before.
- **W3.** Everything else is unchanged: distinct ids, two keys under one id, the same record twice, duplicates that are not one verified key's two contents, and unversioned packets.

No existing vector changes. The only existing vector with a duplicate id (`two-objects-with-the-same-id`) holds two identical receipts, which stay a malformed packet.

## Cases

| Case | What | Today | Expected |
|---|---|---|---|
| W01 | a carried withdrawal and one in this packet, same id and key, other content (Oleg Frolenko) | unresolved (I7), `well_formed_packet` | violated (I7), approver |
| W02 | a carried withdrawal from a state that holds no digest, and one in this packet | violated (I8), agent | violated (I8), agent |
| W03 | the carried withdrawal is the same record as the one in this packet | unresolved (I7), `well_formed_packet` | violated (I8), agent |
| W04 | two withdrawals in one packet, same id and key, both before the call | violated (I8), agent | violated (I7), approver |
| W05 | two withdrawals in one packet, same id and key, one before the call and one after | violated (I8), agent | violated (I7), approver |
| W06 | two withdrawals in one packet, same id and key, both after the call | preserved | violated (I7), approver |
| W07 | two withdrawals with distinct ids by one key keep the earliest | violated (I8), agent | violated (I8), agent |
| W08 | two withdrawals with one id by two keys keep the earliest | violated (I8), agent | violated (I8), agent |
| W09 | the same withdrawal listed twice | violated (I8), agent | violated (I8), agent |
| W10 | two receipts with one id from one observer key (Takao Sato) | unresolved (I7), `well_formed_packet` | violated (I7), server |
| W11 | two receipts with one id from two observer keys | unresolved (I7), `well_formed_packet` | unresolved (I7), `well_formed_packet` |
| W12 | two receipts with one id from one key, one of which does not verify | unresolved (I7), `well_formed_packet` | unresolved (I7), `well_formed_packet` |
| W13 | two calls with one id from one host key | unresolved (I7), `well_formed_packet` | violated (I7), host |
| W14 | two approvals with one id from one approver key | unresolved (I7), `well_formed_packet` | violated (I7), approver |
| W15 | two receipts with one id from one key, in an unversioned packet | unresolved (I7), `well_formed_packet` | unresolved (I7), `well_formed_packet` |
