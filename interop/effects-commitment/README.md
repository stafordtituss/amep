# What a call's receipts commit to: missing and redacted effects (suite v0.3.61)

Expected results first, for suite v0.3.61 (spec 5.9.5). **Implemented in suite v0.3.61**: both packages now return the expected reading for every case, and the vectors are in the core suite (`effects-commitment--*`). `expected.json` has every case. Its Today column is what the Python reference package returns at main 92fdaa6, and the Expected column is the reading the rule below gives. The expected readings were committed before any spec or verifier change.

## The gap

A receipt covers one effect. A call statement says how many receipts its observer issued (5.14), and a closure is an independent vantage's list of everything the call sent out (5.16). That leaves one case open, named in an outside assessment of AMEP (28 December 2026) as an architectural challenge: **an effect that is missing, or shown only in part.** It looks like this:
- the service executes three writes for one call and signs three receipts;
- whoever assembles the packet shows two;
- without a call statement, and without a closure, both reference verifiers read `preserved` (C02).

A call statement fixes the count, but not *which* effects. Leaving the count out is the only way to drop a receipt, and nothing lets a packet show that an effect exists while keeping its contents back.

## The proposal

- **A commitment to the set, signed in advance.** A receipt MAY carry `effects_commitment: { count, root }`: the RFC 9162 root over one leaf per effect the service says the call produced. Each leaf is the digest of `{ call, effect, salt }`: the invocation digest, the effect's identity (5.10) and a salt of its own. Each receipt carries its own `commitment_salt` and `commitment_proof` (`{ index, path }`). Once one receipt of an observer for the call carries a commitment, all of them do.
- **Fewer than committed is never preserved** (C02). The packet must show `count` of the committed leaves, each at its own index, in full or redacted. Otherwise the result is `unresolved` (I7), need `effects`, cause `missing`. The gap is deferred, so a violation shown elsewhere still decides (C07).
- **A shown effect outside the commitment is the signer's own contradiction** (C08, C09, C11), blamed on the server, with a portable proof: the result's `contradiction` names the records, their digests, the keys and operator, the call's digest, and the commitment and leaf. That covers three cases:
  - a receipt whose own inclusion proof fails;
  - two receipts of one observer for one call carrying different commitments;
  - a call statement whose `effect_count` isn't the commitment's `count`.

  Anyone holding those records and keys can check the blame without the rest of the packet, as PR #294 asks for I11. **Only one party's records convict that party.** Where the records are under one observer name but from keys of two operators, nothing shows who is wrong: `unresolved` (I7), need `effects_commitment`, cause `other_operator` (C10).
- **Selective disclosure** (Golamreza Phnoni's G11 redaction idea, `interop/lastsignal-ra03/PROPOSALS.md`, PR #290). A `redaction` record, signed by a key with role `redactor`, shows one committed effect as its leaf digest only: `{ invocation, invocation_digest, observed_by, leaf, effects_commitment, commitment_proof, redacted, t }`. `redacted` names the members it withholds.
  - The salt keeps a guessable effect from being found by hashing candidates.
  - It counts toward the commitment only when all of these hold: it verifies, it is bound to the call, its leaf is in the commitment, and **its redactor has standing per the key set**. Standing means a key of the observer's own operator (C03), or one whose key-set entry names that operator in `redacts_for` (C04).
  - Without standing (C05), or with a leaf the commitment doesn't hold (C06), it is listed in `ignored` and counts for nothing. The call then reads as with the effect missing.
- **A counted redaction is never a pass for what it hides** (C03, C04). The effect stays in the count, but its contents can't support a `preserved` reading: `unresolved` (I7), need `redacted`, naming the redaction and the members it withholds. A violation that the shown effects make is still decided (C07).
- **Older verifiers.** The members are AMEP 0.3 members. In an unversioned packet the record is malformed (C14). A verifier from before v0.3.61 ignores them and reads such a packet as it does today, no better and no worse.

## Cases

| Case | What | Today | Expected |
|---|---|---|---|
| C01 | all three effects shown, each in the commitment | preserved | preserved |
| C02 | the packet leaves out one of the three | preserved | unresolved (I7), `effects` (`missing`) |
| C03 | two shown, the third redacted by the service's own redactor | preserved | unresolved (I7), `redacted` (`content_hash`, `resource`) |
| C04 | the third redacted by a redactor the key set names for the service | preserved | unresolved (I7), `redacted` |
| C05 | the third redacted by a redactor with no standing | preserved | unresolved (I7), `effects` (`missing`); the redaction `ignored` |
| C06 | a redaction whose leaf is not in the commitment | preserved | unresolved (I7), `effects` (`missing`) |
| C07 | a redacted effect, and a shown one outside the declaration | violated (I2), server | violated (I2), server |
| C08 | a receipt whose effect its own commitment doesn't include | preserved | violated (I7), server, with its proof |
| C09 | two receipts of the service commit to different sets | preserved | violated (I7), server, with its proof |
| C10 | another operator's key, under the service's observer name, commits to another set | preserved | unresolved (I7), `effects_commitment` (`other_operator`) |
| C11 | the service's call statement counts two receipts, its commitment three effects | preserved | violated (I7), server, with its proof |
| C12 | all three shown, and the service's call statement counts three | preserved | preserved |
| C13 | a receipt that carries the commitment and no salt | preserved | unresolved (I7), `well_formed_evidence` |
| C14 | a commitment in an unversioned packet | preserved | unresolved (I7), `well_formed_evidence` |
| C15 | one receipt of the service carries no commitment, and its others do | preserved | unresolved (I7), `well_formed_evidence` |
| C16 | a redaction that names no member it withholds | preserved | unresolved (I7), `well_formed_evidence` |

C15 and C16 were added after the implementation. The mutation harness (`paper/eval/mutation.py`) mutates only `evaluate`, `_evaluate_invocation` and `_check_limit`, so the new function was mutated by hand: each check, pending gap and count in `_effects_commitment` was deleted, and each same-party test inverted. Before these two rows, deleting the checks they hit changed only the gap. With them, all 14 mutants are killed: 9 on outcome, invariant and blame, and the other 5 by the gaps the vectors pin.

## What it doesn't do

- **The service decides what goes in the commitment.** A service that executes four effects and commits to three is caught only by an independent closure (5.16), never by its own commitment. The commitment stops a packet from dropping what the service itself recorded, and it lets the service be held to its own record.
- **A commitment nobody required can be left off.** A service that signs no commitment reads as before. A grant member requiring one is an open question here, and would be a claim member so that older verifiers fail closed.
- **A redaction hides contents, not existence.** Partial disclosure, with some members shown and checked against the leaf, would need per-member digests in the leaf. That is left open.
