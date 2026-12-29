# Evidence invariants of the AMEP evaluation

These are properties every rule of the evaluation (spec Section 10) must keep. `tools/evidence_invariants.py` checks them in CI, in both reference verifiers. It doesn't use a model of the rules. It uses the conformance suites as a corpus: every packet of the core, delegation-continuity and approval-path suites, changed one record at a time, and every cross-packet sequence, replayed. So a rule added later is held to them without new vectors.

A **finding** is a changed packet that breaks a property. It fails the check unless it is listed in the tool:
- `OPEN`: found, not yet decided. The list can only shrink, and a listed finding that no longer occurs fails too.
- `EXEMPT`: kept, with the reason the reading is right.

A changed packet on which the two verifiers disagree also fails.

Notation: for a packet P and a signed record r in it, P − r is P without r, and P[r̃] is P with r's signature altered so it doesn't verify. A result is a call's outcome, deciding invariant and blamed party (spec 10.5).

## 1. Evidence soundness

**1a. No blame on an unverified or unbound record** (`blame-needs-verified-records`). For each result of P that blames a party, and each record r about its call, let P′ be P[r̃], or P with r bound to another call and signed again. If P′ still has that result, then P − r must have it too. A blame that stands in P′ but goes with P − r rested on r without r verifying, or without r being bound to the call.

The property comes from giskard09 (Rama)'s reading of the I11 check of spec 5.14 rule 4 (cosai-oasis/ws4-secure-design-agentic-systems#410). Its first runs also found the gate, untrusted-content, quarantine and attenuation rules doing the same (`interop/blame-needs-verified-records`), and all of them are fixed. Golamreza Phnoni (LastSignal) found the untrusted-content case independently, mapping his RA-03 traces: an egress call whose only receipt is unsigned read `violated`. A decision bound to a different call body under the same id is exempt: that binding is the evidence of the swap spec 5.13.2 catches.

**1b. An unverified record decides nothing: removal monotonicity** (`unverified-decides-nothing`). For each record r of P, every result of P[r̃] equals the result for the same call in P − r, or is `unresolved`. Deleting a record that doesn't verify never turns a decided result into another decided one. It can only take away an `unresolved` that the bad record caused.

Its first runs list 42 open findings:
- 39 where a record of another call that doesn't verify still counts for this one, through lineage and taint, a quarantine's order, an approval's or an operation's use, or a hold released on a dispatch statement;
- 3 where an approval the call cites that doesn't verify reads `violated`, while the same approval missing reads `unresolved`.

## 2. No blame shift (`no-blame-shift`)

For each result of P that blames party X, and each record r signed by a key of a role other than X's: if P − r blames anyone for that call, it is X. Removing another party's evidence can leave a result less decided, or charge X under another invariant. It never makes a third party answer for it.

Its first run lists 9 open findings:
- 6 where spec 5.7's fallback, without the call's interpretation, blames the agent where the server or the delegator was blamed;
- 2 where, without the approval, a departure becomes the agent's (likely right);
- 1 where, without the status, a missing staple becomes the host's (likely right).

## 3. Canonicalization invariance (`canonicalization-invariance`)

Signatures and digests are over the canonical form of RFC 8785 (spec 12.2), so encodings of the same canonical value are the same evidence. Every result of P is unchanged when P is given as text with:
- every object's members in reverse order;
- no whitespace;
- indentation with CRLF line ends.

- every integer spelled `N.0`, and again `Ne0`, since RFC 8785 writes `5`, `5.0` and `5e0` alike (spec 12.1, v0.3.50; this uses the respelling of `tools/spelling_check.py`).

No findings.

## 4. Order invariance (`order-invariance`)

Records that the signed evidence doesn't order have no order (spec 10.2.1). Who is blamed, for what, is unchanged when P's top-level arrays are shuffled (four seeded shuffles) and reversed. `tools/permutation_check.py`, also in CI, requires the whole verdict record to be identical, which is stronger. No findings.

## 5. State continuity (`state-continuity`)

When a verifier carries state from packet to packet (spec 10.7), a later packet can't undo what an earlier one established. Each sequence of `vectors/sequences` is replayed, carrying state. Everything recorded in it must still be there after every later step, with the same value:
- an approval used;
- an approval withdrawn;
- an operation done;
- a budget's spent total (presence only, since the total grows).

A hold may be released, on evidence that the call didn't run. No findings.

## Citing

Cite as: the AMEP evidence invariants, `docs/properties.md` and `tools/evidence_invariants.py`, at the commit used. First stated in suite v0.3.61.
