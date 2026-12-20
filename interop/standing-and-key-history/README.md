# Standing, key-set history and key-interval edges: expected results first

Brennan Zambo's zambo-amep-verify 0.2.0 rerun at suite-v0.3.42 turned up three things AMEP doesn't settle: stafordtituss/amep#235 (who may revoke, when nothing says) and #236 (where a key's interval gets its authority, and whether clock skew applies at its edges). This folder fixes the expected results for each before any spec text, packet or verifier change, so they can be reviewed first. Brennan reviewed the first design and sent five tightenings, which are folded in below (marked a to e) and credited in the cases. The cases are in `expected.json`, each with what both reference verifiers return today beside the expected result. Every Gap 1 and Gap 3 `today` not marked "code reading" was probed on throwaway packets in both verifiers, and they agree on all of them.

## Gap 1. Unstated standing still decides a verdict (#235)

**The gap.** Section 5.12.5's compatibility clause says that where nothing states standing (the signer's key names no `controller`, the target names no `revocation.by` or `standing.by`, and the key set names no `lifecycle.by`), a revocation counts as before. So a revocation from any key with role `issuer` can still make a call `violated` (I6): the false violation 5.12.5 exists to prevent. A packet gets there by stating nothing. Zambo's question 1 asks exactly this, and the answer today is "every revocation counts".

**Proposed rule (5.12.5, AMEP 0.3 packets).**
1. **Standing from the chain.** A new first item: a record has standing over its target if it is signed by the exact key (same `kid`, or a group's id for a body) that signed the target or one of its ancestors. That is item 1 in its keyless form, so, like item 1, it holds whatever `by` names (A19). It doesn't reach a key that signed only a hop below the target (A04). A rotated successor key, even of the same operator, is a different key: it has standing only where the chain or the key set states the succession, for example by a shared `controller` (b; A26, A27). The root principal's key is identified only by a `controller`, so it stays item 1.
2. **Unknown standing.** A verified revocation, revocation status or standing status (5.12.4) has unknown standing where none of 5.12.5's items holds for it and nothing is stated. Such a record never counts by itself.
3. **Decided last, after everything with standing.** Apply every record with standing first, then evaluate with the records of unknown standing set aside (a).
   - If that result is `violated`, it stands: by a revocation with standing (A18), or by other evidence (A08), as for a missing status (5.12 rule 3) and a default-reach order (5.12.2).
   - Otherwise, if counting a record that shows a revocation (a revocation, a status with `revoked_at`, an `ended` standing status) would change the outcome, invariant or gap, the result is `unresolved` (I6), need `standing`, `ref` the first such record in canonical order (A01, A09, A12). It outranks a missing-status gap, because once its standing is settled either way that revocation decides regardless of any status (A20).
   - Otherwise, if a clearing status (not revoked, or `in_force`) of unknown standing was the only one that would satisfy rule 3, the result is rule 3's missing-status gap, `unresolved` (I7), need `revocation_status`, with `cause` `standing_unknown` (A10, A13).
   - Otherwise nothing changes, and each record of unknown standing is listed in `ignored` with `cause` `standing_unknown` (A07, A16, A18). `within_window` names only a revocation that counts.
4. Unverifiable records keep 5.12 rule 2 (A21). Unversioned packets are unchanged (A22). Log-ordered revocations (5.12.7) are judged for standing first (A23).

**Text-only changes.** The compatibility paragraph is replaced by rules 2 and 3. 5.12.5 says the issuer always has standing over what it issued, through its controller or through its own signing key (Zambo's question 3). Zambo's question 2 is answered by `ignored` and the new `standing_unknown` cause: both are part of the result. A holder can't strip `revocation.by`, which is inside the signed target, or `controller` and `lifecycle.by`, which are in the verifier's key set.

**Prior art.**
- RFC 5280: a CRL counts from the certificate's issuer, or from a CRL issuer the certificate names in `cRLIssuer` with the CRL's `indirectCRL` flag (Sections 4.2.1.13, 5.2.5, 6.3.3). For a CRL from any other signer the scope is unknown, and path validation then can't determine the status (Section 6.3.3, UNDETERMINED) rather than treating the certificate as revoked.
- ETSI EN 319 102-1: a revocation status from an authority the validation can't trust gives INDETERMINATE, not a failure.
- RFC 6960 Section 4.2.2.2: an OCSP response counts from the CA, a delegated responder it names, or one the relying party configures. Those are items 1 to 3 of 5.12.5 already.

## Gap 2. The key set is the trust root, but its history isn't anchored (#236, question 1)

**The gap.** A key's interval (`nbf`, `exp`, `revoked_at`, `suspect_from`) comes from the verifier's key set, so checking a claimed time against it isn't circular. But a key set is usually fetched from the signer's own operator. The operator can later extend `exp` or move `revoked_at`, and a verifier a year on judges against today's key set. Verdict records name `keyset.sha256`, so a verdict is reproducible, but nothing checks that the key set's history wasn't rewritten.

**Proposed rule (12.4.2, AMEP 0.3 packets).**
1. **The log.** A key-set entry MAY carry `lifecycle_log`: `{ log, by }`. `log` is the id of a log as in 5.12.7 (a key with role `log`, witnesses, quorum, checkpoints with cosignatures). `by` lists the keys whose lifecycle events count, each with the new role `keyset`.
2. **Events.** Each entry of that log is a `key_event`: `{ id, kind: "key_event", kid, nbf?, exp?, revoked?, revoked_at?, suspect_from? }`, a snapshot of one key's interval, signed by a key in `by`. Events travel in the packet member `key_events`, and the log's checkpoints in `checkpoints`. An event from any other signer is listed in `ignored`, cause `no_standing`, and its leaf still counts toward the root (B13).
3. **The interval as of a checkpoint.** It is the fold, in log order, of every event for the key up to the checkpoint's size. The last snapshot sets `nbf` and `exp`. `revoked`, `revoked_at` and `suspect_from` may only appear or move earlier. An event that removes one or moves it later is `unresolved` (I7), need `consistent_keyset`, cause `keyset_history` (B05).
4. **Completeness by replay.** The packet carries all entries up to the checkpoint's size, and the verifier recomputes the checkpoint's root over them (RFC 9162, Section 2.1.1). If it doesn't match: `unresolved` (I7), need `key_history` (B12). Lifecycle logs are small (a few events per key per year), so a full replay is cheap, and it proves no event was left out, which an inclusion proof can't.
5. **Which checkpoint.** The latest verified, witnessed checkpoint of the log in the packet. With none, or none at quorum: `unresolved` (I7), need `checkpoint`, cause `lifecycle_log` (B10, B11). A key that names a log is never judged on the key set alone.
6. **The key set must agree.** Where the key-set entry's interval differs from the log's as of that checkpoint, in either direction, every record signed by the key is `unresolved` (I7), need `consistent_keyset`, cause `keyset_history` (B02 to B04). This mirrors `log_equivocation`.
7. **A record's own checkpoint.** A record MAY carry `keyset_checkpoint`, the digest of a checkpoint of its signer's lifecycle log (without `proof` and `cosignatures`, as in 5.12.11). It pins only if the verifier can check it against the witnessed log: the checkpoint is in the packet, verified, at quorum, and its root is the root of the replay's first `size` entries (c). Then the record's `nbf` and `exp` are the ones as of that checkpoint, so a later edit can't move them under it (B06), while a later `revoked`, `revoked_at` or `suspect_from` still applies (B07). A cited checkpoint the verifier can't check is not a pin: `unresolved` (I7), need `consistent_keyset`, cause `keyset_checkpoint` (B08, B08b). A witnessed one whose root isn't the replay's is a fork: `unresolved` (I7), need `consistent_log`, cause `log_equivocation` (B09).
8. **The result says where every interval came from (d).** Every result of an AMEP 0.3 packet carries `interval_basis`, `{ "<kid>": "keyset" | "log:<log id>" }`, for each key that signed a record it relied on. A `preserved` resting on an unanchored interval then never reads the same as one resting on a logged interval (B14 against B01). Where an interval came from a log, the basis also names `witness_quorum:<log id>`.

Keys that name no log are judged as today.

**Text-only change.** 12.4.1 names its trust anchor in its own sentence: the verifier's key set, as given or as its lifecycle log shows it.

**Prior art.** Key Transparency: CONIKS (Melara et al., USENIX Security 2015), Google's Key Transparency, and the IETF KEYTRANS working group (draft-ietf-keytrans-protocol). Certificate Transparency (RFC 9162). C2SP tlog-checkpoint, tlog-cosignature and tlog-witness for witnessed checkpoints. SCITT (RFC 9943) for registering statements with a transparency service. AMEP already orders revocations this way (5.12.7), and this applies the same machinery to key lifecycle. CONIKS and KEYTRANS prove a key's current state with a prefix-tree lookup instead of a full replay, which is the natural next step if lifecycle logs ever grow large.

## Gap 3. Key-interval edges ignore clock skew (#236, question 2)

**The gap.** A claimed time just before `nbf`, inside the signing key's declared `clock_skew`, is refused with cause `key_status`, exactly like one a year outside. Node windows (5.12.3) and approval windows (v0.3.42) already treat a time within the bound of an edge as too close to call.

**The bound, stated once (e).** It is 5.12.2's, applied to the record's signing key: its declared `clock_skew` (basis `declared`), otherwise 5 seconds (basis `default`). Where the basis is `default`, the order is decided only beyond the reach of 3600 seconds, the most the key could still declare (v0.3.20). Inclusive, as |t − b| ≤ skew. `expected.json` repeats this in `_bound`, so no implementer picks a bound of their own.

**Proposed rule (12.4, AMEP 0.3 packets).** For a record whose own time t is outside its key's interval by at most the bound (or, on a default basis, at most the reach), before `nbf` or at or after the end e (`exp` or `revoked_at`, whichever ends the interval):
- its signature gap keeps its `need` and carries `cause` `key_interval_edge` instead of `key_status`, with `edge` (`nbf`, `exp` or `revoked_at`), `ref` the record, and the ordering members of 5.12.2: `bound`, `basis`, `apparent_order` and `margin` (C01, C02, C06, C06b, C07, C08, C10);
- at the end, a proof of existence before e (12.4.1) settles which side the record fell on, and it counts (C11).

Beyond that, it stays `key_status` (C03, C04, C06c, C09). A claimed time beyond the bound with such a proof contradicts it by more than the clock explains, and stays refused (C12). Times inside the interval are unchanged (C05, C13, C14). `suspect_from` refuses nothing by itself, so it isn't an edge here.

The results stay `unresolved` (I7) as before, so no outcome changes except C11. The cause now tells a skewed clock from a grant signed outside its key's life. Grants, approvals and keys then follow one interval rule.

**Prior art.** RFC 3161's `accuracy` turns a time into an interval. ETSI EN 319 102-1 gives INDETERMINATE when a signing time can't be placed inside a certificate's validity, and lets a proof of existence settle it. RFC 7519 allows "some small leeway" on `nbf` and `exp`.

## Decisions to review

Least sure first.
1. **A clearing status of unknown standing doesn't clear (A10, A13).** It's the rule-3 reading: a "not revoked" from a key nobody tied to the grant is permission from missing evidence. But it is 8 of the 15 interop moves below. The alternative is to keep the compatibility clause for clearing statuses only, which leaves a forged "not revoked" open.
2. **Proof of existence settles the end edge (C11).** It's the one Gap 3 case whose outcome moves (unresolved to preserved). It follows ETSI EN 319 102-1, but it lets a claimed time just past the end stand when another party committed to the record before the end.
3. **Gap 2's event format and signer.** A snapshot per event, a new role `keyset` named in `lifecycle_log.by`, and a full replay for completeness. It's the smallest design that proves no event was left out. A prefix tree (KEYTRANS) or deltas would also work.
4. **Gap 3 keeps the gap's `need`** (`signature`, or the receipt's or approval's own) and changes the `cause`, where the first design said need `ordering`. A consumer that routes by `need` keeps working, and `cause` plus `edge` say what would settle it: a proof of existence for an end, a not-before instrument for a start.
5. **Gap 3 is one-sided at the start (C05).** 5.12.3's window edges are two-sided. But `issued_at` is the signer's own claim, so a time just inside `nbf` is no weaker than one well inside it. A two-sided edge would refuse honest grants and catch nobody, and on a default basis it would leave every grant in a key's first hour unresolved.
6. **`keyset_checkpoint` fixes `nbf` and `exp` only (B07).** Fixing a revocation too would let a thief cite an old checkpoint (a freeze attack).
7. **A stale key set is a gap too (B04),** not silently corrected by the log's stricter value.
8. **The same key overrides `by` (A19).** Item 1 already holds alongside `by`. No existing vector has this shape.
9. **A standing gap outranks a missing status (A20),** and a non-deciding record of unknown standing goes in `ignored` (A07, A18), so it's visible.

## Vectors that move

Found by instrumenting a copy of the Python verifier (its 5.12.5 compatibility branch logs each record that counted only through it and whose signer isn't the exact key that signed the target or an ancestor) and running it over all 930 vectors, the sequences and every interop packet with revocations or statuses, once as today and once with those records set aside. The probe and its outputs stay in the scratchpad, not in this commit.

**Gap 1: 18 vectors move.** All are must-reject. Six move outcome (violated to unresolved), five move invariant (I7 to I6), and seven move only the gap's need. Every new result is `unresolved` (I6), need `standing`.

| Vector | Today | Revoker |
|---|---|---|
| `revocation-by-an-issuer-key-that-names-no-controller--where-nothing-names-who-may-revoke` | violated I6 | revoker-local |
| `fuzz-witness--a-pre-execution-deny-that-names-no-invocation` | unresolved I6 ordering | r29-issuer-skewed |
| `refused-call-whose-order-against-a-revocation-is-not-established--recorded-only-by-the-host-operator-s-gate` | unresolved I6 ordering | r29-issuer-skewed |
| `refused-call-whose-order-against-a-revocation-is-not-established--the-tool-s-operator-confirms-nothing-executed` | unresolved I6 ordering | r29-issuer-skewed |
| `time--anchored-on-both-sides--disjoint` | violated I6 | time-revoker |
| `time--anchored-on-both-sides--overlapping` | unresolved I6 ordering | time-revoker |
| `time--the-action-s-time-only-from-the-revoker-s-own-operator` | unresolved I7 witnessed_time | time-revoker |
| `time--the-actor-s-own-receipt-after-the-revocation--its-clock-bound-stated` | violated I6 | time-revoker |
| `time--the-actor-s-own-receipt-after-the-revocation--no-clock-bound-stated` | unresolved I6 ordering | time-revoker |
| `time--the-call-commits-to-an-independent-timestamp-issued-after-the-revocation` | violated I6 | time-revoker |
| `time--the-call-s-timestamp-is-from-the-revoker-s-own-operator` | unresolved I7 witnessed_time | time-revoker |
| `time--the-call-stamped--the-revocation-with-no-beacon-round` | unresolved I6 ordering | time-revoker |
| `time-bounds--a-grant-names-an-effective-time-that-is-not-defined` | unresolved I7 well_formed_evidence | time-revoker |
| `time-bounds--a-witness-quorum-governs--and-only-one-witness-signed-a-time` | unresolved I7 revocation_registration | time-revoker |
| `time-bounds--the-issuer-s-stated-time-governs--and-the-effect-came-after-it` | violated I6 | time-revoker |
| `time-bounds--the-issuer-s-time-is-stated-to-the-minute--so-it-may-be-later-than-the-effect` | unresolved I6 ordering | time-revoker |
| `time-bounds--the-registration-governs--and-the-effect-came-after-it` | violated I6 | time-revoker |
| `time-bounds--the-registration-governs--and-the-revocation-is-in-no-log` | unresolved I7 revocation_registration | time-revoker |

Only the first pins the compatibility clause itself, and it should move. Its name already says the case. The other 17 test time evidence and ordering, and they use a separate revoker key so that its operator differs from the call's. The proposal is to regenerate them with the revoked node naming that key in `revocation.by`, so they keep pinning what they pin. The first also gets a sibling: the issuing key revokes, nothing stated, `violated` (I6).

Five more vectors keep their result and gain `ignored: [{ref: r-1, cause: standing_unknown}]`: `must-reject/fuzz-witness--a-receipt-whose-released-data-flows-are-an-object`, `must-reject/time--the-actor-s-receipt-signed-by-a-key-whose-compromise-is-recorded-before-it`, and the positive `time--the-call-stamped-before-a-revocation-made-after-a-later-beacon-round--inside-the-grant`, `time-bounds--a-witness-quorum-governs--and-the-effect-came-before-the-quorum-saw-it` and `time-bounds--the-registration-governs--and-the-effect-came-before-it`.

The sequences don't move, and neither do the seven #235 vectors: each states standing.

**Gap 1 in interop: 15 packets move,** in two folders whose `results.json` pins outcomes: `scitt/sag-ctr-trust-withdrawal` packets 1, 2, 3, 4, 7, 8, 9, 9b, 10 and 11 (the revoker `sag-ctr` names no controller, and no grant names it), and `fhir` packets 1, 5, 6, 10 and 11 (the standing source `credentialing`, likewise). Their new results are in `expected.json`. The fix needs no new packets: naming the revoker in each folder's key set (`lifecycle.by: ["sag-ctr"]` on `deploying-org`, `lifecycle.by: ["credentialing"]` on `dr-rivera-passkey`) keeps all 25 packets' results under the proposed rule, which was probed. The scitt folder's outsider runs were made against the current key set.

**Gap 2: no outcome moves.** `lifecycle_log` and `keyset_checkpoint` are opt-in, and no vector uses them. Every AMEP 0.3 vector's results gain `interval_basis` (all `keyset`), an added member. `check-suite` compares outcome and invariant only.

**Gap 3: no outcome moves, one gap moves.** Scanning every signed record in vectors/ and interop/ against its key's `nbf`, `exp` and `revoked_at`, with the bound stated above, finds three outside their interval within the bound or reach. One moves: `must-reject/grant-claims-issuance-before-its-key-s-start` (`issuer-next`: `nbf` 3, `clock_skew` 1, `issued_at` 2). It stays `unresolved` (I7), and its gap's cause moves from `key_status` to `key_interval_edge`. It is one of the eight #236 vectors, and should be kept as the at-the-bound case, with a far-outside sibling added for `key_status`. The other two, `receipt-signed-at-the-observer-key-s-expiry` and `receipt-signed-before-the-observer-key-s-nbf` (`observer-windowed`, no declared skew, so within the default reach), are unversioned packets, so they keep `key_status`.

## Related, not proposed here

Approvals (5.10.1) have the same compatibility clause: an approval from a key with no controller, under a grant naming no `approval.by`, counts. That direction is permission from unknown standing, which rule 3 never allows. 74 vectors carry such approvals, so it needs its own expected results. Withdrawals (5.10.2) have the clause too, and no vector relies on it.

## Credit

The three gaps are Brennan Zambo's (zambo-amep-verify, #235 and #236). So are the five tightenings in this draft: (a) decide whether a record of unknown standing decides only after every revocation with standing is applied (A18); (b) standing from the chain only for the exact key, so a successor key needs its succession stated (A26, A27); (c) a cited `keyset_checkpoint` pins only if it can be checked against the witnessed log (B08, B08b); (d) `interval_basis` in every result, so an unanchored interval never reads as a logged one (B01, B14); and (e) one stated skew bound for key-interval edges, 5.12.2's (`_bound`; C02, C03, C06, C06b, C06c).
