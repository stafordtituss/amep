# Effect closure and signed carried state

Research note for suites v0.3.26 and v0.3.27 (spec 5.16, 5.16.1, 10.7.1 and 10.7.2). It covers two gaps an outside review found, the prior art for each, and what AMEP's rules add, then the two items v0.3.26 left open and how v0.3.27 closes them.

## The two gaps

**Effects outside the record.** A verdict is only as complete as the receipts it reads. An executor could sign a `completed` call statement with an effect count of 1 while the call also fired a webhook, sent a second email or wrote to a second system. Every receipt checked out, and the verdict was `preserved`. That verdict was a claim about less than the whole action.

**State across packets.** Budgets, period limits, single-use approvals and operation identity span packets through the verifier's carried state (spec 10.7). Missing state already gave `unresolved`, never `preserved`. But a state that is present and wrong gave no sign. A verifier handed an old copy (spent budget reset, a used approval forgotten) found nothing amiss. Two verifiers that each continued one state with different packets could each spend the same budget. This was open issue E.3.

## Prior art

### Observing what leaves a system

- **Egress gateways and service meshes.** An egress gateway routes a workload's outbound traffic through one point, and a network policy stops workloads from bypassing it ([Istio, Egress Gateways](https://istio.io/latest/docs/tasks/traffic-management/egress/egress-gateway/)). This is the vantage AMEP calls `egress`, and "can't bypass" is the condition under which a vantage covers a system.
- **Kernel-level observation.** eBPF tools record process, file and network events below the application ([Tetragon](https://tetragon.io/docs/)). They see more than a proxy, but their records are an event stream. Nothing in them says the set of events for one action is complete.
- **Tracing.** W3C Trace Context ([Recommendation](https://www.w3.org/TR/trace-context/)) propagates `traceparent` across calls, and OpenTelemetry ends a span when its operation ends ([trace API](https://opentelemetry.io/docs/specs/otel/trace/api/)). Ending a span marks when the operation ended. It doesn't claim that every child operation was recorded. Trace context is the natural way for an observer to attribute an outbound request to the call that caused it.

### Declaring reach in advance

- **MCP tool annotations.** MCP defines `readOnlyHint`, `destructiveHint`, `idempotentHint` and `openWorldHint`, with `openWorldHint` defaulting to true. The specification says clients MUST treat annotations as untrusted unless they come from trusted servers ([MCP 2025-06-18, tools](https://modelcontextprotocol.io/specification/2025-06-18/server/tools)). An annotation is the server's claim about itself, and nothing checks it against what the tool did.
- **Hermetic builds.** SLSA's hermetic requirement (level 4 in v0.1) has every build step, source and dependency declared in advance, with network access blocked ([SLSA v0.1 requirements](https://slsa.dev/spec/v0.1/requirements)). It is a closed world enforced by isolation, not shown afterwards by a record.
- **Closed-world reasoning.** Reiter's closed world assumption treats what a database doesn't state as false ([Reiter 1978](https://doi.org/10.1007/978-1-4684-3384-5_3)). A verifier that reads "no other receipt" as "no other effect" makes that assumption without any basis for it.

### Reconciling two books

- **Double-entry bookkeeping and bank reconciliation.** Two parties keep separate books of the same transactions, and they are matched entry by entry. An entry in one book and not the other is an exception, charged to the party whose book should have had it.
- **Agent payments.** AP2 ([specification v0.2](https://ap2-protocol.org/ap2/specification/)) binds what the user authorized to what the merchant charges through signed checkout and payment mandates. It defines receipts and evidence for disputes but leaves settlement, reconciliation and dispute resolution out of scope. The same reconciliation, between what an agent was authorized to do and what its tools did, is what AMEP checks.

### Attestations and transparency

- **in-toto and SCITT.** An in-toto statement attests to a subject ([attestation framework](https://github.com/in-toto/attestation)), and SCITT registers signed statements in an append-only log and returns receipts ([RFC 9943](https://www.rfc-editor.org/info/rfc9943)). Both make a statement durable and discoverable. Neither makes a statement complete: a log of every outbound call still doesn't say which call each one belonged to, or that nothing else left.
- **Accountability systems.** PeerReview keeps tamper-evident logs so that a fault, once observed by a correct node, is eventually detected and irrefutably linked to a faulty node ([SOSP 2007](https://doi.org/10.1145/1294261.1294279)). Accountable virtual machines log enough to replay an execution and check it ([OSDI 2010](https://www.usenix.org/conference/osdi10/accountable-virtual-machines)). Both turn a contradiction between signed records into evidence against a named party, which is the stance AMEP takes on blame.

### Hash chains, consistency and rollback

- **Tamper-evident logs and transparency.** Crosby and Wallach's history tree makes audits of a log logarithmic ([USENIX Security 2009](https://www.usenix.org/conference/usenixsecurity09/technical-sessions/presentation/efficient-data-structures-tamper-evident)). Certificate Transparency's consistency proofs show one tree head extends another ([RFC 9162, Section 2.1.4](https://www.rfc-editor.org/rfc/rfc9162)).
- **Witnesses.** C2SP checkpoints and cosignatures, with witnesses that cosign only a checkpoint consistent with the last one they cosigned, rule out split views short of collusion ([tlog-checkpoint](https://github.com/C2SP/C2SP/blob/main/tlog-checkpoint.md), [tlog-cosignature](https://github.com/C2SP/C2SP/blob/main/tlog-cosignature.md), [tlog-witness](https://github.com/C2SP/C2SP/blob/main/tlog-witness.md)). CoSi scales the same idea to thousands of witnesses ([IEEE S&P 2016](https://arxiv.org/abs/1503.08768)). AMEP already uses this machinery for revocation logs (spec 5.12.7).
- **Key transparency.** In CONIKS each signed tree root includes the hash of the previous one, so a provider that equivocates must keep the forked chains apart forever or be caught ([USENIX Security 2015](https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/melara)). SEEMless and Parakeet build versioned, privacy-preserving key directories on the same basis ([CCS 2019](https://eprint.iacr.org/2018/607), [NDSS 2023](https://eprint.iacr.org/2023/081)).
- **Fork consistency.** SUNDR showed that an untrusted server that hides one client's update from another must keep their views split permanently, so the fork is detected once they compare ([OSDI 2004](https://www.usenix.org/legacy/event/osdi04/tech/li_j.html)). BFT2F weakens this to fork* consistency to tolerate more faulty replicas ([NSDI 2007](https://www.usenix.org/conference/nsdi-07/beyond-one-third-faulty-replicas-byzantine-fault-tolerant-systems)), and FAUST makes the failure visible to clients as weak fork-linearizability ([SIAM J. Comput. 2011](https://people.csail.mit.edu/idish/ftp/faust-sicomp.pdf)).
- **Rollback protection.** TUF defines rollback and freeze attacks. A client refuses timestamp metadata whose version is lower than the trusted one, and listed snapshot and targets versions must not decrease ([TUF specification, sections 1.5.2 and 5.4](https://theupdateframework.github.io/specification/latest/)). Memoir gives protected modules state continuity using a small amount of TPM NVRAM ([IEEE S&P 2011](https://www.andrew.cmu.edu/user/bparno/papers/memoir.pdf)). ROTE keeps monotonic counters across a group of SGX platforms ([USENIX Security 2017](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/matetic)).

## What AMEP adds

### Effect closure (spec 5.16)

1. **Reach is part of the signed declaration.** The host declares, with the call, the systems it may touch (`declared.reach`), derived from tool metadata such as `openWorldHint` but never taken on the server's word. A receipt sent anywhere else departs from the declaration and is charged to the server, as any other departure is.
2. **A completeness claim from a vantage independent of both sides.** A closure is signed by an observer at the executor's egress or at the receiving system. It counts only if it is independent of the actor, as I10 already requires, and also of the executor, whose account it checks. The executor's own word that its account is complete is exactly what is in question. Egress logs, eBPF streams and trace spans record events. None of them is a signed claim about one action's complete set of effects, and none excludes the executor as its signer.
3. **Coverage composes.** Each closure states what it `covers`. A call is closed when the closures that count together cover its reach. A closed-world tool needs only its receiving system's account, and an open-world tool needs an egress point that covers `*`.
4. **Double-entry reconciliation with assigned blame.** The closure and the executor's receipts are reconciled as multisets of effect identities. An effect the closure shows and the executor's record lacks is first judged like any effect of the call: outside the declaration (server), on a protected resource or outside the grant (agent). Otherwise it is an accounting mismatch charged to the server (I7), as the specification already does for a period total that is too low. An effect the receipts show that the closure lacks is a disagreement, so it stays a gap and never decides `violated`.
5. **Three outcomes, never a silent pass.** Where the grant requires closure, a missing, disagreeing or partial closure gives `unresolved` with need `effect_closure` and a cause, deferred so that a violation shown elsewhere still decides. A closure that lists effects for a call reported `not_executed` is equivocation (I11).
6. **Selective disclosure.** An observer may withhold an effect's body and give only its identity digest. A withheld effect missing from the executor's record is still an omission charged to the server, though the verifier can't judge what it was.

### Signed carried state (spec 10.7.1)

1. **State is evidence, not bookkeeping.** Where a grant names a stream, the carried state comes from records signed by the host that enforces the budget. Each record names its predecessor (`prev`) and the packet that advanced it (`packet`). The verifier's unsigned state is not used.
2. **Recomputable transitions, not only linked ones.** A hash chain, a CT consistency proof or a CONIKS root chain shows that records extend each other. It doesn't show that each extension was correct. AMEP's evaluation is deterministic, so the successor record a packet carries is recomputed from its predecessor and the packet. A signed successor that differs, such as one with the spent budget reset, is the signer's own accounting error (I7, blamed on the host).
3. **Monotone fields as rollback evidence.** Spending and period totals never fall, and approval uses and completed operations are never forgotten. A record that undoes its predecessor is a rollback, signed by the party that undid it. Holds may be released, so they aren't compared. This is the TUF version rule, applied to an accounting state.
4. **Forks are the signer's equivocation.** Two records of one stream at one height are a fork. Whether both are in the packet, or one is in the packet and the other is the head this verifier already holds, the result is `violated` against the signer, as two checkpoints of one size with different roots are for a log.
5. **The verifier's memory, as in TUF and CONIKS clients.** A verifier keeps the head of each stream it has continued (`state_heads`). A packet that starts below it is `stale`, and one that starts above it must descend from it.
6. **Gaps, never passes.** A missing record, a broken link, a stale start, or a state made untrustworthy by a fork or rollback gives `unresolved` with need `consistent_state` and a cause. The packet is then evaluated from an empty state, which can miss a violation but can't invent one.

## Left open in v0.3.26

- **Witnessed state across verifiers.** Verifiers that never share heads detect a fork only when one is shown both branches. Logging state records with witness cosigning (spec 5.12.7, C2SP tlog-witness) would prevent forks short of collusion. The spec recommends it, but verifiers don't check it yet (Appendix E.3; closed in v0.3.27, below).
- **Closure over a window.** A closure is per call and relies on its observer to attribute outbound effects to calls. A closure over a sealed segment of an egress log would also expose egress that belongs to no call. That would answer the question spec 10.4 leaves open, whether the set of invocations is complete (Appendix E.6; closed in v0.3.27, below).
- **Attribution and bypass are observer requirements.** Whether every outbound request carries its call's binding, and whether a vantage can be bypassed, are properties of the deployment. As with recording resolved resources (spec 5.9.3), a verifier can't check them from the records.

## Vectors (v0.3.26)

Suite v0.3.26 adds 31 core vectors: 18 for effect closure (3 preserved, 7 violated, 8 unresolved) and 13 for carried state (2 preserved, 7 violated, 4 unresolved), including a fork within the packet, a fork against the held head, two rollbacks and a successor that doesn't match recomputation. No existing vector changes outcome.

## Follow-up in v0.3.27: witnessed state and closure over a window

The two items above that v0.3.26 left open (Appendix E.3 and E.6) are closed in suite v0.3.27, by spec 10.7.2 and 5.16.1.

### More prior art

- **Gossip of tree heads.** CT's threat model includes split views: a log that shows different clients different trees. Detecting one takes clients or auditors comparing signed tree heads, which is gossip ([RFC 9162, Section 8.1](https://www.rfc-editor.org/rfc/rfc9162)). Witness cosigning replaces gossip with a quorum that refuses to sign inconsistent heads ([C2SP tlog-witness](https://github.com/C2SP/C2SP/blob/main/tlog-witness.md); [CoSi](https://arxiv.org/abs/1503.08768)).
- **Key transparency's maps.** CONIKS, SEEMless and Parakeet need "one value per key at each epoch". So they commit to a verifiable map (a prefix tree, or an append-only zero-knowledge set) and chain its roots ([CONIKS](https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/melara), [SEEMless](https://eprint.iacr.org/2018/607), [Parakeet](https://eprint.iacr.org/2023/081)).
- **Fork consistency.** SUNDR and its successors show that a server can keep clients' views apart, but then must keep them apart forever. Clients detect the fork when they compare ([SUNDR](https://www.usenix.org/legacy/event/osdi04/tech/li_j.html), [BFT2F](https://www.usenix.org/conference/nsdi-07/beyond-one-third-faulty-replicas-byzantine-fault-tolerant-systems)).
- **Freeze attacks.** TUF's timestamp role exists because a client served stale metadata, all of it correctly signed, has no way to know it is stale ([TUF specification, section 1.5.2](https://theupdateframework.github.io/specification/latest/)).
- **Sealed logs and audit.** Tamper-evident history trees let an auditor check that a log segment is unchanged ([Crosby and Wallach](https://www.usenix.org/conference/usenixsecurity09/technical-sessions/presentation/efficient-data-structures-tamper-evident)). Accountable systems treat an entry in a committed log that no request explains as evidence of a fault ([PeerReview](https://doi.org/10.1145/1294261.1294279)).

### Witnessed carried state (spec 10.7.2)

1. **Positional binding.** A stream's records are kept in a log of their own, each at the index equal to its height. Witnesses only ever check that one tree extends another; they never read leaves. Positional binding turns "one state per height", a property of the stream, into "one leaf per index", a property every append-only log already has. Key transparency gets uniqueness per key from a verifiable map. A stream is a sequence, so a plain log with the height as its index does the same job with the machinery AMEP already has (spec 5.12.7).
2. **Current, and current after the calls.** The record a packet continues from must be the log's last entry as of a witnessed checkpoint, and that checkpoint must be dated no earlier than the packet's last call. This answers the freeze attack with the log's own order and its witnesses, without a timestamp role.
3. **Gossip by the verifier's memory.** A verifier holds the checkpoint it relied on for each stream log (`log_heads`). It compares every later checkpoint of the same size with it, as CT clients compare tree heads.
4. **Blame follows the records.** A split view with both branches' records present is the state signer's fork (I7, host). Disagreeing witnessed checkpoints without the records implicate the log and its witnesses, who are not parties AMEP blames, so the result is a gap. The need is `witnessed_state`, with a cause: `no_inclusion`, `no_quorum`, `not_current`, `not_fresh` or `log_equivocation`. The name says what would settle it: the start shown witnessed. It parallels `revocation_inclusion` and `checkpoint` for revocation logs, and is separate from `consistent_state`, which says the stream itself is broken.

### Closure over a window (spec 5.16.1)

1. **A sealed segment.** An observer seals each window of its egress log. A segment records a count, the number of requests bound to no call, and an RFC 9162 root over every request, each an entry `{call, effect}` with `call` null where none is bound. Segments chain by `prev`, and consecutive segments must abut, so every instant is sealed once.
2. **Closures sealed in it.** A closure cites its segment and proves each effect included, bound to its call. The observer can't then sign a different account of the call later. Its own earlier root binds it.
3. **Egress outside any call.** A sealed segment that contains a call under the profile and reports requests bound to no call shows egress outside every call. Under the observer's attribution rule, every request made while a call is open is bound to it. This is the complete record spec 10.4 lacked, so the result is `violated` (I11), blamed on the server whose egress it is. Without a sealed window it stays a gap, as before.
4. **Time ties to spec 5.12.8.** The window is on the observer's clock. The call is placed in it by its 5.12.8 interval: its own time give or take its key's skew, narrowed by beacons or timestamps of it. A call the clocks leave within their bound of a window edge is `unresolved` (`ordering`), and a beacon of the call can decide it.
5. **Gaps between segments.** A call in a hole between two consecutive segments is `unresolved` with cause `gap`. The observer sealed nothing there, so nothing is shown about that time.

### Left open after v0.3.27

- **Consistency between sizes.** Split views are found between checkpoints of one size. Showing that a larger checkpoint extends a smaller one needs RFC 9162 consistency proofs, which no AMEP record carries yet, so verifiers rely on the witness quorum for it (Appendix E.7).
- **A call's complete share of a segment.** Inclusion proves that each effect a closure lists is sealed. It doesn't prove that the segment holds no other entry bound to the same call (Appendix E.8).
- **Continuity across packets.** Verifiers hold the stream log's checkpoint, but not each observer's last segment, so gaps between segments are found only within one packet. A stream's successor is checked as the next packet's start, not when it is signed (Appendix E.9).

Suite v0.3.27 adds 17 core vectors:

| Group | Preserved | Violated | Unresolved | Total |
|---|---|---|---|---|
| Witnessed state | 1 | 1 | 6 | 8 |
| Window closure | 2 | 1 | 6 | 9 |

The violated witnessed-state vector is a split view between two verifiers. The violated window-closure vector is an egress request bound to no call. No existing vector changes outcome.
