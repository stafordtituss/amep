# Effect closure and signed carried state

Research note for suite v0.3.26 (spec 5.16 and 10.7.1). It covers two gaps an outside review found, the prior art for each, and what AMEP's rules add.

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

## Left open

- **Witnessed state across verifiers.** Verifiers that never share heads detect a fork only when one is shown both branches. Logging state records with witness cosigning (spec 5.12.7, C2SP tlog-witness) would prevent forks short of collusion. The spec recommends it, but verifiers don't check it yet (Appendix E.3).
- **Closure over a window.** A closure is per call and relies on its observer to attribute outbound effects to calls. A closure over a sealed segment of an egress log would also expose egress that belongs to no call. That would answer the question spec 10.4 leaves open, whether the set of invocations is complete (Appendix E.6).
- **Attribution and bypass are observer requirements.** Whether every outbound request carries its call's binding, and whether a vantage can be bypassed, are properties of the deployment. As with recording resolved resources (spec 5.9.3), a verifier can't check them from the records.

## Vectors

Suite v0.3.26 adds 31 core vectors: 18 for effect closure (3 preserved, 7 violated, 8 unresolved) and 13 for carried state (2 preserved, 7 violated, 4 unresolved), including a fork within the packet, a fork against the held head, two rollbacks and a successor that doesn't match recomputation. No existing vector changes outcome.
