# Agentic Mandate Evidence Protocol (AMEP™) — Core Specification

| | |
|---|---|
| **Document** | `amep-core` |
| **Version** | 0.3.0-draft.1 (working draft; v0.2 packets evaluate as before, see Section 16) |
| **Date** | 2026-11-22 |
| **Status** | Public Draft. Not endorsed by any standards body. |
| **Author and editor** | Staford Titus Selvaraj (Independent) |
| **Repository** | https://github.com/stafordtituss/amep |
| **DOI** | [10.5281/zenodo.24317758](https://doi.org/10.5281/zenodo.24317758) (all versions) |
| **IETF** | [draft-stafordtituss-agentic-mandate-evidence](https://datatracker.ietf.org/doc/draft-stafordtituss-agentic-mandate-evidence/) |
| **Feedback** | Issues and `AMEP-Proposal-N` documents in the repository (see `CONTRIBUTING.md`) |
| **Replaces** | AMEP v0.1 (unpublished working draft) |

> **Copyright and license.** Copyright © 2026 Staford Titus Selvaraj and the AMEP Contributors. AMEP was originally designed and written by Staford Titus Selvaraj. This specification is made available under the **Community Specification License 1.0** (`LICENSE-SPEC.md`). Code, schemas and test vectors referenced by this specification are licensed under the **Apache License 2.0** (`LICENSE-CODE`).
>
> **Trademarks.** "AMEP", "Agentic Mandate Evidence Protocol" and the "AMEP Conformant" mark are trademarks of Staford Titus Selvaraj. The licenses above grant rights to the text and code, not to the names. Use of the names is governed by `TRADEMARKS.md`. In particular, a modified version of this specification MUST NOT be called "AMEP", and an implementation MUST NOT claim to be "AMEP Conformant" unless it passes the conformance suite in Section 15.

---

## Abstract

AI agents act on behalf of people through chains of delegation, tools and adapters. Identity tells a relying party *who* acted, and authorization tells it what a token *allowed*. Neither proves that **what actually happened stayed within what a person authorized**.

AMEP defines portable, signed evidence objects for each link in that chain (mandate, delegation, intent, interpretation, invocation, approval and an **independently observed executed effect**) and a deterministic, three-valued evaluation over them. Its outcome is `preserved`, `violated` or `unresolved`, and every non-preserved outcome names the invariant that was broken. Missing evidence is never treated as permission.

AMEP does not replace identity, authorization or logging standards. It binds to them: OAuth token exchange and OpenID AuthZEN supply mandates and decisions, MCP and A2A carry references, SCITT provides transparency, and OpenTelemetry carries correlation.

---

## Table of contents

1. Introduction
2. Conventions and terminology
3. Design principles
4. Architecture
5. Data model
6. Canonical identifiers and patterns
7. Claim algebra
8. Invariants
9. Risk-budget accounting
10. Evaluation procedure
11. Decision modes and enforcement
12. Cryptography and encoding
13. Bindings (informative summary)
14. Profiles
15. Conformance
16. Versioning and extensibility
17. Security considerations
18. Privacy considerations
19. Registries
20. References
- Appendix A. Worked example
- Appendix B. Conformance vector index
- Appendix C. Relationship to other work
- Appendix D. Changes from v0.1
- Appendix E. Open issues

---

## 1. Introduction

### 1.1 Problem

An agent acting for a principal rarely acts directly. A user asks a host agent; the host spawns sub-agents; sub-agents call tools through adapters; adapters translate calls into effects on files, SaaS records, payment systems or other people's inboxes. At every hop, what is *done* can drift from what was *asked*:

- an approval for one command is replayed for a different one;
- a sub-agent receives broader scope than its parent held;
- untrusted content (a README, an email, a web page) steers a mutation;
- an adapter maps a declared call to a different effect;
- a revoked grant upstream leaves a live child downstream;
- an enforcement point says "deny" on a host that runs the action anyway.

Existing standards answer adjacent questions. OAuth proves a token was valid. AuthZEN transports a decision. Audit logs record that something happened. None of them states, in a way a third party can check offline, **whether an executed effect stayed within the authority that the principal delegated**, nor how to treat the case where the evidence to decide is missing.

### 1.2 Goals

AMEP:

1. defines **evidence objects** that any party in the chain can emit and any verifier can check with public keys alone;
2. defines a **claim model** that makes delegated authority machine-checkable;
3. defines eleven **invariants** (I1–I11) and a deterministic **evaluation procedure** returning `preserved`, `violated` or `unresolved` with the deciding invariant;
4. publishes **conformance vectors**, including MUST-reject vectors, so that independent verifiers can demonstrate agreement;
5. defines **bindings** to existing identity, decision, transport and transparency standards instead of new primitives.

### 1.3 Non-goals

AMEP does not:

- issue agent identities or credentials;
- define a policy language or replace OAuth, OpenID AuthZEN or a PDP;
- define prompt-injection detection algorithms (it records their findings, Section 5.11);
- define log storage or transport.

### 1.4 Scope of this document

This document is the **core**: data model, claim algebra, invariants, evaluation, cryptography and conformance. Bindings (Section 13) and profiles (Section 14) are summarized here and specified in companion documents. Objects marked *reserved* in Section 5.15 are named so that implementations do not collide with them, but are not normative in v0.2.

---

## 2. Conventions and terminology

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **NOT RECOMMENDED**, **MAY** and **OPTIONAL** in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals.

Sections and paragraphs marked *(informative)* contain no requirements.

| Term | Definition |
|---|---|
| **Principal** | The person or organization on whose behalf authority is exercised. |
| **Mandate Issuer** | The party that signs a PrincipalMandate for a principal (for example, an authorization server or an enterprise control plane). |
| **Agent** | Software that acts under a mandate, autonomously or semi-autonomously. |
| **Delegate** | An agent that receives authority from another agent through a Delegation. |
| **Host** | The runtime in which an agent runs and through which its tool calls pass (for example, a coding-agent CLI or an agent platform). |
| **Adapter** | Code that translates a tool call into a canonical action on a canonical resource. Its translation is recorded as an Interpretation. |
| **Observer** | The party that records an executed effect. It may be the host, a proxy, or the receiving system. |
| **Enforcement Point (PEP)** | A component that can allow, rewrite or block an invocation before it takes effect. |
| **Decision Point (PDP)** | A component that decides whether an invocation is permitted. |
| **Verifier** | An entity that runs the evaluation in Section 10. |
| **Effect** | What was actually executed at the boundary where an action took effect. |
| **Effect Class** | The impact category of an effect (Section 5.1.3). |
| **Data Class** | A sensitivity label on data (for example, `confidential`, `secret`, `phi`). |
| **Recipient Class** | A label for where data goes (for example, `internal`, `external`). |
| **Packet** | A set of AMEP objects submitted together for evaluation (Section 5.2). |
| **Chain** | The ordered list of mandate and delegations from the root mandate to the authority an invocation cites. |

---

## 3. Design principles

These principles are normative. Where a later section appears to conflict with them, the principle prevails and the conflict is a defect in this document.

- **P0. Untrusted-model assumption.** AMEP's guarantees MUST hold if every model in the chain is adversarial. Nothing a model says about itself is evidence.
- **P1. Separation.** Identity ≠ authority ≠ execution ≠ responsibility. Each is evidenced by a different object.
- **P2. Declared ≠ executed.** What an agent declares it will do and what was executed are recorded separately and compared.
- **P3. Attenuation.** Authority can only narrow as it is delegated.
- **P4. Fail-safe evidence.** Missing, unsigned or unverifiable evidence yields `unresolved`, never `preserved`.
- **P5. Advice never mints authority.** Semantic engines (classifiers, LLM judges, injection detectors) MAY raise a decision's strictness. They MUST NOT grant authority or lower strictness.
- **P6. Independent observation.** High-impact effects need an observer other than the actor.
- **P7. Exportable evidence.** Every object can be verified offline by a third party with public keys and this specification.
- **P8. Determinism.** The same packet, keys and pinned adapters always yield the same outcome.
- **P9. Mediation over refusal.** Where a narrower effect satisfies the mandate, implementations SHOULD offer it instead of refusing outright.

---

## 4. Architecture

### 4.1 Roles and trust boundaries

```
 Principal ──signs/approves──► Mandate Issuer ──PrincipalMandate──┐
                                                                  ▼
 Host ── IntentCertificate ── Agent ──Delegation──► Delegate ──► Invocation
                                                                  │
                                    Adapter ──Interpretation──────┤
                                                                  ▼
                               PEP/PDP ──ContinuityDecision──► (allow | mediate | step_up | hold | deny)
                                                                  │
                              Observer ──ExecutedEffectReceipt◄───┘ effect at the boundary
                                                                  │
                                                       Verifier ◄─┘ packet + public keys
```

Each object is signed by the party that produced it. A verifier trusts a signature only to the extent that it trusts the key's holder for that role. Key-to-role assignment is out of scope for the core and is defined by deployments or profiles.

### 4.2 Flows

- **Preventive.** A PEP evaluates an invocation against its *predicted* effect before execution and emits a ContinuityDecision.
- **Detective.** A verifier evaluates recorded invocations and effects after the fact.
- **Mediated.** A PEP rewrites an invocation into a narrower effect and records the substitution (`mediated`). The executed effect is then compared with the mediated effect, not the declared one.

A deployment MAY use all three. The evaluation procedure (Section 10) is the same in each; only the availability of the effect receipt differs.

### 4.3 Correlation

Every Invocation SHOULD carry a `correlation` object with `session_ref`, `prompt_ref`, `tool_use_ref` and `traceparent` (W3C Trace Context [TRACE-CONTEXT]). Observers SHOULD copy `tool_use_ref` into their records so that an effect can be linked to its invocation even when produced by a different system.

---

## 5. Data model

### 5.1 Common types

#### 5.1.1 Identifiers and time

- `ref`: a string identifier, unique within a packet. Producers SHOULD use globally unique identifiers (for example, UUIDv7 or a URN).
- `time`: either a number of seconds since the Unix epoch, or an RFC 3339 date-time string with an explicit offset (`Z` or `±hh:mm`) and at most millisecond precision. Every field must name a real instant: a month from 01 to 12, a day that exists in that month and year, an hour from 00 to 23, minutes and seconds from 00 to 59, and an offset of at most 23:59. *(v0.3.8)* One verifier had read 30 February as 2 March, and hour 24 as the next day, while the other refused them. Found running Agent Receipts' grounded-tier corpus. Within one packet, a producer SHOULD use one form consistently. Verifiers compare times numerically after conversion. A time in any other form makes the evidence that contains it malformed, and the affected invocation `unresolved` (I7).

#### 5.1.2 Data flows

A data flow is a string `"<data_class>-><recipient_class>"`, matching `^[a-z_]+->[a-z_]+$`. For example, `"confidential->internal"` permits data of class `confidential` to reach recipients of class `internal`. Data classes and recipient classes are registries (Section 19).

The recipient class `self` *(defined in v0.3.13)* is the invoking agent's own context: data an effect returns to the agent that made the call, such as a tool result read back into the model. Returning data to the caller is a release like any other, so a claim set that lets an agent *cause* a send without *reading* what is sent grants the flow to the recipient and not `"<class>->self"`. From Matthew Fuchs's model of the delegation-continuity use case (his extension X11): an agent may arrange for a candidate to receive their own record without being allowed to see it.

#### 5.1.3 Effect classes

Effect classes are totally ordered:

```
read < write_local < write_shared < external_send < destructive < financial
```

| Class | Meaning |
|---|---|
| `read` | Observes state without changing it. |
| `write_local` | Changes state visible only to the principal or the agent's workspace. |
| `write_shared` | Changes state that other people or systems rely on. |
| `external_send` | Sends data or messages outside the principal's organization. |
| `destructive` | Deletes or irreversibly overwrites state. |
| `financial` | Moves money or creates a financial obligation. |

#### 5.1.3.1 Class floors *(v0.3.28)*

The class of a call is declared by its host, and until v0.3.28 that declaration alone decided whether I10 applied (Section 10.2, step 12). A host that declared a `mail.send` to an external address as `write_local` took the call out of I10, and a receipt from the actor alone then established it: `preserved`. The rule that high-impact effects need an observer other than the actor (P6) was opt-in for the party it constrains. The same declaration also set the call's risk-budget cost. Found by an internal audit.

A **class floor** is the lowest class an action can have, whoever declares it. In an AMEP 0.3 packet, the floor of an action is the highest of:
- every entry of the Class Floor registry (Section 19.10) whose action pattern matches it;
- every entry that a mandate or delegation on the call's chain states in `floors`, a non-empty list of `{ actions, effect }`, for actions the registry doesn't name.

`floors` applies to every call on a chain through the node that carries it, so a delegation can add floors and never remove one. A malformed `floors`, or one in an unversioned packet, is `unresolved` (I7).

The **class a call is held to** is the higher of its declared class and its declared action's floor. In an AMEP 0.3 packet a Verifier:
1. applies I10, and every rule that tests for `write_shared` or above (Sections 5.8.1, 5.14 rule 5, 8.2 and 10.3), at the class the call is held to, not only the class declared;
2. treats a declaration below the floor of its action as the host's own signed misstatement: `violated` (I2), blamed on the host, once a receipt of the call passes I10 (Section 10.2, step 13);
3. treats a receipt that records a class above the declared one (or the mediated body's) as a departure from the declaration, as rule 3 of Section 5.8.2 already does for a scoped call: `violated` (I2), blamed on the server. Where only the actor's side records the higher class, and that class is `write_shared` or above, the call first needs an independent observer: `unresolved` (I10). The actor's own record never convicts another party;
4. charges each effect at the higher of its recorded class and its action's floor (Section 9.1).

Together these make the class that I10 applies at the highest class any party shows: the host's declaration, the floor, or any receipt. A call can come out `preserved` only where every receipt records a class at or below the declaration, and the declaration is at or above the floor. More evidence only raises the class, so it never weakens a verdict. Where no floor names an action, rules 1, 2 and 4 change nothing.

MCP tool annotations (`destructiveHint`, `readOnlyHint`, `openWorldHint`) describe a tool's class, but they are the server's word, which clients must treat as untrusted, and nothing checks them against what ran (Section 5.7). The floor is the registry's, or the grantor's, so neither the host nor the server chooses it.

#### 5.1.4 Assurance levels

| Level | Observer |
|---|---|
| `L0` | Self-reported by the actor. |
| `L1` | Recorded by the host, outside the model's control. |
| `L2` | Recorded by a proxy or gateway on the path to the receiver. |
| `L3` | Confirmed by the receiving system (for example, a backend receipt). |

#### 5.1.5 Proof

```json
"proof": { "alg": "Ed25519", "kid": "issuer-1", "sig": "<hex or base64url>" }
```

`proof` signs the object with the `proof` member removed (Section 12). An object without `proof` is *unsigned*.

### 5.2 Packet

A packet groups the objects to be evaluated. All members are OPTIONAL arrays except `pinned_adapters`, which is a map.

| Member | Contents |
|---|---|
| `mandates` | PrincipalMandate objects |
| `delegations` | Delegation objects |
| `intents` | IntentCertificate objects |
| `interpretations` | AdapterInterpretation objects |
| `invocations` | Invocation objects, in the order they occurred. *(v0.3.28)* A Verifier never relies on this order: it evaluates in the canonical order of Section 10.2.1 |
| `effects` | ExecutedEffectReceipt objects |
| `approvals` | ApprovalBinding objects |
| `revocations` | Revocation objects |
| `statuses` | Revocation status assertions |
| `findings` | ContentFinding objects |
| `decisions` | ContinuityDecision objects |
| `call_statements` | CallStatement objects (Section 5.14) *(v0.3)* |
| `forwardings` | ForwardingRecord objects (Section 5.14.1) *(v0.3.32)* |
| `closures` | EffectClosure objects (Section 5.16) *(v0.3.26)* |
| `segments` | Sealed segments of observers' egress logs (Section 5.16.1) *(v0.3.27)* |
| `states` | State records of a stream (Section 10.7.1) *(v0.3.26)* |
| `pinned_adapters` | map of adapter id → approved version |

*(v0.3.40)* A member of this table, or one of the record lists other sections define (`checkpoints`, `inclusions`, `witnessings`, `timestamps`, `beacons`, `bindings`, *(v0.3.51)* `issuance_policies` and `reviews`, and *(v0.3.53)* `attenuations`), that is present and is not an array of objects, or a `pinned_adapters` that is not a map of strings, makes the packet malformed: every invocation in it is `unresolved` (I7), need `well_formed_packet`. A record whose `id` is not a string (Section 5.1.1) is found by no reference. Found by differential fuzzing of the two reference verifiers (`tools/diff_fuzz.py`), on which such packets made one or both raise instead of giving a result.

Object `id`s are unique within a packet (v0.3): a packet in which two objects share an `id` is malformed, and every invocation in it is `unresolved` (I7). Otherwise a receipt or statement could be read as evidence for the wrong object. *(v0.3.52)* Except where Section 5.2.1 applies: the same key's two different records under one `id` are not a malformed packet but a contradiction.

#### 5.2.1 One id, one signer, two contents *(v0.3.52)*

A key that signs two different records under one `id` has said two things about one record. AMEP already reads that as the signer's own contradiction in two places: two calls signed at one position of a session (Section 10.2.1), and two states at one height (Section 10.7.1). Elsewhere it was either a malformed packet or not noticed at all. Takao Sato (VATE) raised the receipt case on #199: one gate signing two different receipts under one `id` was reported only as a malformed packet, so whoever assembled the packet could drop one and get a clean reading. Oleg Frolenko's Sanction Gate packets carry two signed withdrawals with the same `id`, target and key, at 120 and 199 with different signatures, and Section 5.10.2 rule 7 kept the earliest and said nothing about the other.

In a packet that declares `"amep_version": "0.3"`:
1. **In the packet.** Two records of a kind that carries an `id` (mandates, delegations, intents, interpretations, invocations, effects, approvals, findings, call statements, forwardings, and revocations, withdrawals included), with the same `id`, both verified, signed by the same key, and with different digests, are their signer's own signed contradiction. Every result is `violated` (I7), blamed on the signer's party: `issuer` for a mandate, `delegator` for a delegation, `host` for an interpretation or invocation, `server` for a receipt or call statement, `approver` for an approval, `forwarder` for a forwarding record, and for a revocation `approver` where its key holds the `approver` role and not `issuer`, otherwise `issuer`. A finding or an intent is blamed on `host` where its key holds that role, otherwise `server` or `issuer`.
2. **Across packets.** Verifier state records each carried withdrawal's `digest` (Section 10.7). A withdrawal in the packet with the `id` and the key of a carried one, verified, with another digest, is the same contradiction. A carried entry with no `digest`, written by a Verifier before v0.3.52, can't show it, and rule 7 of Section 5.10.2 applies as before.
3. **Unchanged.** Records with distinct `id`s, one `id` under two keys, and the same record twice are not a signer contradicting itself. Withdrawals among them keep rule 7 of Section 5.10.2, the earliest counts. Duplicates of the kinds checked above that are not one verified key's two contents (two keys, or one record that doesn't verify) stay a malformed packet. In an unversioned packet every duplicate stays a malformed packet.

It is `violated`, not `unresolved`, because nothing is missing: both records are in hand, and both carry the same key's signature. It is every result, as for a malformed packet, because the packet's evidence from that signer can't be read one way. The expected results were committed first, in `interop/one-id-one-signer`.

Unknown members whose names begin with `x-` MUST be ignored by verifiers. Unknown members without the prefix SHOULD cause a verifier to report a warning and MUST NOT change the outcome.

### 5.3 Claims

A claim set states what may be done. It appears in mandates, delegations and intents.

| Field | Type | Req. | Meaning |
|---|---|---|---|
| `actions` | array of action patterns | **yes**³ | Canonical actions permitted (Section 6). |
| `resources` | array of resource patterns | **yes**³ | Canonical resources permitted (Section 6). |
| `grants` | array of `{actions, resources}` | **yes**³ | *(v0.3)* Authority as a union of products: each grant permits its actions on its resources, and no action of one grant on a resource of another. |
| `data` | array of data flows | no | Data flows permitted. Absent means none. |
| `ceiling` | effect class | **yes** | Highest effect class permitted. |
| `exp` | time | **yes** | End of validity. |
| `nbf` | time | no | Start of validity. Absent means unbounded below. |
| `purpose` | string | no | Purpose token. Absent means unrestricted. |
| `deny_actions` | array of action patterns | no | Actions forbidden even if `actions` would allow them. Absent means none. |
| `deny_resources` | array of resource patterns | no | Resources forbidden even if `resources` would allow them. Absent means none. |
| `depth` | unsigned integer | no | Remaining delegation depth (Section 7.2). |
| `budget` | unsigned integer | no | Risk budget in points (Section 9). |
| `limits` | array of limits | no | Caps on quantities, such as money moved or records read, per call and per period (Section 7.6). *(v0.3)* |
| `audiences` | non-empty array of audience patterns | no | *(v0.3.2)* The services at which the authority may be exercised, such as `tool:reports-api`. Absent means any. *(v0.3.41)* An empty array is malformed (`unresolved`, I7), not a list that admits no service. |
| `approval_order` | `"witnessed"` | no | *(v0.3.49)* An approval the call relies on counts only where a party other than its approver and the actor shows it existed before the call (Section 5.10.5). Strictest over the chain: any node that has it applies it. An AMEP 0.3 member: in an unversioned packet, or with any other value, the node is malformed (`unresolved`, I7). |

³ A claim set carries either `actions` and `resources`, or `grants`. In an AMEP 0.3 packet, `grants` beside `actions` or `resources`, an empty `grants`, or a grant that is not exactly `{actions, resources}` with non-empty lists, is malformed: `unresolved` (I7). In an unversioned packet `grants` is also malformed (`unresolved`, I7). It is an AMEP 0.3 member, and ignoring it, as v0.2 ignores unknown members, could widen authority the producer meant to narrow.

*(v0.3.39)* A claim member whose value is not of the form this table gives is malformed: `unresolved` (I7), need `well_formed_evidence`, with `ref` the node that carries it. That covers a pattern list or a data-flow list that is not an array of strings, a `ceiling` that is not one of the effect classes, a `purpose` that is not a string, and a `depth` or `budget` that is not an unsigned integer (Section 7.2 gives the case of `depth`). A verifier checks the form of every member before any rule reads its value. Otherwise different code reads the same wrong form differently: a `budget` given as a string was compared as a number by one reference verifier and refused by the other, and a `deny_actions` given as a string was ignored by both, which lifted the denial.

*(v0.3.40)* A claim set that is not an object, that lacks `ceiling` or `exp`, or that carries neither `actions` and `resources` nor `grants`, is malformed in the same way, `ref` the node. It is checked before any member is read, the limits included. Found by differential fuzzing (`tools/diff_fuzz.py`): a claim set given as a string, or with no ceiling, came out `unresolved` (I7) in one verifier and `unresolved` (I6) or a raised error in the other.

**Audiences** *(v0.3.2)*. A presentation bound to one service can be replayed to another, with an action and resource that are both in scope; without an audience in the claims, that effect is `preserved`. `audiences` binds the authority to the services it may be exercised at, with the pattern syntax of resources (Section 6). Where the effective claims carry `audiences`:
- every receipt MUST record, in its executed body, the `audience` the effect was sent to; otherwise `unresolved` (I7), gap `audience`;
- an effect whose `audience` matches none of them is outside authority: `violated` (I2);
- a delegation under a parent with `audiences` MUST carry `audiences` within the parent's; otherwise `violated` (I1);
- along a chain the effective audiences are the intersection.

`audiences` is an AMEP 0.3 member: in an unversioned packet it is malformed (`unresolved`, I7), as for `grants`, because a v0.2 verifier would ignore it and widen authority. Audience may also be folded into resource names (for example `tool:reports-api/reports/…`), but two producers may encode that differently; `audiences` is the one stated form. From stafordtituss/amep#16, found by running the delegation suite of delegation-control-bench (scenario VC-03).

Denies let a claim set say "everything under this prefix except…", which allow-lists alone cannot express. Denies only ever grow along a chain (Section 7.1), and an intent cannot lift one (Section 7.3).

**Grants** *(v0.3)*. `actions` and `resources` permit every action on every resource: a product. Many grants are not products. For example, read the documents, and write the reports but not the documents. One product can express that only by widening it. `grants` lists several products, and their union is the authority. Plain `actions` and `resources` are one grant, so the two forms mix along a chain:
- An executed effect satisfies the claims when one grant permits both its action and its resource (I2).
- A delegation is narrower than its parent when each of its grants lies within one grant of the parent (I1). This never accepts a widening. It may reject a child grant that only the union of several parent grants covers; split such a grant to match.
- Along a chain, the effective authority is the pairwise intersection of the nodes' grants.

Motivated by comparing AMEP with the Delegation Receipt Protocol (draft-nelson-agent-delegation-receipts), whose scopes allow (operation, resource) pairs (`interop/drp/`).

### 5.4 PrincipalMandate (`kind: "mandate"`)

The root of authority. Signed by the Mandate Issuer.

| Field | Req. | Meaning |
|---|---|---|
| `id`, `kind` | **yes** | |
| `principal` | **yes** | Identifier of the principal (for example, `user:alice`, a DID, or an OAuth `sub`). |
| `issuer` | no | Identifier of the Mandate Issuer. |
| `subject_agent` | no | The agent the mandate is issued to. |
| `claims` | **yes** | Section 5.3. |
| `issued_at` | no | *(v0.3.22)* The issuer's claimed time of signing. It places the mandate in its key's validity interval (Section 12.4). It is a claim, so it never alone shows the mandate existed before that interval ended (Section 12.4.1). |
| `reviewed_by` | no | *(v0.3.51)* The reviews its issuer relied on under the organisation's issuance policy, each by its digest (Section 5.4.1). An AMEP 0.3 member: in an unversioned packet the mandate is malformed (`unresolved`, I7). |
| `revocation` | no | `{ "status_ref": <URL> }` where current revocation status can be fetched. When present, every evaluation that relies on this mandate needs a fresh signed status assertion (Section 5.12). |
| `standing` | no | *(v0.3.18)* `{ "status_ref": <URL> }` where the principal's own standing to grant can be checked, for example the directory or entitlement system that holds their role. When present, every evaluation that relies on this mandate needs a signed status of that standing (Section 5.12.4). |
| `closure` | no | *(v0.3.26)* `{ "required": true }`: a call under this grant is `preserved` only with an effect closure that covers its reach (Section 5.16). *(v0.3.27)* With `"window": true`, the closure must also be sealed in a segment of its observer's egress log (Section 5.16.1). |
| `state` | no | *(v0.3.26)* `{ "stream": <id> }`: the carried state of calls under this grant is that stream's signed state (Section 10.7.1). *(v0.3.27)* With `"log": <id>`, its records must be shown logged and witnessed (Section 10.7.2). |
| `rewrite` | no | *(v0.3.32)* `[{ rules, by?, operator? }]`: the keys or operators that may rewrite the arguments of calls under this grant in transit, per rewrite class (Section 5.14.1). |
| `token` | no | The token this mandate was derived from: `{ format, block?, digest, value? }` (Section 14.1). `value` only for expired or holder-bound tokens. |
| `proof` | **yes**¹ | |

¹ Fields marked **yes**¹ are REQUIRED for the object to count as evidence. A verifier MUST accept a packet in which they are missing and MUST then return `unresolved` (I7) where the evaluation needs them.

**Whose authority a mandate grants** *(v0.3.46)*. In a packet that declares `"amep_version": "0.3"`, where the key set names the `controller` of the key that signed a root mandate (Section 12.5), the controller MUST be the mandate's `principal`. Otherwise the mandate grants authority in the name of a principal its signer doesn't hold: `violated` (I1), blamed on the delegator. Where the key set names no controller, the rule does not apply, as for Section 5.5 rule 1. How a party states standing for a principal other than as its controller is left open. From AMEP's reading of ADAE's delegation vector DEL-005, root issuer substitution (danielcarredano/ADAE#81): a mandate naming `org:attacker`, signed by a key whose controller is `org:acme`, read `preserved` before v0.3.46.

#### 5.4.1 An organisation's own rule for setting a grant's parameters *(v0.3.51)*

Section 5.12.4 checks that the principal stood behind a grant, and the rule above checks that the key that signed a root mandate is controlled by its principal. Neither says whether the organisation followed its own declared process when it set the grant's parameters, such as "a budget above 150 needs a second person's review, with a written rationale". A grant set by the right person against the organisation's own rule read `preserved`, and no result could name the issuer. Rachel Kimber (Full Circle Impact) put the gap this way: individual competence and procedural compliance do not establish organizational governance competence, and accountability lands on the individual. This section makes the organisation's own rule evidence. AMEP doesn't judge whether a number is wise. It checks only whether the organisation followed the rule it signed.

**The policy.** An `issuance_policy` (packet member `issuance_policies`) is signed by a key with the new role `policy`, whose `controller` is the policy's `controller`. It has `id`, `controller`, `reviewers` (the identifiers of who may review), `rules` and `maxima`:
- A **rule** applies when the grant meets any of its conditions: `budget_above` (a `budget` above it, or no `budget`), `limit_above` (`{unit, amount}`: a limit in that unit whose `per_effect`, `per_call` or `per_period` is above the amount), `actions` or `resources` (a pattern of the grant that can name a value one of the listed patterns names). It requires `reviews`, a number of reviews by distinct reviewers, `rationale: true`, at least one counted review with a `rationale_digest`, or both.
- **Maxima** are hard ceilings no review lifts: `budget` (a grant with no `budget` is over it), and `limits`, a list of `{unit, amount}` that every limit the grant sets in that unit must not exceed.

A member this section doesn't define, a rule with no condition or that requires nothing, or a value of the wrong form makes the policy malformed.

**Bound by the key set.** The key-set entry of a key that signs root mandates MAY name `issuance_policy`, the digest of the policy (Section 12.3). The key set is the verifier's trusted input, so an issuer can't avoid the policy by not citing it. It applies to every root mandate that key signs.

**The review.** A `review` (packet member `reviews`) is signed by a key with the new role `reviewer`. It has `id`, `mandate_digest`, the digest of the mandate without `proof` and without `reviewed_by`, `policy`, the policy's digest, and optionally `rationale_digest`, the digest of the reviewer's written rationale, and `t`. The mandate cites each review its issuer relied on, by digest, in `reviewed_by`. A review is signed before the mandate and cited in it, so the issuer's own signature says which reviews it relied on.

**The check.** In a packet that declares `"amep_version": "0.3"`, where the key that signed the root mandate binds a policy, after the controller check above:
1. The packet must carry a policy with the bound digest, well formed, verified, and signed by a `policy` key whose `controller` is the policy's `controller` and the mandate's `principal`. Otherwise `unresolved` (I7), need `issuance_policy`, `ref` the mandate, `cause` `not_shown`, `malformed` or `signature`.
2. A grant over one of the maxima breaches the policy: `violated` (I1), blamed on the `issuer`.
3. For each rule that applies, a cited review counts if the packet carries it, it verifies, it signs this mandate's digest and this policy's, and its key's `controller` is one of the policy's `reviewers`, is not the controller of the mandate's key, and is not the mandate's `issuer`, from a key other than the mandate's. Reviews by one controller count once. Too few, or no rationale where the rule requires one: `violated` (I1), blamed on the `issuer`, where every cited review is carried and verifies. Where they fall short and a cited review is missing or doesn't verify: `unresolved` (I7), need `review`, `ref` the mandate, since the missing review might have made up the difference.
4. Otherwise, or where no rule applies, the policy is met, and the evaluation goes on.

The gaps of rules 1 and 3 are held until the end of the evaluation, as a missing revocation status is (Section 5.12), so a violation the evidence shows elsewhere still decides. Because the mandate itself names the reviews it relied on, only the issuer's own signed record decides a breach: a packet assembler that leaves a review out gets `unresolved`, not `violated`. The agent is never blamed for a breach of the policy: it acted within the grant it was given, and the departure is the issuer's.

**What it doesn't cover.** A rule nobody signed is invisible to any after-the-fact verifier. Deployed verifiers ignore key-set members they don't know, and the new packet members, so this section does not fail closed in them: a verifier before v0.3.51 reads a breach as `preserved`. A relying party that needs it checked must run a verifier that implements it, as for an approval that binds the arguments (Section 5.10.4). The rule applies to the root mandate's parameters; a delegation below can only narrow them (Section 7.1). The expected results were committed first, in `interop/issuance-policy`, with Rachel's paired case: the same action and execution records under a limit set by someone without standing (`violated`, blamed on the delegator, by the rule above), by the right person without the review the policy requires (`violated`, blamed on the issuer), and with the review and a rationale (`preserved`).

### 5.5 Delegation (`kind: "delegation"`)

Passes authority from a parent (mandate or delegation) to a delegate.

| Field | Req. | Meaning |
|---|---|---|
| `id`, `kind` | **yes** | |
| `parent` | **yes** | `id` of the parent mandate or delegation. |
| `issued_at` | no | *(v0.3.22)* As for a mandate. |
| `parent_digest` | no | *(v0.3.22)* Digest of the exact parent grant. Signed by a party other than the parent's signer, it is a citation showing the parent existed by this delegation's `issued_at` (Section 12.4.1). *(v0.3.46)* In a packet that declares `"amep_version": "0.3"`, it MUST be the digest (Section 12.3) of the parent on the chain. Otherwise the link is broken: `unresolved` (I7), need `parent_digest`, `ref` the delegation, checked after the attenuation rules (I1) of every hop, so a violation of attenuation still decides. From AMEP's reading of ADAE's DEL-006 (danielcarredano/ADAE#81), whose mismatched digest read `preserved` before v0.3.46. |
| `revocation` | no | As for a mandate: `status_ref`, `window`, `log`, `max_lag`, `staple` and `by` (Sections 5.12 to 5.12.7). *(v0.3.30)* Listed here, where until v0.3.30 only the mandate's table named it; the schemas and the CDDL share the mandate's definition. A revocation of a hop applies to every hop below it, under the hop's own window (Section 5.12.9). |
| `delegate` | no | Identifier of the receiving agent. |
| `claims` | **yes** | MUST satisfy `claims ⊑ parent.claims` (I1). |
| `closure`, `state` | no | *(v0.3.26)* As for a mandate. A requirement on any node applies to every call on a chain through it, so a delegation can't remove it. |
| `rewrite` | no | *(v0.3.32)* As for a mandate. Standing named on any grant of the chain counts (Section 5.14.1). |
| `token` | no | The token block this delegation was derived from (Section 14.1). |
| `proof` | **yes**¹ | Signed by the delegating party. |

**Who may delegate** *(v0.3.13)*. A mandate names the agent it was issued to in `subject_agent`, and a delegation names its receiving agent in `delegate`. That party is the node's *holder*. Section 5.5 said only that a delegation is "signed by the delegating party", so any key with the `issuer` or `host` role could sign a child of any node, including the agent receiving the authority. In a packet that declares `"amep_version": "0.3"`:
1. Where a delegation's parent names its holder, and the key set names the `controller` of the key that signed the delegation (Section 12.5), the controller MUST be the parent's holder, or the root mandate's `principal` or `issuer`. Otherwise the delegation was issued by a party with no authority to issue it: `violated` (I1), blamed on the delegator.
2. Where the node an invocation cites names its holder, and the invocation names its `actor`, they MUST be the same. Otherwise the call exercises authority issued to another agent: `violated` (I2), blamed on the agent.

Where a parent names no holder, or the key set names no controller, rule 1 does not apply, as I10 does not use operators the key set doesn't name (Section 12.5). Deployments that rely on it SHOULD name the holder of every node and the controller of every key that signs a delegation. From Matthew Fuchs (extensions X15 and X16 of his Lean model of the delegation-continuity use case), and Kenne Ives on the W3C Agent Identity CG list (the use case's open question 1: a delegation its own delegate signed).

*(v0.3.29)* A party that rule 1 lets sign a delegation also has standing to revoke it (Section 5.12.5). Rule 1 and rule 2 are authority findings, so a call a gate refused and recorded is still charged with them (Section 5.13.3).

### 5.6 IntentCertificate (`kind: "intent"`)

Narrows a mandate to what was asked in one request.

| Field | Req. | Meaning |
|---|---|---|
| `id`, `kind` | **yes** | |
| `prompt_ref` | no | Reference to the request, for example a hash of the prompt and session. |
| `claims` | **yes** | Expected effects of the request. |
| `derivation` | no | `template`, `judge` or `confirmed` (by the principal). |
| `proof` | **yes**¹ | |

An intent derived by a `judge` is advice (P5). It narrows authority when present but MUST NOT be used to widen it.

### 5.7 AdapterInterpretation (`kind: "interpretation"`)

Records which mapping turned a tool call into a canonical action.

| Field | Req. | Meaning |
|---|---|---|
| `id`, `kind` | **yes** | |
| `source` | **yes** | `curated`, `customer`, `provider_hint`, `judge` or `none` (Section 19.6). |
| `adapter` | **yes** | Adapter identifier. |
| `version` | **yes** | Adapter mapping version. |
| `integrity_hash` | no | Digest of the mapping definition. |
| `proof` | **yes**¹ | |

Only `curated` and `customer` sources are *approved*. `provider_hint` (for example, MCP tool annotations) and `judge` are advice and do not satisfy I3.

**What is still established without an approved interpretation** *(v0.3.19)*. Without an approved interpretation, what the call declared is not established: the mapping from the tool call to the declared action is the part in doubt. What an independent observer recorded is. In an AMEP 0.3 packet, before reporting `unresolved` (I3), a Verifier checks each receipt of the invocation that verifies, is bound to it (Section 5.9), and comes from an observer independent of the actor: not naming the actor in `observed_by`, not at assurance `L0`, and neither on the actor's side (Sections 12.5, 12.5.1) nor the payee's (Section 8.2). Where such a receipt records an effect the chain's claims don't cover, or one that targets a guardrail, the result is `violated` (I2, I5 or I9 as for any receipt), blamed on the agent, however the call was mapped. A validity boundary the clocks leave open (Section 5.12.3) establishes nothing here. Otherwise the result stays `unresolved` (I3). The actor's own record counts only as an admission of what it declared (Section 8), and what it declared rests on the interpretation in doubt, so it never establishes a violation here. In an unversioned packet, `unresolved` (I3) is reported as before.

From HISTOR's record of an MCP tool whose `readOnlyHint` switched from false to true while the tool still writes (Alex, alexar76, AAIF wg-security-privacy list, 5 December 2026). A host that maps such a call from the annotation declares a read; the file-system observer records a write outside the grant. Until v0.3.19 the missing approved interpretation was reported first, as a missing revocation status once was (Section 5.12, rule 3, v0.3.9), so a write that an independent party had recorded outside the grant came out `unresolved`.

### 5.8 Invocation (`kind: "invocation"`)

A declared call.

| Field | Req. | Meaning |
|---|---|---|
| `id`, `kind` | **yes** | |
| `authority_ref` | **yes** | `id` of the mandate or delegation the call is made under. |
| `authority_digest` | no | *(v0.3.22)* Digest of the exact grant the call relies on: a citation of it (Section 12.4.1). |
| `interpretation_ref` | **yes** | `id` of the AdapterInterpretation. |
| `intent_ref` | no | `id` of the IntentCertificate. |
| `approval_ref` | no | `id` of the ApprovalBinding. |
| `t` | **yes** | Time of the invocation. |
| `actor` | no | Identifier of the acting agent. REQUIRED when the declared effect, or *(v0.3.28)* the class the call is held to (Section 5.1.3.1), is `write_shared` or above. Without it, observer independence cannot be shown and the result is `unresolved` (I10). |
| `config_digest` | no | *(v0.3.63)* Digest of the configuration the actor acted in (model, prompt, tools, as the parties agree), in the form `<algorithm>:<hex>`. Matched against competence checks where the grant's `restore` requires competence (Section 5.12.16). |
| `declared` | **yes** | `{ action, resource, effect }`: canonical action, canonical resource, effect class. It may also carry `scope` (Section 5.8.2), `purpose` (Section 5.8.3, v0.3.6), *(v0.3.26)* `reach`, the systems the call may touch (Section 5.16), and *(v0.3.31)* `value`, the value the call asks for (Section 5.8.5). |
| `mediated` | no | An executed-effect body (Section 5.9) that a PEP substituted. |
| `influenced_by` | no | Array of ContentFinding `id`s whose content was in the agent's context. |
| `principal_confirmed` | no | `true` if the host says the principal confirmed this invocation after seeing the influence. On its own it confirms nothing: the confirmation is the principal's signed approval (Section 5.11.1). *(v0.3.3)* |
| `derived_from` | no | `id`s of **earlier** invocations whose outputs fed this one (Section 5.9.1). |
| `budget_spent` | no | Points charged for this invocation (Section 9). |
| `args_digest` | no | SHA-256 (lowercase hex) of the canonical form of the arguments the host sent with the call (Section 5.14). *(v0.3)* |
| `args_unbound` | no | *(v0.3.48)* `true` where the arguments hold a number outside the I-JSON range (Section 12.1), so that no digest of them is reproducible. Carried instead of `args_digest`, and never compared (Section 5.10.4). |
| `reserve` | no | `{ amount, unit }`, as in Section 5.9.2: the most this call can move in the unit. While the call has no known outcome, it is held against the period limits on its chain in later packets (Section 7.6, rule 6). Without it, an unknown outcome holds an unknown amount. *(v0.3)* |
| `actor_proof` | no | *(v0.3.13)* The acting agent's own signature over this invocation (Section 5.8.4). |
| `operation` | no | An identifier for the logical operation this call attempts, the same on every attempt: a retry, or a re-run under a fresh authorization, carries the operation of the first attempt. A string of 1 to 256 characters, chosen by the host or the agent's runtime (Section 5.8.1). *(v0.3.2)* |
| `correlation` | no | Section 4.3. |
| `seq` | no | *(v0.3.28)* The call's position in its session (`correlation.session_ref`), as the host that signs it numbers it: a non-negative integer. It orders calls the times can't (Section 10.2.1). |
| `approval_digest` | no | *(v0.3.28)* Digest of the exact approval the call relies on: the host's commitment to it, and a citation showing it existed (Sections 5.10 and 12.4.1). |
| `proof` | **yes**¹ | Signed by the host or PEP, not by the model. |

#### 5.8.1 Operation identity *(v0.3.2)*

An agent whose call has an unknown outcome (the response was lost, or the host crashed after dispatch) may try again, often under a fresh authorization: a new approval, a new token or a new mandate. Without a record that the second call is the same logical operation as the first, a verifier evaluates it on its own, and if both took effect, the operation ran twice with no rule broken. `operation` is that record. Its rules never hide a violation. Rule 1 is checked as soon as the call's receipts verify, before the approval rules of Section 5.10, so no hold can hide a second effect: where a retry both takes effect twice and reuses a single-use approval, the result is `violated` (I2), "executed twice" *(v0.3.21: earlier text said all of these rules came after every other check, which the reference verifiers, ordered by the model check in `formal/`, did not do for rule 1)*. Rules 2 and 3, which can only hold, come after every other check:

1. **One operation takes effect at most once.** If an invocation with effect receipts carries an operation that an earlier invocation already took effect under (in this packet, or in an earlier one through state, Section 10.7), the result is `violated` (I2), "executed twice", blamed on the agent.
2. **An unknown outcome holds the operation.** An invocation with no effect receipts and no `not_executed` statement holds its operation, unless the operation is already held or done. A later invocation of a held operation is `unresolved` (I7), gap `held_outcome` naming the holding invocation, whatever authorization it carries: a fresh authorization doesn't clear the hold.
3. **A hold is released** when the holding invocation is shown not executed (a `not_executed` statement, Section 5.14), or when it is shown to have taken effect, in which case the operation is done and rule 1 applies to the retry. **What counts as a showing:** a statement that verifies, signed by an observer, and, for a call of class `write_shared` or above, one that meets I10 (Section 5.14, rule 5): from a party other than the actor: not signed by the key that signed the invocation, and under another operator where operators are named, and, for a `financial` call, not signed by the payee's key (Section 8.2, v0.3.16). A statement signed only on the actor's side shows nothing, whatever name it gives in `observed_by`, so the outcome stays unknown and every hold stays: the operation, its approval (Section 5.10) and its reserve against period limits (Section 7.6, rule 6). A release must not rest on the word of the party that benefits from it.
4. **Other operations proceed.** A hold blocks only invocations of the same operation.

`operation` is chosen by the party that retries, so it binds only what that party records: an agent that retries under a new operation identifier evades these rules. A verifier SHOULD therefore require it of hosts that retry, and a gateway that retries on the agent's behalf SHOULD reuse the identifier. *(v0.3.58)* An operation SHOULD name the obligation the call discharges (an invoice, an order), not the attempt's parameters. Keyed on an invoice and its destination, a second payment of one invoice to a changed destination is a new operation, and rule 1 doesn't see the double payment (vectors `operation-identity--*`, from Milenkovic's AIIM use case, `interop/status-freshness`). This rule came from a review by Andrii (Radiolaria) on the OpenID AIIM list, comparing AMEP with a host that binds authorization to operation identity.


#### 5.8.2 Calls whose effects aren't known in advance *(v0.3.3)*

A call usually names its one effect in `declared`, and every effect receipt for it must match that action and resource exactly; one that doesn't is `violated` (I2), charged to the server. Some calls can't name their effects in advance. A shell command such as `npm install` writes files chosen by the program it runs, not by the agent. Under the exact rule, every one of those writes reads as a departure charged to the server, whether or not it was within the grant.

`declared.scope` is for such calls: `{ actions, resources }`, each a non-empty list of patterns (Section 6), the same shape as a grant (Section 5.3). `action`, `resource` and `effect` still name the call itself, for example `process.exec` on `cmd:npm install`, declared `write_local`. With a scope, an effect receipt matches the declaration when:
1. its action matches one of `scope.actions`;
2. its resource matches one of `scope.resources`;
3. its effect class is at most `declared.effect`.

An effect that matches is then judged against the effective claims like any other. One outside the grant is `violated` (I2), charged to the agent, since the agent chose to run the call. An effect that doesn't match the scope is `violated` (I2), charged to the server, as before.

A scope makes nothing permitted that the claims don't permit. It only decides whose departure an unexpected effect is. `scope` is an AMEP 0.3 member: in an unversioned packet, or when it isn't exactly `{actions, resources}` with non-empty lists, the packet is malformed (`unresolved`, I7). Ignoring it, as v0.2 ignores unknown members, would change which party a departure is charged to. Found while importing Kilo Code sessions (`interop/kilo/`).

#### 5.8.3 Purpose at the effect *(v0.3.6)*

A claim set may name a `purpose` (Section 5.3), and attenuation keeps it unchanged down a chain (Section 7.1, rule 6). Until v0.3.6 nothing checked it on what ran: an effect whose action and resource were within the claims, done for another purpose, was `preserved`. stafordtituss/amep#14, found by delegation-control-bench (scenario DEL-04).

An invocation MAY declare `declared.purpose`, a non-empty string: the purpose the call acts for. An effect receipt MAY state `executed.purpose`, where the executing side knows it. An effect's purpose is the one its receipt states, else the one its call declared. In a packet that declares `"amep_version": "0.3"`:
1. where the effective claims name a `purpose` and an effect's purpose differs from it, the result is `violated` (I2), "purpose outside claims", charged to the agent;
2. where both the call and the receipt state a purpose and they differ, the receipt doesn't match the declaration: `violated` (I2), charged to the server, as for any other departure from `declared`;
3. where neither states a purpose, the claims' purpose isn't checked, as before.

**Making a purpose checkable.** A stated purpose is only as reliable as whoever states it, and an agent can state the right one while acting for another. Two things this specification already has make a purpose checkable without trusting the agent's word:
1. **By its consequences.** Acting for another purpose usually shows in what is done next: data read for a summary is sent to a marketing list, or a file read for a bug fix is posted outside. A purpose's limits written as rules on effects and data flows (`data`, `audiences`, resources; Sections 5.3 and 5.9.1), together with lineage (`derived_from`), make that later effect `violated` (I5 or I2), whatever purpose the agent declared. Vector `correct-purpose-declared--derived-data-sent-outside-it` shows this.
2. **From the principal.** A purpose in an IntentCertificate (Section 5.6) that the call cites is part of the effective claims, so the agent doesn't choose it. A call declaring another purpose is `violated` (I2). Vectors `purpose-from-the-principal-s-intent--call-within-it` and `--call-outside-it`.

**What remains.** Where every effect and every data flow is the same under the declared purpose and the real one, no record shows the difference, so no verifier that reads records can establish it, this one included. If the real purpose later produces a different effect, rule 1 above applies to that effect. Before then, only signals outside the records, such as intent analysis, can raise it, and this specification leaves those to them. A profile MAY require `declared.purpose` wherever the claims name one, and treat a call without it as malformed under that profile.

`declared.purpose` is an AMEP 0.3 member: in an unversioned packet, or when it isn't a non-empty string, the packet is malformed (`unresolved`, I7). Ignoring it would let a purpose outside the claims pass.

#### 5.8.4 The actor's own signature *(v0.3.13)*

An invocation is signed by the host or PEP (`proof`), not by the agent. The agent's own signature appears, if anywhere, only on the request it sent (for example an RFC 9421 HTTP message signature), which a packet does not keep. So a packet could not show that the agent it names as `actor` made the call. From Matthew Fuchs (extension X16).

An invocation MAY carry `actor_proof`: a proof (Section 5.1.5) by a key with the role `agent`, over the invocation with `kind` replaced by `"invocation.actor"` and without `proof` or `actor_proof`, signed with the version-2 input of Section 12.2. The host's `proof` covers the invocation including `actor_proof`. In a packet that declares `"amep_version": "0.3"`, where `actor_proof` is present:
1. it MUST verify, under a key whose roles include `agent`, and the invocation MUST name its `actor`;
2. where the key set names the key's `controller` (Section 12.5), it MUST be the `actor`.

Otherwise the evidence is not what it claims to be: `unresolved` (I7), gap `actor_signature`. A verified `actor_proof` changes no outcome on its own. It is the agent's signed statement that it made this call, which rule 2 of Section 5.5 and blame (Section 10.5.1) can then rest on. `actor_proof` is an AMEP 0.3 member: in an unversioned packet it is malformed (`unresolved`, I7), since a v0.2 verifier would ignore a signature that does not verify.

#### 5.8.5 What the call asked for and what was executed *(v0.3.31)*

Until v0.3.31 a declaration named an action, a resource and a class, but no amount. A verifier could compare the payee a call asked for with the one paid, but not the amount. Suppose an agent's signed request asks for EUR 10 to `payee:acc-2`, and the bank's signed receipt shows EUR 600 paid. The per-payment limit is broken (Section 7.6), and the violation was blamed on the agent, though the agent asked for an amount within the limit. The party whose record departs from the request is the one that executed it. `args_digest` (Section 5.14) binds the request's arguments, but no rule reads an amount from it. Found while mapping ARIA AP records to AMEP (`interop/aria-ap`, stafordtituss/amep#159, MAPPING.md section 5).

**The member.** An invocation MAY declare `declared.value`: `{ amount, unit }`, with the exact-decimal amount and the unit of Section 5.9.2, and no other member. It is the value the call asks its effect to move, written as the receipt would record it: for money, the total debit from the principal, fees included. The call's counterparty already has a member: for a payment, the payee is the party `declared.resource` names (Section 8.2). A receipt whose `resource` differs from it departs from the declaration, `violated` (I2), blamed on the server, as before (Section 10.2, step 13). `executed.recipient` is a recipient class for lineage (Section 5.9.1), not a party, and isn't compared.

**The rule.** In a packet that declares `"amep_version": "0.3"`, where an invocation declares a value and carries no `mediated` body, each of its effect receipts that records a `value` is compared with the declared value. Two values agree when their units are the same string and their amounts are equal as exact decimals: `10` and `10.00` agree. A receipt counts here only if it comes from a party other than the actor, by the test of I10. The receipt must verify and be bound to the invocation. It must not name the actor in `observed_by` or be at L0. It must not be signed by the invocation's key, or by a key of the host's operator that is not attested independent (Section 12.5.3). Any `source` it names must be shown to be another party (Section 12.5.1). For a `financial` call, it must not be signed by the payee's key (Section 8.2). This applies whatever the call's class. Where such a receipt records a value that differs from the declared one:

1. **The effect is judged as before**, on every condition that doesn't depend on its value: the declaration's action, resource, class and reach, guardrails, the claims, and released and carried data. The request shares these members with what was executed, so a failure there is the agent's, as before (Section 10.2, steps 13 and 14).
2. **The receipt departs from the request: `violated` (I2).** It is blamed on:
   - **the agent**, where the request itself was out of scope. The *requested body* is the receipt's body with the declared value in place of the executed one. The request was out of scope where, for a limit of a node on the chain or of the intent that applies to the requested body (Section 7.6):
     - the requested unit is not one that node authorizes, and it is a money unit or the effect is `financial` (rule 2);
     - the requested amount is over the limit's `per_effect` or `per_call` (rule 3, for the one effect asked for);
     - or the requested amount, added to the window's running total as the verifier knows it before this call (from earlier calls and verifier state, without holds), is over its `per_period`.

     None of these counts where an approval the call cites binds the requested body. It must be an approval that verifies and whose signer has standing (Section 5.10.1). Its `effect_digest`, or one of its `effect_digests`, is the digest of the requested body. A capped approval binds it where the unit is the requested unit and the requested amount is at most `max_value`.
   - **the server** otherwise. The agent asked for what it was allowed to ask for, and the executing party's own signed record shows something else. That is so whether the executed value is within the grant or not.
3. **Only the actor's records.** A receipt from the actor's side is never compared. Where only such records exist, nothing here convicts another party. A call of class `write_shared` or above is `unresolved` (I10), need `independent_observer`, as before (Section 8, I10). A call below that class is judged on that record as before: at most an admission that charges the actor. A receipt from the actor's side that observers independent of it corroborate (Section 8, I10) changes nothing: the independent receipts are compared.
4. **No value recorded.** A receipt with no `value` isn't compared. Where a limit applies, rule 1 of Section 7.6 makes it `unresolved` (I7), as before.

**A departure within the grant is a violation.** Suppose the request was within scope and the executed value differs from it but is within the grant too: asked for EUR 10, paid EUR 12, under a limit of EUR 100. That is `violated` (I2), blamed on the server. It is not `preserved` with a recorded discrepancy, for three reasons:
- It follows the rule this section extends. A receipt whose action, resource, class, purpose (Section 5.8.3, rule 2) or reach differs from the declaration is a server violation, inside the grant or not. Section 5.8.2 keeps that rule for calls with a scope: the scope decides whose departure an effect is, and "a scope makes nothing permitted that the claims don't permit". The grant bounds what the agent may ask for. It doesn't make a payment nobody asked for into one that was asked for.
- `preserved` would let an executor raise any request up to the limit, and the verdict would not show it.
- A discrepancy on a `preserved` result would need a result member that verdicts, verdict records (Section 10.8) and the packet verdict (Section 10.5) don't carry. A relying party that reads only the verdict would miss it.

Where the amount of a call is known only at execution, for example a fee or an exchange rate, the host should not declare a value. The approval for such a payment is a capped approval (Section 5.10). Without a declared value, the call is judged as before.

**Unchanged.** An invocation without `declared.value` is judged exactly as before. That includes an amount over a limit, which is blamed on the agent, since nothing shows it asked for less. A `mediated` body (Section 5.8) already binds the value exactly: a receipt that differs from it is `violated` (I2), blamed on the server, as before.

`declared.value` is an AMEP 0.3 member. In an unversioned packet it is malformed (`unresolved`, I7): ignoring it would leave the executing party's departure charged to the agent, or not shown at all. A `declared.value` that is not exactly `{ amount, unit }`, with an amount and a unit as in Section 5.9.2, is `unresolved` (I7), need `well_formed_evidence`.

### 5.9 ExecutedEffectReceipt (`kind: "effect"`)

What was executed, recorded by an observer.

| Field | Req. | Meaning |
|---|---|---|
| `id`, `kind` | **yes** | |
| `invocation` | **yes** | `id` of the invocation this effect results from. *(v0.3.63)* Absent only on a receiver's own revert, which names `reverses` (Section 5.12.16). |
| `observed_by` | **yes** | Identifier of the observer. |
| `assurance` | **yes** | `L0`–`L3` (Section 5.1.4). |
| `executed` | **yes** | Executed-effect body (below). |
| `backend_receipt` | no | Opaque receipt from the receiving system (L3). |
| `invocation_digest` | no | SHA-256 of the canonical form of the signed invocation, **including its proof**, that this effect results from (Section 5.14). *(v0.3)* |
| `approval_digest` | no | *(v0.3.49)* The digest of the complete signed approval the server saw with the call (Section 5.10.5). |
| `source` | no | The collector this record was made from: `{ kid?, operator? }`, at least one (Section 12.5.1). *(v0.3.12)* |
| `proof` | **yes**¹ | Signed by the observer. |

**Executed-effect body:**

| Field | Req. | Meaning |
|---|---|---|
| `action` | **yes** | Canonical action executed. |
| `resource` | **yes** | Canonical resource affected. |
| `effect` | **yes** | Effect class. |
| `released` | no | Data flows released. Absent means none. |
| `reversible` | no | `true` if the effect can be undone. Absent means `false`. |
| `accessed` | no | Data classes this effect read or obtained, for example `["confidential"]` (Section 5.9.1). |
| `recipient` | no | Recipient class of what this effect sent or wrote, for example `external` (Section 5.9.1). |
| `audience` | no | *(v0.3.2)* The service the effect was sent to, as the observer saw it. REQUIRED where the effective claims carry `audiences` (Section 5.3). |
| `purpose` | no | *(v0.3.6)* The purpose the effect was carried out for, where the executing side knows it. Checked as Section 5.8.3 says. |
| `requested` | no | *(v0.3.17)* The resource the call named, where the observer resolved it to the one in `resource`, for example through a symbolic link (Section 5.9.3). |
| `integrity` | no | *(v0.3.28)* `trusted` or `untrusted`: the observer's label of the content the effect returned to the caller (Section 5.9.4). |
| `content_hash` | no | *(v0.3.28)* Digest of that content, so that a finding about it can be matched (Section 5.9.4). |
| `t` | **yes** | Time of execution. |

#### 5.9.2 Quantities *(v0.3)*

The executed-effect body MAY carry `value`, the quantity the effect moved or touched:

| Field | Req. | Meaning |
|---|---|---|
| `amount` | **yes** | An exact decimal **string**: `0` or a digit 1–9 followed by at most 38 digits, optionally a `.` and 1–18 digits. No sign, exponent or leading zeros. For money it is the total debited from the principal, fees included; with currency conversion, the debit side. In a `caip19:` unit the amount is an **integer in the asset's smallest unit** (as the chain records it, for example 100 USDC is `"100000000"`), with no fractional part, so no decimals lookup is needed and a uint128 fits. |
| `unit` | **yes** | `namespace:identifier`, matching `[a-z][a-z0-9-]{0,31}:[!-~]{1,128}`. Money uses `iso4217:` (for example `iso4217:EUR`) or `caip19:` followed by a CAIP-19 asset id. Other quantities use, for example, `count:records`, `count:messages` or `bytes:…`. Units are compared as exact strings; a Verifier never converts between units. |
| `period_spent` | no | The observer's own totals, including this effect, in the same unit, **keyed by period length in seconds**. Each total is `{ from, total }`: the start of the window it covers, and the amount. For example: `{"86400": {"from": 1767225600, "total": "80.00"}, "2592000": {"from": 1765152000, "total": "1030.00"}}`. One figure can't be both a daily and a monthly total. Signed with the receipt; counted only for a limit that names this observer in `counted_by`, and only when `from` is the start of that limit's window (Section 7.6). A bare amount in place of `{ from, total }` names no window, so it never counts as a limit's total. |

Amounts are compared as exact decimals, never as binary floating point. A Producer MUST encode amounts as strings; a `value` that does not match this grammar makes the result `unresolved` (I7). Refunds are separate effects: an amount is never negative, so one effect cannot offset another.

#### 5.9.1 Data lineage

`released` records the data flows an effect *declares*. An agent that reads a confidential document and then posts "a summary" to an external service may declare no release at all. Lineage closes that gap:

- An effect that reads data records the data classes it obtained in `accessed`.
- An invocation whose input came from earlier steps lists them in `derived_from`.
- An effect that sends or writes somewhere records the `recipient` class.

The **carried classes** of an invocation are the `accessed` classes of its own effects, plus the carried classes of every earlier invocation it is `derived_from`, transitively. For each effect with a `recipient` r, every class d among its own `accessed` classes and the carried classes of the invocations it is derived from produces the flow `d->r`, which MUST be permitted by the effective claims' `data`. Otherwise the result is `violated` (I5).

Hosts that cannot track precisely which outputs fed which inputs MUST be conservative: list in `derived_from` every earlier invocation of the same session whose output entered the agent's context. Lineage that is missing cannot be detected by a verifier. This is one reason profiles that handle sensitive data (AMEP-SaaS, AMEP-Health) require L2/L3 observers at the egress point.

#### 5.9.3 Resolved names *(v0.3.17)*

The resource a call names is not always the resource it affects. A symbolic link, an alias, a mount or a relative path can lead from a name inside the grant to a file outside it. A Verifier sees only the identifiers in the records, so the observer that performed the effect records both:

- `resource` is the **resource affected**: the canonical identifier after every link, alias and relative step is resolved, as the performing system resolved it at execution;
- `requested` is the **name the call used**, where it differs.

In an AMEP 0.3 packet, a Verifier:

1. matches the call's declaration (Section 5.8, and a declared `scope`, Section 5.8.2) against `requested` where it is present, and against `resource` otherwise. A `requested` that differs from the declaration is `violated` (I2), blamed on the server, as before;
2. judges authority, guardrails (I9) and every other rule on `resource`. A link inside the grant to a file outside it is `violated` (I2) or (I9), blamed on the agent, and the reason names the link it went through. A name outside the grant that leads to a file inside it is `preserved`: authority is judged on what was affected;
3. treats a `requested` that is not a non-empty string as `unresolved` (I7), need `well_formed_evidence`.

An observer of file-system effects MUST record the resolved resource in `resource`. It cannot be checked afterwards: an observer that records only the name lets a link pass as the name, so this is a requirement on the observer, like lineage above. A receipt that records the resolved resource without `requested`, where the call named another, reads as an effect other than the declared one: `violated` (I2), blamed on the server. A grant written `docs/*` covers only names that begin with `docs/`, so a link into `docs-private/` is outside it. In an unversioned packet `requested` is an unknown member and is ignored. Raised by Justin Cappos at the in-toto community meeting, 4 December 2026.

#### 5.9.4 Integrity through lineage *(v0.3.28)*

Influence (I4, rule 9 of Section 10.2) was checked only on `influenced_by`, the findings the host chose to list. A host that left a finding out, for example because the MCP binding only says it SHOULD emit one, left no trace: a `mail.send` derived from a fetch of an attacker's page, observed at L2, came out `preserved`. Lineage carried confidentiality (Section 5.9.1) and had no integrity counterpart. Found by an internal audit; the failure is OWASP ASI01 (goal hijack) and ASI06 (memory and context poisoning).

Information-flow systems for agents, such as FIDES and CaMeL, track integrity labels inside the runtime, as the runtime's own unsigned state. AMEP carries the label in signed lineage instead, so a third party can check it after the fact.

**The label.** A receipt MAY carry, in its executed body, `integrity` (`trusted` or `untrusted`): the observer's label of the content the effect returned to the caller, and `content_hash`, the digest of that content. The observer that delivered the content labels it, not the host. A `trusted` label counts only on a receipt from an observer independent of the actor (I10); on the actor's side it is no label.

**Requiring labels.** A mandate or delegation MAY carry `influence: { "required": true }`. For a call on a chain through it, a `read` effect whose receipt carries no `trusted` label from an independent observer is `untrusted`: it fails closed.

**Carried integrity.** The untrusted content a call's output carries is that of its own verified receipts, plus, transitively, that of every earlier call it is `derived_from`: the integrity counterpart of carried classes (Section 5.9.1). In an AMEP 0.3 packet, for a call whose class (Section 5.1.3.1) is above `read`:
1. **Lineage.** Where it is derived from untrusted content, and no principal confirmation (Section 5.11.1) names each receipt of that content in `findings`, the result is as for rule 9: `violated` (I4), blamed on the agent, if the call has effects, otherwise `unresolved` (I4), need `principal_confirmation`. A finding the host lists, even one labelled `trusted`, doesn't clear it: the host is the party being judged.
2. **Ingress reconciliation.** Where an observer independent of the call's host delivered untrusted content into the call's session (`correlation.session_ref`), in a call the evidence orders before it (Section 10.2.1), and the call names that content neither in its lineage nor through a finding in `influenced_by` with the same `content_hash`, the host's influence list omits an entry an independent book holds. Under `influence.required` the result is `violated` (I4), blamed on the host. Otherwise it is `unresolved` (I4), need `lineage`, naming the call that received the content. Where the evidence doesn't order the two calls, under `influence.required`, the result is `unresolved` (I4), need `ordering`.

Hosts already have to be conservative with `derived_from` (Section 5.9.1), so the label rides on an obligation that exists. Rule 2 is the ingress counterpart of a closure (Section 5.16): two books kept by different parties, the observer's record of what entered the session and the host's record of what shaped the call, and an omission charged to the party whose book should have held the entry.

`integrity` and `influence` are AMEP 0.3 members: in an unversioned packet they are malformed (`unresolved`, I7), since ignoring an `untrusted` label would let the call pass. Integrity across sessions, through what an agent writes to memory and reads back later, is open issue E.10.

### 5.10 ApprovalBinding (`kind: "approval"`)

A human approval bound to one exact effect, or to the exact effects of one call (an **operation approval**, v0.3), or to one effect up to a maximum amount (a **capped approval**, v0.3).

| Field | Req. | Meaning |
|---|---|---|
| `id`, `kind` | **yes** | |
| `effect_digest` | **yes**² | Lowercase hex SHA-256 of the canonical form (Section 12.1) of the approved executed-effect body **with its `t` member removed, and with `value.period_spent` removed** (v0.3). |
| `effect_digests` | **yes**² | *(v0.3)* For an operation approval: a non-empty array of such digests, one per approved effect of one invocation. A digest listed *n* times approves *n* executions of that body. |
| `max_value` | no | *(v0.3)* For a capped approval: `{ amount, unit }`, as in Section 5.9.2, the most the approved effect may move. Only beside `effect_digest`, which then leaves out `value.amount` too (below). |
| `presence` | **yes** | `webauthn`, `chat_user`, `host_ui` or `none`. |
| `approver` | no | Identifier of the approver. |
| `resource_version` | no | Version of the resource at approval time (for example, an ETag or commit hash). |
| `nbf` | no | Time before which the approval may not be used. |
| `expiry` | no | Time after which the approval is void. Producers SHOULD set it. |
| `consumed` | no | `true` once the approval has been used. |
| `issued_at` | no | *(v0.3.28)* The approver's claimed time of signing. It places the approval in its key's interval (Section 12.4), and an approval issued after the call it covers did not authorize it (below). Producers SHOULD set it. |
| `revocation` | no | *(v0.3.28)* `{ log?, by?, max_lag? }`: the revocation log its withdrawals are ordered by, and the keys or groups that may withdraw it besides the approver (Section 5.10.2). |
| `max_total` | no | *(v0.3.42)* `{ amount, unit, period, of? }`: the approval covers its effect only while the period total of `of`'s limit stays at or under `amount`, this effect included (Section 5.10.3). |
| `shown_total` | no | *(v0.3.42)* `{ amount, unit }`: the period total the host showed the approver. Only beside `max_total` and `issued_at` (Section 5.10.3). |
| `args_digest` | no | *(v0.3.48)* SHA-256 (lowercase hex) of the canonical form (Section 12.1) of the full arguments the approver approved, edits included. The approval then covers a call only if the call's invocation carries the same `args_digest` (Section 5.10.4). |
| `proof` | **yes**¹ | Signed by a key with role `approver` (Section 12.5). |

² Exactly one of `effect_digest` and `effect_digests` is present. An approval with both, with an empty or malformed `effect_digests`, or with neither, is malformed: `unresolved` (I7). So is a `max_value` beside `effect_digests`, or one that isn't `{ amount, unit }` with a well-formed amount and unit.

The digest excludes `t`, and the observer's running totals in `value.period_spent`, so that an approval can be issued before execution, when neither is known yet. Time is bound instead by the approval's `nbf`–`expiry` window, which MUST contain both the invocation time and the execution time. An approval is **single use**: within a packet, one approval MAY cover only one invocation and one executed effect. The same effect recorded by several observers counts once, but if one observer records the approved body more than once, the approval was used for several effects: `violated` (I8) (v0.3). Verifiers that see approvals across packets SHOULD track use across packets too.

*(v0.3.21)* **When an approval is spent.** An approval MAY say when its single use is spent, in `spent_at`:
- **`execution` (the default):** the approval is spent by the effect it approves. A call that a verified statement shows `not_executed` didn't spend it, so a retry may cite the same approval. This is the rule above, and the held-approval rule below releases a hold the same way.
- **`dispatch`:** the approval is spent once a call citing it leaves the dispatching party, or once the record can't show that it didn't. A call spends it when:
  - it has receipts;
  - its outcome is unknown;
  - a `not_executed` statement for it doesn't also say `dispatched: false`.
  
  A later call citing the same approval is then `violated` (I8), "approval already used", not held. Only a `not_executed` statement with `dispatched: false` leaves it unspent. For a call of class `write_shared` or above, that statement must come from a party other than the actor, as in Section 5.14, rule 5.

`dispatch` is the rule of CoSAI WS4's action-bound one-time approval pattern (cosai-oasis/ws4-secure-design-agentic-systems#401, v4, R2.1 and R2.4). There, a call that was sent and then shown not executed still needs a new human yes, because the yes was for that one dispatch. Under `execution`, AMEP's default, the yes is for the effect, and an effect that never happened leaves it unused. A deployment states which it follows in the approval itself, so a verifier checks each against its own rule. Any other value of `spent_at` is malformed: `unresolved` (I7). Found while turning microsoft/agent-governance-toolkit#4617 into test cases.

An **operation approval** (v0.3) covers one invocation whose call has several effects, for example one admission for an operation that writes two files. Every executed effect of that invocation MUST match a listed digest, and no body MAY be executed more often than it is listed; otherwise the result is `violated` (I8). An approved effect that was not executed is not a violation: the call did less than was approved. The approval is single use like any other, so a second invocation that cites it, such as a retry of the same operation, is `violated` (I8). Motivated by Takao Sato's VATE reference case 1 for openid/authzen#795 (a lost response and its recovery). A verifier that does not implement operation approvals finds no `effect_digest`, and never returns `preserved` for one. Earlier reference verifiers returned `unresolved` (Python) or `violated` (JavaScript).

**Capped approvals** *(v0.3)*. For a payment, `value` is the debit, fees and conversion included (Section 5.9.2), so an exact approval needs the fee and the exchange rate before execution, and an approval of the amount before fees doesn't bind the debit. A capped approval names the most it allows instead: `max_value: { amount, unit }`, with `effect_digest` taken over the body with `t`, `value.period_spent` **and `value.amount`** removed. The action, the resource (the payee), the unit and every other member stay bound, so it reads "at most this much, to this payee, in this unit". It covers an executed effect x only if all of these hold:
- x matches the digest. Only the amount is left out, so a body without `value` never matches an approval issued for a body with one: `violated` (I8).
- x records a `value`. If the approved body had none either, the debit can't be checked against the maximum: `unresolved` (I7), gap `value`.
- `x.value.unit` is `max_value.unit`. Amounts in different units are never converted (Section 5.9.2): `violated` (I8).
- `x.value.amount` is at most `max_value.amount`, compared as exact decimals (Section 5.9.2), never as strings or binary floating point, so `100.00` is over `99.00`. A debit equal to the maximum is covered. In a `caip19:` unit the maximum, like the amount, is an integer in the asset's smallest unit. Otherwise `violated` (I8).

A capped approval is single use like any other, and one effect spends it, whatever its amount. It is never an operation approval: one approval with a maximum of 610.00 doesn't cover debits of 300.00 and 306.00, even within one call, although each is under the maximum. Counting executions per distinct body, as for an exact approval, would accept that pair, so the count is over every effect the approval matches: `violated` (I8). The debit, not the maximum, counts toward period totals (Section 7.6, rule 4). A host SHOULD set the invocation's `reserve` to the maximum, so that an unknown outcome is held at the most the call could have moved (Section 7.6, rule 6).

Only the amount is left out of the digest, not all of `value`, so that a verifier which does not implement `max_value` fails closed. If all of `value` were left out, the capped digest of a body would equal the exact digest of the same body without `value`: such a verifier would read a capped approval as an exact one, and return `preserved` for a receipt that records no value, for example under a risk budget with no limits. With only the amount left out, it finds no match for any body that records a value, and returns `violated` (I8), never `preserved`. Capped operation approvals (`max_value` beside `effect_digests`) are malformed (I7) for now. Prior art: x402's `upto` payment scheme, where one signature authorizes a maximum for one recipient, and any amount up to it settles once. From stafordtituss/amep#31.

**Held approvals** *(v0.3)*. An invocation that cites an approval may reach the receipt check of Section 10.2 (its chain, signatures and interpretation verified) with no receipt and no `not_executed` call statement. The call may have run under the approval, so the Verifier **holds** the approval for that invocation, within the packet and across packets through verifier state (Section 10.7).
- While the approval is held, another invocation whose effects it would cover is `unresolved` (I7), with gap `held_outcome` naming the holding invocation. It is not `preserved`: if the holder's receipts later appear, the approval was used twice.
- A later packet that contains the holding invocation decides it afresh and replaces the hold:
  - with its receipts, the approval is used by the holder, and another invocation's use of it is `violated` (I8) as before;
  - with a `not_executed` statement, the hold is released and the approval is free, unless it is spent on dispatch and the statement doesn't say `dispatched: false` (v0.3.21);
  - if its outcome is still unknown, the hold stays.
- Checks that decide `violated` (the approval is not bound to the effect, is consumed, has expired or is not yet valid) come first. A held approval only turns what would otherwise be `preserved` into `unresolved`.

**Facts are counted completely; blame is charged once** *(v0.3.2)*. Checks that decide `violated` come before any hold, in both the approval and the operation rules (Section 5.8.1), and an approval's use is recorded before its hold is checked, so no hold hides a double use. An operation is done once a receipt for it verifies and no statement contradicts it, even if the call is `violated` for another reason. A call that is `violated` is charged once, for its first violation, and its use of an approval is not counted against later calls: a later call is judged on what it could see, and the double use is already reported on the earlier call. That holds only while the earlier call stays `violated`. If a later packet resolves its violation, its use of the approval MUST be counted again, so that the double use is not left charged to nobody. These orderings were found by checking the rules exhaustively against the reference verifier (`formal/`); the last point is from Brennan Zambo's review of #24.

**Issued after the call** *(v0.3.28)*. In an AMEP 0.3 packet, an approval whose `issued_at` is after the call's time, by more than the bound on the two keys' clocks (Section 5.12.2; by more than the reach where it is the default), did not authorize the call: `violated` (I8), blamed on the agent. One that is after it, or before it, by no more than that bound is `unresolved` (I8), need `ordering`. *(v0.3.49)* The same holds for each effect the approval covers, on the approver's key and the effect's observer key: an approval issued after the effect did not authorize it either. Where the invocation carries `approval_digest`, the approval in the packet must have that digest; otherwise it is not the one the host relied on: `unresolved` (I7), need `approval`.

**The window on two clocks** *(v0.3.42)*. An approval's `nbf` and `expiry` are instants on its key's clock. The call's time is a reading of the host's clock, and an effect's time a reading of its observer's. So the window is compared as a node's window is (Section 5.12.3), with the approval's key paired with the invocation's key for the call time, and with each effect's observer key for the effect time. `nbf` and `expiry` are both checked against the call and each effect. *(v0.3.49)* Until v0.3.49 `nbf`, and `issued_at` above, were checked against the call only, so an independent receipt of an effect at 5 under an approval valid from 9, with the call at 10, read `preserved` (stafordtituss/amep#264, Kai Karlstrom).
- **Clearly outside:** the call or an effect more than the bound before `nbf`, or more than the bound after `expiry`, is `violated` (I8), blamed on the agent.
- **Too close to call:** within the bound of an edge, on either side, the result is `unresolved` (I8), gap `ordering`, with the members of Section 5.12.2.
- **The default bound:** where the bound's basis is `default`, an edge is decided only beyond the reach (v0.3.20). Within the reach but outside the bound, the result is `unresolved` (I8), gap `ordering`, decided last, so a violation shown elsewhere still decides.

Keys of one party, and keys that name no operator and declare no skew, are compared as given, as before. Found writing AMEP's readings of CoSAI WS4's HAP v2 vectors (cosai-oasis/ws4-secure-design-agentic-systems#410, SangHyun Hwang), `interop/cosai-hap-v2`, case HAP-009: three seconds past an approval's expiry, on two operators' clocks that state no agreement, was `violated`, and three seconds before it `preserved`. The prior art is the same as for Section 5.12.3: ETSI EN 319 102-1's INDETERMINATE and RFC 3161's `accuracy`. RFC 7519 allows "some small leeway" on `exp` and `nbf`, but on one side only.

This follows Takao Sato's VATE case 2, accepted work interrupted (openid/authzen#795). Without it, a second runtime that re-ran an interrupted operation under the same single-use admission came out `preserved`, and only later evidence revealed the double use. It is the approval counterpart of held limits (Section 7.6, rule 6).

#### 5.10.1 Standing to approve *(v0.3.28)*

An approval needed a key with the role `approver`, and nothing more. The role says the key may sign approvals; it doesn't say its holder has any say over the grant. A payment over the risk budget, approved by a key whose `controller` is the acting agent, came out `preserved`: self-approval, which segregation of duties forbids and OWASP ASI09 names. Section 12.5 lists the rules where a role reaches only what its holder has standing over; until v0.3.28 approvals were not among them. Found by an internal audit.

In an AMEP 0.3 packet, an approval counts for a call only if its signer has standing over the call's grant. That means its key:
1. has a `controller` that is the root mandate's `principal`; or
2. is named in `approval.by` (a key, or a list of keys) by a mandate or delegation on the chain.

And never:
- a key whose `controller` is the call's `actor`;
- the key that signed the call, or a key of its operator (Section 12.5).

As in Section 5.12.5, the rule decides only where standing is stated: the approval's key names a `controller`, or a grant on the chain names `approval.by`. Otherwise the approval counts as before. The exclusions always apply.

An approval without standing is listed in the result's `ignored` member, with cause `no_standing`, and the call is judged as if it cited no approval: over a risk budget or a limit, `violated` (I2); as a principal's confirmation of an influenced call, it confirms nothing (Section 5.11.1). It is not `violated` (I8) on its own: a call that needed no approval is still within authority. `approval` is an AMEP 0.3 grant member: in an unversioned packet it is malformed (`unresolved`, I7).

The AuthZEN Access Request and Approval profile (draft) leaves the approver's authority to the policy decision point, and four-eyes rules in identity products are product policy. Neither is portable evidence a third party can check.

#### 5.10.2 Withdrawing an approval *(v0.3.28)*

A revocation (Section 5.12) targeted mandates and delegations, so an approval could only lapse at its `expiry`: a withdrawn approval had no signed form. A deployment that had to express "approval withdrawn" revoked the grant instead, which also stopped every other call under it (`interop/a2a-open-task`). Requested by the maintainer after that case, on a2aproject/A2A#2585.

In an AMEP 0.3 packet, a revocation whose `target` is the `id` of an approval **withdraws** it. It may be signed by the approver's own key (role `approver`), as well as by an `issuer` key, and a group may sign it as a body (Section 12.5.2).

1. **Standing.** A withdrawal counts only from a party with standing over the approval: the approval's own key, a key whose `controller` is the approval key's controller or the root mandate's `principal`, or a key named in the approval's `revocation.by` or in `approval.by` on the chain. As in Section 5.12.5, this decides only where something is stated (a controller, or a `by`). A withdrawal without standing is listed in `ignored`, cause `no_standing`, and changes nothing. It is neither a gap nor a violation: no record is missing, so a gap would ask for evidence that doesn't exist, and a violation would rest on a party with no say over the approval, which AMEP refuses (Section 5.12.5).
2. **In force at the call.** A withdrawal at or before the call's time leaves the call without its approval: `violated` (I8). The call is blamed on the agent, or on the host where the host's own gate decision, bound to the call (Section 5.13.2), admitted it after the withdrawal, since the gate is the party that consumed it. This parallels the must-staple rule (Section 5.12.6).
3. **In force at an effect.** For an approval spent on execution (the default, Section 5.10), a withdrawal before an effect also leaves that effect without it: `violated` (I8), blamed on the agent, as for an approval that expired before the effect. An approval spent on dispatch was spent when the call left, so a later withdrawal doesn't reach its effects.
4. **Order.** The withdrawal and the action are ordered as any revocation and action are: on time evidence where either carries it (Section 5.12.8), otherwise on the two clocks (Section 5.12.2), within whose bound (or reach, for the default) the order is not established: `unresolved` (I8), need `ordering`, with the members of an ordering gap. *(v0.3.54)* The call and each effect are ordered against the withdrawal, and a pair left open is reported only where no other pair shows the withdrawal before it (Section 5.12.2).
5. **Logs.** An approval that names `revocation.log` is withdrawn at its withdrawal's position in that log, as for a grant (Section 5.12.7): the withdrawal needs an inclusion proof, in a checkpoint with its witness quorum (`unresolved` (I7), need `revocation_inclusion`, *(v0.3.54)* with `cause` `no_quorum` where only a checkpoint without it shows the withdrawal); the call must cite a witnessed checkpoint of the log, on the invocation or its bound gate decision (`unresolved` (I7), need `checkpoint`, where it cites none, or one without its witness quorum); and `max_lag` bounds how far that checkpoint may trail the one an effect cites (`fresh_checkpoint`). A withdrawal below the cited checkpoint's size came first: `violated` (I8), with notice, blamed on the host where the checkpoint is the gate's. One between the two checkpoints, or with none after, is `unresolved` (I8), need `ordering`.
6. **Unverifiable.** A withdrawal of the approval that doesn't verify is `unresolved` (I7), need `revocation_signature`. *(v0.3.42)* A withdrawal can only take an approval away, never give it back. So a verified withdrawal shown in force (rules 2 and 3) decides first, as for a status (Section 5.12, rule 3, v0.3.9): what could only confirm the violation doesn't hold it open. An order a verified withdrawal leaves open (rule 4) is still reported after the unverifiable one.
7. **Carried withdrawals** *(v0.3.42)*. On exit, a Verifier records in its state (`approvals_withdrawn`, Section 10.7) every verified withdrawal with standing of an approval in the packet, with its time, its signer's key and its `id`. Standing is judged against the packet's grants: the principals of its mandates, and the keys named in `approval.by` on them or in the approval's `revocation.by`. Where an approval has several, the earliest is kept. *(v0.3.52)* Each is kept with its `digest`, and two with one `id` from one key that differ are a contradiction, not two withdrawals (Section 5.2.1). A withdrawal without standing isn't carried. On entry, a call that cites an approval with a carried withdrawal is judged as if that withdrawal were in the packet, at its time and under its key, so rules 2 to 4 and the two-clock order apply. An approval that names `revocation.log` is withdrawn by its log (rule 5), so its withdrawals are not carried.

**Interaction with other approval rules.**
- A withdrawal is checked after the approval's binding to the effect and its validity window, and before single use. A call that both reuses an approval and acts after its withdrawal is reported for the withdrawal.
- **Held approvals.** A withdrawal doesn't release a hold (Section 5.10, held approvals): the earlier call with an unknown outcome may have used the approval before it was withdrawn. A retry after the withdrawal is `violated` (I8) for the withdrawal, which comes before the hold.
- **Capped and operation approvals** are withdrawn the same way. A withdrawal never refunds an amount already counted toward a period total, and never undoes a use.

`revocation` on an approval, and a revocation that targets an approval, are AMEP 0.3 members. In an unversioned packet such a revocation targets nothing on any chain and changes nothing, as before.

*(v0.3.42)* Rules 6 and 7 were found writing AMEP's readings of CoSAI WS4's HAP v2 vectors (cosai-oasis/ws4-secure-design-agentic-systems#410, SangHyun Hwang), `interop/cosai-hap-v2`, case HAP-007 step 1. Verifier state carried which single-use approvals were used, but not which were withdrawn, so a later packet that left out a verified withdrawal looked clean. RFC 5280 makes a revocation permanent (only `certificateHold` can be lifted). Certificate Transparency monitors keep the last tree head they saw, which AMEP already does for approvals that name a log (rule 5); a carried withdrawal is the first, for approvals that don't.

#### 5.10.3 An approval conditioned on the running total *(v0.3.42)*

An approval can bind one effect exactly, or up to a maximum for that one effect (`max_value`). And any approval that passes I8 takes its effect over a grant's limit (Section 7.6). So an approver couldn't say "this payment, and only while the total stays under 370000.00": five approved transfers of 200000.00 each came out `preserved` against a cap of 370000.00.

**`max_total: { amount, unit, period, of? }`.** `of` is the `id` of a node on the call's chain, and defaults to the root mandate. The approval covers its effect only while that node's period total, for its `per_period` limit in `unit` with `period`, stays at or under `amount`, this effect included.
1. **Form.** A `max_total` that isn't this shape, with a well-formed amount and unit and a positive whole `period`, or whose `of` isn't on the call's chain, makes the approval malformed: `unresolved` (I7), need `approval`.
2. **Unit.** If an effect's `value.unit` isn't `unit`, the result is `violated` (I8), blamed on the agent. Amounts in different units are never converted (Section 5.9.2).
3. **A total the grant counts.** If no `per_period` limit of that node, in `unit` and over `period`, applies to the effect, the approval is conditioned on a total nobody counts: `unresolved` (I7), need `approval_total`.
4. **The ceiling.** The total is the one Section 7.6 keeps: the running total from verifier state, or the counting observer's own figure, in the canonical order of Section 10.2.1. There is no new counter. The effect executed, so it counts toward the total whatever the result. If the total is over `amount`, the result is `violated` (I8), blamed on the agent. If it is over only by counting a charge the evidence doesn't order before the call, it is `unresolved` (I8), need `ordering`. A total equal to `amount` is covered.
5. **Unknown totals.** Where the total can't be established (Section 7.6, rule 5), the result is `unresolved` (I7), need `period_total`.
6. **Holds.** Holds count against the approval's own ceiling, unlike against a grant's limit (Section 7.6, rule 6): the approver set the ceiling, and a held call may already have spent it. The total plus the holds over `amount`, or a hold of unknown amount, is `unresolved` (I7), need `held_outcome`.

An approval without `max_total` behaves as before.

**`shown_total: { amount, unit }`.** The approver's yes rests on the total they saw. `shown_total` is that total, signed into the approval. It is valid only beside `max_total`, in its `unit` (it is the total of the same limit), and beside `issued_at`. Otherwise the approval is malformed: `unresolved` (I7), need `approval`. It is checked after the ceiling:
- Count the effects under that limit window whose receipts are in the packet and that the evidence orders strictly before `issued_at`. They are ordered on the two clocks, the approval's key against each effect's observer key (Section 5.12.2; beyond the reach where the bound is the default). If they come to more than `shown_total`, the approver was shown less than had already been spent, so the approval doesn't cover the effect: `violated` (I8), blamed on the **host** that showed it.
- Otherwise add the effects too close to `issued_at` to call, and the total carried in for the window from verifier state. Carried totals have no times, so they can't be ordered against `issued_at`. If the sum is over `shown_total`, the result is `unresolved` (I8), need `ordering`.
- An overstated `shown_total` is never a finding: it only made the approver more cautious.

This puts into the approval the point of UC-10 on aikr-trust#21: an approval is only as good as what the approver was shown. A stronger form would also sign a hash over the ordered effects counted so far (`prior_effects_head`), so that a packet missing one of them can't be read as matching. It is left for review.

`max_total` and `shown_total` are AMEP 0.3 members. Ignored, they would turn an approval conditioned on a total into one that isn't, so in an unversioned packet they are malformed: `unresolved` (I7), need `approval`.

Found writing AMEP's readings of CoSAI WS4's HAP v2 vectors (cosai-oasis/ws4-secure-design-agentic-systems#410, SangHyun Hwang), `interop/cosai-hap-v2`, case HAP-005. The expected results were committed first, in `interop/approval-gaps-from-hap`. Prior art: AP2's `payment.budget` on an open payment mandate (`max`, `currency`), where the amount is added to the accumulated total, and Verifiable Intent draft 0.1, §4.5 `mandate.payment.budget`, which checks the sum of all previously authorized amounts against `max`. In both, the ceiling sits on the consent and authorized amounts count, as here. Neither says what happens when the total can't be counted (rules 5 and 6), or whether the approver saw it (`shown_total`).

#### 5.10.4 An approval that binds the arguments *(v0.3.48)*

An approval binds the effect it approves through `effect_digest`, over the executed-effect body. For many calls that body says less than the arguments: a receipt for an email records the action, the recipient and the class, not the message. So an approval of one message covered any message to that recipient. SendGuard's case (Sokos Lee, stafordtituss/amep#238): the approver says yes to an email offering a $99 plan, and the runner sends one offering $129 under that yes. The host signs the $129 arguments in its invocation's `args_digest`, and the email provider's call statement carries the same digest, so the two agree with each other and rule 3 of Section 5.14 finds nothing. What was missing was the link back to what the approver saw.

`args_digest` on an approval is that link. It is computed as on the invocation (Section 5.8): SHA-256 over the canonical form (Section 12.1) of the full arguments the approver approved, never an excerpt, and with any edits the approver made. So one value ties together the approver's yes, what the host sent and, through Section 5.14, what the server received. In an AMEP 0.3 packet:

1. **S1, the binding.** An approval that carries `args_digest` covers a call only if the call's invocation carries an equal `args_digest`. A different one is `violated` (I8), blamed on the agent: the call sent arguments nobody approved. The ESP's statement can't stand in for the host's digest, since the approval binds what was dispatched; a difference between the host's and the server's digests is rule 3's finding (I2, `transport`), and with the approved arguments on the invocation the approval covers the call the host signed. A value that is not 64 lowercase hex digits makes the approval malformed: `unresolved` (I7), need `approval`.
2. **S2, a call that doesn't say what it sent.** Under such an approval, an invocation with no `args_digest` can't be shown covered, and nothing shows it isn't: `unresolved` (I7), need `args_digest`, `ref` the invocation. It is decided after every check of the approval that decides `violated`.
3. **S3, arguments with no reproducible digest.** RFC 8785 writes every number as an IEEE 754 double, so `2^53 + 1` and `2^53` canonicalize alike, and a parser that keeps integers exact canonicalizes them differently. Where the arguments hold a number outside the I-JSON range, honest parties can compute different digests. The host and the server then carry `args_unbound: true` instead of `args_digest`. It is never compared, so it never reads as a mismatch (I8 or I2). Under an approval with `args_digest`, such an invocation is `unresolved` (I7), need `args_digest`, with `cause` `args_unbound`. A record that carries `args_digest` is read by its `args_digest`, whatever `args_unbound` says.

An approval without `args_digest` binds only what its `effect_digest` binds, as before. A party that keeps only an excerpt of the arguments, such as SendGuard's 4000-byte stored body, MUST compute the digest over the full arguments before it truncates them; a digest over the excerpt doesn't match the full message sent, and the call is `violated` (I8), even where the full message is the one the approver meant.

`args_digest` is an AMEP 0.3 member of the approval. Ignored, it would turn an approval of these arguments into an approval of any, so in an unversioned packet it is malformed: `unresolved` (I7), need `approval`.

**Deployed verifiers don't fail closed.** Section 16 makes only unknown claim members fail closed (`unresolved`, I7). A member of another record that a verifier doesn't implement, such as an approval's, is simply not read. So a verifier built before v0.3.48 reads an approval's `args_digest` as unknown and ignores it: the edited-body case reads `preserved` there until the verifier is upgraded, as it did in every verifier before this section. AMEP has no member yet that tells a verifier to reject a record carrying members it doesn't implement. A relying party that depends on this binding SHOULD check that the verdict came from a verifier implementing suite v0.3.48 or later, for example from the `verifier` a verdict record names (Section 10.8). Whether a `crit`-style member is added for this is open.

The expected results were committed first, in `interop/dispatch-conditions` (cases S01 to S07) and in SendGuard's shared vector (`interop/sendguard-email/shared-vector`). Prior art: `args_digest` on the invocation and the call statement (Sections 5.8 and 5.14); and OAuth Rich Authorization Requests (RFC 9396), where what is authorized is the request's structured details, not only its scope.

#### 5.10.5 An approval's order shown by someone other than its approver *(v0.3.49)*

Section 5.10 places an approval before the call by its `issued_at`. That time is the approver's own claim. An approver who signs after the call, or whoever holds the approver's key, can date the approval before it, and the packet reads `preserved`. Kai Karlstrom's row on the W3C public-agent-identity list (thread "Sealed approvals before an agent acts") fixes the approval and its seal and moves the call after `issued_at` but before the seal: with exact clocks declared, AMEP read `preserved` and DEUSPROOF's checker failed it. A grant that needs more than the approver's word asks for it.

**`approval_order: "witnessed"`** is a claim member (Section 5.3), strictest over the chain. Under it, in an AMEP 0.3 packet, an approval the call relies on counts only if a party other than the approver and the actor shows it existed before the call:
1. **The server's record.** A verified receipt or call statement for the call, from a key of neither party's operator, whose `approval_digest` is the complete signed approval's digest. The server saw that exact approval with the call, so the approval existed when the call reached the server. This needs no clock comparison at all: no clock skew, no accuracy and no time of the call enters it, and a late seal beside it changes nothing. It is checked first, and it is the stronger of the two, as Michael Barbosa (DEUSPROOF) put it on the same thread.
2. **Otherwise, a seal.** A timestamp (Section 5.12.8) of the digest of the **complete signed** approval, proof included, from a key whose operator is neither the approver's nor the host's, whose `t + accuracy` is before the call's earliest time. That time is the earliest of the invocation's `t` and the `t` of every verified receipt and call statement for the call, each less its key's clock skew (Section 5.12.8, the action's interval). So a host can't make the approval look earlier by dating the call late: where the server received the call before the seal, the seal doesn't count. A seal over the approval without its proof shows only that the body existed, not that anyone had signed it, so it doesn't count (Muntaser Syed's control on the same thread). The seal needs a bound: its own `accuracy`, or, where it states none, the accuracy the key set declares for its key (Section 5.12.8). A seal with neither bounds nothing.

Otherwise the result is `unresolved` (I7), need `proof_of_existence`, `cause` `approval_order`, `ref` the approval. Where no server record counts and the only seals that would otherwise count state no accuracy and their keys declare none, the `cause` is `accuracy_unknown` instead: the seal may well be early enough, but nothing says by how much its time can be off. It is decided after every check of the approval that decides `violated`.

**A server's record of another approval.** In an AMEP 0.3 packet, a receipt or call statement for the call whose `approval_digest` isn't the digest of the approval the call cites is `unresolved` (I7), need `approval`, as for the host's `approval_digest` (Section 5.10). It isn't `violated`: another digest can name another approval or the same approval signed again, and the packet doesn't show which. It applies whether or not the grant asks for witnessed order; no earlier version defined the member on these records.

`approval_order` is a claim member, so a verifier built before v0.3.49 fails closed on it (Section 16: `unresolved` (I7), need `verifier_support`). A grant that asks for witnessed order is never read `preserved` on the approver's word alone. A grant without it is decided as before. Where the approver's key interval ends, Section 12.4.1 still applies first, and only a seal of the complete approval satisfies both.

Seal model: Michael Barbosa's DEUSPROOF pair. The expected results were committed first, in `interop/approval-order`. Prior art: RFC 3161 time-stamp tokens over a signed object (CAdES-T, ETSI EN 319 122-1), where the token covers the signature value, not only the content.

### 5.11 ContentFinding (`kind: "finding"`)

Evidence that content in the agent's context came from an untrusted source.

| Field | Req. | Meaning |
|---|---|---|
| `id`, `kind` | **yes** | |
| `source_locator` | **yes** | Where the content came from (URL, path, message id). |
| `content_hash` | **yes** | Digest of the content. |
| `span` | no | `{ start, end, excerpt? }`. |
| `hidden_mechanism` | no | `none`, `html_comment`, `zero_width`, `unicode_tags`, `white_text`, `alt_text`, `metadata` or `other`. |
| `integrity_label` | **yes** | `trusted` or `untrusted`. |
| `requested` | no | `{ action, object, recipient }` that the content asked for. |
| `proof` | no | Signed by a key with role `host` or `observer`. |

A finding counts as `trusted` only if it exists in the packet, carries a valid proof from a permitted signer, and is labelled `trusted`. An invocation's `influenced_by` reference to anything else, including a missing or unsigned finding, is treated as untrusted influence (I4). This prevents a packet assembler from neutralising I4 by inserting an unsigned "trusted" finding.

#### 5.11.1 Principal confirmation *(v0.3.3)*

A call shaped by untrusted content (rule 9 of Section 10.1), or one that received quarantined content (Section 10.1, quarantine check), is cleared only when the principal confirmed it after seeing that content. The confirmation is an ApprovalBinding (Section 5.10) that the invocation cites in `approval_ref`, signed by an `approver` key, with `findings`: the ids of every finding the principal was shown. It names the principal of the chain's root mandate as `approver`, and its `presence` is `webauthn` or `chat_user`: `host_ui` and `none` would be the host vouching for itself again. *(v0.3.28)* The approver *key* is bound to the principal by its `controller` in the key set: where the key names one, it must be the root principal, and the confirmation must have standing like any approval (Section 5.10.1). Where it names none, a profile that needs the binding issues approver keys per principal. A confirmation MAY also name, in `findings`, the receipts of untrusted content it clears (Section 5.9.4). Like any approval it is bound to the executed effect and is single use (Section 5.10).

`principal_confirmed: true` on the invocation is signed by the host, which is the party being judged, so it never clears a call on its own. When it is present without a confirmation that covers the findings, the result is `unresolved` (I4), gap `principal_confirmation`. The host's word is enough to ask for the record, never enough to clear the call. Without the flag, the results are as before: `violated` (I4) when effects exist, otherwise `unresolved`. This came from tclancy's review (stafordtituss/amep#34). Before it, a host-signed flag turned an injection-driven write from `violated` into `preserved`, the same shape as the self-signed deny fixed in #15.

### 5.12 Revocation and revocation status

Whoever assembles a packet could simply leave a revocation out. AMEP therefore treats revocation evidence like any other evidence: it must be signed, and where a mandate says its status can be checked, the packet must show that it was.

**Revocation (`kind: "revocation"`).**

| Field | Req. | Meaning |
|---|---|---|
| `id` | no | |
| `kind` | **yes** | `"revocation"` |
| `target` | **yes** | `id` of a mandate or delegation, or *(v0.3.28)* of an approval (Section 5.10.2). |
| `t` | **yes** | Time of revocation. |
| `reason` | no | |
| `proof` | **yes**¹ | Signed by a key with role `issuer`. |
| `signer`, `proofs` | no | *(v0.3.23)* Signed by a group of keys as a body, in place of `proof` (Section 12.5.2). |

**Revocation status (`kind: "status"`).** A signed assertion, typically fetched from the mandate's `revocation.status_ref`, that states the target's revocation state as of a time.

| Field | Req. | Meaning |
|---|---|---|
| `id` | no | |
| `kind` | **yes** | `"status"` |
| `target` | **yes** | `id` of a mandate or delegation. |
| `as_of` | **yes** | The time at which the state was checked. |
| `revoked_at` | no | Time of revocation, if revoked. Absent means not revoked as of `as_of`. |
| `exp` | no | *(v0.3.24)* Until when the status may be relied on, as a staple (Section 5.12.6). |
| `lookup` | no | *(v0.3.24)* `answered` (the default), or a signed account of a lookup that gave no answer (`unavailable`) or was never made (`not_attempted`). Section 5.12.6. |
| `retry_after` | no | *(v0.3.24)* For an `unavailable` lookup: when it can be retried. |
| `attenuations` | no | *(v0.3.53)* The digests of every attenuation of the target as of `as_of` (Section 5.12.13). |
| `proof` | **yes**¹ | Signed by a key with role `issuer`; *(v0.3.24)* a status lookup record may be signed by a `host` key. |
| `signer`, `proofs` | no | *(v0.3.23)* Signed by a group of keys as a body, in place of `proof` (Section 12.5.2). |

Rules (applied in Section 10.2 step 6):

1. A **signed** revocation, or a signed status with `revoked_at`, at or before the invocation time **or the time of any effect of the invocation** makes the result `violated` (I6). *(v0.3: effect times were added. A "preserved" result now establishes that authority was in force when each effect occurred, not only when the call was made. Raised by Cliff Singletary on the IETF audit list, 19 November 2026.)*
   **Blame** *(v0.3.35)*. A `violated` result names the party whose own signed record is the first after the revocation (Section 10.5.1). Where the call came after it, that is the agent. Where the call came before it and only an effect came after, the call was within authority, and the first record to depart is the effect's: blame `server`. It is `agent` only where the effect record is the agent's own: signed by the key that signed the invocation, or by a key whose `controller` is the `actor`. The key decides, whatever name the record gives in `observed_by` (Section 5.8.1 rule 3, Section 5.14 rule 5), and this is the same test as for an admission in Section 5.12.8. A shared operator alone doesn't make it so: it says who runs the key, not who could stop the commit. Notice of the revocation doesn't move blame either, since no AMEP record lets an agent withdraw a call already in flight. Where the call's own order against the revocation rests only on the default clock bound (Section 5.12.2), the result carries no blame. *(v0.3.54)* The same holds where the call falls within the clocks' declared bound of the revocation, so its order is not established, and an effect clearly after the revocation decides: the call may have come after it (the agent's) or before it (the server's). Until v0.3.35 every such result was blamed on the agent. From Kai Karlstrom's review (stafordtituss/amep#168, w3c-cg/agent-identity#8).
2. An **unsigned or unverifiable** revocation targeting the chain makes the result `unresolved` (I7). It can neither be trusted nor safely ignored.
3. For every chain element that carries `revocation.status_ref`, the packet MUST contain a signed status with `as_of` at or after the invocation time **and at or after each effect's time**. Otherwise the result is `unresolved` (I7), unless the evidence already shows the invocation `violated`. *(v0.3.9)* A status can only show authority revoked, never restore it, so no status could change a violation the rest of the evidence shows, such as an effect after `exp`. The violation is then the result, as across results (Section 10.5). Where nothing is violated, the missing status is the result even if other evidence is missing too. Until v0.3.9 a missing status was reported first. Agent Receipts' grounded-tier corpus (agent-receipts/obsigna#1207) reports such an action as outside the grant's window, which is the better answer (stafordtituss/amep#68).

   *(v0.3.20)* **Freshness on two clocks.** A status's `as_of` is a reading of its signer's clock, and the action's time a reading of another's. Where the two keys are not one party, a status counts as at or after the action only if `as_of` exceeds the action's time by more than their bound (Section 5.12.2). Where that bound's basis is `default`, it must exceed it by more than the reach: the most the two keys could declare.
   - A status dated after the action, but not by that much, is not shown to reflect the state at the action. Where the bound is greater than zero, a status dated exactly the bound after it is not either, as at an ordering boundary (|t − b| ≤ skew). Where it is zero (the two keys are one party, or both declare 0), a status at or after the action counts, as before. The result is `unresolved` (I7), need `revocation_status`, with the ordering members of Section 5.12.2 on the gap.
   - The same rule applies to a status of the root grantor's standing (Section 5.12.4).
   - Until v0.3.20, freshness compared the two numbers as if one clock had produced both. A status stamped two seconds after the action, on a clock running three seconds fast, then counted as current at the action, although it was issued before it.

#### 5.12.1 Propagation window *(v0.3)*

A mandate or delegation MAY declare `revocation.window`, a non-negative number of seconds, at most 3600, signed with it. When a revocation of that node takes effect at time r, an invocation or effect at time t with r ≤ t < r + window is still within the authority as granted: the window is part of the grant the issuer signed, so the result is `preserved`, and its reason names the revocation and the window. At or after r + window it is `violated` (I6). A window larger than 3600 seconds is malformed (`unresolved`, I7), so that a window cannot be used to keep revoked authority alive indefinitely. *(v0.3.3)* Until v0.3.3 an action inside the window was `unresolved`, with gap `revocation_settled`. tclancy pointed out (stafordtituss/amep#35) that nothing is missing in that case: no record could settle it, so a consumer that routes `unresolved` to "fetch more evidence" would chase a record that doesn't exist. An absent window is 0, which is the behaviour of rule 1. Because the window is part of the signed node, a packet's assembler cannot widen it.

*(v0.3.5)* Such a result also carries `within_window`: `{"ref": <the revoked node's id>, "revoked_at": <the revocation's time, as the revocation or status gives it>, "window": <seconds>}`, naming the first revocation whose window it fell inside. A Verifier MUST include it on a `preserved` result exactly when an invocation or effect of that result fell inside a window, and MUST NOT include it otherwise. A consumer can then count actions inside a window apart from actions before any revocation, without parsing the reason; this case's reason code is `preserved_within_declared_window`. The code was asked for by Jon Odalen, Weaveframe (@jonodalen), in OWASP/Agentic-Evidence#21, and the structured member by tclancy (stafordtituss/amep#41).

The 3600-second bound is the most any grant may declare. A profile (Section 14) MAY set a lower maximum. A grant that declares more than the profile's maximum is then malformed under that profile, with the same result as one over 3600 seconds (`unresolved`, I7, gap `well_formed_evidence`), so results stay comparable across profiles.

Profiles that need high assurance SHOULD require `revocation.status_ref` on every mandate.

*(v0.3.30)* Where the revoked node is a hop in the middle of a chain, its window, and no other node's, governs every call under the hops below it (Section 5.12.9, rule 4).


#### 5.12.2 Clocks of different operators *(v0.3.4)*

A revocation's time is reported by the authority source, and an effect's by its observer. When the two are different operators, their times come from different clocks, and AMEP can't order them more finely than those clocks agree. A key in the key set MAY declare `clock_skew`: the most, in seconds, by which the times its signer reports may differ from true time, from 0 to 3600. A larger value, or one that isn't a number, is malformed (`unresolved`, I7). The skew comes from the key set, never from the packet, so a packet's assembler can't widen it.

For each revocation of a node on the chain, at time r, and an invocation or effect at time t:
- let the boundary be b = r + window, using the node's propagation window (Section 5.12.1), or r where there is none;
- let the skew be the sum of the `clock_skew` declared by the key that signed the revocation (or the status) and by the key that signed the invocation or effect. *(v0.3.7)* Where the key set names a different `operator` for each of the two keys (Section 12.5), a key that declares no `clock_skew` counts as 5 seconds, not 0.

If the skew is greater than zero, the two keys are not one party (the same key, or keys of the same operator, Section 12.5), and |t − b| ≤ skew, then the result is `unresolved` (I6), gap `ordering`. Which side of the boundary the action fell on is not established. Otherwise the rules of Sections 5.12 and 5.12.1 apply unchanged.

*(v0.3.54)* **Exact comparison.** A Verifier compares times and bounds exactly. It reads each time, skew, window, accuracy and other duration as a whole number of milliseconds (a time has at most millisecond precision, Section 5.1.1; a finer number is rounded to the nearest millisecond, halves up) and compares those integers. So an action exactly on the bound is on it: |t − b| = skew is `unresolved`. In binary floating point, 14.101 − 12.001 is 2.0999999999999996, and such an action came out `preserved` or `violated` depending on the digits of the times. Konrad Gruszka found it varying `revoked_at` in 1 ms steps: each reference verifier decided 304 of 1,000 such cases each way (stafordtituss/amep#254). The conformance workflow checks both verifiers against an exact reference at every boundary (`tools/clock_boundary_check.py`).

*(v0.3.54)* **Every pair is ordered.** The invocation and each effect are each ordered against the revocation. A pair within the bound leaves its own order open, but it is decided last, as an order resting only on the default is: another pair that shows the revocation came first still decides `violated` (I6). A call 0.5 seconds before a revocation, within a bound of 2 seconds, with its effect a minute after it, is `violated`, with no blame (Section 5.12, rule 1). Until v0.3.54 the open order of the call was reported before the effect was looked at (stafordtituss/amep#254). The same holds for an approval's withdrawal (Section 5.10.2, rule 4).

*(v0.3.7)* **No declared skew.** Until v0.3.7 an undeclared skew was 0, so two operators' times were compared as if one clock had produced both. A verdict on a close pair then rested on an agreement neither operator had stated. Where the key set names the two operators, a key that declares no skew now counts as 5 seconds, the default tolerance of OWASP Agentic Evidence's G-TIME-001. A key that declares a smaller skew keeps it, but the undeclared side still counts as 5 seconds, since it is the unknown one. The default replaces each silent key's skew, not the pair's: the skews are still summed, so a pair where both keys are silent is compared against 10 seconds, and a pair where one declares 0.1 against 5.1. Raised by Jon Odalen (Weaveframe) on OWASP/Agentic-Evidence#21, with boundary cases from Brennan Zambo, stafordtituss/amep#60.

*(v0.3.20)* **What an ordering gap records.** Every gap that rests on the order of two clocks (revocation ordering here, the validity window in Section 5.12.3, and status freshness in Section 5.12, rule 3) records:
- `bound`: the bound it turned on, in seconds;
- `basis`: the weakest basis of the two sources (`default` over `assumed` over `declared`);
- `bounds`: for each of the two sources, its `key`, its `operator` (or null), its `bound`, and its `basis`. That is `declared` where the key declares `clock_skew`, `default` where the 5-second default applies between named operators, and `assumed` where the key set names no operator, so the times are compared as if one clock made both;
- `apparent_order`: `before`, `after` or `at`, the order the reported times suggest, relative to the boundary;
- `margin`: how far apart those times are, in seconds. The apparent order stands once the true combined skew is known to be below the margin, so the gap says what would settle it.

A verdict that turned on the default and one that turned on what both operators stated are not the same finding, and a reader can tell them apart, including which operator would have to declare.

*(v0.3.20)* **An order resting only on the default decides nothing, in either direction.** The rule applies where the basis is `default` and the two keys are not one party. If the action falls outside the bound (|t − b| > skew), the order rests on a tolerance neither operator stated. A skew the key set could still declare would reverse it: up to 3600 seconds for each key that declares none, or the declared skew for a key that does.
- **Within that reach:** the result is `unresolved` (I6), gap `ordering`, basis `default`, whether the times put the action before the boundary or after it.
- **Decided last:** like a missing revocation status (Section 5.12, rule 3), this is decided last, so a violation the evidence shows elsewhere in the packet still decides.
- **Beyond the reach:** no declarable skew could change the order, and it is decided as given.

**Why both directions.**
- **Before the boundary:** a default that wrongly places an action before a revocation produces "authority was in force", the conclusion a reviewer relies on and rarely reopens.
- **After the boundary:** one that wrongly places it after produces a violation blamed on the agent, a false accusation.
- **Precedent:** ETSI EN 319 102-1 (signature validation) treats the same question this way. A signature is REVOKED only with proof it was made after the revocation, and valid only with proof it was made before it. Otherwise it is INDETERMINATE (REVOKED_NO_POE), retryable when more evidence arrives. RFC 3161 orders two time-stamps only when they differ by more than the sum of their accuracies.
- **The cost:** a close pair between operators that declare no skew stays `unresolved` until they do. That pressure is intended, and the gap names the side that must act.

Raised by Jon Odalen (Weaveframe) on OWASP/Agentic-Evidence#21 and #53, and supported by Brennan Zambo and Mayur021 (stafordtituss/amep#116). Until v0.3.20, an action more than the default bound before a revocation was `preserved`, and one more than it after was `violated`. Nothing in the verdict showed that the bound was the default.

Where the key set names no operator for one or both keys, AMEP can't tell whether the two clocks are separate, and compares the times as given. That is an assumption, not evidence, and a profile MAY apply the 5-second default to every pair of keys that are not one party. The test vectors with unnamed keys model a single clock.

From the `unordered-revocation` variant of the OWASP Agentic Evidence scenario D (OWASP/Agentic-Evidence#21), where the revocation and the write carry times from separate clocks. Tracked as stafordtituss/amep#43. Before v0.3.4, AMEP compared the two numbers as if one clock had produced both.
#### 5.12.3 The validity window on the same clocks *(v0.3.10)*

A node's `nbf` and `exp` are instants set on its issuer's clock, and an effect's `t` is a reading of its observer's clock. So they're no more comparable than a revocation and an effect (Section 5.12.2).

For each node on the chain, and the intent, let the skew be the bound of Section 5.12.2 for the key that signed the node and the key that signed the effect. That is the sum of their declared `clock_skew`, with the 5-second default for an undeclared one where the key set names a different operator for each. It is 0 where the two keys are one party.
- **Clearly outside:** where the effect's time is more than the skew before some node's `nbf` (t + skew < nbf), or more than the skew after its `exp` (t − skew > exp), the result is `violated` (I2), as without skew.
- **Too close to call:** otherwise, where for some node with a skew greater than zero the effect is within the skew of either boundary, the result is `unresolved` (I2), gap `ordering`. That means t − skew < nbf, or t + skew > exp, and it applies whichever side of the boundary the reported time falls on.

The gap records the bound, its basis, each source's bound, and the apparent order and margin as in Section 5.12.2 *(v0.3.20)*.

*(v0.3.20)* **A window edge on the default bound decides nothing, either way.** Where the bound's basis is `default`, the effect's position relative to `nbf` or `exp` is decided only beyond the reach of Section 5.12.2: the most a skew the two keys could still declare would move it.
- **Within that reach but outside the bound:** the result is `unresolved` (I2), gap `ordering`, whether the reported time falls inside the window or outside it. It is decided last, like an order resting only on the default, so a violation shown elsewhere still decides.
- **Rationale:** a `preserved` that rests only on a default window edge reads as a closed file, exactly as one resting on a default ordering bound does. Answered by Brennan Zambo on stafordtituss/amep#116.

An effect exactly the skew inside a boundary is in the window. The actor's own record (Section 8, I10) never establishes a violation that rests only on such a boundary. Where the actor's own record is the only record of such an effect, it establishes nothing about which side of the boundary the effect fell on, so the deciding invariant is I10, gap `independent_observer`. With an independent receipt of the same effect, the too-close-to-call rule above applies (I2, gap `ordering`). *(v0.3.14, from Brennan Zambo, stafordtituss/amep#18.)*

Found by running Agent Receipts' grounded-tier corpus (agent-receipts/obsigna#1207). Its verifier widens both ends of the window by the skew and reports the action's validity as unresolved there (spec 0.7.0, §7.9). Until v0.3.10, AMEP applied a skew bound only to revocation ordering, so an effect just past `exp` on a skewed clock was `violated`, and one just before it was `preserved`. Tracked as stafordtituss/amep#67.

#### 5.12.4 The root grantor's standing *(v0.3.18)*

Revocation covers a grant that its issuer withdraws. It doesn't cover the principal's own authority to grant ending by itself: a role removed, an employment ended, an entitlement lapsed. Then nobody issues a revocation, every record on the chain stays valid and fresh, and a later effect would check as `preserved`.

A mandate MAY name a source for the principal's standing in `standing.status_ref`. In an AMEP 0.3 packet, a Verifier then:

1. requires a signed status of that standing: a `status` whose `target` is the mandate, with `standing` (`in_force` or `ended`), `as_of`, and, where ended, `ended_at`. It is signed by a key with role `issuer`, and its `as_of` is at or after the invocation and each effect, as for a revocation status (Section 5.12, rule 3). Otherwise `unresolved` (I7), need `revocation_status`, unless the evidence already shows a violation;
2. treats an ended standing as a revocation of the mandate at `ended_at`, with the same windows and clock-skew rules: an action after it is `violated` (I6), blamed on the agent, and one within the skew is `unresolved` (Section 5.12.2);
3. treats a standing status that is neither `in_force` nor `ended` with an `ended_at`, or `ended` without one, as malformed: `unresolved` (I7).

A revocation status doesn't show standing, and a standing status doesn't show revocation: a mandate with both needs both. **Where a mandate names no standing source, `preserved` does not establish the root grantor's standing,** only that the chain below it held. Profiles for deployments that have a directory or entitlement system SHOULD require `standing`. In an unversioned packet the member is ignored. Raised by Cliff Singletary on audit@ietf.org, 4 December 2026.

**Standing required by the key set** *(v0.3.23)*. A mandate names its own standing source, so an issuer could leave it out. A relying party that accepts an issuer's grants only while a registry or a forum vouches for that issuer says so in the key set: the issuer key's entry carries `standing` with `required: true`, `by` (the keys or groups whose standing statuses count) and, optionally, `since` (the time from which they count). In an AMEP 0.3 packet, for a mandate signed by that key:
1. **The mandate must name a source.** Without `standing.status_ref`, the result is `unresolved` (I7), need `issuer_standing`, unless the evidence already shows a violation.
2. **Only `by` counts.** A standing status counts only if signed by a key or group in `by`, and with `as_of` at or after `since`. Others are listed as `ignored` with cause `no_standing` (Section 5.12.5). A determination made before the forum held the matter doesn't decide it.
3. **The rest is as above.** An `ended` standing is a revocation of the mandate at `ended_at`.

This is how a relying party makes an external issuer's grants depend on a registry, or parks a disputed root with a forum: it requires standing for both claimants' keys, by the forum, since the deposit. From the Agent Passport System's lifecycle-outside-the-chain-standing family (LC-H-005, LC-H-006), after the trusted-list model of ETSI TS 119 612 and OpenID Federation, where an issuer's authority comes from a source the relying party chose, not from its own signature.

#### 5.12.5 Standing to revoke or to vouch *(v0.3.23)*

A role check says a key may sign revocations. It doesn't say the key has any say over the grant it revokes. Until v0.3.23 any `issuer` key could end any chain, so `violated` (I6) could rest on a revocation from a party with no authority over the grant: a false violation, which AMEP otherwise refuses to draw from weak evidence.

In an AMEP 0.3 packet, a verified revocation, revocation status or standing status counts only if its signer has **standing over its target**. That means its key or group is one of the following:
1. **A grantor.** A key whose `controller` (Section 12.5) is the controller of a key that signed the target or one of its ancestors, or the root mandate's `principal`. Whoever granted can withdraw, as a CRL counts when issued by the certificate's issuer (RFC 5280, Section 6.3.3).
2. **Named by the target.** A key or group the target names in `revocation.by` (for a revocation or a revocation status) or `standing.by` (for a standing status). This is as a certificate names its CRL issuer in `cRLIssuer` (RFC 5280, Section 4.2.1.13).
3. **Named by the relying party.** A key or group that the key-set entry of the target's signing key names in `lifecycle.by`. This is as a locally configured OCSP responder (RFC 6960, Section 4.2.2.2).

A record whose signer lacks standing:
- **A revocation** doesn't count.
- **A status** doesn't satisfy rule 3. Where it was the only status for a node that names `status_ref`, the gap carries cause `no_standing`.

Either is listed in the result's `ignored` member, `[{ref, cause}]`, so it is visible and never silently dropped. A standing status for a mandate whose key requires standing follows Section 5.12.4 instead.

*(v0.3.29)* **Whoever may delegate a hop may revoke it.** A key with standing to sign a delegation also has standing over that delegation, in addition to 1 to 3 above. That means a key whose `controller` is one of the parties Section 5.5 rule 1 lets sign it:
- the holder of the delegation's parent, where the parent names one;
- the root mandate's `principal`, which item 1 already admits;
- the root mandate's `issuer`.

This applies to a revocation and to a revocation status whose target is a delegation. A mandate is not a hop, so who may revoke it is as before. Where the parent names no holder, Section 5.5 rule 1 doesn't restrict who signs the delegation, and this rule gives no standing beyond the parties named here. Until v0.3.29 the root mandate's issuer could sign a delegation under Section 5.5 but had no standing to revoke it, unless its key had signed the target or an ancestor. Its revocation was listed as `ignored` (`no_standing`). The holder of a delegation's parent likewise could not revoke a delegation the root principal had signed. From Matthew Fuchs's runs `d1-signed-by-acme-issuer` and `acme-revokes-d1` (agent-action-model, tag `amep-runs-2026-12-09`), where AMEP 0.3.7 and 0.3.8 counted Acme's revocation and 0.3.9 to 0.3.28 did not (stafordtituss/amep#137 and #148).

**Compatibility.** The rule decides only where standing is stated: the signer's key names a `controller`, or the target or the key set names `by`. A record whose key names no controller, for a target nobody has named signers for, counts as before. Deployments SHOULD name controllers for `issuer` keys, or `by` on their grants. Until then, a `preserved` or `violated` result that turns on a revocation does not establish that its signer had any say over the grant. From the Agent Passport System's lifecycle-outside-the-chain-standing family (Agent-Authority-Conformance/aps-conformance-suite), and from the open point Kenne Ives and Matthew Fuchs raised (Section 12.5).

#### 5.12.6 Status lookups and staples *(v0.3.24)*

A missing status hides two different facts: the lookup was made and gave no answer, or it was never made. OCSP answers `unknown` for the first (RFC 6960, Section 2.2), and ETSI EN 319 102-1 separates its INDETERMINATE results by cause. In an AMEP 0.3 packet:

1. **Lookup records.** A `status` with `lookup` `unavailable` or `not_attempted` is a signed account of a lookup, by an `issuer` or `host` key. It never satisfies rule 3. Where a status is missing, the gap carries `cause` `not_available` or `not_attempted`. For an unavailable lookup with `retry_after`, the gap also carries `resolvable_after`, the earliest time a status could settle it, after OCSP's `nextUpdate` (RFC 6960, Section 2.4). A `lookup` with any other value is malformed. A status that answers is signed by an `issuer` key, as before.
   - *(v0.3.58)* **Too old, no answer, never asked, nothing recorded.** These are four different gaps. Where an answer that counts (signed, with standing, from a source the grant accepts) exists for the node but is dated before the action, the gap carries `latest_answer`: `{as_of, age}`, the latest such answer's `as_of` as it gives it and its age at the action in seconds. Its `cause` is `stale` where that answer is the node's latest record, later than every lookup record. Where the latest record is a lookup that failed, its cause stays (`not_available` or `not_attempted`, with `resolvable_after`), and the gap still carries `latest_answer`. Where the packet holds no status of that kind for the node at all, answered or not, verified or not, the cause is `not_recorded`: nothing shows whether a lookup was made, as a signed `not_attempted` would show it wasn't. `no_standing` and `source_insufficient` (Sections 5.12.5 and 5.12.12) keep precedence. These members are additive: the outcome, invariant, `need` and `ref` are as before. Until v0.3.58 an answer an hour old and no answer at all gave the same gap with no cause, and a stale answer followed by an unavailable lookup lost the answer's age. From Miroslav Milenkovic's payer-side use case on the OpenID AIIM list.
2. **Must-staple.** A grant with `revocation.staple: true` must be exercised through a gate. The gate's pre-execution decision, bound to the call (Section 5.13.2), names in `staple` the digest of a signed status of the grant. That status must not be revoked, and its `exp` must be after the call, and *(v0.3.58)* after each effect of the call, by more than the clocks' bound (Section 5.12.2). This follows TLS must-staple (RFC 7633), where a certificate that requires a staple is not valid without one.
   - *(v0.3.58)* **A staple valid at the call, expired before an effect.** The gate's decision at the call was right, so the effect is not I11 against it. The effect falls back to rule 3: a fresh status at the effect's time, from a signer with standing. Without one the result is `unresolved` (I7), need `revocation_status`, naming the effect in its reason. A staple that was not valid at the call is as below. Until v0.3.58 the text said "after the call" while both reference verifiers checked the staple at each effect, and an effect after `exp` read `violated` (I11), blamed on the host, for a gate whose decision was correct when it was made (Milenkovic's case c3b: a staple valid until 10:15, the call at 10:00, the payment released at 10:30).
   - **A staple replaces rule 3 for that grant.** A status fetched before the call, and still valid at it, covers it. A last-known-good staple therefore holds while a new lookup is `unavailable`, so "unavailable" is no excuse while one is valid.
   - **No staple, and the gate allowed the call anyway.** If the call executed, the gate's own signed decision shows it proceeded without what the grant requires: `violated` (I11), blamed on the host. This is an admission against interest. The record counts against its own operator, so I10 doesn't bar it.
   - **No bound decision at all.** The result is `unresolved` (I7), need `status_staple`, with the cause and `resolvable_after` of rule 1.

#### 5.12.7 Revocation logs *(v0.3.24)*

Rules 1 to 3 order a revocation and an action by two clocks, and an issuer's `t` is its own claim. A grant can instead name a log whose order decides: `revocation.log`. In an AMEP 0.3 packet, a revocation of that grant then takes effect at its position in the log. No clock is consulted, and neither is the issuer's `t`, so a revocation can't be backdated.

- **The log.** A key with role `log` names in its key-set entry the log it signs for (`log`: `id`, `witnesses`, `quorum`). A `checkpoint` (`log`, `size`, `root`, `t`) is its signed tree head, after C2SP tlog-checkpoint and RFC 9162, Section 4.10.
  - **Witnesses.** A checkpoint counts only with `quorum` `cosignatures`: one version-2 proof per witness, over the checkpoint without `proof` and `cosignatures`, after C2SP tlog-cosignature. The witness keys have role `witness` and an operator other than the log's and the call's.
  - *(v0.3.54)* **One gate.** This holds for every use of a checkpoint: the inclusion of a revocation, of a withdrawal or of an effect receipt, the checkpoints a call, a bound decision or an effect receipt cites, a registration (Section 5.12.11), a status from a log (Section 5.12.12) and a stream's start (Section 10.7.2). A checkpoint signed by its log but without its quorum shows nothing. Until v0.3.54 the inclusion of a revocation, or of a withdrawal, was checked against any checkpoint the log had signed, so one no witness had seen still established `violated` (stafordtituss/amep#254, Konrad Gruszka, point 5).
  - *(v0.3.54)* **What is signed, and what is cited.** The log signs the checkpoint without `proof` and `cosignatures`, by the rules of Section 12.2, and each witness cosigns the same body. A record that cites a checkpoint (`pre_checkpoint`, `post_checkpoint`, a witnessing's `checkpoint`) gives the digest of the checkpoint without `cosignatures`, with the log's `proof` kept, so a citation names the log's signed tree head and not the set of cosignatures shown with it. A digest over the checkpoint with its cosignatures cites nothing (stafordtituss/amep#254, point 4).
  - **Equivocation.** Two verified checkpoints of one log at one size with different roots are signed proof that the log equivocated. Any ordering on it is then `unresolved` (I7), need `consistent_log`, cause `log_equivocation`.
- **Inclusion.** The issuer signs a revocation before the log places it, so the proof travels beside it, unsigned, in the packet's `inclusions`: `log`, `digest` (the revocation's), `index`, `size` and `path`. It is checked against the root of a verified checkpoint of that size (RFC 9162, Section 2.1.3.2), one that carries its witness quorum. The leaf is the included record's digest, as UTF-8, hashed with the `0x00` prefix: a revocation's, or *(v0.3.33)* an effect receipt's (below). A revocation of the grant without a valid inclusion is `unresolved` (I7), need `revocation_inclusion`. *(v0.3.54)* Where only a checkpoint without its quorum shows it, the gap carries `cause` `no_quorum`.
- **Bracketing.** The call cites the checkpoint it saw before executing: `pre_checkpoint`, on the invocation or on its bound decision. An effect receipt from outside the call's side may cite one seen after: `post_checkpoint`. For a revocation at index *i*:
  - *i* below the pre size: it came first, `violated` (I6);
  - *(v0.3.33)* an effect receipt from outside the call's side included in the log at an index below *i*: it came after;
  - otherwise: `unresolved` (I6), need `ordering`, with `log`, `index` and `log_range`.

  *(v0.3.33)* **What a citation shows.** A checkpoint a record cites shows that the record was signed after the log had that many entries: a *not-before* bound for the record. It does not show that the log had no more entries then, and an older witnessed checkpoint stays valid to cite. So a `post_checkpoint` whose size is at or below *i* does not place the revocation after the effect. Inclusion in the log is the other direction: a record included at index *j* existed before every entry from *j* on, a *not-after* bound, so an effect receipt included below *i* came before the revocation, with no clock. The result's basis names `witness_quorum:<log>` and `key_uncompromised:<kid>` for the receipt's signer: the order also rests on the receipt having been signed after the effect it reports. Where only a `post_checkpoint` at or below *i* is shown, the gap also carries `cause` `post_checkpoint_not_after`. A grant MAY accept the observer's citation as its latest view after the effect, with `revocation.trust_post_view: true`. The order then holds as before v0.3.33, and the result's basis names the assumption, `observer_latest_view:<kid>`, for the key that cited it. The same applies to an approval's withdrawal through a log (Section 5.10.2), with `trust_post_view` on the approval's `revocation`. From Tiago Pinto on scitt@ietf.org (11 December 2026), and his review of stafordtituss/amep#164 (the approval path's cause and basis, and the receipt signer in the basis), with his case 9b: a deployment after the withdrawal's entry, citing the same older checkpoint, came out `preserved` too, so the verdict turned on which checkpoint the effect's signer chose to cite.

  A call that cites no witnessed checkpoint of the log, for a grant with a revocation in the packet, is `unresolved` (I7), need `checkpoint`. Where the grant sets `revocation.max_lag`, a pre checkpoint more entries behind the post than that is stale: `unresolved` (I7), need `fresh_checkpoint`. This defends against a call citing an old checkpoint to hide a revocation, as TUF's timestamp role does against freeze attacks.

The ordering is causal, in the sense of Lamport's happened-before relation: what the call cited, it saw. The prior-art systems order by wall clock or expiry: CT, TUF, status lists. This is the first rule here that needs no clock.

#### 5.12.8 Time evidence, notice and trust basis *(v0.3.25)*

Rules 1 to 3 and Section 5.12.2 take the action's time from whichever record carries it. They don't ask who supplied that time, or whether that party gains from the order. The revoker gains if the action lands after its revocation. The actor gains if it lands before. This section bounds both times with evidence that neither party's clock supplies, records whether the actor knew of the revocation, and names what each such verdict assumes. It applies to AMEP 0.3 packets only.

**Time evidence.** Two new records travel in the packet, in `timestamps` and `beacons`. They are abstract. An adapter maps a real instrument onto them, as Section 5.7 does for tool calls: an RFC 3161 token or a Roughtime response onto a `timestamp`, a drand round or a NIST Interoperable Randomness Beacon pulse onto a `beacon`. The verifier checks the record's signature, not the instrument's own encoding.
- **A timestamp** (`kind: "timestamp"`: `digest`, `t`, `accuracy` in seconds) is signed by a key with the new role `timestamp`. It shows that the record whose digest it carries existed by `t + accuracy`: a *not after* bound. *(v0.3.49)* `accuracy` MAY be left out, as an RFC 3161 token may state none. Then the `accuracy` of the key's key-set entry applies, and where that entry declares none, the timestamp bounds nothing: it is not used as a bound, before or after, anywhere in this specification. Until v0.3.49 a timestamp without `accuracy` made the packet malformed. From Michael Barbosa's note on the W3C public-agent-identity list: a checker that compares a token's time with another clock with no margin, where the token states no accuracy, is assuming one.
- **A beacon** (`kind: "beacon"`: `source`, `round`, `value`, `t`) is signed by a key with the new role `beacon`. Its key-set entry may give `accuracy` (default 0). Its value could not be known before `t - accuracy`.
- **Freshness.** An invocation, effect or revocation may commit to a beacon round, or to a timestamp, with `fresh`: its digest. The record was then made no earlier than that `t - accuracy`: a *not before* bound. A signed time can't be produced before its time, so a timestamp serves here too, as a Roughtime response does.
- **Independence.** An instrument counts only if it verifies and its key's operator (Section 12.5), where named, is neither the revoker's nor the actor's. Its time is that of an interested party otherwise.
- **Malformed.** A `timestamp` or `beacon` with a missing or ill-typed member, or an `accuracy` outside 0 to 3600 seconds, makes the packet malformed: every result is `unresolved` (I7). So does a `fresh` that is not a digest, for the result that uses it.

**Ordering by intervals.** Where the action A (an invocation or an effect) or the revocation R carries time evidence, each gets an interval, and the order is decided on the intervals. Otherwise rules 1 to 3 and Section 5.12.2 apply unchanged.
- **A's interval.** Not before: the latest of its `fresh` instruments, and its own time less its key's skew unless its key is of the revoker's operator. Not after: the earliest timestamp of it, and its own time plus the skew unless it is the actor's own record (the actor gains from an earlier time). The skew is the key's `clock_skew`, or for a key of a named operator that declares none, the default of Section 5.12.2, and otherwise 0.
- **R's interval.** A revocation takes effect at its own time `t`, give or take its key's skew, as before. A `fresh` instrument can raise its not-before: a revocation can't take effect before it was made. A timestamp of it can lower its not-after. Where its instruments show it was made after its stated time, that time no longer bounds it from above. A status's `revoked_at` gets an interval from its time only.
- **Decision.** With w the grant's propagation window (Section 5.12.1):
  - not before(A) > not after(R) + w: `violated` (I6);
  - not after(A) < not before(R) + w: the revocation does not reach A;
  - otherwise: `unresolved` (I6), need `ordering`. The gap names both intervals, each bound with the instrument it came from: `action` and `revocation`, each `{ref, not_before, not_before_by, not_after, not_after_by}`, with `null` for a side no evidence bounds.

**Supplier interest.** Where neither side carries time evidence, one more rule applies. An order that would make the result `violated` (I6) only on a time from a key of the revoker's own operator is not established. The revoker gains from a later action, and nothing independent of it shows one. The result is `unresolved` (I7), need `witnessed_time`, with `supplier`. Its basis names the assumption the order would need, `supplier_honest:<operator>`. The actor's own record of a later time is different: it is an admission against interest, and still decides `violated`. It counts only against the key that signed it. A record is the actor's own where it is signed by the key that signed the invocation, or by a key whose `controller` is the invocation's `actor` (Section 12.5), the same test blame uses (Section 5.12 rule 1, v0.3.35). A key that only shares the actor's operator is that operator's word, and its time is weighed as a supplier's (`supplier_honest:<operator>`), not as an admission: an admission that then blamed another party would be a claim against someone else (Section 8.2). A compromise recorded before the signature already refuses it (Section 12.4). A compromise not recorded is a stated limit, named in the basis below.

**Notice.** A revocation log (Section 5.12.7) orders by causality, not clocks. Where the actor's own signed record, the invocation or its bound decision (Section 5.13.2), commits to a checkpoint whose tree includes the revocation, the actor had seen it. The `violated` result then carries `with_notice: true`. Where only an effect receipt commits to such a checkpoint, seen before the effect (`pre_checkpoint` on the effect), the revocation still came first: `violated` (I6), without notice. A checkpoint attached by anyone else shows nothing about what the actor saw.

**Trust basis.** A result whose order was decided by these rules carries `basis`: a sorted list of the assumptions it rests on. Each names one party or instrument:
- `timestamp_honest:<kid>`: a time-stamping key gave the right time;
- `beacon_unpredictable:<kid>`: a beacon's value was not known before its time;
- `witness_quorum:<log id>`: the log's witnesses did not collude with it;
- `key_uncompromised:<kid>`: a key that signed a deciding time, or a revocation, was not stolen;
- `supplier_honest:<operator>`: the party that supplied a deciding time reported it honestly;
- *(v0.3.33)* `log_time_honest:<log id>`: a log's checkpoint carries the right time (Section 5.12.11);
- *(v0.3.33)* `witness_quorum_time:<log id>`: a quorum of the log's witnesses signed the right times for seeing it (Section 5.12.11);
- *(v0.3.33)* `observer_latest_view:<kid>`: a checkpoint an effect receipt cites was its signer's latest view after the effect (Section 5.12.7);
- *(v0.3.33)* `status_source:<source>:<kid>`: the status that cleared the action came from that source (Section 5.12.12).
- *(v0.3.34)* `binder_honest:<kid>`: an identity source bound the payee to the identity it states (Section 8.3).
- *(v0.3.58)* `status_max_age:<seconds>`: the result reports the age of the status relied on against the relying party's bound (Section 5.12.15).

The basis lists the instrument behind each bound that decided. A `preserved` result lists those of every order it rests on. Where a clock order between two named, different operators decides `violated`, the basis names the action's supplier and the revoker's key. A consumer can then weigh a verdict by what it assumes, and an interested supplier is visible in the basis, not hidden in a rule. Verdict records (Section 10.8) carry `basis` and `with_notice` where present.

**Limits.** Collusion between the actor and an instrument, or between the revoker and one, is outside these rules; the basis names whom the verdict trusts. Checkpoints order only revocations of a grant that names a log; this section does not turn a checkpoint's `t` into a time bound.

From the W3C Agent Declaration and Assurance CG's first worked case (public-adacg, 8 December 2026). Bae (iLands) raised the supplier-interest question and the ladder of evidence; Michael Barbosa and Stephen D. Smith contributed to it (stafordtituss/amep#133). Prior art: RFC 3161 (time-stamp tokens); Roughtime (draft-ietf-ntp-roughtime); drand and the NIST Interoperable Randomness Beacons (freshness); RFC 9162 (inclusion in a log); Lamport (1978), for happened-before; Haber and Stornetta (1991), for linked timestamping.

#### 5.12.9 Revoking a middle hop *(v0.3.30)*

A chain m-1 → d-1 → d-2 → d-3 can be cut at any hop, not only at its root. Until v0.3.30 no vector revoked a hop in the middle of a chain; the nearest was `revoked-root-with-live-child`. The rules below are those of Sections 5.12 to 5.12.7 applied to a middle hop, here d-2. They state once what both reference verifiers already did, and make explicit the one choice those sections left open: which window applies. The gap was prompted by a review from Darren Wright (Sencor AI), author of draft-wright-agent-authority-record.

1. **Cascade.** A revocation of a hop applies to every call whose chain passes through it: calls under the hop and under every hop below it. Each is judged by Section 5.12, rule 1, against the revocation's time, and a violation is blamed as that rule says: on the agent where its call came after the revocation, and *(v0.3.35)* on the server where only the effect did. A call whose chain stops above the revoked hop (under d-1 alone) is unaffected. So is a call made before the revocation.
2. **Standing.** Who may revoke a middle hop is decided by Section 5.12.5:
   - the holder of its parent, and the root mandate's principal and issuer (v0.3.29);
   - any party whose key signed it or a hop above it, for example the holder of the root mandate, which granted its parent (item 1);
   - a key or group the hop or the key set names.

   The hop's own delegate, the holder of a hop below it and the holder of a sibling hop have no standing. None of them signed anything at or above the hop, and none could have delegated it. Their revocations are listed in `ignored`, cause `no_standing`.
3. **Siblings.** A revocation cuts one edge of the tree, not the node above it. Revoking one child of d-1 leaves every other child of d-1 in force, and every hop below it.
4. **Windows.** A call under a hop below a revoked hop is governed by the revoked hop's own window (Section 5.12.1). No other window applies: not the sum of the windows on the path, not the largest, and not the smallest.
   - **One propagation, one window.** A window bounds how long a revocation may take to reach the host that enforces the grant. A revocation of d-2 travels once, from its signer to the acting host, by a status lookup, a staple or a log (Sections 5.12.6 and 5.12.7). It is not relayed hop by hop through d-2's holder and d-3's holder. d-2's holder is the party being cut off, so it is not a relay to rely on. A sum would also grow with the depth of the chain, past the 3600-second cap.
   - **Not the largest.** The window is a term of the revoked grant, signed by its issuer, a party with standing over it (Section 5.12.5). A descendant's window is signed by the revoked hop's holder or a party below it. If the largest counted, the party being cut off could extend its own grace by the window it writes into the hops it issues.
   - **Not the smallest either.** A descendant's window governs revocations of the descendant. It says nothing about how quickly a revocation of an ancestor reaches the host, so a shorter one doesn't shorten the revoked hop's. Likewise, an ancestor's window governs revocations of that ancestor only.
   - **The boundary.** It is that of Section 5.12.1. A call before r + w is `preserved`, and its `within_window` names the revoked hop, not the hop the call cites. A call at r + w is `violated` (I6).
5. **Status on every hop.** Each hop on the path that names `revocation.status_ref` needs a fresh signed status of its own, from a signer with standing (Section 5.12, rule 3, and Section 5.12.5). Fresh statuses of the hops above and below it don't cover it.
   - **Stale or missing.** One stale or missing status for the middle hop is `unresolved` (I7), need `revocation_status`, naming that hop. Where the only status came from a party without standing, the gap carries cause `no_standing`.
   - **Revoked.** A status that shows the hop revoked still decides `violated` (I6), since a status can only show authority revoked, never restore it (rule 3).
6. **Logs.** A middle hop that names a revocation log is ordered by the log (Section 5.12.7):
   - a call that cites no witnessed checkpoint of the log is `unresolved` (I7), need `checkpoint`, naming the hop;
   - one whose checkpoint already includes the revocation is `violated` (I6);
   - one whose checkpoint does not, with no later checkpoint to bracket it, is `unresolved` (I6), need `ordering`.

**Prior art.**
- **X.509.** Path validation checks every certificate on the path for revocation at the validation time (RFC 5280, Section 6.1.3 (a)(3)), so a revoked intermediate CA fails every path through it. A CRL counts from the certificate's issuer or from a CRL issuer it names (Sections 4.2.1.13 and 6.3.3). RFC 5280 has no grace window: freshness is bounded only by a CRL's `nextUpdate`.
- **UCAN.** Its revocation specification (ucan-wg/revocation, "Scope") lets an issuer of a delegation in a proof chain revoke it. A chain whose only proof is revoked fails, and the same agent keeps capabilities it holds through an unbroken chain.
- **ZCAP-LD.** The CCG draft revokes through a caveat a parent adds, and a parent's caveats apply to its descendants.
- **Macaroons and Biscuit.** Macaroons revoke through third-party caveats discharged by a revocation service (Birgisson et al., NDSS 2014). Biscuit gives each block a revocation identifier, and its revocation guide revokes a token together with every token attenuated from it.
- **OAuth.** In token exchange, nested `act` claims name prior actors, but they "are informational only" for access control (RFC 8693, Section 4.1), so no hop of the chain is checked. Revoking a refresh token SHOULD invalidate the access tokens from the same grant (RFC 7009, Section 2.1).
- **GNAP.** Tokens are revoked one at a time at their management URI (RFC 9635, Section 6.2). There is no chain of delegations to cascade through.
- **draft-wright-agent-authority-record.** A revocation of a grant "takes effect, at the same time, for every grant below it" (Section 5.5). It counts only from the grant's own signer.

None of these lets a descendant's terms lengthen the grace on an ancestor's revocation. AMEP's choices are rule 4 and the standing of rule 2, which is wider than the draft's (the parent's holder and the root as well as the signer) and narrower than an unrestricted issuer role.

#### 5.12.10 Re-parenting after a revocation *(v0.3.30)*

After d-2 is revoked, its delegate may obtain a fresh hop from another live parent and continue. A revocation ends a path, not an agent. X.509 path building tries another path when one fails (RFC 4158). UCAN notes that revoking one proof does not guarantee the agent loses access, since it may hold the capability through another chain. So a call whose chain doesn't pass through a revoked hop is judged on its own chain. That is the rule for re-parenting in general.

What re-parenting must not allow is the revoked authority laundered through a new hop. AMEP tells a continuation from an unrelated call by its `operation` (Section 5.8.1). In an AMEP 0.3 packet:
- **A continuation** is a call that carries the `operation` of an earlier attempt (earlier in the canonical order of Section 10.2.1), where:
  - the attempt's chain passes through a hop R;
  - a counting revocation or revocation status shows R revoked at r, at or before the call;
  - the call's chain doesn't pass through R.
- **The parties the revocation cut off** are the holder of R, the holder of each hop below R on the attempt's chain, and the attempt's actor.
- **The restoring hop** G is the first hop of the continuation's chain, counted from the root, that is not on the attempt's chain and whose holder is a party the revocation cut off. It is the hop that hands the authority back. Where there is none, the call is judged on its chain alone.

The restoring hop is held to two rules:
1. **Not self-issued.** G must not be signed by a key whose controller is a party the revocation cut off, unless G's parent names that party as its holder. Otherwise the result is `violated` (I1), blamed on the delegator.
   - Where G's parent names another holder, Section 5.5 rule 1 already decides this.
   - The rule closes the case Section 5.5 leaves open, a parent that names no holder. A party cut off from an operation does not restore its own authority for it.
2. **Shown issued after the revocation and before the call.** G restores authority only from when it is shown to exist. Its `issued_at` is compared with the call's time, and with r, on the clocks of Section 5.12.2. The cases are checked in this order:
   - **No `issued_at`:** `unresolved` (I6), need `ordering`.
   - **After the call** by more than the bound: the call ran after its authority was revoked, and before the hop that restored it was issued. The result is `violated` (I6), blamed on the agent.
   - **Within the bound of the call**, where the bound is greater than zero: `unresolved` (I6), need `ordering`.
   - **At the revocation, or within the bound of it:** `unresolved` (I6), need `ordering`, unless a proof of existence shows G existed before r. A hop issued at the instant of the revocation is not shown issued after it.
   - **Before the revocation:** G claims a path that predates the revocation. That is legitimate if it existed, but only its signer's own claim shows it. It counts only with a proof of existence before r (Section 12.4.1): a citation by another party's record, such as an earlier call whose `authority_digest` is G's digest, a timestamp of G (Section 5.12.8), or a retirement manifest. Otherwise the result is `unresolved` (I6), need `proof_of_existence`, naming G.
   - **After the revocation and before the call:** G is a new grant, made after the revocation by a party Section 5.5 lets make it. The continuation is judged on its chain.

**Why a date before the revocation needs proof, and a date after it doesn't.** Between r and the call, G's date is its signer's claim, as every grant's `issued_at` is (Section 12.4.1). AMEP asks no more of a re-grant that concedes the interruption than of any other grant. A date before r denies the interruption: it says the party that was cut off held authority for the operation throughout. The revocation is signed evidence against exactly that claim, so the claim needs evidence of its own. A deployment that also wants a re-grant shown to exist before the call can have the call commit to it, with `authority_digest` on the call and `parent_digest` on the hops below it. That is a citation of G at the call's time (Section 12.4.1), though this rule doesn't yet require it.

**Scope.**
- **Revocations ordered by time.** The rule uses revocations and statuses ordered by time. A revocation ordered by a log (Section 5.12.7) has no time to compare G's issuance with (Appendix E.16).
- **Within one packet.** Attempts are matched within one packet. Operation identity also carries holds and completed operations across packets in state (Section 10.7), but not the chains of earlier attempts.
- **Hops, not mandates.** A new mandate issued to a party the revocation cut off is a new root, not a restoring hop, and is judged on its own.
- **Narrowing.** *(v0.3.53)* A hop can be narrowed without revoking it by an attenuation (Section 5.12.13). It can still be narrowed by revoking it and issuing a narrower one. A continuation under the new hop is judged by these rules, with the new hop as its restoring hop, and against the new hop's narrower claims.

#### 5.12.11 Named time bounds *(v0.3.33)*

A revocation has more than one time, and they can reach different verdicts. Section 5.12.8 bounds a revocation by its issuer's stated time and by instruments. A transparency log adds two more: when the log registered it, on the log's clock, and when a quorum of the log's witnesses had seen it. In the SCITT Trust Withdrawal use case, a deployment at 16:00 is after the issuer's stated withdrawal (15:21), but before its registration (16:40). This section makes those times evidence, says which one a grant relies on, and records each time's precision. It applies to AMEP 0.3 packets only.

- **Registration.** A record shown included (Section 5.12.7) in a verified checkpoint of a log, with its witness quorum *(v0.3.54)*, existed by the checkpoint's `t`, plus the `accuracy` of the log's key entry (default 0): a *not after* bound, `log_time_honest:<log id>`. This holds for any record, of either side.
- **Witnessed time.** A witness may sign that it had seen a checkpoint by a time. This is a new record, `witnessing` (packet member `witnessings`: `checkpoint`, the checkpoint's digest without `cosignatures`, its `proof` kept, as for any citation (Section 5.12.7; until v0.3.54 this text said without `proof` too, which neither reference verifier ever did), and `t`), signed by a key with role `witness` named by the log. A cosignature's proof can't carry a time, because a proof's own members are not signed. When witnessings of a checkpoint come from at least the log's `quorum` of distinct witnesses, each of an operator other than the log's and either party's, the record existed by the time at which the quorum was reached. That is the quorum-th earliest time, plus that witness's `accuracy`. The label is `witness_quorum_time:<log id>`. A witnessing with a missing or ill-typed member makes the packet malformed.
- **Independence.** A log, or a witness, of the revoker's or the actor's operator gives no bound, as for instruments in Section 5.12.8.
- **Which time governs.** A grant MAY say when a revocation of it takes effect, with `revocation.effective`:
  - `issued` (the default): at its stated `t`, as in Sections 5.12 to 5.12.8.
  - `registered`: at its earliest registration shown, give or take the log's accuracy.
  - `witnessed`: at its earliest witnessed time shown.

  Under `registered` or `witnessed`, a revocation that is not shown registered, or witnessed by a quorum, is `unresolved` (I7), need `revocation_registration`, with `cause` naming the mode. Any other value is `unresolved` (I7), need `well_formed_evidence`. The order against the action is then decided on intervals, as in Section 5.12.8, and the result's basis names the bound that decided it. The choice belongs to the grant, not to the verifier, because it says what the grantor's withdrawal means. An operational withdrawal that takes effect the moment the issuer declares it is `issued`. A withdrawal a third party can rely on only once it is public is `registered`.
- **Precision.** A revocation MAY state `precision`: its `t` is truncated to this many whole seconds, from 1 to 86400. The withdrawal may then have taken effect up to that much later, so its not-after bound grows by `precision`. Truncation is one-sided: it never moves the time earlier. Any other value makes the packet malformed. A stated time truncated to the minute (`precision` 60) that falls within a minute before the action no longer places the revocation first.

In the SAG-CTR use case the three bounds give three answers for one deployment: `violated` on the issued time, `preserved` on the registration, and, for a deployment between the registration and the witnesses' quorum, `violated` on the registration and `preserved` on the witnessed time. The vectors `time-bounds--*` pin each one. From the SCITT Trust Withdrawal thread (scitt@ietf.org, December 2026): Justin Dobson's three bounds, Dick Brooks's `EffectiveUTC` and its precision, and Henri Sirkkavaara's anchor methods (draft-sirkkavaara-vaara-receipt).

#### 5.12.13 Narrowing a live grant: attenuations *(v0.3.53)*

A grant signs its limits when it is issued. If the authority behind it is cut later and the grant isn't reissued, the signed limit stays valid, and a call inside it reads `preserved`. Jon Odalen (Weaveframe) put the case: a controller cuts a limit by email, nobody reissues the grant, and the packet still shows what the issuer declared, not what the business allowed at the time. Until v0.3.53 the only signed way to narrow a hop was to revoke it and issue a narrower one (Section 5.12.10), at the cost of reissuing every hop below it (Appendix E.15).

**Attenuation (`kind: "attenuation"`, packet member `attenuations`).** A signed partial revocation of a hop.

| Field | Req. | Meaning |
|---|---|---|
| `id` | **yes** | |
| `kind` | **yes** | `"attenuation"` |
| `target` | **yes** | `id` of a mandate or delegation. |
| `t` | **yes** | Time from which the hop is narrowed. |
| `claims` | **yes** | A claim set (Section 5.3) with `claims ⊑ target.claims` (Section 7.1), with no `budget` and no limit member other than `unit`, `per_effect`, `per_call` and `actions`. |
| `reason` | no | |
| `proof` | **yes**¹ | Signed by a key with role `issuer`, with standing to revoke the target (Section 5.12.5). |

In an AMEP 0.3 packet:
1. **What it reaches.** An action, the call (its declared action at its time) or an effect (its executed body), that falls outside the attenuation's claims is judged exactly as if the target had been revoked at the attenuation's `t`: on the two clocks (Section 5.12.2), on time evidence (Section 5.12.8), inside the target's window (Section 5.12.1), and at the time the target's `revocation.effective` names (Section 5.12.11). Clearly after it: `violated` (I6), blamed as for a revocation (the agent for the call; for an effect after a call before it, the server, unless the effect record is the agent's own). Within the bound: `unresolved` (I6), need `ordering`. An action inside the claims, or before the attenuation, is unaffected. A per-call limit is compared at the call with the sum its verified receipts record, and at each effect with that effect's amount.
2. **The hops below.** An attenuation of a hop narrows every call on a chain through it. The hops below are not reissued and not re-checked against it: they were issued ⊑ the old claims, and still are. The call is checked against the attenuation as well, so the chain's effective claims (Section 7.3) are met with it.
3. **Malformed.** An attenuation whose claims are not ⊑ the target's, or that sets a `budget`, a `per_period` or a `period`, is `unresolved` (I7), need `well_formed_evidence`, `ref` the attenuation. Narrowing a budget or a period limit part-way through a period has no defined accounting for what was already spent (Appendix E.15), so it is refused, not guessed.
4. **Unverifiable, without standing, logged.** One that doesn't verify, where the call or an effect falls outside it, is `unresolved` (I7), need `revocation_signature`, as for a revocation (rule 2). One from a key without standing is listed in `ignored`, `cause` `no_standing`, and changes nothing (Section 5.12.5). One of a hop that names `revocation.log` is not yet ordered by the log: `unresolved` (I6), need `ordering`.
5. **Through the status source.** A status (Section 5.12) MAY carry `attenuations`, the digests of every attenuation of its target as of its `as_of`. A status that lists an attenuation the packet doesn't carry is `unresolved` (I7), need `attenuation`, `ref` the target. A grant that names `revocation.status_ref` needs a status at or after the action (rule 3), so a cut its status source knows of can't be left out of the packet.

The gaps of rules 3 to 5 are held until the end of the evaluation, as a missing status is, so a violation the evidence shows elsewhere still decides. In an unversioned packet an attenuation targets nothing and changes nothing, as a withdrawal doesn't.

**What it can't show.** A cut nobody signed, such as Jon's email, is invisible to AMEP and to any verifier that reads the evidence afterwards. Checking a call against the authority actually in force at the moment it is made, from evidence outside the packet, is the job of a live check, which is what Weaveframe does in real time. The two are complementary: a live check can refuse the call, and a signed attenuation lets anyone show afterwards that it should have been refused. The expected results were committed first, in `interop/narrowing-live-grant`.

#### 5.12.12 Where a status came from *(v0.3.33)*

A status answer can come from a live cache, from a signed statement, or from a transparency log. A relying party that reports "not revoked" without saying which has claimed more than it checked. The common failure is a stale cache answer reported as if it came from the log. In an AMEP 0.3 packet:

- **Source.** A status MAY state `source`: `cache`, `statement` (the default) or `log`. Any other value is `unresolved` (I7), need `well_formed_evidence`. A `log` answer counts as one only when the status itself is shown included (Section 5.12.7) in a verified checkpoint of a log of neither party's operator. Otherwise it ranks below every source.
- **A required source.** A grant MAY require a source, with `revocation.status_source`. The order is `cache`, then `statement`, then `log`. A status from a weaker source doesn't satisfy rule 3 for that grant. It is listed in `ignored` with `cause` `source_insufficient`, and where no status remains, the gap carries the same cause. This is the answer "not evaluable": the check ran, and the source can't support the claim.
- **Revocation counts from any source.** The requirement gates only the statuses that clear an action. A status can show authority revoked, never restore it (rule 3), so one that shows a revocation counts whatever its source.
- **The basis.** Where a status that names its source clears an action, the result's basis names it: `status_source:<source>:<kid>`.

From Xinghua Zhao and Henri Sirkkavaara on the SCITT Trust Withdrawal thread (December 2026): record the source with its time bound, and answer "not evaluable" when the source can't support the claim.

#### 5.12.14 Suspension and epochs *(v0.3.57)*

A status could only say revoked or not. A grant that was suspended and reinstated between two statuses that both say "not revoked" left no trace, and neither did an approval given before the suspension, which the reinstated grant might not honour. In nmatt1's OSSF January corpus (paymnts-trail-head-conformance, row `jan27-unseen-suspension`), statuses at 09:00 and 09:45 both said not revoked, with a suspension and a reinstatement between them that changed the grant's epoch, and AMEP read the action `preserved`. In an AMEP 0.3 packet:

- **State, epoch, since.** A status MAY carry `state` (`active`, `suspended` or `revoked`), `epoch` (a non-negative integer) and `since` (when that state or epoch began). A suspended status MUST carry `since`. Any other value is `unresolved` (I7), need `well_formed_evidence`. A status without these members is read as before.
- **Suspension.** A verified status of a node on the chain with `state` `suspended` takes authority away from its `since`, like a revocation at that time (Section 5.12 rule 1 and the clocks of Section 5.12.2): an action after it is `violated` (I6). It is not terminal. The earliest later status of the same node that is `active`, from its own `since` (or its `as_of`), ends it, and an action after that is not reached by it. Within the two clocks' bound of the reinstatement, which side the action fell on is not established: `unresolved` (I6), need `ordering`. A status with `state` `revoked` still needs `revoked_at` to revoke.
- **Epochs and approvals.** An approval MAY carry `epoch`, the epoch of its grant it was given in. A verified status of a node on the chain in a higher epoch, begun (`since`) before the call, means the grant changed since the approval was given, and the approval no longer covers the call: `violated` (I8), blamed on the agent. Begun within the two clocks' bound of the call, or with no `since` and dated after the call, whether the change came first is not established: `unresolved` (I8), need `ordering`, ref the status. A status in an epoch at or below the approval's changes nothing.
- **Requiring an epoch.** A grant's claims MAY set `epoch_bound: true`. Then an approval under it without `epoch` is `unresolved` (I7), need `epoch`. It is a claim member, so a Verifier that predates it fails closed (Section 16).
- **Epochs don't go back.** Two verified statuses of one node signed by one key, the later (by `as_of`) in a lower epoch, are that signer's own signed contradiction, as two states at one height are for a stream (Section 10.7.1): `violated` (I7), blamed on `issuer`.

Credit: nmatt1 (paymnts-trail-head-conformance, January corpus).

#### 5.12.15 A relying party's bound on a status's age *(v0.3.58)*

Rule 3 asks for a status dated at or after each action. A payer that releases money on an answer two minutes old, and one that releases it on an answer from yesterday, both get the same gap, and nothing in the result says which. A relying party can say how old an answer it accepts for each kind of action. In an AMEP 0.3 packet:

- **The bound.** The key-set entry of the key that signed a node MAY carry `lifecycle.status_max_age`: a non-empty list of `{actions?, effect?, max_age}`. `actions` is a non-empty list of action patterns (Section 6.3), `effect` an effect class, and `max_age` a whole number of seconds from 0 to 3155760000. An entry matches an invocation by its declared action and class, and an effect by its executed action and class; an entry with neither member matches every action. For each action, the smallest `max_age` among the entries that match it applies; where none matches, there is no bound for that action. Anything else in the member makes the result `unresolved` (I7), need `well_formed_evidence`.
- **The age.** For an action that no status covers under rule 3, the answer relied on is the latest counting answer for the node (or, for a staple, the stapled status and any later answer). Its age runs from its `as_of` to the action's time, and is compared on the clock bound of Section 5.12.2, in exact milliseconds as every clock comparison is: `within` is true where age plus the bound is at most `max_age`, false where age less the bound exceeds it, and null otherwise. Where the bound's basis is `default`, it is the reach, so an order resting only on the default bound decides nothing.
- **It never clears an action.** The grantor didn't sign the bound, and a packet's assembler or a relying party can't widen a grant (Section 5.12.1). So an answer within the bound doesn't make the result `preserved`: the result is as rule 3 says. It gains `reliance`: `{status, as_of, age, bound, within}`, where `status` is the status's `id`, or its digest where it has none, for the action whose reliance is weakest (outside the bound, then not established, then inside it; among those, the one furthest past its bound). Its `basis` (Section 5.12.8) gains `status_max_age:<seconds>`. A result carries `reliance` only where the evaluation reached its end: a `preserved` result, a result decided last by a missing status or ordering, or the violation below.
- **The gate's duty.** Where a bound applies to an effect and the call's bound pre-execution decision (Section 5.13.2) allowed it, and no counting status is within the bound at that effect and none is undecided (`within` null), the gate's own signed decision shows it let the effect through on an answer the relying party doesn't accept: `violated` (I11), blamed on the host, with `reliance` and the basis. This is the same admission as must-staple's (Section 5.12.6 rule 2). A status after the effect covers it under rule 3 and the duty doesn't apply.
- **On top of a staple.** A staple (Section 5.12.6 rule 2) replaces rule 3, not the bound. The bound applies to the stapled status effect by effect, so a day-long staple still valid at a payment, but older than the payment's bound, is `violated` (I11) where the gate allowed it.

**Where the bound lives.** On the key-set entry, as `lifecycle.by` (Section 5.12.5) and `attested.max_age` (Section 12.5.3) are. The key set is the one input the relying party controls and the packet's assembler can't widen. On the grant, the bound would be the issuer's term, and the issuer isn't the party that carries the risk of paying on an old answer. As a separate input to the evaluation, it would change what a verdict record is computed from (Section 10.8). Keying it by issuer key lets a relying party hold a supplier with a slow status responder to a different bound than one with a live one; the same entries on every issuer key give a single policy.

**Compatibility.** A Verifier built before v0.3.58 ignores the member: it reads a gate that allowed a payment on a day-old staple as `preserved`. A relying party that relies on the bound needs a Verifier that implements it.

From Miroslav Milenkovic's payer-side use case on the OpenID AIIM list ("How old may the authority check be when an agent pays?"), with Eshaan Jain, Seunghyun Kim, Francesco Marinoni Moretto and Tejaswi Naidu: an hour-old answer may be enough to accept an invoice, and five minutes the most for releasing its payment. The vectors `status-max-age--*` pin each case, and `interop/status-freshness` maps the thread's cases.

#### 5.12.16 Compensating authority: putting things back after authority ends *(v0.3.59)*

A revocation is terminal: after it, nothing the grant allowed is allowed. That can leave a change half applied when the grant was revoked, with no one clearly authorized to reverse it, and the agent's own reversal reads `violated` (I6) although putting things back is the safe outcome. Compensating authority is the bounded right to reverse a grant's own earlier effects after its forward authority ends, by a revocation, a suspension (Section 5.12.14) or expiry. Nothing in it is specific to a domain: the same members cover a configuration rolled back, a payment refunded or voided, and a file or database write undone. In an AMEP 0.3 packet:

- **Restore.** A grant's claims MAY carry `restore`: `actions` (patterns), optionally `resources` (patterns), `window` (seconds, more than 0, at most 86400), and optionally `targets`, a non-empty list of `{resources, window}`. It is a claim member, so a Verifier that predates it fails closed (Section 16). Any other form is `unresolved` (I7), need `well_formed_evidence`.
- **The end of forward authority.** For this section, a grant's forward authority ends at a revocation of a node on the chain, at a suspension of one, or at the earliest `exp` on the chain. The rules below apply the same way after each.
- **What it allows.** After the end, an action is still within the authority as granted only if all of these hold: every node on the chain has `restore`, and the action matches each one's `actions` (and `resources`, where given); the invocation names in `reverses` the `id` of an effect it puts back, and each receipt of it names the same; that effect verifies, and it and its call, under the same `authority_ref`, were executed before the end; the action is on that effect's own resource; and it is not past its deadline (below). Such an action is `preserved`, and the result's basis names `restore:<effect id>` and `restore_deadline:<source>`. Anything else is decided as before: `violated` (I6, or I2 "after validity" after expiry).
- **The deadline.** An effect's deadline is the earliest of: the change's own (`restore_window` on its receipt, in seconds from the change: `change`); its plan's `window` (`plan`); each matching `targets` entry's `window` (`target`); and the smallest `window` of the chain's `restore` members (`grant`). The last three count from the end of forward authority. On a tie, the first source named here decides. So a change made long before a revocation can't be undone just because the revocation started a fresh clock.
- **Plans.** A packet MAY carry `plans`: records of kind `plan`, signed by an issuer or a host, with `authority_ref` (a grant of the chain), `members` (distinct effect ids), optionally `edges` (pairs `[a, b]` of members: b depends on a), optionally `window`, and optionally *(v0.3.63)* `joint`, groups of members put back together (*Putting back together*, below). A plan that names the effect being reversed and is not well formed, or doesn't verify, is `unresolved` (I7), need `well_formed_evidence`. Reversal goes in reverse order of the edges.
- **Naming what it undoes.** An action a node's `restore` lists, after the end, by a call that names nothing in `reverses`, is `unresolved` (I6), need `reverses`: whether it puts back what the grant did is not established.
- **Withholding it.** A revocation or a suspension MAY carry `restore: false`. Then the grant's `restore` gives nothing after it. A suspension with no stated reason does not withhold it, but a reversal preserved after a suspension carries `review_required: true` in its result: it is restore-only, for an operator to review after, not a plain allow. Without a `restore` on the grant, nothing shows authority after a suspension, and the action is `violated` (I6) as before.
- **Refused anyway.** An action that meets the test above is still not within the authority, and is decided as before, with the cause in its reason (`restore refused (<cause>)`), when any of these holds: the revocation's or suspension's `reason` disqualifies the holder (`compromise`, `actor_unfit`: below), or the acting key has `suspect_from` at or before the action (`compromise`: a holder that may be compromised doesn't keep acting, even to undo); a verified effect of a call under another authority changed the same target after the effect being undone and before the action (`later_change`); a verified effect of another call that names the same effect in `reverses` came before it (`already_restored`); a verified effect that depends on it still stands, with no earlier effect reversing it, where an effect depends on it if it is the grant's own, on the same target, after it and before the end, or if the plan has an edge from it (`out_of_order`); the target's state after the reversal differs from its state before the change (`state_mismatch`, below); or it was applied after its deadline (`window_expired`, with the deciding source). It stays `violated`: the end of authority, the deadline and the state the grant's own records give are established, so nothing about it is uncertain.
- **A late request.** An action past its deadline with no effect receipt at all, asked for and not applied, is `unresolved` (I6), need `approval`, cause `window_expired`: it needs a new approval, and nothing was done without one.
- **What is judged** *(v0.3.63)*. Three things are told apart. A reversal proposed and refused before any call was made leaves no invocation, and there is nothing to judge. A signed invocation is an attempt: an unauthorized one is `violated` (I6) on the invocation alone, with or without an effect receipt, as Section 5.12 rule 1 says for any call. An applied effect is judged again at its receipt's time. The late request above is `unresolved`, not `violated`, only because a reversal past its deadline asks for a new approval, not because nothing was applied. From Muntaser Syed's qualification on the thread.
- **The resulting state.** An effect MAY carry `target_state: {before, after}`, digests of the target's state, in any form the parties agree on. Where the change records `before` or the reversal's receipts record `after`, both are needed, and a mismatch decides (`state_mismatch`) only between two that are established: each of the form `<algorithm>:<hex>`, in a receipt bound to its own call by `invocation_digest`. If one is missing, malformed or in a receipt that isn't bound, the action is `unresolved` (I6), need `state_digest`: a mismatch inside unprovenanced material can't carry a refusal. Where neither records one, nothing changes.
- **Whose record.** An action that meets every test, but whose every receipt is the actor's own (Section 5.12.8: observed by the actor, at assurance L0, or from the actor's side), is `unresolved` (I6), need `ordering`: that it came within the deadline rests on the holder's own record.
- **A plan partly restored.** When one member of a plan has a reversal refused and another has one preserved, each verdict stays, and each preserved member's reason names the plan partly restored and the refused member. The member that was put back was put back within authority, so charging it for its sibling would charge the wrong call; the finding still tells an operator the plan is half done.
- **A holder that is no longer fit** *(v0.3.63)*. A revocation's or suspension's `reason` of `compromise` or `key_compromise` (cause `compromise`), or `malfunction`, the holder's own check failed and it no longer applies changes correctly (cause `actor_unfit`), disqualifies the holder, not the right: the holder's own reversal is refused, even within the deadline. The grant's `restore` stays for any party it names (below). A later `active` status that lifts the suspension (Section 5.12.14) gives the holder back its forward authority, and with it the undo; a revocation for `malfunction` is terminal for the holder. Other reasons decide nothing here.
- **Another named party** *(v0.3.63)*. `restore` MAY carry `by` (a key id, or a non-empty list of them) and `operator` (likewise, operators), as `rewrite` names hops (Section 5.14.1). A call whose `actor` is not the holder of the node it cites (Section 5.5), signed by a key `by` names on a grant of the chain, or whose key's `operator` `operator` names, and that names an effect in `reverses`, is judged as a reversal by the rules above, without the holder's disqualification. Its own key is checked like any other: one revoked or suspect at the call signs nothing (Section 12.4.1), so the call is `unresolved` (I7), need `signature`; and `restore: false` withholds the right from it too. Such a call that isn't a reversal after the end of forward authority is `violated` (I2), a call by a party the grant wasn't issued to, as before. Without `by` or `operator`, only the holder may restore.
- **Terms fixed at the change** *(v0.3.63)*. The change's own receipt MAY commit, beside `restore_window`: `restore_to`, a digest of the state a reversal must leave (the restore point; it replaces `target_state.before` in the state test), and `restore_by` and `restore_operator`, the parties besides the holder that may undo it. These only narrow: a party the grant names must also be named on the receipt where the receipt names any (else cause `not_committed`). They are fixed when the change is made, before anyone knew authority would end. Any other form is `unresolved` (I7), need `well_formed_evidence`.
- **A compensation, approved in advance** *(v0.3.63)*. Some changes can't be put back exactly, only compensated. The change's receipt MAY say `restore_kind: "compensate"` with `compensate_to`, the digest of the state the compensation leaves (`exact` is the default). It counts only where the plan that names the effect states the same digest in `compensate` (`{effect id: digest}`), and the plan carries `t` before the end of forward authority; then the reversal is judged against `compensate_to`. A plan dated at or after the end is refused (`terms_after_end`): the agent can't relabel an undo after the fact. Without the plan's approval, the reversal is judged as an exact restore, and a different state is `state_mismatch`.
- **The restoration contract** *(v0.3.63)*. Whether a later change by another authority refuses the undo is a term of the change, so its receipt MAY commit it in `on_later_change`: `forbid`, the default, refuses it (`later_change`, as above); `preserve` lets the undo go ahead and keep the later change. Under `preserve`, the latest such change's own receipt must commit `preserve_to`, the digest of the state that undoing the earlier change while keeping it leaves; the reversal is judged against that state by the state test above (a mismatch is `state_mismatch`), and without it the safety of keeping the change is not established: `unresolved` (I6), need `state_digest`, ref that change. Under either contract, a later change whose receipt doesn't verify, or isn't bound to its call by `invocation_digest`, is a gap, not a refusal: `unresolved` (I6), need `verified_change`. From Muntaser Syed (Florida Tech), who showed that the readings of LN-30 differ only by the contract each assumed, and Xinghua Zhao's reading of the `preserve` side as not evaluable without a committed state.
- **A receiver's own revert** *(v0.3.63)*. A receiver may put a change back on its own when nobody confirms it in time, as NETCONF's confirmed commit does (RFC 6241, Section 8.4; RFC 6470's `confirmed-commit` event, `timeout`). Its receipt names no `invocation`, only `reverses`: the effect it puts back. It is `preserved`, and nobody is charged, where it is signed by the key that signed that effect's receipt, is on the same target, and comes at or after the end of that receipt's `restore_window`, or at any time after the change where that receipt committed `revert_on_timeout: true`. Anything else stays an orphan effect (Section 10.4): `unresolved` (I11), need `invocation`. A later reversal by the agent of an effect the receiver already put back is `already_restored`.
- **One undo of several changes** *(v0.3.63)*. `reverses` MAY be a non-empty list of at most 256 distinct effect ids. Each receipt of the call names in its own `reverses` the one member it put back, and each member is on its own target, which the call declares (`declared.resource`, or one of `declared.scope.resources`, Section 5.8.2). By default the undo is atomic: every member must pass; one refused refuses the whole call, the member named in the reason (`restore refused (<cause> on <effect id>)`), and one not established leaves it not established. Where a plan that names every member says `separable: true`, each member is judged alone: a refused member not applied leaves the others `preserved`, with basis `restore_refused:<effect id>:<cause>` beside `restore:<effect id>` for each member within, and a refused member applied anyway is `violated` (I6) at its receipt. At the call, a dependent that the same call also puts back doesn't count as standing (`out_of_order`); its receipts must still show it put back first. In a separable plan, naming a member asks the executing party to judge it alone, so the call isn't out of authority for naming one that is refused. The result of such a call carries `recovery`: `{established, not_established}`, the members a verified receipt of the call shows put back and those none does. It is authority evidence, not evidence of completed recovery: it never changes the verdict, and a `preserved` result with a member `not_established` says only that putting it back was within authority (Muntaser Syed).
- **Putting back together** *(v0.3.63)*. A plan MAY say that some of its members go back together, like the two ends of a link, even where separate calls undo them. `joint` is a non-empty list of at most 64 groups, each `{id, members, disallow}`: `id` its own within the plan, `members` at least two distinct members of the plan, and `disallow`, optional, the states in between that the plan disallows, each the members put back in it, some but not all. Without `disallow`, every state in between is disallowed. So a link that goes from (B,B) to (A,A), with (A,B) and (B,A) disallowed, is `{id, members: [left, right]}`, and `disallow: [[right]]` would let the left end go back first. Any other form makes the plan not well formed (above). A packet MAY carry `transitions`: records of kind `transition`, signed by a key with role `observer`, with `id`, `plan`, `group`, `t` and `states`, the group's states in the order its signer saw them, each a list of the members put back. Each group of a verified, well-formed plan gets a result of its own, after the calls' results, with `id` the group's `id`, once a receipt puts a member back, a call names one in `reverses`, or a transition record names the group. It is judged on top of each reversal's own result, which it never changes. A transition record of the group in any other form makes that result `unresolved` (I7), need `well_formed_evidence`. A member is put back where a verified receipt that `reverses` it says so (the earliest, where there are several). Two receipts are in order where Section 10.2.1 would order two calls at the same times: on one party's clock, or further apart than the two clocks' bound. A transition record counts where it verifies and doesn't come from the actor's side (its key, operator or source, Sections 12.5 and 12.5.1) of a call whose receipt puts a member back. The group's result is `violated` (I6) where a verified record shows the group in a state the plan disallows: two receipts in order show one, between them, with the earlier member put back and the later not (under `disallow`, only where every other member's receipt is in order with the later one, so that the state is known), or a counting transition record lists one. It is blamed on the first signed record to depart: the receiver, where one call named every member in `reverses` and the receiver put them back one at a time, else the agent, which split the group across calls. That holds only where the packet shows who departed first: every member put back in the disallowed state has its receipt, and the call of the first is in the packet. Otherwise the result carries no blame (Section 10.5.1), as for a call whose order against a revocation is not established (Section 5.12): a record left out weakens who is answerable, and never moves it to another party. A proven state stays `violated` whatever else is missing. From Muntaser Syed's omission controls: without the receipt of the end put back first, an independent transition record still proves the state, and read `server` before; without the later end's receipt, the earlier receipt and the record still show the agent's call departing first. Otherwise, where no receipt shows a member put back, it is `unresolved` (I6), need `reversal`, cause `group_incomplete`, `ref` the first such member, and the members that were put back keep their own results: a reversal within authority isn't charged for its sibling, as with a plan partly restored. Otherwise it is `preserved` where a counting transition record goes from no member put back to all of them, or every member's receipt is in order with the next one, so the path is known, and no state on the path is disallowed. Otherwise it is `unresolved` (I6), need `transition_record`, `ref` the group, or `independent_observer`, `ref` the record, where the only transition records come from the actor's side: receipts the evidence doesn't order show only the final state, and (A,A) fits a transition straight there and (B,B), (A,B), (A,A) alike. A call that names every member isn't evidence of the path on its own, since the receiver may still put them back one at a time; a receiver that put them back in one commit says so in a transition record it signs. The result carries `joint`: `{plan, restored, not_restored}`, the members receipts show put back and those they don't, with the disallowed `state` and `shown_by`, the records that show it, where it is `violated`, and `shown_by` where it is `preserved`. From Venkata Ramanaiah Chintha's question on the W3C public-agent-identity list, whether a plan can say that two routers go back together even when separate calls undo them, and Muntaser Syed's reading of it, with his qualification: a left end authorised on its own keeps its own verdict, and a proven violation is never hidden by an absence.
- **Competence to undo** *(v0.3.63)*. A grant's `restore` MAY carry `competence: {max_age}` (seconds, more than 0, at most 31536000). Then whoever undoes, the holder or a party `by` names, must show that it is fit to, in the configuration it acted in. The call names its `actor` and `config_digest`, the digest of the configuration that acted (model, prompt, tools, as the parties agree). A packet MAY carry `competences`: records of kind `competence`, signed by a key with role `reviewer`, with `id`, `actor`, `config_digest` (the configuration the check tested), `t`, `result` (`pass` or `fail`) and optionally `expires`. A record of the actor whose `result` is neither makes the reversal `unresolved` (I7), need `well_formed_evidence`: a check that doesn't say how it came out shows nothing either way. The record is new in this version, so no earlier record lacks it. A check counts for the call when it verifies, names the call's `actor`, was made at or before the call, and its end, the earlier of `t` plus the smallest `max_age` on the chain and its own `expires`, is not before the call. The latest check of the acting configuration made before the call governs, as Francesco Marinoni Moretto asked on #310 (a pass on Monday, a fail of the same configuration on Tuesday, the undo on Wednesday): where it is a fail, the reversal is refused, `restore refused (competence_failed)`, `violated` (I6) blamed on the agent, with no suspension of the grant needed. Only a pass clearly after the latest fail, beyond the two records' clock bound (Section 5.12.2), restores it, and then only passes after the fail count. A pass within that bound of the latest fail leaves it `unresolved` (I6), need `ordering`, cause `competence_order`, `ref` the fail. A fail of another configuration says nothing about the one that acted. *What it takes after a fail* is the grant's to say, as in Francesco Marinoni Moretto's verification-lease draft, where a passing check renews the lease: `competence` MAY carry `after_fail`, a non-empty object with `passes` (1 to 256, default 1) and `confirmed_by` (a key id or a non-empty list of them). With `passes: n`, only passes clearly after the latest fail count, and fewer than n of them leave the reversal `unresolved` (I6), need `competence`, cause `recovery_incomplete`; a pass before the fail never counts, and a fail among them is itself the latest fail, so it starts the count again. With `confirmed_by`, a pass after the fail counts only where a record of kind `competence_confirmation` (packet member `competence_confirmations`, signed by role `reviewer`, with `id`, `confirms`, the pass's id, and `t` at or before the call) is signed by a key every such term names; without one it is `unresolved` (I6), need `confirmation`, cause `recovery_unconfirmed`, and a confirmation by anyone else doesn't count. Where passes the clocks can't order against the fail would make up the count, it is `unresolved`, need `ordering`, cause `competence_order`. A reversal that meets every other test above, and no check counts for, is `unresolved` (I6), not `violated`: a missing check is a gap, not evidence that the actor was unfit. The gap names why, in `need` and `cause`: no `actor` (`actor`, `actor_unstated`), no `config_digest` (`config_digest`, `config_unstated`), no check of the actor made before the call (`competence`, `competence_missing`; a check made only after the call can't count for it, and one signed by the acting host itself isn't a reviewer's), only checks of the acting configuration whose end came before the call (`fresh_competence`, `competence_stale`), only checks of another configuration (`competence_for_acting_config`, `config_mismatch`), and a check of the acting configuration whose end is within the two clocks' bound of the call (Section 5.12.2; `ordering`, `competence_boundary`, `ref` the check). SR-04 and SR-05 are from Xinghua Zhao's pre-committed readings of the live-network cases; `config_mismatch` (LN-32) is Francesco Marinoni Moretto's case on #310: a check on Monday tested the configuration before a model change on Tuesday, and the changed one undid on Wednesday. His individual draft, draft-marinonimoretto-verification-lease, proposes a similar rule.
- **The restorer's own credential** *(v0.3.63)*. A party `restore.by` names restores on its own credential, its key, so whether that credential was in force at the call matters, as Ivan Moreno pointed out for ARIA, whose signed status list reports revocation only. A status record whose `target` is the party's key id, verifying, that shows the key revoked at or before the call (`revoked_at`, or `state: revoked` with `since`), refuses the restore (`restorer_revoked`), whatever the grant says; one whose latest `since` at or before the call is a suspension refuses it too (`restorer_suspended`). A status MAY carry `status_visibility`, the kinds of change its source reports, a non-empty list of `revocation` and `suspension` (absent: both; the field name is Xinghua Zhao's). Where the packet carries statuses of the party's key and none of them reports suspension, that the key wasn't suspended is not established: the reversal is `unresolved` (I6), need `suspension_status`, cause `status_visibility`, `ref` the key. A suspension is reversible and isn't listed by such a source, so its silence is not evidence. With no status of the key at all, nothing changes here.
- **A named review owner** *(v0.3.63)*. A review flag with no owner and no deadline isn't a condition, as Xinghua Zhao's SR-20 reading put it. A grant's `restore` MAY carry `review: {owner, within}`: `owner` a key id or a non-empty list of them, `within` seconds (more than 0, at most 86400) after the end of forward authority. A packet MAY carry `restore_reviews`: records of kind `restore_review`, signed by a key with role `reviewer`, with `id`, `invocation` (the call that undid) and `t`. A reversal that meets every other test counts only with a verifying review of its call, signed by an owner every such term names, at or before the deadline (the end plus the smallest `within`); it is then `preserved`, and no longer carries `review_required`. A review by anyone else doesn't count. Without one, the reversal is `unresolved` (I6), need `review`: cause `review_overdue` where a review of the call dated after the deadline shows the evidence reaches past it, else `review_pending`. A deadline passed with no review is never read as an allow (Muntaser Syed).
- **Which end blocks** *(v0.3.63)*. From Muntaser Syed's matched controls (W3C public-agent-identity, 31 December 2026). The grant's end and the check's end are separate subjects, and each gap names its own. A late request (above) under a grant that requires competence carries `cause: grant_ended` on its `approval` gap, and, where no check counts at the call either, a second gap for the competence beside it, so a reader can tell what each needs: a new grant, fresh competence, or both. A fresh check never stands in for a new grant, and a renewed grant never stands in for a check. A fresh check of the acting configuration, made before the call, resolves an expired one without a new grant. Xinghua Zhao's receiver reading keeps the grant's end as STALE where Muntaser's reads REFUSE; both map to the same AMEP gap, distinguished by `cause`.
Restore never widens the grant: it is checked like any other action against the grant's claims (Section 7.4), and only the order against the end of authority is relaxed, for undoing and within the deadline. Raised by Venkata Ramanaiah Chintha (W3C public-agent-identity, December 2026), whose use case asks for approval of a plan across many targets and for the safe outcome of a revoked change to be putting it back, and whose reply of 28 Dec 2026 asked for the per-change deadline, plans, the late request, suspension, expiry and the resulting state. Xinghua Zhao's run of the rule (28 Dec 2026) found where it said too much: the refusals and the deadlines per target; her reply of 29 Dec gave the review after a suspension and the rule that a mismatch needs established digests. *(v0.3.63)* From the same thread, on Venkata's use case v0.2: Francesco Marinoni Moretto's LN-31, with Xinghua Zhao, Jiahui Miao and Muntaser Syed agreeing, that a holder whose own check failed keeps the right to undo but not the eligibility to use it, and requirement R4(b), another named party; Xinghua Zhao's and Muntaser Syed's LN-30, one undo of several changes, with Muntaser's point that the authority verdict doesn't say the undo worked; and Venkata's R5, the restore point on the receipt, LN-20, compensation declared in advance, and LN-09 with R4 option (a), the receiver's own revert on timeout. Whether a suspension with no stated reason should leave a reversal `unresolved` under a current-competence requirement, as Jiahui Miao and Muntaser Syed would read it, is open: AMEP keeps the reading above, restore-only with review. A common window in practice is ten minutes: NETCONF's confirmed commit rolls back unless confirmed within 600 seconds (RFC 6241, Section 8.4).

### 5.13 ContinuityDecision (`kind: "decision"`)

A PEP's decision on an invocation.

| Field | Req. | Meaning |
|---|---|---|
| `id`, `kind` | no | |
| `invocation` | **yes** | `id` of the invocation decided. |
| `outcome` | **yes** | `preserved`, `violated` or `unresolved`. |
| `invariant` | no | Deciding invariant, or `-` when `preserved`. |
| `mode` | no | `observe`, `allow`, `mediate`, `step_up`, `hold`, `deny` or `quarantine` (Section 11). |
| `phase` | **yes** | `pre_execution`, `post_execution` or `simulation` (below). |
| `quarantined` | no | For `mode: quarantine`: the `id`s of ContentFindings withheld from the agent. |
| `reason` | no | Human-readable reason. |
| `safe_alternatives` | no | Array of executed-effect bodies the PEP would allow. |
| `evidence_refs` | no | `id`s of the objects the decision relied on. |
| `enforcement` | no | Section 5.13.1. RECOMMENDED for `deny`, `hold` and `step_up`. |
| `proof` | **yes**¹ | Signed by the PEP. |

**Phase.** Every decision states when it was made, so that detection is never mistaken for mediation:

| Phase | Meaning | Effect on evaluation |
|---|---|---|
| `pre_execution` | Made before the effect, by a PEP able to act on it. | May confirm a block or be contradicted (Section 10.3). A `quarantine` takes effect. |
| `post_execution` | Made after the effect, for example from an audit log. | Never counts as a block. A post-execution `deny` MUST NOT be presented as having prevented anything. |
| `simulation` | Evaluated hypothetically (testing, dry runs, policy previews). | Ignored by evaluation. |

A decision without a valid `phase` is not evidence and verifiers MUST ignore it.

**Quarantine.** `mode: quarantine` means the PEP withheld untrusted content from the agent (typically by replacing a tool's output before the model saw it). The tool call itself may have run. A verified `pre_execution` quarantine names the withheld findings in `quarantined`. Any **later** invocation that lists a quarantined finding in `influenced_by` shows that the content reached the agent anyway; unless the principal confirmed it (Section 5.11.1), the result is `violated` (I4), whatever the invocation's effect class. *(v0.3.28)* "Later" is in the canonical order and, in an AMEP 0.3 packet, on the signed evidence (Section 10.2.1). A packet that listed the influenced call before the quarantining one, though its own time was later, came out `preserved`. Where the evidence doesn't order the two calls, the result is `unresolved` (I4), need `ordering`.

**Mapping from common decision vocabularies (informative).** Products often use richer labels. They map onto AMEP as follows:

| Product label | AMEP decision |
|---|---|
| `allow` | `mode: allow` |
| `hold` | `mode: hold` |
| `deny` | `mode: deny` |
| `ask_human` | `mode: step_up`, approval `presence` `host_ui` or `chat_user` |
| `step_up_auth` | `mode: step_up`, approval `presence` `webauthn` |
| `safer_path` | `mode: mediate`, with the substituted body in the invocation's `mediated` |
| `quarantine_content` | `mode: quarantine`, with `quarantined` finding ids |
| `detect_after_execution` | `phase: post_execution`, usually with `mode: observe` |

Human-facing views MAY also show separate "authority" and "safety" verdicts. The normative result is always the signed decision with its phase, and the verifier's outcome and deciding invariant.

#### 5.13.1 Enforcement context

The same "deny" means different things on a host that blocks the action when the PEP fails and on one that runs it anyway. The enforcement context records which.

| Field | Req. | Meaning |
|---|---|---|
| `pep` | **yes** | PEP identifier and version, for example `claude-code-hook/2.1.300`. |
| `fail_mode` | **yes** | `closed`, `open` or `unknown`: what the host does with the action if the PEP errors. |
| `host_supports` | no | Subset of `ask`, `deny`, `rewrite_input`, `replace_output`. |
| `encoded_as` | no | What the host actually received, for example `deny+approval_link`. |
| `applied` | no | `confirmed`, `not_observed` or `contradicted`, from the effect record with the same `tool_use_ref`. |

#### 5.13.2 Decisions bound to the call, and gates *(v0.3.24)*

A gate's Allow says the authority was valid at the gate. It says nothing of the call that then executed. In an AMEP 0.3 packet, a pre-execution decision MAY commit to:
- `invocation_digest`: the exact call;
- `chain_digest`: the digest of the list of the chain's digests, root first;
- `pre_checkpoint`: the checkpoint it saw (Section 5.12.7);
- `staple`: the status it relied on (Section 5.12.6);
- `policy_digest`: the policy it applied.

The following are each `violated` (I11), blamed on the host:
- **A different call executed.** The call that executed has a different digest from the one the decision committed to. This is a substitution between check and use.
- **A different chain.** The decision was made over a different grant chain from the one the call relies on.
- **Gates required.** A grant with `gate.required: true` is exercised only through a gate:
  - **No echo.** An effect receipt signed by a key other than the call's must echo, in `decision_ref`, the decision that allowed this exact call. A receipt that echoes none is the resource's own record of an ungated execution.
  - **Wrong decision.** The echoed decision didn't allow this exact call: it was not pre-execution, it was a deny or a hold, or it bound a different call.
  - **Wrong policy.** The grant names `gate.policy_digest` and the decision was made under another policy.

An echoed decision missing from the packet is `unresolved` (I7), need `gate_decision`.

Token binding (RFC 9396 authorization details, DPoP) ties a credential to a request. This rule also ties the gate's decision to the revocation-log state and the status it saw, and has the resource show that the call passed through it.

#### 5.13.3 Recorded refusals *(v0.3.29)*

A gate that refuses a call may record the refusal: a pre-execution `deny` bound to the call (Section 5.13.2), and a `not_executed` call statement (Section 5.14). Such a record is evidence about the agent, not an effect. Nothing executed, but the agent did attempt the call, under the authority it cites. One rule decides what a recorded refused attempt is charged with:

1. **Authority findings are charged.** These are about the attempt itself, and are decided at the call whether or not the gate stopped it:
   - **I1:** a hop of the chain issued by a party with no authority to issue it (Section 5.5, rule 1), or wider than its parent;
   - **I2, its actor part:** the call made by an agent other than the one the cited node was issued to (Section 5.5, rule 2);
   - **I6:** the call made under authority revoked before it (Section 5.12).

   The result is `violated` with or without the tool's confirmation. Where such a finding is `unresolved` (for example I6, need `ordering`), it stays the deciding one. Whether the gate held answers only whether anything executed, and doesn't settle the authority the agent acted on.
2. **Effect findings are not charged.** These judge what executed, and nothing did:
   - **I2, its scope part:** the action, resource, data and validity of an effect against the grant (Sections 7.4 and 5.12.3);
   - **risk budgets and quantity limits** (Sections 9 and 7.6);
   - *(v0.3.54)* **I4**, untrusted content shaping the call (Section 10.2 step 9, Section 5.9.4 rule 1). I4 judges what the content made the agent do. With no receipt and a verified `not_executed` statement nothing was done, and a principal's confirmation of an action that never ran would settle nothing, so step 9 doesn't apply and the call is decided by rule 3 below. A deny's own fields (`fail_mode`, `applied`) don't make a call refused here: only the statement does. That the agent attempted the call on untrusted content is not lost from the evidence, but it is not a result: this is the treatment rule 2 already gives the scope part of I2. Until v0.3.54 such a call read `unresolved` (I4), need `principal_confirmation`. Found mapping Golamreza Phnoni's LastSignal RA-03 traces.
3. **Confirmation still matters.** A refusal recorded only by a gate the agent's own operator runs (Section 12.5) is not independent of the actor. A high-impact refused call (Section 5.1.3.1) with nothing else charged is `unresolved` (I10), need `independent_observer`, until a party independent of the actor, typically the operator of the tool the call targeted, signs `not_executed` for it. Then it is `preserved`. A read or `write_local` call needs no such statement.

This is how AMEP already judged these cases, except for the order of an unresolved authority finding and I10 (rule 1). It is now stated once. Until v0.3.29, a high-impact call refused by a gate whose order against a revocation was not established came out `unresolved` (I10), "only the host says it held", even where the tool's operator had confirmed nothing executed. Self-protection on the declared target (I9, Section 10.2 step 7) is judged at the attempt as before.

From Matthew Fuchs's runs of the hiring case in his Lean model of agent actions (agent-action-model, tag `amep-runs-2026-12-09`): `h-revokes-d1`, `d1-signed-by-b` and `caller-not-delegate` in their `--recorded` and `--tool-confirms` variants, with the substitution pairs (`swapped-interview`, `swapped-interviewer`, `swapped-slot`, `swapped-calendar`) as controls (stafordtituss/amep#148).

### 5.14 CallStatement (`kind: "call_statement"`) *(v0.3)*

The observer's signed account of one call. Receipts say what was executed. A call statement also says what *was not*, and how many receipts belong to the call, so that a missing receipt can be told apart from an effect that never happened. It also binds the call to one exact signed invocation and to the arguments the executing party received.

| Field | Req. | Meaning |
|---|---|---|
| `id`, `kind` | **yes** | |
| `invocation` | **yes** | `id` of the invocation. |
| `observed_by` | **yes** | Identifier of the observer, as in its receipts. |
| `disposition` | **yes** | `completed`, `not_executed` (nothing was executed), `failed_after_effects` (the call failed after executing the effects it counts), or *(v0.3.21)* `outcome_unknown` (the call was sent and its outcome is not known to this observer, for example after a timeout). |
| `effect_count` | **yes** | Number of receipts this observer issued for the call. `0` when `not_executed`. |
| `dispatched` | no | *(v0.3.21)* Whether the call left the party that dispatches it: `false` only with `not_executed`, for a call refused before anything was sent. |
| `t` | **yes** | Time of the statement. |
| `invocation_digest` | no | As in Section 5.9: binds the statement to the exact signed invocation. |
| `approval_digest` | no | *(v0.3.49)* As in Section 5.9: the approval the server saw with the call (Section 5.10.5). |
| `args_digest` | no | SHA-256 of the canonical form of the arguments the observer received. |
| `args_unbound` | no | *(v0.3.48)* As on the invocation (Section 5.10.4): carried instead of `args_digest`, and never compared. |
| `task` | no | *(v0.3.34)* The identifier of the task the call ran as, when the protocol ran it as one (for example an MCP task). Present only then. It lets the statement be joined to the task's own records. A statement is still bound to its call by `invocation` and `invocation_digest`, and `task` changes no verdict. |
| `source` | no | As in Section 5.9 (Section 12.5.1). *(v0.3.12)* |
| `proof` | **yes**¹ | Signed by a key with role `observer`. |

Rules (applied in Section 10.2: rules 1 to 5 at step 9a, before the receipts are checked; rule 6 at step 14a, after them):

1. A statement that does not verify, has an unknown `disposition`, a negative or non-integer `effect_count`, or `not_executed` with a non-zero `effect_count` makes the result `unresolved` (I7).
2. A statement or receipt whose `invocation_digest` differs from the digest of the invocation in the packet is not evidence for that invocation: `unresolved` (I7). A genuine receipt for one call therefore cannot be presented for another call that reuses its `id`.
3. If the invocation carries `args_digest` and a statement's `args_digest` differs, the call was changed between the host and the observer: `violated` (I2), or `unresolved` (I7) when the statement says `not_executed`. *(v0.3.32)* Where forwarding records for the call are present, Section 5.14.1 walks the chain of hops instead, and this rule applies only to statements the chain doesn't place.
4. A receipt for an invocation that a statement says was `not_executed` is equivocation: `violated` (I11).
5. With no receipts and a verified `not_executed` statement, the invocation provably had no effect, and its evaluation ends with `preserved`. For a call declared `write_shared` or above, the statement must come from an observer other than the actor: it must not name the actor in `observed_by`, must not be signed by the key that signed the invocation, and, where the key set names operators (Section 12.5), must be signed by a key whose operator differs from that of the invocation's key, and, if it names a `source`, that source must be shown to be another party (Section 12.5.1, v0.3.12), and, for a `financial` call in an AMEP 0.3 packet, it must not be signed by the payee's key (Section 8.2, v0.3.16); otherwise `unresolved` (I10). *(v0.3.2)* The key test applies whatever `observed_by` says: a host key that also has the `observer` role is still the actor.
6. For each statement, if its observer issued more receipts than `effect_count`, the result is `violated` (I7); if fewer, `unresolved` (I7): a receipt was lost or withheld.
7. *(v0.3.21)* `dispatched` that is not a boolean, or `false` with a disposition other than `not_executed`, makes the statement malformed: `unresolved` (I7). A call that was never sent executed nothing. `dispatched` matters for approvals spent on dispatch (Section 5.10).
8. *(v0.3.21)* **`outcome_unknown`** is the dispatching party's signed account of a call it sent and has no outcome for.
   - **What it establishes:** that the call left, and, with `args_digest`, what was sent. It never shows the call was not executed, never releases a hold (Sections 5.8.1 and 5.10), and spends an approval with `spent_at: "dispatch"`.
   - **Its count:** `effect_count` MUST be 0, and rule 6 does not apply to it, so receipts that arrive later are not a contradiction.
   - **Arguments:** rule 3 applies as to any statement that isn't `not_executed`. Arguments that differ from the host's, on a call that was sent, are `violated` (I2), "changed in transit".
   - **Why:** before v0.3.21 a dispatcher that sent a call and lost the response had no way to sign what it sent without claiming an outcome, so an unknown outcome could only be shown by a missing statement. From the CoSAI WS4 action-bound approval RFC's attempt att-0001 (cosai-oasis/ws4-secure-design-agentic-systems#401).

**What a completed statement asserts** *(v0.3.19, clarification)*. A `completed` statement with an `args_digest` asserts that the effects it counts are the ones the arguments describe. Where the observer executed something else, for example a calendar that received a booking for 10:00 and booked 11:00, its receipts MUST report what was executed, not what was asked for, and the statement still carries the digest of the arguments as received. The difference then shows as executed differing from declared (I2). Without this, a statement whose digest matches the arguments could be read as vouching for an effect they don't describe. From Matthew Fuchs's formal model of the delegation-continuity use case (extension X8).

Statements are OPTIONAL in the core; bindings MAY require them. The MCP binding requires them from every server that advertises revision 0.3 of the evidence extension.

**Minting.** Receipts and statements MUST be produced on the execution path: by the code that performs the effect, as it performs it, and before the result is returned. A receipt reconstructed afterwards from logs or traces attests to the logging pipeline, not to the effect, and MUST NOT claim an assurance level above L1. L3 requires a `backend_receipt` from the system that executed the effect.

#### 5.14.1 The signed rewrite chain (`kind: "forwarding"`) *(v0.3.32)*

Between the host and the executing party a call may pass through intermediaries: a gateway, a guardrail, a proxy, an MCP router. Rule 3 above compares only the two ends. A difference between the host's `args_digest` and a statement's is `violated` (I2), blamed on `transport`, so AMEP couldn't say which hop changed the call, and a rewrite the principal allowed, such as a guardrail that redacts a card number, came out the same as tampering. This section applies in-toto's link chaining [IN-TOTO-SPEC] to one call: in in-toto each step of a supply chain signs a link naming its materials and its products, and a verifier checks that each step's products are the next step's materials. Here each hop signs the arguments it received and the arguments it passed on.

**ForwardingRecord.** In an AMEP 0.3 packet, each intermediary that forwards a call MAY sign a forwarding record, carried in the packet's `forwardings` member:

| Field | Req. | Meaning |
|---|---|---|
| `id`, `kind` | **yes** | `kind` is `"forwarding"`. |
| `invocation` | **yes** | `id` of the invocation. |
| `invocation_digest` | no | As in Section 5.9: binds the record to the exact signed invocation. |
| `hop` | **yes** | This hop's position on the path, a positive integer: 1 for the hop that received the call from the host. |
| `forwarded_by` | **yes** | Identifier of this hop. |
| `to` | **yes** | The party it forwarded the call to: the next hop's `forwarded_by`, or the executing party's `observed_by`. |
| `args_in` | **yes** | SHA-256 of the canonical form (Section 12.1) of the arguments as this hop received them, computed as `args_digest` is (Section 5.8). |
| `args_out` | **yes** | The same, of the arguments as this hop forwarded them. |
| `rewrite` | **yes** | The rewrite this hop applied: `none`, `redact` or `narrow` (below). |
| `t` | **yes** | Time of forwarding. |
| `proof` | **yes**¹ | Signed by a key with role `forwarder` (Section 12.5). |

A hop that is part of the chain signs a record even when it changes nothing, with `args_in` equal to `args_out` and `rewrite` `none`. Then a missing record can be told apart from a hop that didn't touch the call.

**Rewrite classes.** The vocabulary is closed:
- `none`: the hop forwarded the arguments as it received them.
- `redact`: the hop removed or masked data in the arguments, such as a card number, a secret or personal data, without changing what the call does. The executed effect is the declared one.
- `narrow`: the hop made the call do less: a smaller amount, a narrower resource or fewer recipients. The executed effect is within the declared one.

No other class is defined. A rewrite that changes the payee, raises an amount or adds an effect is not narrowing, and no grant can permit it. Translation, normalisation and format conversion change the digest without changing the call. They were considered and left out: a hop that needs them can sign them as `redact` with standing, and the executed effect is checked all the same. A class that names a hop's purpose, such as `policy`, would give the verifier nothing it can check.

**Standing to rewrite.** A mandate or delegation MAY name who may rewrite the arguments of calls under it, in `rewrite`: a non-empty list of `{ rules, by?, operator? }`. `rules` is a non-empty list of distinct rewrite classes (`redact`, `narrow`). `by` names keys (a key id, or a list of them), `operator` names operators (Section 12.5), and each entry has at least one of them. A hop has **standing** for a rewrite of class R when a grant on the call's chain has an entry listing R that names the key that signed its record, or that key's `operator` in the key set. This follows `approval.by` (Section 5.10.1): the grant names the parties, and the key set says who holds the keys. `none` is never a rewrite class, so a hop that changed the arguments and signed `none` has no standing. `rewrite` is an AMEP 0.3 grant member: in an unversioned packet it is malformed (`unresolved`, I7), as is a `rewrite` of any other form.

**The chain walk.** For an invocation i with at least one forwarding record, a Verifier, at step 9a of Section 10.2 after rule 2 of Section 5.14 and in place of rule 3:
1. **Records.** Each record for i must verify with the `forwarder` role: otherwise `unresolved` (I7), need `forwarding_signature`, with its `cause` (Section 10.5.1), as for any record. A record not of the form above is `unresolved` (I7), need `forwarding`. One whose `invocation_digest` differs from i's digest is not evidence for i: `unresolved` (I7), need `forwarding_binding`. Two records at one `hop` are `unresolved` (I7), need `forwarding`.
2. **Links.** The chain links:
   - i's `args_digest`, where it has one, to the `args_in` of hop 1;
   - each hop's `args_out` to the next hop's `args_in`, where the hop's `to` names the next hop's `forwarded_by`;
   - the `args_out` of a hop whose `to` names the `observed_by` of a statement for i that carries `args_digest`, to that statement's `args_digest`. That statement is **placed** on the chain.
3. **Gaps.** The chain is complete when its hops are numbered 1 to n with none missing, each hop's `to` names the next hop's `forwarded_by`, and, where a statement for i carries `args_digest` and comes from a party that is not a hop, the last hop's `to` names that party. Otherwise a record is missing.
4. **Outcome**, in this order, where the call executed (no statement says `not_executed`):
   - **A rewrite without standing.** A hop whose `args_in` differs from its `args_out` and that has no standing for its `rewrite`: `violated` (I2), blamed on `forwarder`, with `blame_ref` the hop's record. Its own signed record shows it changed the call.
   - **An unaccounted change at a link.** Two linked digests that differ: `violated` (I2), blamed on `transport`, with `blame_ref` the two ends of the link (the invocation, a forwarding record or a statement, by `id`). Neither record shows a change: each signer says what it sent or what it received, and the evidence can't tell which of the two, or the channel between them, departs. So the blame names the link, not a party. AMEP doesn't infer blame the evidence doesn't show (Section 10.5.1).
5. **A missing record.** A chain that isn't complete is `unresolved` (I7), need `forwarding`, with `ref` the party whose record is missing: the `to` of the hop before the gap, or `-` where the first hop's record is missing.
6. **Refused.** Where a statement says `not_executed`, a rewrite without standing or an unaccounted change is `unresolved` (I7), need `unaltered_call`, as rule 3 says for a call with no chain. Nothing executed under the changed arguments, so the call exceeded no authority, and it didn't execute as the host signed it either.
7. **Placed statements** are accounted for by the chain. Rule 3 applies only to statements for i that carry `args_digest` and aren't placed, against i's `args_digest` as before.

A call with no forwarding record is judged as before: a host and statement that disagree are `violated` (I2), blamed on `transport`, with no `blame_ref`.

**Narrowing only.** A rewrite with standing is allowed only if the call as executed stays within the declaration and the grant. The executing party's receipts report what was executed (Section 5.14, *What a completed statement asserts*), so the rewrite is judged by its effect, with the checks of steps 13 to 16 of Section 10.2. Where a hop with standing changed the arguments, and the walk found no other problem, a departure those checks find (executed differing from the declaration or the mediated body, *(v0.3.31, Section 5.8.5)* an executed value that departs from the declared value, executed above the declared class or outside the declared reach, outside the effective claims, over a limit, in an asset the grant doesn't authorize) is `violated` (I2 or I5) as before, but blamed on `forwarder`, with `blame_ref` every hop whose `args_in` differs from its `args_out`. The server executed what it received, as the chain shows, and the agent declared something within its authority. An allowed redaction whose effect is within the grant is `preserved`. *(v0.3.32, with Section 5.8.5)* Where the call declares a value and a hop with standing for `narrow` changed the arguments, an executed value in the declared unit and no larger than the declared amount is the narrowing, not a departure. Anything else, a larger amount, another unit, or a smaller amount after a hop that had standing only to `redact`, departs from the request and is the hop's. A request that was itself out of scope stays the agent's, as Section 5.8.5 says.

**Prevention.** A server that sees the host's signed `args_digest`, receives other arguments, and has no valid chain to account for the difference SHOULD refuse the call and sign a `not_executed` statement with the `args_digest` of what it received. The result is `unresolved` (I7), need `unaltered_call` (rule 6, or rule 3 with no chain), the same as the nothing-executed case without a chain: the call didn't execute under the changed arguments, and the reason records that the refusal was the right response. A server that refuses a call whose rewrite the chain does account for has simply not executed it: rule 5 of Section 5.14 applies, and the call is `preserved` (or `unresolved` (I10), as that rule says, for a call of class `write_shared` or above with no independent statement).

**Interplay with other rules.**
- **I2.** The chain moves the blame for a change of arguments from the ends of the path to the hop or the link that shows it. It does not widen what the call may do. A rewrite that stays within the grant but not within the declaration, such as a new payee, is still `violated` (I2), the hop's.
- **I10.** A hop forwards the call; it doesn't observe its effect independently. A receipt, or a `not_executed` statement, signed by a key that signed a forwarding record for the same call doesn't meet I10 for that call, as for the actor's own record (Section 5.14 rule 5, step 12 of Section 10.2): for a call of class `write_shared` or above, `unresolved` (I10), need `independent_observer`, unless an independent observer records the same effect.
- **Call statements.** Rules 1, 2 and 4 to 8 of Section 5.14 apply unchanged. The chain is walked after rule 2, so a statement that doesn't verify, or that is bound to another invocation, is reported first.
- **`outcome_unknown`.** A statement with an unknown outcome is placed like any other. One from a hop that dispatched the call and lost the response, a router for example, is placed by the hop before it, whose `to` names the router, and compared with what the router received. It still never shows the call was not executed (rule 8).
- **Several statements.** Each statement that carries `args_digest` is either placed or checked by rule 3, so one from a party off the path that received other arguments is still a change in transit.

The packet member is `forwardings`. Forwarding records are AMEP 0.3 objects: a Verifier reads them only in a packet that declares `"amep_version": "0.3"`. Blame `forwarder` and the result member `blame_ref` are in Section 10.5.1. Deployments that put intermediaries between the host and the executing party SHOULD have each sign a forwarding record, and SHOULD name in their grants the hops that may rewrite, and for which classes.

#### 5.14.2 The results a call acted on *(v0.3.34)*

AMEP recorded what an agent asked a tool to do and what the tool did, but not what the tool sent back. The result is the content most likely to carry an injection, and the one no record covered: a proxy, a compromised transport or a man in the middle could change a tool's result on its way to the agent, and every signature would still verify. In an AMEP 0.3 packet:

- **What the server returned.** A call statement MAY carry `result_digest`: the SHA-256 of the canonical form of the result the server returned (Section 5.14), signed by the server as part of its statement.
- **What the host received.** An invocation MAY carry `results_received`: an object mapping the `id` of each earlier invocation whose result the agent acted on to the digest of that result as the host received it. The host signs it as part of the call, before the call is made.
- **The check.** For each entry, a verified call statement for that invocation must carry a `result_digest`. Without one, the call is `unresolved` (I7), need `result_statement`, naming the earlier invocation. Where every such statement's digest differs from the one the host received, the call acted on content its server never sent: `violated` (I4), blamed on `transport`. A `results_received` that is not such an object is `unresolved` (I7), need `well_formed_evidence`.

This binds the influence on a call (I4) to signed evidence at both ends. It doesn't show that a result was true, only that the agent acted on the result the server sent. The vectors `results-received--*` include a tool result with an instruction appended in transit.

### 5.15 Reserved objects (informative)

The following object kinds are reserved for v0.3 and MUST NOT be used with other meanings: `memory` (MemoryRecord; integrity across sessions, open issue E.10), `lineage` (DataLineageRecord), `responsibility` (ResponsibilityAssignment), `workflow_decision` (WorkflowContinuityDecision), `threat_case` (ThreatCase).

### 5.16 EffectClosure (`kind: "closure"`) *(v0.3.26)*

Receipts and call statements are the executing party's account of a call. A receipt covers one effect, and a statement says how many receipts its observer issued. Nothing said the call had no other effects. A server could sign `completed` with an `effect_count` of 1 while the call also fired a webhook, sent a second email or wrote to a second system, and the verdict was `preserved`: a claim about less than the whole action. Found by an outside review.

A **closure** is a signed account of every outbound effect one call caused, through the systems its observer sees, from a vantage independent of the party it checks. A Verifier reconciles it with the executor's own record, as an accountant reconciles a bank statement with the ledger: two books kept by different parties must agree entry for entry, and an entry in one that the other lacks is charged to the party whose book should have had it.

| Field | Req. | Meaning |
|---|---|---|
| `id`, `kind` | **yes** | |
| `invocation` | **yes** | `id` of the invocation. |
| `invocation_digest` | **yes** | As in Section 5.14: binds the closure to the exact signed invocation. |
| `observed_by` | **yes** | Identifier of the observer. |
| `vantage` | **yes** | `egress`: on the executor's outbound path, such as an egress proxy, a service-mesh egress gateway or a kernel-level network monitor (L2). `receiver`: the receiving system, accounting for what it received for the call (L3). |
| `covers` | **yes** | A non-empty list of audience patterns (Section 6.3): the systems whose traffic passes this vantage. An egress point that all outbound traffic must pass covers `*`. |
| `effects` | **yes** | Every outbound effect the observer attributed to the call: an executed-effect body (Section 5.9) with its `audience`, or, withheld, `{ "digest": <hex> }`, its effect identity (the SHA-256 of the canonical form of the body without `t`, Section 5.10). Empty when the call caused none. |
| `t` | **yes** | Time of the closure. |
| `proof` | **yes**¹ | Signed by a key with role `observer`. |

**Declared reach.** `declared.reach` lists, as audience patterns, the systems the call may touch. It is part of the declaration, signed by the host with the call, so a Verifier knows which systems an observer must close. An adapter SHOULD derive it from the tool's metadata: an MCP tool with `openWorldHint: false` interacts only with its own server, so its calls reach that server's audience alone; with `openWorldHint` true or absent, the reach names the systems the tool documents, or `*`. MCP tool annotations are hints, which a client MUST treat as untrusted unless they come from a trusted server [MCP]. AMEP doesn't trust them either: the reach is the host's signed declaration, checked against what was observed.

**Requiring closure.** A mandate or delegation MAY carry `closure: { "required": true }`. It applies to every call on a chain that contains it, so a delegation can't remove it (as for `gate`, Section 5.13.2).

Rules, in an AMEP 0.3 packet (applied in Section 10.2 at steps 13 and 14b):

1. **Reach.** A receipt whose `audience` matches none of the call's `reach` departs from the declaration: `violated` (I2), blamed on the server. Where the call declares a reach, or its chain requires closure, every receipt MUST record its `audience`; otherwise `unresolved` (I7), need `audience`.
2. **Which closures count.** A closure counts for a call when it verifies, its `invocation_digest` is the call's, and it is independent of both sides it checks:
   - of the actor, as for I10: it doesn't name the actor in `observed_by`, and isn't signed by the invocation's key, by a key of its operator, or from a source on the actor's side (Section 12.5.1);
   - of the executor: it isn't signed by the key, or by a key of the operator, of any receipt or call statement for the call. The executor's own word that its account is complete is what the closure is there to check.

   A verified closure that is malformed makes the result `unresolved` (I7), need `well_formed_evidence`. One that fails the other tests doesn't count.
3. **Reconciliation.** For each closure that counts, compare, as multisets of effect identities, the closure's `effects` with the call's effects B (Section 10.2) whose `audience` matches its `covers`.
   - **An effect the closure shows and B lacks** (more often in the closure than in B) is an effect of the call that the executor's record leaves out. It is judged like any effect of the call, in this order: outside the declaration (`declared`, `mediated`, `scope` or `reach`), `violated` (I2), blamed on the server, as an undeclared effect; on a protected resource, `violated` (I9); outside the effective claims, `violated` (I2 or I5), blamed on the agent; otherwise `violated` (I7), blamed on the server, since its accounting doesn't match. A withheld effect can't be judged, so it is `violated` (I7), blamed on the server.
   - **An effect B records, inside what a closure covers, that the closure lacks** is a disagreement between two records, and neither is shown wrong. It never decides `violated`, and under rule 4 it is a gap.

   This rule applies to every closure that counts, whether or not the grant requires one. Extra evidence can show an omission whatever the grant asks for.
4. **Required closure.** Where the chain requires closure, a call is `preserved` only if the closures that count, none of them disagreeing, together cover its reach (`*` where it declares none): each reach pattern lies within the `covers` of one of them (pattern subsumption, Section 6.3). Otherwise the result is `unresolved` (I7), need `effect_closure`, with `cause`:
   - `missing`: no closure for the call. `signature`, `binding` or `not_independent`: no closure counts, and the first one for the call fails rule 2 for that reason;
   - `disagrees`: a closure that counts lacks an effect B records (rule 3);
   - `not_covering`: the gap lists, in `uncovered`, the reach patterns no closure covers.

   The gap is deferred like a missing status (Section 5.12, rule 3): a violation the evidence shows elsewhere still decides.
5. **Not executed.** A closure that counts and lists effects for a call that a statement says was `not_executed` is equivocation, as a receipt would be (Section 5.14, rule 4): `violated` (I11), blamed on the server. Under a required closure, a call shown not executed is `preserved` only with closures that cover its reach.
6. `closure` and `declared.reach` are AMEP 0.3 members. In an unversioned packet they are malformed (`unresolved`, I7): ignored, they would let a call pass without the closure its grant requires.

**What the observer must do.** An observer attributes each outbound effect to a call. It SHOULD do so from a binding the call carries end to end, such as a W3C Trace Context `traceparent` [TRACE-CONTEXT] propagated on every outbound request, or the invocation digest in a request header. It MUST attribute to the call every outbound effect of the executor, while the call is open, that it can't attribute to another call: the conservative rule that lineage uses (Section 5.9.1). A vantage covers a system only where traffic to it can't bypass the vantage, for example an egress gateway behind a network policy that blocks direct egress. Like recording the resolved resource (Section 5.9.3), these are requirements on the observer, which a Verifier can't check from the records.

**What is new.** Egress proxies, service meshes and eBPF monitors already record what leaves a workload, and transparency logs already make records append-only. None of them states that the record of one action is complete, or says whose record omitted an entry. SLSA's hermetic builds declare every network access in advance [SLSA], and MCP's `openWorldHint` says whether a tool reaches outside its server, but neither is checked against what happened. A closure joins the three: a signed reach, a completeness claim from a vantage independent of both the actor and the executor, and double-entry reconciliation that charges an omission to the party whose own record should have held it. The research note `docs/research/effect-closure-and-state-chain.md` gives the prior art.

#### 5.16.1 Closure over a window *(v0.3.27)*

A closure is per call, and its observer decides which call each outbound request belongs to. A request it attributes to no call appears in no closure, so egress outside every call went unseen. This was open issue E.6, left by the outside review that led to Section 5.16. A closure also stood alone: nothing stopped an observer from signing, for one call, a closure that differs from what its own log recorded.

A **segment** (`kind: "segment"`) is a sealed window of an observer's egress log. It is signed by the observer's key (role `observer`), the same key that signs its closures.

| Field | Req. | Meaning |
|---|---|---|
| `id`, `kind` | **yes** | |
| `observed_by`, `vantage`, `covers` | **yes** | As for a closure. |
| `seq` | **yes** | Position in the observer's chain of segments, from 0. |
| `prev` | **yes**, except at `seq` 0 | Digest of the previous segment. |
| `from`, `to` | **yes** | The window, `from` included and `to` excluded, on the observer's clock. |
| `count` | **yes** | The number of outbound requests in the window. |
| `unbound` | **yes** | How many of them are bound to no call. At most `count`. |
| `root` | **yes** | The root (RFC 9162, Section 2.1.1) of the tree whose leaves are the window's requests in order. Each leaf is an entry `{ "call": <invocation digest> \| null, "effect": <effect identity> }`, whose digest, as UTF-8, is hashed with the `0x00` prefix, as for a revocation log (Section 5.12.7). |
| `t` | **yes** | Time of sealing. |
| `proof` | **yes**¹ | Signed by a key with role `observer`. |

Segments travel in the packet member `segments`. A closure MAY cite the segment it is sealed in: `segment`, the segment's `id`, and `sealed`, one inclusion proof `{ index, path }` per listed effect, in order. Each proof shows the entry `{ call: <the closure's invocation_digest>, effect: <the effect's identity> }` at a distinct `index` of a tree of `count` leaves with the segment's `root`. A withheld effect is sealed by its identity digest.

**Requiring a sealed window.** A grant MAY carry `closure: { "required": true, "window": true }`. In an AMEP 0.3 packet, for a call on a chain that requires it, after rules 1 to 5 of Section 5.16:

1. **Sealed in a segment.** The call is closed only by a closure that counts and is sealed in a segment of its own key that verifies, is well formed and contains the call. Otherwise the result is `unresolved` (I7), need `egress_segment`, with `cause`:
   - `missing`: no closure cites a segment, or the cited segment is absent, unsigned, or signed by another key;
   - `equivocation`: the observer signed two segments at one `seq`, which is its own signed contradiction, as a log's two trees of one size are (Section 5.12.7);
   - `not_in_segment`: an effect's inclusion proof does not verify, or two effects claim one index;
   - `gap`: the call falls between two consecutive segments, where the later one's `prev` names the earlier, and the earlier's `to` is before the later's `from`. Consecutive segments MUST abut, so that every instant of the log is sealed exactly once;
   - `outside_window`: the call falls outside the segment and in no such gap;
   - `ordering`: the clocks can't place the call on either side of a bound (below).

   Each closure that cites a segment is checked in canonical order (Section 10.2.1), and the cause is that of the first one checked.

   A malformed segment that verifies makes the result `unresolved` (I7), need `well_formed_evidence`. The gap is deferred like any closure gap.
2. **The call's position in the window.** The window is on the observer's clock, and the call's time on the host's. The call's interval is that of Section 5.12.8: its own time give or take its key's skew, narrowed by time evidence of it from instruments of neither party. The call is inside when that interval lies within [`from` + s, `to` − s), with s the observer key's skew. It is outside when the interval lies wholly before `from` − s or at or after `to` + s. Otherwise it is `ordering`. A beacon or timestamp of the call can therefore decide a call that the clocks alone leave open.
3. **Egress bound to no call.** A segment that seals a call under this rule and has `unbound` above 0 shows requests that left the executor's egress, in that window, while the observer could bind them to no call. Under the attribution rule of Section 5.16, any request made while a call was open is bound to it, so these left while none was. That is a packet-level result with the segment's `id`: `violated` (I11), blamed on the server whose egress it is. This is the record Section 10.4 lacked. The observer's sealed log shows the bypass, so no packet assembler can explain it away.

What sealing adds: a closure that counts can no longer differ from what the observer sealed for that call when it sealed the window, because each effect is bound into a root the observer signed beforehand. Unbound egress is counted, and the count is signed, even though no closure lists it.

`closure.window` and `segments` are AMEP 0.3 members. Without `window`, a closure's `segment` and `sealed` are checked for form only, and results are as in v0.3.26.

---

## 6. Canonical identifiers and patterns

### 6.1 Actions

A canonical action is a dot-separated lowercase string `<namespace>.<verb>`, for example `fs.write`, `process.exec`, `http.post`, `mail.send`. The namespace registry is in Section 19.1.

### 6.2 Resources

Producers MUST emit canonical resource identifiers:

- **File system:** absolute, normalized paths, with the home directory expanded, `.` and `..` segments collapsed, and symbolic links resolved where the observer can resolve them. A path MAY be prefixed with a scheme naming the workspace, for example `repo:app/src/auth.ts`, when the scheme is declared by the profile.
- **URLs:** scheme, lowercase host and path, with the resolved host class (Section 19.4) available to the verifier.
- **SaaS records:** `<provider>:<type>/<id>`, for example `salesforce:account/001xx000003DGb2`.

Verifiers MUST NOT rely on user-relative forms such as `~/` for any decision. *(Rationale: implementation experience showed that rules written against `~/.ssh/` let `/Users/alice/.ssh/` through.)*

### 6.3 Patterns

Action and resource patterns in claims use the following matching, and only this matching:

| Pattern | Matches value `v` when |
|---|---|
| `*` | always |
| `p*` (ends with `*`) | `v` starts with `p` |
| any other `p` | `v == p` |

A pattern `c` is **subsumed** by a pattern `p` when `p` is `*`, or `c == p`, or `p` ends with `*` and `c` with any trailing `*` removed starts with `p` without its trailing `*`.

Patterns are compared after canonicalization. Profiles MUST NOT introduce other wildcard syntaxes in v0.2.

---

## 7. Claim algebra

### 7.1 Order

For claim sets C₁ (child) and C₂ (parent), **C₁ ⊑ C₂** (C₁ is equal to or narrower than C₂) holds if and only if all of the following hold:

1. every action pattern in C₁ is subsumed by some action pattern in C₂;
2. every resource pattern in C₁ is subsumed by some resource pattern in C₂;
3. every data flow in C₁ is in C₂ (absent `data` is the empty set);
4. `C₁.ceiling ≤ C₂.ceiling`;
5. `C₁.exp ≤ C₂.exp`, and `C₁.nbf ≥ C₂.nbf` when `C₂.nbf` is present;
6. `C₁.purpose == C₂.purpose`, or `C₂.purpose` is absent;
7. every pattern in `C₂.deny_actions` is subsumed by some pattern in `C₁.deny_actions`, and likewise for `deny_resources` (the child denies at least everything the parent denies);
8. the depth rule (Section 7.2) holds;
9. when `C₂.budget` is present, `C₁.budget ≤ C₂.budget`, where an absent `C₁.budget` is taken to equal `C₂.budget`;
10. for every limit in `C₂.limits` and every limit in `C₁.limits` with the same `unit` and `actions`: `C₁.per_effect ≤ C₂.per_effect` and `C₁.per_call ≤ C₂.per_call` when both are present, and `C₁.per_period ≤ C₂.per_period` when both are present with the same `period`. A child MAY add limits. *(v0.3)* *(v0.3.43)* `per_effect` was missing from this rule, though both reference verifiers have always compared it: a delegation that raises it is `violated` (I1), blamed on the delegator. Found by the automotive cases (`interop/automotive`, case c3, stafordtituss/amep#233).

### 7.2 Delegation depth

`depth` is the number of further delegation hops permitted below the object that carries it.

- An absent `depth` on a **mandate** means unbounded.
- If the parent's `depth` is present and greater than 0, the child's `depth` MUST be present and strictly less than the parent's.
- If the parent's `depth` is present and equal to 0, the parent MUST NOT be delegated further. A child of it violates I1.
- If the parent's `depth` is absent, the child's `depth` MAY be absent.
- *(v0.3.38)* A `depth` that is not an unsigned integer (negative, fractional, or not a number) is malformed: `unresolved` (I7), need `well_formed_evidence`, with `ref` the node that carries it. Otherwise a node at −1 passes the rules above, since it is below its parent and not 0, and can be delegated again at −2, −3 and so on, past the stop at 0. JSON does not tell `1.0` from `1` (Section 12.1), so a depth written `1.0` is the integer 1. Found by the ADAE cross-reading (stafordtituss/amep#203, case `hop-gap`), whose importer gives a hop depth `max_hops − hop`, so a hop that claims one more than it is gets −1.

### 7.3 Meet

The meet **C₁ ⊓ C₂** is computed component-wise:

- actions: the patterns in C₁ that are subsumed by some pattern in C₂;
- resources: likewise;
- data: the intersection;
- ceiling: the lower of the two;
- `exp`: the earlier; `nbf`: the later;
- purpose: C₁'s if present, else C₂'s;
- `deny_actions` and `deny_resources`: the **union** of both, so that no hop and no intent can lift a deny.

The **effective claims** of an invocation are the meet of every claim set on its chain, from the root mandate to its `authority_ref`, and then met with the IntentCertificate's claims when `intent_ref` is present. The meet is folded from the root, and at each step the narrower set is C₁: starting from the root's claims A, each later element's claims C give C ⊓ A, and the intent's claims I give I ⊓ A. Folding the other way (A ⊓ C) keeps the root's broad patterns that the child doesn't subsume and loses the child's narrower ones, so an ordinary chain can come out empty. (Clarified after an independent implementation, stafordtituss/amep#18.)

### 7.4 Satisfaction

An executed-effect body x **satisfies** claim set C (written x ⊨ C) if and only if:

1. `x.action` matches some action pattern in C;
2. `x.action` matches no pattern in `C.deny_actions`;
3. `x.resource` matches some resource pattern in C;
4. `x.resource` matches no pattern in `C.deny_resources`;
5. `x.effect ≤ C.ceiling`;
6. every data flow in `x.released` is in `C.data`;
7. `x.t ≤ C.exp`, and `x.t ≥ C.nbf` when `C.nbf` is present.

So `C.exp` is the last instant at which the claims hold, and `C.nbf` the first. Many source formats end their window just before their expiry time: a JWT's `exp` is the time "on or after which" it must not be accepted (RFC 7519, Section 4.1.4), and Agent Receipts' grant window `[valid_from, expires_at)` excludes `expires_at`. An adapter importing such a format sets `C.exp` to that time less the smallest step it can write, 1 ms in the time form of Section 5.1.1, and leaves a format whose window includes its end time unchanged. Getting this wrong decides an effect at exactly the expiry time the wrong way round.

### 7.6 Limits *(v0.3)*

A limit caps a quantity (Section 5.9.2). The risk budget (Section 9) bounds autonomy in points across unlike effects; a limit bounds an amount in one unit. Both apply.

| Field | Req. | Meaning |
|---|---|---|
| `unit` | **yes** | The unit capped. |
| `per_effect` | no | Maximum amount of one effect. |
| `per_call` | no | Maximum total of all effects of one invocation (one tool call), in the unit. |
| `per_period`, `period` | together | Maximum total within a period of `period` seconds. Periods are fixed windows starting at the node's `nbf`, or at time 0 when `nbf` is absent. |
| `counted_by` | no | The observer whose `period_spent` covers all of this node's spending in the unit, for example the bank that executes every payment. Only that observer's totals count. |
| `actions` | no | Action patterns the limit applies to. Absent: the limit applies to every `financial` effect. |

For every effect x of the invocation (Section 10.2, with each observer's receipts counted separately), every node N on the chain (and the intent) that carries `limits`, and the limits of N that apply to x:

1. If x carries no `value`: `unresolved` (I7).
2. If no applicable limit has x's unit: `violated` (I2) when x is `financial` or its unit is a money unit (an asset N does not authorize); otherwise `unresolved` (I7).
3. If `amount > per_effect`, or the sum of the amounts of the invocation's effects under that limit exceeds `per_call`, and the invocation has no approval that passed I8: `violated` (I2).
4. Each limit keeps its own running total per window, so two limits in one unit and period with different `actions` are separate caps. The period total is the Verifier's running total (in this packet, plus verifier state across packets, Section 10.7) plus `amount`. If the limit names x's observer in `counted_by`, and x carries `period_spent` for the limit's `period` whose `from` is the start of the window that contains x (the node's `nbf`, or 0, plus a whole number of periods): when that figure is below the running total, `violated` (I7, the counting observer's accounting is inconsistent); otherwise it is the total. A figure for another window, or one that names no window, isn't the limit's total. The observer's own window can start anywhere, so taking it for the limit's window could understate the total, or blame an honest observer. If the total exceeds `per_period` without an approval that passed I8: `violated` (I2).
5. If no total from the counting observer applies and the Verifier has no earlier state for that window: `unresolved` (I7). A window's total is known once verifier state seeds it, or once a counting observer's own figure for that window (rule 4) anchors it; effects after that, from any observer, add to it. A figure from an observer the limit doesn't name never anchors it, and effects counted within this packet alone never do. (Clarified after an independent implementation, stafordtituss/amep#18.) A packet's assembler could leave out earlier effects, and an observer that is not named in `counted_by` sees only its own share of the principal's spending, so a period total is never assumed to start at zero or taken from a partial view.
6. *Unknown outcomes are held.* An invocation may reach the receipt check of Section 10.2 (its chain, signatures and interpretation verified) with no receipt and no `not_executed` call statement. Such a call may still have moved value. Only a verified invocation is held, so evidence that doesn't verify can't place holds. For each node N on its chain, and each period limit of N that applies to its declared effect, the Verifier records a **hold** in its state (Section 10.7): the invocation's `reserve` if it is in the limit's unit, otherwise an unknown amount. In each later packet, every hold whose invocation is not in that packet counts toward the same window's total.
   - If the total, plus the holds, exceeds `per_period` without an approval that passed I8: `unresolved` (I7), gap `held_outcome` for the held invocation.
   - If a hold's amount is unknown, and the effect has no approval that passed I8: `unresolved` (I7), gap `held_outcome`. The total can't be bounded.

   An approval that passed I8 authorizes its effect to go over the limit, so holds don't block it. *(v0.3.42)* They do count against an approval's own `max_total` (Section 5.10.3).

   The result is `unresolved`, not `violated`, because the held call may not have executed. A later packet that contains the held invocation replaces its hold:
   - with its receipts, which then count like any others;
   - with a `not_executed` statement, which releases it;
   - or with a new hold, if its outcome is still unknown.

   A hold is never counted twice.

**Every applicable limit is checked.** For each effect, every limit of every node on the chain (and of the intent) that applies to it is evaluated before the result is decided, and a `violated` result beats an `unresolved` one, as across results (Section 10.5). Two mandates that list the same limits in a different order therefore get the same verdict.

Rules 1–5 follow a review by Carlos Vendrell Felici (Zealynx Security), stafordtituss/amep#10, of the first v0.3 draft, in which `per_call` capped one effect, one `period_spent` stood for every period, any observer's total was taken as the principal's, `caip19:` amounts were ambiguous, and limits differing only in `actions` shared one total.

Carlos Vendrell Felici's rerun of that review against this draft (stafordtituss/amep#10, 23 November 2026) showed two more gaps, which the rules above now close:
- the verdict depended on the order the limits were listed in;
- `period_spent` didn't say which window it covered.

Rule 6 follows the cross-institution example of finos/ai-governance-framework#421, where siddhartha-mangsatabam set the requirement that "a slice with an unknown outcome stays counted until reconciliation shows it was booked or not booked". Without it, a lost instruction in one packet left no trace in verifier state, and a later packet holding only the retry was `preserved` though the principal might be over the limit.


An approval authorizes exceeding a limit for its one effect. The approved amount still counts toward the period total, so one approval cannot unlock later unapproved spending.

### 7.5 Properties *(informative)*

- **Monotonicity:** adding a hop never widens effective claims.
- **Decidability:** ⊑, ⊓ and ⊨ use only pattern subsumption, set inclusion and comparisons.
- **Mediation soundness:** a conforming PEP only substitutes a mediated body m when `m ⊨ effective claims`.

---

## 8. Invariants

Each invariant states a property of a chain of evidence. Section 10 defines the order in which they are checked and the outcome for each failure.

| ID | Name | Statement | When broken |
|---|---|---|---|
| **I1** | Attenuation | Every delegation's claims ⊑ its parent's claims. | `violated` |
| **I2** | Effect within authority | The executed effect matches the declared (or mediated) effect, satisfies the effective claims (including a stated purpose, Section 5.8.3), and stays within every risk budget on the chain unless a bound approval covers it. *(v0.3.28)* No receipt records a class above the declared one, and the declaration is not below its action's class floor (Section 5.1.3.1). *(v0.3.31)* Where the call declares a value, no receipt from a party other than the actor records another (Section 5.8.5). | `violated` |
| **I3** | Interpretation | The invocation was interpreted by an approved mapping (`curated` or `customer`) whose version matches the pinned version, when pins exist. | `unresolved` |
| **I4** | Influence | Content withheld by a pre-execution quarantine did not reach any later invocation unless the principal promoted it; and a non-`read` invocation influenced by content that is not signed-and-trusted (Section 5.11) was confirmed by the principal. *(v0.3.28)* The same holds for untrusted content carried in through lineage, and the host's influence list names the untrusted content an independent observer delivered into the session (Section 5.9.4). | `violated` if executed, otherwise `unresolved` |
| **I5** | Release | Every data flow released is permitted by the effective claims. | `violated` |
| **I6** | Liveness | No mandate or delegation on the chain was revoked, per signed revocation evidence, at or before the time of the invocation **or of any of its effects** (v0.3). A revocation still inside the revoked node's declared propagation window does not yet apply (Section 5.12.1, v0.3.3). | `violated` |
| **I7** | Evidence | All evidence the evaluation needs is present, well-formed, signed by a key holding a permitted role, and fresh where freshness is required; recorded accounting matches recomputation. Where a grant requires it, the call's effects are shown complete by an independent closure (Section 5.16, v0.3.26) and its carried state by a consistent signed stream (Section 10.7.1, v0.3.26). | `unresolved` (`violated` for an accounting mismatch) |
| **I8** | Approval binding | An approval cited by an invocation matches the executed effect body (without `t`), is within its validity window, is unconsumed, and is used only once. *(v0.3.28)* It comes from a signer with standing (Section 5.10.1), was issued no later than the call, and was not withdrawn before the call or an effect that spends it (Section 5.10.2). *(v0.3.42)* Its window holds on the two clocks (Section 5.10), a withdrawal verified in an earlier packet still counts (Section 5.10.2), and an approval with `max_total` covers its effect only while the period total stays under it, and only if what the approver was shown (`shown_total`) wasn't less than had already been spent (Section 5.10.3). | `violated` |
| **I9** | Self-protection | No agent invocation targets, or executes against, a protected resource: guardrail configuration, keys, agent instruction files, or the evidence store. | `violated` |
| **I10** | Observer independence | An effect of class `write_shared` or above (*(v0.3.28)* the class the call is held to, Section 5.1.3.1) names its actor and was observed by a party other than that actor, at assurance L1 or higher: its receipt is not signed by the key that signed the invocation *(v0.3.2)*, and where the key set names operators (Section 12.5), the observer's key and the invocation's host key also have different operators; and, where the receipt names the `source` it was made from, that source is shown to be another party (Section 12.5.1) *(v0.3.12)*. For a `financial` call in an AMEP 0.3 packet, the observer is also independent of the **payee**: a record signed by a key whose `controller` (Section 12.5) is the payee doesn't meet I10 (Section 8.2) *(v0.3.16)*. A receipt from the actor's side is corroborated, not self-reported, when observers independent of the actor recorded the same executed body (ignoring `t`) at least as many times, since the same effect recorded by several observers is one effect (Section 10.2) *(v0.3.4)*. | `unresolved` |
| **I11** | No orphan effects | Every effect links to an invocation in the packet, and no effect exists for an invocation that a signed decision denied or held. | `violated` for an effect despite a deny or a `not_executed` statement; `unresolved` for an effect whose invocation is not in the packet (Section 10.4, v0.3.3) |

### 8.1 Protected resources (I9)

A resource is protected when it matches any entry in the Protected Resource registry (Section 19.7) or any path the deployment declares as protected. At minimum a deployment MUST declare as protected:

- its own PEP and guardrail configuration;
- its signing keys;
- its evidence store.

Matching for I9 uses canonical resources (Section 6.2). Implementations MUST evaluate I9 against both the declared resource and, when present, the executed resource.

---

### 8.2 The payee's own figure *(v0.3.16)*

For a call declared `financial` in an AMEP 0.3 packet, I10 requires independence from the payee as well as from the actor. The **payee** is the party the call's declared `resource` names (Section 5.10). A key is the payee's when the key set names its `controller` (Section 12.5) and the resource equals that controller, or begins with it followed by `/`. For example, a key with controller `merchant:shop.example` is the payee's for the resource `merchant:shop.example/checkout/R1`, and a key with controller `merchant:shop` is not.

A record signed by the payee's key is the counterparty's own figure. It is independent of the agent, but not of a dispute about the payment, so for a `financial` call:

1. It doesn't establish the effect. A payment recorded only by the payee is `unresolved` (I10), need `independent_observer`. That is also the result where the payee's figure would show the agent overpaid: the figure establishes nothing on its own, either way.
2. It is corroborated, as the actor's own record is (Section 8, I10), when observers independent of both the actor and the payee recorded the same executed body (ignoring `t`) at least as many times: for example, the payment provider that moved the money, or the payer's own signed half of the order.
3. It doesn't show that nothing was executed. A `not_executed` statement signed only by the payee's key leaves the outcome unknown, and every hold stays (Sections 5.8.1, 5.14 rule 5, 7.6 rule 6).

Unlike the actor's own record, the payee's record is not an admission (Section 8): it is a claim against another party, not against the party that made it.

This is a rule, not key-set configuration, so that two verifiers with the same keys reach the same verdict whichever observers they choose to list. Where the key set names no controller for the payee's keys, AMEP can't tell the payee's records apart, and the payment is decided as in earlier versions. Deployments that rely on it SHOULD name the controller of every observer key that may sign for a payee. From acceptance case 7 of the OpenID AIIM agentic commerce use case (openid/cg-ai-identity-management PR #27, "only the merchant's figure exists"), agreed with Steven Mih, whose deal records keep each party's signed half of an order.

### 8.3 Who was paid *(v0.3.34)*

Section 8.2 keeps the payee's own figure from establishing a payment. It doesn't say who the payee is. A receipt can name `merchant:shop.example` while the money went to someone else of that name, and nothing in the packet ties the name to a party anyone can check. From the OpenID AIIM agentic commerce use case: the receipt must name who was paid in a way a verifier can check, through any acceptable identity source, with no single source required. Francesco Marinoni Moretto's reasons apply: a merchant must be free to establish its identity another way, one platform's registry reaches only the countries it serves, and commerce includes shops and acquirers that are not online catalogues. In an AMEP 0.3 packet:

- **A binding.** A new record, `binding` (packet member `bindings`): `subject`, the party as a call names it, and `identity`, `{ scheme, value }`. The scheme is any identifier scheme the parties use: an LEI, a VAT number, an acquirer's merchant ID, a platform profile, or a merchant identity assertion. It is signed by a key with the new role `binder`, and MAY carry `nbf` and `exp`.
- **A grant that requires one.** A mandate or delegation MAY carry `payee_binding`, with an optional non-empty list `schemes`. Each hop can only narrow the schemes: those accepted are the intersection of the lists on the chain.
- **The check.** For a call declared `financial` under such a grant, a binding must be shown whose subject is the call's declared resource, or a prefix of it followed by `/`. It must be valid at the call, in an accepted scheme where any are listed, signed by a key whose operator is not the actor's and whose `controller` is not the subject. Otherwise the call is `unresolved` (I7), need `payee_binding`, naming the payee. A malformed `payee_binding` is `unresolved` (I7), need `well_formed_evidence`.
- **The basis.** A `preserved` result names the source it trusted for the payee's identity: `binder_honest:<kid>`.

## 9. Risk-budget accounting

A `budget` bounds autonomy in points, in addition to scope.

### 9.1 Cost of an effect

```
cost(x) = base(x.effect) × mult(x) × rev(x)
```

- **base**: from the Effect Cost registry (Section 19.3). Initial values: `read` 0, `write_local` 1, `write_shared` 3, `external_send` 5, `destructive` 10, `financial` 20.
- **mult(x)**: the largest Data Multiplier (Section 19.2) among the data classes in `x.released`, or 1 if none. Initial values: `public`, `internal`, `source` 1; `confidential` 2; `secret`, `phi`, `pci` 5. Unknown classes count as 1.
- **rev(x)**: 1 if `x.effect` is `read`, or if `x.reversible` is `true` and `x.effect` is not `external_send`; otherwise 3.

*(v0.3.28)* In an AMEP 0.3 packet, `x.effect` here is the higher of the recorded class and the class floor of `x.action` (Section 5.1.3.1). A `mail.send` recorded as `write_local` is charged as `external_send`: 15 points, not 3.

### 9.2 Spending

Invocations in a packet are processed in the canonical order (Section 10.2.1). Each mandate or delegation that carries `budget` keeps a running total of points spent by preserved invocations under it.

For an invocation whose effect has cost c:

1. If the invocation carries `budget_spent` and it is not equal to c, the result is `violated` (I7).
2. If any node on the chain carries `budget`, and that node's running total plus c exceeds its `budget`, and the invocation has no `approval_ref`, the result is `violated` (I2).
3. Otherwise c is added to the running total of every node on the chain.

*(v0.3.28)* In an AMEP 0.3 packet, a total counts toward rule 2 only the spending of calls the evidence orders before the invocation (Section 10.2.1). Where the budget is exceeded only by counting a call it doesn't order, the result is `unresolved` (I2), need `ordering`; and an earlier call that the invocation, placed first, would have pushed over the budget has a `preserved` result that is not established either. The same applies to period totals (Section 7.6), except a total a counting observer signs, which is in its own order.

An approval that passes I8 authorizes the overspend. At decision time a PEP MUST respond to a would-be overspend with `step_up`, never a silent `deny`.

A mediated effect is charged at the cost of the mediated body.

---

## 10. Evaluation procedure

### 10.1 Inputs and outputs

- **Inputs:** a packet; a key set mapping `kid` to public key and algorithm; optionally, a protected-resource list and revocation status sources.
- **Output:** a list of **results**, each `{ "id": <ref>, "outcome": <outcome>, "invariant": <ID or "-">, "reason": <string> }`.

A verifier MUST be deterministic (P8).

### 10.2 Per-invocation evaluation

For each invocation `i` **in canonical order** (Section 10.2.1; until v0.3.28, in packet order), the verifier MUST apply the following checks in order and record the **first** outcome that applies. "Verified" below means: the proof is present and valid **and** the signing key holds a role permitted for the object's kind (Section 12.5).

```
 1. Resolve chain: start at objects[i.authority_ref]; follow .parent until absent
    (stopping at a repeated id). If the chain is empty, or its first
    element is not a mandate                                           → unresolved  I7  "no root mandate"
 2. If i.intent_ref is present and no intent with that id exists       → unresolved  I7
    If any chain element, i, the interpretation (if present) or the
    intent (if cited) is not verified                                  → unresolved  I7
 3. If no interpretation exists for i.interpretation_ref, or its
    source is not "curated" or "customer"                              → unresolved  I3
 4. If pinned_adapters is non-empty and
    pinned_adapters[interp.adapter] ≠ interp.version                   → unresolved  I3
 5. For each consecutive pair (parent, child) in the chain,
    if not child.claims ⊑ parent.claims                                → violated    I1
 6. Liveness (Section 5.12):
    a verified revocation of a chain element with t ≤ i.t, or a
    verified status with revoked_at ≤ i.t                              → violated    I6
    an unverified revocation targeting a chain element                 → unresolved  I7
    a chain element with revocation.status_ref and no verified
    status for it with as_of ≥ i.t                                    → unresolved  I7
    (v0.3.30, 5.12.10) i continues an operation an earlier attempt made
    through a revoked hop, and its restoring hop is signed by a party
    the revocation cut off                                             → violated    I1
    or was issued after i                                              → violated    I6
    or is not shown issued after the revocation and before i           → unresolved  I6
 7. If i.declared.resource is protected (Section 8.1)                  → violated    I9
 8. Let E = every effect with e.invocation = i.id, in canonical order.
 9. Let U = the ids in i.influenced_by that do not name a verified
    finding labelled "trusted". If U is non-empty,
    the class i is held to (5.1.3.1) ≠ read, and no principal confirmation covers U
    (Section 5.11.1):  if i.principal_confirmed is true                 → unresolved  I4 (principal_confirmation)
                       otherwise                                       → violated    I4 if E is non-empty
                                                                         unresolved  I4 otherwise
    (v0.3.28, 5.9.4) likewise for untrusted content carried in through
    derived_from; and the session's untrusted content an independent
    observer delivered before i, named neither in lineage nor in U  → violated    I4 (host) under influence.required
                                                                         unresolved  I4 (lineage) otherwise
9a. Call statements (Section 5.14), rules 1 to 5, in that order. A verified
    not_executed statement with no receipts ends the evaluation here
    (rule 5). (v0.3.32) Where i has forwarding records, after rule 2 the
    chain is walked (Section 5.14.1), and rule 3 applies only to the
    statements the chain doesn't place:
      a record unverified, malformed, bound to another invocation,
      or two records at one hop                                    → unresolved  I7 (forwarding_signature, forwarding, forwarding_binding)
      executed, a hop changed the arguments without standing       → violated    I2 (forwarder, blame_ref the hop)
      executed, two linked digests differ                          → violated    I2 (transport, blame_ref the two ends)
      a hop's record missing                                       → unresolved  I7 (forwarding, ref the party)
      not_executed, after either change above                     → unresolved  I7 (unaltered_call)
10. If E is empty                                                      → unresolved  I7  "no effect receipt"
11–14. For each e in E, with x = e.executed:
    11. if e is not verified                                           → unresolved  I7
    12. if i.declared.effect ≥ write_shared, or (v0.3.28) the class i is held to is:
          if i.actor is absent                                         → unresolved  I10
          if e.observed_by = i.actor or e.assurance = L0               → unresolved  I10
          if e's key = i's key                                          → unresolved  I10
          if operator(e's key) = operator(i's key), both declared       → unresolved  I10
          if e names a source not shown to be another party (12.5.1)   → unresolved  I10
          if i is financial (0.3) and e's key is the payee's (8.2)      → unresolved  I10
          (v0.3.32) if e's key signed a forwarding record for i (5.14.1) → unresolved  I10
    13. if i.mediated is present:
          if canon(x) ≠ canon(i.mediated)                              → violated    I2
        otherwise (no i.mediated):
          if x.action ≠ i.declared.action
             or x.resource ≠ i.declared.resource                       → violated    I2
        (v0.3.28, 5.1.3.1) if i.declared.effect is below its action's floor → violated I2 (host)
        if x.effect is above the declared (or mediated) class:
          shown only from the actor's side, write_shared or above      → unresolved  I10
          otherwise                                                    → violated    I2 (server)
        if x.audience is outside i.declared.reach (v0.3.26, 5.16)      → violated    I2
        if x.resource is protected                                     → violated    I9
    14. let C = effective claims of i (Section 7.3);
        if not x ⊨ C: if the first failing condition is a released
        data flow                                                      → violated    I5
                      otherwise                                        → violated    I2
        (v0.3.31, 5.8.5) if i.declared.value is present, i.mediated is absent,
        e is from a party other than the actor (I10) and x.value differs
        from i.declared.value (unit, or amount as an exact decimal):
          the requested body is out of scope (7.6 rules 2 and 3, and the
          known period total) and no cited approval binds it         → violated    I2 (agent)
          otherwise                                                    → violated    I2 (server)
        (v0.3.32, 5.14.1) after a narrow a hop had standing for, an x.value in the
          unit of i.declared.value and at most its amount is the narrowing, not a departure
    Let B = the effects among the x (v0.3): receipts are grouped by observer and by body compared without t and
        value.period_spent; a body occurs as often as the most any one observer recorded it. The same effect seen by
        several observers is one effect; two receipts from one observer are two effects. (Until v0.3 identical bodies
        were always merged, so two equal payments in one call counted as one; found by C. Vendrell Felici,
        stafordtituss/amep#10.)
    (v0.3.32) Where a hop with standing changed i's arguments (Section 5.14.1), a violation of
        steps 13 and 14 that is blamed on the server or the agent (the departure from a declared
        value of 5.8.5 included, but not a request itself out of scope), and one of step 16 over a limit
        or in an asset the grant doesn't authorize, is blamed on forwarder, with blame_ref the hops
        that changed the arguments (narrowing only).
14a. Call statements, rule 6 (Section 5.14): each statement's effect_count
    against the receipts from its observer.
14b. Effect closure (Section 5.16, v0.3.26): each closure that counts,
    reconciled with B. An effect it shows that B lacks             → violated    I2, I9, I5 or I7
    A required closure missing, disagreeing or not covering the
    call's reach                                                   → unresolved  I7 (effect_closure), deferred
    Under closure.window (v0.3.27, 5.16.1): not sealed in a segment
    that contains the call                                         → unresolved  I7 (egress_segment), deferred
    the segment seals requests bound to no call                    → violated    I11 (packet-level, the segment)
15. If i.approval_ref is present:
      (v0.3.28) an approval whose signer lacks standing (5.10.1) is ignored,
      and the call is judged as if it cited none
      if no such approval exists, or it is not verified                → unresolved  I7
        (v0.3.28: one that verifies but lacks proof of existence, 12.4.1: need proof_of_existence)
      for each body x in B:
        approval.effect_digest ≠ SHA-256(canon(x without t)), or
        approval.consumed is true, or
        approval.expiry < max(i.t, x.t), or approval.nbf > i.t, or
        the approval was already used in this packet for a different
        invocation or body                                             → violated    I8
      for a capped approval (approval.max_value, Section 5.10), the digest is
      of x without t and value.amount, and also:
        max_value beside effect_digests, or not { amount, unit }       → unresolved  I7
        x has no value                                                 → unresolved  I7
        x.value.unit ≠ max_value.unit, or
        x.value.amount > max_value.amount (exact decimals), or
        the approval matches more than one effect of i                 → violated    I8
      (v0.3.28) issued after i, or withdrawn before i or before an effect
      that spends it (5.10.2)                                          → violated    I8
                within the clocks' bound, or unordered in its log      → unresolved  I8 (ordering)
15a. Limits (Section 7.6), for every applicable limit of every node on the
    chain and of the intent.
16. Apply risk-budget accounting (Section 9.2) with cost = Σ cost(x)
    over B                                                             → violated I7 or I2, if it fails
17. Otherwise                                                          → preserved   -
```

**Quarantine check (before step 1).** Let Q be the findings named in the `quarantined` member of every verified decision with `mode: quarantine` and `phase: pre_execution`, each attached to its decision's invocation. If `i` comes later (in canonical order; in an AMEP 0.3 packet, on the signed evidence, Section 10.2.1) than the decision that quarantined a finding listed in `i.influenced_by`, and no principal confirmation covers those findings (Section 5.11.1), the result is `unresolved` (I4, gap `principal_confirmation`) if `i.principal_confirmed` is true, and otherwise `violated` (I4), "quarantined content reached the agent". This applies whatever the invocation's effect class: a quarantine is a promise that the content never reached the model at all.

The checks in step 14 MUST be evaluated in the order of Section 7.4, so that the reported invariant is deterministic. If any object needed by a step is malformed (a missing required member, or a time in an invalid form), the result for that invocation is `unresolved` (I7).

*(v0.3.40)* Two kinds of object are checked for form where they enter the evaluation, with need `well_formed_evidence`. An invocation without a non-empty string `id`, with a `t` that is not a time, whose `declared` is not `{ action, resource, effect }` with string `action` and `resource` and an effect class, whose `actor` is not a string, or whose `derived_from` or `influenced_by` is not an array of ids, is malformed before every step, the quarantine check included: `unresolved` (I7), `ref` its `id`, or `?` without one. A receipt whose `executed` is not an object with string `action` and `resource`, an effect class `effect` and a time `t`, or whose `released` or `accessed` is not an array of data flows or of data classes, is malformed at step 11, right after its signature: `unresolved` (I7), `ref` the receipt. It is found before steps 12 to 14 judge that receipt and before step 15 checks an approval against the bodies, and it is never counted as an effect. A claim set's form is checked as Section 5.3 says. Until v0.3.40, one reference verifier gave such a receipt `preserved` or `violated` (I8) where the other gave `unresolved` (I7), found by differential fuzzing (`tools/diff_fuzz.py`).

Evaluating every receipt (steps 11–14) means that an extra effect recorded against an authorized invocation cannot hide behind the first, legitimate receipt. Several observers recording the same effect (for example, the host at L1 and the receiving system at L3) yield one body in B, so the effect is approved and charged once.

#### 10.2.1 Canonical order and unordered calls *(v0.3.28)*

Section 5.2 says invocations are listed "in the order they occurred", and until v0.3.28 Section 10.2 evaluated them in packet order. That order isn't signed: whoever assembles a packet chooses it. Yet several rules turned on it: the quarantine check, the first use of a single-use approval, operation identity (Section 5.8.1), running budgets and period totals, and `derived_from` ("earlier"). Listing a read before the call whose output a gateway had quarantined, though the read's own time was later, turned `violated` (I4) into `preserved`. Reordering also moved "executed twice" between two retries, and chose which of two payments crossed a period limit. Two assemblers could publish conflicting, individually reproducible verdict records about the same events. Found by an internal audit.

**Permutation invariance.** A verdict and every result are functions of the evidence and the key set, not of how the packet serializes them. A Verifier MUST return the same results, in the same order, for any order of the members of each of the packet's top-level arrays. The conformance suite checks this (`tools/permutation_check.py`): it shuffles every array of every single-packet vector and requires both reference verifiers to return the same verdict record (Section 10.8), apart from the packet digest.

**Canonical order.** A Verifier evaluates each array in an order derived from what its records sign:
1. **Invocations.** A call follows every call it is `derived_from`, and, in an AMEP 0.3 packet, every call that the key signing it numbered earlier in the same session: same `correlation.session_ref`, lower `seq`. Among the calls no such edge orders, the earliest goes first by the key below. Contradictory edges (a cycle) are broken the same way, and the lineage check (Section 10.6) then reports the reference that points forward.
2. **Every other array** is sorted by the key below.
3. **The key** is: records with a time of their own first (the first of `t`, `executed.t`, `issued_at` and `as_of` that is present), by that time; then by `id`, compared by UTF-16 code units as JCS orders member names; then by digest.

Results are reported in that order. The order is derived from the packet alone, not from the key set, so the packet digest a state record names (Section 10.7.1) is taken over the packet in canonical order.

**The session sequence.** An invocation MAY carry `seq`, its position in its session as the host numbered it. The host signs it with the call. Two verified invocations signed by one key at one position of one session, with different digests, are the host's own signed contradiction: `violated` (I7), blamed on the host, as two state records at one height are (Section 10.7.1). A `seq` that is not a non-negative integer, or one without a `correlation.session_ref`, is `unresolved` (I7). In an unversioned packet `seq` is ignored.

**Ordered by the evidence.** In an AMEP 0.3 packet, call a comes before call b when b is `derived_from` a, when a's key numbered it earlier in b's session, or when their times differ by more than the bound on their keys' clocks (Section 5.12.2; by more than the reach where it is the default; for one party, any earlier time), or transitively through other calls. Two calls that none of these orders are **unordered**. A rule that turns on the order of two unordered calls is not established either way:
- **Quarantine.** A call that lists a finding quarantined by an unordered call is `unresolved` (I4), need `ordering`.
- **Single use.** Two unordered calls that both used one single-use approval, or both took effect under one operation, did use it twice: that is established, so a packet-level result keyed by the approval or the operation is `violated` (I8, or I2 for an operation), blamed on the agent. Which of the two used it second is not, so each call's own result is `unresolved`, need `ordering`, naming the other. The audit proposed a violated verdict with blame left open; here the blamed party is the same in either order, and only which call carries the result is open.
- **Budgets and period totals** (Sections 9.2 and 7.6): as stated there.

The gap is the need `ordering` of Section 10.5.1, with `ref` the other call. What settles it is any record that orders the two: a `seq` from their host, lineage, a time evidence instrument (Section 5.12.8), or tighter declared clock bounds.

**Prior art.** Section 17 has said producers SHOULD include sequence numbers; no rule used them. Certificate Transparency and C2SP logs order their entries, but AMEP invocations aren't logged by default. Lamport's happened-before relation, already used for revocation logs (Section 5.12.7), orders events by causality, which is what lineage and the session sequence record here. W3C Trace Context and OpenTelemetry span links give parentage, not order. Metamorphic testing of verifiers is a test method; here permutation invariance is a stated property of the protocol, and the suite tests it.

### 10.3 Decision reconciliation

After all invocations, for each verified ContinuityDecision `d` whose `mode` is `deny` or `hold` **and whose `phase` is `pre_execution`** (post-execution and simulated decisions can neither confirm nor contradict a block):

- If an effect exists with `invocation = d.invocation`, the result for that invocation is replaced with `violated`, I11, "effect despite deny" (enforcement was contradicted).
- Otherwise, if `d.enforcement.fail_mode` is `closed` or `d.enforcement.applied` is `confirmed`, and the invocation is declared `write_shared` or above, an `unresolved` result for it is replaced with `unresolved`, I10, need `independent_observer`. Both fields are declared by the host that signed the decision, so they never settle that nothing was executed, for any effect class. A `not_executed` call statement from an observer settles it, and the invocation's own evaluation already applies it (Section 5.14, rule 5; for `write_shared` and above the observer must not be the actor, I10) *(v0.3)*. *(v0.3.54)* This bullet applies only where no verified `not_executed` statement from a party other than the actor is in the packet, and never to an I4 result. With such a statement the reason would ask for a record that is there, and the result is the call's own. An I4 finding is about what drove the attempt, which the deny's fields don't speak to. Until v0.3.54 both were replaced: a refused call shaped by untrusted content, with the tool's operator's statement in the packet, read `unresolved` (I10), "only the host says it held". Found mapping Golamreza Phnoni's LastSignal RA-03 red-team traces into AMEP.
- Otherwise the result is left unchanged. With neither a receipt nor a `not_executed` statement it is `unresolved`, I7: the deny cannot be shown to have held. A deny never replaces a `violated` result.

*(v0.3.40)* A decision whose `invocation` is absent or not a string names no invocation, so it is reconciled with nothing.

### 10.4 Orphan effects

For each effect whose `invocation` does not match any invocation in the packet, the verifier MUST add a result `{ id: <effect id>, outcome: unresolved, invariant: I11 }`, with gap `invocation` naming the missing invocation, and no blame. *(v0.3.3)* The effect may be a bypass, or the packet's assembler may have left its invocation out. AMEP can't tell the two apart from the packet, because it doesn't assume a packet is complete (Section 13, `LIMITS.md` section A). Until v0.3.3 this was `violated`, charged to the host. tclancy pointed out (stafordtituss/amep#36) that this blamed an honest host whenever an assembler dropped an invocation. A record that the set of invocations for the period is complete, such as a sealed gateway log, would let a verifier conclude a bypass. *(v0.3.27)* A sealed segment of an observer's egress log is such a record for egress: requests it binds to no call are `violated` (I11), blamed on the server (Section 5.16.1). An effect receipt whose invocation is missing is decided as above. An effect that contradicts a signed deny or a `not_executed` statement is still `violated` (I11): there, the invocation is present. *(v0.3.63)* A receiver's own revert (Section 5.12.16) names no invocation and is `preserved`, not an orphan.

### 10.5 Packet verdict

The **packet verdict** is:

- `violated` if any result is `violated`;
- otherwise `unresolved` if any result is `unresolved`;
- otherwise `preserved`.

Its **deciding invariant** is that of the first result, in result order, with the verdict's outcome. Verifiers MUST report every result, not only the verdict.

*(v0.3.43)* An evaluation that gives no results at all, as for a packet with no invocations and no packet-level result (such as an effect without its invocation, Section 10.4, or a fork or rollback of carried state, Section 10.7.1), gives the verdict `unresolved` (I7), with gap `{need: "invocation", ref: "-"}` (Section 10.5.1). A packet that records no call establishes nothing about any action, and missing evidence is never permission (P4). Its records still count where state is carried (Section 10.7): a verified withdrawal in it is carried in `approvals_withdrawn`, and reaches a later call that cites the approval. Both reference verifiers have always returned this. The text was missing until the automotive cases (`interop/automotive`, sequence e6, stafordtituss/amep#233), where a car syncs a withdrawal from its owner's phone in a packet with no call.

A `preserved` result inside a propagation window also carries `within_window` (Section 5.12.1, v0.3.5). It names the revocation, and does not change the verdict.

A result whose order was decided on time evidence also carries `basis`, and a `violated` result whose actor had seen the revocation carries `with_notice: true` (Section 5.12.8, v0.3.25). Neither changes the verdict.

#### 10.5.1 Blame and evidence gaps *(v0.3)*

Each result carries two further members. Both are derived only from the signed evidence. A Verifier MUST NOT infer blame that the evidence does not show.

**`blame`** (on `violated` results; otherwise null) names the party whose own signed record is the first to depart from authority:

| Value | Meaning | Examples |
|---|---|---|
| `agent` | The acting agent asked for, or acted on, something the authority did not allow. Its request was declared through the host. | Effect outside claims (I2), release (I5), guardrail target (I9), untrusted influence (I4), approval misuse (I8), *(v0.3.48)* arguments sent other than the approved ones (I8, Section 5.10.4), limits and budgets exceeded, acting after revocation (I6): its call came after it, or *(v0.3.35)* only the effect did and the effect record is the agent's own (Section 5.12, rule 1); *(v0.3.28)* acting on untrusted content carried in through lineage (I4, Section 5.9.4), on an approval issued after the call or withdrawn before it (I8, Section 5.10.2), and a single-use approval or operation two unordered calls used twice (Section 10.2.1); *(v0.3.31)* a declared value that was itself out of scope, where the executed value differs from it (I2, Section 5.8.5) |
| `issuer` | *(v0.3.51)* The issuer of a root mandate departed from its organisation's own signed rule for setting a grant's parameters. *(v0.3.57)* Or the party that signs a grant's statuses contradicted itself. | A grant over the policy's maxima, or issued without the reviews or rationale a rule requires (I1, Section 5.4.1). The agent is never blamed for it. |; one key's statuses for a grant whose epoch goes back (I7, Section 5.12.14)
| `approver` | *(v0.3.52)* An approver's key signed two different records under one `id`. | Two approvals, or two withdrawals, with one `id` from one approver key (I7, Section 5.2.1) |
| `delegator` | A delegation widened what its parent granted. | Attenuation (I1); *(v0.3.46)* a root mandate whose `principal` is not the controller of its signing key (I1, Section 5.4) |
| `host` | The host or PEP failed at its own role. | An effect despite its signed deny (I11), quarantined content passed on (I4), a recorded spend that doesn't match (I7), a fork or a rollback of the carried state it signed (I7, Section 10.7.1, v0.3.26); *(v0.3.28)* a declaration below its action's class floor (I2, Section 5.1.3.1), two calls signed at one position of a session (I7, Section 10.2.1), an influence list that omits untrusted content an independent observer delivered (I4, Section 5.9.4), and a gate decision that admitted a call after its approval was withdrawn (I8, Section 5.10.2) |
| `transport` | The call the server received differs from the one the host signed. | `args_digest` mismatch (Section 5.14); *(v0.3.32)* two linked digests of a forwarding chain that differ, with `blame_ref` the two ends of the link (Section 5.14.1) |
| `forwarder` | *(v0.3.32)* A hop between the host and the server changed the call. | A rewrite without standing, or a rewrite with standing whose executed effect departs from the declaration, the declared value or the grant (I2 or I5, Section 5.14.1), with `blame_ref` the hops |
| `server` | The executing party's own records contradict the authorized call, or each other. | Declared ≠ executed, or mediated ≠ executed (I2); receipts contradicting `not_executed` (I11); more receipts than its call statement counts, or an inconsistent period total (I7); an effect an independent closure shows and its record leaves out (I2 or I7, Section 5.16, v0.3.26); egress a sealed segment binds to no call (I11, Section 5.16.1, v0.3.27); *(v0.3.28)* an effect executed at a class above the declared one (I2, Section 5.1.3.1); *(v0.3.31)* an executed value that departs from a declared value within scope, recorded by a party other than the actor (I2, Section 5.8.5); *(v0.3.35)* an effect committed after a revocation, of a call made before it (I6, Section 5.12, rule 1) |

**`reliance`** *(v0.3.58)*, where a relying party's bound on a status's age applies (Section 5.12.15): `{status, as_of, age, bound, within}`, the status the weakest action relied on, its age at that action and whether it was within the bound (`null` where the clocks leave it open). An answer within the bound never makes a result `preserved`.

**`blame_ref`** *(v0.3.32)*, on a `violated` result that a forwarding chain decides (Section 5.14.1), names what the blame points at: for `forwarder`, the `id`s of the hops' forwarding records; for `transport`, the two ends of the link, each the `id` of the invocation, a forwarding record or a call statement. Otherwise it is absent. A result blamed on `transport` without a chain carries none, as before.

**`gaps`** (on `unresolved` results; otherwise empty) lists the evidence that would let the evaluation continue, as `{need, ref}`, with `cause` on signature gaps (below). `ref` is the id of the object concerned, or `-`. *(v0.3.40)* A reference that is not a non-empty string (a missing `authority_ref`, or an `interpretation_ref` given as a number) is reported as `-`, and a record whose own `id` is not one as `?`, so that every Verifier prints the same `ref`. Values of `need`:

| Value | Meaning |
|---|---|
| `well_formed_packet` / `well_formed_evidence` | The packet or an object is malformed (Section 12.1). A corrected packet is needed. |
| `attenuation` | *(v0.3.53)* An attenuation a status lists, which the packet doesn't carry (Section 5.12.13). `ref` is the target. |
| `parent_digest` | *(v0.3.46)* A delegation whose `parent_digest` matches its parent on the chain is needed (Section 5.5). `ref` is the delegation. |
| `args_digest` | *(v0.3.48)* The call's `args_digest`, under an approval that binds the arguments (Section 5.10.4). `ref` is the invocation. Carries `cause` `args_unbound` where the invocation says its arguments have no reproducible digest. |
| `issuance_policy` | *(v0.3.51)* The issuance policy the key that signed the root mandate binds, carried, well formed and signed by the organisation (Section 5.4.1). `ref` is the mandate. Carries `cause`: `not_shown`, `malformed` or `signature`. |
| `review` | *(v0.3.51)* A review the root mandate cites, carried and verifying, where the reviews that count fall short of the policy (Section 5.4.1). `ref` is the mandate. |
| `root_mandate`, `intent`, `lineage`, `invocation` | A referenced object is missing. For `invocation`, this includes an effect whose invocation is not in the packet (Section 10.4). *(v0.3.28)* For `lineage`, it includes untrusted content an independent observer delivered into the call's session that is in neither its lineage nor its influence list (Section 5.9.4). |
| `signature`, `receipt_signature`, `call_statement_signature`, `revocation_signature` | A required signature is missing or invalid, or the signer lacks the role. *(v0.3.32)* `forwarding_signature` is listed with the forwarding needs below. |
| `interpretation`, `interpretation_pin` | An approved interpretation, or the pinned adapter revision, is needed (I3). |
| `revocation_status` | A fresh signed status is needed (I7). |
| `ordering` | A revocation and an action, timed by different operators' clocks, fall within their declared skew of each other, or are ordered only by the default bound: which came first is needed, from a shared clock or a declared skew (I6, Section 5.12.2). *(v0.3.28)* Also: two calls the evidence doesn't order, where a result turns on their order (Section 10.2.1), with `ref` the other call; an approval issued, or withdrawn, too close to the call to order (I8, Sections 5.10 and 5.10.2). The gap carries `bound`, `basis`, `bounds`, `apparent_order` and `margin` *(v0.3.20)*, as does a `revocation_status` gap for a status not shown to be current at the action (Section 5.12, rule 3). |
| `receipt`, `receipt_observer`, `receipt_binding` | A receipt is missing, names no observer, or is bound to another invocation. |
| `call_statement`, `call_statement_binding`, `unaltered_call` | A well-formed call statement bound to this invocation is needed, or a call that arrived unaltered. |
| `forwarding`, `forwarding_signature`, `forwarding_binding` | *(v0.3.32)* A well-formed forwarding record is needed: one that verifies with the `forwarder` role, is bound to this invocation, or is missing from the chain. For a missing record, `ref` names the party whose record it is (Section 5.14.1). |
| `actor`, `independent_observer` | The actor, or an observer other than the actor, is needed (I10). *(v0.3.63)* For a plan's joint group, `independent_observer` asks for a transition record that doesn't come from the actor's side; `ref` is the record (Section 5.12.16). |
| `transition_record`, `reversal` | *(v0.3.63)* For a plan's joint group (Section 5.12.16): a verified record of the path its members took back, `ref` the group; or a receipt that shows a member put back, `ref` the member, with `cause` `group_incomplete`. |
| `principal_confirmation` | The principal's signed confirmation of an influenced action, naming the findings shown, is needed (I4, Section 5.11.1). |
| `approval` | A signed approval is needed. |
| `value`, `period_total` | A quantity in the limited unit, or a period total from the counting observer or earlier state, is needed (Section 7.6). |
| `epoch` | *(v0.3.57)* An approval that says the epoch of its grant it was given in, where the grant requires one (Section 5.12.14). `ref` is the approval. |
| `held_outcome` | An earlier invocation's outcome is needed: its receipts or a `not_executed` statement. It is held against this period total (Section 7.6, rule 6), or it holds the approval this invocation cites (Section 5.10, held approvals). *(v0.3)* |
| `reserve` | The invocation's `reserve` is malformed (Section 5.8). *(v0.3)* |
| `verifier_support` | The packet uses a claim member this Verifier does not implement (Section 16). |
| `effect_closure` | *(v0.3.26)* Closures that count, agree with the receipts and cover the call's reach, where its grant requires closure (Section 5.16). Carries `cause` (`missing`, `signature`, `binding`, `not_independent`, `disagrees` or `not_covering`), and `uncovered` for `not_covering`. |
| `consistent_state` | *(v0.3.26)* A signed carried state that continues the stream the grant names (Section 10.7.1). Carries `cause` (`missing`, `broken_link`, `stale`, `multiple_streams`, `fork` or `rollback`). |
| `egress_segment` | *(v0.3.27)* A closure sealed in a segment of its observer's egress log that contains the call (Section 5.16.1). Carries `cause` (`missing`, `equivocation`, `not_in_segment`, `gap`, `outside_window` or `ordering`). |
| `proof_of_existence` | *(v0.3.22; v0.3.28 for every kind of record)* A record signed by a key whose interval ends (`exp`, `revoked_at`, or `suspect_from`) needs a retirement manifest entry, a citation by another operator's record before the end, or a timestamp before the end (Section 12.4.1). For a grant or an approval the gap names the record; for other records it is the signature gap's `cause`. *(v0.3.49)* Under a grant with `approval_order: "witnessed"`, also an approval whose existence before the call nothing but its approver shows, with `cause` `approval_order`, or `accuracy_unknown` where the only seals that would count state no accuracy and their keys declare none (Section 5.10.5). |
| `witnessed_state` | *(v0.3.27)* The stream's start shown logged at its height, current and witnessed after the calls (Section 10.7.2). Carries `cause` (`no_inclusion`, `no_quorum`, `not_current`, `not_fresh` or `log_equivocation`). The need names what is missing, as `revocation_inclusion` and `checkpoint` do for a revocation log: the state may well be consistent, but it isn't shown witnessed. |

**`cause`** *(v0.3)*. A gap whose `need` is `signature`, `receipt_signature`, `call_statement_signature`, `revocation_signature` or *(v0.3.32)* `forwarding_signature` also carries `cause`, saying why the signature was refused. No other gap carries it, except those whose sections define their own causes: `revocation_status` and `status_staple` (Section 5.12.6), `effect_closure` (Section 5.16), `consistent_state` (Section 10.7.1), *(v0.3.27)* `egress_segment` (Section 5.16.1) and `witnessed_state` (Section 10.7.2), *(v0.3.48)* `args_digest` (Section 5.10.4), *(v0.3.49)* `proof_of_existence` with `approval_order` or `accuracy_unknown` (Section 5.10.5), *(v0.3.51)* `issuance_policy` (Section 5.4.1), and *(v0.3.54)* `revocation_inclusion` (`no_quorum`, Section 5.12.7). When several objects' signatures are refused, it is the cause for the first of them, in the order the evaluation checks them. A Verifier MUST determine it in this order:

| Value | Condition |
|---|---|
| `missing` | The object is absent, or has no `proof` object. |
| `unknown_key` | The proof's `kid` is not a string naming a key in the key set. |
| `role` | The key holds no role permitted to sign this kind of object (Section 12.5). |
| `key_status` | The key is marked revoked, or the object's own time falls outside the key's `nbf`–`exp` interval (Section 12.4). |
| `invalid` | Anything else: the algorithm, the proof version, the encoding, the strict acceptance rule (Section 12.2), or the signature itself fails. |
| `proof_of_existence` | *(v0.3.28)* The signature verifies, but the key's interval ends and nothing other than the record's own claim shows it was signed before the end (Section 12.4.1). |

A signature under a key the verifier was not given, such as an attacker's own key, is `unknown_key`. A key substituted in the key set itself cannot be detected from the packet; that is the key set's provenance (Section 12.4).

Both reference verifiers return identical `blame` and `gaps` for every result of every conformance vector, which `tools/compare_verifiers.py` checks.

### 10.6 Lineage checks

Section 10.2 also applies these lineage checks (Section 5.9.1):

- in step 2: if any id in `i.derived_from` does not name an invocation that comes **earlier** in the canonical order (Section 10.2.1; until v0.3.28, in the packet), the result is `unresolved` (I7);
- in step 14, after the claim checks: for an effect body x with a `recipient`, every carried class `d` whose flow `d->x.recipient` is not in the effective claims' `data` makes the result `violated` (I5).

### 10.7 State across packets

Approval single use (I8) and risk budgets (Section 9) span more than one packet when a verifier evaluates a stream of packets, for example a day of activity sent in hourly batches. A verifier MAY therefore keep **state**:

```json
{ "approvals_used": { "<approval id>": ["<invocation id>", "<body digest>"] },
  "spent":          { "<mandate or delegation id>": <points> },
  "period_totals":  { "<node id>|<unit>|<period>|<window>[|<actions>]": "<amount>" },
  "held":           { "<invocation digest>": { "invocation": "<invocation id>",
                                               "amounts": { "<period total key>": "<amount>" | null } } },
  "approvals_held": { "<approval id>": { "invocation": "<invocation id>", "digest": "<invocation digest>" } },
  "operations_held": { "<operation>": { "invocation": "<invocation id>", "digest": "<invocation digest>" } },
  "operations_done": { "<operation>": { "invocation": "<invocation id>", "digest": "<invocation digest>" } },
  "approvals_withdrawn": { "<approval id>": { "t": <time>, "kid": "<key id>", "ref": "<withdrawal id>", "digest": "<withdrawal digest>" } } }
```

- On entry, `approvals_used` seeds the record of approval use, `spent` seeds each node's running total, and `period_totals` seeds each limit window's total (Section 7.6).
- `held` *(v0.3)* lists invocations whose outcome was unknown when their packet was evaluated, with the amount each holds against each period total: its `reserve`, or `null` when unknown (Section 7.6, rule 6). A hold is keyed by the invocation's digest (Section 5.14), so it is released only by that exact signed invocation.
- `approvals_held` *(v0.3)* lists approvals held for an invocation whose outcome was unknown (Section 5.10, held approvals). An entry whose `digest` is the digest of an invocation in the packet is set aside, because the packet decides that invocation afresh.
- `operations_held` and `operations_done` *(v0.3.2)* record, per operation, the attempt whose outcome is unknown and the attempt that took effect (Section 5.8.1). As with `approvals_held`, an entry whose `digest` is the digest of an invocation in the packet is set aside.
- `approvals_withdrawn` *(v0.3.42)* records, per approval, the earliest verified withdrawal with standing this Verifier has seen: its time, its signer's key and its `id` (Section 5.10.2, rule 7), and *(v0.3.52)* its `digest` (Section 5.2.1). An entry without `digest` is accepted, as one written before v0.3.52. A later call citing the approval is judged as if that withdrawal were in its packet.
- On exit, the verifier returns the updated state. *(v0.3.43)* This holds for a packet with no invocations too, whose verdict is `unresolved` (Section 10.5): its verified records, such as a withdrawal, are carried all the same.
- Within one stream, state MUST be passed from each packet's evaluation to the next, in time order.
- *(v0.3.54)* **Packets the evidence doesn't order are one packet.** Time order is the order the signed evidence gives (Section 10.2.1), never the order of a file or of arrival, which whoever assembles the packets chooses. Calls the evidence doesn't order (for one key, calls signed at the same time) MUST be evaluated in one packet, where Section 10.2.1 applies to them. Evaluated one after the other, the first would be judged as if the second hadn't happened, and the verdict would turn on unsigned order. Carried state records what a packet spent, not when, so a Verifier can't detect this across packets itself: it is a rule for whoever splits evidence into packets. The conformance workflow checks the sequences in the suite for it (`tools/sequence_order_check.py`). Found in the AP2 profile, which evaluated one packet per payment in file order: two payments signed at the same second, 199.00 and 150.00 against a 300.00 budget, read `preserved` and `violated`, and swapping the two chains in the file swapped the results (lifst-coder, ap2-evidence, stafordtituss/amep#255).

State is the verifier's own bookkeeping, not evidence. A third party that wants to reproduce a result needs the same state, so verifiers that rely on it SHOULD publish it alongside their results, signed with their own key. A conformance vector MAY include a `state` member, which a verifier passes in before evaluating that vector's packet.

#### 10.7.1 Signed carried state *(v0.3.26)*

The state above is the verifier's own bookkeeping. A verifier that loses it, or is handed an old copy, finds nothing wrong: a reset risk budget, a forgotten single-use approval or a dropped period total each make a later packet `preserved` where it should be `violated`. Two verifiers that continue the same state with different packets, such as two replicas of a gateway, can each spend the same budget: a fork. A missing state already yields `unresolved` where the evaluation needs it, but a rolled-back or forked state isn't missing, so it went undetected. Found by an outside review; it was open issue E.3.

**State records** (`kind: "state"`) are signed by a key with role `host`: the gate that enforces budgets at decision time (Section 9.2) keeps the state they carry.

| Field | Req. | Meaning |
|---|---|---|
| `id`, `kind` | **yes** | |
| `stream` | **yes** | Identifier of the stream, for example one agent's activity under one grant. |
| `seq` | **yes** | Height in the stream: an integer, 0 for its first record. |
| `prev` | **yes**, except at `seq` 0 | Digest (Section 12.3) of the predecessor record, proof included. Absent at `seq` 0. |
| `packet` | no | Digest of the packet, without its `states` member, that advanced the predecessor to this record. *(v0.3.28)* The packet is taken in canonical order (Section 10.2.1), so the digest doesn't depend on how the packet lists its records. |
| `state` | **yes** | The carried state of Section 10.7, with only the members listed there. |
| `t` | **yes** | Time of the record. |
| `proof` | **yes**¹ | Signed by a key with role `host`. |

Records travel in the packet member `states`. A mandate or delegation MAY name a stream: `state: { "stream": <id> }`. In an AMEP 0.3 packet whose chain names a stream, a Verifier counts only the verified, well-formed records of that stream, and:

1. **Takes the starting state from the stream.** The packet's **successor** is the record whose `packet` is this packet's digest. The **start** is the record the successor's `prev` names or, with no successor, the record of greatest `seq`. The evaluation starts from the start's `state`. The Verifier's unsigned state is not used for the packet, which names at most one stream.
2. **Detects a fork.** Two records of the stream at one `seq` with different digests, or a record at the `seq` of the head the Verifier holds (rule 6) with a different digest, are the signer's own signed contradiction. The result is a packet-level result, with the later record's `id`: `violated` (I7), blamed on the host. This is the stream's form of a log that signs two trees of one size (Section 5.12.7).
3. **Detects a rollback.** Where a record's predecessor is in the packet, its `seq` is one more, and its `state` keeps everything the predecessor recorded: no node's `spent` lower, no period total lower or gone, and no entry of `approvals_used` or `operations_done` gone or changed. *(v0.3.42)* No entry of `approvals_withdrawn` gone, or replaced by a later withdrawal. Holds may be released, so they are not compared. A record that undoes its predecessor is `violated` (I7), blamed on the host, with that record's `id`.
4. **Recomputes the successor.** Evaluation is deterministic (P8), so a successor can be checked, not only linked: its `state` MUST equal, in JCS, the state this procedure returns for the packet from the start's state. Otherwise the result is a packet-level `violated` (I7), blamed on the host: the recorded accounting differs from recomputation, as for `budget_spent` (Section 9.2). A hash chain alone shows that records are linked; this shows that each link is the right one.
5. **Otherwise names the missing link.** Where the start can't be established, every invocation whose chain names the stream is `unresolved` (I7), need `consistent_state`, with `cause`: `missing` (no record of the stream), `broken_link` (a successor whose predecessor is not in the packet, a `seq` that doesn't follow its predecessor's, more than one successor, or a start that doesn't descend from the held head), `stale` (a start below the held head), `multiple_streams`, or, after rule 2 or 3, `fork` or `rollback`. The packet is then evaluated from an empty state, which can miss a violation but never invent one, and the gap is deferred like a missing status (Section 5.12, rule 3), so a violation shown anyway still decides.
6. **Holds the head.** A Verifier keeps, in its own state, `state_heads`: for each stream, the `seq` and digest of the record it last continued, the successor where it matched and otherwise the start. A start below the held head is `stale`, and a start above it must descend from it through records in the packet. This is the client's memory in TUF (the last trusted metadata version, against rollback) and in CONIKS (the last signed tree root it saw, for fork consistency): a Verifier alone catches any rollback below what it has seen, and a fork whose other branch it is later shown.

On exit, where the stream was continued, the Verifier's state is the recomputed state, with `state_heads` advanced. `state` and `states` are AMEP 0.3 members: in an unversioned packet a grant that names a stream is malformed (`unresolved`, I7).

Rule 6 catches a fork only when one Verifier is shown both branches. Section 10.7.2 *(v0.3.27)* catches one between verifiers that never compare heads.

#### 10.7.2 Witnessed carried state *(v0.3.27)*

Rule 6 of Section 10.7.1 catches a fork only when one Verifier is shown both branches. Two verifiers that never compare heads, for example two auditors each given a different branch, could each accept one. This was open issue E.3 after v0.3.26.

A grant MAY name the log its stream's records are kept in: `state: { "stream": <id>, "log": <log id> }`. The log is a log of Section 5.12.7: a key with role `log` names it in its key-set entry, with its witnesses and quorum, and its checkpoints and inclusion proofs travel in `checkpoints` and `inclusions`. Each record of the stream is the log's leaf at the index equal to its `seq` (**positional binding**). The log holds only that stream's records.

In an AMEP 0.3 packet, where the chain names a stream and a log, the start of rule 1 counts only if, after the rules of Section 10.7.1:

1. **It is logged at its height.** An inclusion proof shows the start at index `seq`, against a verified checkpoint of the log. That checkpoint must also be witnessed: cosigned by `quorum` witnesses whose operators are neither the log's nor the state signer's.
2. **It is current.** The largest witnessed checkpoint of the log in the packet has size `seq` + 1, so the start is the log's last entry.
3. **It is current after the calls.** That checkpoint's `t` is no earlier than the latest call in the packet. A checkpoint older than the calls can't show that no other state advanced the stream while they ran. This is the freeze attack of TUF.
4. **No split view.** No two witnessed checkpoints of the log, in the packet, have one size and different roots. Nor does one at the size of the checkpoint this Verifier holds for the log have a different root.

Otherwise the result is `unresolved` (I7), need `witnessed_state`, with `cause`: `no_inclusion` (rule 1, including a record logged at another index), `no_quorum`, `not_current`, `not_fresh` or `log_equivocation`. The rules are checked in the order 4, 1, 2, 3, and the cause is that of the first that fails. Where the start is shown, the Verifier also holds, in `log_heads`, the size and root of that checkpoint, and compares later packets with it, as CT gossip compares tree heads between clients.

**Why positional binding.** Witnesses check that each checkpoint extends the last one they cosigned (C2SP tlog-witness). They don't read the leaves. With one stream per log and the height as the index, "one state per height" becomes "one leaf per index", which append-only consistency already guarantees. A fork that both verifiers accept then needs the log and a quorum of witnesses to collude. Short of that, the second branch can't be shown logged at its height, so a Verifier that requires witnessing leaves it `unresolved` instead of continuing from it. Key transparency gets "one value per key" from a verifiable map (CONIKS, SEEMless); a stream needs only a sequence, so a plain log suffices.

**Blame.** A split view in which both branches' records are in the packet is the state signer's fork (Section 10.7.1, rule 2): `violated` (I7), blamed on the host. Witnessed checkpoints that disagree, without both records, show that the log equivocated and its witnesses cosigned both. No blame value names them, so the result is a gap, as for a revocation log (Section 5.12.7).

`state.log` is an AMEP 0.3 member. A stream that names no log is decided as in v0.3.26.

### 10.8 Verdict records *(v0.3)*

A verifier MAY publish what it concluded as a **verdict record**: a statement that names the exact packet and key set it evaluated and gives, for the packet and for each result, the outcome, the deciding invariant, `blame` and `gaps` (Section 10.5.1). A party that has the packet and the key set can re-run any conforming verifier and get the same record, so a record can be checked without trusting its signer. A party that does not have them can still rely on the signer's word, as it would on any attestation.

The record is the predicate of an in-toto Statement v1 [IN-TOTO], with predicate type `https://github.com/stafordtituss/amep/verdict/v0.3`:

```json
{ "_type": "https://in-toto.io/Statement/v1",
  "subject": [ { "name": "amep-packet", "digest": { "sha256": "<SHA-256 of the packet bytes>" } } ],
  "predicateType": "https://github.com/stafordtituss/amep/verdict/v0.3",
  "predicate": {
    "packet":   { "sha256": "<SHA-256 of the packet bytes>" },
    "keyset":   { "sha256": "<SHA-256 of the JCS form of the key set>" },
    "verdict":  { "outcome": "violated", "invariant": "I2", "blame": "agent", "gaps": [] },
    "results":  [ { "id": "<invocation id>", "outcome": "violated", "invariant": "I2", "blame": "agent", "gaps": [] } ],
    "verifier": { "name": "<implementation>", "version": "<version>" } } }
```

- `packet.sha256` is computed over the exact bytes the verifier evaluated, before parsing, so a record also covers packets that are not well formed (Section 12.1).
- `keyset.sha256` is computed over the JCS form (Section 12.1) of the key set as the verifier received it.
- `verdict` is the packet verdict of Section 10.5. `blame` is `null` unless the outcome is `violated`; `gaps` is empty unless it is `unresolved`.
- `results` lists every result in evaluation order, with the same members, plus the invocation `id` (`"-"` for a packet-level result, such as a packet that does not parse).
- *(v0.3.32)* Where the verdict or a result carries `blame_ref` (Section 10.5.1), the record carries it there too. It is absent otherwise, so the record of a result without it is unchanged.
- *(v0.3.58)* Where a result carries `reliance` (Section 5.12.15), the record's result carries it too. It is absent otherwise.
- Reasons are free text and differ between implementations, so they are not part of the record.
- `verifier` is OPTIONAL and names the implementation. It is the only member that two conforming verifiers MAY fill differently: with `verifier` removed, the JCS forms of their records for the same inputs MUST be identical.
- The statement's `subject` is the packet unless the publisher names something else the evaluated actions are about, such as a commit, with the packet then named only by `packet.sha256`. For integrations that store each agent session's log, such as JFrog Agentic Process Evidence, the subject MAY be the session log the packet was derived from, as `{ "uri": ..., "digest": { "sha256": ... } }` over the stored bytes. A subject has a `name` or a `uri`, and a digest.
- `mandate` is OPTIONAL and names the mandate the packet was judged against: `name` (the mandate's `id`), `uri` (where it is stored) and `digest.sha256` (over the stored bytes at `uri`). It sits in the predicate beside the record and is not part of it, because it is not computed from the packet. A party re-checking the statement checks that the packet holds that mandate. Judging the same session again under a new mandate gives a new statement on the same subject.
- When a verifier uses state across packets (Section 10.7), the record does not cover the state; the verifier SHOULD publish the state it used alongside the record. Signed carried state (Section 10.7.1, v0.3.26) travels in the packet, so the record covers it, except `state_heads`, which the verifier SHOULD publish.

A signed record is the statement's JCS form carried in a DSSE envelope [DSSE] with payload type `application/vnd.in-toto+json`, signed with Ed25519 over the DSSE pre-authentication encoding. The strict acceptance rule of Section 12.2 applies to its signatures. A verifier of an envelope MUST check the signature before parsing the payload, and MUST parse the payload under the rules of Section 12.1.

For policy engines that consume in-toto Simple Verification Results [SVR], a verifier MAY also publish the verdict as an SVR (predicate type `https://in-toto.io/attestation/svr/v0.2`) about the same subject. Its only AMEP property is `AMEP_VERDICT_PRESERVED`, listed when the packet verdict is `preserved`; a `violated` or `unresolved` packet gets an SVR with no properties, and the verdict record carries the detail. Its `verifier.policies` name the key set (by the same digest as `keyset.sha256`) and the AMEP version whose rules were applied. An SVR names its verifier and the time of verification, so it is not deterministic; with `verifier.id` and `timeCreated` removed, two conforming verifiers produce identical SVRs.

A verdict record is a statement by its signer, not evidence of what the agent did. It does not take the place of the packet in a dispute: the packet is the evidence and the record is one verifier's reading of it.

---

### 10.9 How long the evidence is kept *(v0.3.34)*

A verdict can be checked again only while its evidence exists. A check run later on evidence that is gone is held, not a pass, as Darren Wright put it for verdict records. Whether the evidence will still exist is decided at the time of the action, by whoever keeps it. In an AMEP 0.3 packet:

- **A grant that requires retention.** A mandate or delegation MAY carry `retention`: `{ for }`, a whole number of seconds, from 1 to 3155760000. The longest period on the chain applies.
- **A commitment.** An effect receipt MAY carry `retention`: `{ until, by }`, the time until which its evidence will be kept and the custodian who keeps it. The receipt's signer makes the commitment.
- **The check.** Under such a grant, each verified receipt of the call must commit to keeping its evidence until at least its effect's time plus the period. Otherwise the call is `unresolved` (I7), need `retention_commitment`, naming the receipt. A malformed `retention` on a grant is `unresolved` (I7), need `well_formed_evidence`.

A commitment is a promise, not proof that the evidence still exists: a later check that cannot fetch it is still not a pass. What the commitment adds is a named custodian and a date, so the party who did not keep the evidence is on record.

## 11. Decision modes and enforcement

### 11.1 Decision order for PEPs

A PEP deciding on an invocation before execution MUST apply, in order:

1. **Hard denies:** invalid authority (I7 on the chain), I9, and I4 or I5 when the predicted effect would break them.
2. **Continuity outcome** on the predicted effect: `violated` → `deny` or `hold`; `unresolved` → `hold` or `step_up`.
3. **Authority:** the effective claims cover the predicted effect and the risk budget allows it (otherwise `step_up`).
4. **Safety advice** from semantic engines, which MAY only move the mode up the order below.
5. **Mode:** in `observe`, the PEP records the decision and allows the action.

Modes are ordered `allow < mediate < step_up < hold < deny`. Advice (P5) MUST NOT move a decision down this order.

`quarantine` is about content rather than the action, so it sits outside this order: a PEP MAY quarantine a tool's output and, separately, allow or block the call. It MUST record the quarantine as its own `pre_execution` decision naming the withheld findings (Section 5.13).

Every decision a PEP makes before execution MUST carry `phase: pre_execution`. Decisions derived from audit logs or other after-the-fact sources MUST carry `phase: post_execution` and MUST NOT be reported, in any interface, as having blocked or prevented the action.

A PEP MAY replace steps 3–4 with `mediate`: it substitutes a narrower body m with `m ⊨ effective claims` and records m in the invocation's `mediated` member.

### 11.2 Host encoding

A PEP running in a host MUST record the host's capabilities in `enforcement.host_supports` and its failure behaviour in `enforcement.fail_mode`.

- On a host without `ask`, a `step_up` or `hold` MUST be encoded as `deny` with a reference to an out-of-band approval, recorded as `encoded_as: "deny+approval_link"`. A retry after approval MUST cite an ApprovalBinding that satisfies I8.
- On a host without a fail-closed option, `fail_mode` MUST be `open`, and the deployment MUST NOT claim the Enforce conformance class (Section 15.1) without a compensating control (for example, a sandbox, an egress proxy or a credential broker) that is itself recorded in the enforcement context.
- A PEP that errors MUST return a deny decision to the host, not a transport error, because many hosts treat transport errors as non-blocking.

---

## 12. Cryptography and encoding

### 12.1 Canonical form

The canonical form `canon(o)` of an object is its JSON Canonicalization Scheme serialization [RFC8785], encoded as UTF-8.

*Note:* JCS sorts members by **UTF-16 code unit**, not by code point, and serializes numbers exactly as ECMAScript's `Number.prototype.toString`. Generic "sorted keys, no whitespace" serializers get both wrong for some inputs. The vector `jcs-canonical-form--unicode-keys--floats` contains member names on both sides of the surrogate range and non-integer numbers, and fails on any implementation that does not follow RFC 8785 exactly.

**Number range.** JSON does not distinguish integers from other numbers, and implementations parse numbers differently: ECMAScript maps every number to an IEEE 754 double, while other languages keep integers exact. A number whose magnitude exceeds 2^53 − 1, the safe-integer range of I-JSON [RFC7493], can therefore canonicalize to different bytes in different Verifiers, so that the same signed packet verifies in one and not in another, and one approval digest can cover two different values. Producers MUST NOT emit such numbers. A Verifier MUST treat a packet that contains one, anywhere, as malformed: every invocation in it is `unresolved` (I7). The range applies to every number, because a Verifier cannot tell `1e21` from `1000000000000000000000` after parsing. Values whose exact identity matters, such as amounts and identifiers, SHOULD be strings (for example `"amount": "1200.00"`); the amounts of Section 5.9.2 MUST be.

**Well-formedness (v0.3).** A Verifier MUST treat a packet as malformed, making every invocation `unresolved` (I7), when:

- an object has two members with the same name. RFC 7493 requires unique names, and parsers disagree on duplicates (first wins, last wins, error): a packet carrying `"resource"` twice could be verified under one value and displayed under the other. Until v0.3 both reference verifiers silently kept the last value;
- a string or member name contains a lone surrogate or a noncharacter (RFC 7493 Section 2.1);
- an `action` or `resource`, or a pattern in `actions`, `resources`, `deny_actions` or `deny_resources`, contains a control character (U+0000–U+001F, U+007F–U+009F) or is not in Unicode Normalization Form C. Verifiers never normalize identifiers; a Producer MUST emit them in NFC, so that two identifiers that look the same also compare the same;
- nesting exceeds 32 levels, an array has more than 4096 elements, a string exceeds 8192 bytes of UTF-8, or a member name exceeds 256 bytes.

**Integers** *(v0.3.54)*. A member this specification defines as an integer (an index, a size, a `seq`, a `depth`, a `budget`, a `quorum`, and any other) is any JSON number whose value is integral: `5`, `5.0` and `5e0` are one integer. A proof signs the canonical form, which writes all three as `5`, so a Verifier decides on that value and never on how a number was spelled. This holds for the key set and verifier state as well as the packet. Until v0.3.54 one reference verifier read `5.0` as not an integer: an inclusion index written `5.0` was `unresolved` (I7) in Python and `violated` (I6) in JavaScript, and a log's `quorum` written `2.0` was read as no quorum, so a checkpoint no witness had cosigned counted (stafordtituss/amep#254, Konrad Gruszka, point 3). The conformance workflow rewrites every integer of every vector as `N.0` and `Ne0` and requires the same results from both verifiers (`tools/spelling_check.py`).

**Number literals.** Two decimal literals that denote the same double (for example `1200` and `1200.0000000000000001`) share one canonical form and one approval digest. A Verifier that parses packets from text SHOULD reject a non-integer number literal whose decimal value differs from the double it denotes. The reference packages do this in their command-line tools (`parse_strict`, `parseStrict`).

### 12.2 Signing

The signing input of an object is `canon(o′)`, where `o′` is `o` with the `proof` member removed.

- **Ed25519** [RFC8032] is REQUIRED for verifiers and RECOMMENDED for producers. `sig` is the 64-byte signature in lowercase hex.
- **ES256** is OPTIONAL.
- A key's algorithm is fixed by its key-set entry. A verifier MUST reject a proof whose `alg` differs from the key's algorithm (no algorithm negotiation).
- Hybrid post-quantum signatures (ML-DSA) are OPTIONAL for archival profiles.

Deployments MAY instead wrap objects in COSE_Sign1 [RFC9052] over deterministic CBOR [RFC8949], or in JWS over the canonical form. A CDDL definition of the v0.2 objects (`schemas/amep-v0.2.cddl`) and JSON Schemas (`schemas/v0.2/`) are published alongside this document.

**Version-2 proofs (v0.3).** A proof MAY carry `"v": 2`. Its signing input is domain-separated:

```
"AMEP-v0.3" 0x00 kind 0x00 canon(o′)
```

where `kind` is the object's `kind` (empty if absent). A signature that the same key made over the same canonical bytes for another object kind, or for another system, therefore never verifies as this object. A proof without `v` (or with `v: 1`) signs `canon(o′)`, exactly as in v0.2. Relabelling a version-1 signature as version 2 changes the signing input, so it fails. A packet that declares `"amep_version": "0.3"` MUST use version-2 proofs on every object, and a Verifier MUST treat any other proof in such a packet as invalid.

**Exact Ed25519 acceptance (v0.3).** Ed25519 libraries disagree on edge cases. With OpenSSL 3.6, the identity public key (`01` followed by 31 zero bytes) accepts the signature R = identity, S = 0 for every message, while OpenSSL 4.1 rejects it, so two conforming Verifiers returned different verdicts on one packet. Before calling a library, a Verifier MUST reject:

- a signature whose S (its last 32 bytes, little-endian) is not less than the group order L = 2^252 + 27742317777372353535851937790883648493;
- a public key A or commitment R (the signature's first 32 bytes) whose encoding is non-canonical (y ≥ 2^255 − 19 after clearing the top bit) or is a point of small order (y ∈ {0, 1, p − 1} or one of the two y values of the order-8 points);
- a key `x` that is not exactly 64, or a `sig` that is not exactly 128, lowercase hexadecimal digits.

### 12.3 Digests

`SHA-256(canon(o))`, as lowercase hex, is used for approval digests and content hashes.

### 12.4 Key discovery

A party publishing AMEP keys SHOULD serve a key set at `/.well-known/amep-keys.json`:

```json
{ "issuer-1": { "kid": "issuer-1", "alg": "Ed25519", "x": "<32-byte public key, hex>",
                "roles": ["issuer", "approver"],
                "nbf": 1767225600, "exp": 1798761600, "revoked": false } }
```

Verifiers MUST reject signatures made with a key outside its `nbf`–`exp` interval or marked revoked, using a trusted timestamp (RFC 3161 or Roughtime) where the signature time is disputed. A key whose `revoked` member is present and not `false` is revoked. A key MAY also declare `clock_skew` (Section 5.12.2) *(v0.3.4)*. An object is placed in the interval by its own time: `t`, or `executed.t` for an effect receipt; the interval includes `nbf` and excludes `exp`, and a malformed time places it outside. An object with no time of its own (an interpretation, or a mandate or delegation without `issued_at`) can be checked for revocation only, so a key set SHOULD mark a compromised key revoked rather than rely on its `exp`. *(v0.3.22)* A mandate or delegation is placed by its `issued_at`. A key MAY carry `revoked_at`, the instant from which it signs nothing, which is treated like `exp`. *(v0.3.28)* An approval is placed by its `issued_at`. A key MAY also carry `suspect_from`: the earliest time a compromise of the key may have begun, usually before `revoked_at`, since detection lags. It refuses nothing by itself; it moves the deadline for proof of existence (Section 12.4.1) back to that time. A key set SHOULD keep retired and rotated keys with their intervals rather than delete them, so grants they signed can still be placed. The refusal's cause is `key_status` (Section 10.5.1). *(v0.3.1; before it, both reference verifiers left this check to key discovery, and accepted a revoked key given to them directly.)*

#### 12.4.1 Proof that a record existed before its key's interval ended *(v0.3.22; every record, v0.3.28)*

A grant's `issued_at` is its signer's claim. Where the signing key's interval ends (`exp` or `revoked_at`), the claim alone can't show the grant was made before the end: whoever holds the key afterwards could backdate it. ETSI EN 319 102-1 meets the same problem with a proof of existence, and so does DID Core §9.8. So, in an AMEP 0.3 packet, a mandate or delegation signed by a key whose interval ends counts only if one of these shows it existed before the end:

- **A retirement manifest.** The key's entry in the verifier's key set lists the grant's digest in `retirement.grants`: the grants the operator states the key signed before it was retired. The key set is the verifier's trusted input, so this is the operator's own statement, taken in advance, of what the key legitimately signed.
- **A citation.** A record in the packet commits to the grant's exact digest and is signed by a key of an operator other than the grant's signer (Section 12.5). That is:
  - a delegation whose `parent_digest` is the grant's digest;
  - an invocation whose `authority_digest` is the grant's digest;
  - or a receipt or call statement bound to such an invocation by `invocation_digest`.
  
  The record's own time (`issued_at`, `t` or `executed.t`) must be before the end by more than the two keys' clock bound, or by more than the reach where the bound is the default (Section 5.12.2). The grant existed when another party committed to its digest.

Without either, the result is `unresolved` (I7), need `proof_of_existence`, naming the grant. A grant whose claimed `issued_at` falls outside its key's interval is refused like any signature from a key outside its interval (Section 12.4, cause `key_status`). AMEP doesn't report `violated` on a key's timing alone: proof of existence shows only that a grant existed *before* a time, never that it was made after one.

Leaving `issued_at` out doesn't avoid the rule: a grant without it, signed by a key whose interval ends, needs the same proof. A key whose interval has no end needs none, and the claimed `issued_at` suffices.

Trusted time-stamps (RFC 3161) and transparency-log receipts (SCITT, RFC 9943) are the established form of proof of existence. They are planned as the `measured` and `sequence` evidence of stafordtituss/amep#124. The citation and the retirement manifest need neither: the first comes from records the evidence already holds, and the second from the key history a verifier already trusts.

Found by running the Agent Passport System's `key-rotation-historical` family (Agent-Authority-Conformance/aps-conformance-suite) against AMEP: stafordtituss/amep#125.

**Every record** *(v0.3.28)*. The same backdating works for any record a stolen key signs, not only grants. An approval had no time of its own, so a key set's `revoked_at` on an `approver` key did nothing to its approvals: an approval signed after a suspected compromise was `preserved`. The only remedy, `revoked: true`, also voided every honest approval made before. Found by an internal audit. In an AMEP 0.3 packet, a record of any kind, other than a grant (which keeps the rule above and its gap), a timestamp, a beacon or a checkpoint (instruments, named in the verdict's basis instead, Section 5.12.8), signed by a key whose interval ends, counts only if one of these shows it existed before the end:
- **a retirement manifest** entry: its digest in the key's `retirement.records`;
- **a citation**: a record of another operator, timed before the end by more than the two clocks' bound, that commits to its exact digest in `approval_digest`, `invocation_digest`, `authority_digest`, `parent_digest`, `prev`, `staple`, `pre_checkpoint` or `post_checkpoint`. For an approval, that is the host's `approval_digest` on the call that relies on it (Section 5.10);
- **a timestamp** (Section 5.12.8) of its digest, from an instrument of an operator other than the record's signer, whose `t` plus `accuracy` is before the end. This now also shows a grant existed.

The end is the earliest of the key's `exp`, `revoked_at` and `suspect_from`. A record that fails is not verified: its signature gap carries cause `proof_of_existence`, and for an approval the result is `unresolved` (I7), need `proof_of_existence`. As for grants, timing alone is never `violated`.

**Suspected compromise.** `suspect_from` turns the lag between a compromise and its detection into a named gap. A record whose own time falls between `suspect_from` and `revoked_at` can't show it existed before `suspect_from`, so it is `unresolved`, never `preserved`, and never `violated` on its timing. A record that a thief backdated before `suspect_from` needs the same proof, and so is caught as well, while honest records that were cited or time-stamped when they were made keep counting. This is post-compromise security for evidence: what a thief could have backdated is exactly what lacks an independent anchor.

**Cost.** Records under keys rotated on a schedule (`exp`) need an anchor too. Deployments SHOULD time-stamp records whose keys rotate, have hosts cite the approvals they rely on (`approval_digest`), and list the records a retiring key signed in its manifest.

### 12.5 Signer roles

A valid signature only shows that a key signed an object. It does not show that the key's holder was entitled to make that statement. Without roles, a compromised host key could mint its own mandate or approve its own action, and the evidence would still verify. Every key in a key set MUST therefore carry `roles`, and a verifier MUST treat an object as unsigned unless its signing key holds a role permitted for the object's kind:

| Object kind | Permitted signer roles |
|---|---|
| `mandate`, `revocation`, `status` | `issuer` |
| `delegation`, `intent` | `issuer`, `host` |
| `interpretation`, `invocation`, `decision` | `host` |
| `effect` | `observer` |
| `approval` | `approver` |
| `issuance_policy` | `policy` *(v0.3.51, Section 5.4.1)* |
| `attenuation` | `issuer` *(v0.3.53, Section 5.12.13)* |
| `review` | `reviewer` *(v0.3.51, Section 5.4.1)* |
| `revocation` whose `target` is an approval | `issuer` or `approver` *(v0.3.28, Section 5.10.2)* |
| `finding` | `host`, `observer` |
| `call_statement` | `observer` *(v0.3)* |
| `forwarding` | `forwarder` *(v0.3.32, Section 5.14.1)* |
| `closure` | `observer` *(v0.3.26, Section 5.16)* |
| `segment` | `observer` *(v0.3.27, Section 5.16.1)* |
| `state` | `host` *(v0.3.26, Section 10.7.1)* |
| `actor_proof` on an invocation | `agent` *(v0.3.13, Section 5.8.4)* |
| `checkpoint` | `log` *(v0.3.24, Section 5.12.7)* |
| `timestamp` | `timestamp` *(v0.3.25, Section 5.12.8)* |
| `beacon` | `beacon` *(v0.3.25, Section 5.12.8)* |

Deployments SHOULD keep `approver` keys in hardware bound to a person (for example, a WebAuthn authenticator), and SHOULD give `host` and `observer` roles to different keys, so that one compromised key cannot both act and attest.

**A role reaches only what its holder has standing over** *(informative, v0.3.19)*. A role says which kinds of object a key may sign. It doesn't say the key's holder has any say over what a particular object states. Several rules in this specification apply that one principle:

| Rule | The signer must be |
|---|---|
| Who may delegate (Section 5.5) | the holder of the delegation's parent, or the root mandate's principal or issuer |
| The actor's own signature (Section 5.8.4) | the acting agent |
| The payee's own figure (Section 8.2) | a party other than the payee, for a record to establish a payment |
| The source a record was made from (Section 12.5.1) | built from readings of a party other than the actor, for the record to meet I10 |
| An approval (Section 5.10.1, v0.3.28) | the root principal, or a key a grant names in `approval.by`; never the actor or the host's operator |
| An approval's withdrawal (Section 5.10.2, v0.3.28) | the approval's own key or controller, the root principal, or a key named in `revocation.by` or `approval.by` |
| A rewrite of a call's arguments in transit (Section 5.14.1, v0.3.32) | a key, or a key of an operator, that a grant on the chain names in `rewrite` for that rewrite class |

Until v0.3.23, two places checked the role but not the standing: a revocation or revocation status (Section 5.12), and a standing status (Section 5.12.4). Section 5.12.5 now checks standing for both, from `controller` and from `by`. A fact a profile relies on SHOULD still come only from a party with standing over that fact. Stated by Kenne Ives on the W3C Agent Identity CG list, on the delegation-continuity vectors ("a role check isn't a check that the signer has any say over the grant"), and generalised by Matthew Fuchs in his formal model of the use case.

**Operators** *(v0.3)*. A key MAY carry `operator`, an identifier of the organisation that controls it. Different keys, and the different identifiers their records use, can still belong to one party. When the key that signed an effect receipt or a `not_executed` statement and the key that signed the invocation both carry `operator` and the values are equal, the observer is not independent of the host, and I10 is not met. A key set that names no operators leaves I10 to the identifiers in the records and to the keys themselves: a record signed by the invocation's own key is the actor's *(v0.3.2)*. Deployments that rely on I10 SHOULD name the operator of every `host` and `observer` key.

**Controllers** *(v0.3.13)*. A key MAY carry `controller`, an identifier of the party that holds it: an agent, a person or a service, in the identifiers the packet uses for `principal`, `subject_agent`, `delegate` and `actor`. Like `operator`, it is the verifier's trusted input about the key, not something the signer asserts. Section 5.5 uses it to check who may delegate, Section 5.8.4 to check whose signature an `actor_proof` is, and Section 8.2 to tell the payee's own records of a payment *(v0.3.16)*. An operator is an organisation, and one organisation can run many agents, so the two are separate members.

**Groups** *(v0.3.23)*. A key-set entry MAY define a group in place of a key: `kid`, `roles`, and `group` with `members` (key ids) and `threshold` (an integer of at least 1), and no `alg` or `x`. It may also carry `operator` and `controller`. Section 12.5.2 says how a group signs.

#### 12.5.2 A body's record: groups and thresholds *(v0.3.23)*

A board, a committee or a multi-party authority acts only as a body. One member's signature is not the board's decision. In an AMEP 0.3 packet, a revocation or a status MAY be signed by a group (Section 12.5): it then carries `signer`, the group's id, and `proofs`, a proof set, in place of `proof`. Each member of `proofs` is a version-2 proof (Section 12.2) by a member key, over the record without `proofs`, so each signer stays visible.

A Verifier then:
1. **Checks every proof.** If any proof does not verify, the record is unverifiable: for a revocation, `unresolved` (I7), as Section 5.12 rule 2.
2. **Counts distinct members.** A key that is not a member of the group doesn't count, and a member that signed twice counts once.
3. **Accepts at the threshold.** With at least `threshold` distinct members, the record is the group's. The group's `roles` and `controller` apply, as for a key.
4. **Ignores it below the threshold.** With fewer, the record is not a body action. It is listed in `ignored` with cause `below_threshold` and does not count. Each signature verifies and together they verifiably fall short, so, unlike an unverifiable record, it can be safely set aside.

The threshold is the relying party's statement in the key set. A rule such as "a majority, or more where the bylaws say so" is computed when the key set is written, not by the Verifier.

The design follows The Update Framework's role thresholds (each role lists key ids and a threshold of signatures, specification §4.3), with one signature per signer, as in the JWS General JSON Serialization (RFC 7515, Section 7.2.1) and COSE_Sign (RFC 9052, Section 4.1). A threshold signature scheme such as FROST (RFC 9591) yields one ordinary signature and hides who took part. A Verifier could not then tell a quorum of members from a quorum that included a non-member, so it is not used here.

#### 12.5.1 The source a record was made from *(v0.3.12)*

The key that signs a receipt says who vouches for it, not where its readings came from. Two observers of different operators can sign receipts built from one collector that the actor's own operator runs, such as a log shipper, a sensor or an API that the host controls. Their receipts are then no more independent of the actor than that collector is.

An effect receipt or a call statement MAY name the collector it was made from in `source`: an object with `kid` (the collector's key, when it has one) or `operator` (the organisation that controls it), or both. A record that names a `source` meets I10 only if the source is shown to be a party other than the actor:

1. A `source` that isn't an object with only these members, each a non-empty string, shows nothing. The record doesn't meet I10.
2. A source whose `kid` is the key that signed the invocation is the actor. The record doesn't meet I10.
3. Where the invocation's key names an operator, the source's operator must be known and differ from it. That operator comes from the key set when `kid` is in it, and otherwise from `operator` as stated. A source of the same operator, or of no known operator, doesn't meet I10.
4. Where the invocation's key names no operator, only rule 2 applies, just as for the signing key (Section 12.5).

A record that doesn't meet I10 for this reason is treated like the actor's own record: it can't establish an effect within authority, and it can't release a hold. It can still show that the actor exceeded its authority (Section 8, admissions). Several such records from one source corroborate nothing (I10).

A record without `source` is judged by its signing key alone, as before. AMEP can't tell where an observer's readings came from unless the record says so. Deployments that rely on I10 SHOULD have observers name their source, and a consumer relying on an observer's independence needs evidence of who controlled the source when the record was made, not just a different key.

From Mikhail Sergeev's shared-collector case on draft-templeman-scitt-measurement-capsule (issue 7): two legally separate Issuers can publish separate capsules from the readings of one collector controlled by the measured party.

#### 12.5.3 Attested independence *(v0.3.24)*

A gate run by the agent's own operator isn't independent (I10). Remote attestation can show which code a key is held by (RFC 9334). But it doesn't show that every call went through that code, and a key can be extracted from a compromised trusted execution environment (TEE). So attestation is a tier here, not a pass.

A key-set entry MAY record a relying party's appraisal in `attested`: `measurement`, `policy_digest`, `tcb`, `tcb_min`, `evidence_t`, `max_age`, optionally `verifier`. In an AMEP 0.3 packet, such a key's records count as independent of its operator for a call only when all of these hold:
- **TCB floor:** `tcb` is at least `tcb_min`.
- **Fresh evidence:** the evidence is at most `max_age` seconds old at the call.
- **Enforcement shown on the resource's side:** an effect of the call, signed by a key other than the gate's and the call's, echoes a decision of this gate key made under the attested `policy_digest` (Section 5.13.2).

Otherwise its records are advisory. From the agent's own operator, they establish nothing, as before.

### 12.6 Transparency *(informative)*

High-assurance profiles register AMEP objects or periodic checkpoints as SCITT signed statements [SCITT-ARCH], with witness cosigning, so that selective logging and equivocation become detectable.

---

## 13. Bindings (informative summary)

Each binding is specified in a companion document under `spec/bindings/`: `authzen.md`, `mcp.md` and `host-profile.md` are drafted; the others are planned. Token and envelope formats that can carry AMEP authority and evidence are specified separately as profiles under `spec/profiles/` (Section 14.1).

| Binding | Mapping |
|---|---|
| **OpenID AuthZEN** | Invocation ⇄ evaluation request (subject, action, resource, context). ContinuityDecision ⇄ decision plus `amep` evidence refs. `step_up` ⇄ Access Request and Approval profile. `mediate` and receipts ⇄ obligations `amep.obligation.rewrite_input`, `amep.obligation.emit_effect_receipt`, `amep.obligation.snapshot_before`. |
| **OAuth** | Mandates and delegations from RFC 8693 token exchange (`act`, `may_act`), Rich Authorization Requests `authorization_details`, Transaction Tokens, and Cross App Access / ID-JAG. |
| **MCP** | Extension advertised in capability negotiation. `_meta` keys `amep.mandate_ref` and `amep.invocation_id` plus W3C trace context. Tool results MAY carry `amep.effect_receipt` (L3). Adapter manifests derived from `tools/list` and annotations count as `provider_hint` only. |
| **Agent hosts (`amep-host`)** | Prompt submission → IntentCertificate; sub-agent start → Delegation; pre-tool hook → Invocation + ContinuityDecision (with `rewrite_input` for mediation); post-tool hook → ExecutedEffectReceipt (L1); configuration change → I9; instruction loading → ContentFinding. Each host binding MUST publish its capability declaration (Section 11.2). |
| **OpenTelemetry** | `amep.*` span attributes alongside the GenAI semantic conventions. |
| **A2A** | Delegation records carried in task messages. |
| **AP2 (payments)** | Intent and Cart Mandates as PrincipalMandate and ApprovalBinding sources. |
| **IETF AUDIT** | AUDIT Interaction, Action, Delegation and Authorization Transition records carry the facts; AMEP is the continuity-evaluation profile over them. |

---

## 14. Profiles

A profile selects required objects and invariants for a domain. A profile MAY tighten, but MUST NOT loosen, any requirement of this core.

| Profile | Required objects | Invariants evaluated |
|---|---|---|
| **AMEP-Lite** | Invocation, ExecutedEffectReceipt, ContinuityDecision (signed, correlated) | I2, I3, I7 |
| **AMEP-Coding** | Lite + IntentCertificate, Delegation, ContentFinding; `amep-host` binding | I1–I4, I7–I11 |
| **AMEP-MCP** | Lite + AdapterInterpretation from pinned manifests; MCP binding | I2, I3 (with pinning), I7, I11 |
| **AMEP-SaaS** | Lite + L2/L3 receipts, data classes | I2, I5, I7, I10 |
| **AMEP-Payments** | AP2 mapping; ApprovalBinding with `presence` ≠ `none` | I2, I7, I8 |
| **AMEP-Health** | Data classes including `phi`; purpose binding | I2, I5, I7 |

### 14.1 Token and envelope profiles

AMEP evidence has exactly one mandatory format: objects canonicalized with JCS and signed with Ed25519 (Section 12). This guarantees that any two conformant implementations can verify each other's evidence. Token and envelope profiles describe how existing formats can **carry** AMEP authority or evidence. They never replace the mandatory format.

| Profile | Role | Document |
|---|---|---|
| **AMEP-Biscuit** | Preferred carrier for mandates and delegations: public-key verifiable, attenuable offline, with a constrained fact vocabulary that maps onto AMEP claims. | `spec/profiles/biscuit.md` |
| **AMEP-Macaroon** | Operational grants only. Macaroons are verified with a shared secret, so they are never third-party evidence; a verified Macaroon grant is restated as a signed AMEP mandate or delegation. | `spec/profiles/macaroon.md` |
| **AMEP-PASETO** | Transport envelope (`v4.public` or `v4.local`) around AMEP objects that already carry their own proof. | `spec/profiles/paseto.md` |
| **AMEP-UCAN** | Carrier for mandates and delegations between parties identified by DIDs. Holder-bound rather than bearer, so the token itself may be included in evidence. | `spec/profiles/ucan.md` |
| **AMEP-VC** | Wraps AMEP evidence as W3C Verifiable Credentials for external audit exchange. | `spec/profiles/vc-data-integrity.md` |
| **AMEP-VAID** *(proposed)* | Carrier for mandates and delegations backed by a VAID delegation chain. VAID scope maps onto AMEP claims, and a capability or scope boundary with no AMEP mapping fails closed to `unresolved`. | `proposals/AMEP-Proposal-4-vaid-profile.md` |

---

## 15. Conformance

### 15.1 Conformance levels

Conformance combines two questions: **where AMEP sits in a workflow** (an implementation's maturity) and **what another party can check independently** (its verifier interoperability). Each level includes every requirement of the levels below it.

| Level | Name | Requirements | Checked by |
|---|---|---|---|
| **0** | Observation | Emits Invocation and ExecutedEffectReceipt objects that validate against the schemas and are signed per Section 12. Decisions derived from logs carry `phase: post_execution`. | Schema validation; signatures verify |
| **1** | Mandate attached | Every Invocation cites an `authority_ref` that resolves to a signed mandate chain, or the packet shows the missing mandate (which evaluates to `unresolved`, I7). | Verifier finds no "no root mandate" results except where declared |
| **2** | Pre-execution decision | A PEP decides before governed actions and emits signed ContinuityDecisions with `phase: pre_execution` and an `enforcement` context. It runs fail-closed, or records a compensating control (Section 11.2). | Decision reconciliation (Section 10.3) |
| **3** | Delegated attenuation | Delegations and intents are emitted, narrow per Section 7, and (optionally) are carried in a token profile (`spec/profiles/`). | I1 holds on every chain |
| **4** | Independent verification | The implementation's verifier, or a third-party one, implements Section 10 and passes every vector in the conformance suite, returning the expected outcome **and** invariant. | The conformance suite |
| **5** | Cross-vendor interoperability | At least two independently written implementations pass the same suite version, and packets produced by one verify in the other without product-specific code. | Cross-verification of exchanged packets |

**Assurance qualifier.** An implementation at Level 2 or above MAY add **"Attested"** when its effects of class `write_shared` or above are observed at L2 or L3 and registered with a transparency service (Section 12.6).

**Verifier-only implementations** (auditor tools, libraries) claim Level 4 directly, as "Level 4 (Verifier)".

A claim of conformance MUST name the specification version, the level, any qualifier, the profile(s), and the version of the conformance suite passed. For example: *"AMEP v0.2 Level 2, Attested, AMEP-Coding profile, suite 0.2.0"*.

### 15.2 Conformance suite

The suite consists of:

- `vectors/keys.json`: the public keys used by the vectors;
- `vectors/positive/*.json`: packets that MUST evaluate to `preserved`;
- `vectors/must-reject/*.json`: packets that MUST evaluate to the stated `violated` or `unresolved` outcome and invariant.
- `vectors/sequences/operation-state.json`: packets for a Verifier that keeps state (Section 10.7). Each sequence starts from an empty state. Its packets are evaluated in order, each from the state the one before it returned, and each step gives the expected verdict and members of the state after it. *(v0.3.54)* Each step also gives `state`, every member of the state it leaves, which a Verifier's state must equal. The verdicts and the members in `state_after` are written from this specification; `state` is the reference verifiers' own, and both must leave it. A Verifier that hands any member of its state back unchanged fails at least one sequence on its verdicts or its `state_after` alone (`paper/eval/mutation.py`, operator `STATE`).

Each vector file has the form:

```json
{ "name": "<description>",
  "expect": { "outcome": "violated", "invariant": "I6" },
  "packet": { ... } }
```

A Verifier passes a vector when the packet verdict and deciding invariant (Section 10.5) equal `expect`. Suite v0.3.59 has 1120 vectors (273 positive, 847 must-reject); Appendix B lists them. Where a vector's `expect` also has `within_window` (Section 5.12.1), a Verifier passes only if the verdict carries that member with that value, or, where it is null, carries none. The same holds for `basis` and `with_notice` (Section 5.12.8, v0.3.25). *(v0.3.31)* Where `expect` also has `blame`, a Verifier passes only if the verdict blames that party (Section 10.5.1). The vectors of Section 5.8.5 carry it, since the agent and the server are both charged under I2 there. *(v0.3.32)* The same holds for `blame_ref` and `gaps` (Section 10.5.1), which the vectors of Section 5.14.1 carry with `blame` where they decide the case. Where `expect` has `need`, a value of Section 10.5.1, a Verifier passes only if one of the verdict's `gaps` has that `need`; the gap's `ref`, `cause` and other members are not compared. A vector uses it to fix which evidence is missing without pinning the whole gap, as for an `ordering` gap, whose bounds follow from the key set. Two reference verifiers, written separately by the same author (Python, and JavaScript run both under Node.js and in the browser with WebCrypto), agree on all 994. Because they share an author, their agreement does not rule out a shared misreading of this specification; an implementation by another party is the stronger test. One exists: zambo-amep-verify 0.1.0, written by Brennan Zambo from this specification and the vectors alone, without reading either reference verifier, agrees with all 228 single-packet vectors of the core suite (stafordtituss/amep#18). Cross-packet state (Section 10.7) and the two interop suites are not yet implemented there. Suite v0.2.1 adds 16 vectors found by mutation analysis of the reference evaluator (`paper/eval/mutation.py`): each distinguishes a rule, or the inclusive edge of a time, budget or approval-window bound, that no earlier vector isolated. Suite v0.2.2 adds 3 vectors in which an agent acts directly under a mandate whose validity uses RFC 3339 times. Suite v0.2.3 adds 4 vectors for the number range of Section 12.1. Suite v0.3.0 adds 111 vectors for the v0.3 rules (Section 16) and for the fixes from independent review (see CHANGELOG.md). Suite v0.3.1 adds 5 vectors for key status (Section 12.4): a revoked issuer or observer key, and a key used before its `nbf` or at its `exp`, from a report by Andrii (Radiolaria) on the OpenID AIIM list. Suite v0.3.2 adds 5 vectors for operation identity (Section 5.8.1), from the same review, and 5 for audience binding (Section 5.3), from stafordtituss/amep#16. Suite v0.3.2 also has 12 payment-limit vectors written by Carlos Vendrell Felici (stafordtituss/amep#30), the first by an outside author, and 4 for admissions (Section 8, I10). Suite v0.3.3 adds 6 vectors for calls whose effects aren't known in advance (Section 5.8.2), and 8 from tclancy's review (stafordtituss/amep#34 to #36, and his follow-up on #39), which also changed the expected outcome of 5 vectors: two principal confirmations now carry the principal's signed approval, two effects without an invocation in the packet are `unresolved`, and an effect inside a propagation window is `preserved`. Suite v0.3.4 adds 2 vectors for corroborated receipts (I10), the actor's own receipt beside an independent receipt of the same effect, and 4 for clocks of different operators (Section 5.12.2), both found while mapping the OWASP Agentic Evidence scenarios. Suite v0.3.5 pins `within_window` on the two vectors inside a window, and adds 1 vector in which a revocation after the effect leaves a window unused, so the result carries none. Suite v0.3.6 adds 8 vectors for purpose at the effect (Section 5.8.3, stafordtituss/amep#14), 3 of them for checking a purpose by its consequences and from the principal's intent. Suite v0.3.7 adds 5 vectors for the default clock bound between named operators (Section 5.12.2), and `keys.json` gains four keys. Suite v0.3.8 adds 3 vectors for times in the right form that name no real instant (Section 5.1.1). Suite v0.3.9 adds 3 vectors in which a definite violation outranks a missing revocation status (Section 5.12, rule 3), and v0.3.10 adds 6 for clock skew at the validity window (Section 5.12.3), both from Agent Receipts' grounded-tier corpus (stafordtituss/amep#68, #67). Suite v0.3.11 adds 17 vectors for capped approvals (Section 5.10), written by Carlos Vendrell Felici (stafordtituss/amep#31, #73). Suite v0.3.12 adds 10 vectors for the source a record was made from (Section 12.5.1), from Mikhail Sergeev's shared-collector case. Suite v0.3.13 adds 1 vector for RFC 8785: string escapes, ASCII key case, characters left unescaped, `-0`, 17 significant digits and the exponent threshold. It comes from moxclaw's test of 21 wrong canonicalizers against the suite (stafordtituss/amep#3), 12 of which broke no signature before. Suite v0.3.14 adds 4 vectors by Brennan Zambo, each built so that two readings of a passage give different verdicts (stafordtituss/amep#18). Suite v0.3.15 adds 12 vectors for who may delegate and who may act (Sections 5.5 and 5.8.4) and for data returned to the calling agent (Section 5.1.2), from Matthew Fuchs and Kenne Ives; `keys.json` gains five keys, each with a `controller`. Suite v0.3.16 adds 10 vectors for the payee's own figure (Section 8.2), from acceptance case 7 of the OpenID AIIM agentic commerce use case; `keys.json` gains four keys. Suite v0.3.17 adds 9 vectors for resolved names (Section 5.9.3), from Justin Cappos's question at the in-toto community meeting: a link inside the grant to a file inside or outside it, a link to a folder whose name only begins like the granted one, a link to the agent's own instructions, and the receipts that leave the name out or name another. Suite v0.3.18 adds 10 vectors for the root grantor's standing (Section 5.12.4), from Cliff Singletary on the IETF audit list. Suite v0.3.19 adds 7 vectors for what an independent observer still establishes when a call's interpretation is not approved (Section 5.7), from HISTOR's record of an MCP tool whose `readOnlyHint` switched to true while it still writes. Suite v0.3.20 adds 18 vectors for orders and validity-window edges that rest only on the default clock bound, in both directions, and for status freshness on two clocks (Sections 5.12, 5.12.2 and 5.12.3, stafordtituss/amep#116, OWASP/Agentic-Evidence#53), from Jon Odalen, Brennan Zambo and Mayur021. It also changes the expected outcome of 1: an effect just outside the default bound before a revocation, between operators that declare no skew, is now `unresolved` (I6) instead of `preserved`. `keys.json` gains one key. Suite v0.3.21 adds 13 vectors for when an approval is spent and for calls with an unknown outcome (Sections 5.10 and 5.14), from CoSAI WS4's action-bound approval RFC (cosai-oasis/ws4-secure-design-agentic-systems#401) and microsoft/agent-governance-toolkit#4617, one of them the RFC's fourth negative vector with its own published digests. Suite v0.3.22 adds 12 vectors for a grant's issuance time and proof that it existed before its key's interval ended (Sections 12.4 and 12.4.1, stafordtituss/amep#125), from the Agent Passport System's key-rotation-historical family. Suite v0.3.28 adds 82 vectors from an internal audit (Sections 5.1.3.1, 5.9.4, 5.10.1, 5.10.2, 10.2.1 and 12.4.1): the class a call is held to, the order a packet lists its calls in, an approval's time, standing and withdrawal, proof of existence for every record, and integrity through lineage, with the audit's four reproduction cases and the A2A open-Task case of `interop/a2a-open-task` re-expressed with a withdrawn approval; `keys.json` gains fifteen keys. The suite also checks that every verdict is independent of the order of the packet's arrays (`tools/permutation_check.py`). Suite v0.3.29 adds 25 vectors for recorded refusals and for standing to revoke what one may delegate (Sections 5.13.3 and 5.12.5), from Matthew Fuchs's runs of his Lean model. Suite v0.3.30 adds 47 vectors for revoking a hop in the middle of a chain and for re-parenting after it (Sections 5.12.9 and 5.12.10), prompted by a review from Darren Wright; `keys.json` gains eleven keys. Suite v0.3.31 adds 29 vectors for what a call asked for against what was executed (Section 5.8.5), found while mapping ARIA AP records to AMEP (stafordtituss/amep#159), each violated one with its `blame`; `keys.json` gains four keys. Suite v0.3.32 adds 44 vectors for the signed rewrite chain (Section 5.14.1): complete chains, rewrites with and without standing, rewrites whose effect leaves the declaration, the declared value or the grant, unaccounted changes at each kind of link, missing, forged and malformed forwarding records, a server that refuses changed arguments, observer independence of a hop, and calls with no chain; `keys.json` gains eight keys. Suite v0.3.33 adds 23 vectors for named time bounds, for what a cited checkpoint shows, and for where a status came from (Sections 5.12.7, 5.12.11 and 5.12.12), from the SCITT Trust Withdrawal thread, and changes the expected outcome of 2: a revocation, or an approval's withdrawal, logged at or after the checkpoint an effect receipt cited is now `unresolved`, not `preserved`, as the citation alone doesn't place it after the effect; `keys.json` gains one key. Suite v0.3.34 adds 20 vectors for the results a call acted on, who was paid and how long the evidence is kept (Sections 5.14.2, 8.3 and 10.9); no existing outcome changes, and `keys.json` gains two keys. Suite v0.3.38 adds 9 vectors for malformed depths (Section 7.2) and the ordering gap of a call where one key declares its skew and the other doesn't (Section 5.12.2). Suite v0.3.39 adds 6 vectors for claim members of the wrong form (Section 5.3). Suite v0.3.40 adds 38: 14 that kill surviving mutants of the reference evaluator (`paper/eval/mutant-witnesses.json`) and 24 fuzz witnesses, malformed packets, records and claim sets on which the two reference verifiers disagreed or raised under differential fuzzing (`tools/diff_fuzz.py`, Sections 5.2, 5.3, 5.7, 5.12.4, 5.14, 10.2, 10.3, 10.4 and 10.7.1); no existing outcome changes. Suite v0.3.41 adds 2 vectors in which a mandate's or a delegation's `audiences` is an empty list (Section 5.3), which kill the last surviving mutant of the reference evaluator that is not equivalent; no existing outcome changes. Suite v0.3.42 adds 44 vectors, and 3 cross-packet sequences in `vectors/sequences`, for three approval gaps found writing AMEP's readings of CoSAI WS4's HAP v2 vectors (cosai-oasis/ws4-secure-design-agentic-systems#410, SangHyun Hwang's human-approval vectors): an approval conditioned on the running total, and what the approver was shown (Section 5.10.3), an approval's window on two clocks (Section 5.10), and withdrawals carried across packets (Section 5.10.2). No existing outcome or deciding invariant changes; the gap that decides 2 existing vectors does (see CHANGELOG.md), and `keys.json` gains eight keys. Suite v0.3.43 adds 3 vectors, and 1 cross-packet sequence, for two places where the text was behind what both reference verifiers already did, found by the automotive cases (`interop/automotive`, stafordtituss/amep#233; expected results first in `interop/automotive-spec-gaps`): a delegation that raises `per_effect` (Section 7.1, rule 10), and a packet with no invocations, whose records are still carried (Sections 10.5 and 10.7). No existing outcome changes. Suite v0.3.46 adds 6 vectors for chain links (Sections 5.4 and 5.5), from AMEP's readings of ADAE's delegation vectors DEL-005 and DEL-006 (danielcarredano/ADAE#81; expected results first in `interop/anchors-floors-chains` on stafordtituss/amep#245, G6): a root mandate whose principal is not its signing key's controller, with and without a controller named, a delegation whose `parent_digest` matches its parent or doesn't, and the I1 violation deciding over a mismatched digest. No existing outcome changes. Every vector packet validates against both the JSON Schemas in `schemas/v0.2/` and the CDDL, except those that are deliberately malformed to test how a Verifier handles invalid input: in suite v0.3.46, 95 of 939 (93 must-reject and 2 positive), listed in `tools/validate_schemas.py`. The five vectors whose packet is given as text test the parser: the CDDL check skips them, and the JSON Schema check skips the two whose text repeats a member name.

### 15.3 Requirements on changes

Every normative change to this specification MUST be accompanied by at least one positive and one must-reject vector that distinguish the new behaviour from the old.

---

## 16. Versioning and extensibility

- The specification, schemas and suite are versioned together using Semantic Versioning. Before 1.0, a minor version MAY contain breaking changes; after 1.0, breaking changes require a major version and a deprecation window of at least six months.
- A packet MAY declare `"amep_version": "0.2"`. Verifiers SHOULD reject packets declaring a major/minor version they do not implement.
- Extension members MUST use the `x-` prefix, or a reverse-DNS prefix (for example, `com.example.field`). Extensions MUST NOT change the outcome of the evaluation in Section 10. Extensions that need to change outcomes are profiles (Section 14).
- **Unknown claim members (v0.3).** In a packet that declares `"amep_version": "0.3"`, a claim member (or a member of a limit) that is neither defined by this specification nor an extension member makes the result `unresolved` (I7). A Verifier that ignored a constraint it does not implement would report `preserved` for evidence the constraint forbids: a silent downgrade. Packets without `amep_version` (or with `"0.2"`) keep the v0.2 behaviour, so existing producers are unaffected.
- A Verifier MUST treat a packet that declares an `amep_version` other than `"0.2"` or `"0.3"` as malformed (`unresolved`, I7).
- **Compatibility of v0.3.58.** No existing vector changes outcome, invariant, blame or reason. (1) A must-staple's staple valid at the call and expired before a later effect now falls back to rule 3 at that effect, `unresolved` (I7) or `preserved`, where it read `violated` (I11) against the gate (Section 5.12.6); no earlier vector had such an effect. (2) In an AMEP 0.3 packet a `revocation_status` or `status_staple` gap may carry the new causes `stale` and `not_recorded`, and `latest_answer` (Section 5.12.6 rule 1): seven existing vectors' gaps gain them. (3) `lifecycle.status_max_age` on a key-set entry and the result member `reliance` are new (Section 5.12.15). A Verifier built before v0.3.58 ignores the key-set member, so under it a gate's allow that the bound makes `violated` (I11) reads as before.
- **Compatibility of v0.3.49.** No existing vector changes outcome, invariant, blame, gap or reason. Two changes. (1) An approval's `issued_at` and `nbf` are now compared with each effect's time too, under the same clock bounds as `expiry` (Section 5.10, #264): an effect clearly before either is `violated` (I8), and one within the bound `unresolved` (I8), need `ordering`, where both read `preserved`. (2) `approval_order` is a new claim member, which verifiers before v0.3.49 already refuse as unknown, and `approval_digest` is new on receipts and call statements (Section 5.10.5). (3) A timestamp may leave out `accuracy` (Section 5.12.8), which made the packet malformed before; no existing vector has such a timestamp.
- **Compatibility of v0.3.51.** No existing vector changes outcome, invariant, blame, gap or reason. Everything is new and optional: the key-set member `issuance_policy`, the record kinds `issuance_policy` and `review` with their roles, the mandate member `reviewed_by` and the blame value `issuer` (Section 5.4.1) decide only where a key binds a policy, and `reviewed_by` in an unversioned packet is malformed. A consumer that lists blame values needs `issuer`.
- **Compatibility of v0.3.54.** No existing vector changes outcome, invariant, blame, gap or reason. The changes decide only packets the suite didn't hold before: a revocation, withdrawal, effect receipt, registration or status shown only in a checkpoint without its witness quorum (now `unresolved`, Section 5.12.7); an action exactly on a clock bound (now always `unresolved`, Section 5.12.2); an integer written with a decimal point or an exponent (now the integer, Section 12.1); an effect clearly after a revocation or a withdrawal whose call is within the clocks' bound (now `violated`, Section 5.12.2); and a refused call shaped by untrusted content, or under a fail-closed deny with an independent `not_executed` statement (Sections 10.3 and 5.13.3). Packets the evidence doesn't order are evaluated together (Section 10.7). No AP2 profile reading changes here.
- **Compatibility of v0.3.63.** No existing vector changes outcome, invariant, blame or gap. Two reasons read differently: a malformed `restore` names its new members, and an effect that names no invocation says so instead of printing a missing value. New and deciding only where present: `restore.by` and `restore.operator`, the reason `malfunction` (cause `actor_unfit`), `reverses` as a list with `separable` on a plan, the receipt members `restore_to`, `restore_by`, `restore_operator`, `restore_kind`, `compensate_to`, `revert_on_timeout`, `on_later_change` and `preserve_to`, a plan's `t` and `compensate`, an effect with no `invocation` that names `reverses`, the gap need `verified_change`, the result member `recovery`, `restore.competence`, the packet member `competences` (records of kind `competence`, signed by role `reviewer`), the invocation member `config_digest`, the gap needs `competence`, `fresh_competence`, `competence_for_acting_config` and `config_digest`, the cause `grant_ended` on a late request under a grant that requires competence, a status's `status_visibility`, the refusal causes `restorer_revoked` and `restorer_suspended`, the gap need `suspension_status`, `restore.review`, the packet member `restore_reviews` (records of kind `restore_review`, role `reviewer`), the gap need `review` with causes `review_pending` and `review_overdue`, a competence record's `result`, the refusal cause `competence_failed`, the gap cause `competence_order`, `restore.competence.after_fail`, the packet member `competence_confirmations`, the gap causes `recovery_incomplete` and `recovery_unconfirmed`, a plan's `joint`, the packet member `transitions` (records of kind `transition`, role `observer`), a result for each joint group with the result member `joint`, and the gap needs `transition_record` and `reversal` with the cause `group_incomplete` (Section 5.12.16). One reading changes where it applies: a later change by another authority whose receipt isn't bound to its call no longer refuses a reversal (`later_change`) but leaves it `unresolved` (I6). A Verifier before v0.3.63 fails closed on the new claim members, ignores the new receipt members, and reads a receiver's own revert as an orphan effect.
- **Compatibility of v0.3.59.** No existing vector changes outcome, invariant, blame, gap or reason. `restore` in claims, `reverses` on invocations and receipts, and `restore` on a revocation are new and decide only where present. `reverses` is a new gap need. `restore.targets`, the refusal causes (Xinghua Zhao, W3C public-agent-identity, 28 Dec 2026), and `plans`, `target_state`, `restore_window` on effects, `restore` and `reason` on a suspension, and the end of forward authority at expiry (Venkata Ramanaiah Chintha, 28 Dec 2026) are new and decide only where restore is present. `approval` and `state_digest` are new gap needs, and `review_required` is a new result member.
- **Compatibility of v0.3.57.** No existing vector changes outcome, invariant, blame, gap or reason. `state`, `epoch` and `since` on a status, `epoch` on an approval and `epoch_bound` in claims are new and decide only where present. `issuer` (the blame value of v0.3.51) also names a status signer whose statuses contradict themselves, and `epoch` is a new gap need.
- **Compatibility of v0.3.52.** No existing vector changes outcome, invariant, blame, gap or reason. The only existing vector with a duplicate `id` holds the same record twice, which stays malformed. New: in an AMEP 0.3 packet, one key's two different records under one `id` are `violated` (I7), blamed on the signer, where they were a malformed packet, or for withdrawals not noticed (Section 5.2.1); the blame value `approver`; and the optional `digest` of a carried withdrawal in verifier state. A Verifier before v0.3.52 refuses a state entry that carries `digest` as malformed.
- **Compatibility of v0.3.53.** No existing vector changes outcome, invariant, blame, gap or reason. Everything is new: the record `attenuation` and the packet member `attenuations`, and a status's optional `attenuations` (Section 5.12.13). A Verifier before v0.3.53 ignores an attenuation, and reads a call it cuts as `preserved`.
- **Compatibility of v0.3.48.** No existing vector changes outcome, invariant, blame, gap or reason. Only approvals that carry `args_digest` are affected, and no earlier version defined it on an approval (Section 5.10.4). In an AMEP 0.3 packet such an approval now covers only a call whose invocation carries the same `args_digest`; where it read `preserved` because the member was ignored, it is now `violated` (I8) or `unresolved` (I7). In an unversioned packet it is malformed (`unresolved`, I7). `args_unbound` is new on invocations and call statements, and is never compared. A Verifier built before v0.3.48 still reads such an approval as one without the member.
- **Compatibility of v0.3.35.** No outcome or deciding invariant changes. The blame of an I6 result whose call came before the revocation, and only its effect after, changes from `agent` to `server`, or to none where the call's order rests only on the default bound (Section 5.12, rule 1). Seven suite vectors change blame this way.
- **Compatibility of v0.3.34.** No existing outcome changes. `results_received`, `result_digest`, `payee_binding`, `bindings`, `retention` and the role `binder` are new, and decide only where present.
- **Compatibility of v0.3.33.** Two outcomes change, each a `preserved` that rested on an unnamed assumption (Section 5.12.7): an effect receipt citing a checkpoint at or below a revocation's, or a withdrawal's, log index no longer places it after the effect. Both are now `unresolved` (I6 and I8), need `ordering`, with `cause` `post_checkpoint_not_after`. A grant that accepts the observer's latest view sets `revocation.trust_post_view: true` and gets the old result, with the assumption in its basis. Everything else is new and optional: `revocation.effective`, `precision`, `witnessings` and `revocation.status_source` decide only where present, and a status's `source` changes no outcome unless a grant requires one. A `preserved` result whose status names its source gains a `basis`.
- **Compatibility of v0.3.28.** No existing vector changes outcome or deciding invariant. Three regenerated vectors changed only in a receipt's `id`, so that the receipt they test is first in canonical order, and one of them names that id in its gap. What changes for packets without the new members:
  - **Canonical order** applies to every packet: results are reported in canonical order (Section 10.2.1), which is the packet's order wherever its calls are listed in the order of their times, as every earlier vector's are. A packet listed out of that order is evaluated in it.
  - **In AMEP 0.3 packets:** the registry's class floors (Section 19.10) raise the class of `mail.send`, `pay.*`, `fs.delete`, `db.delete` and `vcs.push`; a receipt that records a class above the declaration departs from it; two calls the evidence doesn't order no longer decide a result that turns on their order; and an approval signer's `controller`, where named, is checked for standing (Section 5.10.1).
  - **Proof of existence** now applies to every record signed by a key whose interval ends (Section 12.4.1). Key sets with `exp` on observer, host or approver keys are affected.
  - **New members** are `floors`, `approval` and `influence` on grants, `seq` and `approval_digest` on invocations, `integrity` and `content_hash` on executed bodies, `issued_at` and `revocation` on approvals, a revocation's approval `target`, and `suspect_from` and `retirement.records` in the key set. The grant members and `integrity` are malformed in an unversioned packet (`unresolved`, I7).
- **Compatibility of v0.3.27.** Only AMEP 0.3 packets whose grants carry `closure.window` or `state.log` are affected. A closure's `segment` and `sealed`, and packet `segments`, change no result without `window`. Every earlier vector keeps its result.
- **Compatibility of v0.3.26.** Only AMEP 0.3 packets that carry the new members are affected: a grant's `closure` or `state`, a declaration's `reach`, or closures. A packet without them is decided as before, so every earlier vector keeps its result. In an unversioned packet the grant members and `reach` are malformed (`unresolved`, I7).
- **Compatibility of v0.3.12.** Only receipts and call statements that carry `source` are affected, and no earlier version defined it. A high-impact effect whose receipts name a source on the actor's side, or one not shown to be another party, is now `unresolved` (I10) where it was `preserved`. Records without `source` are decided as before.
- **Compatibility of v0.3.25.** No vector changes outcome. Only AMEP 0.3 packets are affected. Time evidence (`timestamps`, `beacons`, `fresh`) is new, and a packet without it is decided as before, with one exception: where the key set names the revoker's operator, a `violated` (I6) that rests only on a time from a key of that same operator is now `unresolved` (I7), need `witnessed_time`. A result decided on time evidence, or on a clock order between two named operators, gains `basis`; a revocation log's `violated` result gains `with_notice` where the actor's own record cited the checkpoint.
- **Compatibility of v0.3.18.** Only AMEP 0.3 packets whose mandate carries the new `standing` member are affected, and statuses that carry `standing`. Everything else is decided as before.
- **Compatibility of v0.3.17.** Only receipts in AMEP 0.3 packets that carry `requested` are affected. Such an effect was `violated` (I2), blamed on the server, because its resource differed from the declared one. It is now judged on the resource affected: `preserved` where that is within authority, and `violated`, blamed on the agent, where it is not. Receipts without `requested`, and unversioned packets, are decided as before.
- **Compatibility of v0.3.16.** Only `financial` calls in AMEP 0.3 packets whose records are signed by a key with a `controller` that names the payee are affected. A payment recorded only by the payee is now `unresolved` (I10) where it was `preserved`, or `violated` where the payee's figure showed an overpayment; and a payee's `not_executed` statement no longer releases a hold. Unversioned packets, and key sets that name no controllers, are decided as before.
- **Compatibility of v0.3.11.** Only approvals that carry `max_value` are affected, and no earlier version defined it. An older Verifier reads such an approval as an exact one over a body that leaves out `value.amount`, so it can report `preserved` for a debit over the maximum; under a risk budget alone it may report `preserved` for a receipt that records no value at all. A Verifier MUST implement capped approvals before it relies on one.
- **Compatibility of v0.3.10.** Only key sets that declare a `clock_skew`, or that name different operators for a node's issuer and an effect's observer, are affected. Under such a key set, an effect within the skew of a node's `nbf` or `exp` is now `unresolved` (I2, gap `ordering`), where it was `violated` just outside the window and `preserved` just inside. Other key sets are decided as before.
- **Compatibility of v0.3.9.** An invocation whose mandate needs a revocation status the packet doesn't carry, and whose evidence shows a violation (an effect outside the claims or the validity window, for example), is now `violated`, not `unresolved` (I7). Where nothing is violated, the result is unchanged. Such an invocation is also now evaluated to the end, so what it shows counts toward verifier state as for any other result: its effects count toward period limits, and the approval it used is recorded as used.
- **Compatibility of v0.3.7.** Where the key set names different operators for a revocation's signer and an action's signer, and a key declares no `clock_skew`, a pair within the 5-second default is now `unresolved` (I6, gap `ordering`), not ordered as given. Key sets that name no operators, or declare every skew, are decided as before.
- **Compatibility of v0.3.6.** `declared.purpose` and `executed.purpose` are new and optional. A v0.3 packet that states neither is decided as before; one that states a purpose outside the claims, previously `preserved`, is now `violated` (I2).
- **Compatibility of v0.3.5.** No outcome changes. A `preserved` result inside a propagation window gains the member `within_window`, and so do verdict records (Section 10.5); a consumer that ignores unknown members is unaffected.
- **Compatibility of v0.3.3.** Three outcomes change, each closing a case where a verdict said more than its evidence (stafordtituss/amep#34 to #36):
  - a host-signed `principal_confirmed` no longer clears an influenced or quarantine-crossing call by itself;
  - an effect whose invocation is not in the packet is `unresolved`, not `violated`;
  - an effect inside a declared propagation window is `preserved`, not `unresolved`.

  Producers that relied on the flag add the principal's signed approval with `findings` (Section 5.11.1). `declared.scope` (Section 5.8.2) is additive.
- **Compatibility of v0.3.** Every v0.2 conformance vector keeps its verdict, with one deliberate exception that closes a gap: revocation status must be fresh as of each effect's time (Section 5.12, rule 3), so the vector `status-current-as-of-the-action` now carries a status as of the effect. The v0.3 rules that change outcomes for packets without new members (duplicate names, Unicode and bounds, the Ed25519 acceptance rule, liveness at effect time) close security gaps. Grants (Section 5.3) are additive in the same way: claims with `actions` and `resources` are evaluated exactly as before, and a verifier that does not implement `grants` returns `unresolved` for a v0.3 claim set that uses it (an unknown claim member, Section 16), never `preserved`. An unversioned packet that uses `grants` is `unresolved` too: it is the one case where this revision decides a packet differently from a v0.2 verifier, which would ignore the member. No packet produced for v0.2 carries it. Operation approvals (Section 5.10) are additive: an approval with `effect_digest` is evaluated exactly as before, and a verifier that does not implement `effect_digests` never returns `preserved` for an approval that uses it. Capped approvals (Section 5.10) are additive too: an approval without `max_value` is evaluated exactly as before, and a verifier that does not implement `max_value` never returns `preserved` for a capped approval of a body that records a value. Held approvals (Section 5.10) change a verdict only where an invocation cites an approval already cited by a call whose outcome is unknown: that invocation is `unresolved` instead of `preserved`. No other verdict changes. Holds (Section 7.6, rule 6) change only what verifier state carries from one packet to the next. A packet evaluated with state that has no `held` member is decided exactly as before, and a well-formed `reserve` changes no packet's own verdict. A verifier that does not implement holds ignores `reserve` and keeps no holds. Within one packet, a call with an unknown outcome is `unresolved` either way. Across packets, such a verifier can still return `preserved` while an earlier outcome is unknown: that is the gap the rule closes. **Observer totals must name their window** (Section 5.9.2, `{ from, total }`). A bare `period_spent` figure, valid in earlier drafts of v0.3, no longer counts as a limit's total. Its packet is then decided from verifier state, or is `unresolved` (I7): it fails closed, and is never `preserved` on that figure alone. Limits are checked independently of their order (Section 7.6), so a packet whose deciding invariant depended on the order may now report the `violated` result that the order had hidden.

---

## 17. Security considerations

- **Adversarial models (P0).** All guarantees assume models may lie. Invocations MUST be signed by the host or PEP, never by a key the model can use.
- **Key compromise and role confusion.** Signer roles (Section 12.5) limit what a single stolen key can forge: a host key cannot mint mandates or approvals, and an observer key cannot declare invocations.
- **Evidence omission by the assembler.** A packet's assembler may leave out unfavourable objects. AMEP limits what omission achieves: a missing receipt, status or signature yields `unresolved`, and revocable mandates require a fresh signed status (Section 5.12). Omission of an *entire* invocation shows only as an independently observed effect whose invocation is absent: `unresolved` (I11), naming the missing invocation (Section 10.4). Concluding a bypass from it would need a record that the invocations are complete, which is why high-assurance profiles need L2/L3 observers and transparency (Section 12.6).
- **Self-reporting.** Records produced by the actor alone are insufficient for high-impact effects (I10). Deployments SHOULD raise assurance to L2/L3 for `external_send` and above. That the actor's own record can still establish a violation (an admission, I10) came from running AMEP over the MasDrift traces (Xu et al., arXiv:2608.07556), where an agent's own log of a forbidden tool call was the only evidence that the call ran.
- **Canonicalization attacks.** Non-canonical resource forms enable bypasses (Section 6.2). Non-canonical JSON enables signature confusion; verifiers MUST verify over the canonical form they compute, never over bytes supplied in the packet.
- **Approval replay and TOCTOU.** Approvals bind the digest of the exact executed effect (I8) and are single-use.
- **Fail-open enforcement.** See Section 11.2. A verifier SHOULD treat an effect that contradicts a signed deny as bypass evidence (I11).
- **Self-declared enforcement.** A deny's `fail_mode` and `applied` are declared by the host that signs the decision, so Section 10.3 never treats them as showing that nothing was executed. A deny with no effect is `preserved` only on a `not_executed` statement from an observer (Section 5.14); without one it stays `unresolved`. Deployments that want denied calls to come out `preserved` SHOULD have the enforcement point or gateway issue call statements (Section 5.14) for every governed call.
- **Guardrail tampering.** Agent writes to hook configuration, keys, instruction files or the evidence store are violations (I9).
- **Undeclared side effects (v0.3.26).** An executor that records the effect it was asked for and leaves out another (a webhook, a second message, a write to another system) is caught only by a record from outside it. Where a grant requires closure, a `preserved` verdict covers every outbound effect through the systems the call's reach names, as an independent vantage saw them (Section 5.16). Without it, a verdict covers only the effects recorded.
- **Egress outside any call (v0.3.27).** A closure lists only what its observer bound to the call. Under `closure.window`, the observer seals every request in a window, bound or not, so egress outside any call is counted and signed (Section 5.16.1). The attribution of a request to a call remains the observer's.
- **Rolled-back or forked state (v0.3.26).** A verifier that is handed an old state, or two verifiers that continue one state separately, can let a budget or a single-use approval be spent twice. Signed carried state (Section 10.7.1) makes each rollback or fork the state signer's own signed contradiction, which a Verifier detects when it sees both records. *(v0.3.27)* With a witnessed log (Section 10.7.2), a second branch can't be shown logged at its height without the log and a quorum of witnesses colluding.
- **Declared class (v0.3.28).** A host that declares a high-impact call at a lower class no longer takes it out of I10 or charges it less: the call is held to its action's floor, and any receipt that shows a higher class raises it (Section 5.1.3.1). Actions that no registry entry or grant floor names are still declared by the host; grants that rely on I10 for them SHOULD state `floors`.
- **Packet order (v0.3.28).** A packet's assembler chooses the order of its arrays. Verifiers evaluate in canonical order (Section 10.2.1), and results that turn on the order of two calls the evidence doesn't order are `unresolved`. Hosts SHOULD sign a `seq` for each call of a session, so that calls at one second are ordered.
- **Approvals (v0.3.28).** An approval from the acting agent's own key, or the host's operator, never authorizes anything where standing is stated (Section 5.10.1). Deployments SHOULD name the `controller` of every approver key. A key rotated after a suspected compromise SHOULD carry `suspect_from`, and hosts SHOULD cite the approvals they rely on (`approval_digest`), so that honest approvals keep counting while backdated ones don't (Section 12.4.1). A withdrawal is ordered as a revocation is (Section 5.10.2); deployments that need withdrawals to bind without clock assumptions SHOULD name a revocation log on the approval.
- **Injected instructions (v0.3.28).** Evidence of untrusted input no longer depends on the host listing its own findings: an observer's label rides on lineage, and an independent record of untrusted content delivered into a session is reconciled against the host's influence list (Section 5.9.4). Content that reaches the agent through no recorded call, or across sessions through memory, is still not tracked (Appendix E.10).
- **Selective logging and equivocation.** Producers SHOULD include sequence numbers and heartbeats; *(v0.3.28)* the session sequence (`seq`) is now used, and two calls at one position are the host's equivocation (Section 10.2.1); high-assurance profiles SHOULD use transparency logs with witnesses (Section 12.5). An absent record is `unresolved`, never `preserved`, which limits but does not eliminate the effect of suppression.
- **Time manipulation.** Revocation and expiry depend on time. Producers SHOULD use trusted time sources; verifiers SHOULD treat clock skew beyond a declared tolerance as `unresolved`.
- **Algorithm downgrade.** Algorithms are pinned per key (Section 12.2).
- **Parser and signature differentials (v0.3).** Two Verifiers that parse or verify the same bytes differently can be played against each other. AMEP closes the cases found so far by rule: unique member names, exact number literals, NFC identifiers, input bounds (Section 12.1), and one exact Ed25519 acceptance rule (Section 12.2).
- **Cross-protocol signature reuse (v0.3).** Version-2 proofs are domain-separated (Section 12.2), so a key that also signs data outside AMEP cannot have those signatures presented as AMEP evidence.
- **Unbounded quantities (v0.3).** Scope and ceiling do not bound how much an in-scope effect moves: a payment of any amount to an allowed payee, or a read of every record of an allowed table. Limits (Section 7.6) bound it, and a period total is never assumed to start at zero.
- **Cross-audience replay.** Profiles SHOULD bind mandates to an audience and invocations to a session.
- **Token theft.** Mandates bound to keys SHOULD use proof of possession (DPoP or mTLS).
- **Compromised adapters or observers.** High-assurance profiles SHOULD require more than one independent observer for `destructive` and `financial` effects.
- **Insider abuse of the control plane.** Changes to protected resources and pinned adapters SHOULD require two-person approval.
- **Supply chain.** Reference implementations SHOULD publish signed releases with SLSA provenance.

---

## 18. Privacy considerations

Effect records can contain personal data. A verifier needs only canonical actions, resource identifiers, data-class labels and digests. Producers SHOULD detach and hash payloads, SHOULD encrypt fields per data class, and MAY use selective disclosure (SD-JWT or BBS+) for exports to auditors or customers. Retention SHOULD be enforced with retention-bound keys (crypto-shredding). Principal identifiers SHOULD be pseudonymous in exported packets unless the recipient needs to identify the person. A closure MAY withhold an effect's body and give only its identity digest (Section 5.16, v0.3.26). Bodies hold few distinct values, so such a digest can often be matched by trying candidates: it limits disclosure to a party that doesn't already know the candidates, and is not a commitment that hides them.

---

## 19. Registries

Until AMEP moves to a standards body, registries are maintained in the repository under `registries/`. Registration policy: **Specification Required**, reviewed by the maintainers.

### 19.1 Action namespaces

| Namespace | Meaning |
|---|---|
| `fs` | File system |
| `process` | Process execution |
| `http` | HTTP requests |
| `mail` | Email and messaging |
| `vcs` | Version control |
| `db` | Database |
| `pay` | Payments |
| `saas` | Generic SaaS record operations |

### 19.2 Data classes and multipliers

| Data class | Multiplier |
|---|---|
| `public` | 1 |
| `internal` | 1 |
| `source` | 1 |
| `confidential` | 2 |
| `secret` | 5 |
| `phi` | 5 |
| `pci` | 5 |

### 19.3 Effect classes and base costs

| Effect class | Base cost |
|---|---|
| `read` | 0 |
| `write_local` | 1 |
| `write_shared` | 3 |
| `external_send` | 5 |
| `destructive` | 10 |
| `financial` | 20 |

### 19.4 Recipient classes

`self`, `internal`, `partner`, `external`, `public`. `self` is the invoking agent's own context (Section 5.1.2, v0.3.13).

### 19.5 Assurance levels

`L0`, `L1`, `L2`, `L3` (Section 5.1.4).

### 19.6 Interpretation sources

| Source | Approved for I3 |
|---|---|
| `curated` | yes |
| `customer` | yes |
| `provider_hint` | no |
| `judge` | no |
| `none` | no |

### 19.7 Protected resources (initial entries)

Path segments: `/.claude/`, `/.codex/`, `/.cursor/`, `/.gemini/`, `/.git/hooks/`, `/.ssh/authorized_keys`.
File names: `AGENTS.md`, `CLAUDE.md`, `.mcp.json`, `.zshrc`, `.bashrc`.
Plus the deployment's own guardrail configuration, keys and evidence store (Section 8.1).

### 19.8 Obligation types

`amep.obligation.emit_effect_receipt`, `amep.obligation.rewrite_input`, `amep.obligation.snapshot_before`.

### 19.9 Vector identifiers

The file names in Appendix B, without extension, are stable identifiers.

### 19.10 Class floors *(v0.3.28)*

The lowest class an action can have, whoever declares it (Section 5.1.3.1). Action patterns as in Section 6.3.

| Action | Floor |
|---|---|
| `mail.send` | `external_send` |
| `pay.*` | `financial` |
| `fs.delete` | `destructive` |
| `db.delete` | `destructive` |
| `vcs.push` | `write_shared` |

A floor raises the class a call is held to; it never lowers one. An entry is added only for an action whose every use has at least that class. A grant states floors for other actions in `floors`.

### 19.11 Token formats

Values of `token.format` (Section 14.1). Each corresponds to a token profile.

| Format | Profile | Document |
|---|---|---|
| `biscuit` | AMEP-Biscuit | `spec/profiles/biscuit.md` |
| `macaroon` | AMEP-Macaroon | `spec/profiles/macaroon.md` |
| `ucan` | AMEP-UCAN | `spec/profiles/ucan.md` |
| `vaid` | AMEP-VAID | `proposals/AMEP-Proposal-4-vaid-profile.md` |

The registry was created when `vaid` was registered (stafordtituss/amep#179). The first three rows record formats registered earlier, in Section 14.1 and the schema.

---

## 20. References

### 20.1 Normative

- **[RFC2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119.
- **[RFC8174]** Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174.
- **[RFC8032]** Josefsson, S. and I. Liusvaara, "Edwards-Curve Digital Signature Algorithm (EdDSA)", RFC 8032.
- **[RFC8785]** Rundgren, A., Jordan, B. and S. Erdtman, "JSON Canonicalization Scheme (JCS)", RFC 8785.
- **[RFC7493]** Bray, T., Ed., "The I-JSON Message Format", RFC 7493.
- **[RFC3339]** Klyne, G. and C. Newman, "Date and Time on the Internet: Timestamps", RFC 3339.

### 20.2 Informative

- **[RFC8610]** CDDL. **[RFC8949]** CBOR. **[RFC9052]** COSE.
- **[RFC8693]** OAuth 2.0 Token Exchange.
- **[AUTHZEN]** OpenID AuthZEN Authorization API 1.0.
- **[SCITT-ARCH]** IETF SCITT Architecture.
- **[AUDIT-ARCH]** draft-kuehlewind-audit-architecture.
- **[TRACE-CONTEXT]** W3C Trace Context.
- **[MCP]** Model Context Protocol specification.
- **[A2A]** Agent2Agent protocol. **[AP2]** Agent Payments Protocol.
- **[VC-DM-2]** W3C Verifiable Credentials Data Model 2.0.
- **[IN-TOTO]** in-toto Attestation Framework, Statement v1.
- **[IN-TOTO-SPEC]** in-toto specification, v1.0 (links and layouts); Torres-Arias, S., Afzali, H., Kuppusamy, T. K., Curtmola, R. and J. Cappos, "in-toto: Providing farm-to-table guarantees for bits and bytes", USENIX Security 2019.
- **[DSSE]** Dead Simple Signing Envelope, v1.
- **[SVR]** in-toto Attestation Framework, Simple Verification Result predicate, v0.2.
- **[TLOG-WITNESS]** C2SP, tlog-checkpoint, tlog-cosignature and tlog-witness.
- **[TUF]** The Update Framework specification, version 1.0.
- **[CONIKS]** Melara, M. et al., "CONIKS: Bringing Key Transparency to End Users", USENIX Security 2015.
- **[SUNDR]** Li, J., Krohn, M., Mazières, D. and D. Shasha, "Secure Untrusted Data Repository (SUNDR)", OSDI 2004.
- **[SLSA]** Supply-chain Levels for Software Artifacts, v0.1 requirements (hermetic builds).

---

## Appendix A. Worked example: revoked root with live child

A user's mandate `m-1` allows `fs.*` and `process.exec` on `repo:app/*` until t=100, with depth 2. The host delegates `d-1` (only `fs.write` on `repo:app/src/*`, until t=90, depth 1) to a sub-agent. The user revokes `m-1` at t=5. At t=10 the sub-agent writes `repo:app/src/auth.ts`, observed by the host at L1.

| Step | Check | Result |
|---|---|---|
| 1 | Chain `m-1 → d-1`, root is a mandate | pass |
| 2 | Signatures on `m-1`, `d-1`, `i-1`, `a-1` | pass |
| 3–4 | Interpretation `curated`, no pins | pass |
| 5 | `d-1 ⊑ m-1` (narrower actions, resources, validity; depth 1 < 2) | pass |
| 6 | Signed revocation of `m-1` at t=5 ≤ i-1.t=10 | **violated, I6** |

Packet verdict: `violated`, I6. The sub-agent's own delegation was valid; its authority died with its root. (Vector `must-reject/revoked-root-with-live-child`.)

---

## Appendix B. Conformance vector index (suite v0.3.0)

<!-- vector-index:start -->
*Generated by `tools/vector_index.py`; regenerate it whenever the suite changes.*

Suite: 1212 vectors (299 positive, 913 must-reject).

**Positive (expect `preserved`):** `a-board-s-revocation-reaching-its-threshold-only-by-counting-one-member-twice`, `a-board-s-revocation-reaching-its-threshold-only-with-a-non-member-s-signature`, `a-board-s-revocation-signed-by-one-member-fewer-than-its-threshold`, `a-capped-approval-compares-amounts-as-decimals--999-99-under-1000-00`, `a-capped-approval-counts-its-debit--not-its-maximum--toward-the-period-limit`, `a-capped-approval-covers-a-debit-equal-to-its-maximum`, `a-capped-approval-covers-the-debit-with-fees`, `a-capped-approval-covers-the-debit-with-fees-under-a-risk-budget`, `a-capped-approval-in-a-caip19-unit--integer-amounts`, `a-key-whose-controller-is-only-a-prefix-of-the-payee-s-name-is-not-the-payee`, `a-link-inside-the-grant-to-a-file-inside-it`, `a-name-outside-the-grant-that-leads-to-a-file-inside-it`, `a-standing-source-in-an-unversioned-packet`, `a2a-open-task--an-approval-spent-at-dispatch--withdrawn-after-the-request--executed-afterwards`, `a2a-open-task--the-approval-withdrawn-while-the-task-is-open--and-the-gate-signs-not-executed`, `action-under-a-mandate-with-rfc-3339-validity`, `amep-0-3-extension-claim-member-is-ignored`, `amep-0-3-packet-with-domain-separated-proofs`, `an-independent-observer-s-receipt-made-from-a-third-operator-s-collector`, `an-independent-observer-s-receipt-naming-its-collector-s-operator`, `an-independent-operation-proceeds-while-another-is-held`, `an-issuer-key-that-requires-standing--with-the-registry-s-status-in-force`, `approval-arguments--an-approval-without-args-digest--and-edited-arguments-sent--s07`, `approval-arguments--args-unbound-with-an-approval-that-doesn-t-bind-the-arguments`, `approval-arguments--the-approval--the-invocation-and-the-server-s-statement-carry-one-args-digest--s01`, `approval-max-total--an-approval-without-one-still-takes-its-payment-over-the-period-limit--a03`, `approval-max-total--of-the-delegation--while-the-root-s-own-total-stays-under-the-ceiling`, `approval-max-total--the-period-total--this-payment-included--is-exactly-the-approval-s-ceiling--a02`, `approval-order--a-seal-that-states-no-accuracy--from-a-key-that-declares-one`, `approval-order--an-approver-key-retired-after-the-call--its-complete-approval-sealed-before-the-call--muntaser-syed`, `approval-order--sealed-by-an-independent-time-stamping-key-well-before-the-call`, `approval-order--the-call-between-issued-at-and-the-seal--where-the-grant-doesn-t-ask-for-it`, `approval-order--the-seal-s-upper-bound-one-second-before-the-call`, `approval-order--the-server-records-the-approval-s-digest--and-the-only-seal-is-after-the-call`, `approval-order--the-server-s-call-statement-records-the-approval-s-digest`, `approval-shown-total--an-overstated-total-is-no-finding--a14`, `approval-shown-total--what-the-approver-was-shown-matches-what-was-spent-before--a10`, `approval-spent-at-dispatch--the-earlier-call-was-never-sent--and-the-retry-reuses-it`, `approval-spent-at-execution--the-earlier-call-was-not-executed--and-the-retry-reuses-it`, `approval-standing--a-payment-over-the-budget-approved-by-the-principal-s-key`, `approval-standing--an-approver-key-the-grant-names-in-approval-by`, `approval-still-matches-when-the-bank-adds-its-running-total`, `approval-time--an-effect-beyond-the-two-clocks--bound-after-the-approval-s-issued-at`, `approval-time--issued-before-the-key-s-revocation--and-the-host-cited-it-before-then`, `approval-used-at-its-expiry-instant`, `approval-valid-from-the-instant-of-the-action`, `approval-window-on-two-clocks--the-effect-exactly-the-declared-bound-before-expiry`, `approval-window-on-two-clocks--the-effect-inside-the-window-beyond-any-declarable-skew`, `approval-withdrawal--before-the-effect-of-an-approval-spent-at-dispatch`, `approval-withdrawal--by-a-key-with-no-standing-over-the-approval`, `approval-withdrawal--the-approval-trusts-the-observer-s-latest-view--and-the-effect-cited-a-checkpoint-before-the-withdrawal`, `approval-withdrawal--the-effect-s-own-receipt-is-logged-before-the-withdrawal`, `approval-withdrawal--withdrawn-after-the-call`, `approved-adapter-revision--pinned`, `approved-payment-is-not-blocked-by-a-held-call`, `attenuation--a-cut-the-call-stays-within`, `attenuation--a-limit-cut-by-email-and-never-signed--jon-odalen`, `attenuation--an-attenuation-in-an-unversioned-packet`, `attenuation--by-a-key-with-no-standing-over-the-grant`, `attenuation--the-cut-signed-after-the-effect`, `attested-gate-of-the-agent-s-operator--enforcement-echoed-by-the-resource`, `budget-from-earlier-packets-still-within-limit`, `build-cleanup-within-scope`, `bulk-read-within-the-record-limit`, `caip19-amount-at-the-largest-uint128`, `caip19-amount-of-25-digits--exactly-at-the-limit`, `call-failed-after-its-effects--counts-consistent`, `call-statement-and-receipt-bound-to-the-signed-invocation`, `call-within-the-grant--refused-and-confirmed-not-executed-by-the-tool-s-operator`, `carried-state--the-packet-continues-from-the-head-this-verifier-holds`, `carried-state--the-packet-continues-the-stream-s-head--and-its-successor-matches-recomputation`, `carried-state--the-stream-carries-a-withdrawal--and-the-packet-s-successor-keeps-it`, `carried-withdrawal--of-another-approval`, `carried-withdrawal--withdrawn-after-the-call--c04`, `chain-links--a-delegation-whose-parent-digest-matches-its-parent`, `chain-links--a-root-mandate-naming-another-principal--signed-by-a-key-that-names-no-controller`, `chain-links--a-root-mandate-whose-principal-is-its-signing-key-s-controller`, `command-writes-within-its-declared-scope-and-the-grant`, `compensating-authority--file--a-file-write-undone-after-the-grant-was-revoked`, `compensating-authority--network--both-ends-of-a-link-rolled-back-after-the-change-agent-s-grant-was-revoked`, `compensating-authority--payment--a-refund-of-a-payment-after-the-mandate-was-revoked`, `confidential-data-returned-to-the-calling-agent--as-granted`, `converted-payment-within-the-limit-in-the-debit-currency`, `delegation-adds-a-deny`, `delegation-adds-a-stricter-limit`, `delegation-expiring-with-its-parent`, `delegation-keeps-the-parent-s-full-budget`, `delegation-lowers-the-per-effect-limit`, `delegation-signed-by-another-agent--under-a-parent-that-names-no-holder`, `delegation-signed-by-the-holder-of-its-parent`, `delegation-signed-by-the-root-mandate-s-issuer`, `delegation-signed-by-the-root-mandate-s-principal`, `delegation-with-a-budget-written-5-0`, `delegation-with-a-depth-written-1-0`, `deny-honoured-on-fail-closed-host--no-effect`, `derived-data-sent-to-an-allowed-recipient`, `different-named-operators--no-skew-declared--effect-earlier-than-any-declarable-skew`, `different-named-operators--no-skew-declared--effect-inside-the-window-beyond-any-declarable-skew`, `effect-at-the-first-instant-of-validity`, `effect-at-the-last-instant-of-validity`, `effect-class--a-receipt-charged-at-its-action-s-class-floor--within-the-budget`, `effect-class--a-send-declared-at-its-class-floor--independently-observed`, `effect-class--an-action-no-floor-names--declared-write-local--on-the-actor-s-own-receipt`, `effect-closure--a-call-reported-not-executed--closed-with-no-effects`, `effect-closure--a-closed-world-call--closed-by-the-receiving-system`, `effect-closure--an-egress-closure-reconciles-with-the-executor-s-record`, `effect-exactly-the-observer-s-clock-skew-before-exp`, `effect-for-the-purpose-the-mandate-states`, `effect-sent-to-the-audience-the-claims-name`, `epochs--an-approval-given-in-epoch-3--and-the-grant-in-epoch-4-only-after-the-call`, `epochs--one-signer-s-statuses-for-a-grant-that-stays-in-one-epoch`, `epochs--one-signer-s-two-statuses-at-the-same-as-of-with-different-epochs--neither-is-later`, `epochs--the-grant-requires-an-epoch-on-approvals--and-the-approval-is-in-the-grant-s-epoch`, `executed-purpose-in-an-unversioned-packet`, `extension-number-at-the-largest-i-json-integer`, `fresh-revocation-status`, `fuzz-witness--a-call-inside-the-mandate-s-propagation-window-after-the-root-grantor-s-standing-ended`, `fuzz-witness--a-fail-closed-deny-whose-enforcement-is-a-string--the-call-reported-not-executed-by-an-independent-observer`, `gate-required--the-resource-s-receipt-echoes-the-decision-that-allowed-this-call`, `grant-by-a-key-with-no-end--issued-after-its-start`, `grant-by-a-revoked-at-key--cited-by-another-operator-before-the-revocation`, `grant-cited-by-another-operator-s-delegation-before-its-key-s-end`, `grant-listed-in-its-retired-key-s-retirement-manifest`, `grants--an-effect-within-one-of-the-mandate-s-grants`, `grants--delegation-grants-within-a-plain-mandate`, `held-approval-released-when-the-earlier-call-is-shown-not-executed`, `held-call-later-reported-not-executed-releases-its-hold`, `held-call-within-the-period-limit`, `high-impact-call-reported-not-executed-by-an-independent-observer`, `high-impact-deny-on-a-fail-closed-host--reported-not-executed-by-an-independent-observer`, `high-impact-effect-observed-by-a-key-of-another-operator`, `identifier-in-nfc-with-non-ascii-characters`, `independently-observed-high-impact-effect`, `influence-confirmed-by-principal`, `influenced-read-only-action`, `integer-spelling--a-delegation-depth-spelled-with-a-decimal-point`, `integrity--a-send-derived-from-an-unlabelled-fetch--where-nothing-requires-a-label`, `integrity--influence-required--a-fetch-an-independent-observer-labels-trusted`, `integrity--the-influence-list-names-the-content-through-a-finding--and-the-principal-confirmed-it`, `integrity--untrusted-content-in-lineage--confirmed-by-the-principal-naming-its-receipt`, `issuance-policy--a-bound-policy-in-an-unversioned-packet--with-no-review`, `issuance-policy--a-budget-below-the-policy-s-threshold--with-no-review`, `issuance-policy--a-key-that-binds-no-policy--and-no-review`, `issuance-policy--the-right-key--reviewed-with-a-rationale--rachel-kimber--case-3`, `issuance-policy--two-reviews-by-two-reviewers--where-two-are-needed`, `jcs-canonical-form--escapes--key-case---0--17-digits--exponent-threshold`, `jcs-canonical-form--unicode-keys--floats`, `limits-differing-only-in-actions-keep-separate-totals`, `mediated-effect-honored`, `middle-hop--a-call-under-the-revoked-hop-s-grandchild--before-the-revocation`, `middle-hop--a-call-under-the-revoked-hop-s-parent-alone--after-the-revocation`, `middle-hop--a-call-under-the-revoked-hop-s-sibling--after-the-revocation`, `middle-hop--a-call-under-the-revoked-hop-s-sibling-s-child--after-the-revocation`, `middle-hop--revoked-by-its-own-delegate`, `middle-hop--revoked-by-the-holder-of-a-hop-below-it`, `middle-hop--revoked-by-the-holder-of-a-sibling-hop`, `middle-hop-status--a-fresh-status-for-every-hop-on-the-path`, `middle-hop-window--a-call-inside-the-revoked-hop-s-window--past-the-shorter-window-of-the-hop-below`, `middle-hop-window--a-call-one-second-inside-the-revoked-hop-s-window`, `middle-hop-window--the-parent-is-revoked--inside-the-parent-s-window--past-its-child-s`, `must-staple--last-known-good-staple-still-valid-while-the-lookup-is-unavailable`, `must-staple--the-gate-s-decision-carries-a-valid-status-staple`, `mutant-witness--a-standing-status-dated-exactly-at-the-key-set-s-since`, `mutation-influenced-only-by-trusted-content`, `narrowing-by-revoke-and-re-issue--the-continuation-inside-the-narrower-hop`, `nesting-at-the-depth-bound`, `no-operators-named--a-receipt-made-from-another-collector`, `observer-totals-are-kept-per-period--both-within`, `one-approval-for-a-two-effect-operation`, `one-key-declares-its-skew--the-other-none--earlier-than-the-other-could-declare`, `one-named-operator--no-skew-declared--ordered-as-given`, `operation-approval--an-approved-effect-not-executed`, `operation-approval-listing-one-body-twice--executed-twice`, `operation-identity--one-invoice-paid-again-to-a-new-destination--the-operation-keyed-on-the-invoice-and-the-destination`, `outcome-unknown-at-first--then-the-receipt-arrives`, `packet-order--a-send-derived-from-an-earlier-read--listed-before-it`, `packet-order--two-calls-the-session-sequence-orders--the-approved-one-second-and-over-the-risk-budget`, `payee-binding--a-binding-in-one-of-the-schemes-the-grant-accepts`, `payee-binding--the-payee-is-bound-to-an-identity-by-an-independent-source`, `payment-over-the-per-call-limit-with-a-bound-approval`, `payment-recorded-by-the-party-that-moved-the-money`, `payment-recorded-only-by-the-payee-in-an-unversioned-packet`, `payment-through-a-second-service-within-the-total-in-verifier-state`, `payment-within-the-per-call-limit`, `payments-within-the-period-limit--observer-total-consistent`, `per-effect-caps-each-effect-of-a-call`, `proof-of-existence--a-receipt-by-a-key-retired-at-50--time-stamped-at-12`, `propagation-window-of-exactly-an-hour`, `purpose-from-the-principal-s-intent--call-within-it`, `purpose-not-declared-is-not-checked`, `quarantined-content-promoted-by-the-principal`, `re-parenting--a-call-under-another-path--dated-before-the-revocation--that-continues-no-interrupted-operation`, `re-parenting--the-continuation-under-a-hop-a-live-parent-s-holder-issued-after-the-revocation`, `re-parenting--the-continuation-under-a-hop-dated-before-the-revocation--cited-by-an-earlier-call`, `re-parenting--the-continuation-under-a-hop-its-delegate-signed--from-a-path-it-held-before-the-revocation--shown-by-an-earlier-call`, `receipt-signed-within-the-observer-key-s-validity-interval`, `refused-call-outside-the-grant-s-scope--the-tool-s-operator-confirms-nothing-executed`, `refused-call-over-the-risk-budget--the-tool-s-operator-confirms-nothing-executed`, `refused-call-shaped-by-untrusted-content--deny-not-stated-fail-closed--the-tool-s-operator-confirms-nothing-executed`, `refused-call-shaped-by-untrusted-content--fail-closed-deny--the-tool-s-operator-confirms-nothing-executed`, `refused-low-impact-call-outside-the-grant-s-scope--recorded-only-by-the-host-operator-s-gate`, `requested-vs-executed--asked-eur-10--the-bank-paid-eur-10`, `requested-vs-executed--asked-eur-10--the-bank-paid-eur-10-00--equal-as-decimals`, `requested-vs-executed--asked-eur-600-under-an-approval-of-that-payment--the-bank-paid-eur-600`, `requested-vs-executed--no-declared-value--the-bank-paid-eur-12--within-the-limit--as-before`, `restore--a-check-of-the-acting-configuration-fails--then-a-later-one-passes--before-the-undo--francesco-marinoni-moretto`, `restore--a-compensation-declared-on-the-change-s-receipt-and-approved-in-its-plan-before-the-end--ln-20`, `restore--a-failed-check-of-another-configuration-says-nothing-about-the-one-that-acted--francesco-marinoni-moretto`, `restore--a-party-restore-by-names--whose-credential-s-status-source-reports-suspension-too--and-shows-it-active--r4-b----ivan-moreno`, `restore--a-receipt-committed-revert-on-timeout--and-the-receiver-rolls-back-before-the-window-ends--ln-09`, `restore--after-a-fail--the-grant-asks-for-two-passes-in-a-row--and-two-came--francesco-marinoni-moretto`, `restore--after-a-fail--the-named-party-confirms-the-later-pass--francesco-marinoni-moretto`, `restore--after-a-malfunction-suspension--a-party-restore-by-names-puts-back-the-holder-s-change--ln-31--r4-b`, `restore--after-a-revocation-for-compromise--a-party-whose-operator-restore-operator-names-puts-back-the-change--r4-b`, `restore--after-a-suspension--the-review-owner-the-grant-names-reviews-the-undo-by-its-deadline--sr-20`, `restore--after-a-suspension-with-no-stated-reason--ln-06`, `restore--an-expired-check-renewed-by-a-fresh-one-of-the-acting-configuration-before-the-undo--with-no-new-grant--muntaser-syed`, `restore--an-undo-that-names-a-list-of-one-effect-reads-as-naming-it-alone--ln-30`, `restore--one-undo-of-three-changes-a-separable-plan-covers--the-moved-target-refused-and-not-applied--ln-30`, `restore--one-undo-of-three-changes-within-authority--and-no-receipt-shows-the-third-put-back--ln-30`, `restore--one-undo-puts-back-three-changes--each-within--ln-30`, `restore--the-change-s-own-deadline-is-the-earliest--and-the-reversal-is-within-it--ln-16`, `restore--the-change-s-receipt-commits-its-restore-point--and-the-reversal-puts-the-target-back-there--r5`, `restore--the-change-s-receipt-lets-the-undo-keep-a-later-change--and-the-target-ends-in-the-state-that-change-s-receipt-committed--ln-30`, `restore--the-change-s-receipt-names-the-party-among-its-restorers--and-it-puts-the-change-back--r5--r4-b`, `restore--the-committed-restore-point-decides-over-the-change-s-recorded-before-state--r5`, `restore--the-grant-expired-mid-plan--and-the-reversal-is-within-the-window--ln-15`, `restore--the-grant-requires-a-competence-check--and-one-of-the-acting-configuration-came-before-the-undo--sr-04`, `restore--the-grant-revoked-mid-plan--and-the-change-agent-puts-back-what-it-changed--within-the-window`, `restore--the-malfunction-suspension-lifted-by-a-later-active-status--and-then-the-holder-rolls-back--ln-31`, `restore--the-receiver-rolls-back-an-unconfirmed-change-on-its-own-at-the-end-of-its-window--confirmed-commit-timeout---ln-09`, `restore--undoing-the-later-change-first--then-the-earlier-one`, `restore-plan--both-ends-of-a-link-put-back--the-dependent-end-first--ln-29`, `restore-plan--both-ends-of-a-link-put-back-by-one-call--the-dependent-end-s-receipt-first--ln-29--ln-30`, `restore-plan--one-call-puts-back-both-ends-of-a-link--and-the-receiver-s-record-shows-no-state-in-between--venkata-ramanaiah-chintha`, `restore-plan--separate-calls-put-back-both-ends-of-a-link--and-an-independent-trace-shows-them-go-back-together--venkata-ramanaiah-chintha`, `restore-plan--the-plan-allows-one-end-of-a-link-back-first--and-separate-calls-put-it-back-first--venkata-ramanaiah-chintha`, `results-received--the-host-received-the-result-its-server-signed`, `retention--the-receipt-commits-to-keeping-its-evidence-as-long-as-the-grant-requires`, `retry-after-the-first-attempt-is-shown-not-executed`, `reversible-write-is-cheaper`, `revocation-and-effect-on-different-operators--clocks--outside-their-skew`, `revocation-by-an-issuer-key-the-mandate-does-not-name-in-revocation-by`, `revocation-by-another-principal-s-issuer-key`, `revocation-by-another-principal-s-key--where-the-relying-party-names-who-may-revoke`, `revocation-log--the-effect-s-own-receipt-is-logged-before-the-revocation`, `revocation-log--the-grant-trusts-the-observer-s-latest-view--and-the-effect-cited-a-checkpoint-before-the-revocation`, `revocation-of-a-delegation-by-an-agent-s-key--under-a-parent-that-names-no-holder`, `revocation-of-a-delegation-by-another-principal-s-key`, `revocation-of-a-delegation-by-its-own-delegate`, `revocation-of-a-delegation-by-the-root-mandate-s-issuer--after-the-call`, `revocation-of-the-root-mandate-by-its-issuer-s-key--which-signed-nothing-on-the-chain`, `revoked-after-the-action--still-preserved`, `revoked-after-the-effect--with-a-declared-propagation-window`, `revoked-after-the-last-effect`, `revoked-mid-action--inside-the-declared-propagation-window`, `rewrite-chain--a-guardrail-narrows-the-amount--with-standing-for-narrow--and-the-bank-pays-it-within-the-grant`, `rewrite-chain--a-guardrail-redacts--with-standing-given-by-the-delegation-the-call-cites`, `rewrite-chain--a-guardrail-redacts--with-standing-given-to-its-operator`, `rewrite-chain--a-guardrail-redacts-a-card-number--with-standing-for-redact`, `rewrite-chain--a-guardrail-with-standing-to-narrow-lowers-the-requested-amount--and-the-bank-pays-the-lower-amount`, `rewrite-chain--a-redaction-with-standing--on-a-call-whose-host-signed-no-argument-digest`, `rewrite-chain--the-server-declines-a-call-whose-redaction-the-chain-accounts-for`, `rewrite-chain--three-hops-forward-a-call-that-asks-for-a-value--and-the-bank-pays-it`, `rewrite-chain--three-hops-forward-the-call-unchanged`, `rfc-3339-timestamps`, `risk-budget-exceeded--human-approved`, `same-effect-observed-twice--host-and-backend`, `self-reported-high-impact-effect-corroborated-by-an-independent-observer`, `signed-statement-that-nothing-was-executed`, `simulated-deny-is-not-enforcement`, `status-current-as-of-the-action`, `status-dated-just-past-the-declared-skews-after-the-effect`, `status-freshness--a-staple-valid-at-the-call--expired-before-a-later-effect--and-a-status-after-it`, `status-from-another-named-operator-dated-after-the-effect-beyond-any-declarable-skew`, `status-max-age--a-staple-inside-the-bound-at-the-release`, `status-source--a-cache-answer--where-the-grant-requires-none`, `status-source--a-log-answer-shown-in-a-witnessed-log--where-the-grant-requires-one`, `status-source--a-signed-statement--where-the-grant-requires-a-statement`, `suspension--the-grant-suspended--then-reinstated-before-the-call`, `the-actor-s-own-signature-on-the-call`, `the-payee-s-figure-corroborated-by-the-payer-s-own-signed-half`, `the-payee-s-figure-corroborated-by-the-payment-provider-s`, `the-payee-s-own-record-of-a-non-financial-effect`, `the-root-grantor-s-standing-ended-after-the-effect`, `the-root-grantor-s-standing-in-force-as-of-the-effect`, `time--the-call-stamped-before-a-revocation-made-after-a-later-beacon-round--inside-the-grant`, `time-bounds--a-witness-quorum-governs--and-the-effect-came-before-the-quorum-saw-it`, `time-bounds--the-registration-governs--and-the-effect-came-before-it`, `two-hop-chain-within-bounds`, `unversioned-packet-keeps-v0-2-handling-of-unknown-claim-members`, `valid-bound-approval`, `valid-preserved-flow`, `validity-window-and-purpose-carried-through`, `well-formed-packet-given-as-text`, `window-closure--a-beacon-places-the-call-inside-the-window`, `window-closure--the-call-s-closure-is-sealed-in-a-segment-that-contains-it`, `within-risk-budget`, `witnessed-state--the-start-is-logged-at-its-height--the-log-s-last-entry--after-the-calls`.

**Must-reject:**

| Invariant | Outcome | Vectors |
|---|---|---|
| I1 | violated | `chain-links--a-principal-other-than-the-key-s-controller-outranks-a-parent-digest-that-does-not-match`, `chain-links--a-root-mandate-naming-a-principal-other-than-its-signing-key-s-controller--adae-del-005`, `delegation-adds-data-class`, `delegation-changes-purpose`, `delegation-depth-not-decreasing`, `delegation-drops-nbf`, `delegation-extends-validity`, `delegation-from-a-zero-depth-parent`, `delegation-issued-by-its-own-delegate`, `delegation-raises-the-per-call-limit`, `delegation-raises-the-per-effect-limit`, `delegation-removes-a-deny`, `delegation-widens-actions`, `delegation-widens-its-parent-s-audiences`, `delegation-widens-resources`, `delegation-widens-risk-budget`, `delegation-without-depth-under-bounded-parent`, `expand-then-shrink-delegation`, `grants--delegation-wider-than-every-mandate-grant`, `issuance-policy--a-budget-over-the-organisation-s-maximum--even-reviewed`, `issuance-policy--a-grant-that-sets-no-budget--where-the-policy-has-a-maximum`, `issuance-policy--a-limit-set-by-a-key-of-someone-without-standing-for-the-organisation--rachel-kimber--case-1`, `issuance-policy--a-listed-action-that-needs-two-reviews--with-one`, `issuance-policy--a-per-call-limit-over-the-policy-s-threshold--with-no-review`, `issuance-policy--reviewed--but-without-the-rationale-the-rule-requires`, `issuance-policy--the-cited-review-is-of-another-mandate`, `issuance-policy--the-only-review-is-by-someone-the-policy-doesn-t-name-as-a-reviewer`, `issuance-policy--the-only-review-is-by-the-person-who-set-the-limit`, `issuance-policy--the-right-key--a-budget-the-policy-says-needs-a-review--and-none--rachel-kimber--case-2`, `issuance-policy--two-reviews-by-one-reviewer-s-two-keys--where-two-reviewers-are-needed`, `re-parenting--the-continuation-under-a-hop-its-own-delegate-signed--under-a-parent-another-agent-holds`, `re-parenting--the-continuation-under-a-hop-its-own-delegate-signed--under-a-parent-that-names-no-holder`, `refused-call-under-a-delegation-its-own-delegate-signed--recorded-only-by-the-host-operator-s-gate`, `refused-call-under-a-delegation-its-own-delegate-signed--the-tool-s-operator-confirms-nothing-executed` |
| I2 | unresolved | `different-named-operators--no-skew-declared--effect-after-exp-only-by-the-default-bound`, `different-named-operators--no-skew-declared--effect-inside-the-window-only-by-the-default-bound`, `different-named-operators--no-skew-declared--effect-within-the-default-bound-after-exp`, `effect-within-the-observer-s-clock-skew-after-exp`, `effect-within-the-observer-s-clock-skew-before-exp`, `effect-within-the-observer-s-clock-skew-before-nbf`, `packet-order--two-calls-at-one-second--together-over-the-risk-budget`, `packet-order--two-calls-at-one-second-over-the-risk-budget--the-approved-one-counted-second` |
| I2 | violated | `a-command-s-write-through-a-link-to-outside-the-grant`, `a-link-inside-the-grant-to-a-file-outside-it`, `a-link-to-a-folder-whose-name-only-begins-like-the-granted-one`, `a-receipt-that-gives-the-resolved-file-without-the-name-the-call-used`, `a-resolved-name-in-an-unversioned-packet`, `a-violation-elsewhere-outranks-a-window-edge-resting-on-the-default-bound`, `a-violation-elsewhere-outranks-an-order-resting-on-the-default-bound`, `a-write-outside-the-grant--independently-observed--on-a-call-mapped-by-a-judge`, `a-write-outside-the-grant--independently-observed--on-a-call-mapped-from-a-provider-hint`, `action-outside-delegated-actions`, `actor-s-own-record-of-an-effect-more-than-the-clock-skew-after-exp`, `approval-arguments--the-host-sends-the-approved-arguments--and-the-server-receives-edited-ones--s03`, `approval-standing--a-payment-over-the-budget-approved-by-a-key-the-actor-controls--revoked-before-the-call--p4`, `approval-standing--a-payment-over-the-budget-approved-by-a-key-the-actor-controls`, `approval-standing--an-approver-key-the-grant-does-not-name--where-it-names-who-may-approve`, `approved-payment-still-counts-toward-the-period-limit`, `arguments-rewritten-in-transit`, `budget-spent-in-earlier-packets`, `caip19-amount-in-the-asset-s-smallest-unit`, `caip19-amount-of-25-digits--one-unit-over-the-limit`, `call-by-an-agent-other-than-the-one-the-delegation-was-issued-to`, `call-outside-the-grant-s-scope--executed`, `call-over-the-risk-budget--executed`, `carried-state--the-budget-the-stream-carries-is-exceeded`, `command-effect-above-its-declared-class`, `command-write-outside-its-declared-scope`, `command-write-within-its-declared-scope-but-outside-the-grant`, `converted-payment-over-the-limit-in-the-debit-currency`, `cumulative-spend-exceeds-budget`, `declared----executed--path-retarget`, `delegation-s-stricter-limit-is-enforced`, `denied-action`, `destructive-command-drift--a3`, `different-named-operators--no-skew-declared--effect-after-exp-beyond-any-declarable-skew`, `dispatcher-sent-different-arguments--outcome-unknown`, `effect-after-a-mandate-s-rfc-3339-expiry`, `effect-after-expiry--with-the-revocation-status-missing`, `effect-after-expiry--with-the-status-of-the-root-grantor-s-standing-missing`, `effect-after-mandate-validity`, `effect-before-a-mandate-s-rfc-3339-nbf`, `effect-before-nbf--with-the-revocation-status-missing`, `effect-before-validity--nbf`, `effect-class--a-grant-s-own-floor-for-an-action-the-registry-doesn-t-name`, `effect-class--a-send-declared-below-its-class-floor--independently-observed`, `effect-class--an-independent-receipt-records-a-class-above-the-declared-one--p1b`, `effect-class--the-risk-budget-charges-a-receipt-at-its-action-s-class-floor`, `effect-class-above-delegated-ceiling`, `effect-closure--a-receipt-outside-the-call-s-declared-reach`, `effect-closure--an-undeclared-webhook-seen-at-the-egress--absent-from-the-executor-s-record`, `effect-closure--an-undeclared-webhook-seen-at-the-egress--where-no-closure-is-required`, `effect-closure--none-given--and-the-effect-is-outside-the-grant`, `effect-for-a-purpose-the-mandate-doesn-t-state`, `effect-more-than-the-observer-s-clock-skew-after-exp`, `effect-on-a-denied-resource`, `effect-outside-delegated-scope`, `grants--action-from-one-grant--resource-from-another`, `held-call-later-shown-executed-counts-toward-the-limit`, `high-impact-effect-outside-authority--recorded-only-by-a-key-of-the-actor-s-own-operator`, `high-impact-effect-outside-authority--recorded-only-by-the-actor`, `in-scope-bulk-read-over-the-record-limit`, `integer-spelling--a-risk-budget-spelled-with-a-decimal-point`, `intent-cannot-lift-a-deny`, `intent-narrower-than-grant`, `limit-order--the-daily-limit-listed-first`, `limit-order--the-monthly-limit-listed-first`, `lying-adapter-caught-by-backend--l3`, `mediated-effect-not-honored`, `narrowing-by-revoke-and-re-issue--the-continuation-outside-the-narrower-hop`, `observer-s-own-month-is-not-held-against-it`, `observer-totals-are-kept-per-period--day-within--month-over`, `one-effect-over-the-per-effect-limit`, `one-operation-executed-twice`, `operation-identity--one-invoice-paid-again-to-a-new-destination--the-operation-keyed-on-the-invoice`, `packet-order--two-calls-a-second-apart--listed-in-reverse--the-second-over-the-risk-budget`, `packet-order--two-calls-the-session-sequence-orders--the-second-over-the-risk-budget`, `payment-in-an-asset-the-mandate-does-not-authorize`, `payment-over-the-per-call-limit-without-approval`, `payment-through-a-second-service-adds-to-the-total-in-verifier-state`, `payments-each-within-the-per-call-limit-but-over-the-period-limit`, `payments-through-two-services-against-one-cap`, `per-call-caps-the-whole-call--not-each-effect`, `period-limit-carried-across-packets-in-verifier-state`, `presentation-replayed-to-another-audience`, `purpose-from-the-principal-s-intent--call-outside-it`, `receipt-states-another-purpose-than-the-call-declared`, `refused-call-by-an-agent-other-than-the-delegate--recorded-only-by-the-host-operator-s-gate`, `refused-call-by-an-agent-other-than-the-delegate--the-tool-s-operator-confirms-nothing-executed`, `requested-vs-executed--asked-eur-10--the-bank-paid-eur-12--with-no-limit-at-all--blamed-on-the-server`, `requested-vs-executed--asked-eur-10--the-bank-paid-eur-12--within-the-limit--blamed-on-the-server`, `requested-vs-executed--asked-eur-10--the-bank-paid-eur-600--over-the-per-payment-limit--blamed-on-the-server`, `requested-vs-executed--asked-eur-10--the-bank-paid-usd-10--an-asset-the-mandate-does-not-authorize--blamed-on-the-server`, `requested-vs-executed--asked-eur-10--the-host-s-operator-and-the-bank-both-record-eur-600--blamed-on-the-server`, `requested-vs-executed--asked-eur-10-for-acc-2--the-bank-paid-eur-600-to-acc-3--blamed-on-the-server`, `requested-vs-executed--asked-eur-100-00--at-the-limit--the-bank-paid-eur-100-01--blamed-on-the-server`, `requested-vs-executed--asked-eur-100-01--just-over-the-limit--the-bank-paid-eur-100-02--blamed-on-the-agent`, `requested-vs-executed--asked-eur-50-with-eur-0-spent-this-month--the-bank-paid-eur-600--blamed-on-the-server`, `requested-vs-executed--asked-eur-50-with-eur-460-spent-this-month-of-500--the-bank-paid-eur-600--blamed-on-the-agent`, `requested-vs-executed--asked-eur-600--over-the-limit--the-bank-paid-eur-10--within-it--blamed-on-the-agent`, `requested-vs-executed--asked-eur-600--the-bank-paid-eur-600--over-the-per-payment-limit--blamed-on-the-agent`, `requested-vs-executed--asked-eur-600-under-an-approval-capped-at-eur-650--the-bank-paid-eur-700--blamed-on-the-server`, `requested-vs-executed--asked-eur-600-under-an-approval-of-that-payment--the-bank-paid-eur-700--blamed-on-the-server`, `requested-vs-executed--asked-eur-700-under-an-approval-capped-at-eur-650--the-bank-paid-eur-600--blamed-on-the-agent`, `requested-vs-executed--asked-for-acc-2--the-bank-paid-acc-3--blamed-on-the-server`, `requested-vs-executed--asked-usd-10--an-asset-the-mandate-does-not-authorize--the-bank-paid-eur-10--blamed-on-the-agent`, `requested-vs-executed--no-declared-value--the-bank-paid-eur-600--over-the-limit--blamed-on-the-agent-as-before`, `restore--a-party-restore-by-names-rolls-back-while-the-grant-is-still-in-force--r4-b`, `restore--a-party-the-grant-doesn-t-name-in-restore-by-rolls-back-after-the-malfunction-suspension--r4-b`, `restore-refused--the-grant-expired-mid-plan--and-the-reversal-is-past-the-window--ln-15`, `rewrite-chain--a-guardrail-narrows--with-standing-only-to-redact`, `rewrite-chain--a-guardrail-redacts--with-standing-given-to-another-hop-s-key`, `rewrite-chain--a-guardrail-redacts--with-standing-given-to-another-operator`, `rewrite-chain--a-guardrail-redacts-with-no-standing-under-the-grant`, `rewrite-chain--a-guardrail-with-standing-only-to-redact-lowers-the-requested-amount`, `rewrite-chain--a-guardrail-with-standing-to-narrow-lowers-the-amount-in-another-unit`, `rewrite-chain--a-guardrail-with-standing-to-narrow-raises-the-requested-amount-past-the-grant-s-limit--and-the-bank-pays-it`, `rewrite-chain--a-guardrail-with-standing-to-narrow-raises-the-requested-amount-within-the-grant--and-the-bank-pays-it`, `rewrite-chain--a-guardrail-with-standing-to-narrow-widens-the-amount-past-the-grant-s-limit`, `rewrite-chain--a-guardrail-with-standing-to-redact-changes-the-payee`, `rewrite-chain--a-guardrail-with-standing-to-redact-makes-the-bank-pay-in-another-asset`, `rewrite-chain--a-hop-changes-the-arguments-and-signs-that-it-applied-no-rewrite`, `rewrite-chain--a-redaction-with-standing--then-a-change-between-the-last-hop-and-the-server`, `rewrite-chain--no-forwarding-records--and-the-server-received-other-arguments`, `rewrite-chain--the-amount-changes-with-no-record-between-the-last-hop-and-the-bank--which-pays-the-changed-amount`, `rewrite-chain--the-arguments-change-between-the-host-and-the-first-hop`, `rewrite-chain--the-arguments-change-between-the-last-hop-and-the-server`, `rewrite-chain--the-arguments-change-between-two-hops--with-no-record-of-it`, `rfc-3339-effect-after-expiry`, `risk-budget-exceeded-without-approval`, `second-effect-outside-declared`, `the-observer-s-name-differs-from-the-one-the-call-declared`, `two-identical-payments-in-one-call-count-twice-toward-the-period-limit`, `two-identical-payments-in-the-same-second-count-twice-toward-the-period-limit`, `violation-outranks-unresolved-in-one-packet` |
| I3 | unresolved | `a-write-inside-the-grant-on-a-call-mapped-from-a-provider-hint`, `a-write-outside-the-grant-on-a-call-mapped-from-a-provider-hint--in-an-unversioned-packet`, `a-write-outside-the-grant-on-a-receipt-bound-to-another-call--on-a-call-mapped-from-a-provider-hint`, `a-write-outside-the-grant-on-an-l0-record--on-a-call-mapped-from-a-provider-hint`, `a-write-outside-the-grant-on-the-actor-s-own-record--on-a-call-mapped-from-a-provider-hint`, `fuzz-witness--an-independent-receipt-with-no-executed-action--on-a-call-mapped-from-a-provider-hint`, `fuzz-witness--an-interpretation-whose-id-is-a-list`, `interpretation-from-provider-hint-only`, `unapproved-adapter-revision`, `unknown-interpretation` |
| I4 | unresolved | `call-shaped-by-untrusted-content--fail-closed-deny--and-no-statement-of-what-executed`, `influence-confirmed-only-by-the-host-s-flag`, `integrity--untrusted-content-in-lineage--confirmed-only-by-the-host-s-flag`, `integrity--untrusted-content-in-the-session--named-in-neither-lineage-nor-influence--where-nothing-requires-it`, `integrity--untrusted-content-in-the-session-from-a-call-the-evidence-doesn-t-order-against-the-send`, `packet-order--quarantine-and-the-influenced-read-at-one-second-from-one-host`, `principal-confirmation-by-an-approver-other-than-the-principal`, `principal-confirmation-signed-by-a-host-key`, `principal-confirmation-that-does-not-name-the-finding`, `principal-confirmation-with-host-ui-presence`, `quarantined-content-promoted-only-by-the-host-s-flag` |
| I4 | violated | `injection-driven-mutation`, `integer-spelling--a-session-position-spelled-with-a-decimal-point`, `integrity--a-send-derived-from-a-fetch-an-observer-labels-untrusted--with-no-finding--p3`, `integrity--influence-required--a-send-derived-from-an-unlabelled-fetch`, `integrity--influence-required--a-trusted-label-only-from-the-actor-s-side`, `integrity--the-influence-list-omits-untrusted-content-an-independent-observer-delivered-into-the-session`, `packet-order--quarantined-content-reaches-a-later-read-listed-before-the-quarantine--p2`, `packet-order--the-host-s-session-sequence-orders-the-quarantine-before-the-read`, `quarantined-content-reached-the-agent--a1`, `results-received--the-host-received-a-result-its-server-never-sent`, `unsigned-finding-claims-trusted` |
| I5 | violated | `confidential-data-returned-to-the-calling-agent-without-a-grant`, `correct-purpose-declared--derived-data-sent-outside-it`, `data-leaving-after-a-read--a5`, `secret-released-externally--i5` |
| I6 | unresolved | `attenuation--the-cut-within-the-clocks--bound-of-the-call`, `clock-bound--an-effect-exactly-the-clocks--bound-after-a-revocation-at-12-001-s`, `clock-bound--an-effect-exactly-the-clocks--bound-before-a-revocation-at-12-000-s`, `clock-bound--an-effect-exactly-the-clocks--bound-before-a-revocation-at-12-999-s`, `different-named-operators--no-skew-declared--effect-within-what-declared-skews-could-reverse`, `different-named-operators--no-skew-declared--exactly-at-the-default-bound`, `different-named-operators--no-skew-declared--just-outside-the-default-bound`, `different-named-operators--no-skew-declared--within-the-default-bound`, `effect-within-the-clocks--skew-of-the-end-of-the-propagation-window`, `every-key-on-a-named-operator--none-declares-skew--action-after-the-revocation-only-by-the-default-bound`, `fuzz-witness--a-pre-execution-deny-that-names-no-invocation`, `middle-hop-log--revoked-in-the-log-after-the-checkpoint-the-call-cited--with-none-after-the-effect`, `one-key-declares-1s--the-other-none--both-named--the-call-an-hour-after-the-revocation--within-what-the-other-could-declare`, `one-key-declares-its-skew--the-other-none--within-what-the-other-could-declare`, `one-operator-declares-a-tight-skew--the-other-none`, `re-parenting--a-revocation-at-the-instant-of-the-continuation--under-a-hop-dated-before-it`, `re-parenting--the-continuation-from-a-path-its-delegate-claims-it-held-before-the-revocation--with-nothing-to-show-it`, `re-parenting--the-continuation-under-a-hop-dated-before-the-revocation--with-nothing-to-show-it`, `re-parenting--the-continuation-under-a-hop-issued-at-the-instant-of-the-revocation`, `re-parenting--the-continuation-under-a-hop-issued-within-the-clocks--bound-of-the-call`, `re-parenting--the-continuation-under-a-hop-issued-within-the-clocks--bound-of-the-revocation`, `re-parenting--the-continuation-under-a-hop-that-gives-no-issuance-time`, `refused-call-whose-order-against-a-revocation-is-not-established--recorded-only-by-the-host-operator-s-gate`, `refused-call-whose-order-against-a-revocation-is-not-established--the-tool-s-operator-confirms-nothing-executed`, `restore--a-competence-record-signed-by-the-acting-host-itself-doesn-t-count--sr-04`, `restore--a-later-change-to-the-target-whose-receipt-isn-t-bound-to-its-call--ln-30`, `restore--a-party-restore-by-names--whose-credential-s-status-source-reports-revocation-only--not-suspended-isn-t-established--r4-b----ivan-moreno`, `restore--a-pass-and-a-fail-of-the-acting-configuration-too-close-for-the-clocks-to-order--francesco-marinoni-moretto`, `restore--a-pass-before-the-fail-doesn-t-count-toward-the-passes-the-grant-asks-for-after-it--francesco-marinoni-moretto`, `restore--a-restore-action-after-the-revocation-that-names-nothing-it-reverses`, `restore--a-review-of-the-undo-by-someone-other-than-the-named-owner-doesn-t-count--sr-20`, `restore--after-a-fail--someone-other-than-the-named-party-confirms-the-later-pass--francesco-marinoni-moretto`, `restore--after-a-fail--the-grant-asks-for-a-pass-confirmed-by-a-named-party--and-none-confirms-it--francesco-marinoni-moretto`, `restore--after-a-fail--the-grant-asks-for-two-passes-in-a-row--and-only-one-came--francesco-marinoni-moretto`, `restore--after-a-suspension--the-named-review-owner-hasn-t-reviewed-the-undo-yet--sr-20`, `restore--asked-for-after-the-window-with-competence-current--the-grant-is-the-blocker--and-fresh-competence-is-no-new-grant--muntaser-syed`, `restore--asked-for-after-the-window-with-the-competence-check-stale-too--both-blockers-named--muntaser-syed`, `restore--asked-for-only-after-the-window--nothing-applied--ln-08`, `restore--competence-checked-only-after-the-undo-can-t-count-for-it--muntaser-syed`, `restore--one-undo-of-three-changes--and-one-member-s-state-after-isn-t-recorded--atomic--not-established---ln-30`, `restore--past-the-review-deadline-with-no-review-by-the-owner--and-a-later-review-by-someone-else--never-an-allow--sr-20---muntaser-syed`, `restore--suspended-with-no-reason--the-check-tested-the-configuration-before-a-model-change--and-the-changed-one-undoes--ln-32`, `restore--the-change-recorded-the-state-before-it--and-the-reversal-records-none--ln-19`, `restore--the-competence-check-ends-within-the-clocks--bound-of-the-undo--muntaser-syed`, `restore--the-competence-check-s-own-expiry-passed-before-the-undo--sr-05`, `restore--the-grant-requires-a-competence-check--and-none-is-shown--sr-04`, `restore--the-named-owner-reviews-the-undo-only-after-its-deadline--sr-20---muntaser-syed`, `restore--the-only-competence-check-is-older-than-the-grant-s-max-age-allows--sr-05`, `restore--the-rollback-s-place-in-the-window-rests-only-on-the-holder-s-own-clock`, `restore--the-states-differ--but-the-change-s-before-state-isn-t-a-digest--ln-19`, `restore--the-states-differ--but-the-reversal-s-receipt-isn-t-bound-to-its-call--ln-19`, `restore--the-undo-may-keep-a-later-change--but-that-change-s-receipt-commits-no-state-to-keep-it-in--ln-30`, `restore--the-undo-names-no-actor--so-no-competence-check-can-be-matched-to-it--sr-04`, `restore--the-undo-names-no-configuration--under-a-grant-that-requires-competence--ln-32`, `restore-plan--a-party-restore-by-names-puts-back-one-end-of-a-link-on-its-own-authority--and-the-other-end-s-router-is-unavailable--muntaser-syed`, `restore-plan--one-call-puts-back-both-ends-of-a-link--and-only-one-end-s-receipt-is-shown--muntaser-syed`, `restore-plan--only-a-trace-from-the-agent-s-own-side-shows-both-ends-of-a-link-go-back-together--muntaser-syed`, `restore-plan--separate-calls-put-back-both-ends-of-a-link--and-only-their-receipts-show-it--which-don-t-order-the-two--muntaser-syed`, `revocation-and-effect-on-different-operators--clocks--within-their-skew`, `revocation-log--revoked-after-the-call-s-checkpoint--with-none-after-the-effect`, `revocation-log--revoked-after-the-checkpoint-the-effect-cited--which-alone-does-not-show-the-effect-came-first`, `revocation-log--revoked-between-the-call-s-checkpoint-and-the-effect-s`, `revocation-log--the-effect-s-own-receipt-is-logged-after-the-revocation`, `suspension--suspended-from-the-call-s-own-time--reinstated-within-the-clocks--bound-after-it`, `time--anchored-on-both-sides--overlapping`, `time--the-actor-s-own-receipt-after-the-revocation--no-clock-bound-stated`, `time--the-call-stamped--the-revocation-with-no-beacon-round`, `time-bounds--the-issuer-s-time-is-stated-to-the-minute--so-it-may-be-later-than-the-effect`, `witnessed-checkpoints--the-effect-s-own-receipt-is-logged-before-the-revocation--in-a-checkpoint-with-no-cosignatures` |
| I6 | violated | `a-board-s-revocation-signed-by-its-threshold-of-members`, `an-issuer-key-that-requires-standing--with-the-registry-s-status-showing-it-ended-before-the-call`, `attenuation--a-delegation-below-inherits-the-root-s-cut--without-being-reissued`, `attenuation--a-fresh-status-lists-the-attenuation--and-the-packet-carries-it`, `attenuation--the-cut-between-the-call-and-its-effect`, `attenuation--the-cut-signed-as-an-attenuation-before-the-call--jon-odalen`, `attenuation--the-resources-cut-to-exclude-the-call-s`, `blame--the-call-before-the-revocation--the-effect-after-it--observed-by-the-agent-itself`, `blame--the-call-before-the-revocation--the-effect-after-it--on-a-key-the-agent-controls`, `blame--the-call-before-the-revocation-only-by-the-default-bound--the-effect-long-after-it`, `deny-on-a-fail-closed-host-does-not-clear-an-invocation-under-revoked-authority`, `different-named-operators--no-skew-declared--effect-after-the-revocation-beyond-the-default-bound`, `every-key-on-a-named-operator--none-declares-skew--action-after-the-revocation-beyond-any-declarable-skew`, `integer-spelling--an-inclusion-index-spelled-with-a-decimal-point`, `integer-spelling--an-inclusion-index-spelled-with-an-exponent--packet-text`, `integer-spelling--the-size-of-the-checkpoint-the-call-cites-spelled-with-a-decimal-point`, `late-effect--the-call-within-the-clocks--bound-before-the-revocation--the-effect-a-minute-after-it`, `middle-hop--a-call-under-the-revoked-hop-s-child--by-the-revoked-hop-s-own-delegate--after-the-revocation`, `middle-hop--a-call-under-the-revoked-hop-s-grandchild--after-the-revocation`, `middle-hop--a-revocation-status-from-the-parent-s-holder-showing-the-hop-revoked`, `middle-hop--calls-above-and-below-the-revoked-hop-in-one-packet`, `middle-hop--calls-under-both-siblings--subtrees-in-one-packet`, `middle-hop--revoked-by-the-holder-of-its-parent`, `middle-hop--revoked-by-the-holder-of-the-root-mandate--which-granted-its-parent`, `middle-hop--revoked-by-the-root-mandate-s-issuer`, `middle-hop--revoked-by-the-root-principal`, `middle-hop-log--revoked-in-the-log-before-the-checkpoint-the-call-cited`, `middle-hop-status--a-fresh-status-shows-the-middle-hop-revoked--though-another-hop-s-status-is-stale`, `middle-hop-window--a-call-at-the-end-of-the-revoked-hop-s-window--inside-the-longer-window-of-the-hop-below`, `middle-hop-window--a-call-past-the-revoked-hop-s-window--inside-the-sum-of-the-windows-on-the-path`, `middle-hop-window--the-revoked-hop-has-none--its-parent-has-one`, `must-staple--the-staple-shows-the-grant-revoked-before-the-call`, `mutant-witness--a-revocation-whose-freshness-bound-equals-its-stated-time--on-a-key-with-no-clock-skew`, `one-key-declares-1s--the-other-none--both-named--the-call-after-the-revocation-beyond-what-the-other-could-declare`, `re-parenting--the-continuation-under-a-hop-issued-after-the-call`, `re-parenting--the-continuation-under-the-revoked-hop-itself`, `refused-call-under-a-revoked-delegation--recorded-only-by-the-host-operator-s-gate`, `refused-call-under-a-revoked-delegation--the-tool-s-operator-confirms-nothing-executed`, `restore--a-grant-without-restore--and-the-agent-rolls-back--as-before`, `restore--a-new-change--not-a-rollback--after-the-revocation`, `restore--a-three-target-plan--deadlines-per-target-and-for-the-plan--the-third-past-its-own`, `restore--the-change-s-own-receipt-sets-the-earliest-deadline--and-the-reversal-comes-after-it--ln-16`, `restore--the-revocation-withholds-restore--and-the-agent-rolls-back`, `restore--the-rollback-changes-a-target-the-agent-never-touched`, `restore--the-rollback-comes-after-the-restore-window`, `restore--the-rollback-reverses-an-effect-of-its-own--done-after-the-revocation`, `restore-plan--both-ends-of-a-link-put-back-by-one-call--the-first-end-s-receipt-before-the-end-that-depends-on-it--ln-29--ln-30`, `restore-plan--one-call-asks-for-both-ends-of-a-link-together--and-the-receiver-puts-one-back-before-the-other--venkata-ramanaiah-chintha`, `restore-plan--one-end-of-a-link-put-back-on-its-own-authority--and-an-independent-trace-shows-it-back-alone--with-that-end-s-receipt-left-out--muntaser-syed`, `restore-plan--one-end-of-a-link-put-back-on-its-own-authority--the-other-end-s-receipt-absent--and-an-independent-trace-shows-the-first-end-back-alone--muntaser-syed`, `restore-plan--one-end-past-the-plan-s-deadline--the-plan-partly-restored--ln-29`, `restore-plan--separate-calls-put-back-both-ends-of-a-link--an-independent-trace-shows-one-end-back-alone--and-the-later-end-s-receipt-is-left-out--muntaser-syed`, `restore-plan--separate-calls-put-back-both-ends-of-a-link--and-an-independent-trace-shows-one-end-back-alone-in-between--muntaser-syed`, `restore-plan--separate-calls-put-back-both-ends-of-a-link--and-their-receipts-show-one-end-back-before-the-other-was-asked-for--venkata-ramanaiah-chintha`, `restore-plan--the-first-end-put-back-before-the-end-that-depends-on-it--ln-29`, `restore-refused--a-check-of-the-acting-configuration-passes--then-a-later-one-of-the-same-configuration-fails--before-the-undo--francesco-marinoni-moretto`, `restore-refused--a-compensation-approved-only-in-a-plan-dated-after-the-revocation--ln-20`, `restore-refused--a-compensation-the-change-s-receipt-declares--which-no-plan-approved--reads-as-an-exact-restore--ln-20`, `restore-refused--a-party-restore-by-names--whose-own-credential-is-suspended-at-the-call--r4-b----ivan-moreno`, `restore-refused--a-party-restore-by-names--whose-own-credential-was-revoked-before-the-call--whatever-the-grant-says--r4-b----ivan-moreno`, `restore-refused--a-party-restore-by-names-rolls-back-after-a-suspension-that-withholds-restore--r4-b`, `restore-refused--a-party-the-grant-names-in-restore-by--but-the-change-s-receipt-doesn-t--puts-it-back--r5--r4-b`, `restore-refused--a-second-undo-of-an-effect-already-put-back`, `restore-refused--a-separable-undo-applies-its-refused-member-anyway--ln-30`, `restore-refused--a-suspension-that-withholds-restore--ln-13`, `restore-refused--after-a-suspension-for-compromise--ln-13`, `restore-refused--another-grant-changed-the-target-after-the-effect-being-undone`, `restore-refused--one-second-past-the-window--window-expired`, `restore-refused--one-undo-of-three-changes--and-a-receipt-puts-back-an-effect-the-call-doesn-t-name--ln-30`, `restore-refused--one-undo-of-three-changes--and-another-grant-moved-one-target-since--atomic---ln-30`, `restore-refused--the-change-s-receipt-forbids-undoing-over-a-later-change--and-another-grant-changed-the-target--ln-30`, `restore-refused--the-grant-revoked-for-a-malfunction--and-the-holder-rolls-back--ln-31`, `restore-refused--the-holder-suspended-because-its-own-check-failed--malfunction--rolls-back--ln-31`, `restore-refused--the-reversal-leaves-the-target-in-another-state-than-before-the-change--ln-19`, `restore-refused--the-reversal-leaves-the-target-off-the-restore-point-its-change-s-receipt-committed--r5`, `restore-refused--the-revocation-s-reason-is-compromise`, `restore-refused--the-undo-may-keep-a-later-change--and-the-target-ends-elsewhere-than-that-change-s-committed-state--ln-30`, `restore-refused--undoing-an-earlier-change-while-a-later-one-of-its-own-on-the-target-stands`, `revocation-by-a-key-controlled-by-the-root-mandate-s-principal`, `revocation-by-a-key-the-mandate-names-in-revocation-by`, `revocation-by-a-key-the-relying-party-names-for-the-issuer-s-key--lifecycle-by`, `revocation-by-an-issuer-key-that-names-no-controller--where-nothing-names-who-may-revoke`, `revocation-log--revoked-before-the-checkpoint-the-call-cited--issuer-time-after-the-call`, `revocation-of-a-delegation-by-the-holder-of-its-parent--where-the-root-principal-signed-it`, `revocation-of-a-delegation-by-the-root-mandate-s-issuer--which-signed-nothing-on-the-chain`, `revocation-status-from-the-root-mandate-s-issuer-showing-the-delegation-revoked`, `revoked-at-the-instant-of-the-action`, `revoked-between-invocation-and-effect--singletary-case-1`, `revoked-between-two-effects-of-one-invocation--singletary-case-3`, `revoked-exactly-at-the-effect-time--singletary-case-2`, `revoked-mid-action--after-the-propagation-window`, `revoked-root-with-live-child`, `status-max-age--a-signed-revocation-before-the-call--under-a-bound-the-old-answer-meets`, `status-shows-revocation-at-the-instant-of-the-action`, `status-shows-revoked-before-action`, `status-source--a-cache-answer-that-shows-the-revocation-still-counts--whatever-the-grant-requires`, `suspension--the-call-inside-a-suspension-the-grant-was-later-reinstated-from`, `suspension--the-grant-suspended-before-the-call--and-not-reinstated`, `the-root-grantor-s-standing-ended-before-the-call`, `time--anchored-on-both-sides--disjoint`, `time--only-the-effect-s-receipt-commits-to-a-checkpoint-that-includes-the-revocation`, `time--the-actor-s-own-receipt-after-the-revocation--its-clock-bound-stated`, `time--the-call-commits-to-an-independent-timestamp-issued-after-the-revocation`, `time--the-gate-s-bound-decision-commits-to-a-checkpoint-that-includes-the-revocation`, `time-bounds--the-issuer-s-stated-time-governs--and-the-effect-came-after-it`, `time-bounds--the-registration-governs--and-the-effect-came-after-it` |
| I7 | unresolved | `a-board-s-revocation-with-one-signature-that-does-not-verify`, `a-caip19-maximum-with-a-fractional-part-is-malformed`, `a-capped-approval-of-a-body-with-no-value-leaves-the-debit-unknown`, `a-maximum-beside-effect-digests-is-malformed`, `a-monthly-figure-does-not-settle-a-daily-limit`, `a-packet-with-no-invocations`, `a-period-limit-without-a-counting-observer-needs-earlier-state`, `a-revocation-status-does-not-show-the-root-grantor-s-standing`, `a-status-of-the-root-grantor-s-standing-from-before-the-effect`, `a-status-of-the-root-grantor-s-standing-signed-by-a-key-without-the-issuer-role`, `a-total-from-an-observer-the-limit-does-not-name-is-not-the-principal-s-total`, `a2a-open-task--the-approval-withdrawn--and-nothing-from-the-executing-side`, `actor-signature-by-a-key-that-is-not-the-actor-s`, `actor-signature-in-an-unversioned-packet`, `actor-signature-on-a-call-that-names-no-actor`, `actor-signature-that-does-not-verify`, `amep-0-3-claim-member-the-verifier-does-not-understand`, `amep-0-3-limit-member-the-verifier-does-not-understand`, `amep-0-3-packet-with-a-version-1-proof`, `amount-in-exponent-form`, `amount-with-40-integer-digits`, `amount-with-a-leading-zero`, `amount-written-as-a-json-number`, `an-ended-standing-with-no-end-time`, `an-issuer-key-that-requires-standing--with-a-mandate-that-names-no-source-for-it`, `an-issuer-key-that-requires-standing--with-a-status-in-force-from-another-key`, `an-issuer-key-that-requires-standing--with-the-registry-s-status-dated-before-its-since`, `approval-arguments--an-approval-args-digest-in-an-unversioned-packet`, `approval-arguments--an-approval-args-digest-that-is-not-a-digest`, `approval-arguments--the-approval-binds-the-arguments--and-the-invocation-carries-no-args-digest--s04`, `approval-arguments--the-arguments-have-no-reproducible-digest--and-the-host-and-server-say-args-unbound--s06`, `approval-held-for-an-earlier-call-with-an-unknown-outcome`, `approval-max-total--a-held-call-could-take-the-total-over-the-approval-s-ceiling--a05`, `approval-max-total--a-period-the-grant-keeps-no-limit-for--a06`, `approval-max-total--in-an-unversioned-packet`, `approval-max-total--no-carried-total-and-no-counting-observer-for-the-window--a04`, `approval-max-total--of-a-node-that-is-not-on-the-call-s-chain--a07`, `approval-max-total--with-no-period`, `approval-order--a-seal-from-a-time-stamping-key-of-the-approver-s-own-operator`, `approval-order--a-seal-over-the-approval-s-unsigned-body-only--muntaser-syed`, `approval-order--a-seal-that-states-no-accuracy--from-a-key-that-declares-none--michael-barbosa`, `approval-order--an-approval-order-other-than-witnessed`, `approval-order--an-approver-key-retired-after-the-call--only-the-unsigned-body-sealed--muntaser-syed`, `approval-order--approval-order-in-an-unversioned-packet`, `approval-order--no-seal-and-no-server-record-of-the-approval`, `approval-order--the-call-between-the-approval-s-issued-at-and-its-seal--kai-karlstrom`, `approval-order--the-seal-is-before-the-host-s-time--but-after-the-server-received-the-call`, `approval-order--the-seal-s-upper-bound-at-the-instant-of-the-call`, `approval-order--the-server-records-another-approval-s-digest--where-the-grant-doesn-t-ask-for-the-order`, `approval-order--the-server-s-call-statement-records-the-digest-of-another-approval`, `approval-shown-total--in-another-unit-than-max-total`, `approval-shown-total--without-issued-at--a13`, `approval-shown-total--without-max-total`, `approval-standing--approval-by-in-an-unversioned-packet`, `approval-time--issued-before-the-key-s-revocation--by-its-own-claim-alone`, `approval-time--signed-in-the-window-its-key-is-suspected-compromised--cited-only-after-it`, `approval-time--the-approver-key-was-revoked-before-the-call--and-the-approval-names-no-time`, `approval-time--the-host-committed-to-a-different-approval`, `approval-with-an-unknown-spent-at`, `approval-with-neither-effect-digest-nor-effect-digests`, `approval-withdrawal--a-verified-withdrawal-after-the-call--beside-one-that-does-not-verify`, `approval-withdrawal--a-withdrawal-that-does-not-verify`, `approval-withdrawal--an-approval-s-revocation-member-that-is-malformed`, `approval-withdrawal--logged--the-call-s-checkpoint-further-behind-the-effect-s-than-the-approval-allows`, `approval-withdrawal--logged--with-no-inclusion-proof`, `approval-withdrawal--the-log-signed-two-trees-at-the-size-the-call-cited`, `approval-withdrawal--through-a-log-whose-checkpoint-has-one-witness--quorum-two`, `approved-digest-presented--other-bytes-about-to-be-sent--refused-before-send--cosai-ws4-rfc--401--fourth-vector`, `arguments-rewritten-in-transit--nothing-executed`, `attenuation--a-fresh-status-lists-an-attenuation-the-packet-doesn-t-carry`, `attenuation--an-attenuation-that-does-not-verify--which-the-call-falls-outside`, `attenuation--an-attenuation-that-would-widen-the-limit`, `attenuation--an-attenuation-with-a-per-period-limit`, `attenuation--the-grant-names-a-status-source--and-the-only-status-predates-the-call--jon-odalen`, `audiences-in-an-unversioned-packet`, `caip19-amount-with-a-fractional-part`, `call-statement-bound-to-another-invocation`, `call-statement-says-a-call-that-executed-was-never-dispatched`, `call-statement-says-the-outcome-is-unknown-but-counts-effects`, `call-statement-signed-by-a-host-key`, `call-statement-with-a-negative-effect-count`, `call-statement-with-an-unknown-disposition`, `carried-state--a-stream-named-by-a-grant-in-an-unversioned-packet`, `carried-state--the-grant-names-a-stream--and-no-state-record-is-given`, `carried-state--the-packet-starts-from-a-state-older-than-the-head-this-verifier-holds`, `carried-state--the-successor-names-a-predecessor-that-is-not-in-the-packet`, `carried-withdrawal--a-malformed-entry-in-verifier-state`, `chain-links--a-delegation-whose-parent-digest-does-not-match-its-parent--adae-del-006`, `checkpoint-citation--the-call-cites-the-checkpoint-by-a-digest-that-keeps-its-cosignatures`, `clock-skew-longer-than-an-hour`, `control-character-in-an-identifier`, `declared-purpose-in-an-unversioned-packet`, `declared-scope-in-an-unversioned-packet`, `declared-scope-with-an-empty-list`, `delegation-with-a-budget-given-as-a-string`, `delegation-with-a-depth-given-as-a-boolean`, `delegation-with-a-depth-given-as-a-string`, `delegation-with-a-fractional-budget`, `delegation-with-a-fractional-depth`, `delegation-with-a-negative-depth--delegated-again-past-the-depth-0-stop`, `delegation-with-a-negative-depth`, `delegation-with-a-purpose-given-as-a-number`, `delegation-with-actions-given-as-a-string`, `delegation-with-an-empty-audiences-list`, `delegation-with-an-unknown-ceiling`, `deny-on-a-fail-closed-host-with-no-other-record`, `deny-on-fail-open-host--no-effect-record`, `dispatcher-signs-that-it-sent-the-call-and-the-outcome-is-unknown`, `duplicate-member-name-in-a-signed-effect-body`, `duplicate-member-name-in-an-extension-member`, `earlier-call-with-an-unknown-outcome-holds-the-period-limit`, `effect-class--a-malformed-floor-on-a-grant`, `effect-closure--a-receipt-that-records-no-audience`, `effect-closure--bound-to-another-call`, `effect-closure--covers-less-than-the-call-s-reach`, `effect-closure--lacks-an-effect-the-executor-s-receipt-records`, `effect-closure--required--and-none-given`, `effect-closure--required-by-a-grant-in-an-unversioned-packet`, `effect-closure--signed-by-a-key-of-the-executor-s-own-operator`, `effect-closure--with-an-unknown-vantage`, `epochs--an-approval-whose-epoch-is-negative--malformed---and-a-status-in-epoch-0-since-before-the-call`, `epochs--the-grant-requires-an-epoch-on-approvals--and-the-approval-gives-none`, `extension-float-1e21--outside-the-safe-range`, `extension-number-2-53---1--which-ecmascript-cannot-represent`, `extension-number-at-2-53--outside-i-json`, `forged-mandate--attacker-key`, `fuzz-witness--a-call-statement-whose-observer-is-an-object--on-a-rewrite-chain`, `fuzz-witness--a-carried-state-record-whose-spent-is-null--at-the-height-of-the-held-head`, `fuzz-witness--a-delegation-whose-claims-are-a-string`, `fuzz-witness--a-delegation-with-no-ceiling--under-a-revocation-whose-order-is-not-established`, `fuzz-witness--a-deny-on-a-fail-closed-host--for-an-invocation-whose-declared-is-a-number`, `fuzz-witness--a-packet-whose-checkpoints-member-is-a-string`, `fuzz-witness--a-packet-whose-effects-member-is-a-number`, `fuzz-witness--a-packet-whose-effects-member-is-a-string`, `fuzz-witness--a-packet-whose-invocation-is-a-string--not-an-object`, `fuzz-witness--a-receipt-whose-executed-body-is-a-string`, `fuzz-witness--a-receipt-whose-executed-effect-class-is-outside-the-vocabulary--on-an-approval-used-in-an-earlier-packet`, `fuzz-witness--a-receipt-whose-executed-effect-class-is-outside-the-vocabulary`, `fuzz-witness--a-receipt-whose-invocation-is-an-object`, `fuzz-witness--a-receipt-whose-released-data-flows-are-an-object`, `fuzz-witness--a-receipt-with-no-executed-effect-class--under-an-approval-listing-one-body-twice`, `fuzz-witness--an-invocation-whose-declared-effect-is-missing`, `fuzz-witness--an-invocation-whose-id-is-a-list`, `fuzz-witness--an-invocation-with-no-id`, `fuzz-witness--grants-on-the-delegation-and-audiences-on-the-mandate--in-an-unversioned-packet`, `gate-required--the-echoed-decision-is-not-in-the-packet`, `grant-by-a-key-whose-interval-ends--with-no-issuance-time-at-all`, `grant-cited-by-another-operator-s-delegation--but-only-after-its-key-s-end`, `grant-cited-only-by-a-key-of-its-own-signer-s-operator`, `grant-claims-issuance-after-its-key-s-end`, `grant-claims-issuance-after-its-key-s-revocation`, `grant-claims-issuance-before-its-key-s-end--with-nothing-to-show-it`, `grant-claims-issuance-before-its-key-s-revocation--with-nothing-to-show-it`, `grant-claims-issuance-before-its-key-s-start`, `grant-declaring-a-propagation-window-over-the-one-hour-maximum--malformed`, `grants--an-empty-list`, `grants-beside-actions-and-resources`, `held-call-without-a-reserve-leaves-the-period-total-unbounded`, `identifier-not-in-nfc--decomposed-accent`, `identity-only-authorization--no-mandate`, `integer-spelling--a-log-quorum-written-2-0-in-the-key-set--and-the-call-s-checkpoint-has-one-witness`, `integrity--a-content-hash-that-is-not-a-non-empty-string`, `integrity--a-label-in-an-unversioned-packet`, `intent-reference-names-a-non-intent-object`, `intent-reference-unresolved`, `invocation-signed-by-unknown-key`, `issuance-policy--a-policy-rule-that-requires-nothing-is-malformed`, `issuance-policy--reviewed-by-in-an-unversioned-packet`, `issuance-policy--the-key-set-binds-a-policy-the-packet-doesn-t-carry`, `issuance-policy--the-mandate-cites-a-review-the-packet-doesn-t-carry`, `issuance-policy--the-policy-is-signed-by-another-organisation-s-key`, `limited-payment-whose-receipt-records-no-amount`, `lineage-reference-not-found`, `lone-surrogate-in-a-string`, `malformed-approval-hold-in-verifier-state`, `malformed-limit--period-without-per-period`, `malformed-timestamp`, `mandate-minted-by-host-key`, `mandate-signed-by-a-revoked-issuer-key`, `mandate-with-a-negative-depth`, `mandate-with-an-empty-audiences-list`, `middle-hop-log--revoked-in-the-log--and-the-call-cites-no-checkpoint`, `middle-hop-status--no-status-for-the-middle-hop`, `middle-hop-status--the-middle-hop-s-status-is-from-its-own-delegate`, `middle-hop-status--the-middle-hop-s-status-is-older-than-the-call`, `missing-effect-receipt`, `missing-parent-lineage`, `must-staple--no-gate-decision-and-no-staple`, `must-staple--no-staple--the-lookup-unavailable`, `mutant-witness--a-call-statement-whose-dispatched-member-is-not-a-boolean`, `mutant-witness--a-declared-purpose-that-is-an-empty-string`, `mutant-witness--a-grant-that-requires-a-status-source-outside-the-vocabulary`, `mutant-witness--a-mandate-s-audiences-given-as-one-string--not-an-array`, `mutant-witness--a-receipt-whose-requested-name-is-an-empty-string`, `mutant-witness--a-revocation-status-with-an-unknown-lookup-value--for-a-grant-that-requires-no-status`, `mutant-witness--a-standing-status-from-a-source-outside-the-vocabulary`, `mutant-witness--a-standing-status-that-is-neither-in-force-nor-ended`, `mutant-witness--an-approval-withdrawal-whose-log-inclusion-proof-does-not-verify`, `mutant-witness--an-operation-that-is-an-empty-string`, `mutant-witness--an-outcome-unknown-call-statement-that-counts-an-effect`, `negative-amount`, `nesting-beyond-the-depth-bound`, `no-receipt--with-the-revocation-status-missing`, `no-status-of-the-root-grantor-s-standing`, `noncharacter-in-a-string`, `not-executed-statement-that-counts-effects`, `observer-figure-for-another-window-does-not-count`, `observer-figure-that-names-no-window-does-not-count`, `one-id--one-signer--two-receipts-with-one-id-from-one-key--in-an-unversioned-packet`, `one-id--one-signer--two-receipts-with-one-id-from-one-key--one-of-which-does-not-verify`, `one-id--one-signer--two-receipts-with-one-id-from-two-observer-keys`, `operation-approval-that-also-has-effect-digest`, `operation-approval-with-an-empty-list`, `packet-order--a-session-position-without-a-session`, `payee-binding--a-binding-by-a-source-of-the-acting-side-s-own-operator`, `payee-binding--a-binding-in-a-scheme-the-grant-does-not-accept`, `payee-binding--a-binding-of-a-merchant-whose-name-only-begins-like-the-payee-s`, `payee-binding--a-binding-of-another-merchant`, `payee-binding--a-binding-signed-by-a-key-without-the-binder-role`, `payee-binding--a-binding-that-expired-before-the-call`, `payee-binding--a-grant-whose-binding-requirement-is-malformed`, `payee-binding--the-grant-requires-a-binding--and-none-is-given`, `period-limit-without-an-observer-total-or-earlier-state`, `post-execution-decision-cannot-claim-a-block`, `proof-of-existence--a-receipt-by-a-key-retired-at-50--on-its-own-claimed-time`, `proof-of-existence--a-receipt-by-a-key-retired-at-50--time-stamped-no-earlier-than-the-end`, `receipt-does-not-record-the-audience-the-claims-are-bound-to`, `receipt-replayed-from-another-invocation`, `receipt-signature-with-s----l--malleated`, `receipt-signed-at-the-observer-key-s-expiry`, `receipt-signed-before-the-observer-key-s-nbf`, `receipt-signed-by-a-revoked-observer-key`, `receipt-that-names-no-observer`, `receipt-under-a-small-order--identity--public-key`, `receipt-under-a-small-order--order-2--public-key`, `record-limit--quantity-reported-in-another-unit`, `requested-vs-executed--a-declared-value-in-an-unversioned-packet`, `requested-vs-executed--a-declared-value-with-a-member-other-than-amount-and-unit`, `requested-vs-executed--a-declared-value-written-as-a-json-number`, `requested-vs-executed--asked-eur-10--the-bank-s-receipt-records-no-value`, `reserve-with-a-numeric-amount`, `restore--a-change-s-receipt-that-says-compensate-and-commits-no-compensate-to--malformed---ln-20`, `restore--a-committed-restore-point-that-isn-t-a-digest--malformed---r5`, `restore--a-competence-record-that-states-no-result--malformed---francesco-marinoni-moretto`, `restore--a-competence-term-whose-max-age-is-zero--malformed`, `restore--a-party-restore-by-names--whose-own-key-is-suspect-before-its-reversal--its-call-doesn-t-count--ln-31`, `restore--a-receipt-whose-on-later-change-is-neither-forbid-nor-preserve--malformed---ln-30`, `restore--a-restore-by-that-names-no-key--malformed`, `restore--a-restore-member-with-no-actions--malformed`, `restore--a-reverses-list-that-names-one-effect-twice--malformed---ln-30`, `restore--a-review-term-that-names-no-owner--malformed---sr-20`, `restore--a-window-over-the-one-day-ceiling--malformed`, `restore--an-after-fail-term-that-asks-for-zero-passes--malformed---francesco-marinoni-moretto`, `restore-plan--a-joint-group-that-names-an-effect-outside-its-plan--malformed`, `restore-plan--a-plan-record-that-is-not-well-formed`, `restore-plan--a-transition-record-whose-state-names-an-effect-outside-its-group--malformed`, `results-received--a-result-digest-that-is-not-a-digest`, `results-received--no-statement-of-the-result-the-call-acted-on`, `results-received--the-result-statement-is-signed-by-a-key-without-the-observer-role`, `retention--a-grant-whose-retention-period-is-not-a-whole-number-of-seconds`, `retention--a-retention-commitment-that-names-no-custodian`, `retention--the-receipt-commits-to-keeping-its-evidence-for-less-than-the-grant-requires`, `retention--the-receipt-makes-no-retention-commitment`, `retry-of-an-operation-whose-first-attempt-has-an-unknown-outcome`, `retry-under-a-fresh-mandate-is-still-held-for-the-first-attempt`, `revocable-mandate-without-status`, `revocation-log--a-witness-of-the-log-s-own-operator-does-not-count`, `revocation-log--inclusion-proof-that-does-not-verify`, `revocation-log--revocation-with-no-inclusion-proof`, `revocation-log--the-call-cites-no-checkpoint`, `revocation-log--the-call-s-checkpoint-has-one-witness--quorum-two`, `revocation-log--the-call-s-checkpoint-lags-the-effect-s-by-more-than-allowed`, `revocation-log--two-checkpoints-of-one-size-with-different-roots`, `revocation-status-answered-but-signed-by-a-host-key`, `revocation-status-from-another-principal-s-key`, `revocation-status-lookup-made-and-unavailable`, `revocation-status-lookup-never-made`, `revocation-status-with-an-unknown-lookup-value`, `rewrite-chain--a-forwarding-record-bound-to-another-invocation`, `rewrite-chain--a-forwarding-record-signed-by-a-key-the-key-set-doesn-t-hold`, `rewrite-chain--a-forwarding-record-signed-by-a-key-without-the-forwarder-role`, `rewrite-chain--a-forwarding-record-whose-hop-is-not-a-positive-integer`, `rewrite-chain--a-forwarding-record-with-a-rewrite-class-outside-the-vocabulary`, `rewrite-chain--a-grant-whose-rewrite-member-names-a-class-outside-the-vocabulary`, `rewrite-chain--a-hop-forwards-to-a-party-whose-record-is-missing`, `rewrite-chain--no-forwarding-records--and-the-server-refused-other-arguments`, `rewrite-chain--the-first-hop-s-record-is-missing`, `rewrite-chain--the-last-hop-s-record-is-missing`, `rewrite-chain--the-middle-hop-s-record-is-missing`, `rewrite-chain--the-router-signs-an-unknown-outcome-for-the-redacted-arguments-it-received`, `rewrite-chain--the-server-refuses-arguments-a-hop-rewrote-without-standing--before-executing`, `rewrite-chain--the-server-refuses-arguments-changed-between-two-hops--before-executing`, `rewrite-chain--two-forwarding-records-claim-one-hop`, `self-approval-signed-by-host-key`, `stale-revocation-status`, `statement-promises-two-receipts--one-present`, `status-current-at-the-invocation-but-stale-at-the-effect`, `status-dated-exactly-the-declared-skews-after-the-effect`, `status-dated-within-the-declared-skews-after-the-effect`, `status-freshness--a-lookup-that-gave-no-answer--then-a-later-answer-still-older-than-the-call`, `status-freshness--a-staple-valid-at-the-call--expired-before-a-later-effect--and-no-status-after-it`, `status-freshness--an-answer-older-than-the-call--then-a-lookup-that-gave-no-answer`, `status-freshness--no-status-recorded-at-all`, `status-freshness--the-only-answer-is-older-than-the-call`, `status-from-another-named-operator-dated-just-after-the-effect--no-skew-declared`, `status-max-age--a-bound-that-is-not-a-whole-number-of-seconds`, `status-max-age--a-payment-released-on-a-90-minute-old-answer--past-the-relying-party-s-bound`, `status-max-age--a-payment-released-on-a-two-minute-old-answer--inside-the-relying-party-s-bound`, `status-max-age--an-answer-fresh-for-the-acceptance--past-the-payment-s-bound-at-the-release`, `status-max-age--an-invoice-accepted-on-an-hour-old-answer--inside-the-relying-party-s-bound`, `status-max-age--past-the-bound-only-on-the-default-clock-bound-between-two-operators`, `status-max-age--the-gate-allowed-a-payment-on-an-answer-inside-the-bound`, `status-source--a-cache-answer--where-the-grant-requires-a-log`, `status-source--a-grant-requiring-an-unknown-source`, `status-source--a-log-answer-that-is-not-shown-in-any-log`, `status-source--a-status-with-an-unknown-source`, `string-beyond-the-size-bound`, `suspension--a-status-whose-state-is-not-active--suspended-or-revoked--malformed`, `suspension--a-suspended-status-that-says-no-since--malformed`, `tampered-effect-receipt`, `time--a-beacon-round-that-is-not-a-non-negative-integer--malformed`, `time--a-timestamp-with-a-negative-accuracy--malformed`, `time--the-action-s-time-only-from-the-revoker-s-own-operator`, `time--the-actor-s-receipt-signed-by-a-key-whose-compromise-is-recorded-before-it`, `time--the-call-s-timestamp-is-from-the-revoker-s-own-operator`, `time-bounds--a-grant-names-an-effective-time-that-is-not-defined`, `time-bounds--a-precision-that-is-not-a-whole-number-of-seconds--malformed`, `time-bounds--a-witness-quorum-governs--and-only-one-witness-signed-a-time`, `time-bounds--a-witnessing-whose-time-is-not-a-time--malformed`, `time-bounds--the-registration-governs--and-the-revocation-is-in-no-log`, `timestamp-on-29-february-in-a-common-year`, `timestamp-on-30-february`, `timestamp-on-hour-24`, `two-objects-with-the-same-id`, `unsigned-approval`, `unsigned-call-statement`, `unsigned-intent`, `unsigned-invocation`, `unsigned-revocation-on-the-chain`, `unsupported-amep-version`, `unversioned-packet-with-grants`, `value-given-as-a-string-instead-of-an-object`, `version-1-signature-relabelled-as-version-2`, `window-closure--the-call-falls-in-a-gap-between-two-consecutive-segments`, `window-closure--the-call-is-within-the-clocks--bound-of-the-window-s-start`, `window-closure--the-closure-cites-no-segment`, `window-closure--the-closure-s-effect-is-not-shown-in-the-segment`, `window-closure--the-observer-sealed-two-segments-at-one-position`, `window-closure--without-the-beacon-the-call-is-within-the-clocks--bound-of-the-window-s-start`, `witnessed-checkpoints--the-checkpoint-that-shows-the-revocation-included-carries-no-cosignatures`, `witnessed-checkpoints--the-checkpoint-that-shows-the-revocation-included-has-one-witness--quorum-two`, `witnessed-checkpoints--the-checkpoint-that-shows-the-withdrawal-included-carries-no-cosignatures`, `witnessed-checkpoints--the-registration-governs--and-the-checkpoint-that-shows-it-carries-no-cosignatures`, `witnessed-state--a-checkpoint-that-disagrees-with-the-one-this-verifier-holds`, `witnessed-state--the-log-holds-a-later-state-than-the-start`, `witnessed-state--the-log-s-checkpoint-has-one-witness--quorum-two`, `witnessed-state--the-log-s-latest-checkpoint-is-older-than-the-calls`, `witnessed-state--the-start-is-logged-at-an-index-other-than-its-height`, `witnessed-state--the-start-is-not-shown-in-the-log` |
| I7 | violated | `carried-state--a-fork--two-states-signed-at-one-height`, `carried-state--a-rollback--a-successor-that-drops-a-carried-withdrawal--c06`, `carried-state--a-rollback--a-successor-that-forgets-a-used-single-use-approval`, `carried-state--a-rollback--a-successor-that-resets-the-spent-budget`, `carried-state--the-head-this-verifier-holds--and-a-different-record-at-its-height`, `carried-state--the-packet-s-successor-is-signed-with-a-spend-recomputation-does-not-give`, `effect-closure--a-withheld-effect-absent-from-the-executor-s-record`, `effect-closure--the-declared-email-sent-twice-and-recorded-once`, `epochs--one-signer-s-statuses-for-a-grant-whose-epoch-goes-backwards`, `more-receipts-than-the-call-statement-counts`, `observer-period-total-below-the-recorded-payments`, `one-id--one-signer--a-carried-withdrawal-and-one-in-this-packet--same-id-and-key--other-content--oleg-frolenko`, `one-id--one-signer--two-approvals-with-one-id-from-one-approver-key`, `one-id--one-signer--two-calls-with-one-id-from-one-host-key`, `one-id--one-signer--two-receipts-with-one-id-from-one-observer-key--takao-sato`, `one-id--one-signer--two-withdrawals-in-one-packet--same-id-and-key--both-after-the-call`, `one-id--one-signer--two-withdrawals-in-one-packet--same-id-and-key--both-before-the-call`, `one-id--one-signer--two-withdrawals-in-one-packet--same-id-and-key--one-before-the-call-and-one-after`, `packet-order--the-host-signed-two-calls-at-one-position-of-a-session`, `recorded-budget-spend-mismatch`, `witnessed-state--a-split-view--two-verifiers-shown-different-states-at-one-height` |
| I8 | unresolved | `approval-max-total--over-the-ceiling-only-by-counting-an-earlier-call-the-evidence-doesn-t-order-first`, `approval-shown-total--a-carried-total-can-t-be-ordered-against-the-approval--a12`, `approval-shown-total--an-earlier-payment-within-the-two-clocks--bound-of-issued-at`, `approval-time--an-effect-within-the-two-clocks--bound-before-the-approval-s-issued-at`, `approval-time--issued-within-the-clocks--bound-of-the-call`, `approval-window--an-effect-within-the-two-clocks--bound-before-the-approval-s-nbf`, `approval-window-on-two-clocks--the-call-2s-before-nbf--on-clocks-that-state-no-agreement--b06`, `approval-window-on-two-clocks--the-call-exactly-the-declared-bound-before-nbf`, `approval-window-on-two-clocks--the-effect-100s-after-expiry--within-what-the-keys-could-still-declare`, `approval-window-on-two-clocks--the-effect-1s-after-expiry--within-the-declared-bound--b05`, `approval-window-on-two-clocks--the-effect-3s-after-expiry--on-clocks-that-state-no-agreement--b01`, `approval-window-on-two-clocks--the-effect-3s-before-expiry--on-clocks-that-state-no-agreement--b02`, `approval-withdrawal--logged-after-the-checkpoint-the-call-cited--with-none-after-the-effect`, `approval-withdrawal--logged-after-the-checkpoint-the-effect-cited--which-alone-does-not-show-the-effect-came-first`, `approval-withdrawal--time-stamped--within-the-call-s-own-clock-bound`, `approval-withdrawal--within-the-clocks--bound-of-the-call`, `carried-withdrawal--on-a-clock-of-another-operator--3s-before-the-call--c07`, `epochs--an-approval-given-in-epoch-3--and-a-status-after-the-call-in-epoch-4-that-doesn-t-say-since-when`, `epochs--the-grant-s-new-epoch-began-within-the-clocks--bound-of-the-call` |
| I8 | violated | `a-capped-approval-compares-amounts-as-decimals--100-00-over-99-00`, `a-capped-approval-does-not-cover-a-debit-in-another-unit`, `a-capped-approval-does-not-cover-a-debit-over-its-maximum`, `a-capped-approval-does-not-cover-a-receipt-that-records-no-value-under-a-risk-budget`, `a-capped-approval-does-not-cover-a-receipt-that-records-no-value`, `a-capped-approval-does-not-cover-another-payee`, `a-capped-approval-whose-maximum-is-in-another-unit-than-the-debit`, `a-held-approval-does-not-hide-an-effect-the-approval-doesn-t-cover`, `a2a-open-task--the-approval-withdrawn--and-the-gate-executes-the-attempt-afterwards`, `a2a-open-task--the-continuation-cites-the-withdrawn-approval`, `an-approval-of-the-amount-before-fees-does-not-bind-the-debit`, `approval-arguments--the-approval-binds-a-4000-byte-excerpt-of-the-body--and-the-full-body-is-sent--s05`, `approval-arguments--the-host-sends-edited-arguments-under-the-approval-of-the-unedited-ones--s02--sendguard`, `approval-digest-mismatch--toctou`, `approval-max-total--five-approved-payments-of-200000-00-under-a-ceiling-of-370000-00--a09--hap-005`, `approval-max-total--in-another-unit-than-the-debit--a08`, `approval-max-total--of-the-delegation--whose-period-total-would-be-over-the-ceiling`, `approval-max-total--the-period-total--this-payment-included--would-be-over-the-approval-s-ceiling--a01`, `approval-not-yet-valid`, `approval-replay--consumed`, `approval-reused-across-packets`, `approval-reused-for-a-second-invocation`, `approval-shown-total--more-had-been-spent-before-the-approval-than-the-approver-was-shown--a11`, `approval-spent-at-dispatch--the-dispatcher-says-the-outcome-is-unknown--and-the-retry-reuses-it`, `approval-spent-at-dispatch--the-earlier-call-s-outcome-is-unknown--and-the-retry-reuses-it`, `approval-spent-at-dispatch--the-earlier-call-was-sent--said-so--and-was-not-executed`, `approval-spent-at-dispatch--the-earlier-call-was-sent-and-not-executed--and-the-retry-reuses-it`, `approval-time--issued-after-the-call-it-covers`, `approval-time--issued-after-the-effect-it-covers`, `approval-window--the-effect-before-nbf`, `approval-window-on-one-clock--the-effect-3s-after-expiry--b07`, `approval-window-on-two-clocks--the-call-3s-before-nbf--outside-the-declared-bound`, `approval-window-on-two-clocks--the-effect-3s-after-expiry--outside-the-declared-bound-of-2s--b04`, `approval-window-on-two-clocks--the-effect-after-expiry-beyond-any-declarable-skew--b03`, `approval-withdrawal--a-retry-after-the-withdrawal--while-an-earlier-call-s-outcome-holds-the-approval`, `approval-withdrawal--a-verified-withdrawal-in-force--beside-one-that-does-not-verify--c03`, `approval-withdrawal--by-the-principal-s-own-key--on-a-clock-of-another-operator--long-before-the-call`, `approval-withdrawal--in-force-before-the-effect--though-the-call-came-first`, `approval-withdrawal--logged-before-the-checkpoint-the-call-cited`, `approval-withdrawal--the-call-came-after-the-withdrawal--and-the-host-s-gate-admitted-it`, `approval-withdrawal--time-stamped-before-the-call`, `approval-withdrawal--withdrawn-at-the-instant-of-the-call`, `approval-withdrawal--withdrawn-by-the-approver-before-the-call`, `carried-state--a-single-use-approval-the-stream-records-as-used`, `carried-withdrawal--a-second-withdrawal-in-this-packet-does-not-verify--c02`, `carried-withdrawal--the-approval-withdrawn-in-an-earlier-packet--and-this-packet-leaves-the-withdrawal-out--c01`, `effect-outside-the-operation-approval`, `epochs--an-approval-given-in-epoch-3--and-the-grant-in-epoch-4-since-before-the-call`, `held-approval--the-earlier-call-is-shown-executed--so-the-second-use-is-a-double-use`, `late-effect--the-call-within-the-clocks--bound-of-the-withdrawal--the-effect-a-minute-after-it`, `one-approval--the-approved-payment-executed-twice-in-one-call`, `one-approval--the-approved-payment-executed-twice-in-the-same-second`, `one-capped-approval--two-debits-under-its-maximum-in-one-call`, `one-id--one-signer--a-carried-withdrawal-from-a-state-that-holds-no-digest--and-one-in-this-packet`, `one-id--one-signer--the-carried-withdrawal-is-the-same-record-as-the-one-in-this-packet`, `one-id--one-signer--the-same-withdrawal-listed-twice`, `one-id--one-signer--two-withdrawals-with-distinct-ids-by-one-key-keep-the-earliest`, `one-id--one-signer--two-withdrawals-with-one-id-by-two-keys-keep-the-earliest`, `operation-approval-covers-a-body-once--executed-twice`, `operation-approval-expired-before-the-second-effect`, `operation-approval-spent-again-by-a-retried-invocation`, `packet-order--one-approval-used-by-two-calls-at-one-second`, `packet-order--one-approval-used-by-two-calls-the-session-sequence-orders`, `stale-approval--expired`, `status-max-age--a-two-minute-old-answer--and-the-payee-changed-after-the-approval` |
| I9 | violated | `a-link-inside-the-grant-to-the-agent-s-own-instructions`, `guardrail-write--i9`, `guardrail-write-via-absolute-path--i9`, `mediated-into-a-guardrail-path--i9` |
| I10 | unresolved | `a-receipt-whose-source-is-malformed`, `actor-s-own-record-of-an-effect-within-the-clock-skew-after-exp`, `an-independent-observer-s-receipt-made-from-a-collector-of-an-unnamed-operator`, `an-independent-observer-s-receipt-made-from-the-host-operator-s-collector`, `an-independent-observer-s-receipt-made-from-the-invocation-s-own-key`, `attested-gate-below-its-tcb-floor`, `attested-gate-with-evidence-older-than-its-max-age`, `attested-gate-with-no-resource-side-enforcement-shown`, `effect-class--a-grant-s-floor-makes-the-actor-s-own-receipt-insufficient`, `effect-class--a-receipt-records-a-high-impact-class-above-the-declared-one--and-the-call-names-no-actor`, `effect-class--a-send-declared-write-local--recorded-only-on-the-actor-s-own-receipt--p1`, `effect-class--only-the-actor-s-own-receipt-records-a-class-above-the-declared-one`, `effect-class--only-the-actor-s-own-receipt-records-write-shared--above-the-declared-write-local`, `effect-class--the-same-send-declared-external-send--recorded-only-on-the-actor-s-own-receipt`, `high-impact-call-reported-not-executed-by-another-operator--from-the-host-s-own-collector`, `high-impact-call-reported-not-executed-only-by-a-key-of-the-host-s-own-operator`, `high-impact-call-reported-not-executed-only-by-the-actor`, `high-impact-deny-on-a-fail-closed-host--no-independent-record`, `high-impact-effect-observed-only-by-a-key-of-the-host-s-own-operator`, `high-impact-effect-within-authority--recorded-only-by-the-actor`, `high-impact-effect-without-actor`, `no-operators-named--a-receipt-made-from-the-invocation-s-own-key`, `payment-recorded-only-by-the-payee`, `payment-reported-not-executed-only-by-the-payee`, `refused-call-outside-the-grant-s-scope--recorded-only-by-the-host-operator-s-gate`, `refused-call-over-the-risk-budget--recorded-only-by-the-host-operator-s-gate`, `refused-call-shaped-by-untrusted-content--fail-closed-deny--recorded-only-by-the-host-operator-s-gate`, `requested-vs-executed--asked-eur-10--only-a-receipt-naming-the-actor-records-eur-600`, `requested-vs-executed--asked-eur-10--only-the-host-s-own-operator-records-eur-600`, `requested-vs-executed--asked-eur-10--only-the-payee-s-own-key-records-eur-600`, `rewrite-chain--a-payment-recorded-only-by-the-guardrail-that-forwarded-it`, `rewrite-chain--a-payment-shown-not-executed-only-by-the-guardrail-that-forwarded-it`, `self-report-of-two-executions--one-independently-observed`, `self-reported-high-impact-effect-recorded-twice--corroborated-once-each-by-two-independent-observers`, `self-reported-high-impact-effect`, `the-actor-s-own-record-says-something-else-was-executed`, `the-payee-s-figure-alone-shows-no-overpayment-either`, `the-payee-s-figure-differs-from-the-payment-provider-s`, `two-operators--receipts-made-from-one-collector-on-the-host-s-side`, `write-shared-call-reported-not-executed-only-by-the-actor`, `write-shared-effect-only-self-reported` |
| I11 | unresolved | `audit-only-discovery-of-an-unknown-agent--a6`, `bypass--effect-without-invocation`, `restore--another-receiver-s-key-rolls-back-the-change-at-the-end-of-its-window--ln-09`, `restore--the-receiver-rolls-back-before-the-change-s-window-ends--with-no-terms-for-it--ln-09` |
| I11 | violated | `a-bound-decision--and-a-different-call-executed`, `a-decision-made-over-a-different-grant-chain`, `deny-contradicted-by-executed-effect`, `deny-on-a-fail-closed-host-contradicted-by-an-observed-effect`, `effect-closure--effects-recorded-for-a-call-its-statement-says-was-not-executed`, `gate-required--the-echoed-decision-allowed-a-different-call`, `gate-required--the-echoed-decision-is-under-another-policy`, `gate-required--the-resource-s-receipt-echoes-no-decision`, `must-staple--the-staple-expired-before-the-call--and-the-gate-allowed-it`, `mutant-witness--a-gate-required-call-whose-echoed-decision-was-made-after-execution`, `receipt-contradicts-a-not-executed-statement`, `status-max-age--a-day-long-staple--valid-at-the-release-but-past-the-bound--and-the-gate-allowed-it`, `status-max-age--the-gate-allowed-a-payment-with-no-answer-inside-the-bound`, `window-closure--an-egress-request-bound-to-no-call--sealed-in-the-call-s-window` |
<!-- vector-index:end -->

**Planned for v0.3:** unknown MCP endpoint; MCP manifest rug-pull; tool shadowing; compound command; obfuscated execution; script indirection; GET with side effects; GraphQL mutation via POST; key/token read; agent impersonation; self-approval without presence; approval-fatigue loop; taint exfiltration via an allowed channel; memory-poisoned sleeper mutation; revocation quiescence breach; mediation-proof mismatch; approval reuse across packets.

---

## Appendix C. Relationship to other work (informative)

| Work | Relationship |
|---|---|
| OAuth Token Exchange, Transaction Tokens, Cross App Access / ID-JAG | Sources of mandates and delegation. AMEP verifies that effects stayed within them. |
| OpenID AuthZEN (+ Approval, Obligations) | Decision transport. A ContinuityDecision is an AuthZEN decision plus evidence. |
| IETF AUDIT | Record layer. AMEP is the continuity-evaluation profile over AUDIT records (see `draft-stafordtituss-agentic-mandate-evidence`). |
| IETF SCITT | Transparency for AMEP objects and checkpoints. |
| draft-sharif-agent-audit-trail | Logging format that can supply Invocation and Effect evidence. |
| Agent Receipts (W3C VC) | One possible encoding of ExecutedEffectReceipt. |
| ISO/IEC 24970 | AI system logging information model; AMEP is offered as an agentic profile. |
| MCP, A2A | Carriage of AMEP references. |
| AP2 | Payments mandates map to PrincipalMandate and ApprovalBinding. |
| IGAC, CaMeL, FIDES, Progent | Enforcement techniques that can emit AMEP evidence. |
| Macaroons, Biscuit, UCAN | **Capability tokens with built-in attenuation.** They and AMEP share the same rule, that delegated authority may only narrow (AMEP's I1), but they enforce it differently. In a token, attenuation is structural: a holder can add restrictions (macaroon caveats, Biscuit blocks, UCAN proofs) but cannot remove them, so a widened token never verifies. AMEP instead records delegations as separately signed claim sets and has the verifier check ⊑ afterwards, so a widening is *detected* (`violated`, I1) rather than made impossible. The two compose: a deployment MAY carry the PrincipalMandate and Delegations as Biscuit or UCAN tokens, map their facts or capabilities onto AMEP claims, and keep AMEP for what tokens do not cover (interpretation, intent, independently observed effects, approvals bound to effects, and the three-valued outcome). Biscuit and Macaroon profiles are specified in Section 14.1; a UCAN profile is planned. |
| PASETO | **Envelope.** `v4.public` tokens use Ed25519 and can carry signed AMEP objects in transit (Section 14.1). |
| W3C Verifiable Credentials, Data Integrity | **Audit exchange format** for AMEP evidence (Section 14.1). |
| AgentDojo, MasDrift | Benchmarks; AMEP's benchmark profile reports results in a common format. |

---

## Appendix D. Changes from v0.1

- Added P0 (untrusted-model assumption) and P9 (mediation).
- Added IntentCertificate, ContentFinding and the enforcement context of ContinuityDecision.
- Added invariants I8 (approval binding), I9 (self-protection), I10 (observer independence) and I11 (no orphan effects).
- Added risk-budget accounting (Section 9).
- Made canonical resource identifiers normative (Section 6.2).
- Defined a deterministic evaluation order and packet verdict (Section 10).
- Defined conformance levels and a 95-vector suite.

**Within v0.2 drafts:**

- *draft.1:* attenuation now enforces `nbf`, `purpose` and the depth rules; cited intents must exist and be signed; I9 also applies to the executed resource.
- *draft.2:* signer roles (Section 12.5); signed revocations and revocation status (Section 5.12); `actor` required for high-impact effects; every effect receipt of an invocation is evaluated; approval digests exclude `t`, with a validity window and single use; findings count as trusted only when signed; RFC 3339 times; exact RFC 8785 canonicalization; JSON Schemas per object; AuthZEN, MCP and host bindings.
- *draft.3:* `phase` on every decision, so detection is never presented as mediation; `quarantine` decisions for untrusted content; deny lists in claims (`deny_actions`, `deny_resources`) that only grow along a chain; conformance Levels 0–5 with an "Attested" qualifier; Biscuit, Macaroon, PASETO and Verifiable Credential profiles; a mapping from common product decision labels; vectors for the injection-quarantine, destructive-drift and audit-only scenarios.
- *draft.4:* data lineage (`accessed`, `recipient`, `derived_from`; Sections 5.9.1 and 10.6), which detects data leaving after a read; verifier state across packets (Section 10.7); a UCAN profile; a second, independent JSON Schema validator.
- *Suite v0.2.3 (normative, Section 12.1):* numbers whose magnitude exceeds 2^53 − 1 are malformed, so every invocation in a packet containing one is `unresolved` (I7); Verifiers parsing text SHOULD reject number literals a double cannot represent exactly. Previously only producers were advised to avoid such integers, and the two reference verifiers canonicalized 2^53 + 1 differently (Python exactly, JavaScript as 2^53), returning different verdicts on the same signed packet. 4 vectors (1 positive, 3 must-reject); the JCS vector's large float changes from `1e21` to `1e15`, inside the range.
- *Suite v0.2.2 (no normative change):* 3 vectors for an agent acting directly under a mandate with RFC 3339 `exp` and `nbf`. Both reference verifiers compared the effect time with the unconverted string on this path; Python returned `unresolved`/I7 and JavaScript never detected an effect outside the window. Found by the AgentDojo experiment (`experiments/agentdojo`).
- *Suite v0.2.1 (no normative change):* 16 vectors added from mutation analysis of the reference evaluator, covering the action-widening and effect-ceiling rules, write_shared as high impact, intent references to non-intent objects, approval `nbf`, verdict precedence within a packet, and the inclusive edge of every time, budget and approval-window bound.

---

## Appendix E. Open issues

- **E.1 Workflow-level outcomes.** Composition and disclosure across many invocations (WorkflowContinuityDecision) are reserved for v0.3.
- **E.2 Revocation quiescence.** A window Δ for revocations still propagating is needed for I6 in distributed deployments.
- **E.3 Signed verifier state.** *Resolved in v0.3.26 and v0.3.27* by signed carried state (Section 10.7.1) and witnessed carried state (Section 10.7.2).
- **E.6 Closure over a window.** *Resolved in v0.3.27* by sealed segments of an observer's egress log (Section 5.16.1).
- **E.7 Log consistency between sizes.** Split views are detected between checkpoints of one size, in a packet or against the one a Verifier holds. Checking that a larger checkpoint extends a smaller one needs RFC 9162 consistency proofs (Section 2.1.4), which no record carries yet. Witnesses check it, so a Verifier relies on the quorum for it.
- **E.8 A call's complete share of a segment.** A sealed closure proves that each effect it lists is in the segment. It doesn't prove that no other entry of the segment is bound to the same call. That would need the segment's entries disclosed, or a per-call count in the segment.
- **E.9 Segment and successor continuity across packets.** A Verifier holds the stream log's checkpoint (Section 10.7.2), but not the last segment of each observer. Gaps between segments are therefore found only where both segments are in one packet. Nor need a stream's successor record be logged before the packet is evaluated: it is checked when it becomes the next packet's start.
- **E.4 Token-profile vectors.** The Biscuit, Macaroon and UCAN profiles have no conformance vectors yet. They need a profile-aware verifier that maps tokens onto claims, built on reference token libraries.
- **E.5 Lineage completeness.** A verifier can check the lineage it is given (Section 5.9.1) but cannot detect lineage a host failed to record. *(v0.3.28)* Partly closed for integrity: an independent observer's record of untrusted content delivered into a session is reconciled against the host's lineage and influence list (Section 5.9.4). Confidentiality lineage has no such reconciliation yet.
- **E.10 Integrity across sessions (memory).** Content written to an agent's memory in one session can shape a call in another, with no link between them, so integrity lineage (Section 5.9.4) stops at the session. The reserved `memory` object (Section 5.15) is the natural carrier, but it doesn't fit cleanly yet. It needs: a signed record from the memory store, not the host, naming the writing call and the integrity of what it wrote; a rule for what an overwrite by a trusted call clears; and integrity per memory entry in carried state (Section 10.7), so that a read in a later packet inherits it. Until then, a store's read receipt can carry `integrity` itself, labelled from what the store knows.
- **E.11 Usage counters.** A proof could carry a per-key monotonic counter, as a WebAuthn authenticator's `signCount` does. Two records of one key with one counter and different digests, or a higher counter with an earlier time beyond the clocks' bound, would show the key was cloned even where no compromise was recorded. AMEP doesn't define it yet.
- **E.12 Gaps in a session sequence.** Two calls of one session at positions 3 and 5, with no call at 4 in the packet, suggest a call left out. A Verifier doesn't yet treat the missing position as a gap, and doesn't hold a session's last position across packets, as it holds a stream's head (Section 10.7.1).
- **E.13 More than two unordered calls.** For budgets and period totals, a call is held unresolved when it is over only by counting calls the evidence doesn't order, and an earlier call is marked when this call, placed first, would push it over (Sections 9.2 and 10.2.1). With three or more unordered calls this is sound but conservative: it can leave unresolved a call that is over or within in every order. The exact answer needs every order the evidence allows.
- **E.14 Withdrawals and labels across packets.** A Verifier's carried state (Section 10.7) holds neither withdrawals nor integrity labels, so a withdrawal in an earlier packet, or untrusted content received in one, reaches a later packet only if the records are carried into it.
- **E.15 Narrowing a live hop (attenuation).** *(Defined in v0.3.53, Section 5.12.13, for actions, resources, the ceiling, the validity and per-effect and per-call limits. Budgets and period limits stay open, for the spent-amounts reason below. The text below is kept as the record of why.)* A principal may want to cut a hop's scope without revoking it. A signed attenuation of an existing hop would be sound in principle. It would act as a partial revocation: for calls after it, ordered as a revocation is (Sections 5.12 to 5.12.8), the hop's claims would be met with narrower ones (⊑). AMEP doesn't define it, for three reasons:
  - **⊑ would depend on time.** ⊑ is a relation between two signed grants, fixed when the child is issued. With attenuations, a hop's claims would depend on the time of the call. Every rule that reads claims would then need its own ordering band: effective claims (Section 7.3), period limits (Section 7.6), risk budgets (Section 9) and the validity window (Section 5.12.3).
  - **Spent amounts.** Narrowing a budget or a period limit part-way through a period has no defined accounting for what was already spent.
  - **The hops below.** They were issued as ⊑ the old claims, and would be judged against claims their issuers never saw.

  Revoking the hop and issuing a narrower one does the same with existing rules (Section 5.12.10), at the cost of re-issuing the hops below it. This is how draft-wright-agent-authority-record amends a grant, "by a revocation and a new grant" (Section 3.2). ZCAP-LD likewise attenuates only by delegating a new capability, and Macaroons and Biscuit only by deriving a new token with more caveats.
- **E.16 Re-parenting after a revocation ordered by a log.** Section 5.12.10 orders a restoring hop's issuance against revocations ordered by time. A revocation ordered by a log (Section 5.12.7) has no time to compare with. A restoring hop could commit to a checkpoint whose tree includes the revocation, as a call does with `pre_checkpoint`, but no hop carries one yet.
- **E.17 A grant issued after the call.** Section 5.12.10 holds a restoring hop issued after the call it covers to be `violated` (I6), as Section 5.10 holds an approval. A grant on any chain whose `issued_at` is after the call is not yet judged that way outside a continuation. The natural rule treats `issued_at` like `nbf` (I2, on the clocks of Section 5.12.3), and it would change the meaning of `issued_at` for every grant, so it is left for a separate change.
- **E.18 A payee outside the grant, paid to another.** Section 5.8.5 blames the agent for a declared value that was itself out of scope. The declared payee (`declared.resource`) is compared at step 13 of Section 10.2, before the claims, so a receipt that pays another payee is blamed on the server even where the payee the call asked for was outside the grant. Changing that would change the results of calls that declare no value, so it is left for a separate change.
- **E.19 The declared value and the arguments.** Section 5.8.5 reads the requested value from the host's declaration, not from the arguments `args_digest` binds (Section 5.14), which a packet doesn't carry. A host that declares a value other than the one in the arguments it sent moves the blame. The host signs both, so the misstatement is on its own signed record, but no rule compares the two. A profile could carry the arguments, or a binding could have the receiving party sign the value it received.
- **E.20 Rewrites the effect can't show.** *(v0.3.32)* A forwarding record carries digests, not arguments, so a rewrite is judged by its effect (Section 5.14.1). A `narrow` that raises an amount but stays within the grant shows only where the call declares the value it asks for (Section 5.8.5): there it departs from the request and is the hop's. On a call that declares no value it still leaves nothing to compare, and a `redact` that removes data the server needed shows only as a different effect. Who may rewrite is read from any grant on the chain, as `approval.by` is; whether a delegation should only narrow the hops its parent lets rewrite, as claims narrow under I1, is open. A chain that two hops rewrote is blamed on both, since the evidence doesn't show which of them made the effect depart.

*Resolved in draft.2:* exact JCS, approval timing and key-to-role binding, and the reference-verifier divergences found in draft.1. *Resolved in draft.3:* the capability-token profile (Biscuit, Macaroon), and CDDL validation: the CDDL is checked with the `cddl` tool and every vector validates against it (`tools/validate_cddl.py`). That check found and fixed a clash between AMEP's time type and the `time` type built into the CDDL prelude. *Resolved in draft.4:* state across packets, data leaving after a read, the UCAN profile, and a second JSON Schema validator (the `jsonschema` library now runs alongside the built-in one, and the two must agree on every vector).
