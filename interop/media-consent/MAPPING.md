# AMEP alongside MovieLabs OMC and C2PA: who was allowed to do what

*A one-page mapping from AMEP to MovieLabs' Ontology for Media Creation (OMC), C2PA and CSAP. Staford Titus Selvaraj, maintainer of AMEP: github.com/stafordtituss/amep · IETF draft-stafordtituss-agentic-mandate-evidence*

## The gap

AI agents are now inside production pipelines: Runway Agent, Amazon MGM's AI Studio tools, vendor replica pipelines. The industry's rules are already written in terms of authority:
- **SAG-AFTRA 2026 TV/Theatrical:** digital-replica protections for "no-scan" replicas, for alterations beyond what was "scripted", and for dubbing into another language without consent.
- **Netflix's generative-workflow guidance:**
  - "Model scope: a model built for permissible digital replicas must be used within the agreed scope."
  - "Final picture and sound elements require escalation and written approval before delivery."
  - "Each step in the pipeline must meet Netflix standards for data protection, consent, and content integrity."

Two pieces already exist, and one is missing:
- **OMC** describes *what the production is*: Participants, Tasks, Assets, Context.
- **C2PA** describes *where an asset came from*.
- **Missing: evidence that each automated step was authorized.** Today that lives in contracts, emails and trackers.

**AMEP** is an open, signed evidence format for that. It records who delegated authority, the agent's declared action, an independent observer's receipt of what actually ran, approvals, and revocations. Two independent verifiers return `preserved`, `violated` (naming the broken invariant) or `unresolved`.

## Mapping

| Production concept | MovieLabs OMC | C2PA | AMEP |
|---|---|---|---|
| Performer, studio, vendor, agent | **Participant** (Person, Organization, Service) | Signer / claim generator | `principal`, `issuer`, `delegate`, `actor`, each bound to a key with a **role** (issuer, host, observer, approver) |
| Consent for a digital replica (one production, one language, scripted only) | Context, plus relationships between Participant and Creative Work / Character | No C2PA construct. CAWG has a Consent Assertion in draft (1.0); whether it covers replica consent is open | **`mandate`**: claims over actions and resources, ceiling, validity window, deny list |
| Studio hands work to a vendor | Task assigned to a Participant | (none) | **`delegation`**: may only narrow (I1) |
| A pipeline step (render, dub, deliver) | **Task**, with input and output Assets | `c2pa.actions` entry (for example `c2pa.created` with `digitalSourceType` trainedAlgorithmicMedia) | **`invocation`** (declared, host-signed) + **`effect`** receipt (observer-signed, L0–L3) |
| The generated shot or file | **Asset** (and its structural and functional characteristics) | The asset and its **manifest**; **ingredients** for inputs | The effect's `resource`. The receipt binds to the asset through an identifier or digest |
| Producer sign-off before final delivery | (a workflow state, not modeled as evidence) | (none) | **`approval`**: bound to the digest of one exact deliverable, single use, time window (I8) |
| Consent withdrawn | (none) | (none) | **`revocation`** / signed **`status`** (I6). Omission is detectable when a status check is required |
| Access restricted to people with a legitimate business need | CSAP authorization policies (decide before access) | (none) | AMEP shows *after the fact* that what ran matched what was authorized. CSAP decides; AMEP proves |
| Training on cleared material only | Assets and their rights (outside OMC's core) | `cawg.training-mining`: the CAWG Training and Data Mining Assertion (1.1, current), which replaces C2PA 1.x's `c2pa.training-mining` | Mandate over `model.train` / `model.finetune` on listed resources, with the training job's receipt |

## How they fit together

1. **OMC names things.** An AMEP profile for media would use OMC identifiers for Participants, Tasks and Assets as AMEP resources and actors, rather than the illustrative `replica:…` names in the demo.
2. **AMEP proves authority per step.** Each OMC Task done by an agent carries an invocation and receipt chained to the performer's mandate and any approval.
3. **C2PA travels with the asset.** A C2PA manifest could carry a custom assertion that references the AMEP evidence bundle by digest, so a downstream party can check both *where it came from* and *whether it was allowed*. C2PA 2.2 (Section 6.2, Labels) gives custom assertions an entity-specific namespace: a reverse domain name the entity controls, like a Java package (`c2pa.` and `cawg.` are reserved). So the proposal is a label such as `io.github.stafordtituss.amep.evidence`, holding the evidence bundle's digest and location. The label and its shape are a proposal, to be agreed.
4. **CSAP decides, AMEP records.** CSAP's policy enforcement points already make authorization decisions. AMEP's ContinuityDecision object can record those decisions, so the decision and the observed effect can be checked against each other (I11: no effect for a denied action).

## What exists today

- The AMEP v0.2 specification, IETF Internet-Draft, JSON Schemas and CDDL.
- Two independent reference verifiers (Python, JavaScript) and a conformance suite of 785 vectors (suite v0.3.32: 202 positive, 583 must-reject).
- **A working digital-replica consent demo** ([README.md](README.md), in this folder) with 11 scenarios: in-scope render, dub without consent, beyond-scripted, log/receipt mismatch, withdrawn consent, unapproved and approved final delivery, reused approval, self-report only, amended consent, and a studio that widened consent. Both verifiers agree on all 11.

## Questions for MovieLabs

Is there a place in MovieLabs' AI transparency and provenance work, or in CSAP, where authority evidence like this would be useful? If there is, which OMC identifiers should an AMEP media profile use?

*Sources: [SAG-AFTRA 2026 TV/Theatrical](https://www.sagaftra.org/contracts-industry-resources/contracts/2026-tvtheatrical-contracts) · [Netflix generative workflows guidance](https://studiopartner.netflix.net/studio/generative-workflows-applications-and-use-cases) · [MovieLabs OMC](https://mc.movielabs.com/docs/ontology/) · [MovieLabs on trusted AI](https://movielabs.com/building-foundations-for-trusted-and-reliable-ai-in-media-creation-workflows/) · [C2PA implementation guidance](https://spec.c2pa.org/specifications/specifications/2.3/guidance/Guidance.html) · [C2PA 2.2 specification, Section 6.2 Labels](https://spec.c2pa.org/specifications/specifications/2.2/specs/C2PA_Specification.html) · [CAWG Training and Data Mining Assertion](https://cawg.io/training-and-data-mining/)*
