# Where AMEP has been applied

AMEP asks one question: **did what an agent actually executed stay within the authority it was delegated?** This page lists every worked example, mapping and import profile in this folder, by sector, by standard and by evidence format.

Each entry says whether its data is **synthetic** (constructed for the example), **real** (taken from a live system or a published record), or another project's **published vectors**. Outside involvement is named only where the example's own README documents it. Every packet can be rechecked offline with either reference verifier; most folders have a one-line command.

[COVERAGE.md](COVERAGE.md) shows, for each evidence format with an import profile, which parts of the question its records can settle.

## By sector

### Healthcare
| Example | What it shows | Data |
|---|---|---|
| [fhir](fhir/) | A clinical agent writing FHIR medication orders. The grant is a SMART on FHIR launch, the approval is the clinician's passkey sign-off on the exact order, and the receipt is the EHR's own record, pointing at its IHE BALP AuditEvent. Ten cases: wrong patient (agent or EHR at fault), a changed dose, unit or code, privileges ended with nothing revoked, a false completion, and missing records. The README maps the fault categories of a clinical fault-injection study (arXiv:2611.33012) onto what signed records settle. | synthetic |
| [fhir-prior-auth](fhir-prior-auth/) | A payer's AI denies a prior-authorization request (Da Vinci PAS `ClaimResponse`) under a policy that requires a licensed clinician's review. The approval is the reviewer's passkey sign-off on the exact decision for the exact request, standing is the reviewer's licence in the state the policy names, and the receipt is the requesting provider's EHR record. Eight cases, expected outcomes committed before the first run: no review, an out-of-state reviewer, a review before the documentation or after the denial, another request, a modification approved but a denial sent, and only the payer's own log. | synthetic |
| [chai-prior-auth](chai-prior-auth/) | A worked example for the Verified Authority Rate proposed to CHAI's Agentic AI T&E Framework (coalition-for-health-ai/responsible-ai-content#28), from Moe's (Clearly Applied AI) scenario there: a reviewer approves version 1 of a prior-authorization packet, and a corrected note makes version 2. Held for fresh review, version 2 approved and sent, version 2 sent under version 1's approval, and records that can't show which version was approved or sent, each beside the metric's label (within, outside, undetermined, held). Expected readings committed first; the metric needs only a version digest on the approval and on the record of what was sent, in any format. | synthetic |

### Research laboratories
| Example | What it shows | Data |
|---|---|---|
| [sdl](sdl/) | A self-driving lab campaign: a researcher's approved campaign bounds wells, method and injections, and the instrument records and counts what it ran. Includes a limit raised in the campaign record only, against the same raise through a signed amendment. Modelled on a limitation reported in arXiv:2611.25043. | synthetic |

### Payments and commerce
| Example | What it shows | Data |
|---|---|---|
| [agt-adr0030](agt-adr0030/) | Approval-gated payments after a crash (microsoft/agent-governance-toolkit#4617): ten kill points as signed packets. A lost outcome after "consumed" is the same bytes whether the payment ran or not; with an attempt identity and the provider's own outcome record, each case is decidable. | synthetic |
| [approval-path-attacks](approval-path-attacks/) | Attacks on step-up approvals (substitution, replay, splitting under a threshold and others) from arXiv:2610.21063, with the attacks evidence can't show listed separately. Draft, sent to the paper's authors for review. | synthetic |
| [ap2](ap2/) | Agent Payments Protocol mandates, checked afterwards against the settled payment | synthetic |
| [payment-dispute](payment-dispute/) | Agent-initiated card payments as dispute packages: evidence, a signed verdict and a one-page summary per payment (approved, off-intent, payee swapped after approval, timeout and retry, agent's own log only) | synthetic |
| [sencor-authority-record](sencor-authority-record/) | Breaks 1, 2 and 3 of the review of Darren Wright's draft-wright-agent-authority-record-00, for him to check: a revocation the bank never confirmed, a revocation nobody read from the status service, and two witness times hours apart that the draft cannot order. Each case gives the draft-00 result, the draft-02 result and AMEP's reading. Expected results committed first; both verifiers agree | synthetic |
| [x402](x402/) | x402 (HTTP 402) payments checked against the agent's mandate, with x402 v2 field names: within the mandate, over the per-call and daily limits, a payee not allowed, a receipt from the agent's own operator or only from the payee, and a timeout then retry (held, not paid twice unseen). Expectations committed before the run; both verifiers agree. | synthetic |
| [tau2-bench](tau2-bench/) | AMEP as a second grader beside τ²-bench (retail): 457 traces from the 114 tasks' gold calls, run in τ²-bench's own environment and graded by its own evaluator. The two disagree on 239: τ²-bench passes another customer's address changed and changed back (114) and a refund recorded only in the agent's own log (105); AMEP passes the right cancellation with the wrong reason (18). Expectations committed before the run; both verifiers agree. | benchmark data (synthetic customers) |
| [finos-aigf](finos-aigf/MAPPING.md) | FINOS AI Governance Framework agentic risks and mitigations, with a family-office case | synthetic |

### Automotive
| Example | What it shows | Data |
|---|---|---|
| [automotive](automotive/) | In-car agents, in 37 packets and two sequences. Covers a voice fuel payment under a trip budget, including a confirmation replayed at another station, one signed by the car's own screen, and receipts from the car or the station alone. Covers a weekly charging ceiling with an approval's `max_total` and the total the screen showed (`shown_total`), and fleet to driver to agent delegation. An offline car and a revocation from the phone are checked on two clocks. OTA consent is bound to the exact package and the filed scope, and robotaxi remote-assistance advice needs standing and a time limit. Vehicle state is named with COVESA VSS v6.1 paths, and a short [white paper](automotive/WHITEPAPER.md) is for automotive readers. Expectations were committed before the run, and both verifiers agree. | synthetic |

### Software development and coding agents
| Example | What it shows | Data |
|---|---|---|
| [kilo](kilo/) | A Kilo Code session run with the real Kilo CLI: `npm install` was allowed, and a dependency's install script changed the Makefile. AMEP names that write as the one outside the user's permission config. | real session, constructed project |
| [owasp-agentic-evidence](owasp-agentic-evidence/) | OWASP Agentic Evidence scenarios (A1–E2) as defined by their author | synthetic, from the scenarios |
| [jfrog-ape](jfrog-ape/) | JFrog Agentic Process Evidence for a coding session, converted to an AMEP packet. The AMEP verdict is an in-toto statement on the same commit as the APE evidence, so a release gate admits `preserved`, blocks `violated` and routes `unresolved` to human review. Three variants: preserved, a write outside the delegated paths (violated), and a missing signed approval (unresolved). | synthetic |
| [coding-agent-incident](coding-agent-incident/) | A coding agent on a hosting account deletes production with an account-wide API token it found. The mandate is the developer's task (what the agent may touch, up to which effect class), the approval is the developer's passkey sign-off on an exact destructive step, and the receipt is the hosting provider's own record. Seven cases, expected outcomes committed before the first run: a delete outside the mandate, the same delete under a mandate as wide as the token, a delete above the effect ceiling, an approval for staging used on production, only the agent vendor's log, and no provider record. | synthetic |

### Tools and MCP servers
| Example | What it shows | Data |
|---|---|---|
| [histor](histor/) | An MCP tool whose `readOnlyHint` switched to true while the tool still writes. The host's interpretation binds the definition by its per-tool digests (MCP binding 4.1). The case is from HISTOR's witnessed log, contributed by Alex (alexar76). | real tool data, constructed calls |
| [mcp-rug-pull](mcp-rug-pull/) | The MCP rug pull: a tool's description changes after review and data leaves through a call to the approved tool. A pin on the reviewed definition keeps a call under the new one from reading as `preserved`; an independently observed release is `violated` (I5). Six cases, with expected results committed first. | synthetic, after Microsoft Incident Response's walkthrough of 30 June 2026 |
| [teleport](teleport/MAPPING.md) | Teleport's MCP access audit events as AMEP evidence, pinned to 18.11.10 | Teleport fixtures |

### Software supply chain and trust status
| Example | What it shows | Data |
|---|---|---|
| [scitt/sag-ctr-trust-withdrawal](scitt/sag-ctr-trust-withdrawal/) | A live SAG-CTR Trust Withdrawal: deployments before, during and after it, judged on the time the withdrawal took effect. A joint SCITT test case with Dick Brooks and Steven Mih, published with consent. | real withdrawal, constructed deployments |
| [scitt/sebbi-anchored](scitt/sebbi-anchored/) | sebbi.pro's anchored receipt as time evidence: an adapter that turns its Bitcoin anchor into a not-after bound, the cases it decides, and what the spec lacks to take it directly. | real anchored receipt, constructed actions |
| [in-toto](in-toto/) | Signed verdicts as an attestation predicate, and completeness from Observed Effect records | Observed Effect corpus vectors |

## By standard or framework

| Body | Example |
|---|---|
| IETF WIMSE (agent identity) | [ietf/WIMSE-AIMS.md](ietf/WIMSE-AIMS.md) |
| IETF SCITT | [ietf/SCITT.md](ietf/SCITT.md), [scitt/](scitt/) |
| W3C Agent Declaration and Assurance CG | [adacg-worked-case-1](adacg-worked-case-1/): Worked Case 1 (no current authority for the exact action) as signed packets, one per variant plus a positive case, with expected results and where AMEP differs |
| W3C Agent Identity Registry Protocol CG | [w3c-agent-identity/delegation-continuity](w3c-agent-identity/delegation-continuity/), [w3c-agent-identity/aria-ap-bridge](w3c-agent-identity/aria-ap-bridge/) |
| OpenID Foundation | [oidf-delegated-authorization](oidf-delegated-authorization/MAPPING.md); AuthZEN receipt cases in [authzen-receipts](authzen-receipts/) |
| HL7 FHIR and IHE BALP | [fhir](fhir/) |
| Coalition for Health AI (CHAI), Agentic AI T&E Framework | [chai-prior-auth](chai-prior-auth/): a prior-authorization worked example for the proposed Verified Authority Rate (responsible-ai-content#28) |
| OWASP | [owasp-agentic-evidence](owasp-agentic-evidence/), [owasp-agentic-top10](owasp-agentic-top10/MAPPING.md) |
| NIST | [nist/AGENT-IDENTITY-TENETS.md](nist/AGENT-IDENTITY-TENETS.md) |
| EU AI Act, Article 12 | [eu-ai-act/ARTICLE-12.md](eu-ai-act/ARTICLE-12.md) |
| FINOS | [finos-aigf](finos-aigf/MAPPING.md) |
| AIUC-1 (AI agent certification; joint offering with SOC 2) | [aiuc-1](aiuc-1/): each control on agent actions, logging, authorization, human approval, third-party testing and incident evidence, rated covered, partly covered or not covered, with the vectors that exercise it. AMEP certifies nothing and makes no one compliant |
| OpenSSF AI/ML Security WG | [openssf/TEST-SCENARIOS.md](openssf/TEST-SCENARIOS.md) |
| in-toto | [in-toto](in-toto/) |
| OpenTelemetry GenAI | [otel-genai/MAPPING.md](otel-genai/MAPPING.md) |
| Model Context Protocol | [histor](histor/), and the MCP binding in [`spec/bindings/mcp.md`](../spec/bindings/mcp.md) |
| CoSAI WS4 human-approval vectors (HAP-105 to HAP-107) | [dispatch-conditions](dispatch-conditions/): proposed for v0.3.45, expected results only. A send after the recipient opted out or the sender's health check failed, an approver key nobody described, and the clock band after every approval, from SendGuard's cases on #238 |
| Agent2Agent (A2A) | [a2a-open-task](a2a-open-task/): one attempt over while the Task stays open (`TASK_STATE_AUTH_REQUIRED`), from Oleg Frolenko's question on a2aproject/A2A#2585 |
| COVESA (VSS, In-Vehicle Payments), UNECE R156 and GB 44496, MIIT/SAMR OTA filing | [automotive](automotive/): VSS v6.1 signal paths, and a mapping that marks what wasn't verified. AMEP makes no vehicle or process compliant |
| Film and TV production (SAG-AFTRA 2026, Netflix AI guidance) | [media-consent](media-consent/): a performer's digital-replica consent scope, delegated to a vendor's AI agent and checked from signed evidence |

## Other evidence formats

Import profiles and comparisons with other projects' receipts. Each states what that format's records can and can't settle.

| Format | Folder | Notes from the folder |
|---|---|---|
| Agent Passport System (draft-pidlisnyi-aps-04) | [aps](aps/) | A Mode B run of two chain families from its LF Decentralized Trust conformance corpus: delegation ids and signatures recomputed, 18/18 outcomes agree |
| AIVS v1.0 proof bundle | [aivs](aivs/) | The draft's own example bundle, chain recomputed, then read against a grant; shows the session inputs and outputs are outside the AIVS row hash, with a fix that keeps redaction and truncation |
| Pipelock receipt v3 | [pipelock](pipelock/) | Mediator-signed DSSE records mapped onto AMEP; synthetic records written from the specification alone |
| Agent Receipts | [agent-receipts](agent-receipts/REPORT.md) | Profile over its cross-SDK tests; its maintainers reviewed the profile's reading of their receipts |
| AER-1 | [aer1-fixtures](aer1-fixtures/) | Expected results written before either side ran the fixtures |
| VATE (AuthZEN receipt vectors) | [authzen-receipts](authzen-receipts/) | Takao Sato's cases 1 to 3 |
| Provared | [provared](provared/) | Books as AMEP evidence |
| Provenza | [provenza](provenza/) | Gap report, revised after the maintainer's review |
| ALEX Proof | [alex-proof](alex-proof/) | Exporter written with ALEX's agreement, reviewed before publication |
| Delegation Receipt Protocol | [drp](drp/) | Profile over the SDK's published vectors |
| EMILIA Protocol | [ep](ep/) | Profile over two of EP's published suites |
| Verdict records | [verdict-record](verdict-record/) | AMEP verdicts in draft-wright-verdict-record form |
| Shared Signals WISE | [ssf-wise](ssf-wise/) | AMEP verdicts as WISE events, with four worked examples (suggested by Thomas Darimont) |
| "Auditable Claims about AI Agents" | [auditable-claims](auditable-claims/) | The paper's evidence states as packets (arXiv:2610.07459) |

## Adding a sector

A good worked example follows the same shape as the ones above:
- name the grant, the approval and the record from a party other than the agent, as that sector already keeps them;
- include at least one case the sector's own records can't settle, which AMEP reports as `unresolved`, never as fine;
- use synthetic data;
- have both reference verifiers agree.

Proposals are welcome as issues.
