# Delegation continuity: test materials

| | |
|---|---|
| **Title** | Delegation continuity across agent hops |
| **Authors** | Staford Titus Selvaraj (independent) |
| **Date / version** | 2026-12-10 / 0.2 |
| **Status** | For discussion |
| **Licence** | Apache 2.0 (code and vectors), as in the source repository |

## What it tests

When a human authorizes an agent, and that agent delegates part of the work to a second agent, can a receiver or an auditor show that what the second agent did stayed within what the human authorized?

```
H  did:web:acme.example:people:hr-lead        authorizes
A  did:aria:acme.example:hiring-agent         delegates a narrower scope to
B  did:aria:acme.example:scheduling-agent     which calls
T  service:calendar.acme.example              and T signs what it actually did
```

The scenario extends the group's hiring use case by one delegation hop. Each vector is a signed evidence packet and an expected outcome: `preserved`, `violated` or `unresolved` (the evidence cannot show it either way). The vectors cover the five questions raised on this list in September:

| Question | Vectors |
|---|---|
| Can B prove whose authority it is exercising? | `within-bounds`, `identity-only`, `self-issued-delegation` |
| Which constraints from H's authorization survived? | `delegation-drops-a-deny`, `deny-added-by-delegate`, `delegation-outlives-parent` |
| Did A have authority to re-delegate? | `redelegation-without-right`, `depth-not-decreasing` |
| Did the effective scope expand along the chain? | `delegation-widens-scope`, `delegation-raises-effect-class`, `effect-outside-delegated-scope`, `executed-differs-from-declared` |
| Has any upstream authorization been revoked? | `root-revoked-before-action`, `status-shows-revoked`, `stale-status`, `fresh-status`, `revoked-after-the-action`; and, between the claim and the commit, `revoked-between-claim-and-commit`, `revoked-between-claim-and-commit-acceptance-only`, `middle-hop-revoked`, `middle-hop-revoked-acceptance-only` |

Three further vectors cover required human approval: `approval-bound-to-effect`, `approval-for-a-different-effect` and `approval-replayed`.

Three more use **ARIA identities** in the key set (proposed at the CG meeting of 1 December 2026). Each key names its operator by the ARIA principal DID of the organisation that runs it (`did:aria:acme.example:org`), and its controller by the agent's or service's own DID, so independence and who may delegate are decided by ARIA identities rather than key names. They are AMEP 0.3 packets.

| Vector | What happens | Expected |
|---|---|---|
| `aria-receipt-from-another-principal` | The candidate's mail provider, a different ARIA principal from Acme, signs that A's invitation was sent | `preserved` |
| `aria-receipt-from-the-agents-own-principal` | The only record is from Acme's own mail relay, the agent's own principal | `unresolved` (I10): not independent |
| `aria-hand-off-widens-scope` | B, holding a delegation for requisition 1042, hands reminders on to C for every interview | `violated` (I1), blamed on the delegator |

**The claim and the commit** (from Kai Karlstrom's review of open question 2). "When B acted" has two instants: when the call was admitted and claimed (`i-1.t`), and when T committed the effect (`e-1.executed.t`). In the vectors above these are 10 and 11, and no revocation falls between them. In these four, the call is claimed at 10, a revocation lands at 15 and T commits at 20, as in the core suite's `revoked-between-invocation-and-effect--singletary-case-1`. The claim and the commit are judged separately.

| Vector | What happens | Expected |
|---|---|---|
| `revoked-between-claim-and-commit` | H's mandate is revoked between the claim and the commit; T, the party that executed the effect, signs the commit record | `violated` (I6) at the effect, blamed on the agent |
| `revoked-between-claim-and-commit-acceptance-only` | The same, but T's only record is its acceptance (a 202 or accepted receipt), with no commit record | `unresolved` (I7), need `receipt`: an acceptance is never read as the commit |
| `from-the-model/middle-hop-revoked` | A delegates to B (`d-1`), B to C (`d-2`); `d-1`, the middle hop, is revoked between C's claim and T's commit, while the mandate stays in force | `violated` (I6) at the effect, blamed on the agent (spec 5.12.9, cascade) |
| `from-the-model/middle-hop-revoked-acceptance-only` | The same, with only T's acceptance | `unresolved` (I7), need `receipt` |

In the terms of Kai's harness ([`kkrlstrm/kirkaldy-conformance-kit`, `examples/claim-or-commit`](https://github.com/kkrlstrm/kirkaldy-conformance-kit/tree/0723b92/examples/claim-or-commit)), these are ordering B (admit, accept, claim, revoke, commit, settle) read at the commit.

`from-the-model/` holds the cases contributed from Matthew Fuchs's formal model of this use case (Lean, [`mattdfuchs/agent-action-model`](https://github.com/mattdfuchs/agent-action-model)). The middle-hop case is from Kenne Ives's review. Each file there also has a `model` member; its `statement` is `null` until the model's own statement is pinned.

There are 27 vectors: 6 in `positive/`, 19 in `must-reject/` and 2 in `from-the-model/`. Each file has `name`, `question`, `aria` (the ARIA section or rule it exercises), `expect` and `packet`; `expect` may also name the blamed party (`blame`) or the missing evidence (`need`). `keys.json` holds the public test keys.

## Relation to ARIA

ARIA identifies agents and their principals. These materials test the authority that passes **between** those identities. ARIA §6 plans this but doesn't yet specify it in detail: every hop signed, scope only narrows, the original principal stays traceable, maximum depth 4. ARIA AP 1.0 refuses delegated credentials, so nothing here is an ARIA conformance test today. The materials are offered as input for when sub-agent credentials are specified. See [`USE-CASE.md`](USE-CASE.md) for the mapping and the open questions.

## Run the vectors

The evidence format is AMEP (Agentic Mandate Evidence Protocol), an open specification with an IETF Internet-Draft ([draft-stafordtituss-agentic-mandate-evidence](https://datatracker.ietf.org/doc/draft-stafordtituss-agentic-mandate-evidence/)) and two reference verifiers by the same author, `amep-protocol` on PyPI and `@stafordtituss/amep` on npm. From this folder:

```
npx --package @stafordtituss/amep@0.3.7 amep-protocol check-suite .
```

Or, with no install and no network, open [`verify.html`](verify.html) in a current browser and click "Run all vectors". It embeds the 25 vectors in `positive/` and `must-reject/` and the JavaScript verifier, and checks signatures with the browser's WebCrypto.

Both reference verifiers agree with the expected outcome on all 27 vectors, `from-the-model/` included (`python3 -I verifier/python/amep_verifier.py --check DIR` and `node verifier/typescript/amep_verifier.mjs DIR`, from the repository root). The `check-suite` command of the released packages reads `positive/` and `must-reject/` only. `generate.py` regenerates all 27 and `keys.json` from a checkout of https://github.com/stafordtituss/amep, and checks each against the Python reference verifier, including any `blame` or `need` it names.

The keys are deterministic **test** keys derived from public labels. They protect nothing and must not be reused. The folder contains no personal data: every identifier is fictitious.
