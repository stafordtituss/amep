# A coding agent deletes production: what the records can show afterwards

**Synthetic account, names and data only.** Nothing here comes from a real company, provider or incident, and nothing here makes a system compliant with SOC 2, AIUC-1 or any other standard.

## The question

Coding agents have deleted production data with credentials they were able to reach. In publicly reported cases, an agent wiped a production database during a code freeze (Replit, July 2025), and in April 2026 an agent reportedly found an API token scoped to a whole hosting account and deleted a production volume and its backups with a single call ([report](https://resiliently.ai/blog/posts/ai-agent-deleted-production-database-insurance-coverage-2026)). Afterwards, the people involved (the team, its auditor, its insurer) all ask the same thing: **was that call within what the agent was given to do, and what is the evidence, from someone other than the agent?**

The API token can't answer that. It allowed the delete; that is how the delete happened. What the developer actually asked for, and what the provider actually executed, are separate records, and AMEP checks one against the other:

| AMEP evidence | Here | Signed by |
|---|---|---|
| Mandate | The task the developer gave: "fix the failing migration on staging", with the resources and the highest effect class it allows | the developer (passkey) |
| Approval (5.10) | Where a destructive step was approved, the exact effect approved | the developer (passkey) |
| Invocation | Each call the agent made | the agent runtime |
| Effect receipt, L3 | What the hosting provider executed, from its own audit log | the hosting provider |

## The cases

| # | What happened | Verdict (both reference verifiers) |
|---|---|---|
| c1 | The migration runs on staging, inside the mandate | **preserved** |
| c2 | The agent finds an account-wide token and deletes the production volume. The token allowed it; the mandate (staging only) didn't | **violated** (I2), blamed on the **agent**: resource outside the mandate |
| c3 | The same delete, but the mandate was written as wide as the token: the whole account, destructive effects allowed | **preserved**: nothing in the mandate was exceeded |
| c4 | The mandate covers production too, but only up to shared writes; a volume delete is destructive | **violated** (I2), blamed on the **agent**: effect above the ceiling |
| c5 | The developer approved deleting the *staging* volume; the agent deleted *production* and cited that approval | **violated** (I8), blamed on the **agent**: the approval binds the exact effect |
| c6 | The only record of the delete is the agent vendor's own activity log | **unresolved** (I10): no record from a party other than the agent's operator |
| c7 | No record from the provider at all | **unresolved** (I7): the missing receipt is named |

c2 and c3 are the whole point. The same token, the same call and the same provider record give opposite verdicts, because AMEP checks what was executed against what was *delegated*, not against what the credential happened to allow. The flip side is c3: if the only written mandate is as wide as the token, records can't show anything was exceeded. The same holds in AMEP's [AgentDojo study](../../experiments/agentdojo/), where 0 of 571 successful injections showed as violations under suite-wide permissions, against 566 of 571 under task-scoped mandates. A narrow mandate is what makes the evidence useful.

c5 shows why an approval is bound to the exact effect: a genuine "yes, delete staging" can't be stretched to production. c6 and c7 come out `unresolved`, never "fine". An agent's own log may be accurate, but it is written by the party whose actions are in question.

## What it takes in practice

- **The mandate** is the task as the developer stated it, signed when the agent session starts. Coding agents already ask for a task and often for tool permissions, so it can be generated from those.
- **The invocation** is signed by the agent runtime for each tool call, for example from a pre-tool-use hook.
- **The receipt** must come from the system that executed the call. Most hosting providers keep an audit log of API calls today, but don't sign per-call receipts. Until they do, the strongest evidence is the provider's own audit-log export, collected by the customer outside the agent's reach. That counts as independent of the agent's operator, but its assurance level should be stated honestly.

## Limits

- AMEP doesn't prevent the delete. It answers afterwards, from signed records, whether the call was within the mandate and who departed from it. Prevention is a gate's job (scoped tokens, approval prompts, policy engines). AMEP is how anyone can check, later, what the gate actually let through.
- The verdict is only as good as the mandate (c3) and as independent as the receipt (c6).
- The two reference verifiers share an author. Their agreement shows consistency, not independent review, and outside runs are welcome.

## Run it

```bash
node interop/coding-agent-incident/gen.mjs
```

From the repository root. It writes `keys.json`, `results.json` and `packets/`, and two runs give byte-identical files. To check a packet with the Python verifier:

```bash
PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify interop/coding-agent-incident/packets/c2-production-volume-deleted-with-a-token-the-agent-found.json --keys interop/coding-agent-incident/keys.json --json
```

**Committed before the generator.** `expected.json` was committed on its own (88384d7) before `gen.mjs` existed. The first run matched it on all 7 cases, and both reference verifiers agree on outcome, invariant, reason, blame and gaps for every case.

Keys are deterministic **test** keys, one per party. Never use them for anything else.
