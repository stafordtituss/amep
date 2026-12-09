# One attempt over, the A2A Task still open

This folder answers Oleg Frolenko's question (Math.R, Sanction Gate) on [a2aproject/A2A#2585](https://github.com/a2aproject/A2A/issues/2585), the proposal for an A2A extension carrying AMEP evidence. His question: where does a statement about one execution attempt belong when the attempt is over but the A2A Task is still open?

**The input.**
- One attempt to release a synthetic record.
- Its grant was withdrawn before execution.
- The Task reports `TASK_STATE_AUTH_REQUIRED` with reason `grant-withdrawn`. That is an interrupted state, not a terminal one, so the Task stays open.

| Case | Evidence available to the adapter |
|---|---|
| **A, checked local outcome** | The gate owns the only place the protected write can occur. It acknowledged the withdrawal, and its effect store shows zero protected writes for this attempt. There is no signed call statement. |
| **B, outcome unavailable** | The client sees the same status and reason. It has no access to the effect store, and receives no signed outcome or downstream receipt. The effect count is unknown. |

Everything here is AMEP's encoding of those two inputs. The records are synthetic and the keys are deterministic test keys. **Nothing here was produced by Sanction Gate.**

## The mapping used

The proposal's records are mapped onto AMEP objects as follows:
- **The delegation reference on the A2A request** (`Message.metadata["<uri>/delegation"]`) is an AMEP invocation, signed by the delegating client (`client-agent`, operator `client-org`). One request that starts or continues the Task is one attempt.
- **The grant** is a delegation `d-n` from the principal's mandate. Withdrawing it is a signed revocation of that delegation (`r-1`, reason `grant-withdrawn`).
- **The task statement** is an AMEP call statement (spec 5.14), signed by the party that executes. Here that is the gate (`sanction-gate`, operator `gate-operator`).
- **A release that happened** is an effect receipt, also signed by the gate.

The release is declared `write_shared`. The observer-independence rule (I10) therefore applies: a statement that nothing ran must come from a party other than the one that made the call.

## Results

Both reference verifiers were run on the same files: the Python package (`packages/python`) and the JavaScript package (`packages/js`). They agree on every outcome, invariant, blame, gap and carried state. Every result is in [`results.json`](results.json).

| Packet | What the evidence holds | Result |
|---|---|---|
| `a1-checked-local` | **Case A as given.** The client's signed request, the grant, and its signed withdrawal. The gate's local check is included as an unsigned `x-` member, which verifiers ignore. | `unresolved` (I7), gap `receipt` |
| `b1-outcome-unavailable` | **Case B.** The same request, grant and withdrawal, and nothing from the executing side. | `unresolved` (I7), gap `receipt` |
| `a2-gate-not-executed` | `a1`, plus the gate's signed `not_executed` for this attempt, bound to it by `invocation_digest` | `preserved`, "nothing executed" |
| `a3-gate-is-actor` | As `a2`, but the request was signed under the gate's own operator, so the gate is also the actor | `unresolved` (I10), gap `independent_observer` |
| `b2-client-asserts` | Case B, with the client's adapter signing `not_executed` from the Task status | `unresolved` (I10), gap `independent_observer` |
| `a4-late-write` | As `a2`, then a gate receipt for the same attempt appears | `violated` (I11), blame `server` |
| `c1-statement-reused` | The continuation reuses attempt 1's invocation id, and attempt 1's statement is presented for it | `unresolved` (I7), gap `call_statement_binding` |

**Sequences** ([`sequences.json`](sequences.json)) carry verifier state from one packet to the next (spec 10.7):

| Sequence | Step | Result | Operation after the step |
|---|---|---|---|
| **s1**: not executed, then continued | 1. Attempt 1: the gate signs `not_executed`, and the Task stays open | `preserved` | not held |
| | 2. The Task resumes under a fresh grant `d-2`, and attempt 2 executes | `preserved` | done by attempt 2 |
| | 3. Attempt 3 executes the same operation again | `violated` (I2), blame `agent`, "executed twice" | done by attempt 2 |
| **s2**: unknown, then continued | 1. Attempt 1 with nothing from the executing side (A as given, or B) | `unresolved` (I7), gap `receipt` | held by attempt 1 |
| | 2. The Task resumes, and attempt 2 executes | `unresolved` (I7), gap `held_outcome` naming attempt 1 | held by attempt 1; done by attempt 2 |
| | 3. The gate's statement for attempt 1 arrives later | `preserved` | released; done by attempt 2 |
| | 4. Attempt 2 is presented again | `preserved` | done by attempt 2 |

## The four questions

**1. The pair through the mapping.**
- **Both A as given and B are `unresolved` (I7), gap `receipt`, for the attempt.** As evidence, they are the same packet. The only difference is A's local check, and that is the gate's own unsigned knowledge, so it carries no weight with a verifier (`a1`, `b1`).
- **The gap is named, not hidden.** It also blocks a continuation: in `s2`, attempt 2 stays `unresolved` (gap `held_outcome`) until attempt 1's outcome is shown.

**2. Can the executor attest zero effects for this attempt while the Task stays open?**
- **Yes.** The gate signs a `not_executed` call statement for that attempt's invocation, at the time the attempt ends (`a2`, `preserved`). The Task state plays no part. AMEP evaluates the attempt, not the Task.
- **Who may sign it.** For a `write_shared` or higher call, the statement must come from a party other than the actor: not the key that signed the request, and, where operators are named, not the same operator.
  - **The gate as executor qualifies** when the request is the client's. Owning the only write path is what makes its word about the write worth having.
  - **If the gate also made the call** (`a3`), its statement is the actor's word about its own call: `unresolved` (I10).
  - So the question isn't "independent observer or executor". It is: **is the executor someone other than the party that made the call?**
- **What the statement commits the gate to.** The statement is final for that invocation. A receipt for the same attempt that appears later is equivocation: `violated` (I11), blamed on the gate (`a4`). The gate should therefore sign it only once it will refuse to execute that invocation. Any resumption must come as a new attempt.

**3. What binds the statement to the attempt if the same Task continues.**

The binding is the attempt's signed invocation, and the statement's `invocation_digest` over it:

| | Attempt 1 | Continuation (attempt 2) |
|---|---|---|
| invocation `id` | `a2a:<taskId>:attempt-1` | `a2a:<taskId>:attempt-2` |
| `t`, `authority_ref` | 100, `d-1` (withdrawn) | 200, `d-2` (the fresh grant) |
| `x-a2a` | `taskId`, `contextId`, `attempt: 1`, `messageId` | same Task, `attempt: 2`, its own `messageId` |
| `operation` | `a2a:<taskId>:release-record` | **the same** |

- **Why the A2A `taskId` alone can't bind it.** It is shared by every attempt, and the Task's state is the Task's, not the attempt's.
- **What the verifier checks.** The statement names the invocation and carries the SHA-256 of the exact signed invocation, proof included (spec 5.14, rule 2).
- **Why a continuation can't reuse it.** A continuation is a new signed request, with a new time, a new grant and a new attempt number, so its digest differs. Even if the client reuses attempt 1's invocation id, attempt 1's statement isn't evidence for it: `unresolved`, gap `call_statement_binding` (`c1`).
- **How the attempts are linked.** They share AMEP's `operation` (spec 5.8.1), the logical operation that stays the same on every attempt:
  - an attempt with an unknown outcome **holds** the operation (`s2`, step 1);
  - attempt 1's `not_executed` **releases** the hold (`s1`; `s2`, step 3);
  - the operation takes effect at most once, so a further execution is `violated` (I2) (`s1`, step 3).
- **Who chooses `operation`.** The retrying party does. The client should therefore derive it from the Task and the operation key, and reuse it on every continuation message.

**4. Case B: missing evidence, and no status text turned into evidence.**
- **B is `unresolved` (I7), gap `receipt`** (`b1`).
- **If the client turns the status into a signed `not_executed` anyway** (`b2`), the statement comes from the actor's side and settles nothing: `unresolved` (I10), gap `independent_observer`. In AMEP, `TASK_STATE_AUTH_REQUIRED` and `grant-withdrawn` are never evidence, signed or not.
- **No published A2A vector covers the open-Task case.** The nearest AMEP material:
  - VATE case 2, `z1`/`z3` ([`../authzen-receipts/vate-02-accepted-interrupted`](../authzen-receipts/vate-02-accepted-interrupted/));
  - the core sequences in [`vectors/sequences/operation-state.json`](../../vectors/sequences/operation-state.json).
  This folder is the A2A form of both.

## Proposed amendment to the A2A mapping

The proposal (#2585, section 3) has the remote agent attach a statement only "when the Task reaches a terminal state, or is refused before any effect". The open-Task case falls between the two. The proposed replacement for the "Terminal state" bullet:

> **Per attempt.** Each request that starts or continues a Task carries its own delegation reference: one attempt, with a fresh attempt identifier, and the same `operation` for the same logical operation. When an attempt ends, the agent that executes or refuses it SHOULD attach a signed statement for that attempt, whether the Task then becomes terminal or interrupted (`TASK_STATE_INPUT_REQUIRED`, `TASK_STATE_AUTH_REQUIRED`).
>
> - **Binding.** The statement names the attempt's invocation and carries its `invocation_digest`.
> - **Where it goes.** Statements accumulate in `Task.metadata["<uri>/statements"]`, keyed by attempt, and are not replaced when the Task continues. They are also sent on the `TaskStatusUpdateEvent` that reports the interruption.
> - **When to sign `not_executed`.** Only once the agent will refuse to execute that attempt's request. A resumption is a new attempt.
> - **When not to sign it.** An agent that cannot tell whether the attempt had an effect returns no statement, or `outcome_unknown` if it dispatched the call.
> - **The client.** A client MUST NOT derive a statement from `TaskStatus` or its reason. A verifier treats an attempt without a statement or receipts as `unresolved`, and holds its operation.

Nothing in AMEP core changes for this. Per-attempt statements, operation holds and their release already exist (spec 5.8.1, 5.10, 5.14).

## AMEP's own limits here

- **A withdrawn approval had no signed form of its own.** AMEP revocations targeted mandates and delegations only (spec 5.12), so these packets model "approval withdrawn" as the revocation of the grant the attempt ran under. *Resolved in suite v0.3.28:* a revocation may now target an `ApprovalBinding` (spec 5.10.2). The same case, with the approval itself withdrawn at 120 while the Task stays open, is in the core suite as the five `a2a-open-task--*` vectors: the gate's `not_executed` is `preserved`; nothing from the executing side is `unresolved` (I7); a gate that executes after the withdrawal is `violated` (I8); an approval spent at dispatch is `preserved`, since it was spent when the request left; and a continuation that cites the withdrawn approval is `violated` (I8). The packets here are unchanged.
- **The gate's own check doesn't count.** Its exclusivity ("the only place the write can occur") and its local effect-store check count only through what it signs. AMEP takes a signed `not_executed` at its word. It does not prove that the gate excluded every other write path; that is accountability, not prevention (`a4`). VATE case 3 ([`../authzen-receipts/vate-03-confirmed-nonexecution`](../authzen-receipts/vate-03-confirmed-nonexecution/)) covers that difference.

## Files

| File | Contents |
|---|---|
| `packets/*.json` | The seven single packets. |
| `sequences.json` | The two sequences, as ordered packets. |
| `keys.json` | The test key set, with operators and a declared clock skew of 2. |
| `results.json` | Both verifiers' results, per invocation and per step, with the carried state. |
| `generate.py` | Builds everything with the repository's signer and the Python verifier, runs `run.mjs`, and asserts that the verifiers agree and match the expected results. |
| `run.mjs` | The JavaScript verifier over the same files. |

To regenerate and check:

```
python3 -I interop/a2a-open-task/generate.py            # write the files
python3 -I interop/a2a-open-task/generate.py --check    # rebuild in memory, compare byte for byte
node interop/a2a-open-task/run.mjs                      # the JavaScript verifier alone
```
