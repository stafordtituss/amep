# JFrog Agentic Process Evidence (APE) to AMEP

[Agentic Process Evidence](https://github.com/jfrog/agentic-process-evidence) (APE) is JFrog's proposed standard for evidencing agentic work in the SDLC. It binds a process to its outcome, typically a git commit, as an in-toto statement, and records which harness, agent, models and tools took part, who owned and reviewed the work, and each session's timeline of prompts and tool calls.

AMEP adds a different answer about the same commit: **did each action in the session stay within the authority delegated to the agent, at the time it happened?** The answer is a verdict a third party can recompute, and where it cannot be decided, a list of the evidence that is missing.

This folder converts an APE session into an AMEP packet and publishes the AMEP verdict as an in-toto statement **with the same subject as the APE evidence (the commit)**. A release gate then reads both statements on one commit.

The integration is proposed upstream as `integrations/amep/` in the APE repository ([jfrog/agentic-process-evidence#18](https://github.com/jfrog/agentic-process-evidence/pull/18)). The upstream folder holds the docs and standalone examples; its reference gate, generator, fixtures and full use case are in [`release-gate/`](release-gate/). That example has the agent run an allowed `npm run format` that also rewrites a production file. The example below is an earlier, separate one, about an approved push. It keeps the earlier design: the verdict's subject is the commit, and the delegation scope is a context artifact of the APE evidence. After JFrog's review, the upstream integration and `release-gate/` use the session log as the verdict's subject and name the scope in the verdict's `predicate.mandate` instead, outside the APE evidence.

## Which APE gates an AMEP verdict can drive

[`GATES.md`](GATES.md) takes the APE gating checks Carmit Hershman listed on jfrog/agentic-process-evidence#18 and says, for each one, what an AMEP verdict can drive, with a pinned example, and where AMEP has nothing to say.

## Drift against APE's published examples

APE's repository carries three AMEP verdicts as in-toto statements, `integrations/amep/Evidence_Predicate/examples/example_{1,2,3}.json` (preserved, violated I2, unresolved I7). JFrog would rather not add CI to their repository, so drift is caught here. [`upstream/2d13bcc/`](upstream/2d13bcc/) holds byte-for-byte copies from upstream commit `2d13bcc`, and `PINNED.json` records the repository, commit, path and sha256 of each file.

[`upstream/check.py`](upstream/check.py) fails when:

- a vendored copy no longer matches its sha256 in `PINNED.json`;
- a statement's packet, key set or mandate digest names no file in this repository (packet and mandate by sha256 of the bytes, the key set by sha256 of its JCS form, as `verdict_record` computes them). Today they are the `release-gate/fixtures/` files;
- this repository's Python reference verifier, run on that packet, gives a different outcome, invariant, blame or gaps for the packet verdict or for any call. The message names the example, the call and the field.

`release-gate/check.py` runs it, and CI runs that, so an AMEP change that would change a verdict JFrog published fails AMEP's own CI first, before anyone reads a stale example upstream. The verifier version a statement names is reported, not compared. `--upstream` asks GitHub (`gh api`) whether upstream's files moved from the pin and only reports it; to follow a move, vendor the new files under a new folder and update the pin.

```bash
python3 -I interop/jfrog-ape/upstream/check.py [--upstream]
```

## How the pieces map

| APE | AMEP | Signed by |
|---|---|---|
| `owner`, with a context artifact tagged `delegation` (uri + sha256) | the mandate: the owner's signed delegation scope | the owner |
| session log `provider.agent.id` | the mandate's `subject_agent` and each invocation's `actor` | |
| `preToolUse` event | an invocation (id = `tool_use_id`, correlation = `sessionId` + `tool_use_id`) | the APE runtime tool, as host |
| harness tool name and input | the declared action, resource and effect class, through a curated mapping recorded as an interpretation | the APE runtime tool |
| `approvalRequested` event ([APE #14](https://github.com/jfrog/agentic-process-evidence/issues/14)) | the invocation's `approval_ref` | |
| `approvalDecided` event | nothing on its own. The approver's signed approval, bound to the exact effect, is the record | the approver |
| `postToolUse` event | nothing on its own. Receipts come from observers outside the agent: the workspace observer and the git server | the observers |
| subject `gitCommit` | the verdict statement's subject | the verifier |

APE today carries neither a signed delegation scope nor an independent effect observer. Without them the converter does not guess. Each missing piece is a named gap in an `unresolved` verdict.

## The example

One fictional code-development process with one session in `example-org/orders-service`: the agent reads the development guidelines, writes `src/orders/rate_limit.py` and its test, and pushes a feature branch after the developer approves. The owner delegated: read anything in the repository, write under `src/orders/` and `tests/orders/`, push `feature/*` branches.

| Variant | What differs | AMEP verdict | Gate |
|---|---|---|---|
| `preserved` | | **preserved**, all four calls | ADMIT |
| `violated` | the agent also writes `config/prod/limits.yaml` | **violated** (I2), blame `agent`, on `toolu_04WRITECFG` | BLOCK |
| `unresolved` | the same session as `preserved`; the APE timeline still says the developer approved the push, but the approver's signed approval is missing | **unresolved** (I7), gap `approval` for `apr_01PUSH` | HUMAN REVIEW |

Each missing piece, applied to the `preserved` session (in [`results.json`](results.json), `missing_pieces`):

| Missing | Verdict |
|---|---|
| the owner's signed delegation scope | unresolved (I7), gap `root_mandate` |
| every observer record | unresolved (I7), gap `receipt` |
| the git server's record of the push, leaving only the harness's own record signed on the developer's machine | unresolved (I10), gap `independent_observer` |

The APE evidence and session logs are unsigned, as in APE's own examples. The AMEP objects are signed with AMEP's deterministic test keys (seed `sha256("amep-test-vector-key-v1:" + kid)`), so regeneration is byte for byte. The verdicts were computed with `amep-protocol` 0.3.9 from PyPI. The JavaScript reference verifier and this repository's Python verifier give the same records, `verifier` aside.

## Files

| File | What it is |
|---|---|
| [`ape_to_amep.py`](ape_to_amep.py) | The converter: APE process evidence + one session log + signed scope, receipts and approvals, to an AMEP packet |
| [`gate.py`](gate.py) | A release-gate check over both statements on a commit: ADMIT, BLOCK or HUMAN REVIEW |
| [`make_examples.py`](make_examples.py) | Builds the example and its verdicts; `--check` verifies the committed files reproduce |
| [`results.json`](results.json) | The verdicts and per-call results |
| [`examples/`](examples/) | Key set, verifier key, delegation scope, approvals; per variant the APE evidence and session log, observer records, AMEP packet and verdict (DSSE envelope and decoded statement) |

The packet carries an `x-ape` member (ignored by verifiers, spec 5.2) naming the commit, the APE evidence and the session log by digest, so a gate can tie the verdict back to the APE evidence it came from.

These are worked examples, not conformance vectors: they use only rules the core suite already covers.

## Run

```bash
pip install amep-protocol==0.3.9
python3 -I interop/jfrog-ape/make_examples.py --check
amep-protocol verify interop/jfrog-ape/examples/violated/amep-packet.json --keys interop/jfrog-ape/examples/keys.json
cd interop/jfrog-ape/examples && python3 -I ../gate.py --ape-evidence preserved/ape-process-evidence.json \
  --amep-verdict unresolved/amep-verdict.dsse.json --verifier-keys verifier-key.json \
  --packet unresolved/amep-packet.json --keys keys.json
```
