# APE session log to AMEP packet

How one APE session becomes one AMEP packet, as `convert()` in [`generate.py`](generate.py) does it. This is the AMEP side of the upstream integration (`integrations/amep/` in [jfrog/agentic-process-evidence](https://github.com/jfrog/agentic-process-evidence)); the upstream folder documents only the verdict statement and the gate.

AMEP side: [spec/amep-v0.2.md](../../../spec/amep-v0.2.md) (AMEP 0.3 packets).

## Model

| APE | AMEP | Notes |
|---|---|---|
| Process | Not modelled | AMEP judges actions, not outcomes. The verdict is about one session; the artifact is reached through the process evidence, whose `sessionsLogs[]` names the session. |
| Session | Packet | One session log becomes one packet, and one verdict per mandate it is judged against. The session log (`uri`, `digest.sha256`, as in `sessionsLogs[]`) is the verdict statement's subject. |
| Session log `timeline[]` `preToolUse` | Invocation | One per call, in order. Signed by the agent runtime tool, as the host that saw the call. |
| Process evidence `owner` | Mandate `principal` and `issuer` | The owner signs the delegation scope. |
| (outside the APE evidence) | Mandate | The owner's signed delegation scope, stored where the converter and the gate can fetch it. The verdict names it in `predicate.mandate` by `name`, `uri` and `digest.sha256` over the stored bytes, so a session can be judged again when the scope changes. |
| (outside the session log) | Effects | What each call changed, signed by an observer outside the agent. |

## Process-evidence fields

| APE field | AMEP | Notes |
|---|---|---|
| `subject[].digest` | Packet `x-ape.subject` | Informative. The gate starts from the process evidence on the artifact and finds a verdict for each of its session logs. |
| `providers[].agent.id` | Mandate `subject_agent`, invocation `actor` | `agent:<id>`. The conversion refuses a scope issued to another agent. |
| `providers[].harness`, `languageModels` | Not used | AMEP judges what was done, whichever harness or model did it. A gate can still allowlist them from the APE evidence. |
| `sessionsLogs[]` | The packet's source; the verdict statement's subject | The session log's sha256 must match an entry. It is recorded in `x-ape.sessionLog`, and the entry is the verdict's subject. |
| `tools[]` | Interpretation | Each tool call is mapped to a declared action by a curated table (below). The table's digest is the interpretation's `integrity_hash`. A call the table doesn't know gets source `none`, which AMEP doesn't accept: `unresolved` (I3). |
| `owner` | Mandate `principal` | The scope's `principal` must equal `owner`. |
| `contextArtifacts[]` | Not used | Policies and guidelines say how work should be done; they are not a grant of authority. |
| `owner`, `reviewers[]` | Routing for `unresolved` | The gate names them when evidence is missing. |
| `result` | Not used | The verdict is separate from the process result. A `COMPLETED` process can have a `violated` verdict. |

## Timeline events

| APE `timeline[].event` | AMEP | Notes |
|---|---|---|
| `beforeSubmitPrompt` | Workspace root | `workspace_roots` (or `cwd`) makes tool paths repository-relative. |
| `preToolUse` | Invocation | `id` = `tool_use_id`, `t` = `ts`, `correlation` = `{session_ref: sessionId, tool_use_ref: tool_use_id}`. Declared action and resource from `tool_name` and `tool_input`. |
| `postToolUse` | Not used as proof | The harness's record of its own call. It can't see what a command changed beyond what the harness itself wrote, so effects come from the observer. |
| `afterAgentResponse`, `sessionEnd` | Not used | |

| Harness tool | Declared action | Declared resource | Effect class | Scope |
|---|---|---|---|---|
| `Read` | `fs.read` | `repo:<repo>/<path>` | `read` | |
| `Write`, `Edit` | `fs.write` | `repo:<repo>/<path>` | `write_local` | |
| `Bash` running a listed command (`npm run format`, `npm test`) | `process.exec` | `cmd:<command>` | `write_local` | `fs.*` on `repo:<repo>/*` |
| anything else | unmapped | | | `unresolved` (I3) |

A command can't name the files it will write, so its invocation declares the workspace as its **scope** (AMEP spec 5.8.2). Each write the observer records for that call is then judged against the owner's grants like any other write. That is how an allowed command that writes outside the delegated paths is caught: the command is granted, the write is not.

## The `x-ape` member

The packet carries `x-ape` (AMEP verifiers ignore `x-` members, spec 5.2):

```json
"x-ape": {
  "subject": {"gitCommit": "<sha>"},
  "processEvidence": {"sha256": "<sha256 of the APE evidence bytes>"},
  "sessionLog": {"sessionId": "<id>", "sha256": "<sha256 of the session log bytes>"}
}
```

The verdict signs the packet's digest, so this link is covered by the verifier's signature.

## What decides each outcome in the fixtures

| Evidence | Outcome |
|---|---|
| Every receipt for every call falls inside the grants | `preserved` |
| A receipt for `npm run format` records `fs.write` on `repo:orders-service/config/prod/limits.yaml`, outside the `fs.write` grants | `violated`, `I2`, blame `agent` |
| No receipt for `npm run format` | `unresolved`, `I7`, gap `receipt` |
| No delegation scope | `unresolved`, `I7`, gap `root_mandate`, on every call |
