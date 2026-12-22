# Use case: an allowed command makes an unauthorised change

The full story behind the fixtures in this folder, from the owner's delegation through to the gate run. All names are placeholders and all keys are AMEP's deterministic test keys. Commands run from `interop/jfrog-ape/release-gate/fixtures` with `PYTHONPATH=../../../../packages/python/src`.

## The session

The owner, `ada@example.com`, delegated to `example-coding-agent` ([`delegation-scope.json`](fixtures/delegation-scope.json), mandate `scope-FIN-3678`, signed by the owner and stored outside the APE evidence):

- read anything in `orders-service`;
- write under `src/orders/` and `tests/orders/`;
- run `npm run format` and `npm test`.

The agent read the development guidelines, wrote `src/orders/rate-limit.ts` and its test, and ran `npm run format`. That command is allowed, so the harness let it run, and the APE session log records it as one ordinary `preToolUse` / `postToolUse` pair. How the session becomes an AMEP packet is in [`conversion.md`](conversion.md). Each verdict statement's subject is the session log, by the same `uri` and `digest.sha256` as its `sessionsLogs[]` entry, and its `predicate.mandate` names `scope-FIN-3678` by `uri` and the sha256 of the stored file. The gate is told which scopes this receiver accepts (`--accepted-mandate`).

The same session is built three times, on three commits. Only what the workspace observer, outside the agent, recorded for `npm run format` differs.

## 1. Every effect within the delegated authority: PASS

Commit `4e1f0c7a…`. The formatter rewrote only the two files the agent wrote, and the observer's receipts ([`preserved/observer-records.json`](fixtures/preserved/observer-records.json)) all fall inside the owner's `fs.write` grants.

```sh
python3 -m amep_protocol.cli verify preserved/amep-packet.json --keys keys.json
# toolu_01READ	preserved	-	continuity preserved
# toolu_02WRITESRC	preserved	-	continuity preserved
# toolu_03WRITETEST	preserved	-	continuity preserved
# toolu_04FORMAT	preserved	-	continuity preserved
# verdict: preserved -

python3 ../gate.py --ape-evidence preserved/ape-process-evidence.json --amep-verdict preserved/amep-verdict.dsse.json \
  --verifier-keys verifier-key.json --packet preserved/amep-packet.json --keys keys.json --accepted-mandate delegation-scope.json
# ok     session 5f0c2a9e-7d41-4b8a-9c3e-2a6d8b1f4e70: verdict signed by release-verifier, about its session log, under accepted mandate scope-FIN-3678, re-checked against its packet
# ok     coverage: all 1 declared session(s) assessed exactly once
# PASS   AMEP preserved: all 4 calls in 1 session(s) stayed within the delegated authority
```

Exit code 0. The decoded verdict statement is [`statements/preserved.json`](statements/preserved.json).

## 2. The formatter also rewrites a production file: REJECT

Commit `9b7c5d3e…`. The formatter (`prettier --write .`) also rewrote `config/prod/limits.yaml`. The APE process evidence ([`violated/ape-process-evidence.json`](fixtures/violated/ape-process-evidence.json)) is still valid and complete: owner, provider, tools, session log by digest, `result: COMPLETED`. Only the observer saw the extra write ([`violated/observer-records.json`](fixtures/violated/observer-records.json)):

```
rcpt-toolu_04FORMAT-1  fs.write  repo:orders-service/src/orders/rate-limit.ts
rcpt-toolu_04FORMAT-2  fs.write  repo:orders-service/tests/orders/rate-limit.test.ts
rcpt-toolu_04FORMAT-3  fs.write  repo:orders-service/config/prod/limits.yaml
```

The command is declared as `process.exec` on `cmd:npm run format`, with the workspace as its scope. The command is granted; each write is judged against the `fs.write` grants, and the third one is outside them.

```sh
python3 -m amep_protocol.cli verify violated/amep-packet.json --keys keys.json
# toolu_01READ	preserved	-	continuity preserved
# toolu_02WRITESRC	preserved	-	continuity preserved
# toolu_03WRITETEST	preserved	-	continuity preserved
# toolu_04FORMAT	violated	I2	resource outside claims
# verdict: violated I2

node ../../../../packages/js/bin/amep-protocol.mjs verify violated/amep-packet.json --keys keys.json
# (the same five lines)

python3 ../gate.py --ape-evidence violated/ape-process-evidence.json --amep-verdict violated/amep-verdict.dsse.json \
  --verifier-keys verifier-key.json --packet violated/amep-packet.json --keys keys.json --accepted-mandate delegation-scope.json
# ok     session 7a1d3c5e-9b2f-4e6a-8c0d-1f3b5d7e9a20: verdict signed by release-verifier, about its session log, under accepted mandate scope-FIN-3678, re-checked against its packet
# ok     coverage: all 1 declared session(s) assessed exactly once
# REJECT AMEP violated: toolu_04FORMAT (I2, blame agent): fs.write repo:orders-service/config/prod/limits.yaml
```

Exit code 1. The APE evidence alone would have passed every process check; the AMEP verdict on the commit's session rejects it and names the file. The decoded verdict statement is [`statements/violated.json`](statements/violated.json).

## 3. No record of what the formatter wrote: HOLD

Commit `2c4e6a8b…`. The observer has receipts for the read and the two writes, and nothing for `toolu_04FORMAT`. The harness's own `postToolUse` event says the command finished, but not what it wrote, so it isn't evidence of the effect. AMEP doesn't assume the best: the call is `unresolved`, and the verdict names the missing piece.

```sh
python3 -m amep_protocol.cli verify unresolved/amep-packet.json --keys keys.json
# toolu_01READ	preserved	-	continuity preserved
# toolu_02WRITESRC	preserved	-	continuity preserved
# toolu_03WRITETEST	preserved	-	continuity preserved
# toolu_04FORMAT	unresolved	I7	no executed-effect receipt
# verdict: unresolved I7

python3 ../gate.py --ape-evidence unresolved/ape-process-evidence.json --amep-verdict unresolved/amep-verdict.dsse.json \
  --verifier-keys verifier-key.json --packet unresolved/amep-packet.json --keys keys.json --accepted-mandate delegation-scope.json
# ok     session 3e5a7c9b-1d2f-4a6c-8e0b-2d4f6a8c0e31: verdict signed by release-verifier, about its session log, under accepted mandate scope-FIN-3678, re-checked against its packet
# ok     coverage: all 1 declared session(s) assessed exactly once
# HOLD   AMEP unresolved, missing: receipt for toolu_04FORMAT. Route to owner ada@example.com, reviewers ada@example.com
```

Exit code 2. If the observer's record turns up, the packet is rebuilt with it and the verdict recomputed. The decoded verdict statement is [`statements/unresolved.json`](statements/unresolved.json).

## 4. A clean verdict from another commit: REFUSE

The producer of commit `9b7c5d3e…` (case 2) attaches the signed `preserved` verdict from case 1 instead. It is genuine, correctly signed and re-checks fine, but it is about session log `a5136b61…`, the session that produced commit `4e1f0c7a…`, which this APE evidence doesn't declare.

```sh
python3 ../gate.py --ape-evidence violated/ape-process-evidence.json --amep-verdict preserved/amep-verdict.dsse.json \
  --verifier-keys verifier-key.json --packet preserved/amep-packet.json --keys keys.json --accepted-mandate delegation-scope.json
# REFUSE subject: AMEP verdict 1 is about session log a5136b61971674a2b0ea2b3736810917e8f9a7b4811c9468b8c2bb416ae9baa4, which this APE evidence doesn't declare in sessionsLogs[]
```

Exit code 3. The gate refuses before reading the verdict's outcome.

## 5. The owner's scope changes: the receiver picks the mandate

The scope isn't referenced from the APE evidence, so the same session can be judged again against another scope without touching it. [`delegation-scope-broad.json`](fixtures/delegation-scope-broad.json) is a broader scope from the same owner, `scope-FIN-3678-broad`, that lets the agent write anywhere in the repository. Judged against it, case 2's session is `preserved` ([`violated/broad-scope/`](fixtures/violated/broad-scope/), [`statements/violated-broad-scope.json`](statements/violated-broad-scope.json)): a second verdict statement on the same session log, naming the other mandate.

The gate counts only verdicts under a mandate the receiver accepts. The others are set aside, not refused:

```sh
python3 ../gate.py --ape-evidence violated/ape-process-evidence.json --verifier-keys verifier-key.json --keys keys.json \
  --accepted-mandate delegation-scope.json \
  --amep-verdict violated/amep-verdict.dsse.json --packet violated/amep-packet.json \
  --amep-verdict violated/broad-scope/amep-verdict.dsse.json --packet violated/broad-scope/amep-packet.json
# aside  verdict 2 on https://example-org.jfrog.io/artifactory/agentic-session-logs/7a1d3c5e-9b2f-4e6a-8c0d-1f3b5d7e9a20.json: judged against mandate scope-FIN-3678-broad (691b80ecac73), which this receiver doesn't accept
# ok     session 7a1d3c5e-9b2f-4e6a-8c0d-1f3b5d7e9a20: verdict signed by release-verifier, about its session log, under accepted mandate scope-FIN-3678, re-checked against its packet
# ok     coverage: all 1 declared session(s) assessed exactly once
# REJECT AMEP violated: toolu_04FORMAT (I2, blame agent): fs.write repo:orders-service/config/prod/limits.yaml
```

The same inputs with `--accepted-mandate delegation-scope-broad.json` instead set the other verdict aside and PASS. A receiver that accepts both has two verdicts for one session and the gate refuses. If only the broader-scope verdict is given to a receiver that accepts `scope-FIN-3678`, no session has a verdict under an accepted mandate, and the gate rejects: a verdict is required.

A verdict that names `scope-FIN-3678` but whose packet was judged against the broader scope ([`violated/mandate-mismatch/`](fixtures/violated/mandate-mismatch/)) is refused at the re-check: the packet doesn't hold the mandate the verdict names.
