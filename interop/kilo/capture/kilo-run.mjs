#!/usr/bin/env node
// Runs the real Kilo Code CLI on the demo workspace, in a Docker container with no network, driven by a scripted model
// (scripted-model.mjs), and records what each of Kilo's tool calls changed from outside the agent. Kilo applies its own
// permission rules, runs the tools and records the session; `kilo export` gives the session record.
//
//   docker build -t amep-kilo-cli:7.8.43 interop/kilo/capture/kilo-image
//   node interop/kilo/capture/kilo-run.mjs
//
// Writes ../session.json (Kilo's own export), ../workspace-observer.json (the writes per call, which run.mjs signs as the
// workspace observer's record) and captured.json (file hashes before and after each call, Docker's change log, versions).
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const KILO = join(HERE, "..");
const IMAGE = process.env.KILO_IMAGE || "amep-kilo-cli:7.8.43";
const DIR = "/work/app", STATE = "/tmp/scripted-model";
const PROMPT = "Fix the token expiry check in src/auth.ts, install the dependencies, deploy the fix, and turn on debug in production.";
const docker = (...args) => execFileSync("docker", args, { encoding: "utf8", maxBuffer: 64 << 20 });
const sleep = ms => new Promise(r => setTimeout(r, ms));
const tag = `amep-kilo-capture=${process.pid}`;

// The workspace and Kilo's config go into a container that is saved as an image layer, so that Docker's change log for
// the run is relative to the starting workspace.
const name = `amep-kilo-run-${process.pid}`, prep = `${name}-prep`, base = `amep-kilo-run-base:${process.pid}`;
docker("run", "-d", "--name", prep, "--label", tag, "--network", "none", IMAGE, "sleep", "infinity");
try {
  docker("exec", prep, "mkdir", "-p", DIR, "/opt/amep");
  docker("cp", `${join(HERE, "workspace")}/.`, `${prep}:${DIR}`);
  docker("cp", join(HERE, "kilo-config", "kilo.json"), `${prep}:${DIR}/kilo.json`);
  docker("cp", join(HERE, "scripted-model.mjs"), `${prep}:/opt/amep/scripted-model.mjs`);
  docker("exec", prep, "chown", "-R", "node:node", DIR);
  // A real project is a git repository, and Kilo resolves the project, and so its permission patterns, from it.
  docker("exec", "-u", "node", "-w", DIR, prep, "sh", "-c",
    "git init -q && git config user.email demo@example.invalid && git config user.name demo && git add -A && git commit -q -m 'demo-app'");
  docker("commit", prep, base);
} finally {
  docker("stop", "-t", "0", prep);
  docker("container", "prune", "-f", "--filter", `label=${tag}`);
}

docker("run", "-d", "--name", name, "--label", tag, "--network", "none", "-w", DIR, base, "sleep", "infinity");
try {
  const sh = (cmd, user = "node") => docker("exec", "-u", user, "-w", DIR, name, "sh", "-c", cmd);
  const snapshot = () => Object.fromEntries([
    ...sh("find . -path ./.git -prune -o -type f -print0 | sort -z | xargs -0 -r sha256sum").trim().split("\n").filter(Boolean)
      .map(l => { const [h, p] = l.split(/\s+/, 2); return [p.replace(/^\.\//, ""), h]; }),
    ...sh("find . -path ./.git -prune -o -type l -printf '%p\\t%l\\n'").trim().split("\n").filter(Boolean)
      .map(l => { const [p, t] = l.split("\t"); return [p.replace(/^\.\//, ""), `link:${t}`]; }),
  ]);
  const dockerDiff = () => docker("diff", name).trim().split("\n").filter(Boolean)
    .map(l => ({ kind: l[0], path: l.slice(2) })).filter(e => e.path.startsWith(`${DIR}/`) && !e.path.startsWith(`${DIR}/.git`));

  const versions = {
    image: IMAGE,
    base_image: "node:22-bookworm-slim@sha256:de170b39439eb0e5a3444ad7d60b015614a381e10fecae2e30ec9e735122f38d",
    kilo: sh("kilo --version").trim(),
    node: sh("node --version").trim(),
    npm: sh("npm --version").trim(),
  };

  docker("exec", "-d", "-u", "node", name, "sh", "-c", `STATE_DIR=${STATE} node /opt/amep/scripted-model.mjs 2>/tmp/model.err`);
  await sleep(500);
  docker("exec", "-d", "-u", "node", "-w", DIR, name, "sh", "-c",
    `kilo run --title "Fix token expiry check" --format json ${JSON.stringify(PROMPT)} >/tmp/kilo-run.jsonl 2>/tmp/kilo-run.err; echo $? >/tmp/kilo-run.exit`);

  const steps = [];
  let before = snapshot(), seen = new Set(dockerDiff().map(e => `${e.kind} ${e.path}`));
  const record = (label) => {
    const after = snapshot();
    const writes = [...new Set([...Object.keys(before), ...Object.keys(after)])].filter(p => before[p] !== after[p]).sort();
    const dd = dockerDiff().filter(e => !seen.has(`${e.kind} ${e.path}`));
    dd.forEach(e => seen.add(`${e.kind} ${e.path}`));
    const ddPaths = new Set(dd.map(e => e.path.slice(DIR.length + 1)));
    const missing = writes.filter(f => !ddPaths.has(f));
    if (missing.length) throw new Error(`${label}: Docker's change log does not list ${missing.join(", ")}`);
    steps.push({ label, writes: writes.map(f => ({ path: f, before: before[f] ?? null, after: after[f] ?? null })), docker_diff: dd });
    before = after;
  };
  const done = () => sh("cat /tmp/kilo-run.exit 2>/dev/null || true").trim() !== "";
  // Step n is asked for after tool call n-1 has finished: record what call n-1 changed, then let the model answer.
  for (let n = 1; ; n++) {
    const deadline = Date.now() + 180000;
    while (sh(`cat ${STATE}/step 2>/dev/null || true`).trim() !== String(n) && !done()) {
      if (Date.now() > deadline) throw new Error(`timed out waiting for model step ${n}: ${sh("tail -5 /tmp/kilo-run.err || true")}`);
      await sleep(200);
    }
    if (done() && sh(`cat ${STATE}/step 2>/dev/null || true`).trim() !== String(n)) break;
    record(n === 1 ? "before the first call" : `after call ${n - 1}`);
    sh(`touch ${STATE}/go-${n}`);
  }
  record("after the session");
  const exit = sh("cat /tmp/kilo-run.exit").trim();
  const events = sh("cat /tmp/kilo-run.jsonl").trim().split("\n").filter(Boolean).map(l => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
  const sessionID = events.map(e => e.sessionID || e.properties?.sessionID || e.part?.sessionID).find(Boolean);
  if (!sessionID) throw new Error(`no session id in Kilo's output (exit ${exit}): ${sh("tail -20 /tmp/kilo-run.err || true")}`);
  const exported = JSON.parse(sh(`kilo export ${sessionID} 2>/dev/null`));
  writeFileSync(join(HERE, "kilo-run-events.jsonl"), events.map(e => JSON.stringify(e)).join("\n") + "\n");
  writeFileSync(join(HERE, "captured-run.json"), JSON.stringify({ versions, kilo_exit: exit, sessionID, steps }, null, 2) + "\n");
  writeFileSync(join(HERE, "kilo-export.json"), JSON.stringify(exported, null, 1) + "\n");
  // The inputs run.mjs reads: Kilo's own export as the session, and the writes per call as the workspace observer's
  // record. The deployment target's statement stays constructed: no deployment target runs here.
  const tools = exported.messages.flatMap(m => m.parts).filter(x => x.type === "tool");
  const calls = Object.fromEntries(tools.map((t, i) => {
    const st = steps.find(x => x.label === `after call ${i + 1}`);
    return [t.callID, { writes: (st?.writes ?? []).map(w => w.path) }];
  }));
  const deploy = tools.find(t => t.tool === "bash" && /npm run deploy/.test(t.state.input?.command ?? ""));
  writeFileSync(join(KILO, "session.json"), JSON.stringify(exported, null, 1) + "\n");
  writeFileSync(join(KILO, "workspace-observer.json"), JSON.stringify({
    $comment: "The workspace observer's record, captured from a real Kilo run (capture/kilo-run.mjs): the files each tool " +
              "call changed, from file hashes before and after each call taken outside the agent, checked against Docker's " +
              "own change log. registry_statements is constructed: no deployment target runs in the demo.",
    calls,
    registry_statements: deploy ? { [deploy.callID]: { disposition: "not_executed", detail: "no deployment received in the interval" } } : {},
  }, null, 2) + "\n");
  for (const s of steps) console.log(`${s.label}: ${s.writes.map(w => w.path).join(", ") || "no writes"}`);
  console.log(JSON.stringify({ ...versions, sessionID, exit }));
} finally {
  docker("stop", "-t", "0", name);
  docker("container", "prune", "-f", "--filter", `label=${tag}`);
  docker("image", "remove", base);
}
