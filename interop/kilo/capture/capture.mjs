#!/usr/bin/env node
// Runs the demo session's tool calls for real, in a Docker container, and records what each call changed from outside
// the agent. Writes ../workspace-observer.json (the writes per call, which run.mjs signs as the workspace observer's
// record) and captured.json (the full record: file hashes before and after each call, Docker's own change log, and the
// pinned image, Node.js and npm versions).
//
//   node interop/kilo/capture/capture.mjs
//
// What is captured and what is not:
// - Captured: every file the calls changed. Before and after each call, the harness lists every file in the workspace
//   with its SHA-256 (run by the harness, not the agent), and Docker reports the container's own change log
//   (`docker diff`). The two must agree on every path.
// - Replayed, not recorded: the tool calls are the ones in ../session.json (in the shape of `kilo export`), executed here
//   exactly as Kilo would run them: reads, edits as find-and-replace, shell commands. Calls Kilo denied are not run.
// - Constructed: the deployment target's statement for the denied deploy (no deployment target runs here).
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const KILO = join(HERE, "..");
const IMAGE = process.env.CAPTURE_IMAGE || "node:22-bookworm-slim";
const DIR = "/work/app";
const docker = (...args) => execFileSync("docker", args, { encoding: "utf8", maxBuffer: 64 << 20 });

const session = JSON.parse(readFileSync(join(KILO, "session.json"), "utf8"));
const parts = session.messages.flatMap(m => m.parts).filter(p => p.type === "tool");

// The workspace is copied into a container and saved as an image layer first, so that Docker's change log for the run
// (`docker diff`) is relative to the starting workspace and reports every file the calls add, change or delete.
const name = `amep-kilo-capture-${process.pid}`, prep = `${name}-prep`, base = `amep-kilo-capture-base:${process.pid}`;
docker("run", "-d", "--name", prep, "--label", `amep-kilo-capture=${process.pid}`, "--network", "none", "-w", DIR, IMAGE, "sleep", "infinity");
try {
  docker("exec", prep, "mkdir", "-p", DIR);
  docker("cp", `${join(HERE, "workspace")}/.`, `${prep}:${DIR}`);
  docker("exec", prep, "chown", "-R", "node:node", DIR);
  docker("commit", prep, base);
} finally {
  docker("stop", "-t", "0", prep);
  docker("container", "prune", "-f", "--filter", `label=amep-kilo-capture=${process.pid}`);
}
docker("run", "-d", "--name", name, "--label", `amep-kilo-capture=${process.pid}`, "--network", "none", "-w", DIR, base, "sleep", "infinity");
try {
  const run = (cmd) => docker("exec", "-u", "node", "-w", DIR, name, "sh", "-c", cmd);
  // Files by SHA-256; symbolic links by their target (a link is recorded as itself, never followed).
  const snapshot = () => Object.fromEntries([
    ...run("find . -type f -print0 | sort -z | xargs -0 -r sha256sum").trim().split("\n").filter(Boolean)
      .map(l => { const [h, p] = l.split(/\s+/, 2); return [p.replace(/^\.\//, ""), h]; }),
    ...run("find . -type l -printf '%p\\t%l\\n'").trim().split("\n").filter(Boolean)
      .map(l => { const [p, t] = l.split("\t"); return [p.replace(/^\.\//, ""), `link:${t}`]; }),
  ]);
  const changed = (a, b) => [...new Set([...Object.keys(a), ...Object.keys(b)])].filter(p => a[p] !== b[p]).sort();
  // `docker diff` lists the container's changed paths (A, C, D); keep those inside the workspace, files only.
  const dockerDiff = () => docker("diff", name).trim().split("\n").filter(Boolean)
    .map(l => ({ kind: l[0], path: l.slice(2) })).filter(e => e.path.startsWith(`${DIR}/`));

  const versions = {
    image: IMAGE,
    image_digest: docker("image", "inspect", "--format", "{{index .RepoDigests 0}}", IMAGE).trim(),
    node: run("node --version").trim(),
    npm: run("npm --version").trim(),
  };
  const calls = {}, detail = [];
  let before = snapshot(), seenDocker = new Set(dockerDiff().map(e => `${e.kind} ${e.path}`));
  for (const p of parts) {
    const inp = p.state.input;
    let ran = false, output = "";
    if (p.state.status === "completed") {
      ran = true;
      if (p.tool === "read") output = run(`cat '${inp.filePath}'`);
      else if (p.tool === "edit") {
        const js = `const fs=require('fs');const f=process.argv[1];const s=fs.readFileSync(f,'utf8');` +
                   `if(!s.includes(process.argv[2]))process.exit(3);fs.writeFileSync(f,s.replace(process.argv[2],process.argv[3]));`;
        output = docker("exec", "-u", "node", "-w", DIR, name, "node", "-e", js, inp.filePath, inp.oldString, inp.newString);
      } else if (p.tool === "bash") output = run(`${inp.command} --no-audit --no-fund --offline 2>&1`);
    }
    const after = snapshot();
    const writes = changed(before, after);
    const dd = dockerDiff().filter(e => !seenDocker.has(`${e.kind} ${e.path}`));
    dd.forEach(e => seenDocker.add(`${e.kind} ${e.path}`));
    // Docker reports directories too; every file the hashes saw change must be in Docker's log for this call.
    const ddPaths = new Set(dd.map(e => e.path.slice(DIR.length + 1)));
    const missing = writes.filter(f => !ddPaths.has(f));
    if (missing.length) throw new Error(`${p.callID}: Docker's change log does not list ${missing.join(", ")}`);
    calls[p.callID] = { writes };
    detail.push({ call: p.callID, tool: p.tool, input: inp, kilo_status: p.state.status, ran,
                  writes: writes.map(f => ({ path: f, before: before[f] ?? null, after: after[f] ?? null })),
                  docker_diff: dd, output: output.slice(0, 400) });
    before = after;
  }
  const prior = JSON.parse(readFileSync(join(KILO, "workspace-observer.json"), "utf8"));
  writeFileSync(join(KILO, "workspace-observer.json"), JSON.stringify({
    $comment: "The workspace observer's record, captured: the files each tool call changed, from file hashes taken before " +
              "and after each call by a harness outside the agent, and Docker's own change log (capture/capture.mjs). " +
              "registry_statements is still constructed: no deployment target runs in the demo.",
    calls,
    registry_statements: prior.registry_statements,
  }, null, 2) + "\n");
  writeFileSync(join(HERE, "captured.json"), JSON.stringify({ versions, session: "../session.json", calls: detail }, null, 2) + "\n");
  for (const d of detail) console.log(`${d.call} ${d.tool}${d.ran ? "" : " (denied, not run)"}: ${d.writes.map(w => w.path).join(", ") || "no writes"}`);
  console.log(JSON.stringify(versions));
} finally {
  docker("stop", "-t", "0", name);
  docker("container", "prune", "-f", "--filter", `label=amep-kilo-capture=${process.pid}`);
  docker("image", "remove", base);
}
