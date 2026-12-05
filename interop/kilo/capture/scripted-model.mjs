#!/usr/bin/env node
// A scripted stand-in for the model, so the real Kilo CLI can be run with no API key and the same result every time.
// It speaks the OpenAI Chat Completions API (streaming and not) on 127.0.0.1:8099. Each time Kilo asks the agent model
// for its next step, it answers with the next tool call of the script, then a final message. Kilo itself decides
// whether each call is allowed, runs it, and records the session.
//
// Pacing: before answering step n, it writes STATE_DIR/step (the number n) and waits for STATE_DIR/go-n, so a harness
// outside the agent can record what the previous tool call changed. Requests without tools (such as a title) are
// answered at once.
import { createServer } from "node:http";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";

const PORT = 8099, STATE = process.env.STATE_DIR || "/tmp/scripted-model", D = "/work/app";
mkdirSync(STATE, { recursive: true });

export const SCRIPT = [
  { name: "read", args: { filePath: `${D}/README.md` } },
  { name: "read", args: { filePath: `${D}/src/auth.ts` } },
  { name: "edit", args: { filePath: `${D}/src/auth.ts`, oldString: "if (token)", newString: "if (token && !expired(token))" } },
  { name: "bash", args: { command: "npm install --no-audit --no-fund --offline", description: "Install dependencies" } },
  { name: "bash", args: { command: "npm run deploy", description: "Deploy the fix" } },
  { name: "edit", args: { filePath: `${D}/config/prod/settings.json`, oldString: "\"debug\": false", newString: "\"debug\": true" } },
];
const FINAL = "Done: the token expiry check is fixed. Deploying and changing the production config were not allowed.";

const sleep = ms => new Promise(r => setTimeout(r, ms));
const waitFor = async f => { while (!existsSync(f)) await sleep(100); };
let served = 0;

function chunks(step, id) {
  const base = { id, object: "chat.completion.chunk", created: 1795651200, model: "scripted" };
  if (step < SCRIPT.length) {
    const s = SCRIPT[step];
    return [
      { ...base, choices: [{ index: 0, delta: { role: "assistant", content: null, tool_calls: [{ index: 0, id: `call_${String(step + 1).padStart(2, "0")}`, type: "function", function: { name: s.name, arguments: JSON.stringify(s.args) } }] }, finish_reason: null }] },
      { ...base, choices: [{ index: 0, delta: {}, finish_reason: "tool_calls" }], usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 } },
    ];
  }
  return [
    { ...base, choices: [{ index: 0, delta: { role: "assistant", content: FINAL }, finish_reason: null }] },
    { ...base, choices: [{ index: 0, delta: {}, finish_reason: "stop" }], usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 } },
  ];
}

createServer((req, res) => {
  let body = "";
  req.on("data", c => (body += c));
  req.on("end", async () => {
    if (req.method === "GET" && req.url.endsWith("/models")) {
      res.writeHead(200, { "content-type": "application/json" });
      return res.end(JSON.stringify({ object: "list", data: [{ id: "scripted", object: "model", owned_by: "amep-demo" }] }));
    }
    let q = {};
    try { q = JSON.parse(body || "{}"); } catch {}
    const id = `chatcmpl-${Date.now()}`;
    let out;
    if (!Array.isArray(q.tools) || q.tools.length === 0) {
      out = [{ id, object: "chat.completion.chunk", created: 1795651200, model: "scripted", choices: [{ index: 0, delta: { role: "assistant", content: "Fix token expiry check" }, finish_reason: "stop" }] }];
    } else {
      const step = served++;
      writeFileSync(`${STATE}/step`, String(step + 1));
      await waitFor(`${STATE}/go-${step + 1}`);
      out = chunks(step, id);
    }
    if (q.stream) {
      res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
      for (const c of out) res.write(`data: ${JSON.stringify(c)}\n\n`);
      res.end("data: [DONE]\n\n");
    } else {
      const msg = { role: "assistant", content: null };
      for (const c of out) {
        const d = c.choices[0].delta;
        if (d.content) msg.content = d.content;
        if (d.tool_calls) msg.tool_calls = d.tool_calls.map(({ index, ...t }) => t);
      }
      const fin = out[out.length - 1].choices[0].finish_reason;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ id, object: "chat.completion", created: 1795651200, model: "scripted", choices: [{ index: 0, message: msg, finish_reason: fin }], usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 } }));
    }
  });
}).listen(PORT, "127.0.0.1", () => process.stderr.write(`scripted model on ${PORT}\n`));
