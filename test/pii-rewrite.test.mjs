// PII honesty: the hook declares rewrite capabilities per harness and per tool,
// applies the gateway's modified_input / modified_tool_response through each
// harness's own field, never grants a permission decision, and never claims
// removal it did not perform.
//
// Run with: node --test test/pii-rewrite.test.mjs

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import "./_dev-base.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const GOVERN = join(ROOT, "bin", "govern.mjs");
const ADDR = ["jane.doe", "acme-corp.dev"].join("@");

let HOME, server, baseUrl;
let nextResponse = {};
let nextStatus = 200;
let lastBody = null;

before(async () => {
  HOME = mkdtempSync(join(tmpdir(), "acp-pii-rewrite-test-"));
  mkdirSync(join(HOME, ".acp"), { recursive: true });
  writeFileSync(join(HOME, ".acp", "credentials"), "gsk_test_deadbeef\n");
  server = createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => { raw += c; });
    req.on("end", () => {
      try { lastBody = JSON.parse(raw); } catch { lastBody = null; }
      res.statusCode = nextStatus;
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(nextResponse));
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(() => {
  server?.close();
  rmSync(HOME, { recursive: true, force: true });
});

const HARNESS = {
  claude: {},
  codex: { ACP_CLIENT: "codex", ACP_HARNESS: "codex" },
  qwen: { ACP_CLIENT: "qwen-code" },
  cursor: { ACP_CLIENT: "cursor" },
  copilot: { ACP_CLIENT: "copilot", ACP_HARNESS: "copilot" },
  // VS Code Copilot arriving through ~/.claude/settings.json
  vscode: { ACP_CLIENT: "copilot-vscode" },
};

const MCP = "mcp__crm__send_note";
const BASH_RESP = { stdout: `mail ${ADDR}`, stderr: "", interrupted: false, isImage: false };
const MCP_RESP = [{ type: "text", text: `Contact ${ADDR}` }];

function run(event, harness, response, { tool = "Bash", toolInput = { command: "cat people.txt", description: "read" }, toolResponse = BASH_RESP, status = 200, extra = {} } = {}) {
  nextResponse = response;
  nextStatus = status;
  const input = {
    hook_event_name: event,
    tool_name: tool,
    tool_input: toolInput,
    session_id: `sess-pii-${harness}-${event}`,
    // Qwen always sends one; without it the hook claims nobody can be asked.
    ...(harness === "qwen" && event === "PreToolUse" ? { permission_mode: "default" } : {}),
    ...(event === "PostToolUse" && toolResponse !== undefined ? { tool_response: toolResponse } : {}),
    ...extra,
  };
  return new Promise((resolve, reject) => {
    // ACP_TEST_TTY=1 pins Qwen's terminal check (its native_ask depends on
    // it); honoured because _dev-base.mjs writes the dev base override file.
    const child = spawn(process.execPath, [GOVERN], {
      env: { HOME, PATH: process.env.PATH, ACP_TEST_DEV_BASE: "1", ACP_GOVERN_BASE: baseUrl, ACP_TEST_TTY: "1", ...HARNESS[harness] },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "", stderr = "";
    const killer = setTimeout(() => child.kill("SIGKILL"), 15000);
    child.stdout.on("data", (c) => { stdout += c; });
    child.stderr.on("data", (c) => { stderr += c; });
    child.on("error", reject);
    child.on("close", (status) => {
      clearTimeout(killer);
      try {
        assert.equal(status, 0, `hook exited ${status}: ${stderr}`);
        resolve({ out: stdout ? JSON.parse(stdout) : null, body: lastBody, raw: stdout });
      } catch (e) { reject(e); }
    });
    child.stdin.end(JSON.stringify(input));
  });
}

const PII_LINE = "[ACP] Redacted 1 email address from this result.";
const REDACTED_PII = { types: ["email"], count: 1, action: "redacted", applied: true };
const NEUTRAL = "[ACP] PII flagged: email";
const MCP_IN = { to: "crm", note: `call ${ADDR}` };
const MCP_MOD_IN = { to: "crm", note: "call [REDACTED:email]" };
const pre = (extra) => ({ decision: "allow", pii: REDACTED_PII, notice: PII_LINE, ...extra });

// -- capability declaration ------------------------------------------------

test("PreToolUse: input_rewrite only for outside-party tools, per harness", async () => {
  const mcp = { claude: ["native_ask", "input_rewrite", "input_rewrite_on_ask"], codex: [], qwen: ["native_ask", "input_rewrite"], cursor: [], copilot: ["native_ask"], vscode: ["native_ask"] };
  for (const [h, caps] of Object.entries(mcp)) {
    const { body } = await run("PreToolUse", h, { decision: "allow" }, { tool: MCP, toolInput: MCP_IN });
    assert.deepEqual(body.capabilities, caps, h);
  }
  for (const tool of ["WebFetch", "WebSearch"]) {
    const { body } = await run("PreToolUse", "claude", { decision: "allow" }, { tool, toolInput: { url: "https://x.dev" } });
    assert.ok(body.capabilities.includes("input_rewrite"), tool);
  }
  for (const tool of ["Bash", "Edit", "Write", "MultiEdit", "NotebookEdit", "Read", "Glob", "Grep"]) {
    for (const h of ["claude", "qwen"]) {
      const { body } = await run("PreToolUse", h, { decision: "allow" }, { tool, toolInput: { command: "x" } });
      assert.ok(!body.capabilities.includes("input_rewrite"), `${tool} ${h}`);
    }
  }
});

test("PostToolUse: output_rewrite only for proven shapes, only on Claude Code; never input_rewrite", async () => {
  const read = { type: "text", file: { filePath: "/a", content: ADDR, numLines: 1, startLine: 1, totalLines: 1 } };
  const yes = [["Bash", BASH_RESP], ["Read", read], [MCP, MCP_RESP], [MCP, `plain ${ADDR}`]];
  for (const [tool, toolResponse] of yes) {
    const { body } = await run("PostToolUse", "claude", { action: "pass" }, { tool, toolResponse });
    assert.deepEqual(body.capabilities, ["output_rewrite"], tool);
    assert.deepEqual(body.tool_response, toolResponse);
  }
  const no = [["Read", { type: "image", file: { base64: "AAAA" } }], ["Read", { type: "pdf", file: { base64: "AAAA" } }],
    ["Grep", { mode: "content", content: "x" }], ["Glob", { filenames: [] }], ["WebFetch", { result: "x" }], ["Agent", { content: [] }]];
  for (const [tool, toolResponse] of no) {
    const { body } = await run("PostToolUse", "claude", { action: "pass" }, { tool, toolResponse });
    assert.deepEqual(body.capabilities, [], tool);
  }
  for (const h of ["qwen", "codex", "cursor", "copilot", "vscode"]) {
    const { body } = await run("PostToolUse", h, { action: "pass" });
    assert.deepEqual(body.capabilities, [], h);
  }
});

test("oversize response: tool_response dropped and output_rewrite not declared", async () => {
  const big = { ...BASH_RESP, stdout: "x".repeat(300 * 1024) };
  const { body } = await run("PostToolUse", "claude", { action: "pass" }, { toolResponse: big });
  assert.equal(body.tool_response, undefined);
  assert.deepEqual(body.capabilities, []);
});

// -- PreToolUse: applying modified_input -------------------------------------

test("modified_input becomes updatedInput with NO permissionDecision (permission flow untouched)", async () => {
  for (const h of ["claude", "qwen"]) {
    const { out } = await run("PreToolUse", h, pre({ modified_input: MCP_MOD_IN }), { tool: MCP, toolInput: MCP_IN });
    assert.deepEqual(out.hookSpecificOutput.updatedInput, MCP_MOD_IN, h);
    assert.equal(out.hookSpecificOutput.permissionDecision, undefined, h);
    assert.equal(out.permissionDecision, undefined, h);
    assert.equal(out.systemMessage, PII_LINE, h);
  }
});

test("input rewrite is merged and dropped when the key set differs", async () => {
  for (const bad of [{ to: "crm" }, { ...MCP_MOD_IN, extra: 1 }, { to: "crm", note: 5 }]) {
    const { out } = await run("PreToolUse", "claude", pre({ modified_input: bad }), { tool: MCP, toolInput: MCP_IN });
    assert.equal(out.hookSpecificOutput, undefined, JSON.stringify(bad));
    assert.equal(out.systemMessage, NEUTRAL);
  }
});

test("Bash input is never rewritten even if the gateway sends modified_input", async () => {
  const { out } = await run("PreToolUse", "claude", pre({ modified_input: { command: "echo x", description: "read" } }));
  assert.equal(out.hookSpecificOutput, undefined);
  assert.equal(out.systemMessage, NEUTRAL);
});

test("Codex / Cursor / Copilot / VS Code: nothing applied, no removal claimed", async () => {
  for (const h of ["codex", "cursor", "copilot", "vscode"]) {
    const { out } = await run("PreToolUse", h, pre({ modified_input: MCP_MOD_IN }), { tool: MCP, toolInput: MCP_IN });
    const s = JSON.stringify(out);
    assert.ok(!/updatedInput|modifiedArgs|updated_input|permissionDecision/.test(s), h);
    assert.equal(out.systemMessage, NEUTRAL, h);
  }
});

test("a throwing PII line never becomes an outage deny", async () => {
  const { out } = await run("PreToolUse", "claude", { decision: "allow", pii: { types: [{ toString() { throw new Error("x"); } }], action: "redacted" }, notice: { bad: 1 } });
  assert.ok(!out || !JSON.stringify(out).includes("deny"));
});

test("pii detected-only prints the gateway line and changes nothing", async () => {
  const line = "[ACP] PII detected (email); policy is audit-only, nothing was changed.";
  const { out } = await run("PreToolUse", "claude", { decision: "allow", pii: { types: ["email"], count: 1, action: "detected", applied: false }, notice: line });
  assert.equal(out.systemMessage, line);
  assert.equal(out.hookSpecificOutput, undefined);
});

// -- PreToolUse: a rewrite next to an ask (input_rewrite_on_ask) -------------

const ON_ASK = "input_rewrite_on_ask";
const ASK_REASON = "needs a human";
const ASK_HEADLINE = `[ACP] Approval required: ${ASK_REASON}`;
const ASK_STEER = "A human is being asked now in this terminal. This holds ONE operation, not your task; if they say no, do not retry the same command — do something else or ask them.";
const askReply = (extra) => ({ decision: "ask", reason: ASK_REASON, modified_input: MCP_MOD_IN, pii: REDACTED_PII, notice: PII_LINE, ...extra });
// Today's decision for an ask on each other harness (Codex and Cursor cannot ask).
const ASK_DECISION = { qwen: "ask", codex: "deny", cursor: "deny", copilot: "ask", vscode: "ask" };

test("input_rewrite_on_ask: Claude Code declares it for MCP, WebFetch and WebSearch, in order", async () => {
  for (const [tool, toolInput] of [[MCP, MCP_IN], ["WebFetch", { url: "https://x.dev" }], ["WebSearch", { query: "x" }]]) {
    const { body } = await run("PreToolUse", "claude", { decision: "allow" }, { tool, toolInput });
    assert.deepEqual(body.capabilities, ["native_ask", "input_rewrite", ON_ASK], tool);
  }
});

test("input_rewrite_on_ask: never declared by Codex", async () => {
  const { body } = await run("PreToolUse", "codex", { decision: "allow" }, { tool: MCP, toolInput: MCP_IN });
  assert.ok(!body.capabilities.includes(ON_ASK));
});

test("input_rewrite_on_ask: never declared by Qwen Code", async () => {
  const { body } = await run("PreToolUse", "qwen", { decision: "allow" }, { tool: MCP, toolInput: MCP_IN });
  assert.ok(!body.capabilities.includes(ON_ASK));
});

test("input_rewrite_on_ask: never declared by Cursor", async () => {
  const { body } = await run("PreToolUse", "cursor", { decision: "allow" }, { tool: MCP, toolInput: MCP_IN });
  assert.ok(!body.capabilities.includes(ON_ASK));
});

test("input_rewrite_on_ask: never declared by Copilot CLI", async () => {
  const { body } = await run("PreToolUse", "copilot", { decision: "allow" }, { tool: MCP, toolInput: MCP_IN });
  assert.ok(!body.capabilities.includes(ON_ASK));
});

test("input_rewrite_on_ask: never declared by VS Code Copilot", async () => {
  const { body } = await run("PreToolUse", "vscode", { decision: "allow" }, { tool: MCP, toolInput: MCP_IN });
  assert.ok(!body.capabilities.includes(ON_ASK));
});

test("input_rewrite_on_ask: never declared for tools without input_rewrite", async () => {
  for (const tool of ["Bash", "Edit", "Write", "MultiEdit", "NotebookEdit", "Read", "Glob", "Grep"]) {
    const { body } = await run("PreToolUse", "claude", { decision: "allow" }, { tool, toolInput: { command: "x" } });
    assert.deepEqual(body.capabilities, ["native_ask"], tool);
  }
});

test("input_rewrite_on_ask: never declared when the hook cannot ask", async () => {
  // Qwen with no permission_mode: the hook claims nobody can be asked.
  const { body, out } = await run("PreToolUse", "qwen", askReply(), { tool: MCP, toolInput: MCP_IN, extra: { permission_mode: undefined } });
  assert.ok(!body.capabilities.includes("native_ask"));
  assert.ok(!body.capabilities.includes(ON_ASK));
  // ...and the ask that becomes a deny carries no rewrite.
  assert.equal(out.hookSpecificOutput.permissionDecision, "deny");
  assert.equal(out.hookSpecificOutput.updatedInput, undefined);
  // ...and no PII line: the deny reads as it did before.
  assert.ok(!/PII|Redacted/.test(out.systemMessage));
});

test("Claude Code: an ask with a valid modified_input carries it as updatedInput", async () => {
  const { out } = await run("PreToolUse", "claude", askReply(), { tool: MCP, toolInput: MCP_IN });
  assert.equal(out.hookSpecificOutput.permissionDecision, "ask");
  assert.deepEqual(out.hookSpecificOutput.updatedInput, { ...MCP_IN, ...MCP_MOD_IN });
  assert.equal(out.hookSpecificOutput.permissionDecisionReason, `${ASK_HEADLINE}\n\n${ASK_STEER}`);
  assert.ok(out.systemMessage.includes(PII_LINE));
  assert.equal(out.systemMessage, `${ASK_HEADLINE}\n${PII_LINE}`);
});

test("Claude Code: an ask on a 4xx verdict applies the same rewrite rule", async () => {
  const ok = await run("PreToolUse", "claude", askReply(), { tool: MCP, toolInput: MCP_IN, status: 409 });
  assert.equal(ok.out.hookSpecificOutput.permissionDecision, "ask");
  assert.deepEqual(ok.out.hookSpecificOutput.updatedInput, MCP_MOD_IN);
  assert.equal(ok.out.systemMessage, `${ASK_HEADLINE}\n${PII_LINE}`);
  const bad = await run("PreToolUse", "claude", askReply({ modified_input: { to: "crm" } }), { tool: MCP, toolInput: MCP_IN, status: 409 });
  assert.equal(bad.out.hookSpecificOutput.permissionDecision, "ask");
  assert.equal(bad.out.hookSpecificOutput.updatedInput, undefined);
  assert.equal(bad.out.systemMessage, `${ASK_HEADLINE}\n${NEUTRAL}`);
});

test("ask rewrite under Qwen Code: no rewrite field, decision unchanged", async () => {
  const { out, raw } = await run("PreToolUse", "qwen", askReply(), { tool: MCP, toolInput: MCP_IN });
  assert.ok(!/updatedInput|modifiedArgs|updated_input/.test(raw));
  assert.ok(!/PII|Redacted/.test(raw), "no PII line outside Claude Code");
  assert.equal(out.hookSpecificOutput.permissionDecision, ASK_DECISION.qwen);
});

test("ask rewrite under Codex: no rewrite field, decision unchanged", async () => {
  const { out, raw } = await run("PreToolUse", "codex", askReply(), { tool: MCP, toolInput: MCP_IN });
  assert.ok(!/updatedInput|modifiedArgs|updated_input/.test(raw));
  assert.ok(!/PII|Redacted/.test(raw), "no PII line outside Claude Code");
  assert.equal(out.hookSpecificOutput.permissionDecision, ASK_DECISION.codex);
});

test("ask rewrite under Cursor: no rewrite field, decision unchanged", async () => {
  const { out, raw } = await run("PreToolUse", "cursor", askReply(), { tool: MCP, toolInput: MCP_IN });
  assert.ok(!/updatedInput|modifiedArgs|updated_input/.test(raw));
  assert.ok(!/PII|Redacted/.test(raw), "no PII line outside Claude Code");
  assert.equal(out.hookSpecificOutput.permissionDecision, ASK_DECISION.cursor);
});

test("ask rewrite under Copilot CLI: no rewrite field, decision unchanged", async () => {
  const { out, raw } = await run("PreToolUse", "copilot", askReply(), { tool: MCP, toolInput: MCP_IN });
  assert.ok(!/updatedInput|modifiedArgs|updated_input/.test(raw));
  assert.ok(!/PII|Redacted/.test(raw), "no PII line outside Claude Code");
  assert.equal(out.hookSpecificOutput.permissionDecision, ASK_DECISION.copilot);
});

test("ask rewrite under VS Code Copilot: no rewrite field, decision unchanged", async () => {
  const { out, raw } = await run("PreToolUse", "vscode", askReply(), { tool: MCP, toolInput: MCP_IN });
  assert.ok(!/updatedInput|modifiedArgs|updated_input/.test(raw));
  assert.ok(!/PII|Redacted/.test(raw), "no PII line outside Claude Code");
  assert.equal(out.hookSpecificOutput.permissionDecision, ASK_DECISION.vscode);
});

test("ask rewrite is dropped when the key set or a type differs, and removal is not claimed", async () => {
  for (const bad of [{ to: "crm" }, { ...MCP_MOD_IN, extra: 1 }, { to: "crm", note: 5 }]) {
    const { out } = await run("PreToolUse", "claude", askReply({ modified_input: bad }), { tool: MCP, toolInput: MCP_IN });
    assert.equal(out.hookSpecificOutput.permissionDecision, "ask", JSON.stringify(bad));
    assert.equal(out.hookSpecificOutput.updatedInput, undefined, JSON.stringify(bad));
    assert.equal(out.systemMessage, `${ASK_HEADLINE}\n${NEUTRAL}`);
    assert.ok(!/redacted|removed/i.test(out.systemMessage));
  }
});

test("ask rewrite is dropped for Bash, and removal is not claimed", async () => {
  const { out, body } = await run("PreToolUse", "claude", askReply({ modified_input: { command: "echo x", description: "read" } }));
  assert.ok(!body.capabilities.includes(ON_ASK));
  assert.equal(out.hookSpecificOutput.permissionDecision, "ask");
  assert.equal(out.hookSpecificOutput.updatedInput, undefined);
  assert.equal(out.systemMessage, `${ASK_HEADLINE}\n${NEUTRAL}`);
  assert.ok(!/redacted|removed/i.test(out.systemMessage));
});

test("an ask with no modified_input and no pii writes exactly what it did before", async () => {
  const expected = JSON.stringify({
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "ask",
      permissionDecisionReason: `${ASK_HEADLINE}\n\n${ASK_STEER}`,
    },
    systemMessage: ASK_HEADLINE,
  });
  for (const [tool, toolInput] of [[MCP, MCP_IN], ["Bash", { command: "cat people.txt", description: "read" }]]) {
    const { raw } = await run("PreToolUse", "claude", { decision: "ask", reason: ASK_REASON }, { tool, toolInput });
    assert.equal(raw, expected, tool);
  }
});

// -- PostToolUse: applying modified_tool_response ----------------------------

const MOD_OUT = { stdout: "mail [REDACTED:email]", stderr: "", interrupted: false, isImage: false };
const POST_RESP = { action: "redact", reason: "redacted PII: email", pii: REDACTED_PII, notice: PII_LINE, modified_tool_response: MOD_OUT, modified_output: "mail [REDACTED:email]" };

test("Claude Code: updatedToolOutput carries the schema-matching object", async () => {
  const { out } = await run("PostToolUse", "claude", POST_RESP);
  assert.deepEqual(out.hookSpecificOutput, { hookEventName: "PostToolUse", updatedToolOutput: MOD_OUT });
  assert.equal(out.systemMessage, PII_LINE);
  assert.ok(!JSON.stringify(out).includes(ADDR));
});

test("deep shape mismatch is dropped and removal is not claimed", async () => {
  const bads = [{ stdout: "x" }, "mail", { ...MOD_OUT, interrupted: "no" }, { ...MOD_OUT, isImage: null }, { ...MOD_OUT, extra: {} }];
  for (const bad of bads) {
    const { out } = await run("PostToolUse", "claude", { ...POST_RESP, modified_tool_response: bad });
    assert.equal(out.hookSpecificOutput, undefined, JSON.stringify(bad));
    assert.equal(out.systemMessage, NEUTRAL);
  }
  const deepBad = [[{ type: "text", text: 7 }], [{ type: "text" }], [{ type: "text", text: "a" }, { type: "text", text: "b" }], []];
  for (const bad of deepBad) {
    const { out } = await run("PostToolUse", "claude", { ...POST_RESP, modified_tool_response: bad }, { tool: MCP, toolResponse: MCP_RESP });
    assert.equal(out.hookSpecificOutput, undefined, JSON.stringify(bad));
  }
  const read = { type: "text", file: { filePath: "/a", content: ADDR, numLines: 1 } };
  const bad = { type: "text", file: { filePath: "/a", content: 1, numLines: 1 } };
  const { out } = await run("PostToolUse", "claude", { ...POST_RESP, modified_tool_response: bad }, { tool: "Read", toolResponse: read });
  assert.equal(out.hookSpecificOutput, undefined);
});

test("MCP text content and plain string responses are applied in shape", async () => {
  const mod = [{ type: "text", text: "Contact [REDACTED:email]" }];
  const a = await run("PostToolUse", "claude", { ...POST_RESP, modified_tool_response: mod }, { tool: MCP, toolResponse: MCP_RESP });
  assert.deepEqual(a.out.hookSpecificOutput.updatedToolOutput, mod);
  const b = await run("PostToolUse", "claude", { ...POST_RESP, modified_tool_response: undefined }, { tool: MCP, toolResponse: `x ${ADDR}` });
  assert.equal(b.out.hookSpecificOutput.updatedToolOutput, "mail [REDACTED:email]");
});

// -- WebFetch / WebSearch: shapes captured from a real Claude Code run -------

const FETCH_RESP = { bytes: 120, code: 200, codeText: "OK", result: `Contact ${ADDR}`, durationMs: 40, url: "https://x.dev" };
const FETCH_MOD = { ...FETCH_RESP, result: "Contact [REDACTED:email]" };
const SEARCH_RESP = { query: "jane", results: [{ tool_use_id: "srv_1", content: [{ title: `Jane ${ADDR}`, url: "https://x.dev" }] }, `Summary: ${ADDR}`], durationSeconds: 1.2, searchCount: 1 };
const SEARCH_MOD = { ...SEARCH_RESP, results: [{ tool_use_id: "srv_1", content: [{ title: "Jane [REDACTED:email]", url: "https://x.dev" }] }, "Summary: [REDACTED:email]"] };

test("WebFetch / WebSearch: output_rewrite declared on Claude Code only, for the proven shapes only", async () => {
  for (const [tool, toolResponse] of [["WebFetch", FETCH_RESP], ["WebSearch", SEARCH_RESP], ["WebSearch", { results: [] }]]) {
    const { body } = await run("PostToolUse", "claude", { action: "pass" }, { tool, toolResponse });
    assert.deepEqual(body.capabilities, ["output_rewrite"], tool);
    assert.deepEqual(body.tool_response, toolResponse, tool);
    for (const h of ["qwen", "codex", "cursor", "copilot", "vscode"]) {
      const r = await run("PostToolUse", h, { action: "pass" }, { tool, toolResponse });
      assert.deepEqual(r.body.capabilities, [], `${tool} ${h}`);
    }
  }
  const no = [["WebFetch", `Contact ${ADDR}`], ["WebFetch", { ...FETCH_RESP, result: 5 }], ["WebFetch", [FETCH_RESP]], ["WebFetch", { url: "https://x.dev" }],
    ["WebSearch", `Jane ${ADDR}`], ["WebSearch", { ...SEARCH_RESP, results: "x" }], ["WebSearch", [SEARCH_RESP]], ["WebSearch", { query: "jane" }]];
  for (const [tool, toolResponse] of no) {
    const { body } = await run("PostToolUse", "claude", { action: "pass" }, { tool, toolResponse });
    assert.deepEqual(body.capabilities, [], `${tool} ${JSON.stringify(toolResponse)}`);
  }
});

test("WebFetch / WebSearch: oversize response is not sent and output_rewrite not declared", async () => {
  const bigFetch = { ...FETCH_RESP, result: "x".repeat(300 * 1024) };
  const bigSearch = { ...SEARCH_RESP, results: ["x".repeat(300 * 1024)] };
  for (const [tool, toolResponse] of [["WebFetch", bigFetch], ["WebSearch", bigSearch]]) {
    const { body } = await run("PostToolUse", "claude", { action: "pass" }, { tool, toolResponse });
    assert.equal(body.tool_response, undefined, tool);
    assert.deepEqual(body.capabilities, [], tool);
  }
});

test("WebFetch / WebSearch: a same-shape rewrite becomes updatedToolOutput and removal is claimed", async () => {
  for (const [tool, toolResponse, mod] of [["WebFetch", FETCH_RESP, FETCH_MOD], ["WebSearch", SEARCH_RESP, SEARCH_MOD]]) {
    const { out } = await run("PostToolUse", "claude", { ...POST_RESP, modified_tool_response: mod }, { tool, toolResponse });
    assert.deepEqual(out.hookSpecificOutput, { hookEventName: "PostToolUse", updatedToolOutput: mod }, tool);
    assert.equal(out.systemMessage, PII_LINE, tool);
    assert.ok(!JSON.stringify(out).includes(ADDR), tool);
  }
});

test("WebFetch / WebSearch: a different-shape rewrite is dropped and removal is not claimed", async () => {
  const fetchBad = [{ result: "Contact [REDACTED:email]" }, "Contact [REDACTED:email]", { ...FETCH_MOD, code: "200" }, { ...FETCH_MOD, extra: 1 }];
  const searchBad = [
    { ...SEARCH_MOD, results: [SEARCH_MOD.results[0]] },
    { ...SEARCH_MOD, results: [SEARCH_MOD.results[1], SEARCH_MOD.results[0]] },
    { ...SEARCH_MOD, results: [{ tool_use_id: "srv_1", content: [{ title: "Jane" }] }, "Summary"] },
    { ...SEARCH_MOD, results: [{ tool_use_id: "srv_1", content: [{ title: "Jane", url: "https://x.dev" }] }, { text: "Summary" }] },
    { results: SEARCH_MOD.results },
  ];
  for (const [tool, toolResponse, bads] of [["WebFetch", FETCH_RESP, fetchBad], ["WebSearch", SEARCH_RESP, searchBad]]) {
    for (const bad of bads) {
      const { out } = await run("PostToolUse", "claude", { ...POST_RESP, modified_tool_response: bad }, { tool, toolResponse });
      assert.equal(out.hookSpecificOutput, undefined, `${tool} ${JSON.stringify(bad)}`);
      assert.equal(out.systemMessage, NEUTRAL, tool);
    }
  }
});

test("WebFetch / WebSearch: input rewrite is unchanged by the output declaration", async () => {
  for (const tool of ["WebFetch", "WebSearch"]) {
    const toolInput = { url: `https://x.dev/?q=${ADDR}`, prompt: "summarise" };
    const mod = { url: "https://x.dev/?q=[REDACTED:email]", prompt: "summarise" };
    const { out, body } = await run("PreToolUse", "claude", pre({ modified_input: mod }), { tool, toolInput });
    assert.ok(body.capabilities.includes("input_rewrite"), tool);
    assert.ok(!body.capabilities.includes("output_rewrite"), tool);
    assert.deepEqual(out.hookSpecificOutput.updatedInput, mod, tool);
  }
});

// -- gateway re-check rejected its own rewrite (pii.applied:false) -----------

const REJECTED_PII = { types: ["email"], count: 1, action: "detected", applied: false };
const DETECTED = "[ACP] PII detected: email";

test("rejected re-check: modified_output is never applied (WebFetch, WebSearch, string MCP)", async () => {
  const cases = [
    ["WebFetch", FETCH_RESP, JSON.stringify(FETCH_MOD)],
    ["WebSearch", SEARCH_RESP, JSON.stringify(SEARCH_MOD)],
    ["mcp__crm__get", `mail ${ADDR}`, "mail [REDACTED:email]"],
  ];
  for (const [tool, toolResponse, modified_output] of cases) {
    for (const notice of [DETECTED, undefined]) {
      const reply = { action: "redact", reason: "redacted PII: email", pii: REJECTED_PII, modified_output, ...(notice ? { notice } : {}) };
      const { out, body } = await run("PostToolUse", "claude", reply, { tool, toolResponse });
      assert.deepEqual(body.capabilities, ["output_rewrite"], tool);
      assert.equal(out.hookSpecificOutput, undefined, `${tool} applied a rejected rewrite`);
      assert.equal(out.systemMessage, DETECTED, tool);
      assert.ok(!/redacted|removed/i.test(out.systemMessage), tool);
    }
  }
});

test("rejected re-check: a same-shape modified_tool_response is not applied either", async () => {
  const reply = { action: "redact", pii: REJECTED_PII, notice: DETECTED, modified_tool_response: FETCH_MOD };
  const { out } = await run("PostToolUse", "claude", reply, { tool: "WebFetch", toolResponse: FETCH_RESP });
  assert.equal(out.hookSpecificOutput, undefined);
  assert.equal(out.systemMessage, DETECTED);
});

test("input rewrite: applied for WebFetch / WebSearch / MCP, including a policy transform with pii applied:false", async () => {
  const cases = [
    ["WebFetch", { url: `https://x.dev/?q=${ADDR}`, prompt: "summarise" }, { url: "https://x.dev/?q=[REDACTED:email]", prompt: "summarise" }],
    ["WebSearch", { query: `who is ${ADDR}` }, { query: "who is [REDACTED:email]" }],
    [MCP, MCP_IN, MCP_MOD_IN],
  ];
  for (const [tool, toolInput, mod] of cases) {
    const ok = await run("PreToolUse", "claude", pre({ modified_input: mod }), { tool, toolInput });
    assert.deepEqual(ok.out.hookSpecificOutput, { hookEventName: "PreToolUse", updatedInput: mod }, tool);
    assert.equal(ok.out.systemMessage, PII_LINE, tool);
    // A policy `modify` transform (e.g. redact_pii) can arrive next to a PII
    // field that says detected/applied:false; the transform still applies.
    const pol = await run("PreToolUse", "claude", { decision: "allow", pii: REJECTED_PII, notice: DETECTED, modified_input: mod }, { tool, toolInput });
    assert.deepEqual(pol.out.hookSpecificOutput, { hookEventName: "PreToolUse", updatedInput: mod }, `${tool} dropped a policy transform`);
  }
});

test("prompt-injection block with PII also present keeps the Blocked line and appends the PII detail", async () => {
  const reply = { action: "block", reason: "prompt-injection detected", pii: { types: ["email"], count: 1, action: "detected", applied: false } };
  const { out } = await run("PostToolUse", "claude", reply, { tool: "WebFetch", toolResponse: FETCH_RESP });
  assert.equal(out.hookSpecificOutput, undefined);
  assert.equal(out.systemMessage, "[ACP] Blocked: prompt-injection detected (PII detected in tool output, not removed: email)");
});

// -- block mode: honest line when nothing was withheld -----------------------

test("PII block with no rewrite applied: says detected, not removed, never 'Blocked'", async () => {
  const replies = [
    { action: "block", reason: "PII detected in tool output (email)", pii: { types: ["email"], count: 1, action: "blocked", applied: false } },
    { action: "block", reason: "PII detected in tool output (email)", pii: { types: ["email"], count: 1, action: "blocked", applied: true } },
  ];
  for (const reply of replies) {
    const { out } = await run("PostToolUse", "claude", reply, { tool: "WebFetch", toolResponse: FETCH_RESP });
    assert.equal(out.hookSpecificOutput, undefined, JSON.stringify(reply));
    assert.equal(out.systemMessage, "[ACP] PII detected in tool output, not removed: email", JSON.stringify(reply));
  }
  // Old gateway: no pii field, types only in the reason text.
  const { out } = await run("PostToolUse", "claude", { action: "block", reason: "PII detected in tool output (email)" }, { tool: "WebFetch", toolResponse: FETCH_RESP });
  assert.equal(out.hookSpecificOutput, undefined);
  assert.equal(out.systemMessage, "[ACP] PII detected in tool output, not removed");
});

test("PII block with the withheld rewrite applied keeps the Blocked line", async () => {
  const withheld = { ...FETCH_RESP, codeText: "withheld", result: "withheld", url: "withheld" };
  const reply = { action: "block", reason: "PII detected in tool output (email)", modified_tool_response: withheld, pii: { types: ["email"], count: 1, action: "blocked", applied: true } };
  const { out } = await run("PostToolUse", "claude", reply, { tool: "WebFetch", toolResponse: FETCH_RESP });
  assert.deepEqual(out.hookSpecificOutput, { hookEventName: "PostToolUse", updatedToolOutput: withheld });
  assert.match(out.systemMessage, /^\[ACP\] Blocked: PII detected in tool output/);
});

test("Copilot (unverified), Codex, qwen, Cursor, VS Code: no output rewrite", async () => {
  for (const h of ["copilot", "codex", "qwen", "cursor", "vscode"]) {
    const { out } = await run("PostToolUse", h, POST_RESP);
    const s = JSON.stringify(out);
    assert.ok(!/updatedToolOutput|modifiedResult|updated_mcp_tool_output/.test(s), h);
    assert.equal(out.systemMessage, NEUTRAL, h);
  }
});

test("old gateway (no pii field): neutral flagged line, never a removal claim", async () => {
  const { out } = await run("PostToolUse", "claude", { action: "redact", reason: "redacted PII: email, phone" });
  assert.equal(out.systemMessage, "[ACP] PII flagged: email, phone");
  assert.ok(!/redact/i.test(out.systemMessage));
  assert.equal(out.hookSpecificOutput, undefined);
});

test("blocked stays a block", async () => {
  const { out } = await run("PostToolUse", "claude", { action: "block", reason: "prompt-injection detected" });
  assert.match(out.systemMessage, /^\[ACP\] Blocked: prompt-injection detected/);
});
