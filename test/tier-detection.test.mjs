// Wire-level tests for tier detection in bin/govern.mjs
// (gatewaystack-connect#692: truthful tier labels).
//
// Run with: node --test test/tier-detection.test.mjs
//
// Each test spawns the real hook the way a harness does — JSON on stdin —
// against a local capture server standing in for the gateway, then asserts
// the agent_tier the hook actually put on the wire. The regressions these
// guard: headless/cron runs reporting "interactive" (the loosest tier for
// the most unattended shape), Task-spawned subagents being undetectable,
// and auto mode (a human at the terminal) reporting "subagent".

import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { mkdtempSync, mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import "./_dev-base.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const GOVERN = join(ROOT, "bin", "govern.mjs");

let HOME;
let server;
let baseUrl;
let captured;          // bodies the hook sent, in order
let nextResponse;      // what the fake gateway answers

before(async () => {
  server = createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      try { captured.push({ path: req.url, body: JSON.parse(raw) }); } catch { captured.push({ path: req.url, body: null }); }
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(nextResponse));
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(() => server.close());

beforeEach(() => {
  // Fresh HOME per test: the tier-notice session marker and lapse log are
  // per-HOME state, and sharing one would leak dedupe across tests.
  if (HOME) rmSync(HOME, { recursive: true, force: true });
  HOME = mkdtempSync(join(tmpdir(), "acp-tier-test-"));
  mkdirSync(join(HOME, ".acp"), { recursive: true });
  captured = [];
  nextResponse = { decision: "allow", reason: "allowed by policy" };
});

// Spawn the hook with a fully controlled env. spawnSync would block the
// event loop and starve the capture server, so this is the async form.
function hook(inputObj, env = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [GOVERN], {
      env: {
        HOME,
        PATH: process.env.PATH,
        ACP_BEARER_TOKEN: "test-token",
        ACP_TEST_DEV_BASE: "1", ACP_GOVERN_BASE: baseUrl,
        ACP_TEST_DEV_BASE: "1", ACP_API_BASE: baseUrl,
        // No CLAUDE_CODE_ENTRYPOINT / CI unless a test sets them — the
        // parent process may be running under CI itself.
        ...env,
      },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (c) => (stdout += c));
    child.stderr.on("data", (c) => (stderr += c));
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stdout, stderr }));
    child.stdin.end(JSON.stringify(inputObj));
  });
}

const pre = (extra = {}) => ({
  tool_name: "Bash",
  tool_input: { command: "echo hi" },
  session_id: "sess-1",
  hook_event_name: "PreToolUse",
  ...extra,
});

function sentTier() {
  assert.equal(captured.length, 1, "expected exactly one gateway call");
  return captured[0].body.agent_tier;
}

test("interactive terminal (entrypoint cli, default mode) reports interactive", async () => {
  await hook(pre({ permission_mode: "default" }), { CLAUDE_CODE_ENTRYPOINT: "cli" });
  assert.equal(sentTier(), "interactive");
});

test("auto mode is a HUMAN at the terminal — interactive, not subagent", async () => {
  await hook(pre({ permission_mode: "auto" }), { CLAUDE_CODE_ENTRYPOINT: "cli" });
  assert.equal(sentTier(), "interactive");
});

test("cloud routine (entrypoint remote_trigger, auto mode) is unattended: background, attended claim false", async () => {
  // Observed on a claude.ai routine run: CLAUDE_CODE_ENTRYPOINT=remote_trigger,
  // permission_mode "auto". Its permission dialog is answered with nobody
  // present, so a hold must go to the console, not the dialog.
  await hook(pre({ permission_mode: "auto" }), { CLAUDE_CODE_ENTRYPOINT: "remote_trigger", CLAUDE_CODE_REMOTE: "true" });
  assert.equal(sentTier(), "background");
  assert.equal(captured[0].body.attended?.claim, false);
});

test("auto mode at a terminal still claims attended", async () => {
  await hook(pre({ permission_mode: "auto" }), { CLAUDE_CODE_ENTRYPOINT: "cli" });
  assert.equal(captured[0].body.attended?.claim, true);
});

test("headless -p run (entrypoint sdk-cli) reports background, not interactive", async () => {
  await hook(pre({ permission_mode: "default" }), { CLAUDE_CODE_ENTRYPOINT: "sdk-cli" });
  assert.equal(sentTier(), "background");
});

test("SDK-driven and CI entrypoints report background", async () => {
  for (const entry of ["sdk-ts", "sdk-py", "mcp", "claude-code-github-action", "remote_trigger"]) {
    captured = [];
    await hook(pre(), { CLAUDE_CODE_ENTRYPOINT: entry });
    assert.equal(sentTier(), "background", `entrypoint ${entry}`);
  }
});

test("CI env var alone reports background", async () => {
  await hook(pre({ permission_mode: "default" }), { CLAUDE_CODE_ENTRYPOINT: "cli", CI: "true" });
  assert.equal(sentTier(), "background");
});

test("Task-spawned subagent (agent_id on hook input) reports subagent", async () => {
  await hook(pre({ permission_mode: "default", agent_id: "agent-abc", agent_type: "Explore" }), { CLAUDE_CODE_ENTRYPOINT: "cli" });
  assert.equal(sentTier(), "subagent");
});

// Claude Code also sets agent_id / agent_type for in-process teammates in an
// agent team. A teammate is an agent, not the human, so it gets the
// subagent tier too; there is no separate teammate tier.
test("in-process teammate (agent_id + agent_type on hook input) reports subagent", async () => {
  await hook(
    pre({ permission_mode: "default", agent_id: "researcher@my-team", agent_type: "researcher" }),
    { CLAUDE_CODE_ENTRYPOINT: "cli" },
  );
  assert.equal(sentTier(), "subagent");
  assert.deepEqual(captured[0].body.tier_signals, { entrypoint: "cli", agentId: true });
});

test("a subagent inside a headless run is still unattended — background wins", async () => {
  await hook(pre({ agent_id: "agent-abc" }), { CLAUDE_CODE_ENTRYPOINT: "sdk-cli" });
  assert.equal(sentTier(), "background");
});

test("bypassPermissions reports background regardless of entrypoint", async () => {
  await hook(pre({ permission_mode: "bypassPermissions" }), { CLAUDE_CODE_ENTRYPOINT: "cli" });
  assert.equal(sentTier(), "background");
});

test("tier_signals ride along so the server can audit what drove the claim", async () => {
  await hook(pre({ agent_id: "agent-abc" }), { CLAUDE_CODE_ENTRYPOINT: "cli" });
  assert.deepEqual(captured[0].body.tier_signals, { entrypoint: "cli", agentId: true });
});

test("server tier-divergence notice is relayed as a systemMessage on allow", async () => {
  nextResponse = {
    decision: "allow",
    reason: "allowed by policy",
    notice: "[ACP] tier divergence: client reported tier \"interactive\", enforced as \"api\" (scoped API key credential enforces api-tier policy). Recorded for audit; this note does not block the call.",
  };
  const res = await hook(pre({ permission_mode: "default" }), { CLAUDE_CODE_ENTRYPOINT: "cli" });
  const out = JSON.parse(res.stdout);
  assert.match(out.systemMessage, /tier divergence/);
  // Exactly one JSON object on stdout — the notice must never produce a second.
  assert.doesNotThrow(() => JSON.parse(res.stdout));
});

test("the divergence notice is deduped within a session (flag once, not per call)", async () => {
  nextResponse = { decision: "allow", notice: "[ACP] tier divergence: ..." };
  const first = await hook(pre());
  assert.match(JSON.parse(first.stdout).systemMessage, /tier divergence/);
  const second = await hook(pre());
  assert.equal(second.stdout, "", "second call in the same session stays silent");
  // A new session surfaces it again.
  const newSession = await hook(pre({ session_id: "sess-2" }));
  assert.match(JSON.parse(newSession.stdout).systemMessage, /tier divergence/);
});

// gatewaystack-connect#1502: the dedupe is per CLASS of notice, not one
// notice per session. A tier flag on call 1 must not swallow a trifecta
// shadow notice on call 2; the same class twice is still deduped.
const TRIFECTA_NOTICE = "[ACP shadow] Would have asked before this call — prompt-injection trifecta: this session accessed private data (leg A — Bash.cat at 12:00:00Z) and took in untrusted external content (leg B — WebFetch at 12:00:05Z); this call (Bash.curl) can send data out (leg C). Nothing was blocked. To make this standing, queue a rule with acp_propose_rule.";
test("a tier notice does not silence a later trifecta notice in the same session (per-class dedupe)", async () => {
  nextResponse = { decision: "allow", notice: "[ACP] tier divergence: ..." };
  const first = await hook(pre());
  assert.match(JSON.parse(first.stdout).systemMessage, /tier divergence/);
  nextResponse = { decision: "allow", notice: TRIFECTA_NOTICE };
  const second = await hook(pre());
  assert.match(JSON.parse(second.stdout).systemMessage, /Would have asked before this call/);
  // Same class again: silent.
  const third = await hook(pre());
  assert.equal(third.stdout, "", "a second trifecta notice in the same session stays silent");
  // And the tier class is still deduped too.
  nextResponse = { decision: "allow", notice: "[ACP] tier divergence: ..." };
  const fourth = await hook(pre());
  assert.equal(fourth.stdout, "", "the tier notice does not come back");
});

test("shadow counterfactual notices dedupe per tool, and the per-session class cap holds", async () => {
  const shown = [];
  for (const tool of ["Bash.rm", "Bash.git", "Bash.curl", "Bash.ssh", "Bash.gh", "Bash.psql"]) {
    nextResponse = { decision: "allow", notice: `[ACP shadow] That was ${tool} — would have been held. Nothing was blocked.` };
    const res = await hook(pre());
    if (res.stdout) shown.push(tool);
  }
  // Four distinct classes surface; the fifth and sixth hit the cap.
  assert.deepEqual(shown, ["Bash.rm", "Bash.git", "Bash.curl", "Bash.ssh"]);
  nextResponse = { decision: "allow", notice: "[ACP shadow] That was Bash.rm — would have been held. Nothing was blocked." };
  const repeat = await hook(pre());
  assert.equal(repeat.stdout, "", "a repeated class stays silent");
});

test("a policy deny still denies — the notice path never loosens enforcement", async () => {
  nextResponse = { decision: "deny", reason: "denied by api tier (scoped API key; session reported interactive) policy for Bash.echo" };
  const res = await hook(pre());
  const out = JSON.parse(res.stdout);
  assert.equal(out.hookSpecificOutput.permissionDecision, "deny");
  assert.match(out.systemMessage, /scoped API key; session reported interactive/);
});
