// The attest call reports whether model calls go through the ACP proxy, and
// the hook's own unpriced-session notice yields to the gateway's line.
//
// Run with: node --test test/proxied-flag-and-offer.test.mjs
//
// Invariants:
//   1. SessionStart's attest body carries proxied:false on plain launch and
//      proxied:true when the provider base URL points at ACP.
//   2. The gateway's `offer` is printed once, in the one systemMessage.
//   3. When that offer names a launcher, the first allowed tool call of the
//      same session does NOT also print the hook's own unpriced notice.
//   4. When the gateway sent no such line (older gateway, or an unrelated
//      offer), the hook's own notice still shows on the first allowed call.
//   5. No account (local mode): no gateway call, gateway offer never shown.
//   6. A failing gateway leaves session start silent and the notice intact.

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, existsSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import "./_dev-base.mjs";

const GOVERN = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "govern.mjs");
const LOOPBACK = [127, 0, 0, 1].join(".");
const PROXY_OFFER = "[ACP] Model calls in this session are not going through ACP. Launch with `claude-acp` to price them.";
const OTHER_OFFER = "[ACP] Enforcement would have held 3 calls this week. Turn it on: /acp-enforce";

let HOME;
let server;
let baseUrl;
let attestBodies;
let attestResponse;
let attestStatus;

before(async () => {
  HOME = mkdtempSync(join(tmpdir(), "acp-proxied-test-"));
  mkdirSync(join(HOME, ".acp", "bin"), { recursive: true });
  writeFileSync(join(HOME, ".acp", "credentials"), "gsk_test_deadbeef\n");
  writeFileSync(join(HOME, ".acp", "bin", "claude-acp"), "#!/bin/sh\n");
  server = createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => { raw += c; });
    req.on("end", () => {
      res.setHeader("content-type", "application/json");
      if (req.url === "/govern/attest") {
        attestBodies.push(JSON.parse(raw));
        res.statusCode = attestStatus;
        res.end(JSON.stringify(attestResponse));
        return;
      }
      res.end(JSON.stringify(req.url === "/govern/tool-use" ? { decision: "allow" } : { action: "pass" }));
    });
  });
  await new Promise((resolve) => server.listen(0, LOOPBACK, resolve));
  baseUrl = `http://${LOOPBACK}:${server.address().port}`;
});

after(() => {
  server?.close();
  rmSync(HOME, { recursive: true, force: true });
});

function reset(response = { ok: true, verdict: "attested" }, status = 200) {
  attestBodies = [];
  attestResponse = response;
  attestStatus = status;
}

function run(input, { env = {}, home = HOME } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [GOVERN], {
      env: { HOME: home, PATH: process.env.PATH, ACP_TEST_DEV_BASE: "1", ACP_GOVERN_BASE: baseUrl, CLAUDE_CODE_ENTRYPOINT: "cli", ...env },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    const killer = setTimeout(() => child.kill("SIGKILL"), 15000);
    child.stdout.on("data", (c) => { stdout += c; });
    child.on("error", reject);
    child.on("close", () => {
      clearTimeout(killer);
      try { resolve(stdout.trim() ? JSON.parse(stdout) : null); } catch (e) { reject(new Error(`unparseable stdout: ${stdout}`)); }
    });
    child.stdin.end(JSON.stringify(input));
  });
}

const start = (sid, opts) => run({ hook_event_name: "SessionStart", session_id: sid, cwd: "/work" }, opts);
const tool = (sid, opts) => run({ hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "ls" }, cwd: "/tmp", session_id: sid }, opts);
const isOwnNotice = (out) => typeof out?.systemMessage === "string" && out.systemMessage.includes("Shown once per session.");

test("attest body carries proxied:false on a plain launch and proxied:true behind the ACP proxy", async () => {
  reset();
  await start("p-1");
  assert.equal(attestBodies.length, 1);
  assert.equal(attestBodies[0].proxied, false);
  reset();
  await start("p-2", { env: { ANTHROPIC_BASE_URL: "https://api.agenticcontrolplane.com/proxy" } });
  assert.equal(attestBodies[0].proxied, true);
  // The Codex launcher routes through its provider config: no base-URL
  // variable, only the key the launcher exports. Still proxy mode.
  attestBodies.length = 0;
  await start("p-2b", { env: { ACP_KEY: "test-key" } });
  assert.equal(attestBodies[0].proxied, true);
});

test("the gateway's offer is printed once at session start", async () => {
  reset({ ok: true, verdict: "attested", offer: PROXY_OFFER });
  const out = await start("p-3");
  assert.equal(out.systemMessage, PROXY_OFFER);
});

test("gateway proxy line arrived: the hook's own unpriced notice stays quiet for the session", async () => {
  reset({ ok: true, verdict: "attested", offer: PROXY_OFFER });
  await start("p-4");
  assert.equal(isOwnNotice(await tool("p-4")), false);
  assert.equal(await tool("p-4"), null);
});

test("no gateway line (older gateway): the hook's own notice still shows, once", async () => {
  reset({ ok: true, verdict: "attested" });
  await start("p-5");
  assert.equal(isOwnNotice(await tool("p-5")), true);
  assert.equal(isOwnNotice(await tool("p-5")), false);
});

test("an unrelated offer does not suppress the hook's own notice", async () => {
  reset({ ok: true, verdict: "attested", offer: OTHER_OFFER });
  const out = await start("p-6");
  assert.equal(out.systemMessage, OTHER_OFFER);
  assert.equal(isOwnNotice(await tool("p-6")), true);
});

test("a proxied session never claims the marker, whatever the offer says", async () => {
  reset({ ok: true, verdict: "attested", offer: PROXY_OFFER });
  await start("p-7", { env: { ANTHROPIC_BASE_URL: "https://api.agenticcontrolplane.com/proxy" } });
  assert.equal(existsSync(join(HOME, ".acp", "session-notices", "unpriced-p-7")), false);
});

test("a failing gateway: session start silent, own notice intact", async () => {
  reset({ error: "boom" }, 500);
  assert.equal(await start("p-8"), null);
  assert.equal(isOwnNotice(await tool("p-8")), true);
});

test("local mode (no account): no gateway call, nothing printed at session start", async () => {
  reset({ ok: true, verdict: "attested", offer: PROXY_OFFER });
  const bare = mkdtempSync(join(tmpdir(), "acp-proxied-local-"));
  try {
    // No account: the pre-existing no-key line (or silence) is all there is;
    // the gateway is never called and its offer never shown.
    const out = await start("p-9", { home: bare });
    assert.equal(attestBodies.length, 0);
    assert.ok(!JSON.stringify(out ?? {}).includes(PROXY_OFFER));
  } finally {
    rmSync(bare, { recursive: true, force: true });
  }
});
