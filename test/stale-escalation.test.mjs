
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
// Since #50 the hook ignores ACP_GOVERN_BASE unless the origin is an ACP host;
// the loopback stub is reached via ~/.acp/dev_base_override, which this shim
// writes into the temp HOME when ACP_TEST_DEV_BASE=1 is in the spawn env.
import "./_dev-base.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const GOVERN = join(ROOT, "bin", "govern.mjs");
const LOOPBACK = [127, 0, 0, 1].join(".");

const UPGRADE = "[ACP] Governance plugin claude-code-plugin v0.21.0 is outdated — v0.25.0 is current.";
const OFFER = "[ACP] Enforcement would have held 3 calls this week. Turn it on: /acp-enforce";

function freshHome() {
  const home = mkdtempSync(join(tmpdir(), "acp-stale-escalation-"));
  mkdirSync(join(home, ".acp"), { recursive: true });
  // A workspace key routes the run down the cloud path and arms the flush.
  writeFileSync(join(home, ".acp", "credentials"), "gsk_test_deadbeef\n");
  return home;
}

function fakeGateway(attestBody, attestHeaders = {}) {
  return new Promise((resolve) => {
    const received = [];
    const server = createServer((req, res) => {
      let raw = "";
      req.on("data", (c) => { raw += c; });
      req.on("end", () => {
        received.push({ url: req.url, body: raw });
        res.writeHead(200, { "content-type": "application/json", ...(req.url === "/govern/attest" ? attestHeaders : {}) });
        res.end(JSON.stringify(req.url === "/govern/attest" ? attestBody : { ok: true, accepted: 1 }));
      });
    });
    server.listen(0, LOOPBACK, () => resolve({ server, received, port: server.address().port }));
  });
}

function sessionStart(home, port) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [GOVERN], {
      env: { PATH: process.env.PATH, HOME: home, ACP_TEST_DEV_BASE: "1", ACP_GOVERN_BASE: `http://${LOOPBACK}:${port}`, CLAUDE_CODE_ENTRYPOINT: "cli" },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    const killer = setTimeout(() => child.kill("SIGKILL"), 15000);
    child.stdout.on("data", (c) => { stdout += c; });
    child.stderr.on("data", (c) => { stderr += c; });
    child.on("close", (status) => { clearTimeout(killer); resolve({ status, stdout, stderr }); });
    child.stdin.end(JSON.stringify({ hook_event_name: "SessionStart", session_id: "s-43", cwd: "/work" }));
  });
}

// The whole stdout must be ONE object: JSON.parse rejects two concatenated
// documents, which is exactly what Claude Code does.
function parseOne(stdout) {
  let out;
  assert.doesNotThrow(() => { out = JSON.parse(stdout); }, `stdout is not a single JSON document: ${stdout}`);
  assert.equal(typeof out, "object");
  assert.ok(out && !Array.isArray(out));
  assert.equal(JSON.stringify(out), stdout.trim(), "stdout carries exactly one object and nothing else");
  return out;
}

// Escalation by severity. Evidence: a machine sat on 0.31.0 while 0.36.2
// was current; the stale line went to the model only and once a day, so
// the human never saw it. Now: the stale line also reaches the human, and
// below-minimum shows on EVERY session start.

import { staleNoticeLevel, shouldShowStaleNotice } from "../lib/staleNotice.mjs";
import { readFileSync } from "node:fs";

test("staleNoticeLevel: below_min wins, then outdated, else null", () => {
  assert.equal(staleNoticeLevel({ current: "0.4.0", latest: "0.16.0", minGood: "0.12.0" }), "below_min");
  assert.equal(staleNoticeLevel({ current: "0.14.0", latest: "0.16.0", minGood: "0.12.0" }), "outdated");
  assert.equal(staleNoticeLevel({ current: "0.16.0", latest: "0.16.0", minGood: "0.12.0" }), null);
  assert.equal(staleNoticeLevel({ current: "0.16.0", latest: null, minGood: null }), null);
});

test("shouldShowStaleNotice: below_min at SessionStart ignores the 24h marker; elsewhere it does not", () => {
  const dir = mkdtempSync(join(tmpdir(), "acp-stale-level-"));
  const fs = { readFileSync, writeFileSync, mkdirSync };
  const markerPath = join(dir, ".stale-notice");
  try {
    writeFileSync(markerPath, String(Date.now()));
    assert.equal(shouldShowStaleNotice({ level: "below_min", sessionStart: true, markerPath, fs }), true);
    assert.equal(shouldShowStaleNotice({ level: "below_min", sessionStart: false, markerPath, fs }), false);
    assert.equal(shouldShowStaleNotice({ level: "outdated", sessionStart: true, markerPath, fs }), false);
    assert.equal(shouldShowStaleNotice({ level: null, sessionStart: true, markerPath, fs }), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("outdated: stale line reaches the HUMAN once, not again the same day", async () => {
  const home = freshHome();
  const gw = await fakeGateway({ ok: true, verdict: "attested" }, { "X-ACP-Latest-Version": "99.0.0" });
  try {
    const first = parseOne((await sessionStart(home, gw.port)).stdout);
    assert.match(first.systemMessage, /governance hook v.* is outdated \(v99\.0\.0 current\)/);
    assert.match(first.hookSpecificOutput.additionalContext, /is outdated \(v99\.0\.0 current\)/, "model still sees it");
    const second = await sessionStart(home, gw.port);
    assert.equal(second.stdout.trim(), "", "second session the same day is quiet");
  } finally {
    gw.server.close();
    rmSync(home, { recursive: true, force: true });
  }
});

test("below minimum: stale line reaches the human on EVERY session start", async () => {
  const home = freshHome();
  const gw = await fakeGateway({ ok: true, verdict: "attested" }, { "X-ACP-Latest-Version": "99.0.0", "X-ACP-Min-Good-Version": "98.0.0" });
  try {
    for (let i = 0; i < 3; i++) {
      const r = await sessionStart(home, gw.port);
      assert.equal(r.status, 0, r.stderr);
      const out = parseOne(r.stdout);
      assert.match(out.systemMessage, /below the minimum supported v98\.0\.0 — denies may not be enforced/, `session ${i + 1}`);
    }
  } finally {
    gw.server.close();
    rmSync(home, { recursive: true, force: true });
  }
});

test("outdated + human-worded upgrade_notice: one human line, not two", async () => {
  const home = freshHome();
  const UP = "[ACP] A newer ACP plugin is available. Run /acp-upgrade";
  const gw = await fakeGateway({ ok: true, verdict: "attested", upgrade_notice: UP }, { "X-ACP-Latest-Version": "99.0.0" });
  try {
    const out = parseOne((await sessionStart(home, gw.port)).stdout);
    assert.ok(out.systemMessage.includes(UP));
    assert.doesNotMatch(out.systemMessage, /governance hook v.* is outdated/);
  } finally {
    gw.server.close();
    rmSync(home, { recursive: true, force: true });
  }
});
