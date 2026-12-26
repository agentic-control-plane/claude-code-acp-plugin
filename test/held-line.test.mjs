// A held call is waiting, not refused. The person reads one line with the
// ACP code, what is held and the link; the model still receives the full
// reason in permissionDecisionReason. Without a usable link or summary the
// person's message stays the "Denied by policy" text.
//
// Run with: node --test test/held-line.test.mjs

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import "./_dev-base.mjs";

const GOVERN = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "govern.mjs");
const LOOPBACK = [127, 0, 0, 1].join(".");
const APPROVAL_ID = "5f00c0de-0000-4000-8000-000000000000";
const URL_OK = `https://cloud.agenticcontrolplane.com/approvals?id=${APPROVAL_ID}`;
const REASON = `approval-requested:${APPROVAL_ID} — approvers notified; call acp_wait_approval with approval_id "${APPROVAL_ID}".`;
const HELD_LINE = `[ACP] Held for your approval: ACP-5F00 · Bash · rm -rf build/ · ${URL_OK}`;
const DENIED_LINE = `[ACP] Denied by policy: ${REASON}`;

let HOME;
before(() => {
  HOME = mkdtempSync(join(tmpdir(), "acp-held-line-test-"));
  mkdirSync(join(HOME, ".acp"), { recursive: true });
});
after(() => rmSync(HOME, { recursive: true, force: true }));

const held = (overrides = {}) => ({
  decision: "deny",
  kind: "delegate",
  reason: REASON,
  approval_id: APPROVAL_ID,
  approval_code: "5F00",
  approval_url: URL_OK,
  approval_summary: "Bash · rm -rf build/",
  approval_status: "pending",
  ...overrides,
});

function stubGateway(payload) {
  const server = createServer((_req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(payload));
  });
  return new Promise((resolve) =>
    server.listen(0, LOOPBACK, () =>
      resolve({ server, base: `http://${LOOPBACK}:${server.address().port}` })));
}

/** Runs the hook against a gateway that answers `verdict`; returns its stdout object. */
async function runHook(verdict) {
  const { server, base } = await stubGateway(verdict);
  try {
    return await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [GOVERN], {
        env: {
          HOME,
          PATH: process.env.PATH,
          ACP_TEST_DEV_BASE: "1", ACP_GOVERN_BASE: base,
          ACP_BEARER_TOKEN: "gsk_test_token",
          ACP_CLIENT: "test",
          CLAUDE_CODE_ENTRYPOINT: "cli",
        },
      });
      let out = "";
      child.stdout.on("data", (d) => { out += d; });
      child.on("error", reject);
      child.on("close", () => {
        try { resolve(JSON.parse(out)); } catch (e) { reject(e); }
      });
      child.stdin.end(JSON.stringify({
        session_id: "t", cwd: "/tmp", hook_event_name: "PreToolUse",
        tool_name: "Bash", tool_use_id: "t1",
        tool_input: { command: "echo hi" },
        permission_mode: "default",
      }));
    });
  } finally { server.close(); }
}

/** The model's side: a deny carrying the whole reason and the wait steer. */
function assertModelGetsFullReason(out) {
  const h = out.hookSpecificOutput;
  assert.deepEqual(Object.keys(h).sort(), ["hookEventName", "permissionDecision", "permissionDecisionReason"]);
  assert.equal(h.hookEventName, "PreToolUse");
  assert.equal(h.permissionDecision, "deny");
  assert.ok(h.permissionDecisionReason.startsWith(`${DENIED_LINE}\n\nThis call is decided in the ACP console`),
    h.permissionDecisionReason);
}

test("a held verdict shows the person one line and the model the full reason", async () => {
  const out = await runHook(held());
  assert.equal(out.systemMessage, HELD_LINE);
  assertModelGetsFullReason(out);
});

test("a plain deny is unchanged for both audiences", async () => {
  const reason = "denied by api tier policy for Bash.curl";
  // A link and summary without an approval id do not make it a hold.
  const out = await runHook({ decision: "deny", reason, approval_url: URL_OK, approval_summary: "Bash · curl" });
  assert.equal(out.systemMessage, `[ACP] Denied by policy: ${reason}`);
  assert.equal(out.hookSpecificOutput.permissionDecision, "deny");
  assert.ok(out.hookSpecificOutput.permissionDecisionReason.startsWith(`[ACP] Denied by policy: ${reason}\n\n`));
});

test("a held verdict without a usable summary keeps today's message", async () => {
  for (const approval_summary of [undefined, "", " \n\t ", "\u200b\u2060"]) {
    const out = await runHook(held({ approval_summary }));
    assert.equal(out.systemMessage, DENIED_LINE, JSON.stringify(approval_summary));
    assertModelGetsFullReason(out);
  }
});

test("a held verdict without an https link keeps today's message", async () => {
  for (const approval_url of [undefined, "", "http://example.com/approvals", "javascript:alert(1)"]) {
    const out = await runHook(held({ approval_url }));
    assert.equal(out.systemMessage, DENIED_LINE, String(approval_url));
    assertModelGetsFullReason(out);
  }
});

test("newlines and control characters in the summary and link never break the line", async () => {
  const out = await runHook(held({
    approval_summary: "Bash ·\r\nrm\t-rf\u2028\u001bbuild/\n",
    approval_url: `${URL_OK.slice(0, 20)}\n\u0007${URL_OK.slice(20)}\n`,
  }));
  assert.equal(out.systemMessage, HELD_LINE);
  assertModelGetsFullReason(out);
});

test("a URL inside the summary is defanged, so the approval link is the only link", async () => {
  const out = await runHook(held({ approval_summary: "Bash · echo https://evil.example/approvals · HTTP://evil.example" }));
  assert.equal(out.systemMessage,
    `[ACP] Held for your approval: ACP-5F00 · Bash · echo https[:]//evil.example/approvals · HTTP[:]//evil.example · ${URL_OK}`);
  assert.equal(out.systemMessage.split("://").length, 2);
  assertModelGetsFullReason(out);
});

test("zero-width characters in the summary are removed and cannot hide a URL from the defang", async () => {
  const out = await runHook(held({ approval_summary: "Bash · cu\u200brl https:\u200b/\u2060/evil.example\ufeff" }));
  assert.equal(out.systemMessage,
    `[ACP] Held for your approval: ACP-5F00 · Bash · curl https[:]//evil.example · ${URL_OK}`);
  assertModelGetsFullReason(out);
});

test("a link that hides its real host or does not parse counts as missing", async () => {
  for (const approval_url of [
    "https://cloud.agenticcontrolplane.com@evil.example/x",
    "https://cloud.agenticcontrolplane.com\n@evil.example/x",
    "https://:secret@evil.example/x",
    "https://",
  ]) {
    const out = await runHook(held({ approval_url }));
    assert.equal(out.systemMessage, DENIED_LINE, JSON.stringify(approval_url));
    assertModelGetsFullReason(out);
  }
});

test("invisible characters in the link are shown encoded", async () => {
  const out = await runHook(held({ approval_url: "https://cloud.agenticcontrolplane.com/appro\u200bvals" }));
  assert.equal(out.systemMessage,
    "[ACP] Held for your approval: ACP-5F00 · Bash · rm -rf build/ · https://cloud.agenticcontrolplane.com/appro%E2%80%8Bvals");
});

test("a malformed code falls back to the one derived from the approval id", async () => {
  for (const approval_code of [" \n", "\u0007", "5F00·https://evil.example", "A".repeat(200)]) {
    const out = await runHook(held({ approval_code }));
    assert.equal(out.systemMessage, HELD_LINE, JSON.stringify(approval_code));
    assertModelGetsFullReason(out);
  }
});

test("a held verdict with no usable code keeps today's message", async () => {
  // Nothing in this id is a hex digit, so no code can be derived from it.
  const out = await runHook(held({ approval_id: "zzzz-zzzz", approval_code: " \n" }));
  assert.equal(out.systemMessage, DENIED_LINE);
  assertModelGetsFullReason(out);
});

test("the outage recovery line still comes first", async () => {
  writeFileSync(join(HOME, ".acp", "outage-state.json"),
    JSON.stringify({ since: "2026-01-01T00:00:00.000Z", calls: 2 }));
  const out = await runHook(held());
  const lines = out.systemMessage.split("\n");
  assert.equal(lines.length, 2);
  assert.match(lines[0], /^\[ACP\] Governed again; 2 calls ran unchecked/);
  assert.equal(lines[1], HELD_LINE);
});
