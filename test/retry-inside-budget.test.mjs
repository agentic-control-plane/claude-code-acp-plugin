// A refusal of kind `retry` means there is no capacity this second, and it
// often says how long to wait. When the wait is short the hook spends it and
// asks once more, inside its own time limit. Only a second verdict can change
// the outcome: an extra attempt that brings none leaves the first refusal as
// it was, and never turns it into an outage (which lets interactive calls run).

import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import "./_dev-base.mjs";

const GOVERN = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "govern.mjs");
// Assembled from octets: a governed write of the literal dotted-quad gets
// PII-redacted into an invalid host.
const LOOPBACK = [127, 0, 0, 1].join(".");

const REASON = "rate-limited: Rate limited. Retry after 1s";
const REFUSAL = { decision: "deny", kind: "retry", reason: REASON };
const ALLOW = { status: 200, payload: { decision: "allow" } };
// Empty values: the hook uses its own default budgets.
const DEFAULT_BUDGETS = { ACP_FIRST_ATTEMPT_MS: "", ACP_RETRY_ATTEMPT_MS: "" };

/** Gateway stub: `answers[n]` is the nth policy answer, the last one repeats.
 *  An answer is { status, payload }, or a function that gets the response.
 *  A vendor-token request is counted and never answered. */
function stubGateway(...answers) {
  let n = 0;
  let tokenRequests = 0;
  const times = [];
  const server = createServer((req, res) => {
    req.resume();
    if (req.url === "/api/v1/scoped-tokens") { tokenRequests += 1; return; }
    if (req.url !== "/govern/tool-use") { res.writeHead(404); res.end(); return; }
    const answer = answers[Math.min(n, answers.length - 1)];
    n += 1;
    times.push(Date.now());
    if (typeof answer === "function") { answer(res); return; }
    res.writeHead(answer.status, { "content-type": "application/json" });
    res.end(JSON.stringify(answer.payload));
  });
  return new Promise((resolve) =>
    server.listen(0, LOOPBACK, () =>
      resolve({
        base: `http://${LOOPBACK}:${server.address().port}`,
        count: () => n,
        gapMs: () => times[1] - times[0],
        sinceFirstRequestMs: () => Date.now() - times[0],
        tokenRequests: () => tokenRequests,
        close: () => { server.close(); server.closeAllConnections(); },
      })));
}

function runHook(base, { tier = "interactive", env: extra = {}, command = "echo hi" } = {}) {
  return new Promise((resolve) => {
    const started = Date.now();
    const env = {
      HOME: process.env.HOME,
      PATH: process.env.PATH,
      ACP_TEST_DEV_BASE: "1", ACP_GOVERN_BASE: base,
      ACP_BEARER_TOKEN: "gsk_test_token",
      ACP_CLIENT: "test",
      ACP_FIRST_ATTEMPT_MS: "1000",
      ACP_RETRY_ATTEMPT_MS: "1000",
      CLAUDE_CODE_ENTRYPOINT: tier === "unattended" ? "sdk-cli" : "cli",
      ...extra,
    };
    const child = spawn("node", [GOVERN], { env });
    let out = "";
    child.stdout.on("data", (d) => { out += d; });
    child.on("close", (code) => {
      let decision = "allow", toModel = "", message = "";
      if (out.trim()) {
        // The whole of stdout has to parse: a second object would fail here.
        try {
          const j = JSON.parse(out);
          decision = j?.hookSpecificOutput?.permissionDecision ?? "allow";
          toModel = j?.hookSpecificOutput?.permissionDecisionReason ?? "";
          message = j?.systemMessage ?? "";
        } catch { decision = "unparseable"; }
      }
      resolve({ code, decision, toModel, message, ms: Date.now() - started });
    });
    child.stdin.end(JSON.stringify({
      session_id: "t", cwd: "/tmp", hook_event_name: "PreToolUse",
      tool_name: "Bash", tool_use_id: "t1",
      tool_input: { command },
      permission_mode: "default",
    }));
  });
}

/** Runs the hook against `answers`; returns the result and what the stub saw. */
async function run(answers, opts) {
  const gw = await stubGateway(...answers);
  try {
    const r = await runHook(gw.base, opts);
    return {
      ...r,
      requests: gw.count(),
      gapMs: gw.gapMs(),
      sinceFirstRequestMs: gw.sinceFirstRequestMs(),
      tokenRequests: gw.tokenRequests(),
    };
  } finally { gw.close(); }
}

function assertFirstRefusal(r, reason = REASON) {
  assert.equal(r.decision, "deny");
  assert.ok(r.toModel.startsWith(`[ACP] Denied by policy: ${reason}\n\n`), r.toModel);
  assert.match(r.toModel, /no capacity for it right now/);
  assert.equal(r.message, `[ACP] Denied by policy: ${reason}`);
}

for (const status of [429, 200]) {
  test(`retry refusal (HTTP ${status}) with a 1s wait, then allow: waited out and allowed`, async () => {
    const r = await run([{ status, payload: REFUSAL }, ALLOW]);
    assert.equal(r.code, 0);
    assert.equal(r.decision, "allow", r.toModel);
    assert.doesNotMatch(r.message, /UNGOVERNED|Denied/);
    assert.equal(r.requests, 2);
    assert.ok(r.ms >= 900, `took ${r.ms}ms, so the wait was not spent`);
    // The run time includes node's start; the gap between requests does not.
    assert.ok(r.gapMs >= 900, `asked again after ${r.gapMs}ms`);
  });
}

test("allowed after a wait: a vendor-token request that hangs still ends inside the 5s limit", async () => {
  // The longest wait there is: with an unshortened 4s token request the hook
  // would end after 5.5s. Timed from the first request, so that a slow start
  // of node on a busy machine does not count.
  const r = await run(
    [{ status: 429, payload: { ...REFUSAL, retry_after_ms: 1500 } }, ALLOW],
    { command: "gh pr list" },
  );
  assert.equal(r.code, 0);
  assert.equal(r.decision, "allow", r.toModel);
  assert.equal(r.requests, 2);
  assert.equal(r.tokenRequests, 1);
  assert.ok(r.sinceFirstRequestMs < 5000, `hook ended ${r.sinceFirstRequestMs}ms after its first request`);
});

test("first attempt lost, its repeat is refused: waited out, three requests at most", async () => {
  const lost = (res) => { res.destroy(); };
  const allowed = await run([lost, { status: 429, payload: REFUSAL }, ALLOW]);
  assert.equal(allowed.decision, "allow", allowed.toModel);
  assert.doesNotMatch(allowed.message, /UNGOVERNED|Denied/);
  assert.equal(allowed.requests, 3);

  const refused = await run([lost, { status: 429, payload: REFUSAL }]);
  assertFirstRefusal(refused);
  assert.equal(refused.requests, 3);
});

test("first attempt timed out, its repeat is refused: too little time left for a third request", async () => {
  const r = await run([() => {}, { status: 429, payload: REFUSAL }, ALLOW], { env: DEFAULT_BUDGETS });
  assertFirstRefusal(r);
  assert.equal(r.requests, 2);
});

test("both answers are the retry refusal: denied, and never asked a third time", async () => {
  const r = await run([{ status: 429, payload: REFUSAL }]);
  assertFirstRefusal(r);
  assert.equal(r.requests, 2);
});

test("the second answer is final whatever it is: its own reason and kind are used", async () => {
  const r = await run([
    { status: 429, payload: REFUSAL },
    { status: 200, payload: { decision: "deny", kind: "terminal", reason: "not this one" } },
  ]);
  assert.equal(r.decision, "deny");
  assert.match(r.toModel, /Denied by policy: not this one/);
  assert.match(r.toModel, /cannot be allowed by policy or approval/);
  assert.equal(r.requests, 2);
});

test("retry_after_ms is used when the reason has no number", async () => {
  const r = await run([
    { status: 429, payload: { decision: "deny", kind: "retry", reason: "rate-limited", retry_after_ms: 200 } },
    ALLOW,
  ]);
  assert.equal(r.decision, "allow", r.toModel);
  assert.equal(r.requests, 2);
});

test("retry_after_ms wins over the reason", async () => {
  const r = await run([{ status: 429, payload: { ...REFUSAL, retry_after_ms: 5000 } }, ALLOW]);
  assertFirstRefusal(r);
  assert.equal(r.requests, 1);
});

test("an unusable retry_after_ms falls back to the reason, in any case and with decimals", async () => {
  const r = await run([
    { status: 429, payload: { decision: "deny", kind: "retry", reason: "busy, RETRY AFTER 0.2s", retry_after_ms: -1 } },
    ALLOW,
  ]);
  assert.equal(r.decision, "allow", r.toModel);
  assert.equal(r.requests, 2);
});

for (const reason of ["rate-limited: Rate limited. Retry after 5s", "rate-limited: no wait stated"]) {
  test(`no extra attempt for "${reason}"`, async () => {
    const r = await run([{ status: 429, payload: { ...REFUSAL, reason } }, ALLOW]);
    assertFirstRefusal(r, reason);
    assert.equal(r.requests, 1);
  });
}

test("no extra attempt for another kind, even when the reason states a wait", async () => {
  const r = await run([{ status: 429, payload: { ...REFUSAL, kind: "reformulate" } }, ALLOW]);
  assert.equal(r.decision, "deny");
  assert.ok(r.toModel.includes(`Denied by policy: ${REASON}`));
  assert.match(r.toModel, /acp_propose_rule/);
  assert.equal(r.requests, 1);
});

test("no extra attempt for an ask", async () => {
  const r = await run([{ status: 200, payload: { ...REFUSAL, decision: "ask" } }, ALLOW]);
  assert.equal(r.decision, "ask");
  assert.equal(r.requests, 1);
});

test("no extra attempt when it could not finish in time", async () => {
  const r = await run([{ status: 429, payload: REFUSAL }, ALLOW], { env: { ACP_RETRY_ATTEMPT_MS: "4000" } });
  assertFirstRefusal(r);
  assert.equal(r.requests, 1);
});

for (const max of ["500", "0", "not a number"]) {
  test(`ACP_RETRY_WAIT_MAX_MS sets the longest wait: "${max}" does not allow 1s`, async () => {
    const r = await run([{ status: 429, payload: REFUSAL }, ALLOW], { env: { ACP_RETRY_WAIT_MAX_MS: max } });
    assertFirstRefusal(r);
    assert.equal(r.requests, 1);
  });
}

// Interactive is the tier an outage would let through, so it is the one that
// shows the first refusal still stands.
const NO_VERDICT = {
  "is never answered": () => {},
  "stops in the middle of its body": (res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.write('{"decision":');
  },
  "loses its connection": (res) => { res.destroy(); },
  "gets a 503": { status: 503, payload: { error: "upstream" } },
  "gets a 401 without a decision": { status: 401, payload: { ok: false, reason: "unauthenticated" } },
};
for (const [what, second] of Object.entries(NO_VERDICT)) {
  test(`second request ${what}: denied with the first reason, in under 5s`, async () => {
    const r = await run([{ status: 429, payload: REFUSAL }, second], { env: DEFAULT_BUDGETS });
    assertFirstRefusal(r);
    assert.equal(r.requests, 2);
    assert.ok(r.ms < 5000, `hook took ${r.ms}ms`);
  });
}
