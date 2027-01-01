// A machine that has never had an answer from ACP (no ~/.acp/first-contact)
// is not in an outage: the product has not worked there yet, typically
// because a proxy or firewall stops the hook. Its calls proceed on every
// tier with a rate-limited "not protected yet" notice and a lapse.log line.
// The first verdict from the policy check writes first-contact, once, and
// from then on the usual outage posture applies unchanged. An operator's
// fail-closed choice, a rejected key and the offline floors are not affected.
//
// Run with: node --test test/never-connected.test.mjs

import { test, after } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import "./_dev-base.mjs";

const GOVERN = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "govern.mjs");

const homes = [];
const servers = [];
after(() => {
  for (const s of servers) { s.closeAllConnections?.(); s.close(); }
  for (const h of homes) rmSync(h, { recursive: true, force: true });
});

function freshHome() {
  const home = mkdtempSync(join(tmpdir(), "acp-never-connected-"));
  homes.push(home);
  mkdirSync(join(home, ".acp"), { recursive: true });
  // This suite checks first-contact decisions, not upload scheduling. Model a
  // recent flush so no detached worker outlives the deliberately dead gateway
  // and races HOME teardown. offline-floor.test.mjs covers real flush workers.
  writeFileSync(join(home, ".acp", "ledger.flush-lock"), "fixture");
  return home;
}

/** Gateway stub. `answer` is null for a dead gateway (it never answers), or
 *  { status, json } for a live one (no `json` = an empty body). */
function stubGateway(answer) {
  const server = createServer((req, res) => {
    req.resume();
    if (!answer) return;
    req.on("end", () => {
      if (answer.json === undefined) { res.writeHead(answer.status); res.end(); return; }
      res.writeHead(answer.status, { "content-type": "application/json" });
      res.end(JSON.stringify(answer.json));
    });
  });
  servers.push(server);
  return new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () => resolve(`http://127.0.0.1:${server.address().port}`)));
}
const deadGateway = () => stubGateway(null);

// `never: false` leaves the shim's default seeding (a connected machine).
function runHook(home, base, { tier = "unattended", never = true, env: extra = {}, command = "echo hi" } = {}) {
  return new Promise((resolve, reject) => {
    // Explicit env, as in retry-before-fail-closed: the runner's own CI=true
    // must not reach the hook and change the tier.
    const env = {
      HOME: home,
      PATH: process.env.PATH,
      ACP_TEST_DEV_BASE: "1", ACP_GOVERN_BASE: base,
      ACP_BEARER_TOKEN: "gsk_test_token",
      ACP_CLIENT: "test",
      ACP_FIRST_ATTEMPT_MS: "300",
      ACP_RETRY_ATTEMPT_MS: "300",
      CLAUDE_CODE_ENTRYPOINT: tier === "unattended" ? "sdk-cli" : "cli",
      ...(never ? { ACP_TEST_NEVER_CONNECTED: "1" } : {}),
      ...extra,
    };
    const child = spawn(process.execPath, [GOVERN], { env });
    let out = "";
    const killer = setTimeout(() => child.kill("SIGKILL"), 15000);
    child.stdout.on("data", (d) => { out += d; });
    child.on("error", reject);
    child.on("close", () => {
      clearTimeout(killer);
      let json = null;
      let decision = "allow";
      if (out.trim()) {
        try {
          json = JSON.parse(out);
          decision = json?.hookSpecificOutput?.permissionDecision ?? "allow";
        } catch { decision = "unparseable"; }
      }
      resolve({
        decision,
        message: json?.systemMessage,
        reason: json?.hookSpecificOutput?.permissionDecisionReason ?? "",
      });
    });
    child.stdin.end(JSON.stringify({
      session_id: "nc", cwd: "/tmp", hook_event_name: "PreToolUse",
      tool_name: "Bash", tool_use_id: "t1",
      tool_input: { command },
      permission_mode: "default",
    }));
  });
}

const acp = (home, ...rest) => join(home, ".acp", ...rest);
const lapseLines = (home) => existsSync(acp(home, "lapse.log"))
  ? readFileSync(acp(home, "lapse.log"), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l))
  : [];

// The user-facing copy, word for word.
function notProtectedMessage(detail) {
  const cert = /CERT|SELF_SIGNED|UNABLE_TO_VERIFY|certificate/i.test(String(detail));
  return `[ACP] This machine isn't protected yet: ACP has never been reached from here (${detail}). `
    + "This call ran without a policy check and was not recorded. "
    + "Check that your network allows https://govern.agenticcontrolplane.com (a proxy or firewall may be blocking it), then re-run the installer. "
    + (cert ? "The certificate was not trusted, which usually means a company proxy inspects HTTPS: re-running the installer lets it pick up your company's certificate. " : "")
    + "Unchecked calls are listed in ~/.acp/lapse.log.";
}

test("1-3. never connected, unattended, dead gateway: proceeds, with the notice at most once per 10 minutes", async () => {
  const home = freshHome();
  const base = await deadGateway();

  // 1. First call: allowed, told, logged; nothing marks the machine connected.
  const first = await runHook(home, base);
  assert.equal(first.decision, "allow");
  assert.match(first.message, /This machine isn't protected yet/);
  assert.match(first.message, /re-run the installer/);
  let log = lapseLines(home);
  assert.equal(log.length, 1);
  assert.equal(log[0].posture, "never-connected");
  assert.equal(log[0].tool, "Bash");
  assert.equal(first.message, notProtectedMessage(log[0].detail));
  assert.equal(existsSync(acp(home, "first-contact")), false);

  // 2. Straight after: still allowed and logged, but the notice is not repeated.
  const second = await runHook(home, base);
  assert.equal(second.decision, "allow");
  assert.equal(second.message, undefined);
  log = lapseLines(home);
  assert.equal(log.length, 2);
  assert.equal(log[1].posture, "never-connected");

  // 3. Eleven minutes later the notice is due again.
  writeFileSync(acp(home, "notices", "not-protected"), new Date(Date.now() - 11 * 60 * 1000).toISOString());
  const third = await runHook(home, base);
  assert.equal(third.decision, "allow");
  assert.match(third.message, /This machine isn't protected yet/);
  assert.equal(lapseLines(home).length, 3);
});

test("4. never connected, interactive: the same notice instead of the UNGOVERNED banner, and no outage bookkeeping", async () => {
  const home = freshHome();
  const r = await runHook(home, await deadGateway(), { tier: "interactive" });
  assert.equal(r.decision, "allow");
  assert.match(r.message, /isn't protected yet/);
  assert.doesNotMatch(r.message, /UNGOVERNED/);
  assert.equal(existsSync(acp(home, "outage-state.json")), false);
});

test("5. first-contact present: an unattended outage stays blocked", async () => {
  const home = freshHome();
  const r = await runHook(home, await deadGateway(), { never: false });
  assert.equal(existsSync(acp(home, "first-contact")), true);
  assert.equal(r.decision, "deny");
  assert.match(r.message, /stays blocked/);
  assert.equal(lapseLines(home).some((l) => l.posture === "never-connected"), false);
});

test("6 and 13. the first answer marks the machine, once; an outage after it is blocked", async () => {
  const home = freshHome();
  const live = await stubGateway({ status: 200, json: { decision: "allow" } });

  const r = await runHook(home, live);
  assert.equal(r.decision, "allow");
  const written = readFileSync(acp(home, "first-contact"), "utf8");
  assert.equal(written.endsWith("\n"), true);
  assert.equal(written.trim().split("\n").length, 1, "one line of JSON");
  const mark = JSON.parse(written);
  assert.equal(Number.isNaN(Date.parse(mark.at)), false);
  assert.equal(typeof mark.client, "string");
  assert.match(mark.client, /^test\/\d+\.\d+\.\d+$/);

  // 13. A later successful call leaves the file byte-identical.
  const again = await runHook(home, live);
  assert.equal(again.decision, "allow");
  assert.equal(readFileSync(acp(home, "first-contact"), "utf8"), written);

  // 6. Same HOME, gateway gone: today's posture.
  const out = await runHook(home, await deadGateway());
  assert.equal(out.decision, "deny");
  assert.match(out.message, /stays blocked/);
  assert.equal(readFileSync(acp(home, "first-contact"), "utf8"), written);
});

test("7. a 429 carrying a deny is an answer: denied by policy, and the machine is marked", async () => {
  const home = freshHome();
  const r = await runHook(home, await stubGateway({ status: 429, json: { decision: "deny", reason: "rate" } }));
  assert.equal(r.decision, "deny");
  assert.match(r.message, /Denied by policy: rate/);
  assert.equal(existsSync(acp(home, "first-contact")), true);
});

test("8. a 401 is a rejected key, handled as before, and is not an answer", async () => {
  const home = freshHome();
  const r = await runHook(home, await stubGateway({ status: 401 }));
  assert.equal(r.decision, "deny");
  assert.match(r.message, /Key rejected/);
  assert.doesNotMatch(r.message, /isn't protected yet/);
  assert.equal(existsSync(acp(home, "first-contact")), false);
});

test("9. a 503 is not an answer: the call proceeds with the notice", async () => {
  const home = freshHome();
  const r = await runHook(home, await stubGateway({ status: 503 }));
  assert.equal(r.decision, "allow");
  assert.match(r.message, /This machine isn't protected yet/);
  assert.match(r.message, /HTTP 503/);
  assert.equal(existsSync(acp(home, "first-contact")), false);
});

test("10. the operator's fail-closed choice wins on a never-connected machine, on every tier", async () => {
  const base = await deadGateway();

  const byFile = freshHome();
  writeFileSync(acp(byFile, "failmode"), "closed\n");
  const file = await runHook(byFile, base);
  assert.equal(file.decision, "deny");
  assert.match(file.message, /stays blocked/);
  assert.equal(lapseLines(byFile).some((l) => l.posture === "never-connected"), false);

  const byEnv = freshHome();
  const env = await runHook(byEnv, base, { env: { ACP_FAIL_MODE: "closed" } });
  assert.equal(env.decision, "deny");
  assert.match(env.message, /stays blocked/);

  const interactive = freshHome();
  writeFileSync(acp(interactive, "failmode"), "closed\n");
  const human = await runHook(interactive, base, { tier: "interactive" });
  assert.equal(human.decision, "deny");
  assert.match(human.message, /operator set ACP to fail closed/);
  assert.doesNotMatch(human.message, /isn't protected yet/);
});

test("11. the offline floor still blocks on a never-connected machine", async () => {
  const home = freshHome();
  const r = await runHook(home, await deadGateway(), { command: "rm -rf ~" });
  assert.equal(r.decision, "deny");
  assert.match(r.reason, /safety floor/);
  assert.equal(lapseLines(home).length, 0);
});

test("12. first-contact that exists as a directory reads as connected", async () => {
  const home = freshHome();
  mkdirSync(acp(home, "first-contact"));
  const r = await runHook(home, await deadGateway());
  assert.equal(r.decision, "deny");
  assert.match(r.message, /stays blocked/);
});

test("a managed install that requires enrollment keeps the outage posture when never connected", async () => {
  const home = freshHome();
  const r = await runHook(home, await deadGateway(), { env: { ACP_REQUIRE_ENROLLMENT: "1" } });
  assert.equal(r.decision, "deny");
  assert.match(r.message, /stays blocked/);
  assert.equal(existsSync(acp(home, "first-contact")), false);
});
