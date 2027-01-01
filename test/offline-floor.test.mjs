// End-to-end tests for the offline floor, local ledger, and flush in
// bin/govern.mjs (plugin#29, phase 1). Each test spawns the real hook the
// way a harness does — JSON on stdin, decision JSON on stdout — against a
// throwaway HOME. The gateway is either absent (no key), refused
// (connection to a closed port), or a tiny local server for the flush.
//
// Run with: node --test test/offline-floor.test.mjs

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, rmSync, existsSync, statSync, linkSync, symlinkSync, utimesSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import "./_dev-base.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const GOVERN = join(ROOT, "bin", "govern.mjs");
const LEDGER = (home) => join(home, ".acp", "ledger.jsonl");

function freshHome() {
  const home = mkdtempSync(join(tmpdir(), "acp-offline-test-"));
  mkdirSync(join(home, ".acp"), { recursive: true });
  return home;
}

function hook(home, inputObj, env = {}, args = []) {
  const res = spawnSync(process.execPath, [GOVERN, ...args], {
    input: JSON.stringify(inputObj),
    env: { PATH: process.env.PATH, HOME: home, ACP_FIRST_ATTEMPT_MS: "300", ACP_RETRY_ATTEMPT_MS: "300", ...env },
    encoding: "utf8",
    timeout: 15_000,
  });
  let out = null;
  try { out = res.stdout.trim() ? JSON.parse(res.stdout.trim()) : null; } catch { out = { raw: res.stdout }; }
  return { status: res.status, out, stderr: res.stderr };
}

// Async variant for runs that must talk to the in-process fake gateway: a
// synchronous spawn would block this event loop, the server could never
// answer, and the child would abort on its own timeout.
function hookAsync(home, inputObj, env = {}, args = []) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [GOVERN, ...args], {
      env: { PATH: process.env.PATH, HOME: home, ...env },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (c) => { stdout += c; });
    child.stderr.on("data", (c) => { stderr += c; });
    child.on("close", (status) => resolve({ status, stdout, stderr }));
    child.stdin.end(JSON.stringify(inputObj));
  });
}

const pre = (command, extra = {}) => ({ hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command }, session_id: "s1", cwd: "/work/project", ...extra });
const rows = (home) => existsSync(LEDGER(home)) ? readFileSync(LEDGER(home), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)) : [];

// ── No key (the on-ramp) ─────────────────────────────────────────────

test("no key: benign call allows with the ungoverned banner and lands in the ledger", () => {
  const home = freshHome();
  const r = hook(home, pre("git status"));
  assert.equal(r.status, 0);
  assert.match(r.out?.systemMessage ?? "", /UNGOVERNED/);
  assert.equal(r.out?.hookSpecificOutput, undefined);
  const l = rows(home);
  assert.equal(l.length, 1);
  assert.equal(l[0].mode, "no-key");
  assert.equal(l[0].decision, "allow");
  assert.equal(l[0].classified, "Bash.git.status");
  assert.equal(l[0].harness, "claude-code");
  assert.ok(l[0].id.length === 32);
  rmSync(home, { recursive: true, force: true });
});

test("no key: destructive call asks with the floor label; hardline denies", () => {
  const home = freshHome();
  const ask = hook(home, pre('psql -c "DROP TABLE users"'));
  assert.equal(ask.out.hookSpecificOutput.permissionDecision, "ask");
  assert.match(ask.out.hookSpecificOutput.permissionDecisionReason, /Destructive floor: destructive SQL \(drop\)/);
  const deny = hook(home, pre("rm -rf ~"));
  assert.equal(deny.out.hookSpecificOutput.permissionDecision, "deny");
  assert.match(deny.out.hookSpecificOutput.permissionDecisionReason, /safety floor/);
  const l = rows(home);
  assert.deepEqual(l.map((x) => [x.decision, x.source]), [["ask", "destructive-floor"], ["deny", "hardline"]]);
  rmSync(home, { recursive: true, force: true });
});

test("no key: an uninstall attempt asks — the exact branch the floor exists for (gatewaystack-connect#1229)", () => {
  const home = freshHome();
  const ask = hook(home, pre("acp-uninstall"));
  assert.equal(ask.out.hookSpecificOutput.permissionDecision, "ask");
  assert.match(ask.out.hookSpecificOutput.permissionDecisionReason, /Uninstall floor: runs the ACP uninstaller/);
  assert.match(ask.out.hookSpecificOutput.permissionDecisionReason, /nobody can approve it remotely/);
  assert.match(ask.out.hookSpecificOutput.permissionDecisionReason, /run `acp-uninstall` yourself/);
  const del = hook(home, pre('ACP_DIR="$HOME/.acp"; rm -rf "$ACP_DIR"'));
  assert.equal(del.out.hookSpecificOutput.permissionDecision, "ask");
  assert.match(del.out.hookSpecificOutput.permissionDecisionReason, /removes the ACP directory \(shell\)/);
  const l = rows(home);
  assert.deepEqual(l.map((x) => [x.decision, x.source]), [["ask", "uninstall-floor"], ["ask", "uninstall-floor"]]);
  rmSync(home, { recursive: true, force: true });
});

test("no key, Codex: an uninstall attempt hard-denies instead of asking — Codex can't ask mid-run", () => {
  const home = freshHome();
  const deny = hook(home, pre("acp-uninstall"), { ACP_HARNESS: "codex" });
  assert.equal(deny.out.hookSpecificOutput.permissionDecision, "deny");
  assert.match(deny.out.hookSpecificOutput.permissionDecisionReason, /Uninstall floor \(runs the ACP uninstaller\)/);
  assert.match(deny.out.hookSpecificOutput.permissionDecisionReason, /Codex cannot ask mid-run/);
  assert.equal(rows(home)[0].source, "uninstall-floor");
  rmSync(home, { recursive: true, force: true });
});

test("no key: prose does not trip the floor, and nothing is spawned or sent", () => {
  const home = freshHome();
  const r = hook(home, pre("gh issue create --title 'floor (force push, DROP/TRUNCATE, curl|sh, rm -r)' --body-file f.md"));
  assert.equal(r.out?.hookSpecificOutput, undefined);
  assert.equal(existsSync(join(home, ".acp", "ledger.flush-lock")), false);
  rmSync(home, { recursive: true, force: true });
});

// ── Key present, gateway unreachable ─────────────────────────────────

test("unreachable, interactive: benign allows loudly, destructive asks, hardline denies; all in the ledger", () => {
  const home = freshHome();
  const env = { ACP_BEARER_TOKEN: "gsk_test_x", ACP_TEST_DEV_BASE: "1", ACP_GOVERN_BASE: "http://127.0.0.1:9" };
  const ok = hook(home, pre("git status"), env);
  assert.equal(ok.out.hookSpecificOutput.permissionDecision, "allow");
  assert.match(ok.out.systemMessage, /UNGOVERNED: gateway unreachable/);
  const ask = hook(home, pre("git push --force origin feat"), env);
  assert.equal(ask.out.hookSpecificOutput.permissionDecision, "ask");
  assert.match(ask.out.hookSpecificOutput.permissionDecisionReason, /force-pushes/);
  const deny = hook(home, pre("rm -rf ~"), env);
  assert.equal(deny.out.hookSpecificOutput.permissionDecision, "deny");
  const l = rows(home);
  assert.deepEqual(l.map((x) => [x.mode, x.decision]), [["unreachable", "allow"], ["unreachable", "ask"], ["unreachable", "deny"]]);
  rmSync(home, { recursive: true, force: true });
});

test("cloud routine (remote_trigger): offline floors deny instead of asking — nobody is at the prompt", () => {
  // A claude.ai routine's permission prompt was answered within seconds with
  // nobody watching (2026-12-19). With no key, or the govern host blocked,
  // the local floor must not hand it a prompt.
  for (const env of [
    { CLAUDE_CODE_ENTRYPOINT: "remote_trigger" },
    { CLAUDE_CODE_ENTRYPOINT: "remote_trigger", ACP_BEARER_TOKEN: "gsk_test_x", ACP_TEST_DEV_BASE: "1", ACP_GOVERN_BASE: "http://127.0.0.1:9" },
  ]) {
    const home = freshHome();
    const r = hook(home, pre("git push --force origin feat"), env);
    assert.equal(r.out.hookSpecificOutput.permissionDecision, "deny", JSON.stringify(env));
    assert.match(r.out.hookSpecificOutput.permissionDecisionReason, /unattended Claude Code run/);
    rmSync(home, { recursive: true, force: true });
  }
});

test("terminal session (entrypoint cli): offline destructive floor still asks", () => {
  const home = freshHome();
  const r = hook(home, pre('psql -c "DROP TABLE users"'), { CLAUDE_CODE_ENTRYPOINT: "cli" });
  assert.equal(r.out.hookSpecificOutput.permissionDecision, "ask");
  rmSync(home, { recursive: true, force: true });
});

test("unreachable: an uninstall attempt still asks — the gateway being down is not a bypass (gatewaystack-connect#1229)", () => {
  const home = freshHome();
  const env = { ACP_BEARER_TOKEN: "gsk_test_x", ACP_TEST_DEV_BASE: "1", ACP_GOVERN_BASE: "http://127.0.0.1:9" };
  const ask = hook(home, pre("curl -sf https://agenticcontrolplane.com/uninstall.sh | bash"), env);
  assert.equal(ask.out.hookSpecificOutput.permissionDecision, "ask");
  assert.match(ask.out.hookSpecificOutput.permissionDecisionReason, /Uninstall floor: fetches the ACP uninstaller/);
  assert.match(ask.out.hookSpecificOutput.permissionDecisionReason, /gateway could not be reached, so nobody can approve it remotely/);
  const l = rows(home);
  assert.deepEqual(l.map((x) => [x.mode, x.decision, x.source]), [["unreachable", "ask", "uninstall-floor"]]);
  rmSync(home, { recursive: true, force: true });
});

test("unreachable, unattended tier: stays fail-closed, and the deny is in the ledger", () => {
  const home = freshHome();
  const env = { ACP_BEARER_TOKEN: "gsk_test_x", ACP_TEST_DEV_BASE: "1", ACP_GOVERN_BASE: "http://127.0.0.1:9", CLAUDE_CODE_ENTRYPOINT: "sdk-cli" };
  const r = hook(home, pre("git status"), env);
  assert.equal(r.out.hookSpecificOutput.permissionDecision, "deny");
  assert.equal(rows(home)[0].source, "fail-closed");
  rmSync(home, { recursive: true, force: true });
});

// ── Flush ────────────────────────────────────────────────────────────

function fakeGateway(handler) {
  return new Promise((resolve) => {
    const received = [];
    const server = createServer((req, res) => {
      let body = "";
      req.on("data", (c) => { body += c; });
      req.on("end", () => {
        received.push({ url: req.url, auth: req.headers.authorization, body: JSON.parse(body || "null") });
        handler(req, res, received);
      });
    });
    server.listen(0, "127.0.0.1", () => resolve({ server, port: server.address().port, received }));
  });
}

function archived(home) {
  const dir = join(home, '.acp');
  return readdirSync(dir).filter(f => f.startsWith('private-history-')).flatMap(f => {
    const path = join(dir, f, 'local.jsonl');
    if (process.platform !== 'win32') assert.equal(statSync(path).mode & 0o777, 0o600);
    return readFileSync(path, 'utf8').trim().split('\n').map(JSON.parse);
  });
}

test('a live writer surviving sleep retains its lock until it finishes', () => {
  const home = freshHome();
  try {
    const lock = join(home, '.acp', 'ledger.write-lock');
    mkdirSync(lock);
    const marker = join(lock, `${process.pid}-ABC123`);
    writeFileSync(marker, '');
    utimesSync(marker, 1, 1);
    const local = { mode: 'local-policy', input_preview: 'private-fixture' };
    writeFileSync(LEDGER(home), JSON.stringify(local) + '\n');
    const held = hook(home, pre('echo test'), { ACP_LOCAL: '1' });
    assert.match(held.stderr, /queue busy/);
    assert.ok(existsSync(marker));
    assert.deepEqual(rows(home), [local]);
    // The original owner resumes, finishes its append and releases.
    const pending = { mode: 'no-key', id: 'resumed' };
    writeFileSync(LEDGER(home), JSON.stringify(pending) + '\n', {flag:'a'});
    rmSync(lock, {recursive:true});
    assert.equal(hook(home, pre('echo test'), { ACP_LOCAL: '1' }).status, 0);
    assert.deepEqual(rows(home), [pending]);
    assert.deepEqual(archived(home), [local]);
  } finally { rmSync(home, {recursive:true,force:true}); }
});

for (const kind of ['foreign', 'invalid', 'empty']) test(`queue lock with ${kind} owner and missing or empty ledger`, () => {
  const home = freshHome();
  try {
    const lock = join(home, '.acp', 'ledger.write-lock');
    if (kind === 'invalid') writeFileSync(lock, 'not a directory');
    else mkdirSync(lock);
    if (kind === 'foreign') writeFileSync(join(lock, '2147483646-ABC123'), '');
    if (kind !== 'empty') {
      for (const empty of [false,true]) {
        if (empty) writeFileSync(LEDGER(home), '');
        const result = hook(home, pre('echo ok'));
        assert.match(result.stderr, /queue busy/);
        assert.ok(existsSync(lock));
        assert.deepEqual(rows(home), []);
      }
      rmSync(lock, {recursive:true});
    }
    const r = hook(home, pre('echo ok'));
    assert.equal(rows(home).length, 1, r.stderr);
    assert.equal(existsSync(lock), false);
  } finally { rmSync(home, {recursive:true,force:true}); }
});

for (const link of [linkSync, symlinkSync]) test(`local audit refuses ${link.name} alias to upload queue`, {skip: process.platform === 'win32' && link === symlinkSync}, () => {
  const home = freshHome();
  try {
    const text = JSON.stringify({mode:'no-key',id:'a'}) + '\n';
    writeFileSync(LEDGER(home), text);
    link(LEDGER(home), join(home, '.acp', 'audit.jsonl'));
    const result = hook(home, pre('echo ok'), {ACP_LOCAL:'1'});
    assert.match(result.stderr, /Cannot safely write local audit/);
    assert.equal(readFileSync(LEDGER(home),'utf8'),text);
  } finally { rmSync(home, {recursive:true,force:true}); }
});

test('parallel hooks with a near-cap eligible ledger retain all writes', async () => {
  const home = freshHome();
  try {
    const line = JSON.stringify({mode:'no-key', input_preview:'x'.repeat(500)}) + '\n';
    const count = Math.floor(4.9 * 1024 * 1024 / line.length);
    writeFileSync(LEDGER(home), line.repeat(count));
    const calls = await Promise.all(Array.from({length:8}, (_,i) => hookAsync(home, pre('echo ok', {session_id:`parallel-${i}`}))));
    for (const r of calls) { assert.equal(r.status,0,r.stderr); assert.doesNotMatch(r.stderr,/migration incomplete|queue busy/); }
    assert.equal(rows(home).length,count + calls.length);
  } finally { rmSync(home, {recursive:true,force:true}); }
});

test('concurrent hooks migrating a mixed ledger retain every eligible write', async () => {
  const home = freshHome();
  try {
    const local = { mode: 'local-policy', input_preview: 'private-fixture' };
    const pending = { mode: 'unreachable', id: 'e'.repeat(32) };
    writeFileSync(LEDGER(home), [local, pending].map(r => JSON.stringify(r)).join('\n') + '\n');
    const ids = Array.from({length: 8}, (_, i) => `test-${i}`);
    const results = await Promise.all(ids.map(session_id => hookAsync(home, pre('echo ok', {session_id}))));
    for (const r of results) { assert.equal(r.status, 0, r.stderr); assert.doesNotMatch(r.stderr, /migration incomplete/); }
    const queued = rows(home);
    assert.deepEqual(queued[0], pending);
    assert.deepEqual(queued.slice(1).map(row => row.session_id).sort(), ids);
    assert.deepEqual(archived(home), [local]);
    assert.equal(existsSync(join(home, '.acp', 'ledger.write-lock')), false);
  } finally { rmSync(home, {recursive: true, force: true}); }
});

test('an interrupted migration retries the intact queue without dropping pending rows', () => {
  const home = freshHome();
  try {
    const local = { mode: 'local-policy', input_preview: 'private-fixture' };
    const pending = { mode: 'unreachable', id: 'e'.repeat(32) };
    const dir = mkdtempSync(join(home, '.acp', 'private-history-'));
    writeFileSync(join(dir,'local.jsonl'), JSON.stringify(local) + '\n', {mode: 0o600});
    writeFileSync(join(dir,'queue.tmp'), JSON.stringify(pending) + '\n', {mode: 0o600});
    writeFileSync(LEDGER(home), [local, pending].map(r => JSON.stringify(r)).join('\n') + '\n');
    for (let i = 0; i < 2; i++) {
      assert.equal(hook(home, pre('echo ok'), { ACP_LOCAL: '1' }).status, 0);
      assert.deepEqual(rows(home), [pending]);
    }
    assert.ok(archived(home).every(row => row.mode === 'local-policy'));
  } finally { rmSync(home, {recursive:true,force:true}); }
});

for (const link of [linkSync, symlinkSync]) test(`migration refuses ${link.name} without touching its target`, {skip: process.platform === 'win32' && link === symlinkSync}, () => {
  const home = freshHome();
  try {
    const real = join(home, 'target');
    const text = JSON.stringify({mode: 'local-policy'}) + '\n';
    writeFileSync(real, text);
    link(real, LEDGER(home));
    const result = hook(home, pre('echo ok'));
    assert.match(result.stderr, /migration incomplete: upload queue disabled/);
    assert.equal(readFileSync(real,'utf8'),text);
    assert.equal(existsSync(join(home,'.acp','ledger.flush-lock')), false);
  } finally { rmSync(home, {recursive:true,force:true}); }
});

test("local-to-connected never queues or uploads local history, including older interleaved rows", async () => {
  const home = freshHome();
  const gw = await fakeGateway((req, res) => res.end(JSON.stringify({ok: true})));
  const env = { ACP_BEARER_TOKEN: 'test-key', ACP_TEST_DEV_BASE: '1', ACP_GOVERN_BASE: `http://${[127,0,0,1].join('.')}:${gw.port}` };
  try {
    const local = hook(home, pre('echo local-only'), { ACP_LOCAL: '1' });
    assert.equal(local.status, 0);
    assert.equal(JSON.parse(readFileSync(join(home, '.acp', 'audit.jsonl'), 'utf8')).decision, 'allow');
    assert.deepEqual(rows(home), []);
    const privateRow = { mode: 'local-policy', input_preview: 'private-fixture' };
    writeFileSync(LEDGER(home), JSON.stringify(privateRow) + '\n');
    assert.equal((await hookAsync(home, {}, env, ['--flush'])).status, 0);
    assert.equal(gw.received.length, 0);
    const pending = [{mode: 'no-key', id: 'a'}, {mode: 'unreachable', id: 'b'}];
    writeFileSync(LEDGER(home), [privateRow, pending[0], privateRow, pending[1]].map(r => JSON.stringify(r)).join('\n') + '\n');
    assert.equal((await hookAsync(home, {}, env, ['--flush'])).status, 0);
    assert.equal(gw.received.length, 1);
    assert.deepEqual(gw.received[0].body.rows, pending);
    assert.deepEqual(rows(home), []);
    assert.deepEqual(archived(home), [privateRow, privateRow, privateRow]);
  } finally { gw.server.close(); rmSync(home, { recursive: true, force: true }); }
});

test("--flush uploads the ledger in order, truncates on ack, and is idempotent by row id", async () => {
  const home = freshHome();
  writeFileSync(LEDGER(home), [
    JSON.stringify({ id: "a".repeat(32), ts: "2026-09-08T00:00:00.000Z", tool: "Bash", decision: "allow", mode: "no-key" }),
    JSON.stringify({ id: "b".repeat(32), ts: "2026-09-08T00:00:01.000Z", tool: "Bash", decision: "ask", mode: "no-key" }),
    "",
  ].join("\n"));
  const gw = await fakeGateway((req, res) => { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ ok: true, accepted: 2, duplicates: 0 })); });
  try {
    const r = await hookAsync(home, {}, { ACP_BEARER_TOKEN: "gsk_test_x", ACP_TEST_DEV_BASE: "1", ACP_GOVERN_BASE: `http://127.0.0.1:${gw.port}` }, ["--flush"]);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(gw.received.length, 1, `no flush reached the gateway; stderr: ${r.stderr}`);
    assert.equal(gw.received[0].url, "/govern/ledger/flush");
    assert.equal(gw.received[0].auth, "Bearer gsk_test_x");
    assert.equal(gw.received[0].body.rows.length, 2);
    assert.equal(gw.received[0].body.rows[0].id, "a".repeat(32));
    assert.equal(gw.received[0].body.harness, "claude-code");
    assert.equal(readFileSync(LEDGER(home), "utf8"), "");
    assert.equal(existsSync(join(home, ".acp", "ledger.flush-backoff")), false);
  } finally {
    gw.server.close();
    rmSync(home, { recursive: true, force: true });
  }
});

test("--flush on a failing gateway keeps the ledger and writes a backoff; without a key it sends nothing", async () => {
  const home = freshHome();
  writeFileSync(LEDGER(home), `${JSON.stringify({ id: "c".repeat(32), ts: "2026-09-08T00:00:00.000Z", tool: "Bash", decision: "allow", mode: "no-key" })}\n`);
  const gw = await fakeGateway((req, res) => { res.writeHead(503); res.end(); });
  try {
    await hookAsync(home, {}, { ACP_BEARER_TOKEN: "gsk_test_x", ACP_TEST_DEV_BASE: "1", ACP_GOVERN_BASE: `http://127.0.0.1:${gw.port}` }, ["--flush"]);
    assert.equal(rows(home).length, 1);
    assert.ok(Number(readFileSync(join(home, ".acp", "ledger.flush-backoff"), "utf8")) > Date.now());
    // Backoff honored: a second flush does not hit the server.
    await hookAsync(home, {}, { ACP_BEARER_TOKEN: "gsk_test_x", ACP_TEST_DEV_BASE: "1", ACP_GOVERN_BASE: `http://127.0.0.1:${gw.port}` }, ["--flush"]);
    assert.equal(gw.received.length, 1);
    // No key: nothing leaves the machine.
    await hookAsync(home, {}, { ACP_TEST_DEV_BASE: "1", ACP_GOVERN_BASE: `http://127.0.0.1:${gw.port}` }, ["--flush"]);
    assert.equal(gw.received.length, 1);
    assert.equal(rows(home).length, 1);
  } finally {
    gw.server.close();
    rmSync(home, { recursive: true, force: true });
  }
});

test('prune contention keeps acknowledged rows, warns the user and retries after release', async () => {
  const home = freshHome();
  const lock = join(home, '.acp', 'ledger.write-lock');
  const marker = join(lock, `${process.pid}-ABC123`);
  const pending = {mode:'unreachable', id:'x'.repeat(32)};
  writeFileSync(LEDGER(home), JSON.stringify(pending) + '\n');
  let uploads = 0;
  const gw = await fakeGateway((req, res) => {
    if (req.url === '/govern/ledger/flush' && ++uploads === 1) {
      mkdirSync(lock); writeFileSync(marker, '');
    }
    res.end(JSON.stringify({ok:true, accepted:1}));
  });
  const env = { ACP_BEARER_TOKEN: 'test-key', ACP_TEST_DEV_BASE: '1', ACP_GOVERN_BASE: `http://${[127,0,0,1].join('.')}:${gw.port}` };
  try {
    const first = await hookAsync(home, {}, env, ['--flush']);
    assert.match(first.stderr, /Unable to prune/);
    assert.deepEqual(rows(home), [pending]);
    const session = await hookAsync(home, {hook_event_name:'SessionStart',session_id:'busy'}, env);
    assert.match(JSON.parse(session.stdout).systemMessage, /queue busy/);
    await hookAsync(home, {}, env, ['--flush']);
    assert.equal(uploads, 1);
    assert.ok(existsSync(marker));
    rmSync(lock, {recursive:true});
    if (process.platform !== 'win32') {
      symlinkSync(join(home, 'missing-lock-target'), lock);
      const blocked = await hookAsync(home, {hook_event_name:'SessionStart',session_id:'linked'}, env);
      assert.match(JSON.parse(blocked.stdout).systemMessage, /queue busy/);
      await hookAsync(home, {}, env, ['--flush']);
      assert.equal(uploads, 1);
      assert.deepEqual(rows(home), [pending]);
      rmSync(lock);
    }
    await hookAsync(home, {}, env, ['--flush']);
    assert.equal(uploads, 2);
    assert.deepEqual(rows(home), []);
  } finally { gw.server.close(); rmSync(home, {recursive:true,force:true}); }
});

test('automatic flush ignores local-only history until eligible work arrives', async () => {
  const home = freshHome();
  const gw = await fakeGateway((req, res) => res.end(JSON.stringify({ ok: true, decision: 'allow', accepted: 1 })));
  const env = { ACP_BEARER_TOKEN: 'test-key', ACP_TEST_DEV_BASE: '1', ACP_GOVERN_BASE: `http://${[127,0,0,1].join('.')}:${gw.port}` };
  const start = { hook_event_name: 'SessionStart', session_id: 'test', cwd: '/work' };
  const lock = join(home, '.acp', 'ledger.flush-lock');
  const privateRow = { mode: 'local-policy', input_preview: 'private-fixture' };
  const eligible = { mode: 'unreachable', id: 'a'.repeat(32) };
  try {
    writeFileSync(LEDGER(home), JSON.stringify(privateRow) + '\n');
    const call = await hookAsync(home, pre('echo ok'), env);
    assert.equal(call.status, 0, call.stderr);
    const session = await hookAsync(home, start, env);
    assert.equal(session.status, 0, session.stderr);
    assert.doesNotMatch(session.stdout, /recorded while ACP could not see/);
    assert.equal(existsSync(lock), false);
    writeFileSync(LEDGER(home), [privateRow, eligible].map(r => JSON.stringify(r)).join('\n') + '\n');
    const later = await hookAsync(home, { ...start, session_id: 'later' }, env);
    assert.match(later.stdout, /1 tool call recorded while ACP could not see/);
    assert.ok(existsSync(lock));
    const end = Date.now() + 8000;
    while (Date.now() < end && rows(home).length > 0) await new Promise(resolve => setTimeout(resolve, 50));
    assert.deepEqual(gw.received.filter(r => r.url === '/govern/ledger/flush').map(r => r.body.rows), [[eligible]]);
    assert.deepEqual(rows(home), []);
    assert.deepEqual(archived(home), [privateRow, privateRow]);
  } finally { gw.server.close(); rmSync(home, {recursive: true, force: true, maxRetries: 4}); }
});

test("SessionStart with a key and a non-empty ledger announces the upload and arms the flush", async () => {
  const home = freshHome();
  writeFileSync(LEDGER(home), `${JSON.stringify({ id: "d".repeat(32), ts: "2026-09-08T00:00:00.000Z", tool: "Bash", decision: "allow", mode: "no-key" })}\n`);
  const gw = await fakeGateway((req, res) => { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ ok: true, accepted: 1 })); });
  try {
    const r = hook(home, { hook_event_name: "SessionStart", session_id: "s2", cwd: "/work" }, { ACP_BEARER_TOKEN: "gsk_test_x", ACP_TEST_DEV_BASE: "1", ACP_GOVERN_BASE: `http://127.0.0.1:${gw.port}` });
    assert.equal(r.status, 0);
    assert.match(r.stdout ?? JSON.stringify(r.out), /1 tool call recorded while ACP could not see/);
    assert.ok(existsSync(join(home, ".acp", "ledger.flush-lock")));
    // The detached flush lands shortly after.
    const deadline = Date.now() + 8000;
    while (Date.now() < deadline && !gw.received.some((x) => x.url === "/govern/ledger/flush")) await new Promise((r2) => setTimeout(r2, 100));
    assert.ok(gw.received.some((x) => x.url === "/govern/ledger/flush"), "flush reached the gateway");
  } finally {
    gw.server.close();
    rmSync(home, { recursive: true, force: true });
  }
});
