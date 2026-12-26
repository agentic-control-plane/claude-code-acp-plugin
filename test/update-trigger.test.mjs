// The hook starts `~/.acp/acp-updater.mjs --auto-run` in the background at most
// once a day (once an hour when the response headers name a newer version),
// never waits for it, and shows one line about what it did.
//
// Run with: node --test test/update-trigger.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createServer } from "node:http";
import {
  copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname, posix, win32 } from "node:path";
import { fileURLToPath } from "node:url";
import { newestUpdateEvent, updateCheckWaitMs, updateEventText, updaterStart } from "../lib/staleNotice.mjs";
import { TRUSTED_KEYS } from "../bin/acp-updater.mjs";
import "./_dev-base.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const GOVERN = join(ROOT, "bin", "govern.mjs");
const UPDATER = join(ROOT, "bin", "acp-updater.mjs");
const LOOPBACK = [127, 0, 0, 1].join(".");
const HOUR = 60 * 60 * 1000;

// Says who it is, then stays alive for 30 seconds.
const SLEEPER = `import { appendFileSync } from "node:fs";
const args = process.argv.slice(2);
appendFileSync(new URL("./started", import.meta.url), [process.pid, args.length, args.join(" "), process.cwd()].join("|") + "\\n");
setTimeout(() => {}, 30_000);
`;

const DENIED = { hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "rm -rf ~" }, session_id: "s1", cwd: "/work" };
const READ = { hook_event_name: "PreToolUse", tool_name: "Read", tool_input: { file_path: "README.md" }, session_id: "s1", cwd: "/work" };

function startedRuns(home) {
  let text = "";
  try { text = readFileSync(join(home, ".acp", "started"), "utf8"); } catch { /* none */ }
  return text.split("\n").filter(Boolean).map((line) => {
    const [pid, count, args, cwd] = line.split("|");
    return { pid: Number(pid), count: Number(count), args, cwd };
  });
}

async function waitForRuns(home, n) {
  for (let i = 0; i < 200 && startedRuns(home).length < n; i++) await new Promise((r) => setTimeout(r, 50));
  return startedRuns(home);
}

const isAlive = (pid) => {
  try { process.kill(pid, 0); return true; } catch { return false; }
};

function makeHome(t, { config = '{"auto":true}', updater = SLEEPER, key = false, marker, log } = {}) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), "acp-update-trigger-")));
  const acp = join(home, ".acp");
  mkdirSync(join(acp, "bin"), { recursive: true });
  if (config !== null) writeFileSync(join(acp, "update.json"), config);
  if (updater !== null) writeFileSync(join(acp, "acp-updater.mjs"), updater);
  if (key) writeFileSync(join(acp, "credentials"), "gsk_test_deadbeef\n");
  if (marker !== undefined) writeFileSync(join(acp, ".update-check"), String(marker));
  if (log !== undefined) writeFileSync(join(acp, "update.log"), log);
  t.after(() => {
    for (const { pid } of startedRuns(home)) try { process.kill(pid, "SIGKILL"); } catch { /* already gone */ }
    rmSync(home, { recursive: true, force: true });
  });
  return home;
}

const markerOf = (home) => {
  try { return readFileSync(join(home, ".acp", ".update-check"), "utf8"); } catch { return null; }
};

// Resolves on "close": the hook has exited AND nothing it started still holds
// its stdout or stderr. `verdictMs` is when the first output arrived.
function runHook(home, payload, { env = {}, govern = GOVERN, port } = {}) {
  return new Promise((resolve, reject) => {
    const began = performance.now();
    const child = spawn(process.execPath, [govern], {
      env: {
        PATH: process.env.PATH, HOME: home, CLAUDE_CODE_ENTRYPOINT: "cli",
        ...(port ? { ACP_TEST_DEV_BASE: "1", ACP_GOVERN_BASE: `http://${LOOPBACK}:${port}` } : {}),
        ...env,
      },
      stdio: ["pipe", "pipe", "pipe"], timeout: 20_000, killSignal: "SIGKILL",
    });
    let stdout = "";
    let stderr = "";
    let verdictMs = null;
    child.stdout.on("data", (c) => { verdictMs ??= performance.now() - began; stdout += c; });
    child.stderr.on("data", (c) => { stderr += c; });
    child.on("error", reject);
    child.on("close", (status) => resolve({ status, stdout, stderr, verdictMs, exitMs: performance.now() - began }));
    child.stdin.end(JSON.stringify(payload));
  });
}

function gateway(t, { status = 200, body = { decision: "allow" }, headers = {} } = {}) {
  return new Promise((resolve) => {
    const server = createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        res.writeHead(status, { "content-type": "application/json", ...headers });
        res.end(JSON.stringify(body));
      });
    });
    t.after(() => server.close());
    server.listen(0, LOOPBACK, () => resolve(server.address().port));
  });
}

const NEWER = { "X-ACP-Latest-Version": "99.0.0" };

// ---- the shared block ------------------------------------------------------

test("govern.mjs carries the update-trigger block of lib/staleNotice.mjs unchanged", () => {
  const block = (path) => {
    const src = readFileSync(path, "utf8");
    const begin = src.indexOf("// update-trigger:begin");
    const end = src.indexOf("// update-trigger:end");
    assert.ok(begin > 0 && end > begin, `markers in ${path}`);
    return src.slice(begin, end);
  };
  assert.equal(block(GOVERN), block(join(ROOT, "lib", "staleNotice.mjs")).replace(/^export /gm, ""));
});

test("updaterStart: one fixed file with one fixed argument, and never the old acp-update", () => {
  for (const [dir, path] of [["/Users/sam/.acp", posix], ["C:\\Users\\Sam Lee\\.acp", win32], ["C:\\Users\\%TEMP% & x\\.acp", win32]]) {
    const file = path.join(dir, "acp-updater.mjs");
    assert.deepEqual(updaterStart(dir, path.join), { file, args: [file, "--auto-run"], cwd: dir });
  }
});

test("updateCheckWaitMs: 24 hours, 1 hour when a newer version is named", () => {
  assert.equal(updateCheckWaitMs("0.36.5", null), 24 * HOUR);
  assert.equal(updateCheckWaitMs("0.36.5", "0.36.5"), 24 * HOUR);
  assert.equal(updateCheckWaitMs("0.36.5", "0.36.4"), 24 * HOUR);
  assert.equal(updateCheckWaitMs("0.36.5", "garbage"), 24 * HOUR);
  assert.equal(updateCheckWaitMs("0.36.5", "0.37.0"), HOUR);
});

// ---- starting the updater --------------------------------------------------

test("first run: writes the time, starts `acp-updater.mjs --auto-run` once, and not again the same day", async (t) => {
  const home = makeHome(t);
  const before = Date.now();
  assert.equal((await runHook(home, DENIED)).status, 0);
  const runs = await waitForRuns(home, 1);
  assert.deepEqual(runs.map(({ count, args, cwd }) => ({ count, args, cwd })), [{ count: 1, args: "--auto-run", cwd: join(home, ".acp") }]);
  const marker = markerOf(home);
  assert.ok(Number(marker) >= before && Number(marker) <= Date.now(), marker);

  await runHook(home, DENIED);
  await runHook(home, { ...DENIED, hook_event_name: "PostToolUse" });
  assert.equal(markerOf(home), marker, "not due: the time is not rewritten");
  assert.equal(startedRuns(home).length, 1);
});

test("`auto` left out of update.json means on", async (t) => {
  const home = makeHome(t, { config: '{"channel":"stable"}' });
  await runHook(home, DENIED);
  assert.equal((await waitForRuns(home, 1)).length, 1);
});

test("local mode starts it too", async (t) => {
  const home = makeHome(t);
  await runHook(home, READ, { env: { ACP_LOCAL: "1" } });
  assert.equal((await waitForRuns(home, 1)).length, 1);
});

test("the wait is 24 hours: 23 is not due, 25 is", async (t) => {
  const recent = Date.now() - 23 * HOUR;
  const early = makeHome(t, { marker: recent });
  await runHook(early, DENIED);
  assert.equal(markerOf(early), String(recent));

  const old = Date.now() - 25 * HOUR;
  const due = makeHome(t, { marker: old });
  await runHook(due, DENIED);
  assert.ok(Number(markerOf(due)) > old);
  assert.equal((await waitForRuns(due, 1)).length, 1);
});

for (const [name, answer] of [
  ["an allow", {}],
  ["a refused call (429)", { status: 429, body: { decision: "deny", reason: "rate limit" } }],
]) {
  test(`${name} whose headers name a newer version shortens the wait to 1 hour`, async (t) => {
    const twoHours = Date.now() - 2 * HOUR;
    const port = await gateway(t, { ...answer, headers: NEWER });
    const due = makeHome(t, { key: true, marker: twoHours });
    await runHook(due, READ, { port });
    assert.ok(Number(markerOf(due)) > twoHours);
    assert.equal((await waitForRuns(due, 1)).length, 1);

    const halfHour = Date.now() - HOUR / 2;
    const early = makeHome(t, { key: true, marker: halfHour });
    await runHook(early, READ, { port });
    assert.equal(markerOf(early), String(halfHour), "the hour is not over");

    const quiet = makeHome(t, { key: true, marker: twoHours });
    await runHook(quiet, READ, { port: await gateway(t, answer) });
    assert.equal(markerOf(quiet), String(twoHours), "no newer version named: 24 hours");
  });
}

test("nothing is started, and the verdict is the same, when a condition is not met", async (t) => {
  const plain = await runHook(makeHome(t, { config: null, updater: null }), DENIED);
  assert.equal(JSON.parse(plain.stdout).hookSpecificOutput.permissionDecision, "deny");
  assert.equal(plain.stderr, "");

  const pluginCopy = join(makeHome(t), ".claude", "plugins", "cache", "acp", "bin");
  mkdirSync(pluginCopy, { recursive: true });
  for (const f of ["govern.mjs", "decide.mjs"]) copyFileSync(join(ROOT, "bin", f), join(pluginCopy, f));

  const homes = [];
  for (const [name, options, run] of [
    ["no acp-updater.mjs", { updater: null }],
    ["no update.json", { config: null }],
    ["auto: false", { config: '{"auto":false}' }],
    ["unreadable JSON", { config: "{not json" }],
    ["JSON that is not an object", { config: "[]" }],
    ["CI set", {}, { env: { CI: "true" } }],
    ["CLAUDE_PLUGIN_ROOT set", {}, { env: { CLAUDE_PLUGIN_ROOT: "/h/.claude/plugins/cache/acp/x" } }],
    ["run from a plugin directory", {}, { govern: join(pluginCopy, "govern.mjs") }],
  ]) {
    const home = makeHome(t, options);
    homes.push([name, home]);
    const r = await runHook(home, DENIED, run);
    assert.deepEqual({ status: r.status, stdout: r.stdout, stderr: r.stderr }, { status: 0, stdout: plain.stdout, stderr: "" }, name);
    assert.equal(markerOf(home), null, `${name}: no time is written`);
  }
  await new Promise((r) => setTimeout(r, 300));
  for (const [name, home] of homes) assert.deepEqual(startedRuns(home), [], name);
});

test("a start that fails is silent and leaves the verdict as it was", async (t) => {
  const plain = await runHook(makeHome(t, { config: null, updater: null }), DENIED);
  const blocked = makeHome(t);
  mkdirSync(join(blocked, ".acp", ".update-check"));
  const directory = makeHome(t, { updater: null });
  mkdirSync(join(directory, ".acp", "acp-updater.mjs"));
  for (const [name, home] of [
    ["does not parse", makeHome(t, { updater: "not javascript (" })],
    ["a directory at its path", directory],
    ["the time cannot be written", blocked],
  ]) {
    const r = await runHook(home, DENIED);
    assert.deepEqual({ status: r.status, stdout: r.stdout, stderr: r.stderr }, { status: 0, stdout: plain.stdout, stderr: "" }, name);
    assert.deepEqual(startedRuns(home), [], name);
  }
});

// ---- the old acp-update ----------------------------------------------------

// Stands for the script existing installs have as ~/.acp/bin/acp-update: it
// ignores its arguments and would run the installer.
const LEGACY = '#!/bin/sh\necho "$*" >> "$HOME/.acp/legacy-ran"\n';

function addLegacy(home) {
  for (const name of ["acp-update", "acp-update.cmd"]) writeFileSync(join(home, ".acp", "bin", name), LEGACY, { mode: 0o755 });
}

function runNode(home, args, input = "") {
  const r = spawnSync(process.execPath, args, {
    env: { PATH: process.env.PATH, HOME: home, USERPROFILE: home, CLAUDE_CODE_ENTRYPOINT: "cli" }, input, encoding: "utf8", timeout: 20_000,
  });
  assert.equal(r.status, 0, r.stderr);
  return r.stdout;
}

const legacyRan = (home) => existsSync(join(home, ".acp", "legacy-ran"));

for (const [name, config, command] of [
  ["update.json says auto: true", '{"auto":true}', null],
  ["update.json is empty", "{}", null],
  ["after --pin", null, ["--pin", "0.36.5"]],
  ["after --auto on", null, ["--auto", "on"]],
]) {
  test(`the old acp-update is never started: ${name}`, async (t) => {
    const home = makeHome(t, { config, updater: null });
    addLegacy(home);
    if (command) runNode(home, [UPDATER, ...command]);
    assert.ok(existsSync(join(home, ".acp", "update.json")));

    await runHook(home, DENIED);
    assert.equal(markerOf(home), null, "nothing was due to start");

    // The same settings do start the signed updater, and only that.
    writeFileSync(join(home, ".acp", "acp-updater.mjs"), SLEEPER);
    await runHook(home, DENIED);
    assert.deepEqual((await waitForRuns(home, 1)).map((r) => r.args), ["--auto-run"]);
    assert.equal(legacyRan(home), false);
  });
}

test("the old script is not run through the new name either", async (t) => {
  const linked = makeHome(t, { updater: null });
  addLegacy(linked);
  symlinkSync(join(linked, ".acp", "bin", "acp-update"), join(linked, ".acp", "acp-updater.mjs"));
  await runHook(linked, DENIED);
  assert.equal(markerOf(linked), null, "a link is not started");

  const copied = makeHome(t, { updater: LEGACY });
  await runHook(copied, DENIED);
  assert.notEqual(markerOf(copied), null);
  await new Promise((r) => setTimeout(r, 500));
  assert.equal(legacyRan(linked) || legacyRan(copied), false, "node does not run a shell script");
});

test("the real updater, started by the hook behind the loader, runs and applies its own settings", async (t) => {
  const home = makeHome(t, { updater: null });
  const acp = join(home, ".acp");
  addLegacy(home);
  for (const f of ["govern.mjs", "decide.mjs", "govern-loader.mjs", "acp-updater.mjs"]) copyFileSync(join(ROOT, "bin", f), join(acp, f));
  copyFileSync(join(ROOT, "lib", "acp-net.mjs"), join(acp, "acp-net.mjs"));
  runNode(home, [join(acp, "acp-updater.mjs"), "--pin", "0.36.5"]);

  const out = runNode(home, [join(acp, "govern-loader.mjs")], JSON.stringify(DENIED));
  assert.equal(JSON.parse(out).hookSpecificOutput.permissionDecision, "deny");
  const lines = () => readFileSync(join(acp, "update.log"), "utf8").trimEnd().split("\n");
  for (let i = 0; i < 200 && lines().length < 2; i++) await new Promise((r) => setTimeout(r, 50));
  // It trusts no key yet, so it stops there without a request.
  assert.match(lines()[1], TRUSTED_KEYS.length ? / result=pinned/ : / result=not_set_up/);
  assert.equal(lines().length, 2);
  assert.equal(legacyRan(home), false);
});

test("update.json is read only when it is a regular file of sensible size", { skip: process.platform === "win32" }, async (t) => {
  const big = makeHome(t, { config: JSON.stringify({ auto: true, pad: "x".repeat(64 * 1024) }) });
  const directory = makeHome(t, { config: null });
  mkdirSync(join(directory, ".acp", "update.json"));
  const pipe = makeHome(t, { config: null });
  assert.equal(spawnSync("mkfifo", [join(pipe, ".acp", "update.json")]).status, 0);
  for (const [name, home] of [["too large", big], ["a directory", directory], ["a named pipe", pipe]]) {
    const r = await runHook(home, DENIED);
    assert.deepEqual({ status: r.status, stderr: r.stderr }, { status: 0, stderr: "" }, `${name}: the hook ends by itself`);
    assert.equal(markerOf(home), null, name);
  }
  const linked = makeHome(t, { config: null });
  writeFileSync(join(linked, "settings.json"), "{}");
  symlinkSync(join(linked, "settings.json"), join(linked, ".acp", "update.json"));
  await runHook(linked, DENIED);
  assert.equal((await waitForRuns(linked, 1)).length, 1, "a link to a regular file is read, as the updater does");
});

test("a last start in the future does not stop the next one", async (t) => {
  const future = Date.now() + 400 * 24 * HOUR;
  const home = makeHome(t, { marker: future });
  await runHook(home, DENIED);
  assert.ok(Number(markerOf(home)) <= Date.now(), "the time is put right");
  assert.equal((await waitForRuns(home, 1)).length, 1);
});

test("nothing in the call, the environment or the answer changes the command", async (t) => {
  const port = await gateway(t, {
    body: { decision: "allow", command: "/bin/echo", updater: "/bin/echo", latestVersion: "99.0.0; --pin 1.0.0" },
    headers: { "X-ACP-Latest-Version": "99.0.0 --rollback" },
  });
  const home = makeHome(t, { key: true, config: '{"auto":true,"command":"/bin/echo","args":["--rollback"]}' });
  await runHook(home, {
    ...READ, tool_input: { file_path: "acp-update --rollback", args: ["--auto", "off"] }, cwd: "/", args: ["--rollback"],
  }, { port, env: { ACP_UPDATE: "/bin/echo", ACP_DIR: "/elsewhere", ComSpec: "/bin/echo", SHELL: "/bin/echo" } });
  const [run] = await waitForRuns(home, 1);
  assert.deepEqual({ count: run.count, args: run.args, cwd: run.cwd }, { count: 1, args: "--auto-run", cwd: join(home, ".acp") });
});

test("an updater that runs for 30 seconds costs the verdict under 20 ms and the hook does not wait for it", async (t) => {
  const without = makeHome(t, { updater: null });
  const withIt = makeHome(t);
  const best = { without: Infinity, withIt: Infinity, exitWithout: Infinity, exitWithIt: Infinity };
  // The start happens after the verdict, so its own cost shows in the exit.
  const EXIT_COST_MS = 250;
  let rounds = 0;
  // Other test files run at the same time, so the fastest of several
  // alternating runs counts on each side.
  while (rounds < 5 || (rounds < 25
    && (best.withIt - best.without >= 20 || best.exitWithIt - best.exitWithout >= EXIT_COST_MS))) {
    rounds++;
    rmSync(join(withIt, ".acp", ".update-check"), { force: true });
    const a = await runHook(without, DENIED);
    const b = await runHook(withIt, DENIED);
    assert.equal(b.stdout, a.stdout);
    assert.notEqual(markerOf(withIt), null, "the updater was started in this round");
    assert.ok(b.exitMs < 15_000, `the hook took ${b.exitMs} ms to exit`);
    best.without = Math.min(best.without, a.verdictMs);
    best.withIt = Math.min(best.withIt, b.verdictMs);
    best.exitWithout = Math.min(best.exitWithout, a.exitMs);
    best.exitWithIt = Math.min(best.exitWithIt, b.exitMs);
  }
  assert.ok(best.withIt - best.without < 20, `verdict after ${best.withIt} ms with the updater, ${best.without} ms without`);
  assert.ok(best.exitWithIt - best.exitWithout < EXIT_COST_MS, `exit after ${best.exitWithIt} ms with the updater, ${best.exitWithout} ms without`);

  // One more, and look at once: the hook is gone while its updater still runs.
  rmSync(join(withIt, ".acp", ".update-check"), { force: true });
  await runHook(withIt, DENIED);
  const runs = await waitForRuns(withIt, rounds + 1);
  assert.equal(runs.length, rounds + 1);
  assert.ok(isAlive(runs.at(-1).pid), "the updater outlives the hook");
});

// ---- the line about what it did --------------------------------------------

const line = (result, { at = "2027-01-02T03:04:05.678Z", from = "0.36.5", to = "0.37.0", detail = "" } = {}) =>
  `${at} from=${from} to=${to} result=${result}${detail ? ` detail=${detail}` : ""}\n`;

const TEXTS = {
  updated: "[ACP] updated 0.36.5 to 0.37.0",
  rolled_back: "[ACP] an update to 0.37.0 failed its check after the switch; back on 0.36.5, nothing to do",
  selfcheck_failed: "[ACP] an update to 0.37.0 failed its check; still on 0.36.5, nothing to do",
};

test("newestUpdateEvent: the last line a person should hear about; other results are skipped", () => {
  const log = line("updated") + line("rolled_back", { at: "2027-01-03T00:00:00.000Z", detail: "exit 1" }) + line("up_to_date", { at: "2027-01-04T00:00:00.000Z" });
  assert.deepEqual(newestUpdateEvent(log), {
    id: "2027-01-03T00:00:00.000Z from=0.36.5 to=0.37.0 result=rolled_back", from: "0.36.5", to: "0.37.0", result: "rolled_back",
  });
  assert.equal(newestUpdateEvent(line("up_to_date") + line("rollback_failed") + line("not_set_up", { detail: "result=updated" })), null);
  assert.equal(newestUpdateEvent(line("restored")), null, "a --rollback the person ran has already answered");
  assert.equal(newestUpdateEvent(""), null);
  assert.equal(newestUpdateEvent(undefined), null);
});

test("updateEventText: one line per result, and only plain version numbers are printed", () => {
  for (const [result, text] of Object.entries(TEXTS)) assert.equal(updateEventText({ from: "0.36.5", to: "0.37.0", result }), text);
  assert.equal(updateEventText({ from: "0.37.0", to: "0.36.5", result: "loader_fallback" }), "[ACP] 0.37.0 did not load; running 0.36.5 instead, nothing to do");
  assert.equal(updateEventText({ from: "0.37.0", to: "0.36.5", result: "revoked_restored" }), "[ACP] 0.37.0 was revoked; returned to 0.36.5, nothing to do");
  assert.equal(updateEventText({ from: "-", to: "-", result: "loader_fallback" }), "[ACP] the installed hook did not load; running the kept version instead, nothing to do");
  assert.equal(updateEventText({ from: "0.37.0", to: "0.36.5", result: "selfcheck_failed" }), "[ACP] a return to 0.36.5 failed its check; still on 0.37.0, nothing to do");
  assert.equal(updateEventText({ from: "0.36.5", to: "run-this-command", result: "updated" }), null);
});

const session = (source) => ({ hook_event_name: "SessionStart", session_id: "s1", cwd: "/work", ...(source ? { source } : {}) });
const said = (r) => (r.stdout.trim() ? JSON.parse(r.stdout).systemMessage ?? "" : "");

for (const [result, text] of [
  ...Object.entries(TEXTS),
  ["loader_fallback", "[ACP] 0.36.5 did not load; running 0.37.0 instead, nothing to do"],
  ["revoked_restored", "[ACP] 0.36.5 was revoked; returned to 0.37.0, nothing to do"],
]) {
  test(`${result}: the next fresh session start shows its line to the person, once`, async (t) => {
    const port = await gateway(t, { body: { ok: true, verdict: "attested" } });
    const home = makeHome(t, { key: true, updater: null, log: line(result) + line("up_to_date", { at: "2027-01-02T04:00:00.000Z" }) });
    for (const source of ["resume", "clear", "compact"]) {
      assert.equal((await runHook(home, session(source), { port })).stdout, "", `quiet on ${source}`);
    }
    const first = JSON.parse((await runHook(home, session("startup"), { port })).stdout);
    assert.deepEqual(first, { systemMessage: text });
    assert.equal((await runHook(home, session("startup"), { port })).stdout, "", "not twice");

    // The same outcome at a later time is a new event.
    writeFileSync(join(home, ".acp", "update.log"), line(result) + line(result, { at: "2027-01-05T00:00:00.000Z" }));
    assert.equal(said(await runHook(home, session(), { port })), text);
    assert.equal((await runHook(home, session(), { port })).stdout, "");
  });
}

test("a tool call never shows the line and does not use it up", async (t) => {
  const port = await gateway(t);
  const home = makeHome(t, { key: true, updater: null, log: line("updated") });
  assert.ok(!said(await runHook(home, READ, { port })).includes(TEXTS.updated));
  assert.ok(said(await runHook(home, session("startup"), { port })).includes(TEXTS.updated));
});

for (const [name, setup, env] of [
  ["no key", null, {}],
  ["enrollment required", null, { ACP_REQUIRE_ENROLLMENT: "1" }],
  ["local mode", { default: "allow", rules: {} }, {}],
  ["local mode that asks by default", { default: "ask", rules: {} }, {}],
]) {
  test(`the line is shown once, in a single JSON object: ${name}`, async (t) => {
    const home = makeHome(t, { updater: null, log: line("updated") });
    if (setup) writeFileSync(join(home, ".acp", "policy.json"), JSON.stringify(setup));
    const first = said(await runHook(home, session("startup"), { env }));
    assert.equal(first.split("\n").at(-1), TEXTS.updated);
    assert.ok(!said(await runHook(home, session("startup"), { env })).includes(TEXTS.updated));
  });
}

test("no update.log, or one that is not a file: nothing is shown", async (t) => {
  const port = await gateway(t, { body: { ok: true } });
  const none = makeHome(t, { key: true, updater: null });
  assert.equal((await runHook(none, session("startup"), { port })).stdout, "");
  mkdirSync(join(none, ".acp", "update.log"));
  assert.equal((await runHook(none, session("startup"), { port })).stdout, "");
});

// ---- the existing notices --------------------------------------------------

test("auto off or a pinned version: the outdated and below-minimum notices are unchanged and still say acp-update", async (t) => {
  const version = JSON.parse(readFileSync(join(ROOT, "plugin.json"), "utf8")).version;
  for (const [headers, text] of [
    [NEWER, `[ACP] governance hook v${version} is outdated (v99.0.0 current). Run: acp-update`],
    [{ ...NEWER, "X-ACP-Min-Good-Version": "98.0.0" },
      `[ACP] governance hook v${version} is below the minimum supported v98.0.0 — denies may not be enforced. Run: acp-update`],
  ]) {
    const port = await gateway(t, { body: { ok: true }, headers });
    for (const config of [null, '{"auto":false}', '{"pin":"0.36.5"}']) {
      const home = makeHome(t, { key: true, updater: null, config });
      const out = JSON.parse((await runHook(home, session("startup"), { port })).stdout);
      assert.equal(out.systemMessage, text, String(config));
      assert.equal(out.hookSpecificOutput.additionalContext, text, String(config));
      assert.equal(existsSync(join(home, ".acp", ".update-check")), false);
    }
  }
});
