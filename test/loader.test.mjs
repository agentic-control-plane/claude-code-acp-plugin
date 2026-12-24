// bin/govern-loader.mjs: the hook entry of a standalone install. It runs the
// hook beside it; when that file cannot be loaded it runs the kept previous
// hook for the same call and leaves a notice; when neither loads the call gets
// the outage posture. Every case runs in a private temp HOME.
//
// Run with: node --test test/loader.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import "./_dev-base.mjs";
// In this process too: a request that is not loopback fails instead of leaving the machine.
import "./_no-prod-fetch.mjs";
import { runUpdater } from "../bin/acp-updater.mjs";
import { fakeEngine, fakeHook, makeKey, publish, startReleaseServer, viaServer } from "./fixtures/updater/harness.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const GOVERN = join(ROOT, "bin", "govern.mjs");
const DECIDE = join(ROOT, "bin", "decide.mjs");
const LOADER = join(ROOT, "bin", "govern-loader.mjs");
const VERSION = JSON.parse(readFileSync(join(ROOT, "plugin.json"), "utf8")).version;

const PRE = { hook_event_name: "PreToolUse", tool_name: "Read", tool_input: { file_path: "README.md" }, session_id: "loader-test", cwd: "/work", permission_mode: "default" };
const POST = { hook_event_name: "PostToolUse", tool_name: "Read", tool_input: { file_path: "README.md" }, tool_response: { content: "hello" }, session_id: "loader-test", cwd: "/work" };
const SESSION = { hook_event_name: "SessionStart", session_id: "loader-test", cwd: "/work" };
const BASH = { ...PRE, tool_name: "Bash", tool_input: { command: "echo hi" } };
const HARDLINE = { ...PRE, tool_name: "Bash", tool_input: { command: "rm -rf ~" } };

// Hooks that cannot be loaded. Two carry a version, as a broken release would.
const BROKEN = {
  "has a syntax error": 'const PLUGIN_VERSION = "9.9.9";\nthis is not javascript (\n',
  "is empty": "",
  "throws while loading": 'const PLUGIN_VERSION = "9.9.9";\nthrow new Error("boom while loading");\n',
  // The hook runs as it loads, so a fault past the read of the call is one too.
  "throws after it has read the call": 'const PLUGIN_VERSION = "9.9.9";\nfor await (const chunk of process.stdin) void chunk;\nthrow new Error("boom on this call");\n',
};
// A hook that gives its answer and then fails.
const ANSWERS_THEN_THROWS = 'const PLUGIN_VERSION = "9.9.9";\nfor await (const chunk of process.stdin) void chunk;\nprocess.stdout.write("{}");\nthrow new Error("boom after the answer");\n';

// A small hook: stdin back on stdout, one line on stderr, its own exit code.
const echoHook = (version, code) => [
  `const PLUGIN_VERSION = "${version}";`,
  'let raw = "";',
  'process.stdin.setEncoding("utf8");',
  "for await (const chunk of process.stdin) raw += chunk;",
  "process.stdout.write(raw);",
  "process.stderr.write(`hook ${PLUGIN_VERSION} ran\\n`);",
  `process.exit(${code});`,
  "",
].join("\n");

function freshHome(t) {
  const home = mkdtempSync(join(tmpdir(), "acp-loader-test-"));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  mkdirSync(join(home, ".acp"));
  return home;
}

// A standalone install: the loader in ~/.acp, `current` as the hook beside it
// and `previous` as the kept hook. undefined leaves a file out. `state` is
// what the updater would have recorded in update-state.json.
function install(t, { current, previous, state } = {}) {
  const home = freshHome(t);
  const acp = join(home, ".acp");
  const kept = join(acp, "versions", "previous");
  mkdirSync(kept, { recursive: true });
  copyFileSync(LOADER, join(acp, "govern-loader.mjs"));
  if (current !== undefined) writeFileSync(join(acp, "govern.mjs"), current);
  if (previous !== undefined) writeFileSync(join(kept, "govern.mjs"), previous);
  if (state !== undefined) writeFileSync(join(acp, "update-state.json"), JSON.stringify(state));
  const lines = (name) => (existsSync(join(acp, name)) ? readFileSync(join(acp, name), "utf8").split("\n").filter(Boolean) : []);
  return {
    home, acp, kept, loader: join(acp, "govern-loader.mjs"),
    log: () => lines("update.log"),
    lapses: () => lines("lapse.log").map((l) => JSON.parse(l)),
    marker: () => JSON.parse(readFileSync(join(acp, "loader-skip.json"), "utf8")),
    state: () => JSON.parse(readFileSync(join(acp, "update-state.json"), "utf8")),
  };
}

// A release server and the options a test's updater runs take.
async function releases(t, ctx) {
  const key = makeKey();
  const server = await startReleaseServer();
  t.after(() => server.close());
  const printed = [];
  const opts = { home: ctx.home, trustedKeys: [key.publicKey], fetch: viaServer(server), machineConfig: join(ctx.home, "machine-update.json"), out: (text) => printed.push(text) };
  return { server, printed, publish: (list) => publish(server, key, list), autoRun: () => runUpdater(["--auto-run"], opts) };
}

function run(entry, home, input, env = {}, args = []) {
  const r = spawnSync(process.execPath, [entry, ...args], {
    input: typeof input === "string" ? input : JSON.stringify(input),
    env: { HOME: home, USERPROFILE: home, PATH: process.env.PATH, CLAUDE_CODE_ENTRYPOINT: "cli", ...env },
    encoding: "utf8", timeout: 60_000,
  });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

const decision = (r) => (r.stdout.trim() ? JSON.parse(r.stdout).hookSpecificOutput?.permissionDecision : undefined);

// ---- a normal call ---------------------------------------------------------

for (const [name, input, env] of [
  ["PreToolUse", PRE, {}],
  ["PostToolUse", POST, {}],
  ["SessionStart", SESSION, {}],
  ["PreToolUse the local floor denies", HARDLINE, { ACP_LOCAL: "1" }],
]) {
  test(`${name}: through the loader, stdout, stderr and the exit code are those of bin/govern.mjs called directly`, (t) => {
    // Each run has its own HOME, so a path under it is compared by its place in HOME.
    const plain = (home) => {
      const r = run(home.entry, home.dir, input, env);
      return { status: r.status, stdout: r.stdout.replaceAll(home.dir, "<home>"), stderr: r.stderr.replaceAll(home.dir, "<home>") };
    };
    const direct = plain({ entry: GOVERN, dir: freshHome(t) });
    const loaded = plain({ entry: LOADER, dir: freshHome(t) });
    assert.equal(direct.status, 0, direct.stderr);
    assert.deepEqual(loaded, direct);
  });
}

test("the local floor's deny reaches the harness through the loader", (t) => {
  const r = run(LOADER, freshHome(t), HARDLINE, { ACP_LOCAL: "1" });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(decision(r), "deny");
});

test("stdin, stdout, stderr and a non-zero exit code pass through unchanged, and nothing is noted", (t) => {
  const ctx = install(t, { current: echoHook("1.0.0", 3) });
  const input = JSON.stringify({ ...PRE, note: "żółw 🐢" });
  const r = run(ctx.loader, ctx.home, input);
  assert.deepEqual(r, { status: 3, stdout: input, stderr: "hook 1.0.0 ran\n" });
  assert.deepEqual(ctx.log(), []);
  assert.equal(existsSync(join(ctx.acp, "loader-skip.json")), false);
});

test("empty stdin reaches the hook as empty stdin", (t) => {
  const ctx = install(t, { current: echoHook("1.0.0", 0) });
  assert.deepEqual(run(ctx.loader, ctx.home, ""), { status: 0, stdout: "", stderr: "hook 1.0.0 ran\n" });
});

// ---- the current hook cannot be loaded -------------------------------------

for (const [how, source] of Object.entries(BROKEN)) {
  test(`current hook ${how}: the kept hook runs for the same call, loader_fallback is logged with both versions, and the marker names the broken version`, (t) => {
    // A file that says its version is believed; the updater's record is only
    // for one that does not.
    const ctx = install(t, { current: source, previous: echoHook("1.0.0", 7), state: { installed: source ? "8.8.8" : "9.9.9" } });
    const input = JSON.stringify(PRE);
    const r = run(ctx.loader, ctx.home, input);
    assert.deepEqual(r, { status: 7, stdout: input, stderr: "hook 1.0.0 ran\n" });

    const log = ctx.log();
    assert.equal(log.length, 1);
    assert.match(log[0], /^\S+ from=9\.9\.9 to=1\.0\.0 result=loader_fallback detail=\S/);
    // The kind of error, not its text.
    assert.doesNotMatch(log[0], /boom|not javascript/);
    const marker = ctx.marker();
    assert.equal(marker.version, "9.9.9");
    assert.equal(marker.previous, "1.0.0");
    assert.equal(marker.result, "loader_fallback");

    // Every later call falls back too; the notice is left once.
    assert.deepEqual(run(ctx.loader, ctx.home, input), r);
    assert.equal(ctx.log().length, 1);
  });
}

test("an installed hook that went empty is marked with the version the updater recorded when it switched", async (t) => {
  const ctx = install(t, { current: fakeHook("1.0.0") });
  writeFileSync(join(ctx.acp, "decide.mjs"), fakeEngine("1.0.0"));
  const rel = await releases(t, ctx);
  rel.publish({ version: "1.1.0" });
  assert.equal((await rel.autoRun()).result, "updated");
  assert.equal(ctx.state().installed, "1.1.0");

  writeFileSync(join(ctx.acp, "govern.mjs"), "");
  // The kept 1.0.0 stand-in runs; it does nothing with a call.
  assert.deepEqual(run(ctx.loader, ctx.home, PRE), { status: 0, stdout: "", stderr: "" });
  assert.match(ctx.log().at(-1), /from=1\.1\.0 to=1\.0\.0 result=loader_fallback detail=empty file$/);
  assert.equal(ctx.marker().version, "1.1.0");

  // With 1.0.0 installed again, the updater stays off the marked version and
  // records what it found installed.
  writeFileSync(join(ctx.acp, "govern.mjs"), fakeHook("1.0.0"));
  writeFileSync(join(ctx.acp, "decide.mjs"), fakeEngine("1.0.0"));
  assert.equal((await rel.autoRun()).result, "held");
  assert.equal(ctx.state().installed, "1.0.0");
});

test("a hook that throws after it has read the call: the kept hook checks the call, unattended and empty calls included, and none is blocked or logged as a lapse", (t) => {
  const ctx = install(t, { current: BROKEN["throws after it has read the call"], previous: echoHook("1.0.0", 7) });
  for (const input of [JSON.stringify(BASH), JSON.stringify({ ...BASH, agent_id: "agent-123" }), ""]) {
    assert.deepEqual(run(ctx.loader, ctx.home, input, { CI: "true" }), { status: 7, stdout: input, stderr: "hook 1.0.0 ran\n" });
  }
  assert.equal(ctx.log().length, 1);
  assert.match(ctx.log()[0], /from=9\.9\.9 to=1\.0\.0 result=loader_fallback detail=Error$/);
  assert.deepEqual(ctx.lapses(), []);
});

test("a real hook kept as previous denies what the floor denies when the current hook throws after reading the call", (t) => {
  const ctx = install(t, { current: BROKEN["throws after it has read the call"], previous: readFileSync(GOVERN, "utf8") });
  copyFileSync(DECIDE, join(ctx.kept, "decide.mjs"));
  const r = run(ctx.loader, ctx.home, HARDLINE, { ACP_LOCAL: "1" });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(decision(r), "deny");
});

test("a hook that throws after it has written its answer is not run a second time: its output stands alone, exit 1 as without the loader, no marker", (t) => {
  const ctx = install(t, { current: ANSWERS_THEN_THROWS, previous: echoHook("1.0.0", 7) });
  for (const input of [BASH, { ...BASH, agent_id: "agent-123" }]) {
    // Nothing of the kept hook, and nothing of the loader, on stdout.
    assert.deepEqual(run(ctx.loader, ctx.home, input), { status: 1, stdout: "{}", stderr: "[ACP] the ACP hook failed after it answered (current: Error)\n" });
  }
  // Called directly, the same hook ends the same way.
  const direct = run(join(ctx.acp, "govern.mjs"), ctx.home, BASH);
  assert.equal(direct.status, 1);
  assert.equal(direct.stdout, "{}");
  assert.deepEqual(ctx.log(), []);
  assert.deepEqual(ctx.lapses(), []);
  assert.equal(existsSync(join(ctx.acp, "loader-skip.json")), false);
});

test("the updater, moving off a version the loader marked, keeps the pair kept before it and not the marked one", async (t) => {
  for (const marked of [true, false]) {
    const ctx = install(t, { current: fakeHook("1.0.0") });
    writeFileSync(join(ctx.acp, "decide.mjs"), fakeEngine("1.0.0"));
    const rel = await releases(t, ctx);
    rel.publish({ version: "1.1.0" });
    assert.equal((await rel.autoRun()).result, "updated");
    assert.equal(readFileSync(join(ctx.kept, "govern.mjs"), "utf8"), fakeHook("1.0.0"));

    if (marked) writeFileSync(join(ctx.acp, "loader-skip.json"), JSON.stringify({ version: "1.1.0", previous: "1.0.0", result: "loader_fallback" }));
    rel.publish({ serial: 2, version: "1.2.0" });
    assert.equal((await rel.autoRun()).result, "updated");
    assert.equal(readFileSync(join(ctx.acp, "govern.mjs"), "utf8"), fakeHook("1.2.0"));
    const kept = marked ? "1.0.0" : "1.1.0";
    assert.equal(readFileSync(join(ctx.kept, "govern.mjs"), "utf8"), fakeHook(kept));
    assert.equal(readFileSync(join(ctx.kept, "decide.mjs"), "utf8"), fakeEngine(kept));
    assert.equal(JSON.parse(readFileSync(join(ctx.kept, "meta.json"), "utf8")).version, kept);
    assert.deepEqual(readdirSync(join(ctx.acp, "versions")).filter((f) => /^new-|\.tmp$/.test(f)), []);
  }
});

test("with arguments the installed hook is the only one run: no kept hook in its place, no notice", (t) => {
  const broken = install(t, { current: BROKEN["has a syntax error"], previous: echoHook("1.0.0", 0) });
  const r = run(broken.loader, broken.home, "", {}, ["--self-check"]);
  assert.deepEqual(r, { status: 1, stdout: "", stderr: "[ACP] the ACP hook could not be loaded (current: SyntaxError)\n" });
  assert.deepEqual(broken.log(), []);
  assert.equal(existsSync(join(broken.acp, "loader-skip.json")), false);

  const working = install(t, { current: fakeHook("1.0.0") });
  writeFileSync(join(working.acp, "decide.mjs"), fakeEngine("1.0.0"));
  const ok = run(working.loader, working.home, "", {}, ["--self-check"]);
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /self-check passed: hook v1\.0\.0/);
});

test("a marker that cannot be written means no log line on every call, and a log that is not a file is left alone", (t) => {
  const noMarker = install(t, { current: BROKEN["has a syntax error"], previous: echoHook("1.0.0", 0) });
  mkdirSync(join(noMarker.acp, "loader-skip.json"));
  for (let call = 0; call < 2; call++) assert.equal(run(noMarker.loader, noMarker.home, PRE).stdout, JSON.stringify(PRE));
  assert.deepEqual(noMarker.log(), []);
  assert.deepEqual(readdirSync(noMarker.acp).filter((f) => f.includes(".tmp")), []);

  const noLog = install(t, { current: BROKEN["has a syntax error"], previous: echoHook("1.0.0", 0) });
  mkdirSync(join(noLog.acp, "update.log"));
  assert.equal(run(noLog.loader, noLog.home, PRE).stdout, JSON.stringify(PRE));
  assert.equal(noLog.marker().version, "9.9.9");
  assert.deepEqual(readdirSync(join(noLog.acp, "update.log")), []);
});

test("the kept hook governs the call: a real hook kept as previous still denies what the floor denies", (t) => {
  const ctx = install(t, { current: BROKEN["has a syntax error"], previous: readFileSync(GOVERN, "utf8") });
  copyFileSync(DECIDE, join(ctx.kept, "decide.mjs"));
  const r = run(ctx.loader, ctx.home, HARDLINE, { ACP_LOCAL: "1" });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(decision(r), "deny");
  assert.match(ctx.log()[0], new RegExp(`from=9\\.9\\.9 to=${VERSION.replaceAll(".", "\\.")} result=loader_fallback`));
});

test("a missing current hook is handled like a broken one; with no updater record its version is not guessed", (t) => {
  const ctx = install(t, { previous: echoHook("1.0.0", 0) });
  const r = run(ctx.loader, ctx.home, PRE);
  assert.equal(r.stdout, JSON.stringify(PRE));
  assert.match(ctx.log()[0], /from=- to=1\.0\.0 result=loader_fallback detail=ENOENT/);
  assert.equal(ctx.marker().version, null);

  // A record that is not a version is not used either.
  const odd = install(t, { previous: echoHook("1.0.0", 0), state: { installed: ["1.2.3"] } });
  assert.equal(run(odd.loader, odd.home, PRE).stdout, JSON.stringify(PRE));
  assert.equal(odd.marker().version, null);
});

test("a kept hook the release list revoked is not run: the updater records it and the call gets the outage posture", async (t) => {
  const ctx = install(t, { current: fakeHook("1.0.0") });
  writeFileSync(join(ctx.acp, "decide.mjs"), fakeEngine("1.0.0"));
  const rel = await releases(t, ctx);
  rel.publish({ version: "1.1.0" });
  assert.equal((await rel.autoRun()).result, "updated");
  assert.equal(ctx.state().keptRevoked, undefined);
  rel.publish({ serial: 2, version: "1.1.0", revoked: ["1.0.0"] });
  assert.equal((await rel.autoRun()).result, "up_to_date");
  assert.equal(ctx.state().keptRevoked, "1.0.0");

  writeFileSync(join(ctx.acp, "govern.mjs"), 'const PLUGIN_VERSION = "1.1.0";\nthis is not javascript (\n');
  const r = run(ctx.loader, ctx.home, BASH);
  assert.equal(r.status, 0, r.stderr);
  assert.match(JSON.parse(r.stdout).systemMessage, /UNGOVERNED: the ACP hook could not be loaded \(current: SyntaxError; previous: revoked\)/);
  assert.equal(ctx.lapses().length, 1);
  assert.match(ctx.log().at(-1), /from=1\.1\.0 to=1\.0\.0 result=loader_failed detail=current: SyntaxError; previous: revoked$/);
  assert.equal(decision(run(ctx.loader, ctx.home, { ...BASH, agent_id: "agent-123" })), "deny");

  // Once the list no longer revokes it, the kept hook (a stand-in that does
  // nothing with a call) is run again.
  rel.publish({ serial: 3, version: "1.1.0" });
  assert.equal((await rel.autoRun()).result, "up_to_date");
  assert.equal(ctx.state().keptRevoked, undefined);
  assert.deepEqual(run(ctx.loader, ctx.home, BASH), { status: 0, stdout: "", stderr: "" });
});

test("the loader's marker does not hold a machine on a revoked version", async (t) => {
  const ctx = install(t, { current: fakeHook("1.0.0") });
  writeFileSync(join(ctx.acp, "decide.mjs"), fakeEngine("1.0.0"));
  writeFileSync(join(ctx.acp, "loader-skip.json"), JSON.stringify({ version: "1.1.0", previous: "0.9.0", result: "loader_fallback" }));
  const rel = await releases(t, ctx);
  rel.publish({ version: "1.1.0", revoked: ["1.0.0"] });
  assert.equal((await rel.autoRun()).result, "updated");
  assert.equal(readFileSync(join(ctx.acp, "govern.mjs"), "utf8"), fakeHook("1.1.0"));
});

test("the updater does not switch to the version the loader marked, and takes the next one", async (t) => {
  const ctx = install(t, { current: 'const PLUGIN_VERSION = "1.1.0";\nthrow new Error("boom while loading");\n', previous: echoHook("1.0.0", 0) });
  assert.equal(run(ctx.loader, ctx.home, PRE).status, 0);
  assert.equal(ctx.marker().version, "1.1.0");

  // The machine is back on 1.0.0 and the release list still offers 1.1.0.
  writeFileSync(join(ctx.acp, "govern.mjs"), fakeHook("1.0.0"));
  writeFileSync(join(ctx.acp, "decide.mjs"), fakeEngine("1.0.0"));
  const key = makeKey();
  const server = await startReleaseServer();
  t.after(() => server.close());
  const printed = [];
  const opts = { home: ctx.home, trustedKeys: [key.publicKey], fetch: viaServer(server), machineConfig: join(ctx.home, "machine-update.json"), out: (text) => printed.push(text) };
  const fileGets = () => server.requests.filter((r) => r.url.startsWith("/releases/files/")).length;

  publish(server, key, { version: "1.1.0" });
  const held = await runUpdater(["--auto-run"], opts);
  assert.equal(held.result, "held");
  assert.match(held.detail, /hook loader could not load/);
  assert.equal(fileGets(), 0, "nothing of the marked version is downloaded");
  assert.equal(readFileSync(join(ctx.acp, "govern.mjs"), "utf8"), fakeHook("1.0.0"));
  await runUpdater(["--status"], opts);
  assert.match(printed.join("\n"), /held back: 1\.1\.0 \(the hook loader could not load it\)/);

  publish(server, key, { serial: 2, version: "1.2.0" });
  assert.equal((await runUpdater(["--auto-run"], opts)).result, "updated");
  assert.equal(readFileSync(join(ctx.acp, "govern.mjs"), "utf8"), fakeHook("1.2.0"));
});

test("without a marker, or with one naming another version, the updater switches as before", async (t) => {
  const ctx = install(t, { current: fakeHook("1.0.0") });
  writeFileSync(join(ctx.acp, "decide.mjs"), fakeEngine("1.0.0"));
  writeFileSync(join(ctx.acp, "loader-skip.json"), JSON.stringify({ version: "0.9.0", previous: "0.8.0", result: "loader_fallback" }));
  const key = makeKey();
  const server = await startReleaseServer();
  t.after(() => server.close());
  publish(server, key, { version: "1.1.0" });
  const r = await runUpdater(["--auto-run"], { home: ctx.home, trustedKeys: [key.publicKey], fetch: viaServer(server), machineConfig: join(ctx.home, "machine-update.json"), out: () => {} });
  assert.equal(r.result, "updated");
});

// ---- neither hook can be loaded --------------------------------------------

const bothBroken = (t, previous = BROKEN["throws while loading"]) => install(t, { current: BROKEN["has a syntax error"], previous });

for (const [what, previous] of [["is broken too", BROKEN["throws while loading"]], ["is missing", undefined]]) {
  test(`kept hook ${what}: an attended call proceeds with the UNGOVERNED message and a lapse.log line`, (t) => {
    const ctx = bothBroken(t, previous);
    const r = run(ctx.loader, ctx.home, BASH);
    assert.equal(r.status, 0, r.stderr);
    const out = JSON.parse(r.stdout);
    assert.match(out.systemMessage, /^\[ACP\] ⚠ UNGOVERNED: the ACP hook could not be loaded/);
    assert.match(out.systemMessage, /WITHOUT policy check/);
    // No "allow" either: the harness keeps its own permission prompt.
    assert.equal(out.hookSpecificOutput, undefined);
    assert.doesNotMatch(r.stdout, /boom|not javascript/);
    const lapses = ctx.lapses();
    assert.equal(lapses.length, 1);
    assert.equal(lapses[0].tool, "Bash");
    assert.equal(lapses[0].tier, "interactive");
    assert.equal(lapses[0].posture, undefined);
    assert.match(ctx.log().at(-1), /from=9\.9\.9 to=\S+ result=loader_failed/);
    assert.equal(ctx.marker().version, "9.9.9");
  });
}

test("neither hook loads: unattended calls are blocked, whatever the fail mode says", (t) => {
  for (const [tier, input, env] of [
    ["subagent", { ...BASH, agent_id: "agent-123" }, {}],
    ["subagent", { ...BASH, agent_id: "agent-123" }, { ACP_FAIL_MODE: "open" }],
    ["background", BASH, { CLAUDE_CODE_ENTRYPOINT: "sdk-cli" }],
    ["background", BASH, { CI: "true" }],
    ["background", { ...BASH, permission_mode: "bypassPermissions" }, {}],
  ]) {
    const ctx = bothBroken(t);
    writeFileSync(join(ctx.acp, "failmode"), "open\n");
    const r = run(ctx.loader, ctx.home, input, env);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(decision(r), "deny", `${tier} ${JSON.stringify(env)}`);
    const out = JSON.parse(r.stdout);
    assert.match(out.hookSpecificOutput.permissionDecisionReason, new RegExp(`${tier} tier stays blocked`));
    assert.match(out.hookSpecificOutput.permissionDecisionReason, /availability failure, NOT a policy judgment/);
    const [lapse] = ctx.lapses();
    assert.equal(lapse.tier, tier);
    assert.equal(lapse.posture, "closed");
  }
});

test("neither hook loads: ACP_FAIL_MODE=closed or ~/.acp/failmode blocks the attended call, environment first", (t) => {
  const viaEnv = bothBroken(t);
  const r = run(viaEnv.loader, viaEnv.home, BASH, { ACP_FAIL_MODE: "CLOSED" });
  assert.equal(decision(r), "deny");
  assert.match(JSON.parse(r.stdout).hookSpecificOutput.permissionDecisionReason, /operator set ACP to fail closed/);
  assert.match(JSON.parse(r.stdout).hookSpecificOutput.permissionDecisionReason, /Do not change files under ~\/\.acp/);
  assert.equal(viaEnv.lapses()[0].posture, "closed");

  const viaFile = bothBroken(t);
  writeFileSync(join(viaFile.acp, "failmode"), "closed\n");
  assert.equal(decision(run(viaFile.loader, viaFile.home, BASH)), "deny");
  // A value that is not open/closed is ignored and the file decides.
  assert.equal(decision(run(viaFile.loader, viaFile.home, BASH, { ACP_FAIL_MODE: "strict" })), "deny");
  // As in the hook, the environment is read first.
  const open = run(viaFile.loader, viaFile.home, BASH, { ACP_FAIL_MODE: "open" });
  assert.equal(decision(open), undefined);
  assert.match(JSON.parse(open.stdout).systemMessage, /UNGOVERNED/);
});

test("neither hook loads: an event that is not a tool call gets the message and exit 0", (t) => {
  for (const input of [POST, SESSION]) {
    const ctx = bothBroken(t);
    const r = run(ctx.loader, ctx.home, input, { CLAUDE_CODE_ENTRYPOINT: "sdk-cli" });
    assert.equal(r.status, 0, r.stderr);
    const out = JSON.parse(r.stdout);
    assert.match(out.systemMessage, /UNGOVERNED: the ACP hook could not be loaded/);
    assert.equal(out.hookSpecificOutput, undefined);
  }
});

// ---- cost and contents -----------------------------------------------------

const median = (values) => {
  const sorted = [...values].sort((a, b) => a - b);
  return (sorted[sorted.length / 2 - 1] + sorted[sorted.length / 2]) / 2;
};

test("the loader adds under 5 ms at the median to a hook call, over 50 runs with and without it", (t) => {
  const RUNS = 50;
  const homes = { [GOVERN]: freshHome(t), [LOADER]: freshHome(t) };
  const input = JSON.stringify(PRE);
  const time = (entry) => {
    const start = process.hrtime.bigint();
    const r = run(entry, homes[entry], input);
    const ms = Number(process.hrtime.bigint() - start) / 1e6;
    assert.equal(r.status, 0, r.stderr);
    return ms;
  };
  // The two are run in turn, swapping which goes first, so a busy moment on
  // the machine lands on both.
  const measure = () => {
    const direct = [];
    const loaded = [];
    for (let i = 0; i < RUNS; i++) {
      if (i % 2) { loaded.push(time(LOADER)); direct.push(time(GOVERN)); } else { direct.push(time(GOVERN)); loaded.push(time(LOADER)); }
    }
    return median(loaded) - median(direct);
  };
  time(GOVERN);
  time(LOADER);
  // Other test files run at the same time and can disturb one measurement, so
  // a measurement over the limit is taken again, twice at most.
  let added = measure();
  for (let again = 0; again < 2 && added >= 5; again++) added = measure();
  assert.ok(added < 5, `the loader added ${added.toFixed(2)} ms at the median`);
});

test("the loader is under 150 lines, has no network code and reads no key", () => {
  const src = readFileSync(LOADER, "utf8");
  assert.ok(src.split("\n").length < 150, `${src.split("\n").length} lines`);
  const modules = [...src.matchAll(/from\s+"([^"]+)"/g)].map((m) => m[1]).sort();
  assert.deepEqual(modules, ["node:fs", "node:os", "node:path", "node:stream", "node:url"]);
  // One dynamic import, of the hook it was asked to run; no require.
  assert.equal(src.match(/\bimport\s*\(/g)?.length, 1);
  assert.doesNotMatch(src, /\brequire\s*\(|\bfetch\s*\(|https?:|WebSocket|XMLHttpRequest|\bnet\b|\btls\b|dgram|child_process/);
  assert.doesNotMatch(src, /credentials|proxy-key|\.netrc|\.npmrc|\.ssh|API_KEY|TOKEN/);
  // Every file it reads or writes, by name.
  const names = [...src.matchAll(/"([a-z-]+\.(?:mjs|json|log))"|"(failmode|versions|previous|\.acp)"/g)].map((m) => m[1] ?? m[2]);
  assert.deepEqual([...new Set(names)].sort(), [".acp", "failmode", "govern.mjs", "lapse.log", "loader-skip.json", "previous", "update-state.json", "update.log", "versions"]);
});
