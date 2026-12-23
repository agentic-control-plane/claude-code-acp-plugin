// `govern.mjs --self-check`: judges the copy it is run from (the hook plus
// the decide.mjs beside it), offline, and exits 0 only if every verdict in
// its fixed set is the expected one.
//
// Run with: node --test test/self-check.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import "./_dev-base.mjs";

const BIN = join(dirname(fileURLToPath(import.meta.url)), "..", "bin");
const GOVERN = join(BIN, "govern.mjs");
const VERSION = JSON.parse(readFileSync(join(BIN, "..", "plugin.json"), "utf8")).version;
const PASSED = `[ACP] self-check passed: hook v${VERSION}, 8 checks passed\n`;

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), "acp-self-check-test-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function selfCheck(home, { govern = GOVERN, env = {} } = {}) {
  return spawnSync(process.execPath, [govern, "--self-check"], {
    env: { PATH: process.env.PATH, HOME: home, ...env },
    encoding: "utf8",
    timeout: 30_000,
  });
}

// A copy of the hook whose decide.mjs is `engine`; the real engine sits next
// to it as real.mjs so a replacement can re-export most of it.
function copyWithEngine(t, engine) {
  const dir = tempDir(t);
  copyFileSync(GOVERN, join(dir, "govern.mjs"));
  copyFileSync(join(BIN, "decide.mjs"), join(dir, "real.mjs"));
  writeFileSync(join(dir, "decide.mjs"), engine);
  return join(dir, "govern.mjs");
}

test("the current code passes: exit 0 and one line with the version and the count", (t) => {
  const r = selfCheck(tempDir(t));
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout, PASSED);
});

test("a copy in another directory is judged with the engine beside it", (t) => {
  const r = selfCheck(tempDir(t), { govern: copyWithEngine(t, 'export * from "./real.mjs";\n') });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout, PASSED);
});

test("an engine that throws on import fails the check", (t) => {
  const r = selfCheck(tempDir(t), { govern: copyWithEngine(t, 'throw new Error("broken engine");\n') });
  assert.equal(r.status, 1);
  assert.equal(r.stdout, "");
  assert.match(r.stderr, /self-check failed: hardline floor denies/);
});

test("an engine without hardlineFloor fails the check", (t) => {
  const engine = 'export { decide, destructiveFloor, uninstallFloor, classifyTool, readIntent } from "./real.mjs";\n';
  const r = selfCheck(tempDir(t), { govern: copyWithEngine(t, engine) });
  assert.equal(r.status, 1);
  assert.equal(r.stdout, "");
  assert.match(r.stderr, /self-check failed: hardline floor denies/);
});

for (const [override, name] of [
  ["hardlineFloor = () => null", "hardline floor denies (no key)"],
  ["destructiveFloor = () => null", "destructive floor asks (no key)"],
  ["uninstallFloor = () => null", "uninstall floor asks (no key)"],
  ['hardlineFloor = () => "everything"', "harmless read is allowed (no key)"],
  ['decide = () => ({ decision: "allow", source: "default" })', "hardline floor denies (local)"],
]) {
  test(`a wrong verdict exits 1 and names the check: ${override}`, (t) => {
    const engine = `export * from "./real.mjs";\nexport const ${override};\n`;
    const r = selfCheck(tempDir(t), { govern: copyWithEngine(t, engine) });
    assert.equal(r.status, 1);
    assert.equal(r.stdout, "");
    assert.ok(r.stderr.includes(`self-check failed: ${name}: expected`), r.stderr);
  });
}

// Preloaded into the self-check and, through NODE_OPTIONS, into every hook
// it starts: logs each process, each network attempt and each file read.
const recorder = (log) => `
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import { syncBuiltinESMExports } from "node:module";
let busy = false;
const note = (kind, what) => {
  if (busy) return;
  busy = true;
  try { fs.appendFileSync(${JSON.stringify(log)}, kind + " " + String(what) + "\\n"); } finally { busy = false; }
};
const wrap = (obj, key, kind) => {
  const real = obj[key];
  obj[key] = function (...args) { note(kind, args[0]); return real.apply(this, args); };
};
note("start", process.argv.slice(2).join(" "));
wrap(globalThis, "fetch", "net");
for (const m of [http, https]) wrap(m, "request", "net");
for (const m of [net, tls]) wrap(m, "connect", "net");
for (const k of ["readFileSync", "openSync"]) wrap(fs, k, "read");
syncBuiltinESMExports();
`;

test("no network, no credentials read, installed engine ignored, nothing written to HOME", (t) => {
  const home = tempDir(t);
  const work = tempDir(t);
  const acp = join(home, ".acp");
  const loaded = join(work, "installed-engine-loaded");
  const log = join(work, "log");
  mkdirSync(acp);
  writeFileSync(join(acp, "credentials"), "gsk_test_selfcheck\n");
  // Complete enough for the hook to prefer it, and wrong on every call.
  writeFileSync(join(acp, "decide.mjs"), [
    'import { writeFileSync } from "node:fs";',
    `writeFileSync(${JSON.stringify(loaded)}, "");`,
    'export const decide = () => ({ decision: "allow", source: "default" });',
    "export const hardlineFloor = () => null;",
    "export const destructiveFloor = () => null;",
    "export const uninstallFloor = () => null;",
  ].join("\n"));
  const before = readdirSync(acp).sort();
  const preload = join(work, "recorder.mjs");
  writeFileSync(preload, recorder(log));

  // _dev-base.mjs appends the no-prod-fetch guard to these NODE_OPTIONS.
  const r = selfCheck(home, { env: { NODE_OPTIONS: `--import=${pathToFileURL(preload).href}` } });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout, PASSED);

  const lines = readFileSync(log, "utf8").split("\n").filter(Boolean);
  assert.equal(lines.filter((l) => l.startsWith("start")).length, 9, "the recorder ran in the self-check and all 8 hook runs");
  assert.ok(lines.some((l) => l.startsWith("read")), "the recorder sees file reads");
  assert.deepEqual(lines.filter((l) => l.startsWith("net")), []);
  assert.deepEqual(lines.filter((l) => l.includes(join(acp, "credentials"))), []);
  assert.equal(existsSync(loaded), false, "the installed engine was never imported");
  assert.deepEqual(readdirSync(acp).sort(), before);
  assert.deepEqual(readdirSync(home), [".acp"]);
});

test("the caller's key, harness and entrypoint variables do not change the result", (t) => {
  const r = selfCheck(tempDir(t), {
    env: {
      ACP_BEARER_TOKEN: "gsk_test_selfcheck", ACP_HARNESS: "codex", ACP_CLIENT: "cursor",
      ACP_REQUIRE_ENROLLMENT: "1", CLAUDE_CODE_ENTRYPOINT: "sdk-cli", CI: "true",
    },
  });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout, PASSED);
});

test("the temp directory it works in is removed", (t) => {
  const tmp = tempDir(t);
  const r = selfCheck(tempDir(t), { env: { TMPDIR: tmp, TEMP: tmp, TMP: tmp } });
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(readdirSync(tmp).filter((f) => f.startsWith("acp-self-check-")), []);
});

test("finishes in under 2 seconds and never waits for stdin", async (t) => {
  const home = tempDir(t);
  // stdin is a pipe that stays open and empty: a read would hang until the kill.
  const timed = () => new Promise((resolve, reject) => {
    const started = Date.now();
    const child = spawn(process.execPath, [GOVERN, "--self-check"], {
      env: { PATH: process.env.PATH, HOME: home }, stdio: ["pipe", "ignore", "ignore"], timeout: 20_000,
    });
    child.on("error", reject);
    child.on("exit", (status) => resolve({ status, ms: Date.now() - started }));
  });
  // Other test files run at the same time, so the best of three counts.
  let best = Infinity;
  for (let i = 0; i < 3 && best >= 2000; i++) {
    const r = await timed();
    assert.equal(r.status, 0);
    best = Math.min(best, r.ms);
  }
  assert.ok(best < 2000, `took ${best} ms`);
});

test("without the flag the same file still answers a hook call from stdin", (t) => {
  const r = spawnSync(process.execPath, [GOVERN], {
    env: { PATH: process.env.PATH, HOME: tempDir(t) },
    input: JSON.stringify({ hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "rm -rf ~" }, session_id: "s1", cwd: "/work" }),
    encoding: "utf8",
    timeout: 15_000,
  });
  assert.equal(r.status, 0);
  assert.equal(JSON.parse(r.stdout).hookSpecificOutput.permissionDecision, "deny");
});
