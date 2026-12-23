// bin/acp-updater.mjs: updates ~/.acp/govern.mjs and ~/.acp/decide.mjs from a
// signed release list, and leaves them untouched whenever a check fails.
// Every case runs against a local release server (test/fixtures/updater/harness.mjs)
// with a key made for the run, in a private temp HOME. The key reaches the
// updater only as a parameter.
//
// Run with: node --test test/updater.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import fs, { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { spawnSync } from "node:child_process";
import { createPublicKey, verify } from "node:crypto";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import "./_dev-base.mjs";
// In this process too: a request that is not loopback fails instead of leaving the machine.
import "./_no-prod-fetch.mjs";
import { TRUSTED_KEYS, rolloutBucket, runUpdater, updaterPaths } from "../bin/acp-updater.mjs";
import {
  closedPort, fakeEngine, fakeHook, makeKey, publish, putManifest, startRefusingProxy, startReleaseServer, viaServer,
} from "./fixtures/updater/harness.mjs";

const BIN = join(dirname(fileURLToPath(import.meta.url)), "..", "bin");
const UPDATER = join(BIN, "acp-updater.mjs");
const KEY = makeKey();
const MINUTE = 60_000;

// A HOME with `version` installed, a release server, and run() with the test
// key, the server and a machine-wide file path inside the temp HOME.
async function setup(t, { version = "1.0.0", state = null, config = null } = {}) {
  const home = mkdtempSync(join(tmpdir(), "acp-updater-test-"));
  const acp = join(home, ".acp");
  mkdirSync(acp);
  if (version) {
    writeFileSync(join(acp, "govern.mjs"), fakeHook(version));
    writeFileSync(join(acp, "decide.mjs"), fakeEngine(version));
  }
  if (state) writeFileSync(join(acp, "update-state.json"), JSON.stringify(state));
  if (config) writeFileSync(join(acp, "update.json"), JSON.stringify(config));
  const server = await startReleaseServer();
  t.after(() => { server.close(); rmSync(home, { recursive: true, force: true }); });
  const printed = [];
  const base = {
    home, trustedKeys: [KEY.publicKey], fetch: viaServer(server),
    machineConfig: join(home, "machine-update.json"), out: (text) => printed.push(text),
  };
  return {
    home, acp, server, printed, machineConfig: base.machineConfig,
    run: (argv = ["--auto-run"], extra = {}) => runUpdater(argv, { ...base, ...extra }),
    log: () => (existsSync(join(acp, "update.log")) ? readFileSync(join(acp, "update.log"), "utf8").split("\n").filter(Boolean) : []),
    state: () => JSON.parse(readFileSync(join(acp, "update-state.json"), "utf8")),
    fileGets: () => server.requests.filter((r) => r.url.startsWith("/releases/files/")),
  };
}

// The installed pair is exactly `version`, and no temp file or download
// directory is left behind.
function assertOn(ctx, version) {
  assert.equal(readFileSync(join(ctx.acp, "govern.mjs"), "utf8"), fakeHook(version));
  assert.equal(readFileSync(join(ctx.acp, "decide.mjs"), "utf8"), fakeEngine(version));
  assert.deepEqual(readdirSync(ctx.acp).filter((f) => f.endsWith(".tmp")), []);
  const versions = join(ctx.acp, "versions");
  if (existsSync(versions) && statSync(versions).isDirectory()) {
    assert.deepEqual(readdirSync(versions).filter((f) => f !== "previous"), []);
  }
}

const noNetwork = () => { throw new Error("the network was used"); };

test("paths in macOS, Linux and Windows form", () => {
  const mac = updaterPaths("/Users/sam", "darwin", {});
  assert.equal(mac.hook, "/Users/sam/.acp/govern.mjs");
  assert.equal(mac.engine, "/Users/sam/.acp/decide.mjs");
  assert.equal(mac.previous, "/Users/sam/.acp/versions/previous");
  assert.equal(mac.config, "/Users/sam/.acp/update.json");
  assert.equal(mac.state, "/Users/sam/.acp/update-state.json");
  assert.equal(mac.log, "/Users/sam/.acp/update.log");
  assert.equal(mac.machineConfig, "/etc/acp/update.json");

  const linux = updaterPaths("/home/sam", "linux", { ProgramData: "C:\\ProgramData" });
  assert.equal(linux.hook, "/home/sam/.acp/govern.mjs");
  assert.equal(linux.lock, "/home/sam/.acp/update.lock");
  assert.equal(linux.machineConfig, "/etc/acp/update.json");

  const win = updaterPaths("C:\\Users\\sam", "win32", { ProgramData: "D:\\Shared" });
  assert.equal(win.hook, "C:\\Users\\sam\\.acp\\govern.mjs");
  assert.equal(win.engine, "C:\\Users\\sam\\.acp\\decide.mjs");
  assert.equal(win.previous, "C:\\Users\\sam\\.acp\\versions\\previous");
  assert.equal(win.config, "C:\\Users\\sam\\.acp\\update.json");
  assert.equal(win.machineConfig, "D:\\Shared\\acp\\update.json");
  assert.equal(updaterPaths("C:\\Users\\sam", "win32", {}).machineConfig, "C:\\ProgramData\\acp\\update.json");
  assert.equal(updaterPaths("C:\\Users\\sam", "win32", { ProgramData: "relative" }).machineConfig, "C:\\ProgramData\\acp\\update.json");
});

test("TRUSTED_KEYS ships empty; with no key nothing is fetched or changed and --status says updates are not set up", async (t) => {
  assert.deepEqual([...TRUSTED_KEYS], []);
  assert.ok(Object.isFrozen(TRUSTED_KEYS));
  const ctx = await setup(t);
  publish(ctx.server, KEY);
  const r = await ctx.run(["--auto-run"], { trustedKeys: undefined });
  assert.equal(r.code, 0);
  assert.equal(r.result, "not_set_up");
  assert.deepEqual(ctx.server.requests, []);
  assertOn(ctx, "1.0.0");
  assert.match(ctx.log()[0], /from=1\.0\.0 to=- result=not_set_up$/);
  await ctx.run(["--status"], { trustedKeys: undefined });
  assert.match(ctx.printed.join("\n"), /^Updates are not set up/);
});

test("the command line takes no address or key from the environment", async (t) => {
  const ctx = await setup(t);
  publish(ctx.server, KEY);
  const address = `http://127.0.0.1:${ctx.server.port}/releases/manifest.json`;
  const env = {
    PATH: process.env.PATH, HOME: ctx.home, USERPROFILE: ctx.home,
    ACP_UPDATE_URL: address, ACP_UPDATER_URL: address, ACP_MANIFEST_URL: address, ACP_RELEASES_BASE: address,
    ACP_TRUSTED_KEYS: KEY.publicKey, ACP_UPDATE_KEY: KEY.publicKey, TRUSTED_KEYS: KEY.publicKey,
  };
  const r = spawnSync(process.execPath, [UPDATER, "--auto-run"], { env, encoding: "utf8", timeout: 20_000 });
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(ctx.server.requests, []);
  assertOn(ctx, "1.0.0");
  assert.match(ctx.log()[0], /result=not_set_up$/);
  const s = spawnSync(process.execPath, [UPDATER, "--status"], { env, encoding: "utf8", timeout: 20_000 });
  assert.equal(s.status, 0, s.stderr);
  assert.match(s.stdout, /^Updates are not set up/);
  assert.match(s.stdout, /installed: 1\.0\.0/);
});

test("the source reads no key file, sends only GET, and reads no environment variable by name", () => {
  const src = readFileSync(UPDATER, "utf8");
  assert.ok(src.includes('const MANIFEST_URL = "https://agenticcontrolplane.com/releases/manifest.json";'));
  assert.ok(!src.includes("credentials"));
  assert.ok(!/authorization|bearer/i.test(src));
  assert.deepEqual(src.match(/method:\s*"[A-Za-z]+"/g), ['method: "GET"']);
  assert.equal(src.match(/process\.env\.\w+/g), null);
  assert.ok(!/settings\.json|hooks\.json|\.claude|\.codex|\.cursor/.test(src), "no harness configuration file is named");
});

test("good update: both files switch, the replaced pair is kept, one log line, only GETs for the list and its files", async (t) => {
  const ctx = await setup(t);
  publish(ctx.server, KEY, { serial: 7 });
  const r = await ctx.run();
  assert.deepEqual({ code: r.code, from: r.from, to: r.to, result: r.result }, { code: 0, from: "1.0.0", to: "1.1.0", result: "updated" });
  assertOn(ctx, "1.1.0");
  const previous = join(ctx.acp, "versions", "previous");
  assert.equal(readFileSync(join(previous, "govern.mjs"), "utf8"), fakeHook("1.0.0"));
  assert.equal(readFileSync(join(previous, "decide.mjs"), "utf8"), fakeEngine("1.0.0"));
  assert.equal(JSON.parse(readFileSync(join(previous, "meta.json"), "utf8")).version, "1.0.0");
  assert.deepEqual(ctx.server.requests, [
    { method: "GET", url: "/releases/manifest.json" },
    { method: "GET", url: "/releases/manifest.json.sig" },
    { method: "GET", url: "/releases/files/1.1.0/decide.mjs" },
    { method: "GET", url: "/releases/files/1.1.0/govern.mjs" },
  ]);
  assert.equal(ctx.log().length, 1);
  assert.match(ctx.log()[0], /^\d{4}-\d\d-\d\dT[\d:.]+Z from=1\.0\.0 to=1\.1\.0 result=updated$/);
  assert.equal(ctx.state().serial, 7);
  assert.match(ctx.state().id, /^[0-9a-f]{32}$/);
  assert.equal(existsSync(join(ctx.acp, "update.lock")), false, "the lock is released");

  // The next run finds nothing to do and keeps the same machine id.
  const id = ctx.state().id;
  const again = await ctx.run();
  assert.equal(again.result, "up_to_date");
  assert.equal(ctx.state().id, id);
  assert.equal(ctx.fileGets().length, 2, "no file is downloaded again");
});

test("the real hook and engine pass both self-checks and are installed byte for byte", async (t) => {
  const ctx = await setup(t, { version: "0.0.1" });
  const hook = readFileSync(join(BIN, "govern.mjs"));
  const engine = readFileSync(join(BIN, "decide.mjs"));
  const version = JSON.parse(readFileSync(join(BIN, "..", "plugin.json"), "utf8")).version;
  publish(ctx.server, KEY, { version, pair: { hook, engine } });
  // Other test files run at the same time, so the limit is raised here.
  const r = await ctx.run(["--auto-run"], { selfCheckMs: 60_000 });
  assert.equal(r.result, "updated", r.detail ?? "");
  assert.equal(r.to, version);
  assert.deepEqual(readFileSync(join(ctx.acp, "govern.mjs")), hook);
  assert.deepEqual(readFileSync(join(ctx.acp, "decide.mjs")), engine);
});

test("the download directory is new and 0700; the engine is renamed in first, the hook second, each from a temp file beside it", async (t) => {
  const ctx = await setup(t);
  publish(ctx.server, KEY);
  const real = { mkdirSync: fs.mkdirSync, renameSync: fs.renameSync };
  const made = [];
  const renamed = [];
  fs.mkdirSync = (...args) => {
    const out = real.mkdirSync(...args);
    made.push({ path: String(args[0]), options: args[1], mode: statSync(args[0]).mode & 0o777 });
    return out;
  };
  fs.renameSync = (...args) => { renamed.push(args.map(String)); return real.renameSync(...args); };
  syncBuiltinESMExports();
  t.after(() => { Object.assign(fs, real); syncBuiltinESMExports(); });

  assert.equal((await ctx.run()).result, "updated");
  const versions = join(ctx.acp, "versions");
  const fresh = made.filter((m) => dirname(m.path) === versions && basename(m.path).startsWith("new-1.1.0-"));
  assert.equal(fresh.length, 1);
  assert.equal(fresh[0].options.mode, 0o700);
  assert.ok(!fresh[0].options.recursive, "an existing directory is never reused");
  if (process.platform !== "win32") assert.equal(fresh[0].mode, 0o700);

  const switched = renamed.filter(([, to]) => dirname(to) === ctx.acp && ["decide.mjs", "govern.mjs"].includes(basename(to)));
  assert.deepEqual(switched.map(([, to]) => basename(to)), ["decide.mjs", "govern.mjs"]);
  for (const [from, to] of switched) {
    assert.equal(dirname(from), ctx.acp);
    assert.ok(basename(from).startsWith(`${basename(to)}.`) && from.endsWith(".tmp"), from);
  }
});

test("bad signature: nothing further is fetched, nothing changes, the serial is not recorded", async (t) => {
  const ctx = await setup(t);
  const manifest = publish(ctx.server, KEY, { serial: 9 });
  putManifest(ctx.server, makeKey(), manifest);
  const r = await ctx.run();
  assert.equal(r.code, 0);
  assert.equal(r.result, "bad_signature");
  assert.deepEqual(ctx.server.requests.map((q) => q.url), ["/releases/manifest.json", "/releases/manifest.json.sig"]);
  assertOn(ctx, "1.0.0");
  assert.equal(existsSync(join(ctx.acp, "update-state.json")), false);
  assert.match(ctx.log()[0], /from=1\.0\.0 to=- result=bad_signature$/);

  ctx.server.set("/releases/manifest.json.sig", "not a signature");
  assert.equal((await ctx.run()).result, "bad_signature");
  assertOn(ctx, "1.0.0");
});

test("the signature covers the exact bytes: the same list re-serialised is refused", async (t) => {
  const ctx = await setup(t);
  const manifest = publish(ctx.server, KEY);
  ctx.server.set("/releases/manifest.json", JSON.stringify(manifest, null, 2));
  assert.equal((await ctx.run()).result, "bad_signature");
  assert.deepEqual(ctx.fileGets(), []);
  assertOn(ctx, "1.0.0");
});

// The Ed25519 keys of small order, by their y coordinate. 2^255 - 19 is p.
const P = 2n ** 255n - 19n;
const mod = (n) => ((n % P) + P) % P;
function power(base, exponent) {
  let out = 1n;
  for (let b = mod(base), e = exponent; e > 0n; e >>= 1n, b = mod(b * b)) if (e & 1n) out = mod(out * b);
  return out;
}
const Y8 = BigInt(`0x${Buffer.from("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", "hex").reverse().toString("hex")}`);
const LOW_ORDER_Y = [0n, 1n, Y8, P - Y8, P - 1n, P, P + 1n];
function encode(y, sign = 0) {
  const raw = Buffer.from(y.toString(16).padStart(64, "0"), "hex").reverse();
  raw[31] |= sign << 7;
  return raw;
}
const LOW_ORDER_KEYS = LOW_ORDER_Y.flatMap((y) => [encode(y), encode(y, 1)]);
const spki = (raw) => Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), raw]);
// R is the identity and S is zero: made without any private key.
const FORGED = Buffer.concat([Buffer.from([1]), Buffer.alloc(63)]);

test("a trusted key of small order is no key: updates are not set up", async (t) => {
  // The one constant above is checked: doubling its point gives y = 0, a
  // point of order 4, so the point has order 8.
  const d = mod(-121665n * power(121666n, P - 2n));
  const y2 = mod(Y8 * Y8);
  assert.equal(mod((y2 - 1n) * power(mod(d * y2 + 1n), P - 2n)), mod(-y2));

  const ctx = await setup(t);
  publish(ctx.server, KEY);
  assert.equal(LOW_ORDER_KEYS[0].toString("hex"), "00".repeat(32), "the all-zero key is in the list");
  assert.equal(LOW_ORDER_KEYS[2].toString("hex"), `01${"00".repeat(31)}`, "the identity is in the list");
  for (const raw of LOW_ORDER_KEYS) {
    for (const form of [raw, spki(raw)]) {
      const r = await ctx.run(["--auto-run"], { trustedKeys: [form.toString("base64")] });
      assert.deepEqual({ code: r.code, result: r.result }, { code: 0, result: "not_set_up" }, raw.toString("hex"));
    }
  }
  await ctx.run(["--status"], { trustedKeys: [LOW_ORDER_KEYS[0].toString("base64")] });
  assert.match(ctx.printed.at(-1), /^Updates are not set up/);
  assert.deepEqual(ctx.server.requests, []);
  assertOn(ctx, "1.0.0");

  // A real key is taken in both forms.
  const raw = Buffer.from(KEY.publicKey, "base64").subarray(-32).toString("base64");
  assert.equal((await ctx.run(["--auto-run"], { trustedKeys: [raw] })).result, "updated");
});

test("a signature forged for a key of small order is never accepted, over many lists", async (t) => {
  const ctx = await setup(t);
  // Beside a real key, so that the run reaches the signature check.
  const trustedKeys = [...LOW_ORDER_KEYS.map((raw) => raw.toString("base64")), KEY.publicKey];
  const zero = createPublicKey({ key: spki(LOW_ORDER_KEYS[0]), format: "der", type: "spki" });
  let wouldPass = 0;
  for (let serial = 1; serial <= 64; serial++) {
    const manifest = publish(ctx.server, KEY, { serial });
    if (verify(null, Buffer.from(JSON.stringify(manifest)), zero, FORGED)) wouldPass++;
    ctx.server.set("/releases/manifest.json.sig", FORGED.toString("base64"));
    assert.equal((await ctx.run(["--auto-run"], { trustedKeys })).result, "bad_signature", `serial ${serial}`);
  }
  t.diagnostic(`node:crypto alone accepts the forgery for the all-zero key on ${wouldPass} of 64 lists`);
  assert.deepEqual(ctx.fileGets(), []);
  assertOn(ctx, "1.0.0");
});

test("expires: a list at or past its time is refused with list_expired, and records nothing", async (t) => {
  const ctx = await setup(t);
  const at = Date.parse("2027-03-31T00:00:00Z");
  publish(ctx.server, KEY, { serial: 9, expires: "2027-03-31T00:00:00Z" });
  // A clock that runs ahead looks the same: refused, with both times in the log.
  for (const now of [at, at + 1, at + 400 * 24 * 60 * MINUTE]) {
    const r = await ctx.run(["--auto-run"], { now: () => now });
    assert.deepEqual({ code: r.code, result: r.result }, { code: 0, result: "list_expired" });
    assert.ok(r.detail.includes("2027-03-31T00:00:00Z") && r.detail.includes(new Date(now).toISOString()), r.detail);
  }
  assert.match(ctx.log().at(-1), /from=1\.0\.0 to=- result=list_expired detail=/);
  assert.deepEqual(ctx.fileGets(), []);
  assert.equal(existsSync(join(ctx.acp, "update-state.json")), false);
  assertOn(ctx, "1.0.0");
  assert.equal((await ctx.run(["--auto-run"], { now: () => at - 1 })).result, "updated");
});

test("expires: a list with no valid time is refused with no_valid_expiry", async (t) => {
  const ctx = await setup(t);
  const bad = [null, 1806451200000, "", "soon", "2099-01-01", "2099-01-01T00:00:00", "2099-01-01T00:00:00+02:00", "2099-02-30T00:00:00Z", "2099-13-01T00:00:00Z", ["2099-01-01T00:00:00Z"]];
  for (const expires of bad) {
    publish(ctx.server, KEY, { expires });
    assert.equal((await ctx.run()).result, "no_valid_expiry", JSON.stringify(expires));
  }
  const manifest = publish(ctx.server, KEY);
  delete manifest.expires;
  putManifest(ctx.server, KEY, manifest);
  assert.equal((await ctx.run()).result, "no_valid_expiry");
  assert.match(ctx.log().at(-1), /result=no_valid_expiry detail=/);
  assert.deepEqual(ctx.fileGets(), []);
  assert.equal(existsSync(join(ctx.acp, "update-state.json")), false);
  assertOn(ctx, "1.0.0");
});

// Makes the temp file of `name` in ~/.acp fail half-written, as on a full disk.
function fullDiskFor(t, acp, name) {
  const real = { openSync: fs.openSync, writeFileSync: fs.writeFileSync, renameSync: fs.renameSync };
  const failing = new Set();
  const renamed = [];
  const restore = () => { Object.assign(fs, real); syncBuiltinESMExports(); };
  fs.openSync = (path, ...rest) => {
    const fd = real.openSync(path, ...rest);
    if (dirname(String(path)) === acp && basename(String(path)).startsWith(`${name}.`) && String(path).endsWith(".tmp")) failing.add(fd);
    else failing.delete(fd);
    return fd;
  };
  fs.writeFileSync = (target, bytes, ...rest) => {
    if (!failing.has(target)) return real.writeFileSync(target, bytes, ...rest);
    real.writeFileSync(target, bytes.subarray(0, 10));
    throw Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" });
  };
  fs.renameSync = (from, to) => { renamed.push(basename(String(to))); return real.renameSync(from, to); };
  syncBuiltinESMExports();
  t.after(restore);
  return { renamed, restore };
}

for (const name of ["decide.mjs", "govern.mjs"]) {
  test(`a disk that is full when ${name} is written leaves the installed pair and the kept pair as they were`, async (t) => {
    const ctx = await setup(t);
    publish(ctx.server, KEY);
    assert.equal((await ctx.run()).result, "updated");
    publish(ctx.server, KEY, { serial: 2, version: "1.2.0" });

    const disk = fullDiskFor(t, ctx.acp, name);
    const r = await ctx.run();
    assert.deepEqual({ code: r.code, result: r.result }, { code: 0, result: "switch_failed" });
    assert.match(r.detail, /ENOSPC/);
    const back = await ctx.run(["--rollback"], { fetch: noNetwork });
    assert.deepEqual({ code: back.code, result: back.result }, { code: 1, result: "switch_failed" });
    assert.match(ctx.printed.at(-1), /Nothing changed\.$/);
    disk.restore();
    assert.deepEqual(disk.renamed.filter((f) => f === "decide.mjs" || f === "govern.mjs"), [], "neither file was switched");
    assertOn(ctx, "1.1.0");
    assert.equal(JSON.parse(readFileSync(join(ctx.acp, "versions", "previous", "meta.json"), "utf8")).version, "1.0.0");

    assert.equal((await ctx.run()).result, "updated");
    assertOn(ctx, "1.2.0");
  });
}

// The clock is first read when the lock is taken: the pair changes just before.
function switchedBeforeLock(ctx, version) {
  let done = false;
  return () => {
    if (!done) {
      done = true;
      writeFileSync(join(ctx.acp, "govern.mjs"), fakeHook(version));
      writeFileSync(join(ctx.acp, "decide.mjs"), fakeEngine(version));
    }
    return Date.now();
  };
}

test("the installed version is read under the lock: a pair switched just before it is kept and logged under its own version", async (t) => {
  const ctx = await setup(t);
  publish(ctx.server, KEY, { version: "1.2.0" });
  const r = await ctx.run(["--auto-run"], { now: switchedBeforeLock(ctx, "1.1.0") });
  assert.deepEqual({ from: r.from, to: r.to, result: r.result }, { from: "1.1.0", to: "1.2.0", result: "updated" });
  const previous = join(ctx.acp, "versions", "previous");
  assert.equal(JSON.parse(readFileSync(join(previous, "meta.json"), "utf8")).version, "1.1.0");
  assert.equal(readFileSync(join(previous, "govern.mjs"), "utf8"), fakeHook("1.1.0"));
  assert.equal(readFileSync(join(previous, "decide.mjs"), "utf8"), fakeEngine("1.1.0"));

  // --rollback too: the version it leaves is the one installed under the lock.
  const back = await ctx.run(["--rollback"], { fetch: noNetwork, now: switchedBeforeLock(ctx, "1.3.0") });
  assert.deepEqual({ from: back.from, to: back.to, result: back.result }, { from: "1.3.0", to: "1.1.0", result: "restored" });
  assert.equal(ctx.state().skip, "1.3.0");
});

test("a hook replaced by something else while the run downloads is not switched over or kept under the wrong version", async (t) => {
  const ctx = await setup(t);
  publish(ctx.server, KEY);
  const replaceThenFetch = (url, init) => {
    if (String(url).endsWith("/govern.mjs")) {
      writeFileSync(join(ctx.acp, "govern.mjs"), fakeHook("1.0.5"));
      writeFileSync(join(ctx.acp, "decide.mjs"), fakeEngine("1.0.5"));
    }
    return viaServer(ctx.server)(url, init);
  };
  const r = await ctx.run(["--auto-run"], { fetch: replaceThenFetch });
  assert.deepEqual({ code: r.code, result: r.result }, { code: 0, result: "installed_changed" });
  assertOn(ctx, "1.0.5");
  assert.equal(existsSync(join(ctx.acp, "versions", "previous")), false);
});

test("leftover temp files of the pair are removed: exact names only, regular files only, older than an hour only", async (t) => {
  const ctx = await setup(t);
  publish(ctx.server, KEY, { version: "1.0.0" });
  const old = new Date(Date.now() - 61 * MINUTE);
  const put = (name, when = old) => {
    writeFileSync(join(ctx.acp, name), "x");
    fs.utimesSync(join(ctx.acp, name), when, when);
  };
  const swept = ["govern.mjs.123.0123456789ab.tmp", "decide.mjs.9.abcdefabcdef.tmp"];
  const kept = [
    "govern.mjs.126.0123456789AB.tmp","govern.mjs.123.0123456789a.tmp", "govern.mjs.123.0123456789abc.tmp",
    "govern.mjs.x.0123456789ab.tmp", "govern.mjs.0123456789ab.tmp", "govern.mjs.123.0123456789ab.tmp.bak",
    "my-govern.mjs.123.0123456789ab.tmp", "governXmjs.123.0123456789ab.tmp", "network.json.123.0123456789ab.tmp",
  ];
  for (const name of [...swept, ...kept]) put(name);
  put("decide.mjs.10.abcdefabcdef.tmp", new Date(Date.now() - 59 * MINUTE));
  kept.push("decide.mjs.10.abcdefabcdef.tmp");
  mkdirSync(join(ctx.acp, "govern.mjs.124.0123456789ab.tmp"));
  fs.utimesSync(join(ctx.acp, "govern.mjs.124.0123456789ab.tmp"), old, old);
  kept.push("govern.mjs.124.0123456789ab.tmp");
  try {
    fs.symlinkSync("network.json.123.0123456789ab.tmp", join(ctx.acp, "govern.mjs.125.0123456789ab.tmp"));
    fs.lutimesSync(join(ctx.acp, "govern.mjs.125.0123456789ab.tmp"), old, old);
    kept.push("govern.mjs.125.0123456789ab.tmp");
  } catch { /* links need a privilege on this machine */ }

  assert.equal((await ctx.run()).result, "up_to_date");
  assert.deepEqual(readdirSync(ctx.acp).filter((f) => f.includes(".tmp")).sort(), kept.sort());
  assert.equal(readFileSync(join(ctx.acp, "govern.mjs"), "utf8"), fakeHook("1.0.0"));
});

test("bad checksum: the run stops with nothing switched", async (t) => {
  const ctx = await setup(t);
  publish(ctx.server, KEY);
  ctx.server.set("/releases/files/1.1.0/govern.mjs", `${fakeHook("1.1.0")}// changed after signing\n`);
  const r = await ctx.run();
  assert.equal(r.code, 0);
  assert.equal(r.result, "bad_checksum");
  assert.equal(r.detail, "govern.mjs");
  assertOn(ctx, "1.0.0");
  assert.equal(existsSync(join(ctx.acp, "versions", "previous")), false);
  assert.match(ctx.log()[0], /from=1\.0\.0 to=1\.1\.0 result=bad_checksum/);
});

test("a signed list that names another file, a plain-http file, or a hook of another version is refused", async (t) => {
  const ctx = await setup(t);
  const extra = publish(ctx.server, KEY);
  extra.channels.stable.files.push({ id: "other", url: "https://agenticcontrolplane.com/releases/files/x", sha256: "0".repeat(64), dest: "../../.zshrc" });
  putManifest(ctx.server, KEY, extra);
  assert.equal((await ctx.run()).result, "bad_manifest");

  const plain = publish(ctx.server, KEY, { serial: 2 });
  plain.channels.stable.files[0].url = plain.channels.stable.files[0].url.replace("https:", "http:");
  putManifest(ctx.server, KEY, plain);
  assert.equal((await ctx.run()).result, "bad_manifest");
  assert.deepEqual(ctx.fileGets(), []);

  publish(ctx.server, KEY, { serial: 3, pair: { hook: fakeHook("9.9.9"), engine: fakeEngine("9.9.9") } });
  assert.equal((await ctx.run()).result, "version_mismatch");
  assertOn(ctx, "1.0.0");
});

test("lower serial: a list below the highest accepted serial is refused; the same serial is accepted", async (t) => {
  const ctx = await setup(t, { state: { id: "machine-0001", serial: 5 } });
  publish(ctx.server, KEY, { serial: 4 });
  const r = await ctx.run();
  assert.equal(r.code, 0);
  assert.equal(r.result, "stale_serial");
  assert.deepEqual(ctx.fileGets(), []);
  assertOn(ctx, "1.0.0");
  assert.equal(ctx.state().serial, 5);
  assert.match(ctx.log()[0], /result=stale_serial/);

  publish(ctx.server, KEY, { serial: 5 });
  assert.equal((await ctx.run()).result, "updated");
  assertOn(ctx, "1.1.0");
});

test("a listed version that is not newer than the installed one changes nothing", async (t) => {
  const ctx = await setup(t);
  publish(ctx.server, KEY, { version: "1.0.0" });
  assert.equal((await ctx.run()).result, "up_to_date");
  publish(ctx.server, KEY, { serial: 2, version: "0.9.0" });
  assert.equal((await ctx.run()).result, "up_to_date");
  assert.deepEqual(ctx.fileGets(), []);
  assertOn(ctx, "1.0.0");
});

for (const [mode, why] of [["fail", /exit 1/], ["silent", /without the passed line/]]) {
  test(`failed self-check (${mode}): selfcheck_failed is recorded and nothing is switched`, async (t) => {
    const ctx = await setup(t);
    publish(ctx.server, KEY, { mode });
    const r = await ctx.run();
    assert.equal(r.code, 0);
    assert.equal(r.result, "selfcheck_failed");
    assert.match(r.detail, why);
    assertOn(ctx, "1.0.0");
    assert.equal(existsSync(join(ctx.acp, "versions", "previous")), false);
    assert.match(ctx.log()[0], /from=1\.0\.0 to=1\.1\.0 result=selfcheck_failed/);
  });
}

test("a self-check that does not finish in time is stopped: selfcheck_failed, nothing switched", async (t) => {
  const ctx = await setup(t);
  publish(ctx.server, KEY, { mode: "hang" });
  const r = await ctx.run(["--auto-run"], { selfCheckMs: 1500 });
  assert.equal(r.result, "selfcheck_failed");
  assert.match(r.detail, /no result in 1500 ms/);
  assertOn(ctx, "1.0.0");
});

test("failed check after the switch: the previous pair is put back, rolled_back is recorded, and the version is not tried again", async (t) => {
  const ctx = await setup(t);
  publish(ctx.server, KEY, { mode: "fail-installed" });
  const r = await ctx.run();
  assert.equal(r.code, 0);
  assert.equal(r.result, "rolled_back");
  assertOn(ctx, "1.0.0");
  assert.match(ctx.log()[0], /from=1\.0\.0 to=1\.1\.0 result=rolled_back/);
  // Nothing was kept before this run, so nothing is kept after it.
  assert.equal(existsSync(join(ctx.acp, "versions", "previous")), false);
  assert.equal((await ctx.run(["--rollback"], { fetch: noNetwork })).result, "no_previous");

  const gets = ctx.fileGets().length;
  assert.equal((await ctx.run()).result, "held");
  assert.equal(ctx.fileGets().length, gets);
  assertOn(ctx, "1.0.0");

  publish(ctx.server, KEY, { serial: 2, version: "1.2.0" });
  assert.equal((await ctx.run()).result, "updated");
  assertOn(ctx, "1.2.0");
});

test("failed check after the switch: the pair kept before that attempt is still the kept pair", async (t) => {
  const ctx = await setup(t);
  publish(ctx.server, KEY);
  assert.equal((await ctx.run()).result, "updated");
  publish(ctx.server, KEY, { serial: 2, version: "1.2.0", mode: "fail-installed" });
  assert.equal((await ctx.run()).result, "rolled_back");
  assertOn(ctx, "1.1.0");
  const previous = join(ctx.acp, "versions", "previous");
  assert.equal(JSON.parse(readFileSync(join(previous, "meta.json"), "utf8")).version, "1.0.0");
  assert.equal(readFileSync(join(previous, "govern.mjs"), "utf8"), fakeHook("1.0.0"));
  assert.equal(readFileSync(join(previous, "decide.mjs"), "utf8"), fakeEngine("1.0.0"));

  const r = await ctx.run(["--rollback"], { fetch: noNetwork });
  assert.deepEqual({ code: r.code, from: r.from, to: r.to, result: r.result }, { code: 0, from: "1.1.0", to: "1.0.0", result: "restored" });
  assertOn(ctx, "1.0.0");
});

test("a ~/.acp that is read-only ends quietly: exit 0, no change, one log line", async (t) => {
  // Not where a mode cannot make a directory read-only: Windows, or running as root.
  if (process.platform === "win32" || process.getuid?.() === 0) return;
  const ctx = await setup(t);
  publish(ctx.server, KEY);
  writeFileSync(join(ctx.acp, "update.log"), "");
  fs.chmodSync(ctx.acp, 0o500);
  try {
    const r = await ctx.run();
    assert.deepEqual({ code: r.code, result: r.result }, { code: 0, result: "unwritable" });
    assert.deepEqual(ctx.server.requests, []);
    assertOn(ctx, "1.0.0");
    assert.deepEqual(readdirSync(ctx.acp).sort(), ["decide.mjs", "govern.mjs", "update.log"]);
    assert.equal(ctx.log().length, 1);
    assert.match(ctx.log()[0], /from=1\.0\.0 to=- result=unwritable$/);

    const back = await ctx.run(["--rollback"], { fetch: noNetwork });
    assert.deepEqual({ code: back.code, result: back.result }, { code: 1, result: "unwritable" });
    assertOn(ctx, "1.0.0");
  } finally {
    fs.chmodSync(ctx.acp, 0o700);
  }
});

test("a check after the switch that runs out of time puts the previous pair back, and the version is tried again on later runs before it is left alone", async (t) => {
  const ctx = await setup(t);
  publish(ctx.server, KEY, { mode: "hang-installed" });
  for (const attempt of [1, 2, 3]) {
    const r = await ctx.run(["--auto-run"], { selfCheckMs: 2500 });
    assert.equal(r.result, "rolled_back", `attempt ${attempt}`);
    assert.match(r.detail, /no result in 2500 ms/);
    assertOn(ctx, "1.0.0");
    assert.equal(ctx.fileGets().length, 2 * attempt, "the version is downloaded again");
    assert.equal(ctx.state().skip, attempt === 3 ? "1.1.0" : undefined);
  }
  assert.equal((await ctx.run(["--auto-run"], { selfCheckMs: 2500 })).result, "held");
  assert.equal(ctx.fileGets().length, 6);
  assertOn(ctx, "1.0.0");
});

test("paused: no machine switches", async (t) => {
  const ctx = await setup(t);
  publish(ctx.server, KEY, { paused: true });
  const r = await ctx.run();
  assert.equal(r.code, 0);
  assert.equal(r.result, "paused");
  assert.deepEqual(ctx.fileGets(), []);
  assertOn(ctx, "1.0.0");
  assert.match(ctx.log()[0], /from=1\.0\.0 to=1\.1\.0 result=paused$/);
});

test("revoked: a machine on a revoked version goes back to its kept previous version", async (t) => {
  const ctx = await setup(t);
  publish(ctx.server, KEY);
  assert.equal((await ctx.run()).result, "updated");
  const gets = ctx.fileGets().length;

  // Paused: no machine switches, not even back to its kept pair.
  publish(ctx.server, KEY, { serial: 2, revoked: ["1.1.0"], version: "1.2.0", paused: true });
  assert.equal((await ctx.run()).result, "paused");
  assertOn(ctx, "1.1.0");

  publish(ctx.server, KEY, { serial: 3, revoked: ["1.1.0"], version: "1.2.0" });
  const r = await ctx.run();
  assert.deepEqual({ from: r.from, to: r.to, result: r.result }, { from: "1.1.0", to: "1.0.0", result: "revoked_restored" });
  assert.equal(ctx.fileGets().length, gets);
  assertOn(ctx, "1.0.0");
  assert.match(ctx.log().at(-1), /from=1\.1\.0 to=1\.0\.0 result=revoked_restored$/);
});

test("a kept pair that fails its self-check once installed is not left installed: revoked goes on to the listed version, --rollback changes nothing", async (t) => {
  const ctx = await setup(t);
  writeFileSync(join(ctx.acp, "govern.mjs"), fakeHook("1.0.0", "fail-installed"));
  publish(ctx.server, KEY);
  assert.equal((await ctx.run()).result, "updated");
  assertOn(ctx, "1.1.0");

  const r = await ctx.run(["--rollback"], { fetch: noNetwork });
  assert.deepEqual({ code: r.code, result: r.result }, { code: 1, result: "switch_failed" });
  assert.match(r.detail, /self-check after the switch: exit 1/);
  assert.match(ctx.printed.at(-1), /Nothing changed\.$/);
  assertOn(ctx, "1.1.0");
  assert.equal(ctx.state().skip, undefined);

  // The listed version fails its own check too: the machine stays where it was.
  publish(ctx.server, KEY, { serial: 2, revoked: ["1.1.0"], version: "1.2.0", mode: "fail" });
  assert.equal((await ctx.run()).result, "selfcheck_failed");
  assertOn(ctx, "1.1.0");

  publish(ctx.server, KEY, { serial: 3, revoked: ["1.1.0"], version: "1.2.0" });
  const on = await ctx.run();
  assert.deepEqual({ to: on.to, result: on.result }, { to: "1.2.0", result: "updated" });
  assertOn(ctx, "1.2.0");
});

test("revoked after --rollback: a machine that went back onto a version the list then revokes moves to the listed version it had left", async (t) => {
  const ctx = await setup(t);
  publish(ctx.server, KEY);
  assert.equal((await ctx.run()).result, "updated");
  assert.equal((await ctx.run(["--rollback"], { fetch: noNetwork })).result, "restored");
  assert.equal((await ctx.run()).result, "held");
  assertOn(ctx, "1.0.0");

  publish(ctx.server, KEY, { serial: 2, revoked: ["1.0.0"] });
  const r = await ctx.run();
  assert.deepEqual({ from: r.from, to: r.to, result: r.result }, { from: "1.0.0", to: "1.1.0", result: "updated" });
  assertOn(ctx, "1.1.0");
  assert.equal(ctx.state().skip, undefined);
});

test("revoked with no kept version: the machine moves to the listed version whatever the percentage, if it passes the checks", async (t) => {
  const ctx = await setup(t, { version: "1.1.0" });
  publish(ctx.server, KEY, { revoked: ["1.1.0"], version: "1.2.0", percent: 0, mode: "fail" });
  assert.equal((await ctx.run()).result, "selfcheck_failed");
  assertOn(ctx, "1.1.0");

  publish(ctx.server, KEY, { serial: 2, revoked: ["1.1.0"], version: "1.2.0", percent: 0, paused: true });
  assert.equal((await ctx.run()).result, "paused");
  assertOn(ctx, "1.1.0");

  publish(ctx.server, KEY, { serial: 3, revoked: ["1.1.0"], version: "1.2.0", percent: 0 });
  assert.equal((await ctx.run()).result, "updated");
  assertOn(ctx, "1.2.0");
});

test("revoked: an older listed version is taken by a machine on a revoked one, and a revoked listed version by nobody", async (t) => {
  const down = await setup(t, { version: "1.1.0" });
  publish(down.server, KEY, { revoked: ["1.1.0"], version: "1.0.0" });
  assert.equal((await down.run()).result, "updated");
  assertOn(down, "1.0.0");

  const ctx = await setup(t);
  publish(ctx.server, KEY, { revoked: ["1.1.0"], version: "1.1.0" });
  assert.equal((await ctx.run()).result, "listed_revoked");
  assert.deepEqual(ctx.fileGets(), []);
  assertOn(ctx, "1.0.0");
});

test("percentage: a machine switches only when its bucket is below rollout_percent", async (t) => {
  const id = "machine-0001";
  const bucket = rolloutBucket(id);
  assert.ok(Number.isInteger(bucket) && bucket >= 0 && bucket < 100);
  assert.equal(rolloutBucket(id), bucket);
  const ctx = await setup(t, { state: { id } });

  publish(ctx.server, KEY, { percent: bucket });
  const out = await ctx.run();
  assert.equal(out.code, 0);
  assert.equal(out.result, "not_in_rollout");
  assert.deepEqual(ctx.fileGets(), []);
  assertOn(ctx, "1.0.0");
  assert.equal(ctx.state().id, id);

  publish(ctx.server, KEY, { serial: 2, percent: bucket + 1 });
  assert.equal((await ctx.run()).result, "updated");
  assertOn(ctx, "1.1.0");
});

test("percentage 0 switches nobody on stable; the canary channel ignores the percentage", async (t) => {
  const stable = await setup(t);
  publish(stable.server, KEY, { percent: 0, canary: "1.2.0" });
  assert.equal((await stable.run()).result, "not_in_rollout");
  assertOn(stable, "1.0.0");

  const canary = await setup(t, { config: { channel: "canary" } });
  publish(canary.server, KEY, { percent: 0, canary: "1.2.0" });
  const r = await canary.run();
  assert.equal(r.result, "updated");
  assert.equal(r.to, "1.2.0");
  assertOn(canary, "1.2.0");

  // No canary channel in the list: the stable version, still without the percentage.
  const fallback = await setup(t, { config: { channel: "canary" } });
  publish(fallback.server, KEY, { percent: 0 });
  assert.equal((await fallback.run()).result, "updated");
  assertOn(fallback, "1.1.0");
});

test("pin: --auto-run does not switch and does not use the network", async (t) => {
  const ctx = await setup(t, { config: { pin: "1.0.0" } });
  publish(ctx.server, KEY);
  const r = await ctx.run();
  assert.equal(r.code, 0);
  assert.equal(r.result, "pinned");
  assert.deepEqual(ctx.server.requests, []);
  assertOn(ctx, "1.0.0");
  assert.match(ctx.log()[0], /from=1\.0\.0 to=1\.0\.0 result=pinned$/);
});

test("auto off: --auto-run does not switch and does not use the network", async (t) => {
  const ctx = await setup(t, { config: { auto: false } });
  publish(ctx.server, KEY);
  const r = await ctx.run();
  assert.equal(r.code, 0);
  assert.equal(r.result, "auto_off");
  assert.deepEqual(ctx.server.requests, []);
  assertOn(ctx, "1.0.0");
  assert.match(ctx.log()[0], /result=auto_off$/);
});

test("an update.json that cannot be used switches nothing", async (t) => {
  const ctx = await setup(t);
  publish(ctx.server, KEY);
  for (const text of ["{", '{"auto":"false"}', '{"pin":"latest"}', "[]"]) {
    writeFileSync(join(ctx.acp, "update.json"), text);
    assert.equal((await ctx.run()).result, "bad_config", text);
  }
  assert.deepEqual(ctx.server.requests, []);
  assertOn(ctx, "1.0.0");
});

test("machine-wide file: it is read too and wins where both files set a key", async (t) => {
  const off = await setup(t, { config: { auto: true } });
  publish(off.server, KEY);
  writeFileSync(off.machineConfig, JSON.stringify({ auto: false }));
  const stopped = await off.run();
  assert.equal(stopped.result, "auto_off");
  assertOn(off, "1.0.0");
  // The log line names the file that stopped the run.
  assert.equal(stopped.detail, `set in ${off.machineConfig}`);
  assert.match(off.log().at(-1), /result=auto_off detail=set in /);
  await off.run(["--auto", "on"]);
  assert.match(off.printed.at(-1), /machine-wide file .* wins/);
  assert.equal((await off.run()).result, "auto_off");
  await off.run(["--status"]);
  assert.match(off.printed.at(-1), /auto: {6}off \(set in /);

  const on = await setup(t, { config: { auto: false } });
  publish(on.server, KEY);
  writeFileSync(on.machineConfig, JSON.stringify({ auto: true }));
  assert.equal((await on.run()).result, "updated");
  assertOn(on, "1.1.0");

  // A key only one file sets still applies.
  const pin = await setup(t, { config: { auto: true } });
  publish(pin.server, KEY);
  writeFileSync(pin.machineConfig, JSON.stringify({ pin: "1.0.0" }));
  assert.equal((await pin.run()).result, "pinned");
  const userPin = await setup(t, { config: { pin: "1.0.0" } });
  publish(userPin.server, KEY);
  writeFileSync(userPin.machineConfig, JSON.stringify({ auto: true }));
  assert.equal((await userPin.run()).result, "pinned");

  const broken = await setup(t);
  publish(broken.server, KEY);
  writeFileSync(broken.machineConfig, "{");
  const bad = await broken.run();
  assert.equal(bad.result, "bad_config");
  assert.equal(bad.detail, `${broken.machineConfig} is not usable`);
  assertOn(broken, "1.0.0");
});

test("lock held: a second run exits 0 at once and touches nothing; a lock older than 15 minutes is replaced", async (t) => {
  const ctx = await setup(t);
  publish(ctx.server, KEY);
  const lock = join(ctx.acp, "update.lock");
  const now = Date.now();
  writeFileSync(lock, JSON.stringify({ pid: 1, time: new Date(now - 14 * MINUTE).toISOString() }));
  const r = await ctx.run(["--auto-run"], { now: () => now });
  assert.equal(r.code, 0);
  assert.equal(r.result, "locked");
  assert.deepEqual(ctx.server.requests, []);
  assertOn(ctx, "1.0.0");
  assert.equal(JSON.parse(readFileSync(lock, "utf8")).pid, 1, "the other run's lock is left alone");
  assert.match(ctx.log()[0], /result=locked$/);

  writeFileSync(lock, JSON.stringify({ pid: 1, time: new Date(now - 16 * MINUTE).toISOString() }));
  assert.equal((await ctx.run(["--auto-run"], { now: () => now })).result, "updated");
  assertOn(ctx, "1.1.0");
  assert.equal(existsSync(lock), false);
});

test("the lock a run takes carries its pid and the time", async (t) => {
  const ctx = await setup(t);
  publish(ctx.server, KEY);
  let seen = null;
  const fetchAndLook = (url, init) => {
    seen ??= JSON.parse(readFileSync(join(ctx.acp, "update.lock"), "utf8"));
    return viaServer(ctx.server)(url, init);
  };
  assert.equal((await ctx.run(["--auto-run"], { fetch: fetchAndLook })).result, "updated");
  assert.equal(seen.pid, process.pid);
  assert.ok(Math.abs(Date.parse(seen.time) - Date.now()) < MINUTE);
});

test("a run removes only its own lock, and a stale lock is removed by one run at a time", async (t) => {
  const ctx = await setup(t);
  publish(ctx.server, KEY);
  const lock = join(ctx.acp, "update.lock");
  const take = `${lock}.take`;
  const now = Date.now();
  const stale = JSON.stringify({ pid: 1, time: new Date(now - 16 * MINUTE).toISOString() });

  // Another run is removing the stale lock: this one leaves both alone.
  writeFileSync(lock, stale);
  writeFileSync(take, "");
  const busy = await ctx.run(["--auto-run"], { now: () => now });
  assert.deepEqual({ code: busy.code, result: busy.result }, { code: 0, result: "locked" });
  assert.equal(readFileSync(lock, "utf8"), stale);
  assert.equal(existsSync(take), true);
  assert.deepEqual(ctx.server.requests, []);
  assertOn(ctx, "1.0.0");

  // That run died: its marker is old too. Meanwhile this run's lock is
  // replaced by another run's, which is still there when this run ends.
  fs.utimesSync(take, new Date(now - 16 * MINUTE), new Date(now - 16 * MINUTE));
  const other = JSON.stringify({ pid: 1, time: new Date(now).toISOString(), nonce: "another-run" });
  let swapped = false;
  const fetchAndSwap = (url, init) => {
    if (!swapped) { swapped = true; writeFileSync(lock, other); }
    return viaServer(ctx.server)(url, init);
  };
  assert.equal((await ctx.run(["--auto-run"], { now: () => now, fetch: fetchAndSwap })).result, "updated");
  assert.equal(swapped, true);
  assert.equal(existsSync(take), false);
  assert.equal(readFileSync(lock, "utf8"), other);
  assertOn(ctx, "1.1.0");
});

test("offline, DNS failure and a 404 end quietly: exit 0, no change, one log line", async (t) => {
  const offline = await setup(t);
  const refused = await offline.run(["--auto-run"], { fetch: viaServer(offline.server, await closedPort()) });
  assert.deepEqual({ code: refused.code, result: refused.result }, { code: 0, result: "unreachable" });
  assertOn(offline, "1.0.0");
  assert.equal(offline.log().length, 1);
  assert.match(offline.log()[0], /from=1\.0\.0 to=- result=unreachable detail=/);

  const dns = await setup(t);
  const lookup = () => Promise.reject(Object.assign(new TypeError("fetch failed"), { cause: { code: "ENOTFOUND" } }));
  const unresolved = await dns.run(["--auto-run"], { fetch: lookup });
  assert.deepEqual({ code: unresolved.code, result: unresolved.result, detail: unresolved.detail }, { code: 0, result: "unreachable", detail: "ENOTFOUND" });
  assertOn(dns, "1.0.0");
  assert.equal(dns.log().length, 1);

  const missing = await setup(t);
  const notFound = await missing.run();
  assert.deepEqual({ code: notFound.code, result: notFound.result }, { code: 0, result: "fetch_failed" });
  assert.match(notFound.detail, /HTTP 404/);
  assertOn(missing, "1.0.0");
  assert.equal(missing.log().length, 1);

  // The list is there and its signature is not.
  const half = await setup(t);
  publish(half.server, KEY);
  half.server.routes.delete("/releases/manifest.json.sig");
  assert.equal((await half.run()).result, "fetch_failed");
  assert.deepEqual(half.fileGets(), []);
  assertOn(half, "1.0.0");
});

test("a file that cannot be downloaded stops the run with nothing switched", async (t) => {
  const ctx = await setup(t);
  publish(ctx.server, KEY);
  ctx.server.routes.delete("/releases/files/1.1.0/govern.mjs");
  const r = await ctx.run();
  assert.deepEqual({ code: r.code, result: r.result }, { code: 0, result: "download_failed" });
  assertOn(ctx, "1.0.0");
});

test("a ~/.acp the updater cannot use ends quietly: exit 0, no change, one log line", async (t) => {
  const ctx = await setup(t);
  publish(ctx.server, KEY);
  // The place for downloads is taken by a file.
  writeFileSync(join(ctx.acp, "versions"), "");
  const r = await ctx.run();
  assert.deepEqual({ code: r.code, result: r.result }, { code: 0, result: "unwritable" });
  assert.deepEqual(ctx.server.requests, []);
  assertOn(ctx, "1.0.0");
  assert.equal(ctx.log().length, 1);

  // No ~/.acp at all: nothing is created.
  const empty = mkdtempSync(join(tmpdir(), "acp-updater-test-"));
  t.after(() => rmSync(empty, { recursive: true, force: true }));
  const none = await ctx.run(["--auto-run"], { home: empty });
  assert.deepEqual({ code: none.code, result: none.result }, { code: 0, result: "not_installed" });
  assert.deepEqual(readdirSync(empty), []);
});

test("an installed hook that is a link is left alone", async (t) => {
  const ctx = await setup(t, { version: null });
  const elsewhere = join(ctx.home, "checkout");
  mkdirSync(elsewhere);
  writeFileSync(join(elsewhere, "govern.mjs"), fakeHook("1.0.0"));
  try { fs.symlinkSync(join(elsewhere, "govern.mjs"), join(ctx.acp, "govern.mjs")); } catch { return; /* links need a privilege on this machine */ }
  publish(ctx.server, KEY);
  assert.equal((await ctx.run()).result, "not_installed");
  assert.deepEqual(ctx.server.requests, []);
  assert.ok(fs.lstatSync(join(ctx.acp, "govern.mjs")).isSymbolicLink());
  assert.equal(readFileSync(join(elsewhere, "govern.mjs"), "utf8"), fakeHook("1.0.0"));
});

test("with no fetch parameter the request goes to the fixed address through the proxy in ~/.acp/network.json", async (t) => {
  const ctx = await setup(t);
  const proxy = await startRefusingProxy();
  t.after(() => proxy.close());
  writeFileSync(join(ctx.acp, "network.json"), JSON.stringify({ proxy: proxy.url, caFile: null, source: "test", writtenAt: new Date(0).toISOString() }));
  // With a trusted key the address is used, and no variable moves it: not in
  // the environment handed to the updater, and not in the process's own.
  publish(ctx.server, KEY);
  const address = `http://127.0.0.1:${ctx.server.port}/releases/manifest.json`;
  const moved = { ACP_UPDATE_URL: address, ACP_UPDATER_URL: address, ACP_MANIFEST_URL: address, ACP_RELEASES_BASE: address, MANIFEST_URL: address };
  const before = Object.fromEntries(Object.keys(moved).map((k) => [k, process.env[k]]));
  Object.assign(process.env, moved);
  t.after(() => {
    for (const [k, v] of Object.entries(before)) {
      if (v === undefined) delete process.env[k]; else process.env[k] = v;
    }
  });
  const r = await ctx.run(["--auto-run"], { fetch: undefined, env: { ...moved } });
  assert.equal(r.code, 0);
  assert.equal(r.result, "unreachable");
  assert.deepEqual(proxy.connects, ["agenticcontrolplane.com:443"]);
  // The one direct attempt after the proxy refused was for the same host, and was stopped in this process.
  assert.match(r.detail, /agenticcontrolplane\.com is not loopback/);
  assert.doesNotMatch(r.detail, /acp-net\.mjs was not found/);
  assert.deepEqual(ctx.server.requests, []);
  assertOn(ctx, "1.0.0");
});

test("a copy outside a bin/ directory loads acp-net.mjs only from beside itself, never from ../lib, and says so when there is none", async (t) => {
  const ctx = await setup(t);
  publish(ctx.server, KEY);
  const opts = { home: ctx.home, trustedKeys: [KEY.publicKey], env: {}, out: () => {} };
  t.after(() => { delete globalThis.__acpUpdaterTestPlanted; delete globalThis.__acpUpdaterTestCalls; });

  // Laid out like a copy in ~/.acp: a module one level up, in lib/, is not this copy's.
  const alone = join(ctx.home, "flat");
  mkdirSync(alone);
  fs.copyFileSync(UPDATER, join(alone, "acp-updater.mjs"));
  mkdirSync(join(ctx.home, "lib"));
  writeFileSync(join(ctx.home, "lib", "acp-net.mjs"), "globalThis.__acpUpdaterTestPlanted = true;\nexport const acpFetch = () => Promise.reject(new Error(\"planted module used\"));\n");
  const copy = await import(pathToFileURL(join(alone, "acp-updater.mjs")).href);
  const r = await copy.runUpdater(["--auto-run"], opts);
  assert.deepEqual({ code: r.code, result: r.result }, { code: 0, result: "unreachable" });
  assert.equal(globalThis.__acpUpdaterTestPlanted, undefined, "nothing outside the copy's own directory is loaded");
  // The platform fetch was used for the fixed address (and stopped in this process), and the log says why.
  assert.match(r.detail, /agenticcontrolplane\.com is not loopback/);
  assert.match(r.detail, /acp-net\.mjs was not found/);
  assert.match(ctx.log().at(-1), /result=unreachable detail=.*acp-net\.mjs was not found/);
  assertOn(ctx, "1.0.0");

  // With the module beside it, that one carries the request.
  const beside = join(ctx.home, "flat2");
  mkdirSync(beside);
  fs.copyFileSync(UPDATER, join(beside, "acp-updater.mjs"));
  writeFileSync(join(beside, "acp-net.mjs"), "export const acpFetch = (url, init, opts) => {\n  (globalThis.__acpUpdaterTestCalls ??= []).push({ url: String(url), method: init.method, dir: opts.dir, maxBytes: opts.maxBytes });\n  return Promise.reject(new Error(\"sibling module used\"));\n};\n");
  const second = await import(pathToFileURL(join(beside, "acp-updater.mjs")).href);
  const s = await second.runUpdater(["--auto-run"], opts);
  assert.deepEqual({ result: s.result, detail: s.detail }, { result: "unreachable", detail: "sibling module used" });
  assert.deepEqual(globalThis.__acpUpdaterTestCalls, [{ url: "https://agenticcontrolplane.com/releases/manifest.json", method: "GET", dir: ctx.acp, maxBytes: 256 * 1024 }]);
  assert.equal(globalThis.__acpUpdaterTestPlanted, undefined);
  assertOn(ctx, "1.0.0");
});

test("--status prints the installed version, the listed version, auto, pin and the last result, without the network", async (t) => {
  const ctx = await setup(t);
  publish(ctx.server, KEY, { version: "1.1.0", percent: 0 });
  await ctx.run();
  const requests = ctx.server.requests.length;
  const r = await ctx.run(["--status"], { fetch: noNetwork });
  assert.equal(r.code, 0);
  const text = ctx.printed.at(-1);
  assert.doesNotMatch(text, /not set up/);
  assert.match(text, /^installed: 1\.0\.0$/m);
  assert.match(text, /^listed: {4}1\.1\.0 \(stable, as of \d{4}-/m);
  assert.match(text, /^auto: {6}on$/m);
  assert.match(text, /^pin: {7}none$/m);
  assert.match(text, /^last: {6}\S+ from=1\.0\.0 to=1\.1\.0 result=not_in_rollout/m);
  assert.equal(ctx.server.requests.length, requests);

  await ctx.run(["--pin", "1.0.0"], { fetch: noNetwork });
  await ctx.run(["--auto", "off"], { fetch: noNetwork });
  await ctx.run(["--status"], { fetch: noNetwork });
  assert.match(ctx.printed.at(-1), /^auto: {6}off$/m);
  assert.match(ctx.printed.at(-1), /^pin: {7}1\.0\.0$/m);
  assert.match(ctx.printed.at(-1), /^last: {6}\S+ from=1\.0\.0 to=- result=set_auto_off$/m);
});

test("--auto on|off and --pin <version>|none write ~/.acp/update.json without the network, and --auto-run obeys them", async (t) => {
  const ctx = await setup(t, { config: { channel: "canary" } });
  publish(ctx.server, KEY);
  const config = () => JSON.parse(readFileSync(join(ctx.acp, "update.json"), "utf8"));

  assert.equal((await ctx.run(["--auto", "off"], { fetch: noNetwork })).code, 0);
  assert.deepEqual(config(), { channel: "canary", auto: false });
  assert.equal((await ctx.run()).result, "auto_off");

  await ctx.run(["--auto", "on"], { fetch: noNetwork });
  await ctx.run(["--pin", "1.0.0"], { fetch: noNetwork });
  assert.deepEqual(config(), { channel: "canary", auto: true, pin: "1.0.0" });
  assert.equal((await ctx.run()).result, "pinned");
  assertOn(ctx, "1.0.0");

  await ctx.run(["--pin", "none"], { fetch: noNetwork });
  assert.deepEqual(config(), { channel: "canary", auto: true });
  assert.deepEqual(ctx.server.requests, []);
  assert.equal((await ctx.run()).result, "updated");
  assert.deepEqual(ctx.log().map((l) => l.split("result=")[1]), ["set_auto_off", "auto_off", "set_auto_on", "set_pin", "pinned", "clear_pin", "updated"]);

  for (const argv of [["--pin", "latest"], ["--pin"], ["--auto", "maybe"], ["--auto-run", "extra"], []]) {
    const r = await ctx.run(argv, { fetch: noNetwork });
    assert.equal(r.code, 2, argv.join(" "));
    assert.match(ctx.printed.at(-1), /^usage:/);
  }
});

test("--rollback puts back the kept previous pair without the network, and the next run does not undo it", async (t) => {
  const ctx = await setup(t);
  const nothing = await ctx.run(["--rollback"], { fetch: noNetwork });
  assert.deepEqual({ code: nothing.code, result: nothing.result }, { code: 1, result: "no_previous" });
  assertOn(ctx, "1.0.0");

  publish(ctx.server, KEY);
  assert.equal((await ctx.run()).result, "updated");
  const r = await ctx.run(["--rollback"], { fetch: noNetwork });
  assert.deepEqual({ code: r.code, from: r.from, to: r.to, result: r.result }, { code: 0, from: "1.1.0", to: "1.0.0", result: "restored" });
  assertOn(ctx, "1.0.0");
  assert.match(ctx.log().at(-1), /from=1\.1\.0 to=1\.0\.0 result=restored$/);
  assert.equal(existsSync(join(ctx.acp, "update.lock")), false);

  assert.equal((await ctx.run()).result, "held");
  assertOn(ctx, "1.0.0");
  publish(ctx.server, KEY, { serial: 2, version: "1.2.0" });
  assert.equal((await ctx.run()).result, "updated");
  assertOn(ctx, "1.2.0");
});

test("--rollback refuses a kept pair that fails its self-check", async (t) => {
  const ctx = await setup(t);
  publish(ctx.server, KEY);
  assert.equal((await ctx.run()).result, "updated");
  writeFileSync(join(ctx.acp, "versions", "previous", "govern.mjs"), fakeHook("1.0.0", "fail"));
  const r = await ctx.run(["--rollback"], { fetch: noNetwork });
  assert.deepEqual({ code: r.code, result: r.result }, { code: 1, result: "selfcheck_failed" });
  assertOn(ctx, "1.1.0");
});

test("update.log stays under 200 KB and keeps whole lines, newest last", async (t) => {
  const ctx = await setup(t);
  const log = join(ctx.acp, "update.log");
  const filler = "2026-01-01T00:00:00.000Z from=1.0.0 to=- result=filler\n";
  writeFileSync(log, filler.repeat(Math.ceil((250 * 1024) / filler.length)));
  for (let i = 0; i < 3; i++) await ctx.run(["--auto", "off"], { fetch: noNetwork });
  assert.ok(statSync(log).size < 200 * 1024, `log is ${statSync(log).size} bytes`);
  const lines = ctx.log();
  for (const line of lines) assert.match(line, /^\S+ from=\S+ to=\S+ result=\S+$/);
  assert.equal(lines[0], filler.trim());
  assert.deepEqual(lines.slice(-3).map((l) => l.split("result=")[1]), ["set_auto_off", "set_auto_off", "set_auto_off"]);

  // Many more lines than fit: still under the limit.
  writeFileSync(log, filler.repeat(Math.floor((199 * 1024) / filler.length)));
  for (let i = 0; i < 40; i++) await ctx.run(["--auto", "on"], { fetch: noNetwork });
  assert.ok(statSync(log).size < 200 * 1024);
  assert.match(ctx.log().at(-1), /result=set_auto_on$/);
});
