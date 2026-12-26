#!/usr/bin/env node

// ACP updater: keeps the installed hook (~/.acp/govern.mjs) and engine
// (~/.acp/decide.mjs) current from a signed release list. No dependencies.
//
//   acp-updater.mjs --auto-run            check the release list and switch if due
//   acp-updater.mjs --status              installed and listed version, settings, last result
//   acp-updater.mjs --auto on|off         turn automatic updates on or off (~/.acp/update.json)
//   acp-updater.mjs --pin <version>|none  hold the installed version / release the hold
//   acp-updater.mjs --rollback            put back the pair kept from before the last switch
//
// Never-brick rule: any failed check leaves the installed pair as it was, and
// the reason is one line in ~/.acp/update.log. `--auto-run` always exits 0.
//
// What one `--auto-run` does, in order:
//   1. Stops when no signing key is trusted, when ~/.acp/update.json or the
//      machine-wide file says `auto: false` or carries a `pin`, or when
//      another run holds the lock.
//   2. GETs the release list and its signature from the fixed address below,
//      and checks the Ed25519 signature over the exact bytes received against
//      TRUSTED_KEYS. Nothing in the list is read before that passes.
//   3. Refuses a list that is past its `expires` time or carries none, and a
//      list whose `serial` is below the highest one accepted so far.
//   4. Decides whether this machine moves: `paused` (no switch of any kind),
//      `revoked`, `rollout_percent` against this machine's own random bucket,
//      channel. A version this machine went back from, or one the hook
//      loader could not load (~/.acp/loader-skip.json), is not switched to,
//      unless the installed version is revoked and it is the way off.
//   5. Downloads the pair into a new 0700 directory under ~/.acp/versions/,
//      compares each sha256 with the list, and runs
//      `node <new>/govern.mjs --self-check` there (10 second limit).
//   6. Keeps the installed pair under ~/.acp/versions/previous/, then writes
//      both files as temp files in ~/.acp, and only when both are complete
//      renames them over the targets, engine first and hook second. The hook
//      is a new process for every tool call, so the next call runs the new
//      pair.
//   7. Runs the self-check once more on the installed path, and puts the kept
//      pair back if it fails.
//
// The address and the keys are constants: no environment variable, file or
// flag changes them. The updater reads no workspace key and no token, sends
// only GET requests (the release list, its signature, the listed files), and
// writes nothing outside ~/.acp.

import {
  appendFileSync, chmodSync, closeSync, constants, fchmodSync, fsyncSync, lstatSync, mkdirSync, openSync,
  readFileSync, readdirSync, realpathSync, renameSync, rmSync, statSync, unlinkSync, writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, posix, win32 } from "node:path";
import { createHash, createPublicKey, randomBytes, verify } from "node:crypto";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const MANIFEST_URL = "https://agenticcontrolplane.com/releases/manifest.json";
const SIGNATURE_URL = `${MANIFEST_URL}.sig`;

// Ed25519 public keys that may sign the release list: base64 of the raw 32
// bytes, or of the SPKI DER. Empty means updates are not set up: the updater
// changes nothing.
export const TRUSTED_KEYS = Object.freeze([]);

// The pair, in the order it is switched: engine first, hook second.
const DESTS = ["decide.mjs", "govern.mjs"];

const SELF_CHECK_MS = 10_000;
// How many runs may switch to a version whose check after the switch ran out
// of time (and go back) before the version is left alone.
const POST_CHECK_TRIES = 3;
const LOCK_STALE_MS = 15 * 60_000;
const LOG_MAX_BYTES = 200 * 1024;
const LOG_KEEP_BYTES = 100 * 1024;
const LIST_TIMEOUT_MS = 15_000;
const FILE_TIMEOUT_MS = 60_000;
const LIST_MAX_BYTES = 256 * 1024;
const SIG_MAX_BYTES = 4096;
const FILE_MAX_BYTES = 8 * 1024 * 1024;
const SMALL_FILE_MAX_BYTES = 64 * 1024;

// A temp file of the pair in ~/.acp this old was left by a run that was killed.
const TMP_STALE_MS = 60 * 60_000;
const PAIR_TMP_NAME = /^(?:decide|govern)\.mjs\.[0-9]+\.[0-9a-f]{12}\.tmp$/;

const EXPIRES_SHAPE = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/;
const VERSION_SHAPE = /^\d{1,5}\.\d{1,5}\.\d{1,5}$/;
const VERSION_IN_HOOK = /PLUGIN_VERSION = "(\d{1,5}\.\d{1,5}\.\d{1,5})"/;
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

// The Ed25519 public keys of small order, as encoded with the top (sign) bit
// cleared: the same list libsodium refuses. Anyone can write a signature that
// verifies under one of these, without a private key.
const LOW_ORDER_KEYS = new Set([
  "0000000000000000000000000000000000000000000000000000000000000000", // y = 0, order 4
  "0100000000000000000000000000000000000000000000000000000000000000", // y = 1, the identity
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p - 1, order 2
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p, non-canonical 0
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p + 1, non-canonical 1
]);

const isObject = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
const isVersion = (v) => typeof v === "string" && VERSION_SHAPE.test(v);
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

// Negative, zero or positive, as a sorts before, with or after b.
function compareVersions(a, b) {
  const x = a.split(".").map(Number);
  const y = b.split(".").map(Number);
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] - y[i];
  return 0;
}

// Every path the updater touches, in the path form of `platform`.
export function updaterPaths(home, platform = process.platform, env = process.env) {
  const p = platform === "win32" ? win32 : posix;
  const dir = p.join(home, ".acp");
  const versions = p.join(dir, "versions");
  let machineConfig = "/etc/acp/update.json";
  if (platform === "win32") {
    const programData = [env?.ProgramData, env?.PROGRAMDATA].find((v) => typeof v === "string" && win32.isAbsolute(v));
    machineConfig = win32.join(programData ?? "C:\\ProgramData", "acp", "update.json");
  }
  return {
    p, dir, versions,
    hook: p.join(dir, "govern.mjs"),
    engine: p.join(dir, "decide.mjs"),
    previous: p.join(versions, "previous"),
    config: p.join(dir, "update.json"),
    machineConfig,
    state: p.join(dir, "update-state.json"),
    lock: p.join(dir, "update.lock"),
    log: p.join(dir, "update.log"),
    loaderSkip: p.join(dir, "loader-skip.json"),
  };
}

// 0..99, fixed for a machine: from the random id it made for itself.
export function rolloutBucket(id) {
  return createHash("sha256").update(String(id)).digest().readUInt32BE(0) % 100;
}

// ---- files ---------------------------------------------------------------

// The bytes of a regular file, null when there is none. Anything else at the
// path (a link, a directory, an oversized file) throws.
function readRegular(path, maxBytes = FILE_MAX_BYTES) {
  let st;
  try { st = lstatSync(path); } catch (e) {
    if (e?.code === "ENOENT") return null;
    throw e;
  }
  if (!st.isFile()) throw new Error(`${path} is not a regular file`);
  if (st.size > maxBytes) throw new Error(`${path} is too large`);
  return readFileSync(path);
}

// Writes a complete temp file beside the target and returns its path. Leaves
// nothing behind when it throws.
function writeTemp(target, bytes, mode) {
  const tmp = `${target}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
  let fd = null;
  try {
    fd = openSync(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, mode);
    try { fchmodSync(fd, mode); } catch { /* best-effort */ }
    writeFileSync(fd, bytes);
    try { fsyncSync(fd); } catch (e) {
      // A full or failing disk can report the lost write only here. Anything
      // else means this file system has no fsync.
      if (["ENOSPC", "EDQUOT", "EIO"].includes(e?.code)) throw e;
    }
    closeSync(fd);
    fd = null;
    return tmp;
  } catch (e) {
    if (fd !== null) try { closeSync(fd); } catch { /* already closed */ }
    try { unlinkSync(tmp); } catch { /* never created */ }
    throw e;
  }
}

// Writes a temp file beside the target and renames it over the target, so
// the target is always a whole old file or a whole new one.
function atomicWrite(target, bytes, mode) {
  const tmp = writeTemp(target, bytes, mode);
  try { renameSync(tmp, target); } catch (e) {
    try { unlinkSync(tmp); } catch { /* already gone */ }
    throw e;
  }
}

// Puts a pair in place: `pair[name]` is { bytes, mode }, with bytes null for a
// file that must not be there. Both temp files are complete before the first
// target is touched, so a full disk cannot leave one new file beside one old
// one. An error thrown after a target was touched carries `touched: true`:
// only then is there anything to undo.
function writePair(paths, pair) {
  const temps = {};
  let touched = false;
  try {
    for (const name of DESTS) {
      if (pair[name].bytes !== null) temps[name] = writeTemp(paths.p.join(paths.dir, name), pair[name].bytes, pair[name].mode);
    }
    for (const name of DESTS) {
      const target = paths.p.join(paths.dir, name);
      if (temps[name]) {
        renameSync(temps[name], target);
        delete temps[name];
        touched = true;
      } else {
        try {
          unlinkSync(target);
          touched = true;
        } catch (e) {
          if (e?.code !== "ENOENT") throw e;
        }
      }
    }
  } catch (e) {
    for (const tmp of Object.values(temps)) try { unlinkSync(tmp); } catch { /* already gone */ }
    throw Object.assign(new Error(e?.message ?? "could not write the pair"), { touched });
  }
}

// Removes temp files of the pair that a killed run left in ~/.acp. Only a name
// writeTemp() gives them, only a regular file, only when older than
// TMP_STALE_MS. Best-effort: a leftover does no harm.
function sweepPairTemps(ctx) {
  const { paths } = ctx;
  let names;
  try { names = readdirSync(paths.dir); } catch { return; }
  for (const name of names) {
    if (!PAIR_TMP_NAME.test(name)) continue;
    try {
      const path = paths.p.join(paths.dir, name);
      const st = lstatSync(path);
      if (st.isFile() && ctx.now() - st.mtimeMs > TMP_STALE_MS) unlinkSync(path);
    } catch { /* next run */ }
  }
}

function readSmallJson(path) {
  try {
    const bytes = readRegular(path, SMALL_FILE_MAX_BYTES);
    if (bytes === null) return null;
    const j = JSON.parse(bytes.toString("utf8"));
    return isObject(j) ? j : null;
  } catch {
    return null;
  }
}

const writeJson = (path, value) => atomicWrite(path, Buffer.from(`${JSON.stringify(value, null, 2)}\n`), 0o600);

// ---- settings: ~/.acp/update.json and the machine-wide file ---------------

// {} when the file is absent, null when it is there and cannot be used.
function readConfigFile(path) {
  let st;
  try { st = statSync(path); } catch (e) {
    return e?.code === "ENOENT" || e?.code === "ENOTDIR" ? {} : null;
  }
  if (!st.isFile() || st.size > SMALL_FILE_MAX_BYTES) return null;
  try {
    const j = JSON.parse(readFileSync(path, "utf8"));
    if (!isObject(j)) return null;
    if (j.auto !== undefined && typeof j.auto !== "boolean") return null;
    if (j.pin !== undefined && j.pin !== null && !isVersion(j.pin)) return null;
    if (j.channel !== undefined && j.channel !== "stable" && j.channel !== "canary") return null;
    return j;
  } catch {
    return null;
  }
}

// The settings in force, the machine-wide file winning key by key. null when
// either file is there and unusable: the caller then switches nothing.
// The machine-wide file is trusted as found, so its directory must be one
// only an administrator can write: /etc/acp is; %ProgramData%\acp has to be
// created and locked by whoever sets the machine up (see the README).
function readConfig(paths) {
  const user = readConfigFile(paths.config);
  const machine = readConfigFile(paths.machineConfig);
  if (!user || !machine) return null;
  const from = {};
  const pick = (key) => {
    for (const [name, file] of [["machine", machine], ["user", user]]) {
      if (file[key] !== undefined && file[key] !== null) { from[key] = name; return file[key]; }
    }
    return undefined;
  };
  return { auto: pick("auto") !== false, pin: pick("pin") ?? null, channel: pick("channel") ?? "stable", from };
}

// ---- state, log, lock -----------------------------------------------------

// { id, serial, skip, skipBy, slow, listed, installed, keptRevoked }: this
// machine's random id, the highest serial accepted, a version automatic
// updates will not return to (skipBy "user" when --rollback left it), the
// version whose check after the switch ran out of time and how often, the
// version last seen in an accepted list, and the two notes for the hook
// loader (see noteForLoader).
function readState(paths) {
  const j = readSmallJson(paths.state) ?? {};
  const state = {};
  if (typeof j.id === "string" && /^[0-9a-zA-Z_-]{8,64}$/.test(j.id)) state.id = j.id;
  if (Number.isSafeInteger(j.serial) && j.serial >= 0) state.serial = j.serial;
  if (isVersion(j.skip)) {
    state.skip = j.skip;
    if (j.skipBy === "user") state.skipBy = "user";
  }
  if (isObject(j.slow) && isVersion(j.slow.version) && Number.isSafeInteger(j.slow.count) && j.slow.count > 0) {
    state.slow = { version: j.slow.version, count: j.slow.count };
  }
  if (isObject(j.listed) && isVersion(j.listed.version)) state.listed = j.listed;
  if (isVersion(j.installed)) state.installed = j.installed;
  if (isVersion(j.keptRevoked)) state.keptRevoked = j.keptRevoked;
  return state;
}

// What the hook loader (govern-loader.mjs) reads from the state, set here and
// written by the caller: `installed`, the version this run found or put in
// place, which the loader uses for a hook file that no longer carries one; and
// `keptRevoked`, the version of the kept hook when the accepted list revokes
// it, which the loader then does not run.
function noteForLoader(paths, state, installed, revoked) {
  state.installed = installed;
  let kept = null;
  try {
    kept = readRegular(paths.p.join(paths.previous, "govern.mjs"))?.toString("utf8").match(VERSION_IN_HOOK)?.[1] ?? null;
  } catch { /* no kept hook the loader could run */ }
  if (kept && revoked.includes(kept)) state.keptRevoked = kept; else delete state.keptRevoked;
}

// The version the hook loader (govern-loader.mjs) could not load, from the
// marker it leaves, or null. Automatic updates do not switch to that version.
function loaderSkip(paths) {
  const version = readSmallJson(paths.loaderSkip)?.version;
  return isVersion(version) ? version : null;
}

const logField = (v) => String(v ?? "-").replace(/[^\x21-\x7e]+/g, "_").slice(0, 200) || "-";

// One line per action: time, from, to, result. Best-effort, and the file is
// cut back to its newest lines before it would reach LOG_MAX_BYTES.
function appendLog(ctx, { from, to, result, detail }) {
  const { log } = ctx.paths;
  const text = detail ? ` detail=${String(detail).replace(/[^\x20-\x7e]+/g, " ").slice(0, 200)}` : "";
  const line = `${new Date(ctx.now()).toISOString()} from=${logField(from)} to=${logField(to)} result=${logField(result)}${text}\n`;
  try {
    let st = null;
    try { st = lstatSync(log); } catch { /* first line */ }
    if (st && !st.isFile()) return;
    if (st && st.size + line.length >= LOG_MAX_BYTES) {
      let keep = Buffer.alloc(0);
      if (st.size <= FILE_MAX_BYTES) {
        const all = readFileSync(log);
        const tail = all.subarray(Math.max(0, all.length - LOG_KEEP_BYTES));
        keep = tail.subarray(tail.indexOf(0x0a) + 1);
      }
      atomicWrite(log, keep, 0o600);
    }
    appendFileSync(log, line, { mode: 0o600 });
  } catch {
    /* an unwritable ~/.acp has no log either */
  }
}

function lastLogLine(paths) {
  try {
    const bytes = readRegular(paths.log, FILE_MAX_BYTES);
    return bytes?.toString("utf8").trimEnd().split("\n").pop() || null;
  } catch {
    return null;
  }
}

// "gone", "fresh" or "stale": the age of a lock file, from the time written in
// it, or from its modification time when it carries none.
function lockAge(path, now) {
  let at = NaN;
  try { at = Date.parse(JSON.parse(readFileSync(path, "utf8"))?.time); } catch { /* empty, half-written or gone */ }
  if (!Number.isFinite(at)) {
    try { at = lstatSync(path).mtimeMs; } catch { return "gone"; }
  }
  return Math.abs(now - at) < LOCK_STALE_MS ? "fresh" : "stale";
}

// "held", "busy" (another run has it) or "unwritable". A lock older than
// LOCK_STALE_MS belongs to a run that died and is replaced. Only one run at a
// time removes a stale lock: it holds `<lock>.take` while it looks at the lock
// again and removes it, so two runs that saw the same stale lock cannot each
// remove the other's new one.
function acquireLock(ctx) {
  const { lock } = ctx.paths;
  const take = `${lock}.take`;
  const now = ctx.now();
  const nonce = randomBytes(8).toString("hex");
  for (let attempt = 0; attempt < 3; attempt++) {
    let fd = null;
    try {
      fd = openSync(lock, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
      writeFileSync(fd, JSON.stringify({ pid: process.pid, time: new Date(now).toISOString(), nonce }));
      ctx.lockNonce = nonce;
      return "held";
    } catch (e) {
      if (e?.code !== "EEXIST") return "unwritable";
    } finally {
      if (fd !== null) try { closeSync(fd); } catch { /* already closed */ }
    }
    const age = lockAge(lock, now);
    if (age === "fresh") return "busy";
    if (age === "gone") continue;
    try {
      closeSync(openSync(take, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600));
    } catch (e) {
      if (e?.code !== "EEXIST") return "unwritable";
      // Another run is removing the stale lock, unless it died doing so.
      if (lockAge(take, now) !== "stale") return "busy";
      try { unlinkSync(take); } catch { /* another run removed it */ }
      continue;
    }
    try {
      if (lockAge(lock, now) === "stale") unlinkSync(lock);
    } catch (e) {
      if (e?.code !== "ENOENT") return "unwritable";
    } finally {
      try { unlinkSync(take); } catch { /* already gone */ }
    }
  }
  return "busy";
}

// Removes the lock this run took. A lock that another run has since replaced
// (this run outlived LOCK_STALE_MS) is left alone.
function releaseLock(ctx) {
  if (!ctx.lockNonce) return;
  try {
    if (JSON.parse(readFileSync(ctx.paths.lock, "utf8"))?.nonce === ctx.lockNonce) unlinkSync(ctx.paths.lock);
  } catch { /* already gone */ }
  ctx.lockNonce = null;
}

// ---- the release list ------------------------------------------------------

// The key object for one TRUSTED_KEYS entry, or null when the entry is not a
// usable Ed25519 key. A key of small order is not usable (see LOW_ORDER_KEYS).
function keyObject(text) {
  try {
    const raw = Buffer.from(String(text), "base64");
    const der = raw.length === 32 ? Buffer.concat([ED25519_SPKI_PREFIX, raw]) : raw;
    const key = createPublicKey({ key: der, format: "der", type: "spki" });
    if (key.asymmetricKeyType !== "ed25519") return null;
    // Read back from the key object, so both input forms are checked alike.
    const point = Buffer.from(key.export({ format: "der", type: "spki" }).subarray(-32));
    point[31] &= 0x7f;
    return LOW_ORDER_KEYS.has(point.toString("hex")) ? null : key;
  } catch {
    return null;
  }
}

// True when `signature` (base64 text) is an Ed25519 signature over exactly
// `bytes` by one of `keys`.
function signedBy(bytes, signature, keys) {
  const text = signature.toString("utf8").trim();
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(text)) return false;
  const sig = Buffer.from(text, "base64");
  if (sig.length !== 64) return false;
  return keys.some((key) => {
    try { return verify(null, bytes, key, sig); } catch { return false; }
  });
}

// A channel names exactly the pair, each file once, each from an https
// address: the updater writes no other file.
function parseChannel(c) {
  if (!isObject(c) || !isVersion(c.version) || !Array.isArray(c.files)) return null;
  const percent = c.rollout_percent === undefined ? 100 : c.rollout_percent;
  if (typeof percent !== "number" || !(percent >= 0 && percent <= 100)) return null;
  const files = {};
  for (const f of c.files) {
    if (!isObject(f) || !DESTS.includes(f.dest) || files[f.dest]) return null;
    if (typeof f.sha256 !== "string" || !/^[0-9a-fA-F]{64}$/.test(f.sha256)) return null;
    let u;
    try { u = new URL(String(f.url)); } catch { return null; }
    if (u.protocol !== "https:" || u.username || u.password) return null;
    files[f.dest] = { url: u.href, sha256: f.sha256.toLowerCase() };
  }
  if (!DESTS.every((d) => files[d])) return null;
  return { version: c.version, percent, files };
}

// Why the list's `expires` refuses it at local time `now`, or null when it
// does not. `expires` is a UTC time such as "2027-03-31T00:00:00Z". It limits
// how long an old signed list can be served to hide a newer one (a fix, a
// pause or a revocation) from a machine.
//
// The local clock is taken as it is, with no allowance and no correction:
//   - Clock ahead: a good list can look expired. It is refused, the machine
//     stays on the version it has, and the log line gives both times so the
//     clock can be seen to be wrong. Updating starts again once it is right.
//   - Clock behind: an expired list can look current. It is accepted, which is
//     no worse than having no `expires`: the signature still holds, and
//     `serial` still refuses anything older than this machine has seen.
// No other source of time is used. The answer's own Date header comes from
// whoever serves the list, and that is who `expires` guards against.
function expiryProblem(expires, now) {
  const at = typeof expires === "string" && EXPIRES_SHAPE.test(expires) ? Date.parse(expires) : NaN;
  // Compared with the text again: a parser may roll 30 February into March.
  if (!Number.isFinite(at) || new Date(at).toISOString().slice(0, 19) !== expires.slice(0, 19)) {
    return { result: "no_valid_expiry", detail: "the release list carries no valid expires time" };
  }
  if (now < at) return null;
  return { result: "list_expired", detail: `the release list expired at ${expires}; this machine's clock says ${new Date(now).toISOString()}` };
}

// { serial, expires, paused, revoked, channels } or null when the list is not
// usable. `expires` is passed on as found, for expiryProblem().
function parseManifest(bytes) {
  let m;
  try { m = JSON.parse(bytes.toString("utf8")); } catch { return null; }
  if (!isObject(m) || !Number.isSafeInteger(m.serial) || m.serial < 0) return null;
  if (m.paused !== undefined && typeof m.paused !== "boolean") return null;
  const revoked = m.revoked ?? [];
  if (!Array.isArray(revoked) || !revoked.every(isVersion)) return null;
  if (!isObject(m.channels)) return null;
  const channels = {};
  for (const name of ["stable", "canary"]) {
    if (m.channels[name] === undefined) continue;
    channels[name] = parseChannel(m.channels[name]);
    if (!channels[name]) return null;
  }
  if (!channels.stable) return null;
  return { serial: m.serial, expires: m.expires, paused: m.paused === true, revoked, channels };
}

// ---- network ---------------------------------------------------------------

// The route lib/acp-net.mjs gives every call to ACP: the proxy and CA file in
// ~/.acp/network.json (or HTTPS_PROXY / NODE_EXTRA_CA_CERTS). The module is
// looked for in one place only, inside the tree this file ships in: ../lib
// when this file sits in a bin/ directory (the plugin layout), otherwise
// beside this file. A copy placed flat in ~/.acp therefore never loads
// anything from outside ~/.acp. With no acp-net.mjs to load the platform
// fetch is used, and `ctx.direct` makes the log line say so.
async function networkFetch(ctx) {
  const here = dirname(fileURLToPath(import.meta.url));
  const spec = basename(here) === "bin" ? "../lib/acp-net.mjs" : "./acp-net.mjs";
  try {
    const mod = await import(spec);
    if (typeof mod.acpFetch === "function") {
      return (url, init, budgetMs, maxBytes) => mod.acpFetch(url, init, { dir: ctx.paths.dir, env: ctx.env, budgetMs, maxBytes });
    }
  } catch { /* none to load */ }
  ctx.direct = true;
  return (url, init) => fetch(url, init);
}

const netWhy = (e) => (e?.name === "AbortError" || e?.name === "TimeoutError" ? "timed out" : e?.cause?.code || e?.message || "error");

// One GET. { bytes } on a 200 within the size limit, else { why }. A redirect
// is not followed. Throws when the request itself fails. The limit is applied
// here to a body that arrives as a stream, and passed on for the proxy route,
// which reads the whole body before it answers.
async function getBytes(ctx, url, maxBytes, timeoutMs) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const res = await ctx.fetch(url, { method: "GET", redirect: "manual", signal: ctl.signal }, timeoutMs, maxBytes);
    const drop = async (why) => {
      try { await res.body?.cancel(); } catch { /* nothing left to stop */ }
      return { why };
    };
    if (res.status !== 200) return await drop(`HTTP ${res.status}`);
    if (Number(res.headers.get("content-length")) > maxBytes) return await drop(`larger than ${maxBytes} bytes`);
    const chunks = [];
    let total = 0;
    if (res.body) {
      const reader = res.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > maxBytes) {
          reader.cancel().catch(() => {});
          return { why: `larger than ${maxBytes} bytes` };
        }
        chunks.push(value);
      }
    }
    return { bytes: Buffer.concat(chunks) };
  } finally {
    clearTimeout(timer);
  }
}

// ---- self-check, keep, switch ----------------------------------------------

// `node <hook> --self-check` from `cwd`. { ok: true } only for exit 0 with the
// "self-check passed" line (a hook too old to know the flag can exit 0
// without checking anything); otherwise { ok: false, why }, with
// `timedOut: true` when it gave no result within the limit.
function selfCheck(ctx, hook, cwd) {
  return new Promise((resolve) => {
    const env = { HOME: ctx.home, USERPROFILE: ctx.home };
    for (const k of ["PATH", "SystemRoot", "TMPDIR", "TEMP", "TMP"]) {
      if (process.env[k] !== undefined) env[k] = process.env[k];
    }
    let timer = null;
    let done = false;
    let stdout = "";
    const finish = (v) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve(v);
    };
    let child;
    try {
      child = spawn(process.execPath, [hook, "--self-check"], { cwd, env, stdio: ["ignore", "pipe", "ignore"], windowsHide: true });
    } catch (e) {
      finish({ ok: false, why: `did not start (${e?.message ?? e})` });
      return;
    }
    timer = setTimeout(() => {
      // Killed, and reported once it is gone (it holds `cwd` open until then);
      // a process that cannot be killed is not waited for.
      const late = { ok: false, timedOut: true, why: `no result in ${ctx.selfCheckMs} ms` };
      child.once("exit", () => finish(late));
      timer = setTimeout(() => finish(late), 2000);
      try { child.kill("SIGKILL"); } catch { /* already gone */ }
      child.stdout?.destroy();
    }, ctx.selfCheckMs);
    child.stdout.on("data", (c) => { if (stdout.length < SMALL_FILE_MAX_BYTES) stdout += c; });
    child.on("error", (e) => finish({ ok: false, why: `did not start (${e?.message ?? e})` }));
    child.on("close", (status, signal) => {
      if (status !== 0) return finish({ ok: false, why: signal ? `ended with ${signal}` : `exit ${status}` });
      if (!stdout.includes("self-check passed")) return finish({ ok: false, why: "exit 0 without the passed line" });
      finish({ ok: true });
    });
  });
}

// The installed version, read from the hook the way the installer reads it.
// `why` says why there is nothing here for the updater to manage.
function readInstalled(paths) {
  try {
    const hook = readRegular(paths.hook);
    if (hook === null) return { version: null, why: "no installed hook" };
    const engine = lstatSync(paths.engine, { throwIfNoEntry: false });
    if (engine && !engine.isFile()) return { version: null, why: "installed engine is not a regular file" };
    const version = hook.toString("utf8").match(VERSION_IN_HOOK)?.[1] ?? null;
    return { version, why: version ? null : "installed hook carries no version" };
  } catch (e) {
    return { version: null, why: e?.message ?? "installed hook is not readable" };
  }
}

function ensureVersionsDir(paths) {
  try { mkdirSync(paths.versions, { mode: 0o700 }); } catch (e) {
    if (e?.code !== "EEXIST") throw e;
  }
  if (!lstatSync(paths.versions).isDirectory()) throw new Error(`${paths.versions} is not a directory`);
  // Left behind by a run that was killed.
  for (const name of readdirSync(paths.versions)) {
    if (/^new-/.test(name) || /^previous-[0-9a-f]+\.tmp$/.test(name)) {
      try { rmSync(paths.p.join(paths.versions, name), { recursive: true, force: true }); } catch { /* next run */ }
    }
  }
}

// Copies the installed pair to versions/previous/ and returns { meta, older }:
// its record ({ version, files, modes, keptAt }) and the directory the pair
// kept before now sits in (null when there was none). The caller removes
// `older` once the switch holds, or hands it to unkeep() when it does not.
// Throws with `changed: true` when the hook being copied is no longer
// `version` (an installer takes no lock), so a kept pair never carries the
// wrong version.
function keepPrevious(ctx, version) {
  const { paths } = ctx;
  const { p } = paths;
  const tmp = p.join(paths.versions, `previous-${randomBytes(6).toString("hex")}.tmp`);
  mkdirSync(tmp, { mode: 0o700 });
  try {
    const meta = { version, files: {}, modes: {}, keptAt: new Date(ctx.now()).toISOString() };
    for (const name of DESTS) {
      const src = p.join(paths.dir, name);
      const bytes = readRegular(src);
      if (name === "govern.mjs" && bytes?.toString("utf8").match(VERSION_IN_HOOK)?.[1] !== version) {
        throw Object.assign(new Error(`the installed hook is no longer ${version}`), { changed: true });
      }
      meta.files[name] = bytes !== null;
      if (bytes === null) continue;
      meta.modes[name] = lstatSync(src).mode & 0o777;
      writeFileSync(p.join(tmp, name), bytes, { mode: 0o600, flag: "wx" });
    }
    writeFileSync(p.join(tmp, "meta.json"), `${JSON.stringify(meta, null, 2)}\n`, { mode: 0o600, flag: "wx" });
    let older = null;
    if (lstatSync(paths.previous, { throwIfNoEntry: false })) {
      older = p.join(paths.versions, `previous-${randomBytes(6).toString("hex")}.tmp`);
      renameSync(paths.previous, older);
    }
    try { renameSync(tmp, paths.previous); } catch (e) {
      if (older) try { renameSync(older, paths.previous); } catch { /* swept by the next run */ }
      throw e;
    }
    return { meta, older };
  } catch (e) {
    try { rmSync(tmp, { recursive: true, force: true }); } catch { /* swept by the next run */ }
    throw e;
  }
}

// After a switch that was undone: versions/previous/ holds a copy of the pair
// that is installed again, so the pair kept before the switch (if any) takes
// its place back.
function unkeep(paths, older) {
  try {
    rmSync(paths.previous, { recursive: true, force: true });
    if (older) renameSync(older, paths.previous);
  } catch { /* swept by the next run */ }
}

function readPrevious(paths) {
  const meta = readSmallJson(paths.p.join(paths.previous, "meta.json"));
  if (!meta || !isVersion(meta.version) || !isObject(meta.files) || meta.files["govern.mjs"] !== true) return null;
  return meta;
}

const modeOf = (meta, name) => (Number.isInteger(meta.modes?.[name]) ? meta.modes[name] & 0o777 : 0o644);

// Puts the kept pair back, engine first. A file that was not there when the
// pair was kept is removed again. Reads everything before it writes anything.
function restorePrevious(ctx, meta) {
  const { paths } = ctx;
  const pair = {};
  for (const name of DESTS) {
    const bytes = meta.files[name] === true ? readRegular(paths.p.join(paths.previous, name)) : null;
    if (bytes === null && meta.files[name] === true) throw new Error(`kept ${name} is missing`);
    pair[name] = { bytes, mode: modeOf(meta, name) };
  }
  writePair(paths, pair);
}

function putBack(ctx, meta) {
  try {
    restorePrevious(ctx, meta);
    return true;
  } catch {
    return false;
  }
}

// Switches to the kept pair the way a download is switched to: the pair is
// put in place, the self-check is run on the installed path, and when the
// switch or the check fails the pair that was installed is written back.
// { ok: true }, or { ok: false, why, undone } where `undone` says the
// installed pair is as it was.
async function switchToKept(ctx, meta) {
  const { paths } = ctx;
  const was = {};
  try {
    for (const name of DESTS) {
      const path = paths.p.join(paths.dir, name);
      const bytes = readRegular(path);
      was[name] = { bytes, mode: bytes === null ? null : lstatSync(path).mode & 0o777 };
    }
  } catch (e) {
    return { ok: false, why: e?.message ?? "the installed pair is not readable", undone: true };
  }
  const undo = () => {
    try {
      writePair(paths, was);
      return true;
    } catch {
      return false;
    }
  };
  try { restorePrevious(ctx, meta); } catch (e) {
    return { ok: false, why: e?.message ?? "could not write the kept pair", undone: e?.touched ? undo() : true };
  }
  const after = await selfCheck(ctx, paths.hook, paths.dir);
  if (after.ok) return { ok: true };
  return { ok: false, why: `self-check after the switch: ${after.why}`, undone: undo() };
}

// ---- commands --------------------------------------------------------------

function finish(ctx, record, code = 0) {
  appendLog(ctx, record);
  return { code, from: record.from ?? null, to: record.to ?? null, result: record.result, detail: record.detail ?? null };
}

// Download, verify, self-check, keep, switch, check again. Every early return
// leaves the installed pair as it was.
async function install(ctx, { installed, channel, state, revoked, end }) {
  const { paths } = ctx;
  const { p } = paths;
  const newDir = p.join(paths.versions, `new-${channel.version}-${randomBytes(6).toString("hex")}`);
  try {
    mkdirSync(newDir, { mode: 0o700 });
    try { chmodSync(newDir, 0o700); } catch { /* best-effort */ }
  } catch (e) {
    return end("unwritable", { detail: e?.message });
  }
  try {
    const bytes = {};
    for (const name of DESTS) {
      const file = channel.files[name];
      let got;
      try { got = await getBytes(ctx, file.url, FILE_MAX_BYTES, FILE_TIMEOUT_MS); } catch (e) {
        return end("download_failed", { detail: `${name}: ${netWhy(e)}` });
      }
      if (!got.bytes) return end("download_failed", { detail: `${name}: ${got.why}` });
      if (sha256(got.bytes) !== file.sha256) return end("bad_checksum", { detail: name });
      writeFileSync(p.join(newDir, name), got.bytes, { mode: 0o600, flag: "wx" });
      bytes[name] = got.bytes;
    }
    const carried = bytes["govern.mjs"].toString("utf8").match(VERSION_IN_HOOK)?.[1] ?? null;
    if (carried !== channel.version) return end("version_mismatch", { detail: `the listed hook carries ${carried ?? "no version"}` });

    const before = await selfCheck(ctx, p.join(newDir, "govern.mjs"), newDir);
    if (!before.ok) return end("selfcheck_failed", { detail: before.why });

    let kept;
    let older;
    try { ({ meta: kept, older } = keepPrevious(ctx, installed.version)); } catch (e) {
      if (e?.changed) return end("installed_changed", { detail: e.message });
      return end("unwritable", { detail: `could not keep the installed pair (${e?.message})` });
    }
    try {
      writePair(paths, Object.fromEntries(DESTS.map((name) => [name, { bytes: bytes[name], mode: modeOf(kept, name) }])));
    } catch (e) {
      const restored = e?.touched ? putBack(ctx, kept) : true;
      if (restored) unkeep(paths, older);
      return end(restored ? "switch_failed" : "rollback_failed", { detail: e?.message });
    }

    const after = await selfCheck(ctx, paths.hook, paths.dir);
    if (!after.ok) {
      const restored = putBack(ctx, kept);
      if (restored) unkeep(paths, older);
      // A failed check would fail the same way on every run, so the version is
      // not tried again. A check that ran out of time may only mean a busy
      // machine: a later run tries again, POST_CHECK_TRIES times in all.
      const tries = after.timedOut ? (state.slow?.version === channel.version ? state.slow.count : 0) + 1 : POST_CHECK_TRIES;
      if (tries >= POST_CHECK_TRIES) {
        state.skip = channel.version;
        delete state.skipBy;
        delete state.slow;
      } else {
        state.slow = { version: channel.version, count: tries };
      }
      try { writeJson(paths.state, state); } catch { /* the log line still says what happened */ }
      return end(restored ? "rolled_back" : "rollback_failed", { detail: after.why });
    }
    // A version the hook loader marked is not the one to keep: the pair kept
    // before it, which the loader has been running, stays the kept pair.
    if (older && loaderSkip(paths) === installed.version) unkeep(paths, older);
    else if (older) try { rmSync(older, { recursive: true, force: true }); } catch { /* swept by the next run */ }
    delete state.skip;
    delete state.skipBy;
    delete state.slow;
    noteForLoader(paths, state, channel.version, revoked);
    try { writeJson(paths.state, state); } catch { /* written by a later run */ }
    return end("updated");
  } finally {
    try { rmSync(newDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 }); } catch { /* swept by the next run */ }
  }
}

// A machine on a revoked version goes back to its kept pair when that pair is
// a different, unrevoked version that passes the self-check where it is kept
// and again once installed. Returns { version } for the version now
// installed, null when the installed pair is as it was, or { stuck, to } when
// the switch failed and the installed pair could not be written back.
async function restoreForRevoked(ctx, revoked, from) {
  const { paths } = ctx;
  const meta = readPrevious(paths);
  if (!meta || meta.version === from || revoked.includes(meta.version)) return null;
  const check = await selfCheck(ctx, paths.p.join(paths.previous, "govern.mjs"), paths.previous);
  if (!check.ok) return null;
  const moved = await switchToKept(ctx, meta);
  if (moved.ok) return { version: meta.version };
  return moved.undone ? null : { stuck: moved.why, to: meta.version };
}

async function autoRunLocked(ctx, installed, config, end) {
  const { paths } = ctx;
  const from = installed.version;
  sweepPairTemps(ctx);
  try { ensureVersionsDir(paths); } catch (e) {
    return end("unwritable", { detail: e?.message });
  }

  let list;
  let sig;
  try {
    ctx.fetch ??= await networkFetch(ctx);
    list = await getBytes(ctx, MANIFEST_URL, LIST_MAX_BYTES, LIST_TIMEOUT_MS);
    if (!list.bytes) return end("fetch_failed", { detail: `release list: ${list.why}` });
    sig = await getBytes(ctx, SIGNATURE_URL, SIG_MAX_BYTES, LIST_TIMEOUT_MS);
    if (!sig.bytes) return end("fetch_failed", { detail: `signature: ${sig.why}` });
  } catch (e) {
    return end("unreachable", { detail: `${netWhy(e)}${ctx.direct ? "; acp-net.mjs was not found, so the proxy in ~/.acp/network.json was not used" : ""}` });
  }
  if (!signedBy(list.bytes, sig.bytes, ctx.keys)) return end("bad_signature");
  const manifest = parseManifest(list.bytes);
  if (!manifest) return end("bad_manifest");
  const expiry = expiryProblem(manifest.expires, ctx.now());
  if (expiry) return end(expiry.result, { detail: expiry.detail });

  const state = readState(paths);
  if (state.serial !== undefined && manifest.serial < state.serial) {
    return end("stale_serial", { detail: `serial ${manifest.serial} is below ${state.serial}` });
  }
  const canary = config.channel === "canary";
  const channelName = canary && manifest.channels.canary ? "canary" : "stable";
  const channel = manifest.channels[channelName];
  const to = channel.version;
  state.serial = manifest.serial;
  state.id ??= randomBytes(16).toString("hex");
  state.listed = { version: to, channel: channelName, serial: manifest.serial, at: new Date(ctx.now()).toISOString() };
  noteForLoader(paths, state, from, manifest.revoked);
  try { writeJson(paths.state, state); } catch (e) {
    return end("unwritable", { detail: e?.message });
  }

  const onRevoked = manifest.revoked.includes(from);
  if (!onRevoked && compareVersions(to, from) <= 0) return end("up_to_date", { to });
  // Paused stops every switch, the way back from a revoked version included.
  if (manifest.paused) return end("paused", { to });
  if (onRevoked) {
    const back = await restoreForRevoked(ctx, manifest.revoked, from);
    if (back?.version) {
      state.installed = back.version;
      try { writeJson(paths.state, state); } catch { /* written by a later run */ }
      return end("revoked_restored", { to: back.version });
    }
    if (back?.stuck) return end("rollback_failed", { to: back.to, detail: back.stuck });
    // No usable kept pair: the listed version is the way off, whatever the percentage.
  }
  if (manifest.revoked.includes(to)) return end("listed_revoked", { to });
  // A version the user left with --rollback is still the way off a revoked one.
  if (state.skip === to && !(onRevoked && state.skipBy === "user")) {
    return end("held", { to, detail: "this machine went back from this version" });
  }
  // The loader's marker holds the same way, and it too gives way on a revoked
  // version: the self-checks below still stand between the machine and a
  // version that cannot load.
  if (!onRevoked && loaderSkip(paths) === to) return end("held", { to, detail: "the hook loader could not load this version" });
  if (!onRevoked && !canary) {
    const bucket = rolloutBucket(state.id);
    if (bucket >= channel.percent) return end("not_in_rollout", { to, detail: `bucket ${bucket}, rollout ${channel.percent}%` });
  }
  return await install(ctx, { installed, channel, state, revoked: manifest.revoked, end: (result, extra = {}) => end(result, { to, ...extra }) });
}

async function autoRun(ctx) {
  const { paths } = ctx;
  let installed = readInstalled(paths);
  const end = (result, extra = {}) => finish(ctx, { from: installed.version, to: null, result, ...extra });
  if (!ctx.keys.length) return end("not_set_up");
  const config = readConfig(paths);
  if (!config) {
    const which = readConfigFile(paths.machineConfig) === null ? paths.machineConfig : paths.config;
    return end("bad_config", { detail: `${which} is not usable` });
  }
  // A stop that comes from the machine-wide file names that file in the log.
  const setBy = (key) => (config.from[key] === "machine" ? { detail: `set in ${paths.machineConfig}` } : {});
  if (!config.auto) return end("auto_off", setBy("auto"));
  if (config.pin) return end("pinned", { to: config.pin, ...setBy("pin") });
  if (!installed.version) return end("not_installed", { detail: installed.why });
  const lock = acquireLock(ctx);
  if (lock !== "held") return end(lock === "busy" ? "locked" : "unwritable");
  try {
    // Read again under the lock: another run may have switched the pair since.
    installed = readInstalled(paths);
    if (!installed.version) return end("not_installed", { detail: installed.why });
    return await autoRunLocked(ctx, installed, config, end);
  } catch (e) {
    return end("error", { detail: e?.message });
  } finally {
    releaseLock(ctx);
  }
}

async function rollback(ctx) {
  const { paths } = ctx;
  let from = readInstalled(paths).version;
  const end = (result, text, extra = {}, code = 1) => {
    ctx.out(text);
    return finish(ctx, { from, to: null, result, ...extra }, code);
  };
  const lock = acquireLock(ctx);
  if (lock !== "held") {
    return end(lock === "busy" ? "locked" : "unwritable", lock === "busy" ? "Another updater run is in progress. Nothing changed." : "~/.acp is not writable. Nothing changed.");
  }
  try {
    from = readInstalled(paths).version; // again, now that no other run can switch it
    const meta = readPrevious(paths);
    if (!meta) return end("no_previous", "No previous version is kept. Nothing changed.");
    const to = meta.version;
    const check = await selfCheck(ctx, paths.p.join(paths.previous, "govern.mjs"), paths.previous);
    if (!check.ok) return end("selfcheck_failed", `The kept version ${to} did not pass its self-check (${check.why}). Nothing changed.`, { to, detail: check.why });
    const moved = await switchToKept(ctx, meta);
    if (!moved.ok) {
      return end(
        moved.undone ? "switch_failed" : "rollback_failed",
        `Could not put back ${to} (${moved.why}). ${moved.undone ? "Nothing changed." : "The installed files could not be written back either."}`,
        { to, detail: moved.why },
      );
    }
    let note = "";
    if (from && from !== to) {
      // Otherwise the next automatic run would switch straight back.
      const state = readState(paths);
      state.skip = from;
      state.skipBy = "user";
      state.installed = to;
      delete state.slow;
      try {
        writeJson(paths.state, state);
        note = ` Automatic updates will not return to ${from}; a later version is still taken (--pin ${to} holds this one).`;
      } catch { /* the pair is back; only the note is lost */ }
    }
    return end("restored", `Put back ${to}${from ? ` (was ${from})` : ""}.${note}`, { to }, 0);
  } catch (e) {
    return end("error", `Rollback failed: ${e?.message}`, { detail: e?.message });
  } finally {
    releaseLock(ctx);
  }
}

// --auto on|off and --pin <version>|none: one key in ~/.acp/update.json.
function setConfig(ctx, key, value, result) {
  const { paths } = ctx;
  const from = readInstalled(paths).version;
  try {
    mkdirSync(paths.dir, { recursive: true, mode: 0o700 });
    const user = readConfigFile(paths.config) ?? {};
    if (value === null) delete user[key]; else user[key] = value;
    writeJson(paths.config, user);
  } catch (e) {
    ctx.out(`Could not write ${paths.config}: ${e?.message}`);
    return finish(ctx, { from, to: null, result: "unwritable", detail: e?.message }, 1);
  }
  const config = readConfig(paths);
  const said = key === "auto" ? `Automatic updates are ${value ? "on" : "off"}` : value === null ? "No version is pinned" : `Pinned to ${value}: automatic updates will not switch`;
  const overruled = config?.from?.[key] === "machine" || (!config && readConfigFile(paths.machineConfig) === null);
  ctx.out(`${said} in ${paths.config}.${overruled ? ` The machine-wide file ${paths.machineConfig} sets this too, and wins.` : ""}`);
  return finish(ctx, { from, to: key === "pin" ? value : null, result });
}

function status(ctx) {
  const { paths } = ctx;
  const installed = readInstalled(paths);
  const config = readConfig(paths);
  const state = readState(paths);
  const where = (key) => (config.from[key] === "machine" ? ` (set in ${paths.machineConfig})` : "");
  const lines = [];
  if (!ctx.keys.length) lines.push("Updates are not set up: this copy trusts no signing key, so it changes nothing.");
  lines.push(`installed: ${installed.version ?? `none (${installed.why})`}`);
  lines.push(`listed:    ${state.listed ? `${state.listed.version} (${state.listed.channel}, as of ${state.listed.at})` : "unknown (no release list accepted yet)"}`);
  if (config) {
    lines.push(`auto:      ${config.auto ? "on" : "off"}${where("auto")}`);
    lines.push(`pin:       ${config.pin ?? "none"}${where("pin")}`);
    lines.push(`channel:   ${config.channel}${where("channel")}`);
  } else {
    lines.push("auto:      off (an update.json file is not usable, so nothing is switched)");
    lines.push("pin:       unknown");
  }
  if (state.skip) lines.push(`held back: ${state.skip} (this machine went back from it)`);
  const unloadable = loaderSkip(paths);
  if (unloadable && unloadable !== state.skip) lines.push(`held back: ${unloadable} (the hook loader could not load it)`);
  lines.push(`last:      ${lastLogLine(paths) ?? "none"}`);
  ctx.out(lines.join("\n"));
  return { code: 0, from: installed.version, to: state.listed?.version ?? null, result: "status", detail: null };
}

const USAGE = "usage: acp-updater.mjs --auto-run | --status | --auto on|off | --pin <version>|none | --rollback";

// The command line, as a function. `opts` is for callers that carry their own
// home directory, and tests: home, trustedKeys, fetch, machineConfig, env
// (proxy variables and ProgramData), now, out, selfCheckMs. The command line
// passes none of them.
export async function runUpdater(argv = [], opts = {}) {
  const home = opts.home ?? homedir();
  const env = opts.env ?? process.env;
  const paths = updaterPaths(home, process.platform, env);
  if (opts.machineConfig) paths.machineConfig = opts.machineConfig;
  const ctx = {
    home, env, paths,
    keys: (opts.trustedKeys ?? TRUSTED_KEYS).map(keyObject).filter(Boolean),
    fetch: opts.fetch ?? null,
    now: opts.now ?? Date.now,
    out: opts.out ?? ((text) => process.stdout.write(`${text}\n`)),
    selfCheckMs: opts.selfCheckMs ?? SELF_CHECK_MS,
  };
  const [command, value] = argv;
  if (command === "--auto-run" && argv.length === 1) {
    try { return await autoRun(ctx); } catch (e) {
      return finish(ctx, { from: null, to: null, result: "error", detail: e?.message });
    }
  }
  if (command === "--status" && argv.length === 1) return status(ctx);
  if (command === "--rollback" && argv.length === 1) return await rollback(ctx);
  if (command === "--auto" && argv.length === 2 && (value === "on" || value === "off")) {
    return setConfig(ctx, "auto", value === "on", value === "on" ? "set_auto_on" : "set_auto_off");
  }
  if (command === "--pin" && argv.length === 2 && (value === "none" || isVersion(value))) {
    return setConfig(ctx, "pin", value === "none" ? null : value, value === "none" ? "clear_pin" : "set_pin");
  }
  ctx.out(USAGE);
  return { code: 2, from: null, to: null, result: "usage", detail: null };
}

function isMain() {
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isMain()) {
  let code = 0;
  try { code = (await runUpdater(process.argv.slice(2))).code; } catch { /* a failed update is never an error for the caller */ }
  process.exitCode = code;
}
