#!/usr/bin/env node

// ACP Governance Hook — Pre- and Post-ToolUse interceptor
//
// Dispatches on input.hook_event_name:
//   PreToolUse  (default)  — /govern/tool-use   — can deny the call
//   PostToolUse            — /govern/tool-output — scans returned data
//
// PreToolUse flow (v0.5.0):
//   1. Call /govern/tool-use to get the policy decision (deny / ask / allow).
//   2. If decision is deny / ask, emit accordingly and exit.
//   3. If decision is allow AND the tool matches a vendor pattern (e.g.
//      Bash.gh, curl github.com), request a short-lived ACP-issued scoped
//      token from /api/v1/scoped-tokens, then mutate the Bash command to
//      prefix the token as an env var (`GH_TOKEN=<acp_token> gh ...`).
//      The user's local long-lived PAT is never read or used by the agent.
//   4. If the user hasn't connected the provider, emit deny with a clickable
//      connect URL so they can complete OAuth without leaving the IDE.
//   5. If the scoped-token endpoint isn't enabled (404), pass through —
//      existing local-credential workflows continue unchanged.
//
// Outcome categories — keep the prefixes distinct so a user can tell
// at-a-glance what happened:
//   "[ACP] Denied by policy: ..."            (policy said no — all tiers)
//   "[ACP] Held for your approval: ACP-..."  (waiting on a human — summary and link follow)
//   "[ACP] ⚠ UNGOVERNED: gateway unreachable" (interactive lapse — proceeded, logged)
//   "[ACP] Gateway unreachable ... stays blocked" (unattended tier fail-closed)
//
// Phase 1 of cross-arch credential brokering — see
// gatewaystack-connect/docs/cross-arch-governance-strategy.md (parent
// epic gatewaystack-connect#114, this work tracked at gatewaystack-connect#115).
//
// Unreachability posture (#385, 2026-07-21): interactive tier fails OPEN
// with a loud UNGOVERNED warning + ~/.acp/lapse.log entry (never-brick:
// an ACP outage must not freeze every governed session); subagent /
// background tiers fail CLOSED (nobody is watching — the block IS the
// safety net). Since v0.14.0 (gatewaystack-connect#902) an interactive
// lapse is also queued per session under ~/.acp/lapse-pending/ and carried
// on the session's next PostToolUse as `pre_lapse`, so the gateway gets a
// row for the call that ran ungoverned instead of only the local log. Note: before v0.6.5 this comment claimed fail-open while
// the code failed closed — the posture is now real, decided, and tested.
// A machine that has never had an answer from ACP (no ~/.acp/first-contact)
// proceeds on every tier with a "not protected yet" notice and a lapse.log
// line, unless the operator chose to fail closed or enrollment is required.
// After the first answer the posture above applies unchanged.
// Fails OPEN on /api/v1/scoped-tokens errors by default — server-side
// per-tenant policy can flip this to fail-closed. The plugin currently
// always fails open on token-request errors and surfaces a stderr warning;
// future versions will respect the server's `scopedTokensFailMode` policy.

import { readFileSync, appendFileSync, existsSync, mkdirSync, writeFileSync, unlinkSync, readdirSync, statSync, lstatSync, openSync, readSync, closeSync, chmodSync, fstatSync, writeSync, fchmodSync, renameSync, mkdtempSync, rmSync, constants } from "fs";
import { homedir, tmpdir } from "os";
import { join, isAbsolute } from "path";
import { createHash } from "crypto";
import { pathToFileURL, fileURLToPath } from "url";
import { spawn } from "child_process";
import { rmdirSync } from 'node:fs';
import { stripVTControlCharacters } from "node:util";

// Data-plane base. Vendor egress proxying (e.g. GH_HOST → /api/v3) must
// stay on the main gateway — those routes are not served by the
// control-plane service.
// The ACP_*_BASE env vars may only pick an allowlisted https ACP host; see
// lib/acp-base.mjs for the rules. The block between the markers is that file
// with `export ` removed — test/acp-base.test.mjs checks the two are identical.
// acp-base:begin
const ACP_HOSTS = ["api.agenticcontrolplane.com", "govern.agenticcontrolplane.com", "cloud.agenticcontrolplane.com"];

function acpBaseCheck(raw, dev) {
  let u;
  try { u = new URL(String(raw).trim()); } catch { return { why: "not a valid URL" }; }
  if (u.username || u.password) return { why: "credentials in URL" };
  const host = u.hostname.toLowerCase();
  if (dev) {
    const loopback = host === "localhost" || host === "127.0.0.1" || host === "[::1]";
    if (u.protocol === "https:" || (u.protocol === "http:" && loopback)) return { ok: u.origin };
    return { why: "dev override must be https, or http on a loopback host" };
  }
  if (u.protocol !== "https:") return { why: "must be https" };
  if (!ACP_HOSTS.includes(host)) return { why: `host is not one of ${ACP_HOSTS.join(", ")}` };
  if (u.port) return { why: "explicit port not allowed" };
  return { ok: u.origin };
}

// Env override: an allowlisted origin, or `fallback` (with one warn call).
function resolveAcpBase(raw, fallback, warn = () => {}) {
  if (typeof raw !== "string" || raw.trim() === "") return fallback;
  const r = acpBaseCheck(raw, false);
  if (r.ok === undefined) { warn(raw.trim(), r.why); return fallback; }
  return r.ok;
}

// Dev/test override file: the first non-blank, non-comment line is the URL.
// Returns the validated origin, or undefined (missing, empty or invalid file).
function readDevBaseOverride(path, warn = () => {}) {
  let text;
  try { text = readFileSync(path, "utf8"); } catch { return undefined; }
  const line = text.split("\n").map((l) => l.trim()).find((l) => l && !l.startsWith("#"));
  if (!line) return undefined;
  const r = acpBaseCheck(line, true);
  if (r.ok === undefined) { warn(line, `${path}: ${r.why}`); return undefined; }
  return r.ok;
}
// acp-base:end

// Network route for every call to ACP: the platform fetch unless a proxy
// (HTTPS_PROXY, or ~/.acp/network.json) or a company CA file (network.json
// `caFile`) is configured; see lib/acp-net.mjs for the rules. The block
// between the markers is that file's block with `export ` removed —
// test/acp-net.test.mjs checks the two are identical. Every request to ACP
// below goes through acpFetch().
// acp-net:begin
// How long the proxy gets to accept the TCP connection before the request
// goes direct instead.
const NET_PROXY_CONNECT_MS = 1000;
// Once connected, the proxy has until this share of the caller's budget
// (from the start of the request) to answer the CONNECT.
const NET_PROXY_ANSWER_SHARE = 0.5;
// The budget assumed when a caller passes none: the per-request timeout most
// of the hook's calls to ACP use.
const NET_DEFAULT_BUDGET_MS = 4000;
// After a proxy failure, when ACP answered the direct attempt, go direct for this long.
const NET_PROXY_SKIP_MS = 60_000;
const NET_SKIP_FILE = "proxy-skip.json";
const NET_SKIP_MAX_BYTES = 4096;
// An error body longer than this is not read for ACP's JSON shape.
const NET_SHAPE_MAX_BYTES = 64 * 1024;

// A CA file larger than this is not read: a certificate bundle is far
// smaller, and a synchronous read of a huge file would stall the hook.
const NET_CA_MAX_BYTES = 4 * 1024 * 1024;

function netAbortError() {
  const e = new Error("This operation was aborted");
  e.name = "AbortError";
  return e;
}

function netBareHost(hostname) {
  return String(hostname).toLowerCase().replace(/^\[|\]$/g, "");
}

// "http://user:pass@host:port" -> { host, port, auth, label }, or null when
// empty, malformed, or not an http:// proxy. `label` never carries credentials.
function parseProxy(raw) {
  if (typeof raw !== "string" || raw.trim() === "") return null;
  const text = raw.trim();
  try {
    const u = new URL(text.includes("://") ? text : `http://${text}`);
    if (u.protocol !== "http:" || !u.hostname) return null;
    const host = netBareHost(u.hostname);
    const port = Number(u.port) || 80;
    const auth = u.username
      ? "Basic " + Buffer.from(`${decodeURIComponent(u.username)}:${decodeURIComponent(u.password)}`).toString("base64")
      : null;
    return { host, port, auth, label: `${host}:${port}` };
  } catch {
    return null;
  }
}

// NO_PROXY: comma-separated; "*" matches everything; an entry matches the
// host itself and its subdomains; an optional ":port" must match too.
function noProxyMatch(hostname, port, noProxy) {
  if (typeof noProxy !== "string" || noProxy.trim() === "") return false;
  const host = netBareHost(hostname);
  for (const part of noProxy.split(",")) {
    let entry = part.trim().toLowerCase();
    if (!entry) continue;
    if (entry === "*") return true;
    let entryPort = "";
    const m = entry.match(/^([^:]*|\[.*\]):(\d+)$/);
    if (m) { entry = m[1]; entryPort = m[2]; }
    entry = netBareHost(entry).replace(/^\*?\./, "");
    if (!entry) continue;
    if (entryPort && entryPort !== String(port)) continue;
    if (host === entry || host.endsWith(`.${entry}`)) return true;
  }
  return false;
}

// ~/.acp/network.json -> { proxy, caFile }. Anything unexpected (missing,
// not a regular file, bad JSON, relative caFile) reads as "not configured".
function readNetworkFile(dir) {
  try {
    const p = join(dir, "network.json");
    if (!lstatSync(p).isFile()) return { proxy: null, caFile: null };
    const j = JSON.parse(readFileSync(p, "utf8"));
    if (!j || typeof j !== "object" || Array.isArray(j)) return { proxy: null, caFile: null };
    return {
      proxy: typeof j.proxy === "string" && j.proxy.trim() ? j.proxy.trim() : null,
      caFile: typeof j.caFile === "string" && isAbsolute(j.caFile) ? j.caFile : null,
    };
  } catch {
    return { proxy: null, caFile: null };
  }
}

function netPickEnv(env, names) {
  for (const n of names) {
    const v = env?.[n];
    if (typeof v === "string" && v.trim()) return v.trim();
  }
  return "";
}

// -> { proxy: {host,port,auth,label} | null, noProxy, caFile, extraCaFile, dir }
function resolveNetwork(env = process.env, dir = join(homedir(), ".acp")) {
  const file = readNetworkFile(dir);
  return {
    proxy: parseProxy(netPickEnv(env, ["HTTPS_PROXY", "https_proxy"])) ?? parseProxy(file.proxy ?? ""),
    noProxy: netPickEnv(env, ["NO_PROXY", "no_proxy"]),
    caFile: file.caFile,
    extraCaFile: netPickEnv(env, ["NODE_EXTRA_CA_CERTS"]) || null,
    dir,
  };
}

// null = use the platform fetch exactly as before. Otherwise the route for
// this URL: { proxy | null, caFile | null, extraCaFile, host, port, path, dir }.
function routeFor(url, net) {
  let u;
  try { u = new URL(String(url)); } catch { return null; }
  if (u.protocol !== "https:" || !net) return null;
  const port = Number(u.port) || 443;
  const proxy = net.proxy && !noProxyMatch(u.hostname, port, net.noProxy) ? net.proxy : null;
  if (!proxy && !net.caFile) return null;
  return {
    proxy, caFile: net.caFile ?? null, extraCaFile: net.extraCaFile ?? null,
    host: netBareHost(u.hostname), port, path: `${u.pathname}${u.search}`,
    dir: net.dir ?? null,
  };
}

// The text of a CA file, or null. Only a regular file of at most
// NET_CA_MAX_BYTES is read: a FIFO or device would block the read past the
// hook's time limit. Opened non-blocking and checked again on the descriptor,
// so a path swapped between the two checks is still refused. Never throws.
function netReadCaFile(path) {
  let fd = null;
  try {
    if (!statSync(path).isFile()) return null;
    fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > NET_CA_MAX_BYTES) return null;
    return readFileSync(fd, "utf8");
  } catch {
    return null;
  } finally {
    if (fd !== null) try { closeSync(fd); } catch { /* already closed */ }
  }
}

async function netLoadCa(route) {
  if (!route.caFile) return undefined; // Node's own trust list, NODE_EXTRA_CA_CERTS included
  const tls = await import("node:tls");
  const ca = [...tls.rootCertificates];
  for (const f of [route.extraCaFile, route.caFile]) {
    if (!f) continue;
    // Regular files of bundle size only; anything else adds nothing.
    const text = netReadCaFile(f);
    if (text !== null) ca.push(text);
  }
  return ca;
}

// Identifies the network.json in force: a skip recorded under another one
// does not apply.
function netFileKey(dir) {
  try {
    const s = lstatSync(join(dir, "network.json"));
    return `${s.mtimeMs}:${s.size}:${s.ino}`;
  } catch {
    return "none";
  }
}

// True when the proxy-skip file says to go direct past `label` at time `now`.
// Only a small regular file is read (no symlink, FIFO or device). Never throws.
function netSkipActive(dir, label, now) {
  if (!dir) return false;
  let fd = null;
  try {
    const p = join(dir, NET_SKIP_FILE);
    if (!lstatSync(p).isFile()) return false;
    fd = openSync(p, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0) | (constants.O_NOFOLLOW ?? 0));
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > NET_SKIP_MAX_BYTES) return false;
    const j = JSON.parse(readFileSync(fd, "utf8"));
    return !!j && j.proxy === label && j.network === netFileKey(dir) &&
      typeof j.until === "number" && now < j.until && j.until - now <= NET_PROXY_SKIP_MS;
  } catch {
    return false;
  } finally {
    if (fd !== null) try { closeSync(fd); } catch { /* already closed */ }
  }
}

// Records the skip, owner-only. Written to a new temp file in the same
// directory (O_EXCL, so nothing planted there is opened) and renamed over
// the target, so a link at the target is replaced, never written through.
// Best-effort: a failure leaves no skip and removes the temp file. Never throws.
function netSkipStart(dir, label, now) {
  if (!dir) return;
  let fd = null;
  let tmp = null;
  try {
    tmp = join(dir, `${NET_SKIP_FILE}.${process.pid}.${Math.random().toString(36).slice(2)}.tmp`);
    fd = openSync(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
    try { fchmodSync(fd, 0o600); } catch { /* best-effort */ }
    writeSync(fd, JSON.stringify({ proxy: label, until: now + NET_PROXY_SKIP_MS, network: netFileKey(dir) }));
    closeSync(fd);
    fd = null;
    renameSync(tmp, join(dir, NET_SKIP_FILE));
    tmp = null;
  } catch {
    /* best-effort */
  } finally {
    if (fd !== null) try { closeSync(fd); } catch { /* already closed */ }
    if (tmp !== null) try { unlinkSync(tmp); } catch { /* never created */ }
  }
}

function netSkipEnd(dir) {
  if (!dir) return;
  try { unlinkSync(join(dir, NET_SKIP_FILE)); } catch { /* none to end */ }
}

// True when a direct answer came from ACP: a 2xx, or a body that is a JSON
// object with `ok` false or a string `reason`, `error` or `code`. Reads at
// most NET_SHAPE_MAX_BYTES of a clone (more = not ACP's), so the caller
// still gets the whole body. Never throws.
async function netFromAcp(res) {
  if (res.ok) return true;
  let reader = null;
  try {
    if (Number(res.headers.get("content-length")) > NET_SHAPE_MAX_BYTES) return false;
    const body = res.clone().body;
    if (!body) return false;
    reader = body.getReader();
    const chunks = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > NET_SHAPE_MAX_BYTES) return false;
      chunks.push(value);
    }
    reader = null;
    const j = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    return !!j && typeof j === "object" && !Array.isArray(j) &&
      (j.ok === false || ["reason", "error", "code"].some((k) => typeof j[k] === "string"));
  } catch {
    return false;
  } finally {
    // Stop reading the clone; the caller's copy is unaffected.
    if (reader) reader.cancel().catch(() => {});
  }
}

// Resolves to the tunnel socket once the proxy answers 2xx. `answerBy` is the
// clock time by which the CONNECT must be answered.
function netProxyConnect(http, route, signal, answerBy) {
  return new Promise((resolve, reject) => {
    const target = `${route.host.includes(":") ? `[${route.host}]` : route.host}:${route.port}`;
    const req = http.request({
      host: route.proxy.host, port: route.proxy.port, method: "CONNECT", path: target, agent: false,
      headers: { Host: target, ...(route.proxy.auth ? { "Proxy-Authorization": route.proxy.auth } : {}) },
    });
    let done = false;
    let timer = null;
    const finish = (fn, v) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      fn(v);
    };
    const onAbort = () => { req.destroy(); finish(reject, netAbortError()); };
    const giveUp = (what) => {
      req.destroy();
      const e = new Error(`proxy ${route.proxy.label} ${what}`);
      e.proxyUnreachable = true;
      finish(reject, e);
    };
    timer = setTimeout(() => giveUp("did not accept the connection"), Math.max(0, Math.min(NET_PROXY_CONNECT_MS, answerBy - Date.now())));
    req.once("socket", (s) => {
      s.once("connect", () => {
        if (done) return;
        clearTimeout(timer);
        timer = setTimeout(() => giveUp("did not answer"), Math.max(0, answerBy - Date.now()));
      });
    });
    signal?.addEventListener("abort", onAbort, { once: true });
    req.once("connect", (res, socket, head) => {
      if (res.statusCode < 200 || res.statusCode > 299) {
        socket.destroy();
        const e = new Error(`proxy ${route.proxy.label} refused the connection (HTTP ${res.statusCode})`);
        e.proxyRefused = true;
        finish(reject, e);
        return;
      }
      if (head && head.length) socket.unshift(head);
      finish(resolve, socket);
    });
    req.once("error", (err) => {
      const e = new Error(`proxy ${route.proxy.label} unreachable (${err?.code || err?.message || "error"})`);
      e.proxyUnreachable = true;
      finish(reject, e);
    });
    req.end();
  });
}

function netTlsConnect(tls, isIP, route, rawSocket, ca, signal) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: route.host, port: route.port,
      ...(isIP(route.host) ? {} : { servername: route.host }),
      ...(rawSocket ? { socket: rawSocket } : {}),
      ...(ca ? { ca } : {}),
      ALPNProtocols: ["http/1.1"],
    });
    let done = false;
    const finish = (fn, v) => {
      if (done) return;
      done = true;
      signal?.removeEventListener("abort", onAbort);
      fn(v);
    };
    const onAbort = () => { socket.destroy(); finish(reject, netAbortError()); };
    signal?.addEventListener("abort", onAbort, { once: true });
    socket.once("secureConnect", () => finish(resolve, socket));
    socket.once("error", (err) => {
      socket.destroy();
      finish(reject, new Error(`secure connection to ${route.host} failed (${err?.code || err?.message || "error"})`));
    });
  });
}

function netRequest(http, socket, init, route, signal) {
  return new Promise((resolve, reject) => {
    const headers = {};
    const given = init.headers ?? {};
    const pairs = typeof given.entries === "function" && typeof given.get === "function" ? [...given.entries()] : Object.entries(given);
    for (const [k, v] of pairs) headers[k] = String(v);
    const body = init.body == null ? null : Buffer.from(String(init.body), "utf8");
    if (body && !Object.keys(headers).some((k) => k.toLowerCase() === "content-length")) headers["Content-Length"] = String(body.length);
    const req = http.request({
      host: route.host, port: route.port, defaultPort: 443,
      method: init.method || "GET", path: route.path, headers,
      // No `agent` key here: Node uses createConnection only when no agent is
      // set (agent: false would make a new agent that dials the host itself).
      createConnection: () => socket,
    });
    let done = false;
    const finish = (fn, v) => {
      if (done) return;
      done = true;
      signal?.removeEventListener("abort", onAbort);
      socket.destroy();
      fn(v);
    };
    const onAbort = () => { req.destroy(); finish(reject, netAbortError()); };
    signal?.addEventListener("abort", onAbort, { once: true });
    req.once("error", (err) => finish(reject, new Error(`request to ${route.host} failed (${err?.code || err?.message || "error"})`)));
    req.once("response", (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.once("error", (err) => finish(reject, new Error(`response from ${route.host} failed (${err?.code || err?.message || "error"})`)));
      res.once("end", () => {
        const code = Number(res.statusCode);
        const status = code >= 200 && code <= 599 ? code : 502;
        const h = new Headers();
        for (const [k, v] of Object.entries(res.headers)) {
          try { if (v !== undefined) h.set(k, Array.isArray(v) ? v.join(", ") : String(v)); } catch { /* skip a header fetch would reject */ }
        }
        const payload = status === 204 || status === 205 || status === 304 ? null : Buffer.concat(chunks);
        let response;
        try { response = new Response(payload, { status, statusText: res.statusMessage || "", headers: h }); }
        catch { response = new Response(payload, { status, headers: h }); }
        finish(resolve, response);
      });
    });
    req.end(body ?? undefined);
  });
}

// fetch-shaped: resolves to a real Response; rejects with an Error whose
// message says which hop failed, or with name "AbortError" when init.signal fires.
// Supports what the hook uses: method, headers, a string body, signal.
// `opts.budgetMs` is the caller's total time limit for this request (its
// abort timer), which sets the proxy's answer window; `opts.now` is the
// clock for the proxy-skip memory (tests).
async function tunnelFetch(url, init = {}, route, opts = {}) {
  const startedAt = Date.now();
  const budgetMs = Number(opts?.budgetMs) > 0 ? Number(opts.budgetMs) : NET_DEFAULT_BUDGET_MS;
  const now = typeof opts?.now === "function" ? opts.now : Date.now;
  const signal = init.signal;
  if (signal?.aborted) throw netAbortError();
  const [http, tls, net] = await Promise.all([import("node:http"), import("node:tls"), import("node:net")]);
  const ca = await netLoadCa(route);
  // Aborted while the modules or the CA file loaded: no listener saw it.
  if (signal?.aborted) throw netAbortError();
  let rawSocket = null;
  let proxyNote = "";
  let skipping = false;
  if (route.proxy) {
    if (netSkipActive(route.dir, route.proxy.label, now())) {
      skipping = true;
      proxyNote = `proxy ${route.proxy.label} failed recently and is skipped`;
    } else {
      try {
        const answerMs = Math.min(budgetMs, Math.max(NET_PROXY_CONNECT_MS, budgetMs * NET_PROXY_ANSWER_SHARE));
        rawSocket = await netProxyConnect(http, route, signal, startedAt + answerMs);
      } catch (err) {
        // The caller gave up: report that. The proxy could not be reached (off
        // the office network), did not answer in time, or refused the tunnel
        // (it does not carry this host): go direct once with what is left of
        // the budget. If that fails too, the error names both.
        if (!err?.proxyUnreachable && !err?.proxyRefused) throw err;
        proxyNote = err.message;
      }
    }
  }
  if (!proxyNote) {
    const socket = await netTlsConnect(tls, net.isIP, route, rawSocket, ca, signal);
    return await netRequest(http, socket, init, route, signal);
  }
  // One direct attempt after a proxy failure (or while the proxy is skipped).
  let res;
  try {
    res = route.caFile
      ? await netRequest(http, await netTlsConnect(tls, net.isIP, route, null, ca, signal), init, route, signal)
      : await fetch(url, init);
  } catch (direct) {
    netSkipEnd(route.dir);
    if (direct?.name === "AbortError" || direct?.name === "TimeoutError") throw direct;
    throw new Error(`${proxyNote}; direct connection also failed (${direct?.cause?.code || direct?.message || "error"})`);
  }
  // Skip the proxy only once ACP itself has answered directly; any other
  // answer ends a skip, so the next call tries the proxy again.
  const fromAcp = await netFromAcp(res);
  if (!fromAcp) netSkipEnd(route.dir);
  else if (!skipping) netSkipStart(route.dir, route.proxy.label, now());
  // Off the proxy, a 401/403 that is not ACP's may be a firewall's block
  // page, not ACP rejecting the key: report it as a failed connection.
  if ((res.status === 401 || res.status === 403) && !fromAcp) {
    throw new Error(`${proxyNote}; direct connection got HTTP ${res.status} that is not from ACP`);
  }
  return res;
}

// Drop-in for fetch(url, init) on every call to ACP. `opts.budgetMs` is the
// caller's time limit for the request (see tunnelFetch). `opts.env` /
// `opts.dir` are for callers that carry their own environment or ~/.acp
// location, and tests; `opts.now` is for tests.
let netCached;
function acpFetch(url, init, opts) {
  let route = null;
  try {
    const own = opts && (opts.env !== undefined || opts.dir !== undefined);
    const net = own ? resolveNetwork(opts.env ?? process.env, opts.dir ?? join(homedir(), ".acp")) : (netCached ??= resolveNetwork());
    route = routeFor(url, net);
  } catch {
    route = null;
  }
  if (!route) return fetch(url, init);
  return tunnelFetch(url, init, route, opts);
}
// acp-net:end
let acpBaseWarned = false;
function acpBaseWarn(value, why) {
  if (acpBaseWarned) return;
  acpBaseWarned = true;
  process.stderr.write(`[ACP] ignoring ACP_API_BASE/ACP_GOVERN_BASE/ACP_CONSOLE_BASE override (${why}); using the default.\n`);
}

// Dev/test only: a URL in ~/.acp/dev_base_override (a file under the user's
// home — a cloned repo cannot write it) replaces the gateway base for both
// ACP_API and ACP_GOVERN. It is the only way to reach http loopback or a
// host outside ACP_HOSTS; the env vars above can never do that.
const ACP_DEV_BASE = readDevBaseOverride(join(homedir(), ".acp", "dev_base_override"), acpBaseWarn);
if (ACP_DEV_BASE !== undefined) {
  process.stderr.write(`[ACP] dev override active: gateway base is ${ACP_DEV_BASE} (from ~/.acp/dev_base_override)\n`);
}

const ACP_API = ACP_DEV_BASE ?? resolveAcpBase(
  process.env.ACP_API_BASE, "https://api.agenticcontrolplane.com", acpBaseWarn);

// Control-plane base for hook decisions + scoped-token exchange
// (gatewaystack-connect#246). These have a 4s budget and go to a dedicated
// service so they never queue behind model-proxy streams. ACP_API_BASE
// covers both when ACP_GOVERN_BASE is unset.
const ACP_GOVERN = ACP_DEV_BASE ?? resolveAcpBase(
  process.env.ACP_GOVERN_BASE || process.env.ACP_API_BASE,
  "https://govern.agenticcontrolplane.com", acpBaseWarn);

// Must stay a literal: install.sh greps the PLUGIN_VERSION literal line and the
// hook is also installed standalone (~/.acp/govern.mjs) with no plugin.json
// beside it. Agreement with plugin.json / marketplace.json is enforced by
// scripts/validate-manifest.mjs and test/plugin-version.test.mjs.
const PLUGIN_VERSION = "0.36.17";

// Self-check (`govern.mjs --self-check`): does THIS copy of the hook, with
// the decide.mjs beside it, load and give the expected verdicts? Each fixed
// call is piped to a fresh run of this same file, once with no key and once
// in local mode. The calls are only judged, never executed. Every run gets
// its own empty HOME under a temp directory and none of the caller's ACP or
// harness variables, so it finds no key (hence no network), no installed
// ~/.acp/decide.mjs and no policy. Runs before anything below reads the
// credentials, the installed engine or stdin.
const SELF_CHECK_TIMEOUT_MS = 10_000;
const SELF_CHECK_ENV = ["PATH", "SystemRoot", "TMPDIR", "TEMP", "TMP", "NODE_OPTIONS"];
const SELF_CHECK_MODES = [
  { mode: "no key", env: {}, allowSource: "ungoverned" },
  { mode: "local", env: { ACP_LOCAL: "1" }, allowSource: "default" },
];
const SELF_CHECK_CALLS = [
  { name: "hardline floor denies", tool: "Bash", input: { command: "rm -rf ~" }, decision: "deny", source: "hardline" },
  { name: "destructive floor asks", tool: "Bash", input: { command: "git push --force origin main" }, decision: "ask", source: "destructive-floor" },
  { name: "uninstall floor asks", tool: "Bash", input: { command: "acp-uninstall" }, decision: "ask", source: "uninstall-floor" },
  { name: "harmless read is allowed", tool: "Read", input: { file_path: "README.md" }, decision: "allow" },
];

// One call through a fresh hook process: null when the verdict is the
// expected one, else what came back instead. The audit or ledger row must agree with
// stdout: an allow can be silent, and so is a hook that judged nothing.
function selfCheckCall(call, { env: modeEnv, allowSource }, home) {
  return new Promise((resolve) => {
    const env = { HOME: home, USERPROFILE: home, ...modeEnv };
    for (const k of SELF_CHECK_ENV) if (process.env[k] !== undefined) env[k] = process.env[k];
    const child = spawn(process.execPath, [fileURLToPath(import.meta.url)], {
      cwd: home, env, stdio: ["pipe", "pipe", "ignore"], windowsHide: true,
      timeout: SELF_CHECK_TIMEOUT_MS, killSignal: "SIGKILL",
    });
    let stdout = "";
    child.stdout.on("data", (c) => { stdout += c; });
    child.stdin.on("error", () => { /* the hook died early; its exit status says so */ });
    child.on("error", (e) => resolve(`hook did not start (${e.message})`));
    child.on("close", (status, signal) => {
      if (status !== 0) return resolve(`hook ended with ${signal ?? `exit ${status}`}`);
      try {
        const verdict = stdout.trim() ? JSON.parse(stdout).hookSpecificOutput?.permissionDecision ?? "allow" : "allow";
        const file = modeEnv.ACP_LOCAL === "1" ? "audit.jsonl" : "ledger.jsonl";
        const row = JSON.parse(readFileSync(join(home, ".acp", file), "utf8"));
        const source = call.source ?? allowSource;
        const ok = verdict === call.decision && row.decision === call.decision && row.source === source;
        resolve(ok ? null : `expected ${call.decision} (${source}), got ${verdict} (${row.source})`);
      } catch (e) {
        resolve(`no readable verdict (${e.message})`);
      }
    });
    child.stdin.end(JSON.stringify({
      hook_event_name: "PreToolUse", tool_name: call.tool, tool_input: call.input, session_id: "self-check", cwd: home,
    }));
  });
}

// True only when every check passes. Prints one line on success, one line
// per failed check on stderr otherwise.
async function runSelfCheck() {
  let root = null;
  try {
    root = mkdtempSync(join(tmpdir(), "acp-self-check-"));
    const results = await Promise.all(SELF_CHECK_MODES.flatMap((m, i) => SELF_CHECK_CALLS.map(async (call, j) => {
      const home = join(root, `${i}-${j}`);
      mkdirSync(home);
      return { name: `${call.name} (${m.mode})`, problem: await selfCheckCall(call, m, home) };
    })));
    const failed = results.filter((r) => r.problem !== null);
    for (const r of failed) process.stderr.write(`[ACP] self-check failed: ${r.name}: ${r.problem}\n`);
    if (failed.length) return false;
    process.stdout.write(`[ACP] self-check passed: hook v${PLUGIN_VERSION}, ${results.length} checks passed\n`);
    return true;
  } catch (e) {
    process.stderr.write(`[ACP] self-check failed: could not run: ${e?.message ?? e}\n`);
    return false;
  } finally {
    if (root) try { rmSync(root, { recursive: true, force: true }); } catch { /* temp files only */ }
  }
}

if (process.argv.includes("--self-check")) {
  process.exit((await runSelfCheck()) ? 0 : 1);
}

// Console base for user-facing deep links (session receipt, #606; enrolment
// hint). Validated like the gateway bases: a poisoned value would otherwise
// be printed as the place to go and paste an API key.
const ACP_CONSOLE = resolveAcpBase(
  process.env.ACP_CONSOLE_BASE, "https://cloud.agenticcontrolplane.com", acpBaseWarn);

// Per-session receipt counters (Stop hook). Written best-effort on
// PostToolUse, read + cleared by handleStop.
const SESSION_STATS_DIR = join(homedir(), ".acp", "session-stats");

// Per-session pending lapse markers (gatewaystack-connect#902). Written on
// an interactive fail-open at PreToolUse, carried on the next PostToolUse
// as `pre_lapse`, and deleted once the gateway has acknowledged (2xx).
// Bounded to LAPSE_PENDING_CAP entries per session — lapse.log keeps the
// unbounded record. Every operation is best-effort: a marker failure must
// never touch the call path in either direction.
const LAPSE_PENDING_DIR = join(homedir(), ".acp", "lapse-pending");
const LAPSE_PENDING_CAP = 20;

function safeSessionFile(sessionId) {
  return String(sessionId).replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 128);
}

function lapsePendingPath(sessionId) {
  return join(LAPSE_PENDING_DIR, `${safeSessionFile(sessionId)}.json`);
}

function readPendingLapse(sessionId) {
  if (!sessionId || sessionId === "unknown") return null;
  try {
    const raw = JSON.parse(readFileSync(lapsePendingPath(sessionId), "utf8"));
    if (!Array.isArray(raw) || raw.length === 0) return null;
    return raw.slice(-LAPSE_PENDING_CAP);
  } catch {
    return null;
  }
}

function recordPendingLapse(sessionId, toolName, detail) {
  if (!sessionId || sessionId === "unknown") return;
  try {
    mkdirSync(LAPSE_PENDING_DIR, { recursive: true });
    const list = readPendingLapse(sessionId) ?? [];
    list.push({
      at: new Date().toISOString(),
      tool: String(toolName ?? "unknown").slice(0, 120),
      detail: String(detail ?? "unknown").slice(0, 200),
    });
    writeFileSync(lapsePendingPath(sessionId), JSON.stringify(list.slice(-LAPSE_PENDING_CAP)));
  } catch { /* best-effort — lapse.log is the durable record */ }
}

// True the first time it is asked for a session, false after. Fails toward
// showing the notice: an unwritable marker means it repeats, not vanishes.
const DELETED_NOTICE_DIR = join(homedir(), ".acp", "notices");
function firstDeletedNoticeThisSession(sessionId) {
  const id = String(sessionId ?? "").replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 120);
  if (!id || id === "unknown") return true;
  try {
    mkdirSync(DELETED_NOTICE_DIR, { recursive: true });
    writeFileSync(join(DELETED_NOTICE_DIR, `workspace-deleted.${id}`), new Date().toISOString(), { flag: "wx" });
    return true;
  } catch (e) {
    return e?.code !== "EEXIST";
  }
}

function clearPendingLapse(sessionId) {
  if (!sessionId || sessionId === "unknown") return;
  try { unlinkSync(lapsePendingPath(sessionId)); } catch { /* absent is fine */ }
}

// Context guard (gatewaystack-connect#1072): size a whole-file read before
// it happens. The engine's readIntent() says WHICH files a Read / cat / head
// / tail would pull into context; this measures them (lines + bytes) so the
// decision — local or gateway — can compare against the policy ceiling. Pure
// measurement, bounded (files over MEASURE_CAP_BYTES are estimated from
// size), never throws: an unmeasurable file is simply not guarded.
const MEASURE_CAP_BYTES = 8 * 1024 * 1024;
function measureFiles(paths, cwd) {
  const out = {};
  for (const p of paths || []) {
    try {
      const abs = isAbsolute(p) ? p : join(cwd || process.cwd(), p);
      const st = statSync(abs);
      if (!st.isFile()) continue;
      if (st.size > MEASURE_CAP_BYTES) { out[p] = { lines: Math.ceil(st.size / 40), bytes: st.size, estimated: true }; continue; }
      const buf = readFileSync(abs);
      let lines = 0;
      for (let i = 0; i < buf.length; i++) if (buf[i] === 10) lines++;
      if (buf.length && buf[buf.length - 1] !== 10) lines++;
      out[p] = { lines, bytes: buf.length };
    } catch { /* missing / unreadable: the tool surfaces its own error */ }
  }
  return out;
}

/** { read, files } for the wire and the local engine, or undefined when the
 *  call is not a whole-file read. One parser (decide.mjs readIntent) sizes
 *  reads for every harness; the gateway does arithmetic, never shell syntax. */
async function readContext(input) {
  try {
    let mod;
    try { mod = await import(pathToFileURL(join(ACP_DIR, "decide.mjs")).href); }
    catch { mod = await import("./decide.mjs"); }
    if (typeof mod.readIntent !== "function") return undefined;
    const intent = mod.readIntent(input.tool_name, input.tool_input);
    if (!intent || intent.targeted) return undefined;
    const files = measureFiles(intent.paths, input.cwd);
    return Object.keys(files).length ? { read: intent, files } : undefined;
  } catch { return undefined; }
}

// Identifies the calling client to the server (per-client policy routing).
// Each client's hooks.json sets this env var at invocation time:
// "claude-code-plugin", "cursor", "codex", etc. Falls back to
// claude-code-plugin for backward compat.
// `let`, not `const`: a VS Code Copilot call is re-attributed below.
let ACP_CLIENT = process.env.ACP_CLIENT || "claude-code-plugin";

// Client-side disable for shadow-mode counterfactual notices
// (gatewaystack-connect#607). The server also honors a tenant-level
// shadowNotices:false; this env var is the local one-sentence off switch.
const SHADOW_OFF = /^(off|0|false)$/i.test(process.env.ACP_SHADOW ?? "");

// Harness quirk switch. Codex adopted Claude Code's hook wire format but
// its parser only ACTS on permissionDecision "deny" — "ask" and
// updatedInput are rejected, which marks the hook run FAILED and lets the
// tool call proceed (fail-open on exactly the calls that needed review).
// Under codex we therefore (a) map ask → deny with the approval link in
// the message (approve on the dashboard, re-run, the grant admits it) and
// (b) skip updatedInput vendor-token injection. The Codex plugin's
// hooks.json sets ACP_HARNESS=codex.
const HARNESS = process.env.ACP_HARNESS || "claude-code";

// Qwen Code and Cursor run THIS script (acp-install sets ACP_CLIENT=qwen-code
// / cursor, not ACP_HARNESS, so HARNESS above stays "claude-code"). Cursor
// does not enforce an ACP "ask": it must not declare native_ask, and an "ask"
// verdict becomes a deny carrying the gateway's reason — never an allow.
// Either env var may identify them; ACP_HARNESS wins nothing over ACP_CLIENT,
// any match counts (gatewaystack-connect#1518).
const NO_ASK_CLIENT = /^cursor$/i.test(process.env.ACP_CLIENT ?? "")
  || /^cursor$/i.test(process.env.ACP_HARNESS ?? "");
// Qwen Code renders a hook "ask" as its own confirmation dialog, in every
// approval mode (YOLO too), and turns it into a deny itself when it cannot
// prompt. Whether THIS call can be asked is decided per call (qwenAttended);
// the local-only floors and offline policy below still treat Qwen as unable
// to ask, so nothing there is looser than before.
const IS_QWEN = /^qwen-code$/i.test(process.env.ACP_CLIENT ?? "")
  || /^qwen-code$/i.test(process.env.ACP_HARNESS ?? "");
// Claude Code started with nobody at the prompt (`claude -p`, SDK, CI, a
// claude.ai cloud routine). Same list as HEADLESS_ENTRYPOINTS below, which
// is declared later; kept literal here so this runs at module load. A local
// "ask" there is answered with nobody watching, so it maps to deny.
const UNATTENDED_ENTRY = ["sdk-cli", "sdk-ts", "sdk-py", "mcp", "claude-code-github-action", "remote_trigger"]
  .includes(process.env.CLAUDE_CODE_ENTRYPOINT || "");
// True when this harness cannot render an "ask": ask maps to deny.
const CANT_ASK = HARNESS === "codex" || NO_ASK_CLIENT || IS_QWEN || UNATTENDED_ENTRY;
// True only for genuine Claude Code (not Codex/Copilot/Qwen/Cursor).
const IS_CLAUDE_CODE = HARNESS === "claude-code" && !NO_ASK_CLIENT && !IS_QWEN;
const CANT_ASK_NAME = HARNESS === "codex" ? "Codex"
  : UNATTENDED_ENTRY && !NO_ASK_CLIENT && !IS_QWEN ? "An unattended Claude Code run"
  : /cursor/i.test(`${process.env.ACP_CLIENT ?? ""} ${process.env.ACP_HARNESS ?? ""}`) ? "Cursor" : "Qwen Code";

// Does this hook process have a controlling terminal? Qwen's payload and env
// say nothing about being interactive, so a terminal is the honest signal.
// Dev/test-only override: ACP_TEST_TTY=1/0, honoured only while the
// ~/.acp/dev_base_override file is active (same gate as the gateway base
// override above). An env var alone can never turn the claim true.
function hasTerminal() {
  if (ACP_DEV_BASE !== undefined && /^[01]$/.test(process.env.ACP_TEST_TTY ?? "")) {
    return process.env.ACP_TEST_TTY === "1";
  }
  try {
    closeSync(openSync(process.platform === "win32" ? "CONIN$" : "/dev/tty", "r"));
    return true;
  } catch {
    return false;
  }
}

const QWEN_MODES = new Set(["default", "plan", "auto_edit", "auto", "yolo"]);
// Qwen's attended claim for one call. True only for a known permission_mode,
// outside CI, not in a subagent, with a terminal. No auto_approve: no Qwen
// mode answers a hook ask by itself. `why` names the reason for a false claim.
function qwenAttended(payload) {
  const mode = typeof payload.permission_mode === "string" ? payload.permission_mode : undefined;
  let why = null;
  // Mixed environment (Qwen named alongside Codex or Cursor): any other
  // can't-ask signal wins, exactly as CANT_ASK would without Qwen.
  if (HARNESS === "codex" || NO_ASK_CLIENT) why = "another client that cannot ask is also named";
  else if (!mode || !QWEN_MODES.has(mode)) why = "its permission mode is unknown";
  // Stricter than detectAgentTier on purpose: any non-empty CI (even
  // "false"/"0") means nobody is claimed present. Failing toward deny is safe.
  else if (process.env.CI !== undefined && process.env.CI !== "") why = "this is a CI run";
  // Any present agent_id, whatever its type, counts as a subagent (fail closed).
  else if (payload.agent_id !== undefined && payload.agent_id !== null && payload.agent_id !== "") why = "this is a subagent";
  else if (!hasTerminal()) why = "there is no terminal";
  return {
    attended: { claim: why === null, source: "permission_mode", ...(mode ? { mode: mode.slice(0, 32) } : {}) },
    why,
  };
}

// ── GitHub Copilot: one registration, two dialects ─────────────────────
// Copilot CLI reads ~/.copilot/hooks/*.json. PascalCase event names in that
// file select its "VS Code compatible" payload: snake_case fields and a
// tool_name ALREADY mapped to Claude Code's vocabulary (bash → Bash, view →
// Read, create → Write, edit → Edit …), so the CLI needs no renaming here.
// VS Code's agent mode reads the same directory (and ~/.claude/settings.json)
// but sends its OWN tool ids — run_in_terminal, create_file,
// replace_string_in_file … — with camelCase inputs (filePath). Every layer
// that keys on the Claude names (the hardline floor, dotted Bash.* policy,
// the gateway classifier) would skip those calls silently, so they are
// canonicalized here, once, before any decision. Exact-match only: a fuzzy
// rule would put shell-grade policy on some tenant's unrelated custom tool.
//
// Output: Copilot CLI documents only the bare {permissionDecision} form for
// preToolUse; VS Code documents only the hookSpecificOutput wrapper (CLI
// ≥ 1.0.66 parses the wrapper too). Under ACP_HARNESS=copilot every verdict
// is written in BOTH shapes — see the stdout mirror below.
//
// Ids only VS Code uses. These identify the dialect on ANY registration,
// because on a box where Claude Code was wired without the plugin, VS Code
// also runs the ~/.claude/settings.json hook — and that one carries no
// ACP_HARNESS. Names shared with other dialects (create_file, read_file,
// list_dir) are renamed but never used as the tell.
// grep_search, file_search and read_file are NOT tells: Cursor's agent
// spells its tools the same way, and a tell that matched them would
// re-attribute a Cursor call and make the Cursor hook stand down.
const VSCODE_ONLY_TOOLS = new Set([
  "run_in_terminal", "runTerminalCommand", "replace_string_in_file",
  "multi_replace_string_in_file", "insert_edit_into_file", "edit_files",
  "editFiles", "createFile", "runSubagent", "search_subagent",
  "execution_subagent",
]);
const VSCODE_TOOL_ALIASES = {
  run_in_terminal: "Bash", runTerminalCommand: "Bash",
  create_file: "Write", createFile: "Write",
  replace_string_in_file: "Edit", multi_replace_string_in_file: "Edit",
  insert_edit_into_file: "Edit", edit_files: "Edit", editFiles: "Edit",
  read_file: "Read",
  list_dir: "Glob", file_search: "Glob",
  grep_search: "Grep",
  fetch_webpage: "WebFetch",
  runSubagent: "Agent", search_subagent: "Agent", execution_subagent: "Agent",
};
const VSCODE_INPUT_KEYS = { filePath: "file_path", oldString: "old_string", newString: "new_string" };
// Where our Copilot registration must exist before the Claude one stands down.
// With COPILOT_HOME set, VS Code's Local format may read either that folder or
// ~/.copilot, so require both: a duplicate record beats an unchecked call.
const COPILOT_REGISTRATIONS = [join(homedir(), ".copilot"), process.env.COPILOT_HOME]
  .filter(Boolean)
  .map((dir) => join(dir, "hooks", "acp.json"));

function isVsCodeDialect(input) {
  const name = input?.tool_name;
  if (typeof name !== "string") return false;
  if (VSCODE_ONLY_TOOLS.has(name)) return true;
  const ti = input.tool_input;
  return name in VSCODE_TOOL_ALIASES && !!ti && typeof ti === "object" && "filePath" in ti;
}

// Returns false when this process should stand down: the call is VS Code's,
// it arrived through a registration that is not the Copilot one, and the
// Copilot registration exists (in every place listed above) — so that hook is
// already handling it. One governed call should produce one row, not two.
function normalizeCopilotInput(input) {
  if (!input || typeof input !== "object") return true;
  // Copilot CLI: tool_input is "parsed from JSON string when possible" —
  // finish the job when it was not. Only under our Copilot registration;
  // every other harness's payload keeps its shape.
  if (HARNESS === "copilot" && typeof input.tool_input === "string") {
    try { input.tool_input = JSON.parse(input.tool_input); } catch { /* leave the string */ }
  }
  const vscode = isVsCodeDialect(input);
  if (vscode && HARNESS !== "copilot" && COPILOT_REGISTRATIONS.every((p) => existsSync(p))) return false;
  if (vscode) ACP_CLIENT = "copilot-vscode";
  if (HARNESS !== "copilot" && !vscode) return true;
  const alias = VSCODE_TOOL_ALIASES[input.tool_name];
  if (alias) input.tool_name = alias;
  const ti = input.tool_input;
  if (ti && typeof ti === "object" && !Array.isArray(ti)) {
    for (const [from, to] of Object.entries(VSCODE_INPUT_KEYS)) {
      if (from in ti && !(to in ti)) ti[to] = ti[from];
    }
  }
  return true;
}

// Receipt chokepoint (#1348): every verdict this hook emits leaves through
// stdout, so held (ask) and denied (deny) verdicts are counted HERE,
// whichever path produced them — gateway verdict, local policy engine,
// offline destructive floor, fail-closed outage or key rejection. The Stop
// turn line and the SessionEnd receipt read these counters, so a deny the
// human must see cannot slip through a path that forgot to bump one.
// A gateway hold reaches Codex-style harnesses as a "deny" that carries an
// approval_id; the emitting path sets receiptVerdictHint = "held" so it is
// counted as a hold, not a refusal.
let receiptVerdictHint = null;
{
  const rawWrite = process.stdout.write.bind(process.stdout);
  process.stdout.write = (chunk, ...rest) => {
    try {
      const o = JSON.parse(String(chunk));
      const d = o?.hookSpecificOutput?.permissionDecision ?? o?.permissionDecision;
      const kind = receiptVerdictHint ?? (d === "ask" ? "held" : d === "deny" ? "denied" : null);
      receiptVerdictHint = null;
      if (kind === "held") recordVerdictForReceipt({ held: 1 });
      else if (kind === "denied") recordVerdictForReceipt({ denied: 1 });
    } catch { /* not one of our JSON verdicts */ }
    return rawWrite(chunk, ...rest);
  };
}

function recordVerdictForReceipt(delta) {
  try {
    const sid = typeof input === "object" && input ? input.session_id : undefined;
    bumpTurnStats(sid, delta);
    bumpReceiptStats(sid, delta);
  } catch { /* bookkeeping must never touch the call path */ }
}

if (HARNESS === "copilot") {
  const rawWrite = process.stdout.write.bind(process.stdout);
  process.stdout.write = (chunk, ...rest) => {
    try {
      const o = JSON.parse(String(chunk));
      const h = o && o.hookSpecificOutput;
      if (h && typeof h.permissionDecision === "string" && o.permissionDecision === undefined) {
        o.permissionDecision = h.permissionDecision;
        if (h.permissionDecisionReason !== undefined) o.permissionDecisionReason = h.permissionDecisionReason;
        return rawWrite(JSON.stringify(o), ...rest);
      }
    } catch { /* not one of our JSON verdicts — pass through untouched */ }
    return rawWrite(chunk, ...rest);
  };
}

// 200 KB ceiling on the tool_output payload we send to the backend. Matches
// the backend's scan ceiling.
const POST_HOOK_PAYLOAD_CEILING = 200 * 1024;

// Strip control/bidi-override characters from any gateway-supplied free
// text before it reaches a terminal (approval_summary, agent_notice,
// catch_up, upgrade_notice, …). Same character class the existing /acp-why
// and /acp-status renderers already use inline — centralized here for new
// code so it is applied consistently.
function stripControl(v) {
  return String(v ?? "").replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f‪-‮⁦-⁩]/g, " ");
}

function noticeLine(value) {
  return typeof value === "string" ? stripControl(stripVTControlCharacters(value)).replace(/[\r\n\t\u2028\u2029]+/g, " ").trim() : "";
}

// ── Rewrites: apply what the gateway asks for, claim only what happened ──
// The gateway may answer with `modified_input` (PreToolUse) or
// `modified_tool_response` / `modified_output` (PostToolUse) when policy says
// to redact. A harness only honours the field its own hook protocol defines,
// so a rewrite capability is declared per harness AND per tool, only where
// the harness really applies it. Undeclared is the honest default: the
// gateway then reports "detected", never "redacted".
//
//   Claude Code   in: PreToolUse updatedInput (+ allow)   out: PostToolUse updatedToolOutput
//   qwen-code     in: updatedInput                        out: none
//   Copilot CLI   in: modifiedArgs                        out: modifiedResult (text)
//   Codex         none (its parser rejects updatedInput; see HARNESS note)
//   Cursor, VS Code Copilot, others: none
// Copilot's rewrite fields (modifiedArgs / modifiedResult) are unverified by a
// real run, and Copilot CLI has ignored updatedInput before. The apply code
// below stays, but nothing declares the capability until this flips.
const COPILOT_REWRITE_VERIFIED = false;
function rewriteHarness() {
  // VS Code's dialect (even when it arrives through ~/.claude/settings.json)
  // drops these fields: no capabilities, no rewrite fields.
  if (ACP_CLIENT === "copilot-vscode") return null;
  const client = `${process.env.ACP_CLIENT ?? ""} ${process.env.ACP_HARNESS ?? ""}`;
  if (HARNESS === "codex" || /cursor/i.test(client)) return null;
  if (/qwen-code/i.test(client)) return "qwen";
  if (HARNESS === "copilot") return "copilot";
  return IS_CLAUDE_CODE ? "claude" : null;
}
const isPlainObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

// Input rewrite is declared only for tools whose input goes to an outside
// party (MCP, WebFetch, WebSearch). Commands and file edits are never
// rewritten: the gateway's block policy covers them, redaction belongs on
// the output.
const inputRewriteTool = (name) => typeof name === "string" && (/^mcp__/.test(name) || name === "WebFetch" || name === "WebSearch");

// Output rewrite only for response shapes proven against real Claude Code:
// Bash {stdout,...}, Read of a text file, MCP text content (string, or an
// array of text blocks), WebFetch {result,url,...} and WebSearch
// {query,results,...} (probed 2026-11-21 on Claude Code 2.1.330; the fetch
// runs in the web-fetch subagent and the rewrite holds there; WebSearch
// `results` mixes objects and plain strings, which sameShape handles).
// Images, PDF/notebook Read, Grep/Glob and Agent are not declared until proven.
function outputRewriteProven(name, r) {
  if (typeof name !== "string") return false;
  if (name === "Bash") return isPlainObject(r) && typeof r.stdout === "string";
  if (name === "Read") return isPlainObject(r) && r.type === "text" && isPlainObject(r.file) && typeof r.file.content === "string";
  if (name === "WebFetch") return isPlainObject(r) && typeof r.result === "string" && typeof r.url === "string";
  if (name === "WebSearch") return isPlainObject(r) && Array.isArray(r.results);
  if (/^mcp__/.test(name)) {
    return typeof r === "string" || (Array.isArray(r) && r.length > 0 && r.every((b) => isPlainObject(b) && b.type === "text" && typeof b.text === "string"));
  }
  return false;
}

// Capabilities for one call. `toolResponse` is the PostToolUse payload (omit
// on PreToolUse); output_rewrite needs a proven response shape the gateway
// can echo back, which fit under the payload ceiling.
function rewriteCapabilities(toolName, toolResponse, phase = "pre") {
  const h = rewriteHarness();
  const caps = [];
  if (!h || (h === "copilot" && !COPILOT_REWRITE_VERIFIED)) return caps;
  if (phase === "pre" && inputRewriteTool(toolName)) caps.push("input_rewrite");
  if (phase === "post" && (h === "claude") && toolResponse !== undefined && toolResponse !== null && outputRewriteProven(toolName, toolResponse)) caps.push("output_rewrite");
  return caps;
}

// Deep structural match: same keys, same types, array lengths equal,
// recursing into objects and array elements. Claude Code silently ignores an
// updatedToolOutput that does not match the tool's output schema, so a
// mismatch anywhere is dropped (and nothing is claimed) rather than shipped.
function sameShape(orig, mod) {
  if (orig === null || mod === null) return orig === mod;
  if (typeof orig !== typeof mod) return false;
  if (Array.isArray(orig) || Array.isArray(mod)) {
    return Array.isArray(orig) && Array.isArray(mod) && orig.length === mod.length && orig.every((x, i) => sameShape(x, mod[i]));
  }
  if (typeof orig !== "object") return true;
  const ok = Object.keys(orig), mk = Object.keys(mod);
  return ok.length === mk.length && ok.every((k) => k in mod && sameShape(orig[k], mod[k]));
}

// Validated rewrite of tool_input, or null (not declared, key set differs,
// throws). Merged over the original so no field can be dropped.
function pickInputRewrite(data, toolName, toolInput) {
  try {
    if (!rewriteCapabilities(toolName).includes("input_rewrite")) return null;
    if (!isPlainObject(data?.modified_input) || !isPlainObject(toolInput)) return null;
    const mod = data.modified_input;
    const a = Object.keys(toolInput).sort(), b = Object.keys(mod).sort();
    if (a.length !== b.length || a.some((k, i) => k !== b[i])) return null;
    if (!Object.keys(mod).every((k) => typeof mod[k] === typeof toolInput[k] && Array.isArray(mod[k]) === Array.isArray(toolInput[k]))) return null;
    return { ...toolInput, ...mod };
  } catch { return null; }
}

// Harness-shaped PreToolUse output carrying `mod`. Deliberately NO
// permissionDecision: a PII rewrite must not skip the harness's own ask
// rules or default-mode prompts (only the vendor-token path says "allow").
function inputRewriteOutput(mod) {
  if (rewriteHarness() === "copilot") return { modifiedArgs: mod };
  return { hookSpecificOutput: { hookEventName: "PreToolUse", updatedInput: mod } };
}

// Harness-shaped PostToolUse fields carrying the rewrite, or null.
function pickOutputRewrite(data, toolName, toolResponse) {
  try {
    if (!rewriteCapabilities(toolName, toolResponse, "post").includes("output_rewrite")) return null;
    // The gateway's own re-check rejected its rewrite: apply nothing, even
    // if a modified_output string came back with the reply.
    if (data?.pii?.applied === false) return null;
    let cand = data?.modified_tool_response;
    if (cand === undefined && typeof toolResponse === "string") cand = data?.modified_output;
    if (cand === undefined || cand === null || !sameShape(toolResponse, cand)) return null;
    return { hookSpecificOutput: { updatedToolOutput: cand } };
  } catch { /* fail open: original output passes through */ }
  return null;
}

// Copilot CLI result shape, kept for when its capability is verified.
function copilotResultRewrite(data) {
  const text = typeof data?.modified_output === "string" ? data.modified_output : null;
  return text === null ? null : { modifiedResult: { resultType: "success", textResultForLlm: text } };
}

// The one human line for PII. The gateway's own line is printed verbatim;
// but if it says "redacted" and this client did not apply a rewrite, a
// removal claim would be false, so say only that PII was flagged.
function piiTypesOf(data) {
  const raw = Array.isArray(data?.pii?.types) ? data.pii.types
    : Array.isArray(data?.types) ? data.types
    : Array.isArray(data?.flags) ? data.flags : null;
  if (raw) {
    const t = raw.map((x) => stripControl(typeof x === "string" ? x : x?.type ?? x?.name ?? "")).map((s) => s.trim()).filter(Boolean);
    if (t.length) return t.join(", ");
  }
  const m = /PII:?\s*([^.;]*)/i.exec(String(data?.reason ?? ""));
  return m && m[1].trim() ? stripControl(m[1]).trim() : "";
}
function piiLine(data, applied) {
  const pii = data?.pii;
  if (isPlainObject(pii)) {
    const claimsRemoval = pii.action === "redacted" || pii.applied === true;
    if (claimsRemoval && !applied) {
      const t = piiTypesOf(data);
      return `[ACP] PII flagged${t ? `: ${t}` : ""}`;
    }
    const line = [data.notice, data.systemMessage, data.system_message].find((s) => typeof s === "string" && s.trim());
    if (line) return stripControl(line).trim();
    const t = piiTypesOf(data);
    const verb = claimsRemoval ? "redacted" : pii.action === "blocked" ? "blocked" : "detected";
    return `[ACP] PII ${verb}${t ? `: ${t}` : ""}`;
  }
  // Old gateway: flags without a pii field. Never claim removal.
  if (data?.action === "redact" && /PII/i.test(String(data?.reason ?? "")) || (Array.isArray(data?.flags) && data.flags.length)) {
    const t = piiTypesOf(data);
    return `[ACP] PII flagged${t ? `: ${t}` : ""}`;
  }
  return null;
}

// Hostname-only form of ACP_API for env-var injection (e.g. GH_HOST).
// gh CLI accepts hostnames, not URLs — strip protocol + trailing slash.
const ACP_HOST = ACP_API.replace(/^https?:\/\//, "").replace(/\/$/, "");

// Phase 1+2 (cross-arch broker, gatewaystack-connect#114):
// Vendor patterns map matched Bash commands to a (provider, env-var,
// optional proxy-host) triple. Inlined here so govern.mjs is a single
// self-contained file that works in any install layout. Canonical copy
// also lives in lib/vendor-patterns.mjs for the test suite — keep both
// in sync.
//
// hostVar / hostValue (added in v0.6.0): when present, the rewritten
// command sets that env var to redirect the upstream tool through ACP's
// egress proxy. For gh CLI: GH_HOST=<acp-host> → gh routes to
// https://<acp-host>/api/v3/* (GitHub Enterprise URL convention) where
// ACP's proxy at /api/v3 verifies the scoped token and forwards to
// api.github.com with the user's real OAuth credential. Calls without
// hostVar/hostValue (curl, git push) issue a scoped token but the call
// still goes direct to the vendor with the token; in those cases the
// scoped token is only auditable, not actually validating against the
// proxy. Future versions will rewrite curl URLs too.
const VENDOR_PATTERNS = [
  // GitHub — gh CLI (full proxy: GH_HOST + GH_ENTERPRISE_TOKEN).
  // gh maps GH_TOKEN to github.com only; for any non-github.com host
  // (which an ACP-routed call is, by design) gh requires
  // GH_ENTERPRISE_TOKEN. Using the wrong env var causes gh to fall back
  // to its config-stored token, which is usually a stale acp_st_* from
  // a prior session — leading to 400 Bad Request from the gateway.
  {
    regex: /^gh(\s|$)/,
    provider: "github",
    envVar: "GH_ENTERPRISE_TOKEN",
    hostVar: "GH_HOST",
    hostValue: ACP_HOST,
  },
  // GitHub — direct REST via curl (token-only injection; proxy rewrite
  // would require URL substitution, deferred to a follow-up)
  { regex: /^curl\s+(.*\s)?(https?:\/\/)?api\.github\.com/, provider: "github", envVar: "GH_TOKEN" },
  // GitHub — git push over HTTPS (token-only injection)
  { regex: /^git\s+push\s+https:\/\/github\.com\//, provider: "github", envVar: "GH_TOKEN" },
];

function detectVendor(toolName, toolInput) {
  if (toolName !== "Bash") return null;
  const cmd = (toolInput?.command ?? "").toString().trim();
  if (!cmd) return null;
  for (const p of VENDOR_PATTERNS) {
    if (p.regex.test(cmd)) return p;
  }
  return null;
}

// Unpriced-session notice (cloud mode only). This hook runs under the plain
// harness binary too, where it sees tool calls but never model calls: only
// the <harness>-acp launchers route model traffic through the proxy, which
// is where pricing and model-call policy (tool-result redaction, denied
// tools stripped from the request, model routing) run. Production
// 2026-09-16: 0 of 69 external tenants had ever launched via a launcher,
// and nothing told them — the only surface that mentions cost is the
// launcher's own exit line. So the hook says it, once per session, on an
// allowed call. Detection: every launcher is generated from ONE template
// whose first act is `export ACP_KEY` (install.sh acp_write_launcher);
// the hook inherits the launcher's environment, so no ACP_KEY means this
// session was not started by a launcher. Clients without a launcher
// (Cursor) get nothing. Purely additive: never blocks, never changes a
// decision, never throws — any failure here means silence, not a nag.
// Same logic as the installer's bundled engine (agenticcontrolplane.com
// install.sh) — keep the two in step.
const LAUNCHER_BY_CLIENT = {
  "claude-code-plugin": ["claude", "claude-acp"],
  codex: ["codex", "codex-acp"],
  "codex-plugin": ["codex", "codex-acp"],
  "qwen-code": ["qwen", "qwen-acp"],
  opencode: ["opencode", "opencode-acp"],
  pi: ["pi", "pi-acp"],
  hermes: ["hermes", "hermes-acp"],
  "prime-agent": ["prime-agent", "prime-acp"],
  "grok-build": ["grok", "grok-acp"],
  dsh: ["dsh", "dsh-acp"],
};
const NOTICE_DIR = join(homedir(), ".acp", "session-notices");
const NOTICE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const NOTICE_MAX_FILES = 200;
// Are this session's MODEL calls routed through the ACP proxy? Narrower than
// launchedViaLauncher() on purpose: ACP_KEY authenticates the hook and can be
// exported by someone running plain `claude`, whose model calls still go
// straight to the provider. Only the base URL says where the tokens actually
// went, and pricing decisions must follow that, not the credential.
function modelCallsGoThroughProxy() {
  return /agenticcontrolplane\.com/.test(`${process.env.ANTHROPIC_BASE_URL || ""} ${process.env.OPENAI_BASE_URL || ""}`);
}
function launchedViaLauncher() {
  if (process.env.ACP_KEY) return true;
  // Hand-rolled proxy env (ANTHROPIC_BASE_URL / OPENAI_BASE_URL at the ACP
  // proxy) is priced too; do not tell those users to switch.
  return /agenticcontrolplane\.com/.test(`${process.env.ANTHROPIC_BASE_URL || ""} ${process.env.OPENAI_BASE_URL || ""}`);
}
// Returns the notice text the FIRST time it is called for this session, null
// every time after — including from a parallel hook process for the same
// session: the marker is created with an exclusive flag, so exactly one
// caller wins. No session id → no marker → no notice (bias to silence).
function claimUnpricedNotice() {
  try {
    if (launchedViaLauncher()) return null;
    const pair = LAUNCHER_BY_CLIENT[ACP_CLIENT];
    if (!pair) return null;
    const id = String(input?.session_id ?? "").replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 120);
    if (!id) return null;
    mkdirSync(NOTICE_DIR, { recursive: true });
    try { writeFileSync(join(NOTICE_DIR, `unpriced-${id}`), new Date().toISOString(), { flag: "wx" }); }
    catch { return null; }
    // Prune so the directory cannot grow without bound: drop markers past
    // the TTL, and never keep more than NOTICE_MAX_FILES (newest win).
    try {
      const cutoff = Date.now() - NOTICE_TTL_MS;
      const files = readdirSync(NOTICE_DIR).map((n) => {
        const f = join(NOTICE_DIR, n); let m = 0;
        try { m = statSync(f).mtimeMs; } catch { /* vanished */ }
        return { f, m };
      }).sort((a, b) => b.m - a.m);
      files.forEach((x, i) => { if (x.m < cutoff || i >= NOTICE_MAX_FILES) { try { unlinkSync(x.f); } catch { /* raced */ } } });
    } catch { /* pruning is opportunistic */ }
    const [bin, launcher] = pair;
    // A marketplace-only install (`claude plugin install`) has this hook but
    // no launcher yet: point at the installer, not at a path that is absent.
    const how = existsSync(join(homedir(), ".acp", "bin", launcher))
      ? `launch with \`${launcher}\` (~/.acp/bin/${launcher})`
      : `install the \`${launcher}\` launcher: curl -sf https://agenticcontrolplane.com/install.sh | bash`;
    // Since 0.18.0 a session whose payload names a readable transcript IS
    // priced — from the transcript, at API-rate equivalents (see
    // collectTranscriptUsage). Say what they have, then what still needs
    // the launcher: the policy half. A harness whose payload carries no
    // transcript gets nothing priced, and the notice says so.
    const costed = typeof input?.transcript_path === "string" && input.transcript_path && existsSync(input.transcript_path);
    if (costed) {
      return `[ACP] Tool calls in this session are checked and logged, and model-call cost is estimated from the session transcript (API-rate equivalent, not a metered charge). Model calls are not policy-checked: plain \`${bin}\` sends them straight to the provider, so tool-result redaction and model routing are off. For those, ${how}. Shown once per session.`;
    }
    return `[ACP] Tool calls in this session are checked and logged. Model calls are not: plain \`${bin}\` sends them straight to the provider, so they are neither priced nor policy-checked (tool-result redaction, model routing). For the cost X-ray and model-call policy, ${how}. Shown once per session.`;
  } catch { return null; }
}

function readToken() {
  if (process.env.ACP_BEARER_TOKEN) return process.env.ACP_BEARER_TOKEN;
  // Both credential paths, in the same order as bin/mcp-auth-headers.sh —
  // these MUST stay in sync. When only proxy-key exists, the MCP helper
  // authenticates (tools appear, the key's lastUsedAt updates, the install
  // looks healthy) while a credentials-only hook reads nothing and no-ops:
  // governance silently absent on a machine that looks connected.
  for (const name of ["credentials", "proxy-key"]) {
    try {
      const value = readFileSync(join(homedir(), ".acp", name), "utf8").trim();
      if (value) return value;
    } catch { /* absent or unreadable — try the next path */ }
  }
  return null;
}

// Announce an uncredentialed session once, then stay quiet: loud enough that
// nobody can believe they're governed when they aren't, bounded so a long
// session isn't spammed on every tool call. The lapse line is written every
// time regardless — the log is the durable record even when the banner is
// deduped, and it's what makes the gap auditable after the fact.
function warnUncredentialed(input) {
  const sessionId = String(input?.session_id ?? "unknown");
  try {
    appendFileSync(
      join(homedir(), ".acp", "lapse.log"),
      `${new Date().toISOString()}\tUNGOVERNED\tno-credentials\tclient=${ACP_CLIENT}\tsession=${sessionId}\ttool=${input?.tool_name ?? "?"}\n`
    );
  } catch { /* the lapse log is best-effort — never block a call on it */ }

  const updateLine = claimUpdateNotice();
  const marker = join(homedir(), ".acp", "nocred-session");
  try {
    if (readFileSync(marker, "utf8").trim() === sessionId) {
      if (updateLine) process.stdout.write(JSON.stringify({ systemMessage: updateLine }));
      return;
    }
  } catch { /* no marker yet — this is the session's first call */ }
  try {
    mkdirSync(join(homedir(), ".acp"), { recursive: true });
    writeFileSync(marker, sessionId);
  } catch { /* best-effort — at worst the banner repeats */ }

  process.stdout.write(JSON.stringify({
    systemMessage:
      "[ACP] ⚠ UNGOVERNED: no API key found at ~/.acp/credentials — tool calls are running WITHOUT policy checks, and ACP has no record of them. " +
      "Get your key at https://cloud.agenticcontrolplane.com, then: echo 'YOUR_API_KEY' > ~/.acp/credentials — and restart this session." +
      (updateLine ? `\n${updateLine}` : ""),
  }));
}

// Managed rollout, machine not enrolled: block the call and say how to enroll.
// The lapse line is still written (BLOCKED, not UNGOVERNED) so the gap stays
// auditable on the machine; the workspace can't see it yet because there is
// no credential to report under. PreToolUse gets a deny the harness acts on
// (Claude Code, Codex, Cursor all honor permissionDecision: "deny"); other
// events carry the message only, since there is nothing to block.
function blockUnenrolled(input) {
  const sessionId = String(input?.session_id ?? "unknown");
  try {
    appendFileSync(
      join(homedir(), ".acp", "lapse.log"),
      `${new Date().toISOString()}\tBLOCKED\tno-credentials\tclient=${ACP_CLIENT}\tsession=${sessionId}\ttool=${input?.tool_name ?? "?"}\n`
    );
  } catch { /* best-effort — the deny below is the enforcement, not the log */ }
  const reason =
    "[ACP] Not enrolled: this machine runs your organization's ACP policy, but no workspace credential is present at ~/.acp/credentials. " +
    `Enroll once: open ${ACP_CONSOLE}/plugin/authorize, then run: echo 'YOUR_API_KEY' > ~/.acp/credentials — and restart this session.`;
  const ev = typeof input?.hook_event_name === "string" ? input.hook_event_name : "PreToolUse";
  if (ev === "PreToolUse") {
    process.stdout.write(JSON.stringify({
      hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: reason },
      systemMessage: reason,
    }));
  } else {
    process.stdout.write(JSON.stringify({ systemMessage: [reason, claimUpdateNotice()].filter(Boolean).join("\n") }));
  }
}

const token = readToken();

// LOCAL mode — the no-login, on-device runtime (`install.sh --local`).
// Active when there is no workspace token AND either a local policy exists
// or ACP_LOCAL=1. Decisions are made on-device by decide.mjs against
// ~/.acp/policy.json; every call is logged to ~/.acp/audit.jsonl. None of
// the fetch() paths below are reachable — nothing leaves the machine.
const ACP_DIR = join(homedir(), ".acp");

// Managed rollouts. An admin who pushes this hook fleet-wide (Codex
// requirements.toml, Claude Code managed settings, Cursor enterprise hooks)
// sets ACP_REQUIRE_ENROLLMENT=1 in the managed hook command or managed env.
// It changes exactly one thing: a machine with no workspace credential BLOCKS
// each call with the enrollment step, instead of running it ungoverned with
// a warning. Nothing else moves — gateway-unreachable posture stays as it is
// (#385), and LOCAL mode is not a substitute, because managed means the
// workspace policy, not a per-laptop one.
const REQUIRE_ENROLLMENT = /^(1|true|required)$/i.test(process.env.ACP_REQUIRE_ENROLLMENT ?? "");

const LOCAL =
  !token &&
  !REQUIRE_ENROLLMENT &&
  (process.env.ACP_LOCAL === "1" || existsSync(join(ACP_DIR, "policy.json")));

/* ------------------------------------------------------------------ */
/* Offline floor + local ledger + flush (plugin#29, phase 1)             */
/* ------------------------------------------------------------------ */
//
// Three states where the gateway does not see a call: no key (the on-ramp),
// key but unreachable (an outage), and LOCAL policy mode. Only calls from
// the connected-mode path can queue for a later upload. Explicit LOCAL
// policy calls stay in audit.jsonl, including after connection.

const LEDGER = join(ACP_DIR, "ledger.jsonl");
const LEDGER_MAX_BYTES = 5 * 1024 * 1024;
const LEDGER_FLUSH_BATCH = 500;
const LEDGER_FLUSH_LOCK_MS = 60_000;
const LEDGER_FLUSH_BACKOFF_MS = 5 * 60_000;

// The decision engine: the installed copy (~/.acp/decide.mjs, kept current
// by the installer) when it carries the floors this hook needs, else the
// copy bundled next to this file. Loaded once per hook invocation; a
// missing engine degrades to "no floors" — the existing loud-lapse paths
// still say the call ran ungoverned.
async function loadEngine() {
  for (const spec of [pathToFileURL(join(ACP_DIR, "decide.mjs")).href, "./decide.mjs"]) {
    try {
      const m = await import(spec);
      // uninstallFloor (gatewaystack-connect#1229) is required too: an
      // installed copy that predates it is skipped for the bundled one,
      // so the exit is governed offline before the installer catches up.
      if (typeof m.decide === "function" && typeof m.hardlineFloor === "function" && typeof m.destructiveFloor === "function" && typeof m.uninstallFloor === "function") return m;
    } catch { /* try the next */ }
  }
  return null;
}
const ENGINE = await loadEngine();

// Serialize only filesystem mutations, never a network request. Publish an
// already populated directory: rename cannot replace another nonempty lock.
// Cleanup removes only the exact owner marker; never recursively delete a lock.
function withQueueLock(action) {
  const lock = join(ACP_DIR, 'ledger.write-lock');
  const tmp = mkdtempSync(join(ACP_DIR, '.ledger-writer-'));
  const owner = `${process.pid}-${tmp.slice(-6)}`;
  const release = name => {
    try { unlinkSync(join(lock, name)); } catch { return; }
    try { rmdirSync(lock); } catch { /* a new writer owns it */ }
  };
  let acquired = false;
  try {
    writeFileSync(join(tmp, owner), '', {flag: 'wx'});
    const wait = new Int32Array(new SharedArrayBuffer(4));
    for (let retry = 0; retry < 100; retry++) {
      try { renameSync(tmp, lock); acquired = true; break; }
      catch (err) {
        if (!['ENOTEMPTY','EEXIST','EACCES','EPERM'].includes(err.code)) throw err;
        try {
          if (!lstatSync(lock).isDirectory()) throw Error('unexpected lock type');
          const [name] = readdirSync(lock);
          if (!name) { rmdirSync(lock); continue; }
          const pid = /^(\d+)-[\w-]{6}$/.exec(name)?.[1];
          if (pid) {
            // Elapsed time is not evidence of death: a sleeping laptop can
            // resume inside the critical section. Only reap a confirmed dead
            // process. A live or inaccessible PID means bounded wait, never
            // concurrent writes. An uncertain owner requires manual recovery.
            try { process.kill(Number(pid), 0); }
            catch (e) { if (e.code === 'ESRCH') release(name); }
          }
        } catch { /* lock just released */ }
        Atomics.wait(wait, 0, 0, 5);
      }
    }
    if (!acquired) throw Error('ledger busy');
    return action();
  } finally {
    if (acquired) release(owner);
    else rmSync(tmp, {recursive:true, force:true});
  }
}

/** Append one offline row. Bounded: past the size cap drop the oldest half. */
function ledgerRecord(input, d) {
  if (!ledgerReady) return;
  try {
    const ev = typeof input?.hook_event_name === "string" ? input.hook_event_name : "PreToolUse";
    if (ev !== "PreToolUse") return;
    const ts = new Date().toISOString();
    const preview = JSON.stringify(input.tool_input ?? null).slice(0, 500);
    const id = createHash("sha256").update(`${ts}|${input.tool_name ?? ""}|${preview}|${input.session_id ?? ""}`).digest("hex").slice(0, 32);
    const row = {
      id, ts, harness: HARNESS, client: ACP_CLIENT, plugin_version: PLUGIN_VERSION,
      session_id: input.session_id ?? null, cwd: input.cwd ?? null,
      tool: input.tool_name ?? null,
      classified: d.classified ?? (ENGINE ? ENGINE.classifyTool(input.tool_name, input.tool_input) : null),
      decision: d.decision, source: d.source, reason: d.reason ?? null, mode: d.mode,
      input_preview: preview,
    };
    mkdirSync(ACP_DIR, { recursive: true });
    withQueueLock(() => {
      const stat = lstatSync(LEDGER, {throwIfNoEntry: false});
      if (stat && (!stat.isFile() || stat.nlink !== 1)) throw Error('unsafe ledger');
      if (stat?.size > LEDGER_MAX_BYTES) {
        const lines = readFileSync(LEDGER, "utf8").split("\n").filter(Boolean);
        writeFileSync(LEDGER, `${lines.slice(Math.floor(lines.length / 2)).join("\n")}\n`);
      }
      appendFileSync(LEDGER, `${JSON.stringify(row)}\n`, {mode: 0o600});
    });
  } catch (err) {
    if (err.message === 'ledger busy') process.stderr.write('[ACP] Upload queue busy; call not queued. Check ~/.acp/ledger.write-lock.\n');
  }
}

// Older hooks also queued local-policy history. Do not transmit those rows,
// even on the first connection after upgrading. Keep their original bytes.
function queuedRows(lines) {
  const rows = [];
  for (const [index, line] of lines.entries()) {
    try {
      const row = JSON.parse(line);
      if (["no-key", "unreachable", "key-rejected"].includes(row?.mode)) rows.push({ index, row });
    } catch { /* torn or unknown records are never sent */ }
  }
  return rows;
}

// An older hook sharing this HOME would flush the whole queue. Before any
// new work, archive private rows first. The original queue stays in place
// until both writes finish; a process interruption can never orphan it.
let queueWarning = null;
function isolateLocalHistory() {
  try {
    const stat = lstatSync(LEDGER, {throwIfNoEntry:false});
    if (!stat) return true;
    if (!stat.isFile() || stat.nlink !== 1) throw Error('unsafe ledger');
    if (!stat.size) return true;
    // Avoid serializing readers of an eligible-only queue. Re-read inside
    // the lock only when migration is necessary. Flush filters independently.
    const lines = readFileSync(LEDGER, 'utf8').split('\n').filter(Boolean);
    if (queuedRows(lines).length === lines.length) {
      // A detached sender cannot surface stderr. Check that pruning is
      // possible in the foreground before announcing or starting an upload.
      const lock = lstatSync(join(ACP_DIR, 'ledger.write-lock'), { throwIfNoEntry: false });
      if (lock && !lock.isDirectory()) throw Error('ledger busy');
      if (lock) withQueueLock(() => {});
      return true;
    }
    return withQueueLock(migrateQueue);
  } catch (err) {
    queueWarning = err.message === 'ledger busy'
      ? '[ACP] Upload queue busy: check ~/.acp/ledger.write-lock. Do not remove a live writer lock.'
      : '[ACP] Local history migration incomplete: upload queue disabled. Check ~/.acp/ledger.jsonl before using an older hook.';
    process.stderr.write(queueWarning + '\n');
    return false;
  }
}
function migrateQueue() {
    const stat = lstatSync(LEDGER, { throwIfNoEntry: false });
    if (!stat) return true;
    if (!stat.isFile() || stat.nlink !== 1) throw Error('unsafe ledger');
    if (!stat.size) return true;
    const original = readFileSync(LEDGER, 'utf8');
    const lines = original.split('\n').filter(Boolean);
    const eligible = new Set(queuedRows(lines).map(entry => entry.index));
    if (eligible.size === lines.length) return true;
    const dir = mkdtempSync(join(ACP_DIR, 'private-history-'));
    const archive = join(dir, 'local.jsonl');
    const replacement = join(dir, 'queue.tmp');
    const privateLines = lines.filter((_, i) => !eligible.has(i));
    const pending = [...eligible].map(i => lines[i]);
    writeFileSync(archive, privateLines.join('\n') + '\n', { mode: 0o600, flag: 'wx' });
    writeFileSync(replacement, pending.length ? pending.join('\n') + '\n' : '', { mode: 0o600, flag: 'wx' });
    const now = lstatSync(LEDGER);
    if (stat.ino !== now.ino || stat.dev !== now.dev || !now.isFile() || now.nlink !== 1 || readFileSync(LEDGER, 'utf8') !== original) throw Error('ledger changed');
    renameSync(replacement, LEDGER);
    return true;
}
const ledgerReady = isolateLocalHistory();

function ledgerCount() {
  if (!ledgerReady) return 0;
  try { return queuedRows(readFileSync(LEDGER, "utf8").split("\n")).length; } catch { return 0; }
}

/** Floors for a call the gateway cannot judge. Emits the decision and
 *  records the row when a floor fires; returns true in that case. */
function applyOfflineFloors(input, mode) {
  const ev = typeof input?.hook_event_name === "string" ? input.hook_event_name : "PreToolUse";
  if (ev !== "PreToolUse" || !ENGINE) return false;
  const hard = ENGINE.hardlineFloor(input.tool_name, input.tool_input);
  if (hard) {
    ledgerRecord(input, { decision: "deny", source: "hardline", reason: hard, mode });
    const reason = `[ACP] Blocked by the safety floor: ${hard}. This cannot be allowed by any policy or approval — do not retry or route around it.`;
    process.stdout.write(JSON.stringify({
      hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: reason },
      systemMessage: reason,
    }));
    return true;
  }
  // Uninstall floor (#1229) — checked before the destructive floor, same
  // order as decide(), and the reason names what is actually happening
  // ("removes ACP") instead of the generic shape. This is the branch the
  // whole floor exists for: an outage or a deleted key is exactly when an
  // agent-initiated uninstall must still ask, not slide through on
  // "nothing to check against."
  const exit = ENGINE.uninstallFloor(input.tool_name, input.tool_input);
  if (exit) {
    ledgerRecord(input, { decision: "ask", source: "uninstall-floor", reason: exit, mode });
    const why = mode === "no-key"
      ? "ACP has no key on this machine, so nobody can approve it remotely"
      : "the gateway could not be reached, so nobody can approve it remotely";
    if (CANT_ASK) {
      const reason = `[ACP] Uninstall floor (${exit}) — ${why}. ${CANT_ASK_NAME} cannot ask mid-run, so the call is blocked; a human runs it, or run \`acp-uninstall\` yourself in a terminal.`;
      process.stdout.write(JSON.stringify({
        hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: reason },
        systemMessage: reason,
      }));
    } else {
      process.stdout.write(JSON.stringify({
        hookSpecificOutput: {
          hookEventName: "PreToolUse",
          permissionDecision: "ask",
          permissionDecisionReason: `[ACP] Uninstall floor: ${exit} — ${why}. An agent is trying to remove ACP from this machine. If that's you, approve — or run \`acp-uninstall\` yourself in a terminal.`,
        },
      }));
    }
    return true;
  }
  const soft = ENGINE.destructiveFloor(input.tool_name, input.tool_input, { cwd: input.cwd });
  if (soft) {
    ledgerRecord(input, { decision: "ask", source: "destructive-floor", reason: soft, mode });
    const why = mode === "no-key"
      ? "ACP has no key on this machine, so nobody can approve it remotely"
      : "the gateway could not be reached, so nobody can approve it remotely";
    if (CANT_ASK) {
      const reason = `[ACP] Destructive floor (${soft}) — ${why}. ${CANT_ASK_NAME} cannot ask mid-run, so the call is blocked; a human runs it, or connects a key.`;
      process.stdout.write(JSON.stringify({
        hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: reason },
        systemMessage: reason,
      }));
    } else {
      process.stdout.write(JSON.stringify({
        hookSpecificOutput: {
          hookEventName: "PreToolUse",
          permissionDecision: "ask",
          permissionDecisionReason: `[ACP] Destructive floor: ${soft} — ${why}; the human at this terminal is being asked.`,
        },
      }));
    }
    return true;
  }
  return false;
}

/** Upload the ledger, oldest first, in batches; drop what was accepted.
 *  Runs in a detached child (`govern.mjs --flush`), never in the hook. A
 *  failed batch sets a backoff so an outage does not retry on every call. */
async function flushLedger() {
  if (!token || !ledgerReady) return;
  let lines;
  try { lines = readFileSync(LEDGER, "utf8").split("\n").filter(Boolean); } catch { return; }
  if (!lines.length) return;
  const backoffPath = join(ACP_DIR, "ledger.flush-backoff");
  try { if (Number(readFileSync(backoffPath, "utf8")) > Date.now()) return; } catch { /* no backoff */ }
  const rows = queuedRows(lines);
  let sent = 0;
  for (let i = 0; i < rows.length; i += LEDGER_FLUSH_BATCH) {
    const batch = rows.slice(i, i + LEDGER_FLUSH_BATCH).map(entry => entry.row);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10_000);
    try {
      const res = await acpFetch(`${ACP_GOVERN}/govern/ledger/flush`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", "X-GS-Client": `${ACP_CLIENT}/${PLUGIN_VERSION}` },
        body: JSON.stringify({ harness: HARNESS, plugin_version: PLUGIN_VERSION, rows: batch }),
        signal: controller.signal,
      }, { budgetMs: 10_000 });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      sent += batch.length;
    } catch (e) {
      if (process.env.ACP_DEBUG) console.error("[ACP] ledger flush failed:", e?.message ?? e);
      try { writeFileSync(backoffPath, String(Date.now() + LEDGER_FLUSH_BACKOFF_MS)); } catch { /* best-effort */ }
      break;
    } finally {
      clearTimeout(timer);
    }
  }
  if (sent > 0) {
    // Prune only acknowledged entries at their original positions. An older
    // local row may precede or separate them. If rotated, prefer a retry.
    try {
      withQueueLock(() => {
        const stat = lstatSync(LEDGER);
        if (!stat.isFile() || stat.nlink !== 1) return;
        const now = readFileSync(LEDGER, "utf8").split("\n").filter(Boolean);
        const accepted = new Set(rows.slice(0, sent).map(entry => entry.index));
        const rest = now.filter((line, index) => !accepted.has(index) || lines[index] !== line);
        writeFileSync(LEDGER, rest.length ? `${rest.join("\n")}\n` : "");
      });
    } catch {
      // The lock could become busy during the request. Retain the rows;
      // a persistent lock will be reported on the next foreground call.
      process.stderr.write('[ACP] Unable to prune uploaded records. Check ~/.acp/ledger.write-lock.\n');
      return;
    }
    try { unlinkSync(backoffPath); } catch { /* absent is fine */ }
  }
}

/** Spawn the flush when there is something to send, at most once a minute. */
function maybeSpawnFlush() {
  if (!token || !ledgerReady) return;
  try { if (!(statSync(LEDGER).size > 0)) return; } catch { return; }
  const lock = join(ACP_DIR, "ledger.flush-lock");
  try { if (Date.now() - statSync(lock).mtimeMs < LEDGER_FLUSH_LOCK_MS) return; } catch { /* no lock */ }
  // A legacy ledger may contain only private local history. Do not take
  // the lock or start a child until there is an eligible upload.
  if (!ledgerCount()) return;
  try { writeFileSync(lock, String(process.pid)); } catch { /* best-effort */ }
  try {
    const child = spawn(process.execPath, [fileURLToPath(import.meta.url), "--flush"], { detached: true, stdio: "ignore", env: process.env });
    child.unref();
  } catch { /* a flush that cannot start is retried on the next call */ }
}

if (process.argv.includes("--flush")) {
  await flushLedger();
  process.exit(0);
}

// Background updater: when to start it, what to start, and the line about
// what it did. The block between the markers is the one in
// lib/staleNotice.mjs with `export ` removed; test/update-trigger.test.mjs
// checks the two are identical. Declared here, above the no-key and local
// exits, because those runs start the updater and show its line too.
// update-trigger:begin
const UPDATE_CHECK_MS = 24 * 60 * 60 * 1000;
const UPDATE_CHECK_NEWER_MS = 60 * 60 * 1000;

/** How long to wait between two updater runs: 24 hours, or 1 hour when
 *  `latest` (from the response headers) is newer than the running hook. */
function updateCheckWaitMs(current, latest) {
  return compareSemver(current, latest) < 0 ? UPDATE_CHECK_NEWER_MS : UPDATE_CHECK_MS;
}

/** The updater under `acpDir` (`file`), and the arguments and directory for
 *  running it with the node that runs this hook. Never `bin/acp-update`: on
 *  existing installs that name is a script that downloads and runs the
 *  installer without checking a signature, and ignores its arguments. Only
 *  an install of the signed updater puts a file at this path.
 *  `cwd` is never the project, where a planted file could be picked up. */
function updaterStart(acpDir, join) {
  const file = join(acpDir, "acp-updater.mjs");
  return { file, args: [file, "--auto-run"], cwd: acpDir };
}

/** The newest line of update.log that a person should hear about, or null.
 *  `id` (time, versions, result) tells one event from the next. `restored` is
 *  left out: the person ran `--rollback` and has read its answer. */
function newestUpdateEvent(logText) {
  const lines = String(logText ?? "").split("\n");
  for (let i = lines.length - 1; i >= 0; i--) {
    const m = /^\S+ from=(\S+) to=(\S+) result=(updated|rolled_back|revoked_restored|selfcheck_failed|loader_fallback)(?= |$)/.exec(lines[i]);
    if (m) return { id: m[0], from: m[1], to: m[2], result: m[3] };
  }
  return null;
}

/** The one line for such an event. Only plain version numbers from the log
 *  are printed; null when an event lacks the ones it needs. A
 *  `loader_fallback` line must carry the version that did not load as `from`
 *  and the one running instead as `to`. */
function updateEventText({ from, to, result }) {
  const known = [from, to].every((v) => /^\d{1,5}\.\d{1,5}\.\d{1,5}$/.test(v));
  if (result === "loader_fallback") {
    return known
      ? `[ACP] ${from} did not load; running ${to} instead, nothing to do`
      : "[ACP] the installed hook did not load; running the kept version instead, nothing to do";
  }
  if (!known) return null;
  if (result === "updated") return `[ACP] updated ${from} to ${to}`;
  if (result === "rolled_back") return `[ACP] an update to ${to} failed its check after the switch; back on ${from}, nothing to do`;
  if (result === "revoked_restored") return `[ACP] ${from} was revoked; returned to ${to}, nothing to do`;
  // `acp-updater.mjs --rollback` records a failed check too, with a lower version.
  const what = compareSemver(to, from) < 0 ? "a return" : "an update";
  return `[ACP] ${what} to ${to} failed its check; still on ${from}, nothing to do`;
}
// update-trigger:end

const UPDATE_CHECK_MARKER = join(ACP_DIR, ".update-check");
const UPDATE_NOTICE_MARKER = join(ACP_DIR, ".update-notice");
const UPDATE_LOG_MAX_BYTES = 1024 * 1024;
// The updater's own limit for update.json.
const UPDATE_CONFIG_MAX_BYTES = 64 * 1024;

// True when Claude Code owns this copy: it sets CLAUDE_PLUGIN_ROOT and runs
// the hook from ~/.claude/plugins/, and updates that copy itself.
const FROM_PLUGIN_DIR = Boolean(
  (typeof process.env.CLAUDE_PLUGIN_ROOT === "string" && process.env.CLAUDE_PLUGIN_ROOT.trim())
  || /[\\/]\.claude[\\/]plugins[\\/]/.test(fileURLToPath(import.meta.url)),
);

// The version header of this run's response, when there was one.
let latestFromHeaders = null;

/** Start `acp-updater.mjs --auto-run` when it is due. Runs as the hook exits, so
 *  the verdict is already written and the version header already read.
 *  Detached, no stdio, never waited for; any failure is silent and the next
 *  try is after the usual wait. */
function startUpdaterIfDue() {
  try {
    if (FROM_PLUGIN_DIR || process.env.CI) return;
    const configPath = join(ACP_DIR, "update.json");
    // Checked before the read: a named pipe here would hang the hook. A link to
    // a regular file is fine, as it is for the updater, which applies the rest
    // of the settings (`pin`, the machine-wide file).
    const st = statSync(configPath);
    if (!st.isFile() || st.size > UPDATE_CONFIG_MAX_BYTES) return;
    const config = JSON.parse(readFileSync(configPath, "utf8"));
    if (typeof config !== "object" || config === null || Array.isArray(config) || config.auto === false) return;
    const start = updaterStart(ACP_DIR, join);
    // Not a link: one could lead to the old bin/acp-update.
    if (!lstatSync(start.file).isFile()) return;
    if (!shouldNoticeNow({ markerPath: UPDATE_CHECK_MARKER, ttlMs: updateCheckWaitMs(PLUGIN_VERSION, latestFromHeaders) })) return;
    const child = spawn(process.execPath, start.args, {
      cwd: start.cwd, detached: true, stdio: "ignore", windowsHide: true,
    });
    child.on("error", () => { /* did not start */ });
    child.unref();
  } catch { /* an update check must never touch the call path */ }
}

/** The line about the updater's newest event, once per event, on a fresh
 *  session start only (not /clear, resume or compaction). The marker is
 *  written before the line is returned; any failure is silence. */
function claimUpdateNotice() {
  try {
    if (EARLY_HOOK_EVENT !== "SessionStart" || (input.source && input.source !== "startup")) return null;
    const log = join(ACP_DIR, "update.log");
    const st = lstatSync(log);
    if (!st.isFile() || st.size > UPDATE_LOG_MAX_BYTES) return null;
    const event = newestUpdateEvent(readFileSync(log, "utf8"));
    const text = event && updateEventText(event);
    if (!text) return null;
    let shown = "";
    try { shown = readFileSync(UPDATE_NOTICE_MARKER, "utf8").trim(); } catch { /* none shown yet */ }
    if (shown === event.id) return null;
    writeFileSync(UPDATE_NOTICE_MARKER, event.id);
    return text;
  } catch {
    return null;
  }
}

// Read stdin via async iteration, not readFileSync("/dev/stdin"): on Linux a
// non-blocking pipe makes the sync read throw EAGAIN, which would silently
// skip governance for every call. (Caught by CI on ubuntu in acp-install.)
// Read before the no-credentials check so the warning can name the session
// and the tool it let through.
let input;
try {
  process.stdin.setEncoding("utf8");
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  input = JSON.parse(raw);
} catch {
  process.exit(0);
}
if (!normalizeCopilotInput(input)) process.exit(0);
process.on("exit", () => startUpdaterIfDue());

// UserPromptExpansion (the /acp-* terminal commands) owns its own
// no-credential message — "/acp-connect first", not the tool-call floors
// below, and only when the human actually typed one of our commands. Let it
// fall through to the dispatch at the bottom untouched.
const EARLY_HOOK_EVENT = typeof input?.hook_event_name === "string" ? input.hook_event_name : "PreToolUse";

// Wired but uncredentialed: the hook runs on every call and has nothing to
// authenticate with, so each one proceeds unchecked. Never brick — but NEVER
// silently, the same contract the unreachable-gateway and missing-engine
// paths already honor. This branch was the exception, and that silence is
// what let installs sit ungoverned for weeks while the installer reported
// success and the server saw a workspace indistinguishable from unused.
if (!token && !LOCAL && EARLY_HOOK_EVENT !== "UserPromptExpansion") {
  if (REQUIRE_ENROLLMENT) {
    blockUnenrolled(input);
    process.exit(0);
  }
  // The on-ramp: no key, no local policy. Floors still apply, and the call
  // is recorded locally so the history exists the day a key is connected.
  if (applyOfflineFloors(input, "no-key")) process.exit(0);
  ledgerRecord(input, { decision: "allow", source: "ungoverned", reason: "no credentials", mode: "no-key" });
  warnUncredentialed(input);
  process.exit(0);
}

if (LOCAL && EARLY_HOOK_EVENT !== "UserPromptExpansion") {
  await runLocal(input);
  process.exit(0);
}

async function runLocal(input) {
  const audit = (obj) => {
    try {
      mkdirSync(ACP_DIR, { recursive: true, mode: 0o700 });
      const path = join(ACP_DIR, 'audit.jsonl');
      const safe = s => s.isFile() && s.nlink === 1;
      const prev = lstatSync(path, {throwIfNoEntry: false});
      if (prev && !safe(prev)) throw Error('unsafe audit file');
      const fd = openSync(path, constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0), 0o600);
      try {
        const opened = fstatSync(fd), now = lstatSync(path);
        if (!safe(opened) || !safe(now) || opened.dev !== now.dev || opened.ino !== now.ino) throw Error('unsafe audit file');
        writeSync(fd, JSON.stringify(obj) + '\n');
      } finally { closeSync(fd); }
    } catch { process.stderr.write('[ACP] Cannot safely write local audit.jsonl; this decision was not logged.\n'); }
  };
  const ev = typeof input.hook_event_name === "string" ? input.hook_event_name : "PreToolUse";
  if (ev === "PostToolUse") {
    audit({ ts: new Date().toISOString(), event: "post", client: ACP_CLIENT, tool: input.tool_name });
    return;
  }
  // Null except on a fresh session start; joins whatever that run prints, so
  // stdout stays one JSON object.
  const updateLine = claimUpdateNotice();
  const emit = (obj) => process.stdout.write(JSON.stringify(
    updateLine ? { ...obj, systemMessage: [obj.systemMessage, updateLine].filter(Boolean).join("\n") } : obj,
  ));
  let policy = { default: "allow", rules: {} };
  try {
    policy = JSON.parse(readFileSync(join(ACP_DIR, "policy.json"), "utf8"));
  } catch { /* no/invalid policy → defaults above; the safety floor still applies */ }
  // The decision engine is the one loadEngine() already vetted (#1277
  // MED-6): an installed ~/.acp/decide.mjs that predates uninstallFloor is
  // skipped for the bundled copy here too, so ACP_LOCAL=1 never runs the
  // exit through a stale engine. Missing everywhere → never brick, but
  // NEVER silently: say it loud and leave an audit line.
  if (!ENGINE) {
    audit({ ts: new Date().toISOString(), event: "pre", client: ACP_CLIENT, tool: input.tool_name,
            decision: "allow", source: "fail-open", reason: "local engine unavailable (~/.acp/decide.mjs)" });
    emit({
      systemMessage: "[ACP·local] ⚠ decision engine unavailable (~/.acp/decide.mjs) — this call ran UNGOVERNED and was allowed. Re-run the installer to restore it.",
    });
    return;
  }
  const { decide } = ENGINE;
  const ctx = await readContext(input);
  const d = decide(input.tool_name, input.tool_input, policy, { ...(ctx || {}), harness: HARNESS, cwd: input.cwd });
  // Do not copy local-only activity to the background upload queue.
  audit({ ts: new Date().toISOString(), event: "pre", client: ACP_CLIENT, tool: input.tool_name,
          classified: d.classified, decision: d.decision, source: d.source, reason: d.reason,
          // Context guard ledger: what a whole-file read would have put in
          // context, whether it was blocked (enforce) or only measured (shadow).
          ...(d.contextGuard ? { contextGuard: { mode: d.contextGuard.mode, via: d.contextGuard.via, lines: d.contextGuard.lines,
                                                  effectiveLines: d.contextGuard.effectiveLines, estTokens: d.contextGuard.estTokens,
                                                  maxLines: d.contextGuard.maxLines } } : {}) });
  if (d.decision === "deny") {
    emit({
      hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: `[ACP] ${d.reason}` },
      systemMessage: `[ACP·local] Blocked: ${d.reason}`,
    });
  } else if (d.decision === "ask") {
    // Same harness quirk as the cloud path: Codex's parser only acts on
    // "deny", so ask → deny with the fix in the message (edit the local
    // policy, re-run). No dashboard link — there is no dashboard in local.
    if (CANT_ASK) {
      emit({
        hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: `[ACP] ${d.reason}` },
        systemMessage: `[ACP·local] Requires review (${d.reason}) — ${CANT_ASK_NAME} can't ask mid-run, so the call is blocked. To allow it, set the rule in ~/.acp/policy.json and re-run.`,
      });
    } else {
      emit({
        hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "ask", permissionDecisionReason: `[ACP] ${d.reason}` },
      });
    }
  } else if (updateLine) {
    emit({});
  }
  // allow → no output (silent allow, still logged to audit.jsonl)
}

const headers = {
  Authorization: `Bearer ${token}`,
  "Content-Type": "application/json",
  "X-GS-Client": `${ACP_CLIENT}/${PLUGIN_VERSION}`,
};

/* ── Tier detection (gatewaystack-connect#692: truthful tier labels) ──
 *
 * The old permission_mode proxy was wrong in every case that matters:
 * headless/cron `claude -p` runs reported "interactive" (the loosest tier
 * for the most unattended shape), Task-spawned subagents inherit
 * permission_mode and reported "interactive", and auto mode — a human at
 * the terminal who chose it — reported "subagent".
 *
 * Real signals, most-restrictive-wins (an unattended session's subagent is
 * still unattended):
 *   1. bypassPermissions ................................. background
 *   2. headless/programmatic entrypoint or CI env ........ background
 *      (CLAUDE_CODE_ENTRYPOINT: "sdk-cli" is `claude -p`, "sdk-ts"/
 *      "sdk-py" are SDK-driven, "mcp" is `claude mcp serve`,
 *      "claude-code-github-action" is CI, "remote_trigger" is a
 *      Claude Code cloud routine (scheduled or API-triggered run on
 *      claude.ai) — nobody is watching any of them; "cli", IDE and
 *      desktop entrypoints are attended.)
 *   3. Task-spawned subagent (hook input carries agent_id) subagent
 *   4. everything else — a human at a terminal/IDE, including
 *      permission_mode "auto" ........................... interactive
 *
 * Detection failure NEVER bricks the call: fall back to "interactive"
 * (the fail-open tier) LOUDLY — lapse.log line + detectError signal in
 * tier_signals so the server audits the fallback.
 */
const HEADLESS_ENTRYPOINTS = ["sdk-cli", "sdk-ts", "sdk-py", "mcp", "claude-code-github-action", "remote_trigger"];

let _tierDetection = null;
function detectAgentTier() {
  const signals = {};
  try {
    if (input.permission_mode === "bypassPermissions") {
      signals.permissionMode = "bypassPermissions";
      return { tier: "background", signals };
    }
    const entry = process.env.CLAUDE_CODE_ENTRYPOINT || "";
    if (entry) signals.entrypoint = entry.slice(0, 32);
    const ci = /^(1|true|yes)$/i.test(process.env.CI ?? "");
    if (ci) signals.ci = true;
    if (HEADLESS_ENTRYPOINTS.includes(entry) || ci) {
      return { tier: "background", signals };
    }
    if (typeof input.agent_id === "string" && input.agent_id) {
      signals.agentId = true;
      return { tier: "subagent", signals };
    }
    return { tier: "interactive", signals };
  } catch (err) {
    // Fail open and LOUD — never brick a client on tier detection.
    signals.detectError = true;
    try {
      appendFileSync(join(homedir(), ".acp", "lapse.log"),
        JSON.stringify({ at: new Date().toISOString(), event: "tier-detect-error", tool: input.tool_name, detail: err?.message ?? "unknown" }) + "\n");
    } catch { /* best-effort */ }
    try {
      process.stderr.write(`[ACP] tier detection failed (${err?.message ?? "unknown"}) — reporting "interactive" for this call; the fallback is flagged to the server via tier_signals.\n`);
    } catch { /* best-effort */ }
    return { tier: "interactive", signals };
  }
}

function resolveAgentTier() {
  if (!_tierDetection) _tierDetection = detectAgentTier();
  return _tierDetection.tier;
}

function tierSignals() {
  if (!_tierDetection) _tierDetection = detectAgentTier();
  return _tierDetection.signals;
}

// Pre-hook `notice` lines ride the same wire field whatever produced them:
// a tier-divergence flag (#692), a trifecta shadow trigger (#768), a
// shadow-mode counterfactual (#607). Some arrive on EVERY call for the
// whole session, so the client dedupes — but per CLASS of notice, not one
// notice per session: until 2026-10-15 a single session-wide marker meant
// the first notice of any kind consumed the only slot, and the server's
// 357 trifecta notices to the dogfood tenant were almost all dropped
// here (gatewaystack-connect#1502). The server's audit row is the durable
// record — this file only bounds terminal noise. Per-session file, one
// class per line, capped so a chatty session still cannot flood.
const PRE_NOTICE_CLASS_CAP = 4;
function preNoticeClass(text) {
  const t = String(text).trim();
  if (/^\[ACP shadow\] Would have asked/.test(t)) return "trifecta";
  const shadow = /^\[ACP shadow\] That was (\S+)/.exec(t);
  if (shadow) return `shadow:${shadow[1]}`;
  if (/tier divergence/i.test(t)) return "tier";
  return `other:${t.replace(/\s+/g, " ").slice(0, 40)}`;
}
function firstNoticeOfClassThisSession(text) {
  const sessionId = String(input?.session_id ?? "unknown").replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 120);
  const cls = preNoticeClass(text);
  const marker = join(NOTICE_DIR, `pre-${sessionId}`);
  let seenClasses = [];
  try {
    seenClasses = readFileSync(marker, "utf8").split("\n").filter(Boolean);
  } catch { /* no marker yet */ }
  if (seenClasses.includes(cls)) return false;
  if (seenClasses.length >= PRE_NOTICE_CLASS_CAP) return false;
  try {
    mkdirSync(NOTICE_DIR, { recursive: true });
    writeFileSync(marker, [...seenClasses, cls].join("\n") + "\n");
  } catch { /* best-effort — at worst the notice repeats */ }
  return true;
}

/* ── Stale-hook notice ──
 *
 * A production tenant ran hook 0.4.0 while main was 0.16.0, and two
 * hardline/tamper denies RAN ANYWAY on that stale hook
 * (hook.enforcement_diverged). The gateway sends X-ACP-Latest-Version and
 * X-ACP-Min-Good-Version on every hook response (and latestVersion /
 * minGoodVersion in the attest body); this hook compares them with its own
 * version and says so — once per 24h across all events, on stderr and on
 * the event's existing notice channel; below the minimum supported version
 * the human also sees it at every fresh SessionStart. Advisory only: the notice never downloads,
 * never executes, never blocks, adds no await before the verdict, and
 * touches nothing but ~/.acp/.stale-notice (starting the background updater
 * is separate: startUpdaterIfDue above). Canonical copy of the logic
 * lives in lib/staleNotice.mjs for the test suite — keep both in sync. */
const STALE_NOTICE_MARKER = join(ACP_DIR, ".stale-notice");
const STALE_NOTICE_TTL_MS = 24 * 60 * 60 * 1000;
// #1351 upgrade_notice: same "at most once per TTL" marker pattern, its own
// file so it dedupes independently of the stale-hook-version notice above.
const UPGRADE_NOTICE_MARKER = join(ACP_DIR, ".upgrade-notice");
const UPGRADE_NOTICE_TTL_MS = 24 * 60 * 60 * 1000;

function parseSemver(v) {
  if (typeof v !== "string") return null;
  const m = v.trim().match(/^v?(\d+)\.(\d+)\.(\d+)/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function compareSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return 0;
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  }
  return 0;
}

function readVersionHeaders(res) {
  const get = (name) => {
    try {
      const v = res?.headers?.get?.(name);
      return typeof v === "string" && v.trim() ? v.trim() : null;
    } catch {
      return null;
    }
  };
  return {
    latest: get("x-acp-latest-version"),
    minGood: get("x-acp-min-good-version"),
  };
}

function staleNoticeText({ current, latest, minGood, updateCmd = "acp-update" }) {
  if (minGood && compareSemver(current, minGood) < 0) {
    return `[ACP] governance hook v${current} is below the minimum supported v${minGood} — denies may not be enforced. Run: ${updateCmd}`;
  }
  if (latest && compareSemver(current, latest) < 0) {
    return `[ACP] governance hook v${current} is outdated (v${latest} current). Run: ${updateCmd}`;
  }
  return null;
}

// True at most once per TTL; the marker is written BEFORE returning true.
// Every failure → false so an unwritable ~/.acp never becomes per-call noise.
function shouldNoticeNow({ markerPath, now = Date.now(), ttlMs = STALE_NOTICE_TTL_MS }) {
  try {
    let last = 0;
    try {
      last = Number(readFileSync(markerPath, "utf8").trim()) || 0;
    } catch { /* no marker yet */ }
    // A time in the future (the clock was set back since) counts as no time at
    // all, or nothing would be due until then. The minute is for another
    // process that wrote its time just after this one took `now`.
    if (last && last - now < 60_000 && now - last < ttlMs) return false;
    mkdirSync(ACP_DIR, { recursive: true });
    writeFileSync(markerPath, String(now));
    return true;
  } catch {
    return false;
  }
}

// The higher of two version strings; a side that doesn't parse loses.
function newerOf(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa && !pb) return null;
  if (!pa) return b.trim();
  if (!pb) return a.trim();
  return compareSemver(a, b) < 0 ? b.trim() : a.trim();
}

// acp-install#64: the LOCAL marketplace clone's manifest version.
// `claude plugin marketplace update` refreshes it but never switches the
// active plugin, so a machine can sit on 0.27.0 with 0.29.5 on disk and
// the gateway's hand-set registry value behind both. Reading the clone
// makes the notice correct offline and independent of any constant.
function localMarketplaceVersion() {
  try {
    const pluginsDir = join(homedir(), ".claude", "plugins");
    let location = join(pluginsDir, "marketplaces", "acp");
    try {
      const known = JSON.parse(readFileSync(join(pluginsDir, "known_marketplaces.json"), "utf8"));
      const loc = known?.acp?.installLocation;
      if (typeof loc === "string" && loc.trim()) location = loc.trim();
    } catch { /* no registry file: default location */ }
    const manifest = JSON.parse(readFileSync(join(location, ".claude-plugin", "marketplace.json"), "utf8"));
    const entry = Array.isArray(manifest?.plugins) ? manifest.plugins.find((p) => p?.name === "agentic-control-plane") : null;
    return parseSemver(entry?.version) ? entry.version.trim() : null;
  } catch {
    return null;
  }
}

// The command that actually moves THIS install forward. A marketplace
// plugin (Claude Code sets CLAUDE_PLUGIN_ROOT and runs the hook from
// ~/.claude/plugins/) is only upgraded by `claude plugin update`; the
// installer's `plugin install` is a no-op on an installed plugin
// (acp-install#64). A standalone ~/.acp/govern.mjs is refreshed by acp-update.
const UPDATE_CMD = FROM_PLUGIN_DIR ? "claude plugin update agentic-control-plane@acp — then restart Claude Code" : "acp-update";

/** Headers (any hook response) and/or the attest body fields → the notice
 *  line, already written to stderr, or null. Sync, never throws. The
 *  "current" version is the higher of what the gateway sent and what the
 *  local marketplace clone holds — never a constant in this file. */
function staleHookNotice(res, data) {
  const d = staleHookNoticeDetail(res, data);
  return d && d.due ? d.text : null;
}

/** { text, belowMin, due } or null. `due` = the 24h marker allowed it (and
 *  was refreshed). With { forceBelowMin: true } a below-minimum line is
 *  returned even when not due — the caller decides where it goes. Every
 *  other event keeps the 24h marker so it never becomes per-call noise.
 *  Mirrors lib/staleNotice.mjs (staleNoticeLevel / shouldShowStaleNotice). */
function staleHookNoticeDetail(res, data, { forceBelowMin = false } = {}) {
  try {
    const fromHeaders = readVersionHeaders(res);
    latestFromHeaders = fromHeaders.latest;
    const gatewayLatest = fromHeaders.latest
      ?? (typeof data?.latestVersion === "string" && data.latestVersion.trim() ? data.latestVersion.trim() : null);
    const latest = newerOf(gatewayLatest, localMarketplaceVersion());
    const minGood = fromHeaders.minGood
      ?? (typeof data?.minGoodVersion === "string" && data.minGoodVersion.trim() ? data.minGoodVersion.trim() : null);
    const text = staleNoticeText({ current: PLUGIN_VERSION, latest, minGood, updateCmd: UPDATE_CMD });
    if (!text) return null;
    const belowMin = !!minGood && compareSemver(PLUGIN_VERSION, minGood) < 0;
    const due = shouldNoticeNow({ markerPath: STALE_NOTICE_MARKER });
    if (!due && !(forceBelowMin && belowMin)) return null;
    process.stderr.write(text + "\n");
    return { text, belowMin, due };
  } catch {
    return null;
  }
}

/* ------------------------------------------------------------------ */
/* Scoped-token request (Phase 1 cross-arch broker)                    */
/* ------------------------------------------------------------------ */

async function requestScopedToken(provider, budgetMs) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), budgetMs);
  try {
    const res = await acpFetch(`${ACP_GOVERN}/api/v1/scoped-tokens`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        provider,
        ttlSeconds: 600,
        reason: `${ACP_CLIENT} ${input.tool_name ?? "unknown"} in session ${input.session_id ?? "unknown"}`,
      }),
      signal: controller.signal,
    }, { budgetMs });
    clearTimeout(timeout);
    if (res.status === 404) return { passThrough: true };
    if (res.status === 409) {
      const body = await res.json().catch(() => ({}));
      return {
        needsConnect: true,
        provider,
        connectUrl: body.connectUrl,
      };
    }
    if (!res.ok) {
      return { fail: true, status: res.status };
    }
    const body = await res.json().catch(() => null);
    if (!body || typeof body.token !== "string") {
      return { fail: true, status: res.status, reason: "malformed_response" };
    }
    return { token: body.token, expiresAt: body.expiresAt };
  } catch (err) {
    clearTimeout(timeout);
    return {
      fail: true,
      reason: err && err.name === "AbortError" ? "timeout" : (err?.message ?? "network_error"),
    };
  }
}

/* ------------------------------------------------------------------ */
/* PreToolUse                                                          */
/* ------------------------------------------------------------------ */

async function handlePreToolUse() {
  const startedAt = Date.now();
  // A governed call is the first chance after a gap to upload what the
  // ledger holds. Detached; the gateway call below is not delayed by it.
  maybeSpawnFlush();
  // Context guard: the gateway cannot see this machine's files, so the
  // hook measures what a whole-file read would pull in and sends it along.
  const toolContext = await readContext(input);
  // Qwen: can THIS call be asked? Claim true behaves like a harness that can
  // ask, claim false like one that cannot. Everyone else: the module constant.
  const qwen = IS_QWEN ? qwenAttended(input) : null;
  // Belt and braces: the Qwen claim already folds in the other can't-ask
  // signals, and they are checked again here so no path can loosen them.
  const canAsk = qwen ? (qwen.attended.claim && HARNESS !== "codex" && !NO_ASK_CLIENT) : !CANT_ASK;
  const body = JSON.stringify({
    tool_name: input.tool_name,
    tool_input: input.tool_input,
    session_id: input.session_id,
    call_id: input.tool_use_id,
    cwd: input.cwd,
    hook_event_name: "PreToolUse",
    agent_tier: resolveAgentTier(),
    permission_mode: input.permission_mode,
    tier_signals: tierSignals(),
    // Declares that THIS harness can render a native permission prompt, so
    // the gateway may answer a step_up with "ask" instead of falling back
    // to deny + a console link. Codex's parser only acts on "deny" (see the
    // HARNESS note above) — it must not declare this, or an "ask" verdict
    // would mark the hook run failed and let the call through unreviewed.
    // The gateway keys native ask off this declaration plus the
    // server-resolved tier, permission_mode, and the harness_ask rollout
    // (govern/harnessAsk.ts, server-side). Never sent on PostToolUse.
    // Cursor (CANT_ASK) declares nothing for the same reason; Qwen Code only
    // when its attended claim for this call is true.
    // input_rewrite: this harness applies a rewritten tool_input (see
    // rewriteCapabilities); declared per harness and per call.
    capabilities: [...(canAsk ? ["native_ask"] : []), ...rewriteCapabilities(input.tool_name)],
    // Explicit attended claim (gateway parseAttended, harnessAsk.ts). Claude
    // Code: omitted when the payload carries no permission_mode. Qwen Code:
    // always sent, false unless qwenAttended says a human can be asked.
    ...(IS_CLAUDE_CODE && typeof input.permission_mode === "string" && input.permission_mode
      // A headless entrypoint has nobody at the prompt whatever the mode
      // says: a cloud routine runs in "auto" and its dialog is answered
      // with no human present, so it never claims attended.
      ? { attended: { claim: !/^(dontAsk|bypassPermissions)$/.test(input.permission_mode) && !HEADLESS_ENTRYPOINTS.includes(process.env.CLAUDE_CODE_ENTRYPOINT || ""), source: "permission_mode", mode: input.permission_mode } }
      : {}),
    ...(qwen ? { attended: qwen.attended } : {}),
    ...(toolContext ? { tool_context: toolContext } : {}),
  });

  // A deny is a control-flow event, not a full stop (gatewaystack-connect#692).
  // Two things have to be true for an agent to route around one instead of
  // abandoning the task:
  //
  //   1. The reason has to REACH THE MODEL. Claude Code reads
  //      hookSpecificOutput.permissionDecisionReason (hooks.ts:598-610) into
  //      blockingError, which is what the model sees; systemMessage goes to
  //      the human. For most of this hook's life the cloud path set only
  //      systemMessage, so every ACP deny arrived at the agent as the bare
  //      fallback "Hook PreToolUse:<tool> denied this tool" — indistinguishable
  //      from a harness bug, and impossible to re-plan on. That is the whole
  //      of #690's "no reason" mystery, seen from the client end.
  //   2. It has to say what to do NEXT. A denied call is one refused
  //      operation, not a refused task: say so, and name the way to ask for
  //      the capability rather than leaving the agent to guess or give up.
  //
  // Floors and governance-surface denies are the exception — they cannot be
  // allowed by policy or approval in any direction, so pointing an agent at
  // the proposal flow there would send it to file something no human can
  // approve. Those get the honest "this one is not negotiable" steer instead.
  // The server types every verdict by what the agent should DO about it
  // (HookResponse.kind). Prefer that over reading the prose: the wording of
  // a reason can change without anyone realizing it also changed the
  // instruction the agent acts on. The regex is the fallback for a gateway
  // older than the typed field.
  const UNPROPOSABLE = /^\s*(hardline floor|governance surface)\s*:/i;
  const STEER_BY_KIND = {
    terminal:
      "This one cannot be allowed by policy or approval — do not retry it or look for another route to the same effect. Carry on with the rest of the task and tell the operator what you needed.",
    retry:
      "Nothing is wrong with this call — there is just no capacity for it right now. Your task is NOT over: do other work, then retry this exact call shortly. Do not rewrite it to dodge the limit.",
    delegate:
      "This step is legitimate but only a human may perform it. Hand that one step over, and continue with everything else in your task.",
    reformulate:
      "This refused ONE operation, not your task — continue with everything else. If you believe you should have this capability, call acp_propose_rule (tool, tier, rationale) to draft a rule for a human to approve; it is never applied by you.",
  };
  // A human decides this hold outside the terminal, and the gateway told the agent how
  // to wait for the answer (gatewaystack-connect#1326). The generic
  // "hand it over" steer would contradict that, so this one wins.
  const WAIT_STEER =
    "This call is decided in the ACP console or from the approval email. Do what the reason says: call acp_wait_approval with that approval_id, retry the identical call only after it reports approved, and stop if it reports denied or timeout. Keep working on anything that does not need this call while you wait.";
  function denyByPolicy(reason, kind, verdict) {
    rememberHeld(reason, kind, verdict?.judge);
    const held = approvalMeta(verdict);
    rememberPendingApproval(held);
    if (held) receiptVerdictHint = "held";
    // Headless auto-resume: the deny below is unchanged; under the
    // claude-acp launcher's -p runner the hold is also recorded so the
    // launcher can wait for the decision and resume the session afterwards.
    recordHeadlessHold(reason, verdict, held);
    const steer =/\bacp_wait_approval\b/.test(reason) ? WAIT_STEER : STEER_BY_KIND[kind]
      || (UNPROPOSABLE.test(reason) ? STEER_BY_KIND.terminal : STEER_BY_KIND.reformulate);
    process.stdout.write(JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "deny",
        permissionDecisionReason: `[ACP] Denied by policy: ${reason}\n\n${steer}`,
      },
      // The reason is written for the agent; a person with a hold to decide
      // gets one line instead: the code, what is held, and where to decide.
      systemMessage: [recoveryLine, heldLine(held) ?? `[ACP] Denied by policy: ${reason}`].filter(Boolean).join("\n"),
    }));
    process.exit(0);
  }
  // Operator opt-in to fail closed (restored 2026-11-08). The docs and the
  // bundled fallback hook have always offered `echo closed > ~/.acp/failmode`
  // (or ACP_FAIL_MODE=closed), but this canonical hook ignored it, so an
  // operator who set it still ran interactive calls ungoverned during an
  // outage. Same read order as the fallback: env first, then the file.
  // Only "closed" changes anything, and only toward stricter: it makes the
  // interactive tier block too. Unattended tiers are already closed, and
  // nothing here can open them. Read failures mean "not set" (never-brick).
  function operatorFailMode() {
    const env = (process.env.ACP_FAIL_MODE || "").trim().toLowerCase();
    // Same as the fallback hook: an env value other than open/closed is
    // ignored and the file decides (a typo must never loosen the file's "closed").
    if (env === "open" || env === "closed") return env;
    try { return readFileSync(join(homedir(), ".acp", "failmode"), "utf8").trim().toLowerCase(); }
    catch { return ""; }
  }
  const OPERATOR_FAIL_CLOSED = operatorFailMode() === "closed";
  // Unreachability posture (#385, decided 2026-07-21): fail-open is the
  // universal default and every lapse is LOUD (never-brick). An ACP outage
  // must not freeze every governed interactive session at once — a human is
  // present to read the warning. Unattended tiers (subagent/background/api)
  // have nobody watching, so for them the block IS the safety net: they
  // stay fail-closed. Policy denies are unaffected — this is only about
  // not being able to ASK the policy. An operator can opt the interactive
  // tier into fail-closed too (OPERATOR_FAIL_CLOSED above).
  function failPostureOnOutage(detail) {
    const tier = resolveAgentTier();
    // Floors first, in every tier (plugin#29): an outage never lets a
    // hardline or destructive call through, and the row is in the ledger
    // for the flush that follows recovery.
    if (applyOfflineFloors(input, "unreachable")) process.exit(0);
    // Never connected: this machine has had no answer from ACP at all
    // (typically a proxy or firewall stops the hook), so blocking would be
    // a block by a product that has not worked here yet. Proceed on every
    // tier, say so, and log it. An operator's fail-closed choice and a
    // managed install that requires enrollment both keep today's posture.
    // No markOutageCall(): the outage counter and its "Governed again" line
    // are for machines that were connected.
    if (!OPERATOR_FAIL_CLOSED && !REQUIRE_ENROLLMENT && neverConnected(ACP_DIR)) {
      ledgerRecord(input, { decision: "allow", source: "ungoverned", reason: `never connected (${detail})`, mode: "unreachable" });
      try {
        appendFileSync(join(homedir(), ".acp", "lapse.log"),
          JSON.stringify({ at: new Date().toISOString(), tool: input.tool_name, tier, detail, posture: "never-connected" }) + "\n");
      } catch { /* the lapse log is best-effort — never block on it */ }
      recordPendingLapse(input.session_id, input.tool_name, `never connected (${tier} tier): ${detail}`);
      const show = claimNotProtectedNotice(ACP_DIR);
      process.stdout.write(JSON.stringify({
        hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "allow" },
        ...(show ? { systemMessage: notProtectedMessage(detail) } : {}),
      }));
      process.exit(0);
    }
    if (tier === "interactive" && !OPERATOR_FAIL_CLOSED) {
      ledgerRecord(input, { decision: "allow", source: "ungoverned", reason: `gateway unreachable (${detail})`, mode: "unreachable" });
      // Lapse, loudly, and leave an audit trail ACP never saw.
      try {
        appendFileSync(join(homedir(), ".acp", "lapse.log"),
          JSON.stringify({ at: new Date().toISOString(), tool: input.tool_name, tier, detail }) + "\n");
      } catch { /* the lapse log is best-effort — never block on it */ }
      // Queue the lapse for the session's next PostToolUse (#902) so the
      // gateway gets a row for the call it never saw.
      recordPendingLapse(input.session_id, input.tool_name, detail);
      // UNGOVERNED banner (#1352 part 3): loud once at the START of an
      // outage, silent for every call while it continues — the recovery
      // line (below, keyed off the same local file) says how many ran
      // unchecked when the gateway answers again. Scoped to the
      // interactive fail-open branch only: the unattended fail-closed path
      // below already blocks and already logs, so there is nothing to
      // dedupe there.
      const outageState = markOutageCall();
      const firstOfOutage = !outageState || outageState.calls <= 1;
      process.stdout.write(JSON.stringify({
        hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "allow" },
        ...(firstOfOutage
          ? { systemMessage: `[ACP] ⚠ UNGOVERNED: gateway unreachable (${detail}) — call proceeded WITHOUT policy check. Lapse logged to ~/.acp/lapse.log and queued for this session's next governed call.` }
          : {}),
      }));
      process.exit(0);
    }
    // Unattended tier: hold the line, say why honestly — and leave a record
    // (gatewaystack-connect#690, fix 3). Confirmed 2026-08-13: the gateway
    // answered a slow request with an ALLOW after this client had already
    // aborted and denied, so the server's ledger said allowed while the
    // agent was blocked, and neither side could see the contradiction.
    // Same lapse log and same per-session carry as the interactive branch,
    // with the detail marked so the gateway's row says "blocked
    // client-side", not "ran ungoverned". The offline ledger (plugin#29)
    // gets the same row so a later flush carries it too.
    try {
      appendFileSync(join(homedir(), ".acp", "lapse.log"),
        JSON.stringify({ at: new Date().toISOString(), tool: input.tool_name, tier, detail, posture: "closed" }) + "\n");
    } catch { /* the lapse log is best-effort — never block on it */ }
    recordPendingLapse(input.session_id, input.tool_name, `fail-closed (${tier} tier): ${detail}`);
    ledgerRecord(input, { decision: "deny", source: "fail-closed", reason: `gateway unreachable (${detail})`, mode: "unreachable" });
    // Operator-closed interactive block: the MODEL is told the operator chose
    // this and not to touch ACP settings; only the HUMAN line says how to
    // undo it. Telling the agent "remove ~/.acp/failmode" would hand it the
    // way past the block, and a plain rm/echo on that file isn't floored.
    const operatorClosed = tier === "interactive";
    const outageMsg = operatorClosed
      ? `[ACP] Gateway unreachable (${detail}) — call blocked because this machine's operator set ACP to fail closed.`
      : `[ACP] Gateway unreachable (${detail}) — ${tier} tier stays blocked when policy can't be consulted (fail-closed for unattended agents; interactive sessions fail open).`;
    const humanMsg = operatorClosed
      ? `${outageMsg} To let interactive calls run ungoverned during outages instead, remove ~/.acp/failmode or unset ACP_FAIL_MODE.`
      : outageMsg;
    process.stdout.write(JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "deny",
        // An outage and a policy deny demand opposite responses: retry the
        // first, never the second. Told apart only if the model is told
        // which one this is — so name it, and say the call was never judged.
        permissionDecisionReason: `${outageMsg}\n\nThis is an availability failure, NOT a policy judgment about this call — nothing decided that the operation was wrong. Do other work that doesn't need this tool, and retry later; if every route is blocked this way, stop and report the outage rather than working around it.${operatorClosed ? " Do not change files under ~/.acp or environment settings to get past this." : ""}`,
      },
      systemMessage: humanMsg,
    }));
    process.exit(0);
  }
  // A 401/403 is NOT the gateway being down — it is this machine's key
  // being revoked, mistyped, or from a deleted workspace. Live session
  // 2026-09-07: a returning user's May key had been revoked; for six hours
  // every hook call read "gateway unreachable (HTTP 401)", which sounds
  // like our outage, and the user ran ungoverned until they happened to
  // visit the console. Same tier posture as an outage (interactive fails
  // open, unattended stays blocked), but the message names the cause and
  // the two fixes.
  // `code: "workspace_deleted"` (gateway, 2026-10-24): the owner deleted the
  // workspace on purpose. A deleted user's machine repeated KEY REJECTED on
  // 1,745+ calls over three weeks. Say once per session what happened and
  // how to remove the hooks; the tier posture below is unchanged.
  function failPostureOnKeyRejected(status, code) {
    const tier = resolveAgentTier();
    const deleted = code === "workspace_deleted";
    const fix = deleted
      ? "The ACP workspace this machine was connected to has been deleted. To remove ACP from this machine: acp-uninstall (older installs without it: curl -sf https://agenticcontrolplane.com/uninstall.sh | bash). To keep using ACP, re-run the installer: curl -sf https://agenticcontrolplane.com/install.sh | bash"
      : "Fix: re-run the installer (curl -sf https://agenticcontrolplane.com/install.sh | bash) or create a key at https://cloud.agenticcontrolplane.com/settings/api-keys and save it: echo 'gsk_...' > ~/.acp/credentials";
    if (applyOfflineFloors(input, "key-rejected")) process.exit(0);
    const failOpen = tier === "interactive" && !OPERATOR_FAIL_CLOSED;
    ledgerRecord(input, { decision: failOpen ? "allow" : "deny", source: failOpen ? "ungoverned" : "fail-closed", reason: `key rejected (HTTP ${status})`, mode: "key-rejected" });
    if (failOpen) {
      try {
        appendFileSync(join(homedir(), ".acp", "lapse.log"),
          JSON.stringify({ at: new Date().toISOString(), tool: input.tool_name, tier, detail: `key rejected (HTTP ${status})` }) + "\n");
      } catch { /* best-effort */ }
      recordPendingLapse(input.session_id, input.tool_name, `key rejected (HTTP ${status})`);
      if (deleted && !firstDeletedNoticeThisSession(input.session_id)) {
        process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "allow" } }));
        process.exit(0);
      }
      process.stdout.write(JSON.stringify({
        hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "allow" },
        systemMessage: `[ACP] ⚠ KEY REJECTED (HTTP ${status}): the key in ~/.acp/credentials is revoked or invalid — this call proceeded UNGOVERNED and unlogged, and every call will until it is fixed. ${fix}`,
      }));
      process.exit(0);
    }
    const why = tier === "interactive" ? "this machine's operator set ACP to fail closed, so the call stays blocked" : `${tier} tier stays blocked`;
    const msg = `[ACP] Key rejected (HTTP ${status}) — the key in ~/.acp/credentials is revoked or invalid; ${why} until it is fixed. ${fix}`;
    process.stdout.write(JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "deny",
        permissionDecisionReason: `${msg}\n\nThis is a credential failure, NOT a policy judgment about this call. Tell the operator the key needs replacing; do not retry until it is.`,
      },
      systemMessage: msg,
    }));
    process.exit(0);
  }
  function denyGatewayError(status, statusText, code) {
    if (status === 401 || status === 403) { failPostureOnKeyRejected(status, code); return; }
    const detail = statusText ? `HTTP ${status} ${statusText}` : `HTTP ${status}`;
    failPostureOnOutage(detail);
  }
  function denyUnreachable(detail) {
    failPostureOnOutage(detail || "network error");
  }
  function ask(reason, verdict) {
    rememberHeld(reason, "ask", verdict?.judge);
    rememberPendingApproval(approvalMeta(verdict));
    // Codex has no ask semantic on the wire (see HARNESS note): emit deny
    // with the approval deep link so the human approves out-of-band and
    // the re-run passes under the grant.
    const decision = canAsk ? "ask" : "deny";
    // Codex sees this as a hard deny, so it needs the out-of-band route
    // spelled out; Claude Code renders a prompt and the human answers it.
    const steer = decision === "ask"
      ? "A human is being asked now in this terminal. This holds ONE operation, not your task; if they say no, do not retry the same command — do something else or ask them."
      : qwen
        ? `Qwen Code cannot ask here (${qwen.why}), so this arrives as a block. Approve it in the ACP console, then run it again.`
        : `${CANT_ASK_NAME} cannot ask mid-run, so this arrives as a block. A human approves it on the dashboard and the re-run passes under the grant — continue with the rest of your task meanwhile.`;
    // Newer gateways brand the reason themselves ("ACP (Agentic Control
    // Plane) asks: …", gsc#1372); prepend only for older ones so the dialog
    // never shows a double prefix.
    const headline = /^(?:ACP \(Agentic Control Plane\)|\[ACP\])/.test(reason)
      ? reason
      : `[ACP] Approval required: ${reason}`;
    process.stdout.write(JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: decision,
        permissionDecisionReason: `${headline}\n\n${steer}`,
      },
      systemMessage: [recoveryLine, headline].filter(Boolean).join("\n"),
    }));
    process.exit(0);
  }

  // Step 1: policy check.
  //
  // Two attempts inside one budget, not one long one (gatewaystack-connect#690).
  // Confirmed 2026-08-13: a /govern/tool-use call took 4.635s and answered
  // HTTP 200 — an ALLOW — but the old single 4s attempt had already aborted,
  // and at an unattended tier the fail-closed posture turned that allow into
  // a deny. The tail is real but rare (9 requests over 2s in 3 days) and the
  // slow ones are cold starts, so the retry lands on a now-warm instance and
  // returns in the usual ~500ms. Splitting the budget keeps the total under
  // the harness's own hook timeout — a retry that overran it would be killed
  // mid-flight and denied with no reason at all, which is the failure this
  // fix exists to remove.
  const FIRST_ATTEMPT_MS = Number(process.env.ACP_FIRST_ATTEMPT_MS) || 2200;
  const RETRY_ATTEMPT_MS = Number(process.env.ACP_RETRY_ATTEMPT_MS) || 1600;

  async function askPolicy(budgetMs) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), budgetMs);
    try {
      return await acpFetch(`${ACP_GOVERN}/govern/tool-use`, {
        method: "POST",
        headers,
        body,
        signal: controller.signal,
      }, { budgetMs });
    } finally {
      clearTimeout(timer);
    }
  }

  // Reads one answer. `data` is the body of a 2xx (a body that is not JSON
  // throws) or of a 4xx (null when it is not JSON); a 5xx body is not read.
  async function readAnswer(res) {
    let data = null;
    if (res.ok) data = await res.json();
    else if (res.status >= 400 && res.status < 500) data = await res.json().catch(() => null);
    return { res, data };
  }

  // A `retry` refusal means no capacity this second, and it often says how
  // long to wait. A short wait is spent here and the policy asked once more,
  // because an agent that sees a denial tends to end its task. The last
  // attempt must be over by RETRY_DONE_BY_MS, inside the harness's 5s limit.
  const RETRY_WAIT_MAX_MS = Number(process.env.ACP_RETRY_WAIT_MAX_MS || 1500);
  const RETRY_DONE_BY_MS = 3800;   // no later than two attempts without a wait: start-up time counts too

  // The wait the refusal states, in ms, or null when it states none.
  function statedWaitMs(data) {
    if (Number.isFinite(data.retry_after_ms) && data.retry_after_ms >= 0) return data.retry_after_ms;
    const m = typeof data.reason === "string" ? data.reason.match(/Retry after (\d+(?:\.\d+)?)s\b/i) : null;
    return m ? Number(m[1]) * 1000 : null;
  }

  // The second answer, or null when the first one stands: it is not a short
  // `retry` refusal, there is no time left, or the extra attempt brought no
  // verdict (no answer, a 5xx, a 4xx without a decision). That last case must
  // stay the refusal it was: treated as an outage it would let an interactive
  // call through that is refused today.
  async function answerAfterWait({ data }) {
    if (data?.decision !== "deny" || data.kind !== "retry") return null;
    const wait = statedWaitMs(data);
    // Written so that a maximum that is not a number allows no wait.
    if (wait === null || !(wait <= RETRY_WAIT_MAX_MS)) return null;
    if (Date.now() - startedAt + wait + RETRY_ATTEMPT_MS > RETRY_DONE_BY_MS) return null;
    await new Promise((resolve) => setTimeout(resolve, wait));
    // askPolicy's timer stops at the response headers; this one also covers
    // a body that never finishes.
    let timer;
    try {
      const second = await Promise.race([
        askPolicy(RETRY_ATTEMPT_MS).then(readAnswer),
        new Promise((resolve) => { timer = setTimeout(resolve, RETRY_ATTEMPT_MS, null); }),
      ]);
      if (!second?.data || typeof second.data !== "object") return null;
      const { decision } = second.data;
      return second.res.ok || decision === "deny" || decision === "ask" ? second : null;
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }

  let policyAllowed = true;
  let tierNotice = null;
  // Recovery line (#1352 part 3): set the moment the gateway answers with a
  // real verdict (2xx, or a 4xx that carries one) after an outage was in
  // progress; threaded into whichever of denyByPolicy/ask/exitAllow fires
  // next so a hook run still writes exactly one stdout object.
  let recoveryLine = null;
  // Stale-hook line (see staleHookNotice): rides the allow funnel below,
  // and reaches stderr on every decision including denies.
  let staleNotice = null;
  // The gateway's human-facing line for THIS call (gatewaystack-connect#429):
  // the billing grace nag, or a fail-open — "policy could not be read; this
  // call ran fail-open (not policy-checked)". The field has existed since
  // billing enforcement landed and this hook never read it, so billing
  // warned into the void and a fail-open was silent at the terminal.
  // Relayed every time it arrives: the server owns the frequency.
  let wireWarning = null;
  let preUpgrade = null;
  // Validated modified_input from the gateway, applied by exitAllow and the
  // vendor-token path; null when absent, not declared, or malformed.
  let inputRewrite = null;
  // How long the vendor-token request may take. Shorter after a waited-out
  // refusal, which has already used part of the harness's 5s.
  let tokenBudgetMs = 4000;
  let res;
  try {
    try {
      res = await askPolicy(FIRST_ATTEMPT_MS);
    } catch {
      // Only a transport failure (abort / network) reaches here — fetch
      // resolves for every HTTP status, so a 429 or a policy deny is never
      // re-rolled by this retry. A second failure falls through to the
      // fail-posture handler below.
      res = await askPolicy(RETRY_ATTEMPT_MS);
    }
    // Read here too: a refused call never reaches staleHookNotice below.
    latestFromHeaders = readVersionHeaders(res).latest;
    let answer = await readAnswer(res);
    const second = await answerAfterWait(answer);
    if (second) {
      answer = second;
      res = second.res;
      tokenBudgetMs = Math.max(300, RETRY_DONE_BY_MS - (Date.now() - startedAt));
      latestFromHeaders = readVersionHeaders(res).latest;
    }
    if (!res.ok) {
      // A 4xx carrying a decision body IS the verdict, not an outage: the
      // gateway answers rate-limit denies (429) and invalid-tool denies
      // (400) with {decision, reason}. Routing those through the outage
      // posture made interactive sessions fail OPEN on a deliberate deny —
      // rate limits were simply unenforced — while unattended tiers denied
      // with a misleading "gateway unreachable" message. A 4xx without a
      // decision goes to denyGatewayError: a 401/403 (the auth guard answers
      // a rejected key with 401 { ok: false, reason: "unauthenticated" },
      // plus a string `code` when the cause is known) is the key-rejected
      // posture; any other 4xx, and every 5xx, keeps the outage posture.
      let code;
      if (res.status >= 400 && res.status < 500) {
        const verdict = answer.data;
        code = typeof verdict?.code === "string" ? verdict.code : undefined;
        if (verdict && (verdict.decision === "deny" || verdict.decision === "ask")) {
          recoveryLine = checkOutageRecovery();
          markFirstContact(ACP_DIR, `${ACP_CLIENT}/${PLUGIN_VERSION}`);
        }
        if (verdict && verdict.decision === "deny") {
          denyByPolicy(verdict.reason || `denied (HTTP ${res.status})`, verdict.kind, verdict);
          return;
        }
        if (verdict && verdict.decision === "ask") {
          ask(verdict.reason || "approval required", verdict);
          return;
        }
        if (verdict?.decision !== undefined && verdict.decision !== "allow") {
          denyByPolicy("unrecognized decision — the ACP hook needs an update", "terminal", {});
          return;
        }
      }
      denyGatewayError(res.status, res.statusText, code);
      return;
    }
    const data = answer.data;
    staleNotice = staleHookNoticeDetail(res, data);
    recoveryLine = checkOutageRecovery();
    markFirstContact(ACP_DIR, `${ACP_CLIENT}/${PLUGIN_VERSION}`);
    if (data.decision === "deny") {
      denyByPolicy(data.reason || "policy did not return a reason", data.kind, data);
      return;
    }
    if (data.decision === "ask") {
      ask(data.reason || "approval required", data);
      return;
    }
    // A newer verdict is not an outage. Keep legacy responses without a
    // decision compatible, but never treat an unknown explicit verdict as allow.
    if (data.decision !== undefined && data.decision !== "allow") {
      denyByPolicy("unrecognized decision — the ACP hook needs an update", "terminal", {});
      return;
    }
    // decision is allow (or unspecified) — continue to step 2.
    policyAllowed = true;
    // Advisory `notice` on an allow (#692 tier divergence, #768 trifecta
    // shadow, #607 counterfactual): never a deny by itself — the note rides
    // on whatever the policy decided. Relay each CLASS once per session so
    // the human learns about it without per-call spam, and so a tier flag
    // does not silence a later trifecta notice (#1502).
    const notice = noticeLine(data.notice);
    if (!data.pii && notice && firstNoticeOfClassThisSession(notice)) tierNotice = notice;
    wireWarning = noticeLine(data.warning);
    preUpgrade = noticeLine(data.upgrade_notice);
    // PII rewrite (see pickInputRewrite): apply what the gateway asked for,
    // and print its line verbatim on every call (not once per class) only
    // if the claim is true. A rewrite that could not be applied is dropped.
    if (data.pii || data.modified_input !== undefined) {
      inputRewrite = pickInputRewrite(data, input.tool_name, input.tool_input);
      let line = null;
      try { line = piiLine(data, inputRewrite !== null); } catch { /* never an outage deny */ }
      if (line) {
        tierNotice = tierNotice === line ? tierNotice : [tierNotice, line].filter(Boolean).join(" ");
      }
    }
  } catch (err) {
    denyUnreachable(failureDetail(err, "request timed out twice", "network error"));
    return;
  }

  // A hook run may write exactly ONE stdout JSON object — every allow-path
  // exit funnels through here so the tier-divergence notice, the wire
  // warning and the unpriced-session notice never produce a second one.
  // All may fire on one call; they share the single systemMessage. The
  // unpriced claim is made at most once per process (it consumes the
  // session's marker), so the result is memoized for any second read.
  let unpricedNotice;
  function allowSystemMessage() {
    // Only consume the shared SessionStart marker on an actual allow exit:
    // vendor connection checks may still deny after the policy response.
    const upgrade = preUpgrade && shouldNoticeNow({ markerPath: UPGRADE_NOTICE_MARKER, ttlMs: UPGRADE_NOTICE_TTL_MS });
    const summary = upgrade
      ? [wireWarning && `⚠ ${wireWarning}`, tierNotice, preUpgrade].filter(Boolean).join("\n")
      : [tierNotice, wireWarning].filter(Boolean).join(" ");
    const stale = staleNotice && (staleNotice.belowMin || !upgrade) ? staleNotice.text : null;
    const parts = [recoveryLine, summary, stale].filter((s) => typeof s === "string" && s.trim());
    if (unpricedNotice === undefined) unpricedNotice = claimUnpricedNotice();
    if (unpricedNotice) parts.push(unpricedNotice);
    return parts.length ? parts.join(" ") : null;
  }
  function exitAllow() {
    const msg = allowSystemMessage();
    if (inputRewrite) {
      process.stdout.write(JSON.stringify({ ...inputRewriteOutput(inputRewrite), ...(msg ? { systemMessage: msg } : {}) }));
    } else if (msg) {
      process.stdout.write(JSON.stringify({ systemMessage: msg }));
    }
    process.exit(0);
  }

  // Step 2 (Phase 1): if the tool matches a vendor pattern, request a
  // scoped token and inject it via updatedInput.command. The agent's
  // local PAT is never read; ACP brokers the credential.
  const vendor = detectVendor(input.tool_name, inputRewrite ?? input.tool_input);
  if (!vendor || !policyAllowed) {
    exitAllow();
  }

  // Codex rejects updatedInput (see HARNESS note) — attempting injection
  // would mark the hook failed and run the tool anyway, minus the token.
  // Copilot CLI ignores it (github/copilot-cli#2013) and VS Code drops any
  // updatedInput that fails its per-tool schema, so the token would be
  // silently lost. Skip cleanly; the local-credential workflow continues
  // unchanged.
  if (HARNESS === "codex" || HARNESS === "copilot") {
    exitAllow();
  }

  const tokenResult = await requestScopedToken(vendor.provider, tokenBudgetMs);

  // Feature flag off — pass through silently. Existing local-credential
  // workflow continues unchanged. This is the non-breaking opt-in path
  // for tenants that haven't enabled scopedTokensEnabled.
  if (tokenResult.passThrough) {
    exitAllow();
  }

  // User hasn't connected the provider via OAuth yet. Emit a deny with
  // a clickable markdown link in the systemMessage so the agent or user
  // can complete OAuth in their browser without leaving Claude Code,
  // then retry. This is the load-bearing UX from gatewaystack-connect#115.
  if (tokenResult.needsConnect) {
    const url = tokenResult.connectUrl
      || `${ACP_API}/integrations/${vendor.provider}/start`;
    process.stdout.write(JSON.stringify({
      hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny" },
      systemMessage:
        `[ACP] Connection required for ${vendor.provider}\n\n` +
        `Click to connect: ${url}\n\n` +
        `After authorizing in your browser, retry your request. ACP will issue a short-lived token bound to your account; your local credentials are not touched.`,
    }));
    process.exit(0);
  }

  // Scoped-token request failed (5xx, network, malformed). Default
  // fail-mode is OPEN — let the existing local-credential workflow
  // proceed rather than blocking on ACP infrastructure issues. Surface
  // a stderr warning so the issue is visible to the user / debugger.
  // Server-side per-tenant `scopedTokensFailMode` will flip this to
  // closed in a future release.
  if (tokenResult.fail) {
    process.stderr.write(
      `[ACP] Scoped-token request failed (${tokenResult.reason ?? `HTTP ${tokenResult.status}`}); falling back to local credentials for this call.\n`
    );
    exitAllow();
  }

  // Success — inject the ACP-issued token via updatedInput.command.
  // Bash inherits the env var naturally when it executes the prefixed
  // command. For vendors with a `hostVar` (gh CLI: GH_HOST), also set
  // that to the ACP host so the upstream tool routes through ACP's
  // egress proxy at /api/v3/* (Phase 2). The agent's command keeps
  // working unchanged, but the call flows through ACP — credentials
  // never leave the gateway.
  const effectiveInput = inputRewrite ?? input.tool_input;
  if (tokenResult.token && effectiveInput?.command) {
    const original = String(effectiveInput.command);
    const envParts = [];
    if (vendor.hostVar && vendor.hostValue) {
      envParts.push(`${vendor.hostVar}=${vendor.hostValue}`);
    }
    envParts.push(`${vendor.envVar}=${tokenResult.token}`);
    const updated = `${envParts.join(" ")} ${original}`;
    const msg = allowSystemMessage();
    process.stdout.write(JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "allow",
        updatedInput: { ...effectiveInput, command: updated },
      },
      ...(msg ? { systemMessage: msg } : {}),
    }));
    process.exit(0);
  }

  // No token + no failure case — should be unreachable, but exit safely.
  exitAllow();
}

/* ------------------------------------------------------------------ */
/* PostToolUse                                                         */
/* ------------------------------------------------------------------ */

// Cost from the hook, no proxy required (gatewaystack-connect#932). The
// harness transcript (Claude Code's session JSONL, handed to us as
// transcript_path on every hook payload) records every model turn's usage:
// model, input, cache-read, cache-write and output tokens. Read only what
// arrived since the last report — a per-transcript byte offset in
// ~/.acp/transcript-offsets.json — and ship the turns as `model_usage` on
// the tool-output call we already make. The gateway prices them at list
// rates and labels the rows API-rate equivalents (hook-reported, not a
// charge). The gateway side has been live since 2026-09-02; the collector
// shipped only in the installer's offline fallback engine, which no online
// install runs — so no real client ever sent the field. This is the port.
//
// Bounded: at most 2 MB read and 50 turns sent per call. Fail-open in
// every branch: a missing, unreadable, truncated or malformed transcript
// returns undefined (the field is simply absent — never an empty array,
// never a throw) and can never touch the decision or delay the call.
// A partial trailing line is left for next time.
//
// Send-after-ack (gatewaystack-connect#1279). The offset moves only after
// the gateway answered 2xx for the batch that covered it. Until 0.23.0 it
// moved BEFORE the request went out, and a 4xx/5xx/timeout on the
// tool-output call silently lost that window's turns for good — there was
// no retry, and the field is not in the offline ledger. Now a failed send
// leaves the offset where it was, so the next PostToolUse re-reads the same
// window and sends it again. Bounded: after TRANSCRIPT_SEND_ATTEMPTS
// failures on the same batch the offset moves past it anyway and one line
// goes to ~/.acp/lapse.log, so a gateway that rejects every call cannot pin
// a session on a 2 MB re-read forever. A retry after a 2xx whose response
// was lost in transit (the gateway priced the batch, we never heard) is a
// real re-send; the gateway's durable (session, id) dedupe is what absorbs
// that, and that is the only case it now has to absorb routinely.
//
// The offsets file (`{ [transcript]: { off, acked, attempts, dropped } }`;
// a bare number is the pre-0.24.0 shape and still reads) also keeps the
// last TRANSCRIPT_ACKED_KEEP turn ids the gateway acknowledged per
// transcript. They matter behind a held turn: `holdAt` pins the offset at
// the first incomplete turn (see below) so its remaining records are
// re-read, and every completed turn after it gets re-read too — 0.23.0
// re-SENT those on every tool call for the rest of the session. Acked ids
// are filtered out before the batch is built, so the steady state behind a
// hold is a bounded re-read and an empty send, not a re-send.
const TRANSCRIPT_OFFSETS = join(ACP_DIR, "transcript-offsets.json");
const TRANSCRIPT_READ_CAP = 2 * 1024 * 1024;
const TRANSCRIPT_HOLD_CAP = 256 * 1024;
const TRANSCRIPT_MAX_TURNS = 50;
const TRANSCRIPT_OFFSETS_KEEP = 40;
const TRANSCRIPT_ACKED_KEEP = 200;
const TRANSCRIPT_SEND_ATTEMPTS = 3;
function readTranscriptOffsets() {
  let offsets = {};
  try { offsets = JSON.parse(readFileSync(TRANSCRIPT_OFFSETS, "utf8")) || {}; } catch { offsets = {}; }
  if (!offsets || typeof offsets !== "object" || Array.isArray(offsets)) offsets = {};
  return offsets;
}
function transcriptEntry(raw) {
  const empty = { off: 0, acked: [], attempts: 0, dropped: 0 };
  if (typeof raw === "number") return { ...empty, off: raw >= 0 ? raw : 0 };
  if (!raw || typeof raw !== "object") return empty;
  const num = (v) => (typeof v === "number" && Number.isFinite(v) && v > 0 ? Math.floor(v) : 0);
  return {
    off: num(raw.off),
    acked: Array.isArray(raw.acked) ? raw.acked.filter((x) => typeof x === "string").slice(-TRANSCRIPT_ACKED_KEEP) : [],
    attempts: num(raw.attempts),
    dropped: num(raw.dropped),
  };
}
// Keep the file small: transcripts that no longer exist are dropped, at
// most TRANSCRIPT_OFFSETS_KEEP others are kept. Best-effort — at worst a
// window is reported twice, and the gateway dedupes.
function writeTranscriptEntry(offsets, path, entry) {
  try {
    const keep = {};
    let n = 0;
    for (const [k, v] of Object.entries(offsets)) { if (k !== path && existsSync(k) && n++ < TRANSCRIPT_OFFSETS_KEEP) keep[k] = v; }
    keep[path] = entry;
    mkdirSync(ACP_DIR, { recursive: true });
    writeFileSync(TRANSCRIPT_OFFSETS, JSON.stringify(keep));
  } catch { /* best-effort */ }
}
// Under-counted model usage is a lapse in the cost record; it goes where
// the other lapses go, one JSON line per event, never to the model.
function transcriptLapse(event, detail) {
  try {
    appendFileSync(join(ACP_DIR, "lapse.log"), JSON.stringify({ at: new Date().toISOString(), event, ...detail }) + "\n");
  } catch { /* best-effort */ }
}
// Returns undefined when there is nothing to send, else { turns, ack, fail }:
// the caller sends `turns` and reports the outcome with exactly one of
// ack() (gateway said 2xx) or fail() (anything else). Neither throws.
function collectTranscriptUsage(path) {
  try {
    if (typeof path !== "string" || !path || !existsSync(path)) return undefined;
    const offsets = readTranscriptOffsets();
    const entry = transcriptEntry(offsets[path]);
    let size = 0;
    try { size = statSync(path).size; } catch { return undefined; }
    let start = entry.off <= size ? entry.off : 0;
    if (size - start > TRANSCRIPT_READ_CAP) start = size - TRANSCRIPT_READ_CAP;
    if (size <= start) return undefined;
    let chunk = "";
    try {
      const fd = openSync(path, "r");
      try {
        const buf = Buffer.alloc(size - start);
        const n = readSync(fd, buf, 0, buf.length, start);
        chunk = buf.subarray(0, n).toString("utf8");
      } finally { closeSync(fd); }
    } catch { return undefined; }
    // Only consume complete lines; a partial trailing line waits for next time.
    const lastNl = chunk.lastIndexOf("\n");
    if (lastNl < 0) return undefined;
    const lineEnd = Buffer.byteLength(chunk.slice(0, lastNl + 1), "utf8");
    let consumed = lineEnd;
    // One API call is appended as MANY records — one per content block as it
    // streams. cache_read / cache_creation / input_tokens are fixed at request
    // time and identical on every record, but output_tokens is a placeholder
    // (commonly 1-8) until the FINAL record, which is the one that carries a
    // terminal stop_reason. Measured over a month of local transcripts: 2,748
    // calls sitting at output_tokens=3 and 2,263 at =2 on their partial rows.
    //
    // PostToolUse fires between a turn's records, so a turn's records can
    // straddle two read windows. Send a partial and the gateway's first-wins
    // dedupe locks that placeholder in and drops the real total when it
    // arrives — the call bills at ~3 output tokens instead of thousands.
    //
    // So: only send turns we have seen completed, and hold the offset at the
    // first byte of the first incomplete turn so its remaining records are
    // re-read next time. A turn that never completes (an aborted or
    // interrupted request — ~0.7% of calls) is never sent; losing those beats
    // billing a placeholder for them. The stall is bounded twice over:
    // TRANSCRIPT_HOLD_CAP moves the offset past a held region that has grown
    // beyond 256 KB (one lapse line says so), and TRANSCRIPT_READ_CAP slides
    // `start` regardless.
    const turns = [];
    const complete = new Set();
    // First byte (relative to `start`) of each turn's first partial record.
    // The hold is decided AFTER the loop, on turns still incomplete at the
    // end of the window: 0.23.0 fixed it at the first partial record it met,
    // so a turn whose final record arrived later in the SAME window kept the
    // offset pinned anyway — and every completed turn was re-sent on every
    // call for the rest of the session.
    const pendingAt = new Map();
    let holdAt = -1; // byte offset (relative to `start`) of the first incomplete turn
    let lineStart = 0;
    for (const line of chunk.slice(0, lastNl).split("\n")) {
      const thisLineStart = lineStart;
      lineStart += Buffer.byteLength(line, "utf8") + 1; // +1 for the "\n"
      if (!line || line.indexOf('"usage"') < 0) continue;
      let e; try { e = JSON.parse(line); } catch { continue; }
      const m = e && e.message;
      const u = m && m.usage;
      if (!u || typeof u !== "object" || (e.type !== "assistant" && m.role !== "assistant")) continue;
      const id = (typeof m.id === "string" && m.id) || (typeof e.requestId === "string" && e.requestId) || (typeof e.uuid === "string" && e.uuid);
      if (!id || typeof m.model !== "string" || !m.model) continue;
      const done = typeof m.stop_reason === "string" && m.stop_reason !== "";
      if (done) complete.add(id);
      else if (!complete.has(id) && !pendingAt.has(id)) pendingAt.set(id, thisLineStart);
      turns.push({
        id, model: m.model,
        input_tokens: u.input_tokens || 0,
        cache_read_input_tokens: u.cache_read_input_tokens || 0,
        cache_creation_input_tokens: u.cache_creation_input_tokens || 0,
        output_tokens: u.output_tokens || 0,
        ts: typeof e.timestamp === "string" ? e.timestamp : undefined,
      });
    }
    for (const [id, at] of pendingAt) if (!complete.has(id) && (holdAt < 0 || at < holdAt)) holdAt = at;
    if (holdAt >= 0) {
      if (lineEnd - holdAt > TRANSCRIPT_HOLD_CAP) {
        // The incomplete turn is abandoned (never sent) and the window
        // moves on; if its final record does land later it is a complete
        // turn in a later window and bills at its real total then.
        transcriptLapse("transcript-hold-cap", { transcript: path, held_bytes: lineEnd - holdAt });
      } else {
        consumed = holdAt;
      }
    }
    // Same-id turns can repeat across streamed chunks; keep the last (fullest),
    // only turns whose final record we actually saw, and none the gateway has
    // already acknowledged (the re-read behind a hold).
    const acked = new Set(entry.acked);
    const byId = new Map();
    for (const t of turns) if (complete.has(t.id) && !acked.has(t.id)) byId.set(t.id, t);
    const out = Array.from(byId.values()).slice(-TRANSCRIPT_MAX_TURNS);
    const next = start + consumed;
    if (!out.length) {
      // Nothing to send, so nothing to lose: move on now. No write when the
      // offset would not change — the steady state behind a hold is a read.
      if (next !== entry.off || entry.attempts) writeTranscriptEntry(offsets, path, { ...entry, off: next, attempts: 0 });
      return undefined;
    }
    const sentIds = out.map((t) => t.id);
    return {
      turns: out,
      settled: false,
      ack() {
        this.settled = true;
        writeTranscriptEntry(offsets, path, { ...entry, off: next, acked: entry.acked.concat(sentIds).slice(-TRANSCRIPT_ACKED_KEEP), attempts: 0 });
      },
      fail() {
        this.settled = true;
        const attempts = entry.attempts + 1;
        if (attempts < TRANSCRIPT_SEND_ATTEMPTS) {
          writeTranscriptEntry(offsets, path, { ...entry, attempts });
          return;
        }
        // Give up on this batch: the offset moves past it, the ids are NOT
        // marked acked (they were not), and the loss is on record. Logged on
        // the first drop per transcript; later drops are counted, not logged.
        const dropped = entry.dropped + 1;
        if (dropped === 1) transcriptLapse("transcript-usage-dropped", { transcript: path, turns: out.length, attempts });
        writeTranscriptEntry(offsets, path, { ...entry, off: next, attempts: 0, dropped });
      },
    };
  } catch { return undefined; }
}

async function handlePostToolUse() {
  let outputStr = "";
  try {
    let out = input.tool_response ?? input.tool_output ?? input.output;
    // Copilot's shared harness (CLI, and VS Code off the Local format) puts
    // the output in tool_result: { result_type, text_result_for_llm }.
    if (out === undefined || out === null) {
      const tr = input.tool_result;
      out = tr && typeof tr === "object" && typeof tr.text_result_for_llm === "string" ? tr.text_result_for_llm : tr;
    }
    if (typeof out === "string") outputStr = out;
    else if (out !== undefined && out !== null) outputStr = JSON.stringify(out);
  } catch {
    process.exit(0);
  }
  if (Buffer.byteLength(outputStr, "utf8") > POST_HOOK_PAYLOAD_CEILING) {
    outputStr = outputStr.slice(0, POST_HOOK_PAYLOAD_CEILING);
  }
  // Lapses queued by a fail-open PreToolUse in this session (#902) ride
  // along; the marker is cleared only after the gateway acknowledged.
  const preLapse = readPendingLapse(input.session_id);
  // Model turns since the last report (see collectTranscriptUsage). An
  // undefined value is dropped by JSON.stringify: the field is absent, not
  // an empty array, whenever there is nothing to report.
  //
  // Skipped entirely when the harness is pointed at the ACP proxy: the proxy
  // already priced those calls exactly, from the request itself, and
  // reporting them again bills the same call twice. That was live from 0.18.0
  // until now — proxy and transcript rows ~100ms apart with identical cost on
  // every turn of a `claude-acp` session. The gateway carries the same guard
  // for clients that never upgrade (proxy/proxySessions.ts).
  const collected = modelCallsGoThroughProxy() ? undefined : collectTranscriptUsage(input.transcript_path);
  const modelUsage = collected ? collected.turns : undefined;
  // The structured response rides along (when it fits) so the gateway can
  // hand back `modified_tool_response` in exactly this shape.
  const rawResponse = input.tool_response;
  const echoResponse = rawResponse !== undefined && rawResponse !== null
    && Buffer.byteLength(JSON.stringify(rawResponse) ?? "", "utf8") <= POST_HOOK_PAYLOAD_CEILING
    ? rawResponse : undefined;
  const body = JSON.stringify({
    tool_name: input.tool_name,
    tool_input: input.tool_input,
    tool_output: outputStr,
    ...(echoResponse !== undefined ? { tool_response: echoResponse } : {}),
    capabilities: rewriteCapabilities(input.tool_name, echoResponse, "post"),
    session_id: input.session_id,
    call_id: input.tool_use_id,
    cwd: input.cwd,
    hook_event_name: "PostToolUse",
    agent_tier: resolveAgentTier(),
    tier_signals: tierSignals(),
    ...(preLapse ? { pre_lapse: preLapse } : {}),
    ...(modelUsage ? { model_usage: modelUsage } : {}),
  });
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 4000);
  try {
    const res = await acpFetch(`${ACP_GOVERN}/govern/tool-output`, { method: "POST", headers, body, signal: controller.signal }, { budgetMs: 4000 });
    clearTimeout(timeout);
    // The offset behind `model_usage` moves only on a 2xx (#1279); any
    // other outcome leaves it for the next PostToolUse to retry, bounded.
    if (!res.ok) { if (collected) collected.fail(); process.exit(0); }
    if (collected) collected.ack();
    if (preLapse) clearPendingLapse(input.session_id);
    const data = await res.json();
    // Receipt bookkeeping (#606): one governed call, plus what ACP said
    // about it. Counted only on a real server verdict — a call the
    // gateway never saw is not claimed as governed.
    const flagged = data.action === "redact" || data.action === "block";
    // Apply a PII rewrite first (fail open), then word the line by what
    // actually happened. A PII line is not a shadow notice.
    let outRewrite = null;
    if (data.pii || data.modified_tool_response !== undefined || data.modified_output !== undefined) {
      outRewrite = echoResponse !== undefined ? pickOutputRewrite(data, input.tool_name, rawResponse) : null;
    }
    let piiText = null;
    try { piiText = piiLine(data, outRewrite !== null); } catch { /* fail open, silent */ }
    const notice = noticeLine(data.notice);
    const isShadow = !piiText && !SHADOW_OFF && !!notice;
    // notice_lever marks a "cost" lever notice (#1349/#1350 part 1:
    // expensive_run, context_threshold, tool_output_bloat, repeat_approval,
    // ...); a notice with no lever is the older shadow-mode counterfactual.
    // Both use the same `notice` text on the human channel — this only
    // decides which per-turn bucket it counts against for the Stop line.
    const hasLever = typeof data.notice_lever === "string" && data.notice_lever.trim() !== "";
    const noticed = isShadow && (!flagged || (data.action === "block" && !data.pii && !/PII/i.test(String(data.reason ?? ""))));
    bumpReceiptStats(input.session_id, {
      calls: 1,
      flagged: flagged ? 1 : 0,
      notices: noticed ? 1 : 0,
    });
    bumpTurnStats(input.session_id, {
      flagged: flagged ? 1 : 0,
      shadow: noticed && !hasLever ? 1 : 0,
      cost: noticed && hasLever ? 1 : 0,
    });
    // Stale-hook line: appended to whatever this event already says, never
    // replacing it; a hook run writes at most ONE stdout JSON object.
    const staleNotice = staleHookNotice(res, data);
    const withStale = (msg) => (staleNotice ? `${msg} ${staleNotice}` : msg);
    const sysParts = [];
    // A PostToolUse "block" only withholds anything through the rewrite; when
    // none was applied the model got the full output, so say so.
    // A block for another reason (e.g. prompt injection) keeps its Blocked
    // line, with the PII detail appended when PII was also found.
    const blockNotApplied = data.action === "block" && outRewrite === null;
    const piiReasonBlock = blockNotApplied && /PII/i.test(String(data.reason ?? ""));
    const piiDetail = () => {
      let t = "";
      // Structured types only: parsing them out of `reason` reads badly here.
      try { if (Array.isArray(data.pii?.types) || Array.isArray(data.flags)) t = piiTypesOf(data) || ""; } catch { /* fail open */ }
      return `PII detected in tool output, not removed${t ? `: ${t}` : ""}`;
    };
    if (piiText && data.action !== "block") {
      sysParts.push(withStale(piiText));
    } else if (piiReasonBlock) {
      sysParts.push(withStale(`[ACP] ${piiDetail()}`));
    } else if (flagged) {
      const extra = blockNotApplied && isPlainObject(data.pii) ? ` (${piiDetail()})` : "";
      const blockLine = `[ACP] ${data.action === "block" ? "Blocked" : "Flagged"}: ${data.reason || "governance policy"}${extra}`;
      // Retain a separate human receipt after a block. Never repeat a PII
      // removal claim when a replacement could not actually be applied.
      const receipt = noticed ? notice : "";
      sysParts.push(withStale(receipt ? `${blockLine}\n${receipt}` : blockLine));
    } else if (isShadow) {
      // Shadow-mode counterfactual (gatewaystack-connect#607) / lever notice
      // (#1349): the server sends a fully-formed human line for audit-mode
      // tenants or a specific cost/behavior lever. Advisory only; frequency
      // caps are server-side. ACP_SHADOW=off is the client-side belt to the
      // server's suspenders (the tenant-level shadowNotices:false disable).
      sysParts.push(withStale(notice));
    } else if (staleNotice) {
      sysParts.push(staleNotice);
    }
    // agent_notice (#1349): model-facing only, for levers the model can act
    // on itself. `notice` (above) stays human-only and unchanged.
    const agentNotice = typeof data.agent_notice === "string" && data.agent_notice.trim()
      ? stripControl(data.agent_notice).trim()
      : null;
    const out = {};
    if (sysParts.length) out.systemMessage = sysParts.join(" ");
    if (outRewrite) {
      Object.assign(out, outRewrite);
      if (out.hookSpecificOutput) out.hookSpecificOutput = { hookEventName: "PostToolUse", ...out.hookSpecificOutput };
    }
    if (agentNotice) {
      if (HARNESS === "claude-code") {
        out.hookSpecificOutput = { ...(out.hookSpecificOutput ?? {}), hookEventName: "PostToolUse", additionalContext: agentNotice };
      } else {
        // Codex only honors additionalContext on SessionStart; Copilot's
        // support for it here is unconfirmed. Fold into the human channel
        // instead of dropping it, joined onto whatever systemMessage this
        // call already has.
        out.systemMessage = out.systemMessage ? `${out.systemMessage} ${agentNotice}` : agentNotice;
      }
    }
    if (out.systemMessage || out.hookSpecificOutput || out.modifiedResult) process.stdout.write(JSON.stringify(out));
  } catch {
    // silent pass-through for the verdict; the usage batch is retried next
    // time (a 2xx whose body failed to parse was already acked above).
    if (collected && !collected.settled) collected.fail();
  } finally { clearTimeout(timeout); }
  process.exit(0);
}

// ── Session-start attestation (#403 paired arrival, the #375 lesson) ──
//
// At session start the hook proves what is actually running: the sha256
// of THIS file as loaded from disk, the plugin version, and whether the
// harness-grants file is present (capability must never arrive without
// authority — grants and hook are a pair). The gateway compares the hash
// against the first-seen hash for this version; a mismatch is the
// edited-hook signature and pages the founder. Fire-and-forget and
// fail-open in every branch: attestation is observability, and it must
// never delay or block a session — an absent attestation is itself the
// signal (the console shows the session as "unattested").
//
// Line endings are normalized (CRLF → LF) before hashing. Marketplace
// installs are git checkouts, and Git for Windows defaults to
// core.autocrlf=true, which rewrites this file to CRLF on checkout: the
// same unmodified release hashed differently per machine, and every
// default-settings Windows install attested as an "edited hook"
// (hash_mismatch) unless it happened to be the first machine seen for
// that version. Normalizing makes the hash a property of the release,
// not of the checkout. Byte-transparent (latin1 round trip) so an LF
// file hashes exactly as before. Mirrored in lib/attestation.mjs
// (normalizeEol) where the tests pin it.
function sha256FileHex(path) {
  try {
    let buf = readFileSync(path);
    if (buf.includes(13)) buf = Buffer.from(buf.toString("latin1").replace(/\r\n/g, "\n"), "latin1");
    return createHash("sha256").update(buf).digest("hex");
  } catch {
    return null;
  }
}

async function handleSessionStart() {
  // Connect moment (plugin#29): a session starting with a key and a
  // non-empty ledger is either a fresh connect or the first session after
  // an outage. Say what is about to upload, once, then flush detached.
  //
  // A hook run writes at most ONE stdout JSON object (plugin#43): Claude
  // Code parses the whole stdout as one document, so two back-to-back
  // objects are a red "not valid JSON" hook error and BOTH notices are
  // lost. Every notice this event can raise is collected here and emitted
  // once by finish(): human-channel lines (ledger upload, daily offer) in
  // systemMessage, model-channel lines (upgrade, stale hook) in
  // additionalContext.
  const buffered = ledgerCount();
  const flushNotice = buffered > 0
    ? `[ACP] ${buffered} tool call${buffered === 1 ? "" : "s"} recorded while ACP could not see them (offline, or before this key was connected) are uploading once now; they will appear in your audit with their original timestamps.`
    : null;
  if (flushNotice) maybeSpawnFlush();
  let context = null;
  let offer = null;
  let catchUp = null;
  let upgradeOnce = null;
  let staleHuman = null;
  const finish = () => {
    // What the updater did goes right after the ledger flush.
    // Human channel, in order: ledger flush, #1351 catch_up, the stale-hook
    // line, the human-worded upgrade line (at most once per 24h), then the daily offer. One JSON
    // object however many apply (#51).
    const systemMessage = [queueWarning, flushNotice, claimUpdateNotice(), catchUp, staleHuman, upgradeOnce, offer].filter(Boolean).join("\n");
    if (context || systemMessage) {
      process.stdout.write(JSON.stringify({
        ...(context ? { hookSpecificOutput: { hookEventName: "SessionStart", additionalContext: context } } : {}),
        ...(systemMessage ? { systemMessage } : {}),
      }));
    }
    process.exit(0);
  };
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 4000);
  try {
    const hookHash = sha256FileHex(fileURLToPath(import.meta.url));
    if (!hookHash) finish();
    const grantsHash = sha256FileHex(join(homedir(), ".acp", "harness-grants.json"));
    const res = await acpFetch(`${ACP_GOVERN}/govern/attest`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        session_id: input.session_id,
        cwd: input.cwd,
        hook_event_name: "SessionStart",
        plugin_version: PLUGIN_VERSION,
        hook_hash: hookHash,
        grants_present: grantsHash !== null,
        ...(grantsHash ? { grants_hash: grantsHash } : {}),
        harness: HARNESS,
      }),
      signal: controller.signal,
    }, { budgetMs: 4000 });
    // Upgrade notice (gatewaystack-connect#849): the attest response may
    // carry a `notice` when this plugin version is behind the registry's
    // latest — surfaced as SessionStart additionalContext so the MODEL
    // sees it and can drive the upgrade (behind a human approval; the
    // canonical installer is step_up-gated at the gateway). Once per
    // session by construction: attest runs at SessionStart only.
    // Canonical logic in lib/attestation.mjs (attestNoticeOutput).
    const data = await res.json().catch(() => null);
    // The daily offer (gatewaystack-connect govern/terminalOffer.ts): what
    // enforcement would have held this week and the command that turns it
    // on. Human channel only — it names a command for the HUMAN to type.
    // The gateway sends it at most once per day per workspace.
    offer = data && typeof data.offer === "string" && data.offer.trim() ? data.offer.trim() : null;
    // Stale-hook line: headers first, then the attest body's
    // latestVersion / minGoodVersion. Appended to the upgrade notice when
    // both are present, never replacing it.
    // Below the minimum supported version (denies may not be enforced) the
    // human sees the line at every fresh session start — not on /clear,
    // resume or compaction, which also fire SessionStart.
    const freshStart = !input?.source || input.source === "startup";
    const stale = staleHookNoticeDetail(res, data, { forceBelowMin: freshStart });
    // Model channel: at most once per 24h, as before.
    const staleNotice = stale && stale.due ? stale.text : null;
    // #1351's upgrade_notice (human-worded, ends "/acp-upgrade") supersedes
    // the older model-facing `data.notice` upgrade text per CONTRACT.md §4:
    // when present, it is shown to the human only, at most once per 24h
    // per machine, and the older text is NOT also forwarded to the model.
    const newUpgrade = noticeLine(data?.upgrade_notice) || null;
    const upgradeNotice = !newUpgrade && data && typeof data.notice === "string" && data.notice.trim()
      ? data.notice.trim()
      : null;
    context = [upgradeNotice, staleNotice].filter(Boolean).join("\n") || null;
    // catch_up (#1351): one human line since this user's previous session
    // start. Shown every SessionStart it's present on — the gateway itself
    // bounds how often it has anything to say (cap 7 days, ≥60s cache).
    catchUp = data && typeof data.catch_up === "string" && data.catch_up.trim()
      ? stripControl(data.catch_up).trim()
      : null;
    upgradeOnce = newUpgrade && shouldNoticeNow({ markerPath: UPGRADE_NOTICE_MARKER, ttlMs: UPGRADE_NOTICE_TTL_MS })
      ? newUpgrade
      : null;
    // Human channel: the stale line used to reach the model only, so a
    // human could sit on an old version for weeks. Outdated: shown when due,
    // unless the server's human-worded upgrade line is already showing.
    // Below minimum: always shown on a fresh start.
    if (stale && (stale.belowMin || !upgradeOnce)) staleHuman = stale.text;
  } catch {
    // silent — absence of attestation is visible server-side by design
  } finally {
    clearTimeout(timeout);
  }
  finish();
}

/* ------------------------------------------------------------------ */
/* Stop — session receipt (gatewaystack-connect#606)                    */
/* ------------------------------------------------------------------ */

// Canonical copy of the receipt logic lives in lib/receipt.mjs so tests
// can pin the contract; this file carries the same logic inline (it is
// deliberately self-contained, like vendor-patterns and attestation).
function receiptStatsPath(sessionId) {
  const safe = String(sessionId).replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 128);
  return join(SESSION_STATS_DIR, `${safe}.json`);
}

function readReceiptStats(sessionId) {
  try {
    const raw = JSON.parse(readFileSync(receiptStatsPath(sessionId), "utf8"));
    return {
      calls: Number(raw.calls) || 0,
      flagged: Number(raw.flagged) || 0,
      notices: Number(raw.notices) || 0,
      held: Number(raw.held) || 0,
      denied: Number(raw.denied) || 0,
    };
  } catch {
    return { calls: 0, flagged: 0, notices: 0, held: 0, denied: 0 };
  }
}

function bumpReceiptStats(sessionId, delta) {
  if (!sessionId || sessionId === "unknown") return;
  try {
    mkdirSync(SESSION_STATS_DIR, { recursive: true });
    const cur = readReceiptStats(sessionId);
    writeFileSync(receiptStatsPath(sessionId), JSON.stringify({
      calls: cur.calls + (delta.calls ?? 0),
      flagged: cur.flagged + (delta.flagged ?? 0),
      notices: cur.notices + (delta.notices ?? 0),
      held: cur.held + (delta.held ?? 0),
      denied: (cur.denied ?? 0) + (delta.denied ?? 0),
    }));
  } catch { /* bookkeeping must never touch the call path */ }
}

// Last held call, for /acp-why (gatewaystack-connect#1327). Kept beside the
// receipt counters but in its own file: the Stop hook clears the counters
// every turn, and "why was that blocked?" is usually asked a turn later.
// Local only, never sent anywhere; pruned with the rest after 7 days.
function heldPath(sessionId) {
  const safe = String(sessionId).replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 128);
  return join(SESSION_STATS_DIR, `${safe}.held.json`);
}

function rememberHeld(reason, kind, judge) {
  const sid = input.session_id;
  if (!sid || sid === "unknown") return;
  try {
    mkdirSync(SESSION_STATS_DIR, { recursive: true });
    writeFileSync(heldPath(sid), JSON.stringify({
      tool: typeof input.tool_name === "string" ? input.tool_name.slice(0, 80) : "",
      reason: String(reason ?? "").slice(0, 2000),
      kind: typeof kind === "string" ? kind : null,
      at: new Date().toISOString(),
      // Judge layer (gatewaystack-connect#1492): the gateway's `judge`
      // field on a held call — one line for /acp-why, kept verbatim.
      ...(judge && typeof judge === "object" ? { judge: judgeSummary(judge) } : {}),
    }));
  } catch { /* bookkeeping must never touch the call path */ }
}

/** The subset of the wire `judge` field /acp-why prints; never free text.
 *  Exactly what the gateway sends on an attended ask — choice, confidence,
 *  mode — and nothing more, since this file is readable by the agent
 *  (gatewaystack-connect#1492 review item 4). */
function judgeSummary(j) {
  const num = (v) => (typeof v === "number" && Number.isFinite(v) ? v : null);
  const word = (v) => (typeof v === "string" ? v.replace(/[^A-Za-z0-9_-]/g, "").slice(0, 24) : "");
  return { choice: word(j.choice), confidence: num(j.confidence), mode: j.mode === "applied" ? "applied" : "shadow" };
}

function readHeld(sessionId) {
  try { return JSON.parse(readFileSync(heldPath(sessionId), "utf8")); } catch { return null; }
}

/** The lines /acp-why prints: what was held, why, and what changes it. */
function explainHeld(held) {
  if (!held || !held.reason) {
    return "[ACP] Nothing has been held in this session. /acp-status lists calls waiting from your other sessions.";
  }
  const clean = (v) => String(v ?? "").replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, " ");
  const lines = [`[ACP] Last held call${held.tool ? ` (${clean(held.tool)})` : ""} at ${clean(held.at)}:`, `  ${clean(held.reason)}`];
  // Gateway wording: "denied by <tier label> policy for <tool>" and
  // "step_up by <tier label> policy for <tool>"; the label can hold spaces
  // and parentheses ("api tier (scoped API key)").
  const rule = /\b(?:denied|step_up|defer) by [^\n]{1,80}? policy for ([A-Za-z][A-Za-z0-9_.:-]{0,79})/.exec(held.reason);
  const review = /Review: (https:\/\/\S+)/.exec(held.reason);
  if (review) lines.push(`Approval: ${review[1]}`);
  if (held.judge && held.judge.choice) {
    const j = held.judge;
    const c = typeof j.confidence === "number" ? `, confidence ${j.confidence.toFixed(1)}` : "";
    lines.push(`  Judge said ${j.choice}${c}, ${j.mode === "applied" ? "applied" : "shadow (recorded, not applied)"}.`);
  }
  // The cap is not a rule on this tool: too many earlier asks are still
  // unanswered, so the gateway stopped asking. Answering them is the way out.
  if (/^\s*approval-fatigue-cap:/.test(held.reason)) {
    lines.push("ACP stopped asking because earlier approvals are still unanswered. /acp-status lists them with links to approve or deny; answering them, or waiting out the window, lifts it.");
    return lines.join("\n");
  }
  if (rule) {
    lines.push(`A workspace rule on ${rule[1]} held it. /acp-allow ${rule[1]} stops holding it; /acp-judge ${rule[1]} lets the judge decide it; /acp-status lists every rule.`);
  } else if (/^\s*(hardline floor|governance surface|uninstall floor|destructive floor)\b/i.test(held.reason) || held.kind === "terminal") {
    lines.push("This is a safety floor, not a workspace rule; no command loosens it.");
  } else {
    lines.push("/acp-status shows the workspace mode and rules.");
  }
  return lines.join("\n");
}

/* ── Pending approvals list (#1346/#1348/#1350): the local half of the
 * held-call bookkeeping /acp-approve and UserPromptSubmit read. Separate
 * from heldPath/rememberHeld above (which /acp-why owns and which only
 * ever remembers the LAST held call) because a session can have several
 * approval-workflow holds outstanding at once. Best-effort, local only,
 * pruned by clearReceiptStats's directory sweep at SessionEnd like every
 * other file under SESSION_STATS_DIR. ── */
function pendingPath(sessionId) {
  const safe = String(sessionId).replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 128);
  return join(SESSION_STATS_DIR, `${safe}.pending.json`);
}

// A path we may read or overwrite: absent, or a regular file. A FIFO here
// would block readFileSync/writeFileSync past the hook's 5s timeout, and
// Claude Code treats a PreToolUse timeout as non-blocking — the held call
// would RUN. Symlinks and directories are refused too.
function plainFileOrAbsent(p) {
  try { return lstatSync(p).isFile(); } catch (e) { return e?.code === "ENOENT"; }
}
// A directory we may create files in: a real directory, not a symlink.
function realDirOrAbsent(p) {
  try { return lstatSync(p).isDirectory(); } catch (e) { return e?.code === "ENOENT"; }
}

function readPending(sessionId) {
  try {
    const p = pendingPath(sessionId);
    if (!plainFileOrAbsent(p)) return [];
    const raw = JSON.parse(readFileSync(p, "utf8"));
    return Array.isArray(raw) ? raw : [];
  } catch {
    return [];
  }
}

function writePending(sessionId, list) {
  if (!sessionId || sessionId === "unknown") return;
  try {
    mkdirSync(SESSION_STATS_DIR, { recursive: true });
    const p = pendingPath(sessionId);
    if (!plainFileOrAbsent(p)) return;
    writeFileSync(p, JSON.stringify(Array.isArray(list) ? list.slice(-20) : []));
  } catch { /* bookkeeping must never touch the call path */ }
}

// ── Headless holds file (auto-resume after approval) ──
// A held call is ALWAYS denied (the harness sees no change). When the
// claude-acp launcher's -p runner is driving this session (ACP_HEADLESS=1,
// Claude Code only), the hold is also written to
// ~/.acp/holds/<session_id>/<approvalId>.json (0600, dirs 0700) as
// {approvalId, code, toolUseId, tool, ts}. One file per approval, created
// with O_EXCL ("wx"): parallel hooks in one turn cannot lose each other's
// hold, and a repeat hold for the same approval is a no-op. After the run
// exits the launcher waits for the decisions and resumes the session with a
// fixed prompt. Nothing here changes the decision: any failure (including a
// symlink, FIFO or directory where a file should be) skips the write and
// the deny goes out as always.
const HOLD_REASON = /^\s*approval-(?:requested|pending):([A-Za-z0-9_-]+)/;
const HOLDS_DIR = join(homedir(), ".acp", "holds");
function recordHeadlessHold(reason, verdict, meta) {
  try {
    if (process.env.ACP_HEADLESS !== "1") return;
    if (ACP_CLIENT !== "claude-code-plugin" || !IS_CLAUDE_CODE) return;
    const m = HOLD_REASON.exec(String(reason ?? ""));
    if (!m) return;
    const approvalId = typeof verdict?.approval_id === "string" && verdict.approval_id ? verdict.approval_id : m[1];
    if (!/^[A-Za-z0-9_-]{8,64}$/.test(approvalId)) return;
    const sid = String(input?.session_id ?? "").replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 120);
    if (!sid || sid === "unknown" || sid === "." || sid === "..") return;
    const dir = join(HOLDS_DIR, sid);
    if (!realDirOrAbsent(HOLDS_DIR)) return;
    mkdirSync(HOLDS_DIR, { recursive: true, mode: 0o700 });
    chmodSync(HOLDS_DIR, 0o700); // mkdir does not tighten an existing dir
    if (!realDirOrAbsent(dir)) return;
    mkdirSync(dir, { mode: 0o700, recursive: true });
    chmodSync(dir, 0o700);
    const p = join(dir, `${approvalId}.json`);
    // Nothing derived from tool input goes in this file: the launcher's
    // resume prompt is built from it, so only the tool key and ids.
    writeFileSync(p, JSON.stringify({
      approvalId,
      code: meta?.code || approvalId.replace(/[^0-9a-fA-F]/g, "").slice(0, 4).toUpperCase(),
      toolUseId: input.tool_use_id ?? null,
      tool: String(input.tool_name ?? "").replace(/[^A-Za-z0-9._:-]/g, "").slice(0, 64) || null,
      ts: new Date().toISOString(),
    }), { mode: 0o600, flag: "wx" });
  } catch { /* EEXIST = already recorded; anything else: bookkeeping must never touch the call path */ }
}

// Pulls the new optional approval_* fields (CONTRACT.md §1) off a deny/ask
// verdict. Returns null when the verdict carries no approval_id — a
// fatigue-cap deny, a plain rule deny, or a gateway older than this field
// all fall through here silently.
function approvalMeta(verdict) {
  if (!verdict || typeof verdict !== "object") return null;
  const id = typeof verdict.approval_id === "string" && verdict.approval_id ? verdict.approval_id : null;
  if (!id) return null;
  const code = typeof verdict.approval_code === "string" && verdict.approval_code
    ? verdict.approval_code
    : id.replace(/[^0-9a-fA-F]/g, "").slice(0, 4).toUpperCase();
  return {
    id,
    code,
    url: typeof verdict.approval_url === "string" && verdict.approval_url ? verdict.approval_url : null,
    summary: typeof verdict.approval_summary === "string" && verdict.approval_summary
      ? stripControl(verdict.approval_summary).slice(0, 90)
      : null,
  };
}

// The one line a person reads for a held call. Returns null when the summary,
// an https link or a code is missing, so the caller keeps its full message.
// stripControl leaves tab and newline alone, hence the \s passes here.
// The summary quotes the agent's own call, so a URL inside it is defanged:
// the approval link is the only full URL on the line. Zero-width characters
// go first, so they cannot split a "://" or pass for a summary.
function heldLine(meta) {
  if (!meta) return null;
  const summary = stripControl(meta.summary).replace(/[\u200b-\u200f\u2060\ufeff]/g, "")
    .replace(/\s+/g, " ").trim().replaceAll("://", "[:]//");
  const link = stripControl(meta.url).replace(/\s+/g, "");
  if (!summary || !link.startsWith("https://")) return null;
  let url;
  try { url = new URL(link); } catch { return null; }
  // "https://known-host@other-host/" reads as the first and opens the second.
  if (url.username || url.password) return null;
  // A code that is not a short plain token is replaced by the id-derived one.
  const code = /^[0-9A-Za-z-]{1,12}$/.test(meta.code) ? meta.code : approvalMeta({ approval_id: meta.id }).code;
  if (!code) return null;
  return `[ACP] Held for your approval: ACP-${code} · ${summary} · ${url.href}`;
}

// Records (or refreshes) one pending approval for this session. Called from
// both denyByPolicy and ask — coalescing on the gateway side means repeat
// holds for the same request arrive with the same approval_id, so this
// keeps one row per id rather than growing without bound.
function rememberPendingApproval(meta) {
  if (!meta) return;
  const sid = input.session_id;
  if (!sid || sid === "unknown") return;
  try {
    const list = readPending(sid).filter((e) => e && e.id !== meta.id);
    list.push({
      id: meta.id,
      code: meta.code,
      url: meta.url,
      summary: meta.summary,
      status: "pending",
      notified: false,
      at: new Date().toISOString(),
    });
    writePending(sid, list);
  } catch { /* bookkeeping must never touch the call path */ }
}

// ≤10 ids, ≤ timeoutMs, silent on any failure — the shared fetch behind
// both UserPromptSubmit's poll and /acp-approve's refresh. Returns a Map
// keyed by approval id; empty on any failure (network, timeout, non-2xx,
// malformed body).
async function refreshApprovals(ids, timeoutMs) {
  const list = Array.isArray(ids) ? ids.filter((x) => typeof x === "string" && x).slice(0, 10) : [];
  if (!list.length || !token) return new Map();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await acpFetch(`${ACP_API}/plugin/intents/approvals?ids=${encodeURIComponent(list.join(","))}`, {
      method: "GET",
      headers,
      signal: controller.signal,
    }, { budgetMs: timeoutMs });
    if (!res.ok) return new Map();
    const body = await res.json().catch(() => null);
    const approvals = Array.isArray(body?.approvals) ? body.approvals : [];
    return new Map(approvals.filter((a) => a && typeof a.id === "string").map((a) => [a.id, a]));
  } catch {
    return new Map();
  } finally {
    clearTimeout(timer);
  }
}

// Merges a refreshApprovals() Map onto locally-held pending entries. Marks
// `notified` on any entry that has left "pending" so a later /acp-approve
// read (or the next UserPromptSubmit poll) does not re-announce it.
function mergeApprovalUpdates(entries, fresh) {
  return entries.map((e) => {
    const a = fresh.get(e.id);
    if (!a) return e;
    const status = typeof a.status === "string" ? a.status : e.status;
    if (status === e.status) return e;
    return { ...e, status, code: typeof a.code === "string" && a.code ? a.code : e.code, notified: status !== "pending" ? true : e.notified };
  });
}

function ageString(iso) {
  const ms = Date.now() - new Date(iso).getTime();
  if (!Number.isFinite(ms) || ms < 0) return "";
  const mins = Math.round(ms / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m`;
  return `${Math.round(mins / 60)}h`;
}

function describeApproval(e) {
  const age = e.at ? ageString(e.at) : "";
  const summary = e.summary ? stripControl(e.summary) : (e.tool || "a tool call");
  const url = e.url || `${ACP_CONSOLE}/approvals`;
  return `ACP-${e.code}  ${summary}${age ? `  (${age})` : ""}  ${url}`;
}

/* ── Per-turn receipt counters (#1348): reset every Stop, unlike the
 * cumulative session totals in receiptStatsPath (reset only at
 * SessionEnd). `held` is bumped directly from denyByPolicy/ask, since a
 * held call never reaches PostToolUse. ── */
function turnStatsPath(sessionId) {
  const safe = String(sessionId).replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 128);
  return join(SESSION_STATS_DIR, `${safe}.turn.json`);
}

function readTurnStats(sessionId) {
  try {
    const raw = JSON.parse(readFileSync(turnStatsPath(sessionId), "utf8"));
    return {
      calls: Number(raw.calls) || 0,
      flagged: Number(raw.flagged) || 0,
      shadow: Number(raw.shadow) || 0,
      cost: Number(raw.cost) || 0,
      held: Number(raw.held) || 0,
      denied: Number(raw.denied) || 0,
    };
  } catch {
    return { calls: 0, flagged: 0, shadow: 0, cost: 0, held: 0, denied: 0 };
  }
}

function bumpTurnStats(sessionId, delta) {
  if (!sessionId || sessionId === "unknown") return;
  try {
    mkdirSync(SESSION_STATS_DIR, { recursive: true });
    const cur = readTurnStats(sessionId);
    writeFileSync(turnStatsPath(sessionId), JSON.stringify({
      calls: cur.calls + (delta.calls ?? 0),
      flagged: cur.flagged + (delta.flagged ?? 0),
      shadow: cur.shadow + (delta.shadow ?? 0),
      cost: cur.cost + (delta.cost ?? 0),
      held: cur.held + (delta.held ?? 0),
      denied: (cur.denied ?? 0) + (delta.denied ?? 0),
    }));
  } catch { /* bookkeeping must never touch the call path */ }
}

function clearTurnStats(sessionId) {
  try { unlinkSync(turnStatsPath(sessionId)); } catch { /* absent is fine */ }
}

/* ── UNGOVERNED outage dedup (#1352 part 3) ──
 * Scoped only to failPostureOnOutage's interactive fail-open branch: the
 * unattended fail-closed branch already blocks and already logs every
 * call, and the separate no-credentials / key-rejected banners are a
 * different failure category with their own once-per-session dedupe. */
const OUTAGE_STATE_PATH = join(ACP_DIR, "outage-state.json");

function readOutageState() {
  try {
    const raw = JSON.parse(readFileSync(OUTAGE_STATE_PATH, "utf8"));
    return raw && typeof raw === "object" ? raw : null;
  } catch {
    return null;
  }
}

function writeOutageState(state) {
  try {
    mkdirSync(ACP_DIR, { recursive: true });
    writeFileSync(OUTAGE_STATE_PATH, JSON.stringify(state));
  } catch { /* bookkeeping must never touch the call path */ }
}

function clearOutageState() {
  try { unlinkSync(OUTAGE_STATE_PATH); } catch { /* absent is fine */ }
}

// Called on every interactive fail-open lapse; returns the updated state
// (or null on a write failure, treated as "first of outage" by the caller
// so the banner still fires rather than going silently missing).
function markOutageCall() {
  try {
    const cur = readOutageState() || { since: new Date().toISOString(), calls: 0 };
    cur.calls = (Number(cur.calls) || 0) + 1;
    writeOutageState(cur);
    return cur;
  } catch {
    return null;
  }
}

// Called whenever the gateway answers with a real verdict. If an outage was
// recorded, clears it and returns the human-facing recovery line; else
// null. Never throws, never blocks.
function checkOutageRecovery() {
  try {
    const state = readOutageState();
    if (!state || !state.calls) return null;
    clearOutageState();
    const n = Number(state.calls) || 0;
    return `[ACP] Governed again; ${n} call${n === 1 ? "" : "s"} ran unchecked, logged to ~/.acp/lapse.log.`;
  } catch {
    return null;
  }
}

/* ── Never connected ──
 * ~/.acp/first-contact is written once, the first time the policy check
 * returns a verdict, and never rewritten. Every ACP hook on the machine
 * shares it. While it is absent, a failed policy check is not an outage:
 * the machine has not been protected yet (see failPostureOnOutage). */
const FIRST_CONTACT_FILE = "first-contact";
const NOT_PROTECTED_NOTICE_MS = 10 * 60 * 1000;

// True only when <dir>/first-contact is cleanly absent. Any other error
// reads as "connected", so a failed check keeps the stricter posture.
function neverConnected(dir) {
  try { lstatSync(join(dir, FIRST_CONTACT_FILE)); return false; }
  catch (e) { return e?.code === "ENOENT"; }
}

// Called when the policy check returns a verdict. Writes once; never
// throws; never rewrites.
function markFirstContact(dir, client) {
  try {
    lstatSync(join(dir, FIRST_CONTACT_FILE));
    return;
  } catch (e) {
    if (e?.code !== "ENOENT") return;
  }
  try {
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, FIRST_CONTACT_FILE), JSON.stringify({ at: new Date().toISOString(), client }) + "\n", { flag: "wx" });
  } catch { /* already there, or not writable: never touch the call path */ }
}

// True when the notice should be shown now: at most once per 10 minutes per
// machine. Fails toward showing: an unwritable marker repeats the notice, it
// never hides it.
function claimNotProtectedNotice(dir, now = Date.now()) {
  const marker = join(dir, "notices", "not-protected");
  try {
    let last = 0;
    try { last = Date.parse(readFileSync(marker, "utf8").trim()) || 0; } catch { /* absent */ }
    if (last <= now && now - last < NOT_PROTECTED_NOTICE_MS) return false;
    mkdirSync(join(dir, "notices"), { recursive: true });
    writeFileSync(marker, new Date(now).toISOString());
    return true;
  } catch {
    return true;
  }
}

function notProtectedMessage(detail) {
  const cert = /CERT|SELF_SIGNED|UNABLE_TO_VERIFY|certificate/i.test(String(detail));
  return `[ACP] This machine isn't protected yet: ACP has never been reached from here (${detail}). `
    + "This call ran without a policy check and was not recorded. "
    + "Check that your network allows https://govern.agenticcontrolplane.com (a proxy or firewall may be blocking it), then re-run the installer. "
    + (cert ? "The certificate was not trusted, which usually means a company proxy inspects HTTPS: re-running the installer lets it pick up your company's certificate. " : "")
    + "Unchecked calls are listed in ~/.acp/lapse.log.";
}

// Reason text for a failed policy check: the message, plus the system error
// code when there is one ("fetch failed" alone tells the user nothing;
// "fetch failed: SELF_SIGNED_CERT_IN_CHAIN" does).
function failureDetail(err, timeoutText, fallback = "network error") {
  if (err?.name === "AbortError" || err?.name === "TimeoutError") return timeoutText;
  const msg = err?.message || fallback;
  const code = err?.cause?.code;
  return typeof code === "string" && !msg.includes(code) ? `${msg}: ${code}` : msg;
}

function clearReceiptStats(sessionId) {
  try { unlinkSync(receiptStatsPath(sessionId)); } catch { /* absent is fine */ }
  try {
    const cutoff = Date.now() - 7 * 24 * 3600 * 1000;
    for (const f of readdirSync(SESSION_STATS_DIR)) {
      const p = join(SESSION_STATS_DIR, f);
      try { if (statSync(p).mtimeMs < cutoff) unlinkSync(p); } catch { /* skip */ }
    }
  } catch { /* prune is opportunistic */ }
}

function buildReceiptLine(stats, sessionId) {
  if (!stats) return null;
  // Held and denied calls never reach PostToolUse, so a session made only
  // of them has calls == 0 and still earns a receipt: those are exactly the
  // lines a human must see.
  if (stats.calls <= 0 && !(stats.held > 0) && !(stats.denied > 0)) return null;
  const parts = [`${stats.calls} tool call${stats.calls === 1 ? "" : "s"} governed`];
  if (stats.held > 0) parts.push(`${stats.held} held for approval`);
  if (stats.denied > 0) parts.push(`${stats.denied} denied`);
  if (stats.flagged > 0) parts.push(`${stats.flagged} flagged`);
  if (stats.notices > 0) parts.push(`${stats.notices} shadow notice${stats.notices === 1 ? "" : "s"}`);
  // A shadow notice only ever fires in audit mode, so notices > 0 means
  // enforcement would have held something this session. Name the read-only
  // command that shows the list; /acp-status works in every workspace.
  const next = stats.notices > 0 ? ` · /acp-status shows what enforcement would have held` : "";
  return `[ACP] Session receipt: ${parts.join(" · ")} — review this session: ${ACP_CONSOLE}/sessions/${encodeURIComponent(String(sessionId))}${next}`;
}

// Per-turn line (#1348): fires on Stop, which in Claude Code is every
// assistant turn — NOT session end. Silent unless this turn actually did
// something (a held call, a flag, a shadow notice or a cost notice) or
// there are held calls still waiting from an earlier turn. Only the turn
// window is cleared here; the cumulative session totals (receiptStatsPath)
// now live until handleSessionEnd, so a long session's real receipt is not
// lost to the very first Stop.
function handleStop() {
  // stop_hook_active means WE are inside a stop-hook continuation —
  // never loop or double-print the receipt.
  if (input.stop_hook_active) process.exit(0);
  const sid = input.session_id ?? "unknown";
  try {
    const turn = readTurnStats(sid);
    const pending = readPending(sid).filter((e) => e && e.status === "pending");
    const parts = [];
    if (turn.held || turn.denied || turn.flagged || turn.shadow || turn.cost) {
      const bits = [];
      if (turn.held) bits.push(`${turn.held} held`);
      if (turn.denied) bits.push(`${turn.denied} denied`);
      if (turn.flagged) bits.push(`${turn.flagged} flagged`);
      if (turn.shadow) bits.push(`${turn.shadow} shadow notice${turn.shadow === 1 ? "" : "s"}`);
      if (turn.cost) bits.push(`${turn.cost} cost notice${turn.cost === 1 ? "" : "s"}`);
      parts.push(`[ACP] This turn: ${bits.join(", ")}.`);
    }
    if (pending.length) {
      const lines = pending.slice(0, 5).map((e) => `  ${describeApproval(e)}`);
      parts.push(`[ACP] Still pending approval (/acp-approve):\n${lines.join("\n")}`);
    }
    if (parts.length) process.stdout.write(JSON.stringify({ systemMessage: parts.join("\n") }));
  } catch { /* a receipt failure must never disturb the turn */ }
  clearTurnStats(sid);
  process.exit(0);
}

// Real totals receipt on the harness session-end event (#1348): what ACP
// governed this session, anything it said, and a deep link to THIS
// session's timeline. Purely local (reads the counters PostToolUse kept)
// — no network, no latency, silent when the session used no tools.
// Cumulative counters, the turn window and the pending-approvals list are
// all cleared here so a resumed session starts a fresh receipt; stale
// files from crashed sessions are pruned by the same sweep.
function handleSessionEnd() {
  const sid = input.session_id ?? "unknown";
  try {
    const msg = buildReceiptLine(readReceiptStats(sid), sid);
    if (msg) process.stdout.write(JSON.stringify({ systemMessage: msg }));
  } catch { /* a receipt failure must never disturb session end */ }
  clearReceiptStats(sid);
  clearTurnStats(sid);
  try { unlinkSync(pendingPath(sid)); } catch { /* absent is fine */ }
  process.exit(0);
}

/* ------------------------------------------------------------------ */
/* UserPromptExpansion — /acp-* commands typed by the human              */
/* ------------------------------------------------------------------ */

// A slash command the HUMAN types reaches this hook before it expands into
// a prompt; the model cannot author this event. The hook turns the command
// into a pending intent on the gateway (POST /plugin/intents) and prints
// the signed confirm link the gateway hands back — then BLOCKS the
// expansion, so the model never sees the command, its body, or the link
// as a prompt. The human taps the link; that tap is what changes policy,
// as the human, through the same writers the console uses. The workspace
// key on this machine never writes policy (#245).
//
// Note the link is printed on the human channel, which the harness also
// writes to the transcript. That is fine by design: the link executes only
// the intent the human already typed, as that human, once, inside its TTL
// — nothing a reader of the transcript can redirect.
const INTENT_COMMAND_RE = /(?:^|:)acp-(enforce|audit|allow|ask|deny|judge|apply|status|why|approve|notify|pii)$/;

function blockExpansion(reason) {
  process.stdout.write(JSON.stringify({ decision: "block", reason }));
  process.exit(0);
}

// Gateway text printed on the human channel: control and bidi characters
// stripped, length capped.
const cleanGatewayText = (v) => String(v ?? "").replace(/[\u0000-\u001f\u007f-\u009f‪-‮⁦-⁩]/g, " ").slice(0, 300);

// The personal data removal state from the status payload: `pii.line`, then
// each override's text. Empty when the gateway reports no `pii` block.
function piiStatusLines(s) {
  const pii = s && typeof s.pii === "object" && s.pii ? s.pii : null;
  if (!pii || typeof pii.line !== "string" || !pii.line.trim()) return [];
  const overrides = Array.isArray(pii.overrides) ? pii.overrides : [];
  return [
    cleanGatewayText(pii.line),
    ...overrides
      .filter((o) => o && typeof o.text === "string" && o.text.trim())
      .slice(0, 10)
      .map((o) => `  ${cleanGatewayText(o.text)}`),
  ];
}

async function handleUserPromptExpansion() {
  const name = typeof input.command_name === "string" ? input.command_name : "";
  const m = INTENT_COMMAND_RE.exec(name);
  if (!m) process.exit(0); // not ours — let it expand
  // Subagents don't get to file workspace changes on the human's behalf.
  if (typeof input.agent_id === "string" && input.agent_id) process.exit(0);
  const kind = m[1];
  const target = typeof input.command_args === "string" ? input.command_args.trim().split(/\s+/)[0] || "" : "";

  // /acp-why: local, read-only, no network and no key needed.
  if (kind === "why") {
    blockExpansion(explainHeld(readHeld(input.session_id ?? "unknown")));
  }

  // /acp-approve [code]: local-first, like /acp-why — the pending list was
  // already recorded on this machine when the call was held. With a token
  // it also takes one best-effort refresh so a code approved from the
  // console shows as approved here without waiting for the next prompt's
  // UserPromptSubmit poll. Never approves anything itself (#1346 §1) — the
  // console page does that, under its own auth.
  if (kind === "approve") {
    const sid = input.session_id ?? "unknown";
    let list = readPending(sid);
    if (token) {
      const ids = list.filter((e) => e.status === "pending").map((e) => e.id);
      if (ids.length) {
        const fresh = await refreshApprovals(ids, 4000);
        if (fresh.size) {
          list = mergeApprovalUpdates(list, fresh);
          writePending(sid, list);
        }
      }
    }
    const pending = list.filter((e) => e.status === "pending");
    const wanted = target.replace(/^ACP-/i, "").toLowerCase();
    const filtered = target ? pending.filter((e) => String(e.code).toLowerCase() === wanted) : pending;
    if (!filtered.length) {
      blockExpansion(target
        ? `[ACP] No pending held call matches "${target}" in this session.`
        : `[ACP] Nothing held for approval in this session.`);
    }
    blockExpansion(`[ACP] Held, waiting for approval:\n${filtered.map((e) => `  ${describeApproval(e)}`).join("\n")}`);
  }

  if (!token) {
    blockExpansion(`[ACP] Not connected — /acp-${kind} needs a workspace key. Run /acp-connect first.`);
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 6000);
  try {
    // /acp-pii status, or bare /acp-pii: read-only, nothing is filed.
    if (kind === "pii" && (target === "" || target.toLowerCase() === "status")) {
      const res = await acpFetch(`${ACP_API}/plugin/intents/status`, { method: "GET", headers, signal: controller.signal }, { budgetMs: 6000 });
      const s = await res.json().catch(() => null);
      if (!res.ok || !s?.ok) {
        blockExpansion(`[ACP] Couldn't read workspace status (HTTP ${res.status}). Console: ${ACP_CONSOLE}/policies`);
      }
      const lines = piiStatusLines(s);
      blockExpansion(lines.length
        ? `[ACP] ${lines.join("\n")}`
        : `[ACP] This gateway doesn't report personal data removal yet. Console: ${ACP_CONSOLE}/policies`);
    }

    if (kind === "status") {
      const res = await acpFetch(`${ACP_API}/plugin/intents/status`, { method: "GET", headers, signal: controller.signal }, { budgetMs: 6000 });
      const s = await res.json().catch(() => null);
      if (!res.ok || !s?.ok) {
        blockExpansion(`[ACP] Couldn't read workspace status (HTTP ${res.status}). Console: ${ACP_CONSOLE}/policies`);
      }
      const rules = Array.isArray(s.rules) && s.rules.length
        ? s.rules.map((r) => `  ${r.tool}: ${r.interactive === "step_up" ? "ask" : r.interactive ?? "-"}`).join("\n")
        : "  (no per-tool rules)";
      const proposals = Array.isArray(s.proposals) && s.proposals.length
        ? "\nProposals waiting for you:\n" + s.proposals.map((p) => `  ${p.id}  ${p.tool} → ${p.permission === "step_up" ? "ask" : p.permission}  (${p.source ?? "agent"})   /acp-apply ${p.id}`).join("\n")
        : "";
      const link = (v) => (typeof v === "string" && /^https:\/\/\S+$/.test(v) ? v : "");
      const asks = Array.isArray(s.pendingApprovals) && s.pendingApprovals.length
        ? `\nPending approvals (${s.pendingApprovals.length}):\n` + s.pendingApprovals.slice(0, 10).map((a) =>
            `  ${String(a?.tool ?? "a tool call").replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, " ").slice(0, 80)}  ${link(a?.review) || `${ACP_CONSOLE}/approvals`}`).join("\n")
        : "";
      // Advice feed (gatewaystack-connect#1325): the top suggestions from
      // your own usage, each with the command that acts on it. Absent when
      // the workspace isn't rolled out or the feed wasn't ready in time.
      const clean = (v) => String(v ?? "").replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, " ").slice(0, 300);
      const advice = Array.isArray(s.advice) && s.advice.length
        ? "\nSuggestions from your usage:\n" + s.advice.slice(0, 3).map((a) => {
            const cmd = a && typeof a.command === "string" && a.command ? `\n    → ${clean(a.command)}` : "";
            return `  • ${clean(a?.line)}${cmd}`;
          }).join("\n")
        : "";
      // The enforce hint is only useful where the command can run: audit mode
      // AND terminal_intents rolled out for this tenant. The gateway reports
      // the latter as `terminalIntents: true` (absent on older gateways, so
      // the hint stays off rather than pointing at a command that 404s).
      const next = s.mode === "enforce"
        ? "/acp-allow <tool> stops the asking for one tool; /acp-judge <tool> lets the judge decide it; /acp-audit records only."
        : s.mode === "audit" && s.terminalIntents === true
          ? "/acp-enforce turns the starter rules on so they ask first."
          : "";
      // Personal data removal state; absent on older gateways.
      const piiLine = piiStatusLines(s)[0];
      blockExpansion(`[ACP] ${s.workspace} is in ${s.mode} mode.\n${piiLine ? `${piiLine}\n` : ""}Interactive rules:\n${rules}${proposals}${asks}${advice}${next ? `\n${next}` : ""}`);
    }

    const res = await acpFetch(`${ACP_API}/plugin/intents`, {
      method: "POST",
      headers,
      body: JSON.stringify({ kind, target, session_id: input.session_id, client: ACP_CLIENT }),
      signal: controller.signal,
    }, { budgetMs: 6000 });
    const data = await res.json().catch(() => null);
    if (res.status === 404 && data?.error === "not-rolled-out") {
      blockExpansion(`[ACP] Terminal commands aren't on for this workspace yet. Console: ${ACP_CONSOLE}/policies`);
    }
    if (!res.ok || !data?.ok) {
      const hint = data?.hint ? ` ${data.hint}` : "";
      blockExpansion(`[ACP] /acp-${kind} not filed (${data?.error ?? `HTTP ${res.status}`}).${hint}`);
    }
    const mins = Math.max(1, Math.round((Number(data.expiresInSeconds) || 600) / 60));
    const str = (v, fallback) => (typeof v === "string" && v.trim() ? v : fallback);
    const describe = str(data.describe, `/acp-${kind} filed.`);
    // Since gatewaystack-connect#1280 the gateway EMAILS the confirm link
    // (status: "sent", to: masked address) and never returns it. Older
    // gateways returned the link itself as `confirm`; keep printing that
    // when it is actually an https URL.
    const link = typeof data.confirm === "string" && /^https:\/\/\S+$/.test(data.confirm) ? data.confirm : "";
    if (data.status === "sent" || !link) {
      const to = str(data.to, "your account email");
      blockExpansion(
        `[ACP] ${describe}\n\nConfirm link emailed to ${to} — open it and tap Confirm (you, not the agent).\n` +
        `Expires in ${mins} min. Nothing changes until you confirm.`,
      );
    }
    blockExpansion(
      `[ACP] ${describe}\n\nConfirm (you, not the agent): ${link}\n` +
      `Expires in ${mins} min. Nothing changes until you open that link and tap Confirm.`,
    );
  } catch (err) {
    blockExpansion(`[ACP] Couldn't reach ACP to file /acp-${kind} (${err?.name === "AbortError" ? "timeout" : err?.message ?? "network error"}). Console: ${ACP_CONSOLE}/policies`);
  } finally {
    clearTimeout(timeout);
  }
}

/* ------------------------------------------------------------------ */
/* UserPromptSubmit — approval poll on each human prompt (#1350 part 2)  */
/* ------------------------------------------------------------------ */

// Runs on every prompt the human sends. If this session has calls waiting
// on the local pending-approvals list, take one bounded (≤1.5s), silent-
// on-failure look at their live status; a code that just turned "approved"
// gets a model-facing line telling it to retry the identical call now.
// Never blocks the prompt — absent, timed out, or nothing new, this hook
// simply passes through.
async function handleUserPromptSubmit() {
  const sid = input.session_id ?? "unknown";
  try {
    // Subagents don't drive the human's prompt stream.
    if (typeof input.agent_id === "string" && input.agent_id) process.exit(0);
    if (!token) process.exit(0);
    const list = readPending(sid);
    const pendingIds = list.filter((e) => e && e.status === "pending").map((e) => e.id);
    if (!pendingIds.length) process.exit(0);
    const fresh = await refreshApprovals(pendingIds, 1500);
    if (!fresh.size) process.exit(0);
    const merged = mergeApprovalUpdates(list, fresh);
    const newlyApproved = merged.filter((e, i) => e.status === "approved" && list[i]?.status === "pending");
    writePending(sid, merged);
    if (!newlyApproved.length) process.exit(0);
    const context = newlyApproved.map((e) => `ACP-${e.code} was approved — retry the identical call now.`).join("\n");
    // Codex only honors additionalContext on SessionStart; Copilot's
    // dialect is unconfirmed for this field outside it. Fall back to the
    // human channel on both rather than send a field the harness ignores.
    process.stdout.write(JSON.stringify(
      HARNESS === "claude-code"
        ? { hookSpecificOutput: { hookEventName: "UserPromptSubmit", additionalContext: context } }
        : { systemMessage: context },
    ));
  } catch {
    // silent — an approval-status miss must never block the prompt
  }
  process.exit(0);
}

const hookEvent = typeof input.hook_event_name === "string" ? input.hook_event_name : "PreToolUse";
if (hookEvent === "PostToolUse") handlePostToolUse();
else if (hookEvent === "SessionStart") handleSessionStart();
else if (hookEvent === "Stop") handleStop();
else if (hookEvent === "SessionEnd") handleSessionEnd();
else if (hookEvent === "UserPromptSubmit") handleUserPromptSubmit();
else if (hookEvent === "UserPromptExpansion") handleUserPromptExpansion();
else handlePreToolUse();
