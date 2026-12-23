// Network route for calls to ACP.
//
// Default: the platform fetch, untouched. Only when a proxy or an extra CA
// file is configured does a request leave through the code below: an
// HTTPS-over-CONNECT tunnel built from node:http and node:tls (no
// dependencies), loaded lazily so the default path pays nothing for it.
//
// Sources, in order:
//   1. HTTPS_PROXY / https_proxy (NO_PROXY / no_proxy is honoured)
//   2. ~/.acp/network.json, written by the installer:
//      { "proxy": "http://host:port" | null, "caFile": "<abs path>" | null,
//        "source": "...", "writtenAt": "<ISO time>" }
// NODE_EXTRA_CA_CERTS is honoured by Node itself. When network.json names a
// caFile, its certificates are trusted in addition to Node's roots (and the
// NODE_EXTRA_CA_CERTS file, which Node drops once a custom list is passed).
//
// bin/govern.mjs ships as a flat file with no sibling lib/, so it carries an
// INLINED copy of the block between the acp-net markers (with `export `
// removed). test/acp-net.test.mjs checks the two are identical, apart from
// the whole lines here that end in "acp-net:lib-only": they apply
// `opts.maxBytes`, a response size limit that only bin/acp-updater.mjs passes.
// The hook never passes it, so its copy does not carry them.
//
// Proxy timing. The proxy gets NET_PROXY_CONNECT_MS to accept the TCP
// connection (a laptop that left the office network still has the office
// proxy in network.json, and fails here fast). Once connected, it may take
// until NET_PROXY_ANSWER_SHARE of the caller's budget, counted from the start
// of the request, to answer the CONNECT; the rest is left for one direct
// attempt. The caller's abort signal still bounds everything.
//
// Failed-proxy memory. The hook is a new process for every tool call, so the
// memory is a small file, ~/.acp/proxy-skip.json (owner-only, best-effort).
// After a proxy failure, if ACP itself answered the direct attempt (a 2xx, or
// an error whose body has ACP's JSON shape), later calls skip that proxy and
// go direct for NET_PROXY_SKIP_MS. Any other direct outcome ends the skip.
// A change to network.json ends it too.
import { readFileSync, lstatSync, statSync, openSync, fstatSync, closeSync, writeSync, unlinkSync, fchmodSync, renameSync, constants } from "fs";
import { homedir } from "os";
import { join, isAbsolute } from "path";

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
export function parseProxy(raw) {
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
export function noProxyMatch(hostname, port, noProxy) {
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
export function readNetworkFile(dir) {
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
export function resolveNetwork(env = process.env, dir = join(homedir(), ".acp")) {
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
export function routeFor(url, net) {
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
      let left = route.maxBytes ?? Infinity; // acp-net:lib-only
      const tooLarge = () => { req.destroy(); finish(reject, new Error(`response from ${route.host} is larger than ${route.maxBytes} bytes`)); }; // acp-net:lib-only
      if (Number(res.headers["content-length"]) > left) tooLarge(); // acp-net:lib-only
      res.on("data", (c) => { left -= c.length; if (left < 0) { chunks.length = 0; tooLarge(); } }); // acp-net:lib-only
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
export async function tunnelFetch(url, init = {}, route, opts = {}) {
  const startedAt = Date.now();
  const budgetMs = Number(opts?.budgetMs) > 0 ? Number(opts.budgetMs) : NET_DEFAULT_BUDGET_MS;
  const now = typeof opts?.now === "function" ? opts.now : Date.now;
  const signal = init.signal;
  if (Number(opts?.maxBytes) > 0) route = { ...route, maxBytes: Number(opts.maxBytes) }; // acp-net:lib-only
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
export function acpFetch(url, init, opts) {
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
