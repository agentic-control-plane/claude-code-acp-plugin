// Network route for calls to ACP (lib/acp-net.mjs): a configured proxy and a
// configured company CA file are used; with neither, the request is the
// platform fetch with the caller's own arguments. Runs against a local TLS
// stub and a local CONNECT proxy; nothing leaves the machine.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, writeFileSync, symlinkSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import net from "node:net";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { parseProxy, noProxyMatch, readNetworkFile, resolveNetwork, routeFor, tunnelFetch, acpFetch } from "../lib/acp-net.mjs";
import { CERT, NO_CERT_REASON, startTlsGateway, startConnectProxy } from "./_net-stubs.mjs";

const GOVERN = fileURLToPath(new URL("../bin/govern.mjs", import.meta.url));
const LIB = fileURLToPath(new URL("../lib/acp-net.mjs", import.meta.url));
const BEGIN = "// acp-net:begin";
const END = "// acp-net:end";
const block = (src) => src.slice(src.indexOf(BEGIN), src.indexOf(END));

const needsTls = { skip: CERT ? false : NO_CERT_REASON };
const BODY = JSON.stringify({ a: "é" });
const makeInit = (extra = {}) => ({
  method: "POST",
  headers: { Authorization: "Bearer gsk_test", "Content-Type": "application/json" },
  body: BODY,
  ...extra,
});

const dirs = [];
after(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });
function tempDir() {
  const d = mkdtempSync(join(tmpdir(), "acp-net-case-"));
  dirs.push(d);
  return d;
}
/** A temp dir standing in for ~/.acp, holding this network.json. */
function netDir(config) {
  const d = tempDir();
  writeFileSync(join(d, "network.json"), JSON.stringify({ source: "test", writtenAt: new Date(0).toISOString(), ...config }));
  return d;
}
async function withStubs(handler, fn) {
  const gateway = await startTlsGateway(handler);
  const proxy = await startConnectProxy();
  try { return await fn(gateway, proxy); }
  finally { gateway.close(); proxy.close(); }
}

test("the module exports the seven functions", () => {
  for (const f of [parseProxy, noProxyMatch, readNetworkFile, resolveNetwork, routeFor, tunnelFetch, acpFetch]) {
    assert.equal(typeof f, "function");
  }
});

// Whole lines the lib has and the hook's copy does not: the response size
// limit, which only the updater passes. Listed here in full, so nothing else
// can differ between the two copies by carrying the mark.
const LIB_ONLY = [
  "      let left = route.maxBytes ?? Infinity; // acp-net:lib-only",
  "      const tooLarge = () => { req.destroy(); finish(reject, new Error(`response from ${route.host} is larger than ${route.maxBytes} bytes`)); }; // acp-net:lib-only",
  "      if (Number(res.headers[\"content-length\"]) > left) tooLarge(); // acp-net:lib-only",
  "      res.on(\"data\", (c) => { left -= c.length; if (left < 0) { chunks.length = 0; tooLarge(); } }); // acp-net:lib-only",
  "  if (Number(opts?.maxBytes) > 0) route = { ...route, maxBytes: Number(opts.maxBytes) }; // acp-net:lib-only",
];

test("the copy inlined in govern.mjs is the lib module with its header comment, imports and the listed lib-only lines dropped and `export ` removed", () => {
  const libSrc = readFileSync(LIB, "utf8");
  const inlinedSrc = block(readFileSync(GOVERN, "utf8"));
  assert.ok(inlinedSrc.length > 2000, "markers found in govern.mjs");
  // Everything in the lib outside the markers is the header comment and the imports.
  const head = libSrc.slice(0, libSrc.indexOf(BEGIN)).split("\n");
  for (const line of head) {
    assert.ok(line === "" || line.startsWith("//") || /^import \{[^}]*\} from "(fs|os|path)";$/.test(line), `unexpected line before the block: ${line}`);
  }
  assert.equal(libSrc.slice(libSrc.indexOf(END) + END.length).trim(), "", "nothing after the block");
  const lines = block(libSrc).split("\n");
  const marked = (line) => line.includes("acp-net:lib-only");
  assert.deepEqual(lines.filter(marked), LIB_ONLY);
  assert.equal(inlinedSrc, lines.filter((line) => !marked(line)).join("\n").replaceAll("export ", ""));
});

test("maxBytes: an answer over the limit is refused, by its content-length or as it arrives; at the limit, or with no maxBytes, it is returned whole", needsTls, async () => {
  const raw = "x".repeat(300_000);
  for (const headers of [{ "content-length": String(raw.length) }, { "transfer-encoding": "chunked" }]) {
    await withStubs(() => ({ status: 200, raw, headers }), async (gateway, proxy) => {
      const url = `${gateway.base}/releases/file`;
      const init = { method: "GET" };
      for (const config of [{ proxy: proxy.url, caFile: CERT }, { proxy: null, caFile: CERT }]) {
        const opts = { env: {}, dir: netDir(config) };
        await assert.rejects(acpFetch(url, init, { ...opts, maxBytes: raw.length - 1 }), /response from localhost is larger than 299999 bytes/);
        assert.equal((await (await acpFetch(url, init, { ...opts, maxBytes: raw.length })).text()).length, raw.length);
        assert.equal((await (await acpFetch(url, init, opts)).text()).length, raw.length);
      }
    });
  }
});

test("maxBytes: an answer that never ends is cut off at the limit", { ...needsTls, timeout: 15000 }, async () => {
  const { createServer } = await import("node:https");
  const { KEY } = await import("./_net-stubs.mjs");
  let sent = 0;
  let closed;
  const gone = new Promise((r) => { closed = r; });
  const server = createServer({ cert: readFileSync(CERT), key: readFileSync(KEY) }, (req, res) => {
    const piece = Buffer.alloc(16 * 1024);
    const more = () => { while (!res.destroyed && res.write(piece)) sent += piece.length; };
    res.on("drain", more);
    res.on("close", closed);
    more();
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    const dir = netDir({ proxy: null, caFile: CERT });
    await assert.rejects(
      acpFetch(`https://localhost:${server.address().port}/endless`, { method: "GET" }, { env: {}, dir, maxBytes: 100_000 }),
      /larger than 100000 bytes/);
    await gone; // the connection was closed, not left running
    assert.ok(sent < 50 * 1024 * 1024, `${sent} bytes were sent`);
  } finally {
    server.closeAllConnections?.();
    server.close();
  }
});

test("1. proxy and caFile from network.json: the request crosses the tunnel intact", needsTls, async () => {
  await withStubs(() => ({ status: 200, json: { decision: "allow" }, headers: { "x-stub": "gateway" } }), async (gateway, proxy) => {
    const dir = netDir({ proxy: proxy.url, caFile: CERT });
    const res = await acpFetch(`${gateway.base}/govern/tool-use?x=1&y=two`, makeInit(), { env: {}, dir });
    assert.equal(res.status, 200);
    assert.equal(res.ok, true);
    assert.equal(res.headers.get("x-stub"), "gateway");
    assert.equal((await res.json()).decision, "allow");
    assert.deepEqual(proxy.connects, [{ target: `localhost:${gateway.port}`, auth: undefined }]);
    assert.equal(gateway.seen.length, 1);
    assert.equal(gateway.seen[0].url, "/govern/tool-use?x=1&y=two");
    assert.equal(gateway.seen[0].method, "POST");
    assert.equal(gateway.seen[0].headers.authorization, "Bearer gsk_test");
    assert.equal(gateway.seen[0].headers["content-length"], String(Buffer.byteLength(BODY, "utf8")));
    assert.ok(Buffer.from(gateway.seen[0].body, "utf8").equals(Buffer.from(BODY, "utf8")), "body arrived byte for byte");
  });
});

test("2. HTTPS_PROXY wins over the file, userinfo becomes Proxy-Authorization, and a 4xx is a response", needsTls, async () => {
  await withStubs(() => ({ status: 429, json: { decision: "deny" } }), async (gateway, proxy) => {
    // The file's proxy would refuse every connection; only the env one works.
    const dir = netDir({ proxy: "http://127.0.0.1:1", caFile: CERT });
    const env = { HTTPS_PROXY: `http://us%40er:p%3Ass@127.0.0.1:${proxy.port}` };
    const res = await acpFetch(`${gateway.base}/govern/tool-use`, makeInit(), { env, dir });
    assert.equal(proxy.connects.length, 1);
    assert.equal(proxy.connects[0].auth, `Basic ${Buffer.from("us@er:p:ss").toString("base64")}`);
    assert.equal(res.status, 429);
    assert.equal(res.ok, false);
    assert.deepEqual(await res.json(), { decision: "deny" });
  });
});

test("3. NO_PROXY skips the proxy and still trusts caFile", needsTls, async () => {
  await withStubs(undefined, async (gateway, proxy) => {
    const dir = netDir({ proxy: proxy.url, caFile: CERT });
    const res = await acpFetch(`${gateway.base}/govern/tool-use`, makeInit(), { env: { NO_PROXY: "example.com, localhost" }, dir });
    assert.equal(res.status, 200);
    assert.equal((await res.json()).decision, "allow");
    assert.equal(proxy.connects.length, 0, "direct TLS, no CONNECT");
    assert.equal(gateway.seen.length, 1);
  });
});

test("4. a proxy refusal falls back to a direct connection", needsTls, async () => {
  await withStubs(undefined, async (gateway, proxy) => {
    proxy.status = 407;
    const dir = netDir({ proxy: proxy.url, caFile: CERT });
    const res = await acpFetch(`${gateway.base}/govern/tool-use`, makeInit(), { env: {}, dir });
    assert.equal(res.status, 200);
    assert.equal(proxy.connects.length, 1, "the proxy was asked once");
    assert.equal(gateway.seen.length, 1, "the request arrived directly");
  });
});

test("4b. a proxy refusal with no direct route names the proxy by host:port, and both failures", needsTls, async () => {
  const proxy = await startConnectProxy();
  try {
    proxy.status = 403;
    const dir = netDir({ proxy: proxy.url, caFile: CERT });
    await assert.rejects(
      acpFetch("https://127.0.0.1:1/govern/tool-use", makeInit(), { env: {}, dir }),
      (err) => {
        assert.match(err.message, /proxy 127\.0\.0\.1:\d+ refused the connection \(HTTP 403\); direct connection also failed/);
        assert.doesNotMatch(err.message, /gsk_test/);
        return true;
      });
    assert.equal(proxy.connects.length, 1);
  } finally {
    proxy.close();
  }
});

test("5. an unreachable proxy falls back to a direct connection", needsTls, async () => {
  await withStubs(undefined, async (gateway) => {
    const dir = netDir({ proxy: "http://127.0.0.1:1", caFile: CERT });
    const res = await acpFetch(`${gateway.base}/govern/tool-use`, makeInit(), { env: {}, dir });
    assert.equal(res.status, 200);
    assert.equal(gateway.seen.length, 1);
  });
});

test("5b. a proxy that accepts the connection and never answers falls back after the wait", needsTls, async () => {
  const sockets = [];
  const silent = net.createServer((s) => { sockets.push(s); s.on("error", () => {}); });
  await new Promise((resolve) => silent.listen(0, "127.0.0.1", resolve));
  try {
    await withStubs(undefined, async (gateway) => {
      const dir = netDir({ proxy: `http://127.0.0.1:${silent.address().port}`, caFile: CERT });
      const started = Date.now();
      const res = await acpFetch(`${gateway.base}/govern/tool-use`, makeInit(), { env: {}, dir });
      assert.equal(res.status, 200);
      assert.equal(gateway.seen.length, 1);
      assert.equal(sockets.length, 1, "the proxy was dialled");
      assert.ok(Date.now() - started >= 900, "the wait for the proxy ran before the fallback");
    });
  } finally {
    for (const s of sockets) s.destroy();
    silent.close();
  }
});

test("5c. an unreachable proxy and no caFile: the fallback is the platform fetch with the caller's own arguments", async () => {
  const realFetch = globalThis.fetch;
  const calls = [];
  const answer = new Response("{}", { status: 200 });
  globalThis.fetch = (...args) => { calls.push(args); return Promise.resolve(answer); };
  try {
    const url = "https://govern.agenticcontrolplane.com/govern/tool-use";
    const init = makeInit();
    const res = await acpFetch(url, init, { env: { HTTPS_PROXY: "http://127.0.0.1:1" }, dir: tempDir() });
    assert.equal(calls.length, 1);
    assert.equal(calls[0][0], url);
    assert.equal(calls[0][1], init);
    assert.equal(res, answer);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("6. an aborted request rejects with name AbortError", needsTls, async () => {
  await withStubs(() => null, async (gateway, proxy) => {
    const dir = netDir({ proxy: proxy.url, caFile: CERT });
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 150);
    try {
      await assert.rejects(
        acpFetch(`${gateway.base}/govern/tool-use`, makeInit({ signal: controller.signal }), { env: {}, dir }),
        (err) => { assert.equal(err.name, "AbortError"); return true; });
    } finally { clearTimeout(timer); }
    // An already-aborted signal never opens a connection.
    const before = proxy.connects.length;
    await assert.rejects(
      acpFetch(`${gateway.base}/govern/tool-use`, makeInit({ signal: controller.signal }), { env: {}, dir }),
      (err) => { assert.equal(err.name, "AbortError"); return true; });
    assert.equal(proxy.connects.length, before);
  });
});

test("7. without caFile an untrusted certificate is refused", needsTls, async () => {
  await withStubs(undefined, async (gateway, proxy) => {
    const dir = netDir({ proxy: proxy.url, caFile: null });
    await assert.rejects(
      acpFetch(`${gateway.base}/govern/tool-use`, makeInit(), { env: {}, dir }),
      /secure connection to localhost failed \((DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN|UNABLE_TO_VERIFY_LEAF_SIGNATURE)\)/);
    assert.equal(proxy.connects.length, 1);
    assert.equal(gateway.seen.length, 0);
  });
});

test("8. nothing configured is the platform fetch with the caller's own arguments", async () => {
  const proxy = await startConnectProxy();
  const realFetch = globalThis.fetch;
  const calls = [];
  const answer = new Response("{}", { status: 200 });
  globalThis.fetch = (...args) => { calls.push(args); return Promise.resolve(answer); };
  try {
    // (a) no proxy, no caFile, an https URL.
    const emptyDir = tempDir();
    const url = "https://govern.agenticcontrolplane.com/govern/tool-use";
    const init = makeInit();
    const res = await acpFetch(url, init, { env: {}, dir: emptyDir });
    assert.equal(calls.length, 1);
    assert.equal(calls[0].length, 2);
    assert.equal(calls[0][0], url);
    assert.equal(calls[0][1], init);
    assert.equal(res, answer);
    assert.equal(routeFor(url, resolveNetwork({}, emptyDir)), null);

    // (b) a proxy is configured, but an http:// URL is never routed.
    calls.length = 0;
    const plainUrl = "http://127.0.0.1:9/govern/tool-use";
    const plainInit = makeInit();
    const env = { HTTPS_PROXY: proxy.url };
    await acpFetch(plainUrl, plainInit, { env, dir: emptyDir });
    assert.equal(calls.length, 1);
    assert.equal(calls[0][0], plainUrl);
    assert.equal(calls[0][1], plainInit);
    assert.equal(routeFor(plainUrl, resolveNetwork(env, emptyDir)), null);
    assert.equal(proxy.connects.length, 0);
  } finally {
    globalThis.fetch = realFetch;
    proxy.close();
  }
});

test("9. a 204 crosses the tunnel as a 204", needsTls, async () => {
  await withStubs(() => ({ status: 204 }), async (gateway, proxy) => {
    const dir = netDir({ proxy: proxy.url, caFile: CERT });
    const res = await acpFetch(`${gateway.base}/govern/tool-output`, makeInit(), { env: {}, dir });
    assert.equal(res.status, 204);
    assert.equal(await res.text(), "");
    assert.equal(proxy.connects.length, 1);
  });
});

test("with a caFile set, the NODE_EXTRA_CA_CERTS file is still trusted", needsTls, async () => {
  await withStubs(undefined, async (gateway, proxy) => {
    // The caFile cannot be read, so only the env file can vouch for the stub:
    // Node drops it once a custom list is passed, and the module adds it back.
    const dir = netDir({ proxy: null, caFile: join(tempDir(), "missing-ca.pem") });
    const net = resolveNetwork({ NODE_EXTRA_CA_CERTS: CERT }, dir);
    assert.equal(net.extraCaFile, CERT);
    assert.equal(routeFor(`${gateway.base}/govern/tool-use`, net).extraCaFile, CERT);
    const res = await acpFetch(`${gateway.base}/govern/tool-use`, makeInit(), { env: { NODE_EXTRA_CA_CERTS: CERT }, dir });
    assert.equal(res.status, 200);
    assert.equal((await res.json()).decision, "allow");
    assert.equal(gateway.seen.length, 1);
    assert.equal(proxy.connects.length, 0);
    // Without the variable the same route does not trust the stub.
    await assert.rejects(
      acpFetch(`${gateway.base}/govern/tool-use`, makeInit(), { env: {}, dir }),
      /secure connection to localhost failed \((DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN|UNABLE_TO_VERIFY_LEAF_SIGNATURE)\)/);
    assert.equal(gateway.seen.length, 1, "the refused attempt sent nothing");
  });
});

test("10. units: parseProxy", () => {
  assert.equal(parseProxy("https://p:1"), null);
  assert.equal(parseProxy("socks5://p:1"), null);
  assert.equal(parseProxy(""), null);
  assert.equal(parseProxy(undefined), null);
  assert.deepEqual(parseProxy("proxy.corp:8080"), { host: "proxy.corp", port: 8080, auth: null, label: "proxy.corp:8080" });
  const withAuth = parseProxy("http://u:secret@proxy.corp:3128");
  assert.equal(withAuth.label, "proxy.corp:3128");
  assert.equal(withAuth.auth, `Basic ${Buffer.from("u:secret").toString("base64")}`);
  assert.doesNotMatch(withAuth.label, /secret/);
});

test("10. units: noProxyMatch", () => {
  assert.equal(noProxyMatch("govern.agenticcontrolplane.com", 443, ".agenticcontrolplane.com"), true);
  assert.equal(noProxyMatch("govern.agenticcontrolplane.com", 443, "agenticcontrolplane.com:8443"), false);
  assert.equal(noProxyMatch("govern.agenticcontrolplane.com", 443, "*"), true);
  assert.equal(noProxyMatch("notagenticcontrolplane.com", 443, "agenticcontrolplane.com"), false);
  assert.equal(noProxyMatch("govern.agenticcontrolplane.com", 443, ""), false);
});

test("10. units: readNetworkFile reads only a regular, well-formed network.json", () => {
  const none = { proxy: null, caFile: null };
  assert.deepEqual(readNetworkFile(tempDir()), none);

  const bad = tempDir();
  writeFileSync(join(bad, "network.json"), "{ not json");
  assert.deepEqual(readNetworkFile(bad), none);

  const real = netDir({ proxy: "http://proxy.corp:8080", caFile: "/etc/ssl/corp-ca.pem" });
  assert.deepEqual(readNetworkFile(real), { proxy: "http://proxy.corp:8080", caFile: "/etc/ssl/corp-ca.pem" });
  const linked = tempDir();
  symlinkSync(join(real, "network.json"), join(linked, "network.json"));
  assert.deepEqual(readNetworkFile(linked), none);

  const relative = netDir({ proxy: "http://proxy.corp:8080", caFile: "certs/corp-ca.pem" });
  assert.deepEqual(readNetworkFile(relative), { proxy: "http://proxy.corp:8080", caFile: null });
});

test("routeFor: only https URLs are routed, and only when something is configured", () => {
  const proxy = parseProxy("http://proxy.corp:8080");
  const net = { proxy, noProxy: "", caFile: null, extraCaFile: null };
  assert.equal(routeFor("http://govern.agenticcontrolplane.com/x", net), null);
  assert.equal(routeFor("not a url", net), null);
  assert.equal(routeFor("https://govern.agenticcontrolplane.com/x", { ...net, proxy: null }), null);
  assert.equal(routeFor("https://govern.agenticcontrolplane.com/x", { ...net, noProxy: "agenticcontrolplane.com" }), null);
  assert.deepEqual(routeFor("https://govern.agenticcontrolplane.com/govern/tool-use?a=1", net), {
    proxy, caFile: null, extraCaFile: null, host: "govern.agenticcontrolplane.com", port: 443, path: "/govern/tool-use?a=1", dir: null,
  });
  // An https:// or socks proxy URL reads as "no proxy".
  const dir = tempDir();
  assert.equal(resolveNetwork({ HTTPS_PROXY: "https://proxy.corp:8443" }, dir).proxy, null);
  assert.equal(resolveNetwork({ https_proxy: "socks5://proxy.corp:1080" }, dir).proxy, null);
  assert.equal(resolveNetwork({ https_proxy: "http://proxy.corp:8080" }, dir).proxy.label, "proxy.corp:8080");
});

// A caFile that is not a regular file of bundle size adds nothing: the request
// still goes out (trusted through NODE_EXTRA_CA_CERTS) and does not hang.
async function caFileIsIgnored(caFile) {
  await withStubs(undefined, async (gateway) => {
    const dir = netDir({ proxy: null, caFile });
    const started = Date.now();
    const res = await acpFetch(`${gateway.base}/govern/tool-use`, makeInit(), { env: { NODE_EXTRA_CA_CERTS: CERT }, dir });
    assert.equal(res.status, 200);
    assert.ok(Date.now() - started < 5000, "returned promptly");
  });
}

let fifoPath = null;
try {
  fifoPath = join(tempDir(), "ca.fifo");
  execFileSync("mkfifo", [fifoPath], { stdio: "ignore" });
} catch { fifoPath = null; }

test("a caFile that is a FIFO is skipped and the request returns promptly", {
  ...needsTls, skip: needsTls.skip || (fifoPath ? false : "mkfifo is not available here"), timeout: 15000,
}, async () => {
  await caFileIsIgnored(fifoPath);
});

test("a caFile that is a directory is skipped", { ...needsTls, timeout: 15000 }, async () => {
  await caFileIsIgnored(tempDir());
});

test("a caFile over 4 MB is not read, even when it holds the right certificate", { ...needsTls, timeout: 15000 }, async () => {
  const big = join(tempDir(), "big-ca.pem");
  const pem = readFileSync(CERT, "utf8");
  writeFileSync(big, pem + "\n".repeat(4 * 1024 * 1024));
  await caFileIsIgnored(big);
  // Without the env file the oversized caFile is the only candidate: not trusted.
  await withStubs(undefined, async (gateway) => {
    const dir = netDir({ proxy: null, caFile: big });
    await assert.rejects(
      acpFetch(`${gateway.base}/govern/tool-use`, makeInit(), { env: {}, dir }),
      /secure connection to localhost failed/);
    assert.equal(gateway.seen.length, 0);
  });
  // The same certificate under the limit is trusted.
  const small = join(tempDir(), "small-ca.pem");
  writeFileSync(small, pem);
  await withStubs(undefined, async (gateway) => {
    const res = await acpFetch(`${gateway.base}/govern/tool-use`, makeInit(), { env: {}, dir: netDir({ proxy: null, caFile: small }) });
    assert.equal(res.status, 200);
  });
});

test("a signal aborted before or while the modules load rejects without opening a connection", async () => {
  let sockets = 0;
  const server = net.createServer((s) => { sockets++; s.destroy(); });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    const route = {
      proxy: parseProxy(`http://127.0.0.1:${server.address().port}`), caFile: null, extraCaFile: null,
      host: "127.0.0.1", port: 1, path: "/govern/tool-use",
    };
    const pre = new AbortController();
    pre.abort();
    await assert.rejects(tunnelFetch("https://127.0.0.1:1/govern/tool-use", makeInit({ signal: pre.signal }), route),
      (err) => { assert.equal(err.name, "AbortError"); return true; });
    // Aborted after the call starts, while the lazy imports are pending.
    const mid = new AbortController();
    const pending = tunnelFetch("https://127.0.0.1:1/govern/tool-use", makeInit({ signal: mid.signal }), route);
    mid.abort();
    await assert.rejects(pending, (err) => { assert.equal(err.name, "AbortError"); return true; });
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(sockets, 0);
  } finally { server.close(); }
});
