// Stand-ins for the updater tests: a local release server, a signing key made
// fresh on each run (it protects nothing), and a small hook and engine that
// answer `--self-check` the way the test asks. Importing this file does nothing.
import http from "node:http";
import net from "node:net";
import { createHash, generateKeyPairSync, sign } from "node:crypto";

export const ORIGIN = "https://agenticcontrolplane.com";

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

/** { publicKey (base64 SPKI DER), sign(bytes) -> base64 signature } */
export function makeKey() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKey: publicKey.export({ format: "der", type: "spki" }).toString("base64"),
    sign: (bytes) => sign(null, bytes, privateKey).toString("base64"),
  };
}

/**
 * A hook that carries `version` and judges itself with the engine beside it.
 * mode: "pass", "fail" (exit 1), "silent" (exit 0, no line), "hang" (never
 * ends), "fail-installed" (passes anywhere except straight under ~/.acp),
 * "hang-installed" (passes anywhere except straight under ~/.acp, where it
 * never ends).
 */
export function fakeHook(version, mode = "pass") {
  return [
    "#!/usr/bin/env node",
    'import { basename, dirname } from "node:path";',
    'import { fileURLToPath } from "node:url";',
    'import { ENGINE } from "./decide.mjs";',
    `const PLUGIN_VERSION = "${version}";`,
    `const MODE = "${mode}";`,
    'if (process.argv.includes("--self-check")) {',
    "  const where = basename(dirname(fileURLToPath(import.meta.url)));",
    '  if (MODE === "hang" || (MODE === "hang-installed" && where === ".acp")) setInterval(() => {}, 1000);',
    '  else if (MODE === "silent") process.exit(0);',
    '  else if (MODE === "fail" || (MODE === "fail-installed" && where === ".acp") || typeof ENGINE !== "string") process.exit(1);',
    "  else {",
    "    process.stdout.write(`[ACP] self-check passed: hook v${PLUGIN_VERSION}, 1 checks passed\\n`);",
    "    process.exit(0);",
    "  }",
    "}",
    "",
  ].join("\n");
}

export const fakeEngine = (version) => `export const ENGINE = ${JSON.stringify(`engine ${version}`)};\n`;

/** A loopback HTTP server: `set(path, bytes)` serves it, anything else is a 404. `requests` lists every call. */
export async function startReleaseServer() {
  const routes = new Map();
  const requests = [];
  const server = http.createServer((req, res) => {
    requests.push({ method: req.method, url: req.url });
    const body = routes.get(req.url);
    if (body === undefined) { res.writeHead(404); res.end("not found"); return; }
    res.writeHead(200, { "content-type": "application/octet-stream", "content-length": String(body.length) });
    res.end(body);
  });
  const port = await new Promise((r) => server.listen(0, "127.0.0.1", () => r(server.address().port)));
  return {
    port, requests, routes,
    set: (path, bytes) => routes.set(path, Buffer.from(bytes)),
    close: () => { server.closeAllConnections?.(); server.close(); },
  };
}

/**
 * A fetch for the updater's `fetch` parameter: the fixed release origin is
 * served by the local server. Any other address is refused, so a request the
 * release list did not name fails the test.
 */
export function viaServer(server, port = server.port) {
  return (url, init) => {
    const text = String(url);
    if (!text.startsWith(`${ORIGIN}/releases/`)) return Promise.reject(new Error(`unexpected address ${text}`));
    return fetch(`http://127.0.0.1:${port}${text.slice(ORIGIN.length)}`, init);
  };
}

/**
 * Puts a signed release list and its files on the server and returns the list.
 * `pair` ({ hook, engine } bytes) replaces the generated hook and engine of
 * the stable channel; `canary` adds a canary channel at that version.
 */
export function publish(server, key, { serial = 1, paused = false, revoked = [], version = "1.1.0", percent = 100, mode = "pass", canary = null, pair = null, expires = new Date(Date.now() + 30 * 24 * 60 * 60_000).toISOString() } = {}) {
  const filesFor = (v, hook, engine) => {
    server.set(`/releases/files/${v}/decide.mjs`, engine);
    server.set(`/releases/files/${v}/govern.mjs`, hook);
    return [
      { id: "engine", url: `${ORIGIN}/releases/files/${v}/decide.mjs`, sha256: sha256(Buffer.from(engine)), dest: "decide.mjs" },
      { id: "hook", url: `${ORIGIN}/releases/files/${v}/govern.mjs`, sha256: sha256(Buffer.from(hook)), dest: "govern.mjs" },
    ];
  };
  const manifest = {
    serial, expires, paused, revoked,
    channels: {
      stable: { version, rollout_percent: percent, files: filesFor(version, pair?.hook ?? fakeHook(version, mode), pair?.engine ?? fakeEngine(version)) },
    },
  };
  if (canary) manifest.channels.canary = { version: canary, rollout_percent: 0, files: filesFor(canary, fakeHook(canary), fakeEngine(canary)) };
  putManifest(server, key, manifest);
  return manifest;
}

/** Serves `manifest` (an object, or the exact bytes) with a signature by `key`. */
export function putManifest(server, key, manifest) {
  const bytes = Buffer.isBuffer(manifest) ? manifest : Buffer.from(JSON.stringify(manifest));
  server.set("/releases/manifest.json", bytes);
  server.set("/releases/manifest.json.sig", `${key.sign(bytes)}\n`);
}

/** A CONNECT proxy that records each target and refuses it. */
export async function startRefusingProxy() {
  const connects = [];
  const server = http.createServer((req, res) => { res.writeHead(400); res.end(); });
  server.on("connect", (req, socket) => {
    connects.push(req.url);
    socket.on("error", () => {});
    socket.end("HTTP/1.1 403 Forbidden\r\n\r\n");
  });
  const port = await new Promise((r) => server.listen(0, "127.0.0.1", () => r(server.address().port)));
  return { connects, url: `http://127.0.0.1:${port}`, close: () => { server.closeAllConnections?.(); server.close(); } };
}

/** A loopback port with nothing listening on it. */
export async function closedPort() {
  const server = net.createServer();
  const port = await new Promise((r) => server.listen(0, "127.0.0.1", () => r(server.address().port)));
  await new Promise((r) => server.close(r));
  return port;
}
