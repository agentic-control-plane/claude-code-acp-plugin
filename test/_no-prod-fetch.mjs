// Preloaded (NODE_OPTIONS --import) into every process a test spawns, via
// _dev-base.mjs. A hook under test may only talk to a loopback stub: any other
// host fails like a network error. Without this, a spawn that forgot the
// dev-base override fell back to the production gateway, and CI sent
// gsk_test_* calls to govern.agenticcontrolplane.com (2026-10-24).
import http from "node:http";
import tls from "node:tls";
import { syncBuiltinESMExports } from "node:module";

const LOOPBACK = new Set(["localhost", ["127", "0", "0", "1"].join("."), "[::1]", "::1"]);
const realFetch = globalThis.fetch;
if (typeof realFetch === "function" && !globalThis.__acpNoProdFetch) {
  globalThis.__acpNoProdFetch = true;
  globalThis.fetch = (input, init) => {
    let host = "";
    try { host = new URL(typeof input === "string" || input instanceof URL ? input : input.url).hostname; } catch { /* let fetch reject it */ }
    if (host && !LOOPBACK.has(host)) {
      return Promise.reject(new TypeError(`fetch blocked in tests: ${host} is not loopback`));
    }
    return realFetch(input, init);
  };
}

// The proxy tunnel does not use fetch: it dials with http.request (the
// CONNECT to the proxy) and tls.connect (the gateway). Same rule for both: a
// `host` / `hostname` that is not loopback throws. A call that names no host
// is left alone (Node dials localhost, or uses the socket it was handed).
const optionsOf = (args) => args.find((a) => a && typeof a === "object" && !(a instanceof URL) && !Array.isArray(a));
function checkHost(host) {
  const h = typeof host === "string" ? host.toLowerCase() : "";
  if (h && !LOOPBACK.has(h)) throw new Error(`blocked in tests: ${h} is not loopback`);
}
if (!globalThis.__acpNoProdSockets) {
  globalThis.__acpNoProdSockets = true;
  const realRequest = http.request;
  http.request = function request(...args) {
    let host = "";
    if (typeof args[0] === "string" || args[0] instanceof URL) {
      try { host = new URL(args[0]).hostname; } catch { /* let http reject it */ }
    }
    const opts = optionsOf(args);
    checkHost(opts?.hostname || opts?.host || host);
    return realRequest.apply(this, args);
  };
  const realConnect = tls.connect;
  tls.connect = function connect(...args) {
    const opts = optionsOf(args);
    // tls.connect(port, host, ...) carries the host as the second argument.
    checkHost(opts?.host || opts?.hostname || (typeof args[1] === "string" ? args[1] : ""));
    return realConnect.apply(this, args);
  };
  syncBuiltinESMExports();
}
