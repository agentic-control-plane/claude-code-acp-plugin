// The hook reaches ACP through a configured proxy and trusts a configured
// company CA file (~/.acp/network.json), and a verdict crosses the tunnel
// unchanged. Runs the real hook against a local TLS stub and a local CONNECT
// proxy; the certificate is made at run time (see _net-stubs.mjs).

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import "./_dev-base.mjs";
import { CERT, NO_CERT_REASON, startTlsGateway, startConnectProxy } from "./_net-stubs.mjs";

const GOVERN = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "govern.mjs");
const TOKEN = "gsk_test_tunnel_token";
const needsTls = { skip: CERT ? false : NO_CERT_REASON };

const PRE = {
  session_id: "tunnel", cwd: "/tmp", hook_event_name: "PreToolUse",
  tool_name: "Bash", tool_use_id: "t1",
  tool_input: { command: "echo hi" },
  permission_mode: "default",
};
const POST = {
  hook_event_name: "PostToolUse",
  tool_name: "Bash",
  tool_input: { command: "echo hi" },
  tool_response: "hi",
  session_id: "tunnel",
  tool_use_id: "t1",
  cwd: "/tmp",
};

/** A private HOME; `network` (when given) becomes <HOME>/.acp/network.json. */
function makeHome(network) {
  const home = mkdtempSync(join(tmpdir(), "acp-tunnel-home-"));
  mkdirSync(join(home, ".acp"), { recursive: true });
  if (network) {
    writeFileSync(join(home, ".acp", "network.json"),
      JSON.stringify({ source: "test", writtenAt: new Date(0).toISOString(), ...network }));
  }
  return home;
}

function runHook(home, base, payload) {
  return new Promise((resolve, reject) => {
    // Explicit env: nothing from the runner (CI, a proxy variable, an extra
    // CA file) reaches the hook. Unattended tier, so an outage is a deny.
    const env = {
      HOME: home,
      PATH: process.env.PATH,
      ACP_TEST_DEV_BASE: "1", ACP_GOVERN_BASE: base,
      ACP_BEARER_TOKEN: TOKEN,
      ACP_CLIENT: "test",
      ACP_FIRST_ATTEMPT_MS: "3000",
      ACP_RETRY_ATTEMPT_MS: "3000",
      CLAUDE_CODE_ENTRYPOINT: "sdk-cli",
    };
    const child = spawn(process.execPath, [GOVERN], { env });
    let out = "";
    let err = "";
    const killer = setTimeout(() => child.kill("SIGKILL"), 20000);
    child.stdout.on("data", (d) => { out += d; });
    child.stderr.on("data", (d) => { err += d; });
    child.on("error", reject);
    child.on("close", () => {
      clearTimeout(killer);
      let decision = "allow";
      let message = "";
      let reason = "";
      if (out.trim()) {
        try {
          const j = JSON.parse(out);
          decision = j?.hookSpecificOutput?.permissionDecision ?? "allow";
          message = j?.systemMessage ?? "";
          reason = j?.hookSpecificOutput?.permissionDecisionReason ?? "";
        } catch { decision = "unparseable"; }
      }
      resolve({ decision, message, reason, out, err });
    });
    child.stdin.end(JSON.stringify(payload));
  });
}

async function withStubs(handler, network, fn) {
  const gateway = await startTlsGateway(handler);
  const proxy = await startConnectProxy();
  const home = makeHome(network ? network(proxy) : null);
  try { return await fn({ gateway, proxy, home }); }
  finally { gateway.close(); proxy.close(); rmSync(home, { recursive: true, force: true }); }
}
const proxyAndCa = (proxy) => ({ proxy: proxy.url, caFile: CERT });
const toolUse = (gateway) => gateway.seen.filter((r) => r.method === "POST" && r.url === "/govern/tool-use");

test("a. proxy and caFile: the policy check goes through the proxy and is allowed", needsTls, async () => {
  await withStubs(undefined, proxyAndCa, async ({ gateway, proxy, home }) => {
    const r = await runHook(home, gateway.base, PRE);
    assert.equal(r.decision, "allow", `expected allow, got ${r.decision}: ${r.message}`);
    assert.doesNotMatch(r.out, /unreachable/i);
    assert.ok(proxy.connects.length >= 1, "the proxy saw a CONNECT");
    for (const c of proxy.connects) assert.equal(c.target, `localhost:${gateway.port}`);
    const asked = toolUse(gateway);
    assert.equal(asked.length, 1, "one policy check reached the gateway");
    assert.equal(asked[0].headers.authorization, `Bearer ${TOKEN}`);
    assert.equal(JSON.parse(asked[0].body).tool_name, "Bash");
  });
});

test("b. a policy deny crosses the tunnel unchanged", needsTls, async () => {
  await withStubs(() => ({ status: 200, json: { decision: "deny", reason: "blast radius" } }), proxyAndCa, async ({ gateway, proxy, home }) => {
    const r = await runHook(home, gateway.base, PRE);
    assert.equal(r.decision, "deny");
    assert.match(r.message, /Denied by policy: blast radius/);
    assert.ok(proxy.connects.length >= 1);
    assert.equal(toolUse(gateway).length, 1, "a decisive answer is not retried");
  });
});

test("c. PostToolUse reports the output through the proxy", needsTls, async () => {
  await withStubs(() => ({ status: 200, json: {} }), proxyAndCa, async ({ gateway, proxy, home }) => {
    await runHook(home, gateway.base, POST);
    const reported = gateway.seen.filter((r) => r.method === "POST" && r.url === "/govern/tool-output");
    assert.equal(reported.length, 1);
    assert.equal(reported[0].headers.authorization, `Bearer ${TOKEN}`);
    assert.equal(JSON.parse(reported[0].body).hook_event_name, "PostToolUse");
    assert.ok(proxy.connects.length >= 1, "the proxy saw a CONNECT");
    for (const c of proxy.connects) assert.equal(c.target, `localhost:${gateway.port}`);
  });
});

test("d. a proxy that refuses with 407, and no direct route: both are named in the deny, without the key", needsTls, async () => {
  await withStubs(undefined, proxyAndCa, async ({ gateway, proxy, home }) => {
    proxy.status = 407;
    const r = await runHook(home, "https://127.0.0.1:1", PRE);
    assert.equal(r.decision, "deny");
    assert.ok(r.message.includes(`Gateway unreachable (proxy 127.0.0.1:${proxy.port} refused the connection (HTTP 407); direct connection also failed`), r.message);
    assert.ok(!r.out.includes(TOKEN), "the key is never in the hook's output");
    assert.ok(!r.err.includes(TOKEN), "the key is never on stderr");
    assert.equal(gateway.seen.length, 0, "nothing reached the gateway");
  });
});

test("d2. a proxy that refuses with 407: the policy check goes direct and is allowed", needsTls, async () => {
  await withStubs(undefined, proxyAndCa, async ({ gateway, proxy, home }) => {
    proxy.status = 407;
    const r = await runHook(home, gateway.base, PRE);
    assert.equal(r.decision, "allow");
    assert.ok(proxy.connects.length >= 1, "the proxy was asked first");
    assert.equal(toolUse(gateway).length, 1, "the check arrived directly");
  });
});

test("d3. proxy refused, and ACP rejects the key on the direct attempt: the key-rejected outcome", needsTls, async () => {
  await withStubs(() => ({ status: 401, json: { ok: false, reason: "unauthenticated" } }), proxyAndCa, async ({ gateway, proxy, home }) => {
    proxy.status = 407;
    const r = await runHook(home, gateway.base, PRE);
    assert.equal(r.decision, "deny");
    assert.match(r.message, /Key rejected \(HTTP 401\)/);
    assert.equal(toolUse(gateway).length, 1, "the check arrived directly");
  });
});

for (const status of [401, 403]) {
  test(`d4. proxy refused, and a ${status} block page on the direct attempt: the unreachable outcome, not a rejected key`, needsTls, async () => {
    await withStubs(() => ({ status, raw: "<html>Blocked by your network administrator</html>", type: "text/html" }), proxyAndCa, async ({ gateway, proxy, home }) => {
      proxy.status = 407;
      const r = await runHook(home, gateway.base, PRE);
      assert.equal(r.decision, "deny");
      assert.match(r.message, /unreachable/i);
      assert.match(r.message, new RegExp(`direct connection got HTTP ${status} that is not from ACP`));
      assert.doesNotMatch(r.message, /Key rejected/);
      assert.ok(!r.out.includes(TOKEN), "the key is never in the hook's output");
    });
  });
}

test("d5. through a working proxy (the normal path), a 401 without ACP's body is still the key-rejected outcome, as before", needsTls, async () => {
  await withStubs(() => ({ status: 401, raw: "", type: "text/plain" }), proxyAndCa, async ({ gateway, proxy, home }) => {
    const r = await runHook(home, gateway.base, PRE);
    assert.equal(r.decision, "deny");
    assert.match(r.message, /Key rejected \(HTTP 401\)/);
    assert.ok(proxy.connects.length >= 1, "the check went through the proxy");
  });
});

test("e. caFile only: allowed over a direct connection", needsTls, async () => {
  await withStubs(undefined, () => ({ proxy: null, caFile: CERT }), async ({ gateway, proxy, home }) => {
    const r = await runHook(home, gateway.base, PRE);
    assert.equal(r.decision, "allow", `expected allow, got ${r.decision}: ${r.message}`);
    assert.doesNotMatch(r.out, /unreachable/i);
    assert.equal(toolUse(gateway).length, 1);
    assert.equal(proxy.connects.length, 0, "the proxy saw nothing");
  });
});

test("f. no network.json: the untrusted certificate is refused and the outage posture applies", needsTls, async () => {
  await withStubs(undefined, null, async ({ gateway, proxy, home }) => {
    const r = await runHook(home, gateway.base, PRE);
    assert.equal(r.decision, "deny");
    assert.match(r.message, /unreachable/i);
    assert.match(r.message, /stays blocked/);
    assert.equal(gateway.seen.length, 0, "no request got through");
    assert.equal(proxy.connects.length, 0);
  });
});

// File-read checks: every request leaves through the acp-net block.
const src = readFileSync(GOVERN, "utf8");
const begin = src.indexOf("// acp-net:begin");
const end = src.indexOf("// acp-net:end");

test("govern.mjs has no fetch( call outside the acp-net block", () => {
  assert.ok(begin > 0 && end > begin, "markers found in govern.mjs");
  const outside = (src.slice(0, begin) + src.slice(end))
    .split("\n").filter((line) => !line.trim().startsWith("//")).join("\n");
  assert.doesNotMatch(outside, /\bfetch\(/);
  assert.ok((outside.match(/\bacpFetch\(/g) ?? []).length >= 9, "the calls to ACP go through acpFetch");
  assert.equal((src.slice(begin, end).match(/\bawait fetch\(|\breturn fetch\(/g) ?? []).length, 2, "two platform fetch calls inside the block");
});

test("govern.mjs has no static import of http, https, tls or net", () => {
  const names = "(?:node:)?(?:http|https|tls|net)";
  assert.doesNotMatch(src, new RegExp(`^\\s*import\\b[^\\n]*["']${names}["']`, "m"));
  assert.doesNotMatch(src, new RegExp(`\\bfrom\\s*["']${names}["']`));
  assert.doesNotMatch(src, new RegExp(`\\brequire\\(\\s*["']${names}["']\\s*\\)`));
});
