// Test helper: the hook reaches a non-ACP or http loopback gateway ONLY via
// ~/.acp/dev_base_override (a file under HOME), never via env. Tests that
// point the hook at a loopback stub pass ACP_TEST_DEV_BASE=1 together with
// ACP_GOVERN_BASE / ACP_API_BASE in the spawn env; at spawn time this shim
// writes that URL into <HOME>/.acp/dev_base_override and strips the three
// variables. A spawn whose HOME is the real home directory gets a private
// temp HOME instead, so no test ever touches ~/.acp. Test-only: product code
// never reads ACP_TEST_DEV_BASE.
// The same spawn also gets <HOME>/.acp/first-contact (a machine that has been
// connected), unless its env carries ACP_TEST_NEVER_CONNECTED=1; that
// variable is stripped too.
import cp from "node:child_process";
import { syncBuiltinESMExports } from "node:module";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir, homedir } from "node:os";
import { join } from "node:path";

let scratchHome;

// Every spawned process preloads _no-prod-fetch.mjs, so a test can never
// reach a real gateway even if it forgets the override below.
const NO_PROD = `--import=${new URL("./_no-prod-fetch.mjs", import.meta.url).href}`;
function withNoProd(nodeOptions) {
  const cur = String(nodeOptions ?? "");
  return cur.includes(NO_PROD) ? cur : `${cur} ${NO_PROD}`.trim();
}
process.env.NODE_OPTIONS = withNoProd(process.env.NODE_OPTIONS);

// Write the override file into `home` and return the env entries to spread.
export function devBase(home, url) {
  mkdirSync(join(home, ".acp"), { recursive: true });
  writeFileSync(join(home, ".acp", "dev_base_override"), `${url}\n`);
  return { HOME: home };
}

// Mark `home` as a machine that has already had an answer from ACP, so an
// outage there gets the connected posture. Written once: an existing
// first-contact (whatever it is) is left alone. A ~/.acp that a test made
// read-only on purpose cannot be seeded, exactly as the hook itself cannot
// record a first answer there; that spawn runs unseeded instead of the
// helper throwing before the hook starts.
export function seedFirstContact(home) {
  try {
    mkdirSync(join(home, ".acp"), { recursive: true });
    writeFileSync(join(home, ".acp", "first-contact"),
      `${JSON.stringify({ at: "2026-01-01T00:00:00.000Z", client: "test/0" })}\n`, { flag: "wx" });
  } catch (e) {
    if (!["EEXIST", "EACCES", "EPERM", "EROFS"].includes(e?.code)) throw e;
  }
}

function prep(args) {
  const i = args.findIndex((a) => a && typeof a === "object" && !Array.isArray(a) && a.env);
  if (i < 0) return args;
  if (args[i].env.ACP_TEST_DEV_BASE !== "1") {
    const rest = { ...args[i].env };
    delete rest.ACP_TEST_NEVER_CONNECTED;
    const out = args.slice();
    out[i] = { ...args[i], env: { ...rest, NODE_OPTIONS: withNoProd(rest.NODE_OPTIONS) } };
    return out;
  }
  const { ACP_TEST_DEV_BASE, ACP_GOVERN_BASE, ACP_API_BASE, ACP_TEST_NEVER_CONNECTED, ...env } = args[i].env;
  const url = ACP_GOVERN_BASE || ACP_API_BASE;
  if (!url) throw new Error("ACP_TEST_DEV_BASE=1 needs ACP_GOVERN_BASE or ACP_API_BASE");
  if (!env.HOME || env.HOME === homedir()) {
    scratchHome ??= mkdtempSync(join(tmpdir(), "acp-dev-base-home-"));
    env.HOME = scratchHome;
  }
  Object.assign(env, devBase(env.HOME, url));
  // Tests assume a machine that has been connected; a never-connected case
  // asks for it with ACP_TEST_NEVER_CONNECTED=1.
  if (ACP_TEST_NEVER_CONNECTED !== "1") seedFirstContact(env.HOME);
  env.NODE_OPTIONS = withNoProd(env.NODE_OPTIONS);
  const out = args.slice();
  out[i] = { ...args[i], env };
  return out;
}

if (!cp.__acpDevBaseShim) {
  for (const name of ["spawn", "spawnSync"]) {
    const orig = cp[name];
    cp[name] = (...args) => orig(...prep(args));
  }
  cp.__acpDevBaseShim = true;
  syncBuiltinESMExports();
}
