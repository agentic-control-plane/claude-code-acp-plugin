#!/usr/bin/env node

// ACP hook loader: the hook entry of a standalone install. This file stays the
// same from release to release, so a release that cannot start is caught here.
//
//   1. Runs the hook beside this file (govern.mjs) in this process: stdin,
//      stdout, stderr, the arguments and the exit code are the hook's own.
//   2. When that file is not a hook (empty, no version line), does not parse or
//      throws before it has written an answer, runs
//      ~/.acp/versions/previous/govern.mjs for the same call, adds one
//      `loader_fallback` line to ~/.acp/update.log and writes
//      ~/.acp/loader-skip.json, which keeps the updater off that version.
//   3. When the kept hook cannot be loaded either, or the release list revoked
//      it, nothing checks the call (the offline floors included) and it gets
//      the outage posture: an attended call proceeds with an UNGOVERNED message
//      and a line in ~/.acp/lapse.log, an unattended call is blocked, and
//      ACP_FAIL_MODE=closed or ~/.acp/failmode blocks the attended call too.
//
// Uses no network, reads no key or token, and writes only under ~/.acp.

import { appendFileSync, lstatSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { Readable } from "node:stream";
import { fileURLToPath, pathToFileURL } from "node:url";

const ACP = join(homedir(), ".acp");
const CURRENT = join(dirname(fileURLToPath(import.meta.url)), "govern.mjs");
const PREVIOUS = join(ACP, "versions", "previous", "govern.mjs");
const MARKER = join(ACP, "loader-skip.json");
const VERSION_IN_HOOK = /PLUGIN_VERSION = "(\d{1,5}\.\d{1,5}\.\d{1,5})"/;
// The same entrypoints the hook counts as nobody watching.
const HEADLESS_ENTRYPOINTS = ["sdk-cli", "sdk-ts", "sdk-py", "mcp", "claude-code-github-action", "remote_trigger"];
const printable = (v) => String(v).replace(/[^\x20-\x7e]+/g, " ").slice(0, 200);
const asVersion = (v) => (typeof v === "string" && /^\d{1,5}(\.\d{1,5}){2}$/.test(v) ? v : null);

// A hook call (no arguments) is read once here, so the kept hook can be given
// the same input. With arguments (--self-check, --flush) stdin is left to the
// hook, and the kept hook is never run in its place.
let raw = null;
if (process.argv.length <= 2) {
  const chunks = [];
  try { for await (const chunk of process.stdin) chunks.push(Buffer.from(chunk)); } catch { /* reads as empty */ }
  raw = Buffer.concat(chunks);
}
// Set when a hook failed after it wrote to stdout: nothing can be added there.
let answered = false;

// { version, why }: `why` is null when the file at `path` looks like a hook.
function inspect(path) {
  let text;
  try { text = readFileSync(path, "utf8"); } catch (e) { return { version: null, why: e?.code ?? "not readable" }; }
  const version = text.match(VERSION_IN_HOOK)?.[1] ?? null;
  return { version, why: !text.trim() ? "empty file" : version ? null : "no version line" };
}

// Runs the hook at `path`, with the call's input on a fresh process.stdin.
// Returns only when the hook did not end the process itself: null when it ran
// to the end, else the kind of error (its text can quote what the hook read).
async function load(path) {
  if (raw !== null) {
    const stdin = Readable.from(raw.length ? [raw] : [], { objectMode: false });
    Object.defineProperty(process, "stdin", { configurable: true, enumerable: true, value: stdin });
  }
  try { await import(pathToFileURL(path).href); return null; } catch (e) {
    // A stdout that keeps no count (a file) is taken as written to.
    answered = raw !== null && process.stdout.bytesWritten !== 0;
    return `${e?.name ?? "Error"}${typeof e?.code === "string" ? ` ${e.code}` : ""}`;
  }
}

// The marker the updater reads, then one line in update.log (the updater's
// format). Left once for a broken version and the kept one, not on every call:
// the marker says what was recorded, and without it no line is added.
function note(result, cur, prev, detail) {
  const record = { version: cur.version, previous: prev.version, result };
  try {
    const had = JSON.parse(readFileSync(MARKER, "utf8"));
    const same = had.version === record.version && had.previous === record.previous;
    if (same && (had.result === result || had.result === "loader_failed")) return;
  } catch { /* no marker yet */ }
  const at = new Date().toISOString();
  try {
    writeFileSync(MARKER, `${JSON.stringify({ ...record, at })}\n`, { mode: 0o600 });
    const log = join(ACP, "update.log");
    const st = lstatSync(log, { throwIfNoEntry: false });
    if (st && (!st.isFile() || st.size >= 200 * 1024)) return; // the updater cuts it back
    const line = `${at} from=${cur.version ?? "-"} to=${prev.version ?? "-"} result=${result} detail=${printable(detail)}\n`;
    appendFileSync(log, line, { mode: 0o600 });
  } catch { /* best-effort: the call is still handled below */ }
}

const emit = (output) => { process.stdout.write(JSON.stringify(output)); process.exit(0); };

// Nothing can judge this call. The posture is the hook's own when ACP cannot
// be reached, except that no offline floor runs and the attended call gets no
// "allow" from here: the harness still asks whatever it would with no hook.
// After a hook's own answer the call ends as it does without the loader: exit 1.
function outage(detail) {
  const why = `the ACP hook ${answered ? "failed after it answered" : "could not be loaded"} (${printable(detail)})`;
  if (raw === null || answered) { process.stderr.write(`[ACP] ${why}\n`); process.exit(1); }
  let input = {};
  try { input = JSON.parse(raw.toString("utf8")) ?? {}; } catch { /* judged as a tool call, from the environment alone */ }
  const event = typeof input.hook_event_name === "string" ? input.hook_event_name : "PreToolUse";
  const fix = "Re-run the ACP installer to restore it.";
  if (event !== "PreToolUse") emit({ systemMessage: `[ACP] ⚠ UNGOVERNED: ${why}. ${fix}` });
  const headless = HEADLESS_ENTRYPOINTS.includes(process.env.CLAUDE_CODE_ENTRYPOINT || "") || /^(1|true|yes)$/i.test(process.env.CI ?? "");
  const tier = input.permission_mode === "bypassPermissions" || headless ? "background"
    : typeof input.agent_id === "string" && input.agent_id ? "subagent" : "interactive";
  // Environment first, then the file, as in the hook; only "closed" changes anything.
  let mode = (process.env.ACP_FAIL_MODE || "").trim().toLowerCase();
  if (mode !== "open" && mode !== "closed") {
    try { mode = readFileSync(join(ACP, "failmode"), "utf8").trim().toLowerCase(); } catch { mode = ""; }
  }
  const blocked = tier !== "interactive" || mode === "closed";
  try {
    const lapse = { at: new Date().toISOString(), tool: input.tool_name, tier, detail: why, ...(blocked ? { posture: "closed" } : {}) };
    appendFileSync(join(ACP, "lapse.log"), `${JSON.stringify(lapse)}\n`, { mode: 0o600 });
  } catch { /* the lapse log is best-effort */ }
  if (!blocked) emit({ systemMessage: `[ACP] ⚠ UNGOVERNED: ${why} — call proceeded WITHOUT policy check. Lapse logged to ~/.acp/lapse.log. ${fix}` });
  const said = tier === "interactive"
    ? `[ACP] Not checked: ${why} — call blocked because this machine's operator set ACP to fail closed.`
    : `[ACP] Not checked: ${why} — ${tier} tier stays blocked when policy can't be consulted (fail-closed for unattended agents; interactive sessions fail open).`;
  const reason = `${said}\n\nThis is an availability failure, NOT a policy judgment about this call. Do other work that doesn't need this tool, or stop and report it. Do not change files under ~/.acp or environment settings to get past this.`;
  emit({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: reason }, systemMessage: `${said} ${fix}` });
}

const cur = inspect(CURRENT);
cur.why ??= await load(CURRENT);
if (cur.why !== null) {
  // With arguments, or after the hook's own answer: no second run, no marker.
  if (raw === null || answered) outage(`current: ${cur.why}`);
  // What the updater recorded: the version it installed, for a hook file that
  // no longer says, and the kept version when the release list revokes it.
  let state = {};
  try { state = JSON.parse(readFileSync(join(ACP, "update-state.json"), "utf8")) ?? {}; } catch { /* no updater run yet */ }
  cur.version ??= asVersion(state.installed);
  const prev = inspect(PREVIOUS);
  if (prev.why === null && prev.version === state.keptRevoked) prev.why = "revoked";
  if (prev.why === null) {
    note("loader_fallback", cur, prev, cur.why);
    prev.why = await load(PREVIOUS);
  }
  if (prev.why !== null) {
    if (!answered) note("loader_failed", cur, prev, `current: ${cur.why}; previous: ${prev.why}`);
    outage(`current: ${cur.why}; previous: ${prev.why}`);
  }
}
