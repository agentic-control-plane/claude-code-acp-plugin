// Canonical copy of the stale-hook notice logic. bin/govern.mjs carries the
// same logic inline (it is deliberately self-contained, like
// vendor-patterns and receipt); this module exists so tests can pin the
// contract.
//
// Why: a production tenant ran hook 0.4.0 while main was 0.16.0, and two
// hardline/tamper denies RAN ANYWAY on that stale hook
// (hook.enforcement_diverged). The gateway sends X-ACP-Latest-Version and
// X-ACP-Min-Good-Version on every hook response (and latestVersion /
// minGoodVersion in the attest body); the hook compares them with its own
// version and says so — once per 24h (below the minimum supported version:
// every fresh SessionStart), advisory only. The notice never downloads,
// never executes, never blocks, and touches nothing but a marker under
// ~/.acp.
//
// The update-trigger block at the end is separate: it names the one file
// the hook starts as the background updater.

import { dirname } from "path";

const DAY_MS = 24 * 60 * 60 * 1000;

/** "1.2.3" / "v1.2.3" / "1.2.3-rc1" → [1,2,3]; anything else → null. */
export function parseSemver(v) {
  if (typeof v !== "string") return null;
  const m = v.trim().match(/^v?(\d+)\.(\d+)\.(\d+)/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

/** -1 / 0 / 1. Missing or garbage on either side → 0 (never stale on a
 *  value we can't read). */
export function compareSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return 0;
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  }
  return 0;
}

/** {latest, minGood} from the response headers, nulls when absent or
 *  unreadable. Works on any object with a case-insensitive headers.get. */
export function readVersionHeaders(res) {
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

/** The higher of two version strings; a side that doesn't parse loses.
 *  Both unreadable → null. */
export function newerOf(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa && !pb) return null;
  if (!pa) return b.trim();
  if (!pb) return a.trim();
  return compareSemver(a, b) < 0 ? b.trim() : a.trim();
}

/** The version the LOCAL Claude Code marketplace clone says is current
 *  (acp-install#64). `claude plugin marketplace update` refreshes
 *  ~/.claude/plugins/marketplaces/<name>/.claude-plugin/marketplace.json
 *  but never switches the active plugin, so a machine can sit on 0.27.0
 *  with 0.29.5 already on disk and the gateway's hand-set registry value
 *  behind both. Reading the clone makes the notice right offline and
 *  independent of any constant. Never throws; null when nothing readable. */
export function localMarketplaceVersion({ home, fs, join, pluginName = "agentic-control-plane", marketplace = "acp" }) {
  try {
    const pluginsDir = join(home, ".claude", "plugins");
    let location = join(pluginsDir, "marketplaces", marketplace);
    try {
      const known = JSON.parse(fs.readFileSync(join(pluginsDir, "known_marketplaces.json"), "utf8"));
      const loc = known?.[marketplace]?.installLocation;
      if (typeof loc === "string" && loc.trim()) location = loc.trim();
    } catch {
      /* no registry file: default location */
    }
    const manifest = JSON.parse(fs.readFileSync(join(location, ".claude-plugin", "marketplace.json"), "utf8"));
    const entry = Array.isArray(manifest?.plugins) ? manifest.plugins.find((p) => p?.name === pluginName) : null;
    return parseSemver(entry?.version) ? entry.version.trim() : null;
  } catch {
    return null;
  }
}

/** The command that actually moves THIS install forward. A marketplace
 *  plugin (Claude Code sets CLAUDE_PLUGIN_ROOT and runs the hook from
 *  ~/.claude/plugins/) is only upgraded by `claude plugin update` — the
 *  installer re-runs `plugin install`, which is a no-op on an installed
 *  plugin (acp-install#64). A standalone ~/.acp/govern.mjs is refreshed by
 *  acp-update (the installer). */
export function updateCommandFor({ pluginRoot, hookPath }) {
  const fromPlugin = (typeof pluginRoot === "string" && pluginRoot.trim())
    || (typeof hookPath === "string" && /[\\/]\.claude[\\/]plugins[\\/]/.test(hookPath));
  return fromPlugin
    ? "claude plugin update agentic-control-plane@acp — then restart Claude Code"
    : "acp-update";
}

/** The one line the human sees, or null when the hook is current (or the
 *  server sent nothing usable). Below-minimum wins over merely-outdated. */
export function staleNoticeText({ current, latest, minGood, updateCmd = "acp-update" }) {
  if (minGood && compareSemver(current, minGood) < 0) {
    return `[ACP] governance hook v${current} is below the minimum supported v${minGood} — denies may not be enforced. Run: ${updateCmd}`;
  }
  if (latest && compareSemver(current, latest) < 0) {
    return `[ACP] governance hook v${current} is outdated (v${latest} current). Run: ${updateCmd}`;
  }
  return null;
}

/** "below_min" (denies may not be enforced), "outdated", or null. Same
 *  precedence as staleNoticeText. */
export function staleNoticeLevel({ current, latest, minGood }) {
  if (minGood && compareSemver(current, minGood) < 0) return "below_min";
  if (latest && compareSemver(current, latest) < 0) return "outdated";
  return null;
}

/** Whether to show the stale line now. Below-minimum at SessionStart shows
 *  every session (the marker is still refreshed); everything else is at
 *  most once per ttlMs via shouldNoticeNow. */
export function shouldShowStaleNotice({ level, sessionStart = false, markerPath, now = Date.now(), ttlMs = DAY_MS, fs }) {
  if (!level) return false;
  const due = shouldNoticeNow({ markerPath, now, ttlMs, fs });
  return (sessionStart && level === "below_min") ? true : due;
}

/** True at most once per ttlMs. The marker (epoch ms of the last notice)
 *  is written BEFORE returning true so a crash mid-notice cannot cause a
 *  repeat. Every failure → false: an unwritable ~/.acp must never turn an
 *  advisory line into per-call noise. Sync by design — no awaits before
 *  the verdict. */
export function shouldNoticeNow({ markerPath, now = Date.now(), ttlMs = DAY_MS, fs }) {
  try {
    let last = 0;
    try {
      last = Number(fs.readFileSync(markerPath, "utf8").trim()) || 0;
    } catch {
      /* no marker yet */
    }
    // A time in the future (the clock was set back since) counts as no time at
    // all, or nothing would be due until then. The minute is for another
    // process that wrote its time just after this one took `now`.
    if (last && last - now < 60_000 && now - last < ttlMs) return false;
    fs.mkdirSync(dirname(markerPath), { recursive: true });
    fs.writeFileSync(markerPath, String(now));
    return true;
  } catch {
    return false;
  }
}

// Background updater: when to start it, what to start, and the line about
// what it did. bin/govern.mjs carries the block between the markers with
// `export ` removed; test/update-trigger.test.mjs checks the two are identical.
// update-trigger:begin
const UPDATE_CHECK_MS = 24 * 60 * 60 * 1000;
const UPDATE_CHECK_NEWER_MS = 60 * 60 * 1000;

/** How long to wait between two updater runs: 24 hours, or 1 hour when
 *  `latest` (from the response headers) is newer than the running hook. */
export function updateCheckWaitMs(current, latest) {
  return compareSemver(current, latest) < 0 ? UPDATE_CHECK_NEWER_MS : UPDATE_CHECK_MS;
}

/** The updater under `acpDir` (`file`), and the arguments and directory for
 *  running it with the node that runs this hook. Never `bin/acp-update`: on
 *  existing installs that name is a script that downloads and runs the
 *  installer without checking a signature, and ignores its arguments. Only
 *  an install of the signed updater puts a file at this path.
 *  `cwd` is never the project, where a planted file could be picked up. */
export function updaterStart(acpDir, join) {
  const file = join(acpDir, "acp-updater.mjs");
  return { file, args: [file, "--auto-run"], cwd: acpDir };
}

/** The newest line of update.log that a person should hear about, or null.
 *  `id` (time, versions, result) tells one event from the next. `restored` is
 *  left out: the person ran `--rollback` and has read its answer. */
export function newestUpdateEvent(logText) {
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
export function updateEventText({ from, to, result }) {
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
