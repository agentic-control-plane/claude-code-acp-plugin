// Says whether the git tree in a shell command's directory holds unsaved work.
// Only the one-word state leaves this module: file names and other git output
// are never returned or logged.
//
// "clean" is advisory, never a reason to allow a command. It covers uncommitted
// and untracked files in cwd's tree at the time of the check. A command can
// still drop commits, delete ignored files, or act on another tree (`cd`,
// `git -C`, GIT_DIR).

import { execFile } from "child_process";
import { accessSync, constants, statSync } from "fs";
import { delimiter, isAbsolute, join } from "path";

const DEFAULT_TIMEOUT_MS = 1000;
const MAX_OUTPUT_BYTES = 1024 * 1024;

// Fixed arguments: nothing from the command being checked reaches git.
// fsmonitor is off because a repository's own config can point it at a script,
// and optional locks are off so the check never gets in another git's way.
const STATUS_ARGS = [
  "-c", "core.fsmonitor=false",
  "--no-optional-locks",
  "status", "--porcelain", "--untracked-files=normal", "--ignore-submodules=none",
];

// `git status` also runs the clean filters a repository's config defines. Git
// has no one switch for them, so their names are listed first (which runs
// nothing) and each one is set to empty for the status call. A populated
// submodule has its own config, which this does not list: a filter defined only
// there can still run.
const LIST_ARGS = ["config", "--null", "--name-only", "--list"];
const FILTER_KEY = /^filter\..*\.(?:clean|process)$/s;
const PROBE_KEY = "acp.probe";

// With any of these inherited, the shell's git may act on something other than
// cwd's own repository, so there is no answer.
const REPO_ENV = ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY"];

/** A copy of env in which git sees each config key as set to empty. Unlike
 *  `-c`, this form takes a key with "=" in it. */
function withEmptyConfig(env, keys) {
  const out = { ...env };
  let n = Number(env.GIT_CONFIG_COUNT ?? 0);
  for (const key of keys) {
    out[`GIT_CONFIG_KEY_${n}`] = key;
    out[`GIT_CONFIG_VALUE_${n}`] = "";
    n++;
  }
  out.GIT_CONFIG_COUNT = String(n);
  return out;
}

/** Resolves to git's stdout; rejects on any failure or once deadline passes. */
function runGit(git, args, { cwd, env, deadline }) {
  return new Promise((resolve, reject) => {
    execFile(git, args, {
      cwd,
      env,
      // Whole milliseconds, and never 0, which execFile reads as "no timeout".
      // On timeout execFile also closes its end of the output pipes, so a
      // process git left behind cannot hold the call open.
      timeout: Math.max(1, Math.ceil(deadline - performance.now())),
      killSignal: "SIGKILL",
      maxBuffer: MAX_OUTPUT_BYTES,
      windowsHide: true,
    }, (err, stdout) => (err ? reject(err) : resolve(stdout)));
  });
}

/** A loose match on purpose: a false hit costs one check. */
function mayDiscardWork(command) {
  return /\bgit\b/i.test(command) && /\b(?:reset|checkout|restore|switch|clean)\b/i.test(command);
}

/** The first git in an absolute PATH entry, or undefined. A bare "git" could
 *  be found in cwd, which the repository controls: Windows looks there first,
 *  and a relative PATH entry points there on any system. */
function findGit() {
  const name = process.platform === "win32" ? "git.exe" : "git";
  for (const dir of (process.env.PATH ?? "").split(delimiter)) {
    if (!isAbsolute(dir)) continue;
    const file = join(dir, name);
    try {
      accessSync(file, constants.X_OK);
      if (statSync(file).isFile()) return file;
    } catch { /* not in this entry */ }
  }
  return undefined;
}

/** Resolves to { v: 1, state: "clean" | "unsaved" }, or undefined when the
 *  call needs no check, an inherited variable in REPO_ENV is set, or git gave
 *  no answer. Never rejects. Undefined means "not known", never "clean".
 *  Ignored files do not count as unsaved work. */
export async function readWorkTree(toolName, toolInput, options) {
  try {
    const { cwd, timeoutMs } = options ?? {};
    const command = toolInput?.command;
    if (toolName !== "Bash" || typeof command !== "string" || !mayDiscardWork(command)) return undefined;
    if (typeof cwd !== "string" || !isAbsolute(cwd)) return undefined;
    if (REPO_ENV.some((name) => process.env[name] !== undefined)) return undefined;
    const git = findGit();
    if (!git) return undefined;

    const env = { ...process.env };

    // One limit for both git calls together.
    const limit = Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : DEFAULT_TIMEOUT_MS;
    const deadline = performance.now() + limit;

    const listed = await runGit(git, LIST_ARGS, { cwd, env: withEmptyConfig(env, [PROBE_KEY]), deadline });
    const keys = listed.split("\0");
    const filters = keys.filter((key) => FILTER_KEY.test(key));
    // Filters that cannot be turned off mean no answer: git before 2.31 ignores
    // config from the environment, and a name that is not UTF-8 does not
    // survive decoding.
    if (filters.length && !keys.includes(PROBE_KEY)) return undefined;
    if (filters.some((key) => key.includes("\uFFFD"))) return undefined;

    const status = await runGit(git, STATUS_ARGS, { cwd, env: withEmptyConfig(env, filters), deadline });
    return { v: 1, state: status.length === 0 ? "clean" : "unsaved" };
  } catch {
    return undefined;
  }
}
