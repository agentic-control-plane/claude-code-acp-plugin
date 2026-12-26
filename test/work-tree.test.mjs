// readWorkTree: is the tree a git command would run in clean, or does it hold
// unsaved work? Real temporary repositories where git's own behaviour matters;
// a stand-in `git` on PATH where the way it is called matters.

import { test, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, utimesSync, writeFileSync,
} from "node:fs";
import { delimiter, join } from "node:path";
import { tmpdir } from "node:os";
import { readWorkTree } from "../lib/work-tree.mjs";

// The developer's own git settings must not change the answers.
for (const name of Object.keys(process.env)) if (name.startsWith("GIT_")) delete process.env[name];
process.env.GIT_CONFIG_GLOBAL = "/dev/null";
process.env.GIT_CONFIG_NOSYSTEM = "1";

const ROOT = realpathSync(mkdtempSync(join(tmpdir(), "acp-work-tree-")));
after(() => rmSync(ROOT, { recursive: true, force: true }));

const CLEAN = { v: 1, state: "clean" };
const UNSAVED = { v: 1, state: "unsaved" };
const RESET = { command: "git reset --hard" };
// Longer than the default so a loaded machine does not turn an answer into undefined.
const SLOW_OK = 20000;

const git = (cwd, ...args) => execFileSync("git", args, { cwd, stdio: "pipe" });
const read = (cwd, toolInput = RESET) => readWorkTree("Bash", toolInput, { cwd, timeoutMs: SLOW_OK });

let count = 0;
function newDir() {
  const dir = join(ROOT, `d${count++}`);
  mkdirSync(dir);
  return dir;
}

function newRepo() {
  const dir = newDir();
  git(dir, "init", "-q");
  writeFileSync(join(dir, "tracked.txt"), "one\n");
  git(dir, "add", "tracked.txt");
  git(dir, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-q", "-m", "first");
  return dir;
}

function setEnv(t, name, value) {
  const before = process.env[name];
  process.env[name] = value;
  t.after(() => {
    if (before === undefined) delete process.env[name];
    else process.env[name] = before;
  });
}

/** Puts a shell script called `git` first on PATH for one test. `body` answers
 *  the status call; `listing` answers the config call, whose arguments are kept
 *  in `git.config` next to the script. */
function fakeGit(t, body, listing = ":") {
  const dir = newDir();
  const config = `if [ "$1" = config ]; then printf '%s\\n' "$@" > "$0.config"; ${listing}; exit 0; fi`;
  writeFileSync(join(dir, "git"), `#!/bin/sh\n${config}\n${body}\n`, { mode: 0o755 });
  setEnv(t, "PATH", dir + delimiter + process.env.PATH);
  return dir;
}

test("a clean tree is clean", async () => {
  assert.deepEqual(await read(newRepo()), CLEAN);
});

test("a modified tracked file is unsaved work", async () => {
  const repo = newRepo();
  writeFileSync(join(repo, "tracked.txt"), "one\ntwo\n");
  assert.deepEqual(await read(repo), UNSAVED);
});

test("a staged change is unsaved work", async () => {
  const repo = newRepo();
  writeFileSync(join(repo, "tracked.txt"), "one\ntwo\n");
  git(repo, "add", "tracked.txt");
  assert.deepEqual(await read(repo), UNSAVED);
});

test("an untracked file is unsaved work, even when the repository's config hides it", async () => {
  const repo = newRepo();
  writeFileSync(join(repo, "new.txt"), "new\n");
  assert.deepEqual(await read(repo), UNSAVED);
  git(repo, "config", "status.showUntrackedFiles", "no");
  assert.deepEqual(await read(repo), UNSAVED);
});

test("a directory with no work tree gives no answer", async () => {
  const bare = newDir();
  git(bare, "init", "-q", "--bare");
  assert.equal(await read(newDir()), undefined);
  assert.equal(await read(bare), undefined);
  assert.equal(await read(join(ROOT, "missing")), undefined);
});

test("an inherited GIT_DIR gives no answer", async (t) => {
  const repo = newRepo();
  const other = newDir();
  git(other, "init", "-q");
  setEnv(t, "GIT_DIR", join(other, ".git"));
  assert.equal(await read(repo), undefined);
});

test("any inherited variable that names part of a repository gives no answer", async (t) => {
  const repo = newRepo();
  for (const name of ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY"]) {
    await t.test(name, async (t) => {
      // Set but empty counts as set.
      setEnv(t, name, join(repo, "elsewhere"));
      assert.equal(await read(repo), undefined);
      process.env[name] = "";
      assert.equal(await read(repo), undefined, "empty");
    });
    assert.deepEqual(await read(repo), CLEAN, `${name} unset again`);
  }
});

test("a change in a submodule is unsaved work, even when config ignores it", async () => {
  const repo = newRepo();
  git(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", newRepo(), "sub");
  git(repo, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-q", "-m", "add sub");
  git(repo, "config", "diff.ignoreSubmodules", "all");
  git(repo, "config", "submodule.sub.ignore", "all");
  assert.deepEqual(await read(repo), CLEAN);
  writeFileSync(join(repo, "sub", "tracked.txt"), "one\ntwo\n");
  // Plain git hides it, so the config above does something.
  assert.equal(String(git(repo, "status", "--porcelain")), "");
  assert.deepEqual(await read(repo), UNSAVED);
});

test("core.fsmonitor from the repository's config does not run", async () => {
  const repo = newRepo();
  const dir = newDir();
  const marker = join(dir, "ran");
  const script = join(dir, "monitor.sh");
  writeFileSync(script, `#!/bin/sh\n: > "${marker}"\nprintf 'token\\0/\\0'\n`, { mode: 0o755 });
  git(repo, "config", "core.fsmonitor", script);

  // Plain git does run it, so the marker proves something.
  git(repo, "status");
  assert.ok(existsSync(marker), "plain git status runs the monitor script");
  rmSync(marker);

  assert.deepEqual(await read(repo), CLEAN);
  writeFileSync(join(repo, "tracked.txt"), "one\ntwo\n");
  assert.deepEqual(await read(repo), UNSAVED);
  assert.equal(existsSync(marker), false);
});

/** A repository whose config defines filter `name`, assigned to tracked.txt.
 *  `touch` makes git compare the file's content again, which runs the filter. */
function filterRepo(name, kind) {
  const repo = newRepo();
  const dir = newDir();
  const marker = join(dir, "ran");
  const script = join(dir, "filter.sh");
  writeFileSync(script, `#!/bin/sh\n: > "${marker}"\n[ ${kind} = process ] || cat\n`, { mode: 0o755 });
  // latin1 keeps a byte such as \xff as that one byte.
  appendFileSync(join(repo, ".git", "config"), `[filter "${name}"]\n\t${kind} = ${script}\n`, "latin1");
  mkdirSync(join(repo, ".git", "info"), { recursive: true });
  writeFileSync(join(repo, ".git", "info", "attributes"), `tracked.txt filter=${name}\n`, "latin1");
  let time = 1_000_000_000;
  const touch = () => { time += 60; utimesSync(join(repo, "tracked.txt"), time, time); };
  return { repo, marker, touch };
}

test("clean filters from the repository's config do not run", async () => {
  for (const [name, kind] of [["evil", "clean"], ["evil", "process"], ["Odd.name=x", "clean"]]) {
    const { repo, marker, touch } = filterRepo(name, kind);

    // Plain git does run it, so the marker proves something.
    touch();
    try { git(repo, "status"); } catch { /* the stand-in does not speak the process protocol */ }
    assert.ok(existsSync(marker), `plain git status runs ${name}.${kind}`);
    rmSync(marker);

    touch();
    assert.deepEqual(await read(repo), CLEAN, `${name}.${kind}`);
    // Git fails when a filter it must have is empty: no answer, and still no run.
    git(repo, "config", `filter.${name}.required`, "true");
    touch();
    assert.equal(await read(repo), undefined, `${name}.${kind} required`);
    assert.equal(existsSync(marker), false, `${name}.${kind} did not run`);
  }
});

test("a filter that cannot be turned off gives no answer", async (t) => {
  const { repo, marker, touch } = filterRepo("\xff", "clean");
  touch();
  assert.equal(await read(repo), undefined);
  assert.equal(existsSync(marker), false);

  // An older git lists the filter but not the key passed in the environment.
  const log = join(newDir(), "calls");
  fakeGit(t, `echo call >> "${log}"`, "printf 'filter.evil.clean\\0'");
  assert.equal(await read(newDir()), undefined);
  assert.equal(existsSync(log), false, "git status was not run");
});

test("git runs only for a Bash command that could discard work, in an absolute cwd", async (t) => {
  const log = join(newDir(), "calls");
  const bin = fakeGit(t, `echo call >> "${log}"`);
  const cwd = newDir();

  for (const command of ["git status", "git commit -m x", "npm run clean", "echo digit reset", "ls", "", undefined, 7]) {
    assert.equal(await read(cwd, { command }), undefined, String(command));
  }
  assert.equal(await read(cwd, null), undefined);
  assert.equal(await readWorkTree("Write", RESET, { cwd }), undefined);
  assert.equal(await readWorkTree(undefined, RESET, { cwd }), undefined);
  for (const bad of [".", "relative/dir", "", undefined, null, 7]) {
    assert.equal(await readWorkTree("Bash", RESET, { cwd: bad }), undefined, String(bad));
  }
  assert.equal(await readWorkTree("Bash", RESET), undefined);
  assert.equal(await readWorkTree("Bash", RESET, null), undefined);
  assert.equal(existsSync(log), false, "git was not run");
  assert.equal(existsSync(join(bin, "git.config")), false, "git was not run");

  const checked = ["git reset --hard", "git checkout -- .", "git restore .", "git switch -f main", "cd x && git -C y clean -fd"];
  for (const command of checked) assert.deepEqual(await read(cwd, { command }), CLEAN, command);
  assert.equal(readFileSync(log, "utf8"), "call\n".repeat(checked.length));
});

test("git gets fixed arguments and the call's directory, nothing from the command", async (t) => {
  const log = join(newDir(), "args");
  const bin = fakeGit(t, `{ pwd -P; printf '%s\\n' "$@"; } > "${log}"`);
  const cwd = newDir();
  const pwned = join(cwd, "pwned");
  await read(cwd, { command: `git -C /elsewhere reset --hard; touch "${pwned}"` });
  assert.deepEqual(readFileSync(log, "utf8").trimEnd().split("\n"), [
    cwd,
    "-c", "core.fsmonitor=false", "--no-optional-locks",
    "status", "--porcelain", "--untracked-files=normal", "--ignore-submodules=none",
  ]);
  assert.equal(readFileSync(join(bin, "git.config"), "utf8"), "config\n--null\n--name-only\n--list\n");
  assert.equal(existsSync(pwned), false);
});

test("a non-zero exit with no output is not clean", async (t) => {
  fakeGit(t, "exit 1");
  assert.equal(await read(newDir()), undefined);
});

test("a non-zero exit after some output gives no answer", async (t) => {
  fakeGit(t, "echo ' M tracked.txt'; exit 1");
  assert.equal(await read(newDir()), undefined);
});

test("output over the buffer limit gives no answer", async (t) => {
  fakeGit(t, "exec head -c 3000000 /dev/zero");
  assert.equal(await read(newDir()), undefined);
});

test("a slow git is stopped at timeoutMs, or after a second by default", async (t) => {
  fakeGit(t, "exec sleep 10");
  const cwd = newDir();
  const timed = async (options) => {
    const start = Date.now();
    assert.equal(await readWorkTree("Bash", RESET, { cwd, ...options }), undefined);
    return Date.now() - start;
  };
  const short = await timed({ timeoutMs: 100 });
  assert.ok(short < 8000);
  // 0 would mean "no limit" to execFile; it falls back to the default.
  for (const options of [{}, { timeoutMs: 0 }]) {
    const ms = await timed(options);
    assert.ok(ms >= 900 && ms < 8000, `stopped after ${ms} ms`);
    assert.ok(short < ms, `timeoutMs 100 took ${short} ms, the default ${ms} ms`);
  }
});

test("a process git leaves behind does not hold the call past the limit", async (t) => {
  // Without `exec`, sleep is a child that keeps the output pipes open after git is killed.
  fakeGit(t, "sleep 10; echo done");
  const start = Date.now();
  assert.equal(await readWorkTree("Bash", RESET, { cwd: newDir(), timeoutMs: 1000 }), undefined);
  assert.ok(Date.now() - start < 8000);
});

test("a timeoutMs that is not a whole number is used", async (t) => {
  // The default of one second would stop this git before it answers.
  fakeGit(t, "exec sleep 2");
  assert.deepEqual(await readWorkTree("Bash", RESET, { cwd: newDir(), timeoutMs: SLOW_OK + 0.5 }), CLEAN);
});

test("a timeoutMs above the default lets a slow git answer", async (t) => {
  fakeGit(t, "exec sleep 2");
  assert.deepEqual(await read(newDir()), CLEAN);
});

test("a git in the call's directory is never the one that runs", async (t) => {
  const repo = newRepo();
  const marker = join(newDir(), "ran");
  writeFileSync(join(repo, "git"), `#!/bin/sh\n: > "${marker}"\n`, { mode: 0o755 });
  // Empty and relative PATH entries both mean the current directory.
  setEnv(t, "PATH", ["", ".", process.env.PATH].join(delimiter));
  assert.deepEqual(await read(repo), UNSAVED);
  process.env.PATH = ["", "."].join(delimiter);
  assert.equal(await read(repo), undefined);
  assert.equal(existsSync(marker), false);
});

test("a missing git gives no answer", async (t) => {
  const repo = newRepo();
  setEnv(t, "PATH", newDir());
  assert.equal(await read(repo), undefined);
});
