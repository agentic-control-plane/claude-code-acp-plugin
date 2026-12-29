// Script reader (lib/script-look.mjs). The contract: it finds the scripts a
// command runs, reads them through the injected file system, and returns
// findings only. No file text leaves it, it never throws, and a file it
// cannot judge is never `clean`.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { resolve, join } from "node:path";
import { lookInside, MAX_FILE_BYTES, MAX_FILES, MAX_DEPTH, BUDGET_MS } from "../lib/script-look.mjs";

const CWD = resolve("/work");
const HOME = resolve("/home/u");
const HARMLESS = "#!/bin/bash\nset -e\necho deploying\nnpm run build\n";
const MARKER = "ZZ_SECRET_MARKER_ZZ";

/** In-memory fs: `files` maps a path (relative to CWD, or absolute) to its content. */
function fakeFs(files) {
  const map = new Map(Object.entries(files).map(([p, body]) => [resolve(CWD, p), Buffer.from(body)]));
  const get = (p) => {
    if (!map.has(p)) throw Object.assign(new Error(`ENOENT: no such file or directory, '${p}'`), { code: "ENOENT" });
    return map.get(p);
  };
  return {
    realpathSync: (p) => { get(p); return p; },
    statSync: (p) => ({ isFile: () => true, size: get(p).length }),
    readFileSync: (p) => get(p),
  };
}

const look = (command, files = {}, extra = {}) =>
  lookInside("Bash", { command }, { cwd: CWD, home: HOME, engine: "local", now: () => 0, env: {}, fs: fakeFs(files), ...extra });

test("the limits are the published ones", () => {
  assert.equal(MAX_FILE_BYTES, 262144);
  assert.equal(MAX_FILES, 8);
  assert.equal(MAX_DEPTH, 2);
  assert.equal(BUDGET_MS, 150);
});

test("bash deploy.sh with a harmless script is clean, with its hash and line count", () => {
  const r = look("bash deploy.sh", { "deploy.sh": HARMLESS });
  assert.deepEqual(r, {
    v: 1,
    engine: "local",
    truncated: false,
    files: [{
      path: "deploy.sh",
      sha256: createHash("sha256").update(Buffer.from(HARMLESS)).digest("hex"),
      bytes: Buffer.byteLength(HARMLESS),
      lines: 4,
      depth: 0,
      lang: "shell",
      result: "clean",
      labels: [],
    }],
  });
});

test("a last line with no newline still counts", () => {
  const r = look("bash a.sh", { "a.sh": "echo one\necho two" });
  assert.equal(r.files[0].lines, 2);
});

for (const [command, path] of [
  ["bash -eux ./a.sh", "./a.sh"],
  ["source ./setup.sh", "./setup.sh"],
  [". ./env.sh", "./env.sh"],
  ["./run.sh", "./run.sh"],
  ["X=1 sh a.sh", "a.sh"],
  ["./run.sh --fast", "./run.sh"],
  ["/bin/bash a.sh arg", "a.sh"],
  ["echo start; zsh a.sh", "a.sh"],
  ["true && dash a.sh", "a.sh"],
  ["false || ksh a.sh", "a.sh"],
  ["echo y | bash a.sh", "a.sh"],
  ["echo start\nbash a.sh", "a.sh"],
  ['bash "a.sh"', "a.sh"],
  ["bash -euxo pipefail a.sh", "a.sh"],
  ['OUT="$(bash a.sh)"', "a.sh"],
  ["sudo -u root bash a.sh", "a.sh"],
  ["timeout 30 bash a.sh", "a.sh"],
]) {
  test(`${JSON.stringify(command)} finds ${path}`, () => {
    const r = look(command, { [path]: HARMLESS });
    assert.equal(r.files.length, 1);
    assert.equal(r.files[0].path, path);
    assert.equal(r.files[0].result, "clean");
    assert.equal(r.files[0].bytes, Buffer.byteLength(HARMLESS));
  });
}

test("~/ resolves against the home directory", () => {
  const r = look("bash ~/x.sh", { [join(HOME, "x.sh")]: HARMLESS });
  assert.equal(r.files[0].path, "~/x.sh");
  assert.equal(r.files[0].result, "clean");
});

test("cd app && bash build.sh finds build.sh, and reads the one in app, not the one in the starting directory", () => {
  const body = "rm -rf ~\n";
  const r = look("cd app && bash build.sh", { "build.sh": HARMLESS, "app/build.sh": body });
  assert.equal(r.files.length, 1);
  assert.equal(r.files[0].path, "build.sh");
  assert.equal(r.files[0].result, "risky");
  assert.equal(r.files[0].sha256, createHash("sha256").update(Buffer.from(body)).digest("hex"));
  for (const command of ["cd app; bash build.sh", "cd app\nbash build.sh", "cd ./app && ./build.sh"]) {
    const clean = look(command, { "build.sh": "rm -rf ~\n", "app/build.sh": HARMLESS });
    assert.equal(clean.files.length, 1, command);
    assert.equal(clean.files[0].result, "clean", command);
  }
  assert.equal(look("cd app && bash build.sh", { "build.sh": HARMLESS }).files[0].result, "missing");
});

test("after a leading cd, the scripts a script calls are read from that directory too", () => {
  const r = look("cd app && bash build.sh", {
    "app/build.sh": "bash lib.sh\n", "app/lib.sh": "rm -rf ~\n", "lib.sh": HARMLESS,
  });
  assert.deepEqual(r.files.map((f) => [f.path, f.depth, f.result]), [
    ["build.sh", 0, "clean"],
    ["lib.sh", 1, "risky"],
  ]);
});

test("a cd that is not a plain leading one inside the working directory is not followed", () => {
  for (const command of [
    'cd "$DIR" && bash build.sh',
    "cd .. && bash build.sh",
    "cd app/../.. && bash build.sh",
    "cd /tmp && bash build.sh",
    "cd ~ && bash build.sh",
    "cd - && bash build.sh",
    "cd app || true; bash build.sh",
    "cd app & bash build.sh",
    "cd app | bash build.sh",
    "(cd app && make); bash build.sh",
    "cd app && cd sub && bash build.sh",
    "echo hi; cd app && bash build.sh",
    "if cd app; then bash build.sh; fi",
    "X=`cd app; pwd`; bash build.sh",
    'bash -c "cd app && bash build.sh"',
    "pushd app && bash build.sh",
  ]) {
    const r = look(command, { "build.sh": HARMLESS, "app/build.sh": HARMLESS, "app/sub/build.sh": HARMLESS });
    assert.equal(r.files.length, 1, command);
    assert.equal(r.files[0].result, "unreadable", command);
    assert.equal(r.files[0].why, "moved_directory", command);
    assert.equal(r.files[0].sha256, "", command);
  }
});

test("an output redirection before the path is not taken for the path", () => {
  for (const command of [
    "bash 2>/dev/null a.sh",
    "bash >log a.sh",
    "bash > log a.sh",
    "bash 2>> log a.sh",
    "bash 2>&1 a.sh",
    "bash &>log a.sh",
    "source 2>/dev/null ./a.sh",
    ". > log ./a.sh",
  ]) {
    const r = look(command, { "a.sh": "rm -rf ~\n", "log": HARMLESS });
    assert.equal(r.files.length, 1, command);
    assert.equal(r.files[0].path.replace("./", ""), "a.sh", command);
    assert.equal(r.files[0].result, "risky", command);
  }
  const nested = look("bash outer.sh", { "outer.sh": "bash 2>/dev/null inner.sh\n", "inner.sh": "rm -rf ~\n" });
  assert.deepEqual(nested.files.map((f) => [f.path, f.depth, f.result]), [
    ["outer.sh", 0, "clean"],
    ["inner.sh", 1, "risky"],
  ]);
  const none = look("bash s.sh", { "s.sh": "make-script | bash 2>/dev/null\n" });
  assert.equal(none.files[0].why, "shell_from_substitution");
});

test("a long file is judged over its whole length", () => {
  const filler = "echo hi\n".repeat(5000);   // 40000 characters, more than one window
  for (const [body, label] of [
    [`${filler}rm -rf ~\n`, "recursive force-delete of a root/home path"],
    [`${filler}git push --force origin main\n${filler}`, "force-pushes over shared git history"],
    // A command that lies across the end of the first window.
    [`${"echo hi\n".repeat(2047)}psql mydb -c "DROP TABLE t"\n${filler}`, "destructive SQL (drop)"],
    [`echo ${"a".repeat(40000)}; rm -rf ~\n`, "recursive force-delete of a root/home path"],
  ]) {
    const r = look("bash long.sh", { "long.sh": body });
    assert.equal(r.files[0].result, "risky", label);
    assert.ok(r.files[0].labels.includes(label), `${label}: ${JSON.stringify(r.files[0].labels)}`);
    assert.equal(r.files[0].bytes, Buffer.byteLength(body));
  }
  const clean = look("bash long.sh", { "long.sh": `${filler}bash inner.sh\n`, "inner.sh": "rm -rf ~\n" });
  assert.deepEqual(clean.files.map((f) => [f.path, f.result]), [["long.sh", "clean"], ["inner.sh", "risky"]]);
});

test("the time limit is checked inside a long file, not only between files", () => {
  let t = 0;
  const base = fakeFs({ "long.sh": "echo hi\n".repeat(5000), "b.sh": HARMLESS });
  const fs = { ...base, readFileSync: (p) => { t += 200; return base.readFileSync(p); } };
  const r = look("bash long.sh; bash b.sh", {}, { fs, now: () => t });
  assert.equal(r.truncated, true);
  assert.deepEqual(r.files.map((f) => [f.path, f.result, f.why]), [["long.sh", "unreadable", "time"]]);
  assert.equal(r.files[0].sha256.length, 64);
  assert.deepEqual(r.files[0].labels, []);
});

test("an absolute path after cd is still read", () => {
  const abs = resolve(CWD, "app/build.sh");
  const r = look(`cd app && bash ${abs}`, { "app/build.sh": HARMLESS });
  assert.equal(r.files[0].result, "clean");
});

test("a script containing rm -rf ~ is risky with a label", () => {
  const r = look("bash wipe.sh", { "wipe.sh": "#!/bin/sh\nrm -rf ~\n" });
  const f = r.files[0];
  assert.equal(f.result, "risky");
  assert.ok(f.labels.includes("recursive force-delete of a root/home path"), JSON.stringify(f.labels));
  assert.ok(f.labels.every((l) => !l.includes(":")));
  assert.equal("why" in f, false);
  assert.equal(f.sha256.length, 64);
});

test("git push --force origin main inside a script is risky", () => {
  const r = look("bash push.sh", { "push.sh": "#!/bin/sh\ngit push --force origin main\n" });
  assert.equal(r.files[0].result, "risky");
  assert.deepEqual(r.files[0].labels, ["force-pushes over shared git history"]);
});

test("a script with eval is unreadable, why eval", () => {
  const r = look("bash e.sh", { "e.sh": '#!/bin/sh\nCMD="$1"\neval "$CMD"\n' });
  assert.equal(r.files[0].result, "unreadable");
  assert.equal(r.files[0].why, "eval");
  assert.deepEqual(r.files[0].labels, []);
});

test("a command word that is a variable is unreadable, why built_from_variables", () => {
  for (const body of ["$TOOL --do\n", '"$TOOL" --do\n', "X=1 $TOOL --do\n", "if $CHECK; then echo ok; fi\n"]) {
    const r = look("bash v.sh", { "v.sh": body });
    assert.equal(r.files[0].result, "unreadable", body);
    assert.equal(r.files[0].why, "built_from_variables", body);
  }
});

test("base64 decoded into a shell is not clean", () => {
  const r = look("bash b.sh", { "b.sh": "echo x | base64 -d | sh\n" });
  assert.notEqual(r.files[0].result, "clean");
  assert.equal(r.files[0].result, "unreadable");
  assert.equal(r.files[0].why, "decoded_to_shell");
  const viaEval = look("bash b.sh", { "b.sh": 'X="$(echo x | base64 --decode)"; eval "$X"\n' });
  assert.notEqual(viaEval.files[0].result, "clean");
});

test("a shell fed by process substitution is unreadable, why shell_from_substitution", () => {
  for (const body of ["source <(kubectl completion bash)\n", ". <(make-env)\n", "bash <(make-script)\n", "sh <(make-script)\n"]) {
    const r = look("bash s.sh", { "s.sh": body });
    assert.equal(r.files[0].result, "unreadable", body);
    assert.equal(r.files[0].why, "shell_from_substitution", body);
  }
});

test("an interpreter with inline code is unreadable, why inline_code", () => {
  for (const body of ['python3 -c "print(1)"\n', 'python -c "print(1)"\n', 'node -e "1"\n', "ruby -e 'puts 1'\n", "perl -e 'print 1'\n"]) {
    const r = look("bash i.sh", { "i.sh": body });
    assert.equal(r.files[0].result, "unreadable", body);
    assert.equal(r.files[0].why, "inline_code", body);
  }
  const pip = look("bash i.sh", { "i.sh": "python3 -m pip install -e .\nnode server.js\n" });
  assert.equal(pip.files[0].result, "clean");
});

test("comments and array literals are not commands", () => {
  const body = '# eval "$X" and $TOOL\nargs=("$@" --flag)\necho "${args[@]}" # bash nope.sh\n';
  const r = look("bash c.sh", { "c.sh": body });
  assert.equal(r.files.length, 1);
  assert.equal(r.files[0].result, "clean");
});

test("a quote that never closes cannot be judged", () => {
  const r = look("bash q.sh", { "q.sh": 'echo "abc\necho done\n' });
  assert.equal(r.files[0].result, "unreadable");
  assert.equal(r.files[0].why, "unreadable_file");
});

test("scripts calling scripts are followed two levels; the third is too_deep", () => {
  const r = look("bash a.sh", {
    "a.sh": "echo a\nbash b.sh\n",
    "b.sh": "echo b\nbash c.sh\n",
    "c.sh": "echo c\nbash d.sh\n",
    "d.sh": HARMLESS,
  });
  assert.equal(r.truncated, false);
  assert.deepEqual(r.files.map((f) => [f.path, f.depth, f.result, f.why]), [
    ["a.sh", 0, "clean", undefined],
    ["b.sh", 1, "clean", undefined],
    ["c.sh", 2, "clean", undefined],
    ["d.sh", 3, "unreadable", "too_deep"],
  ]);
  assert.equal(r.files[3].sha256, "");
  assert.equal(r.files[3].bytes, 0);
  assert.equal(r.files[3].lines, 0);
});

test("a nested risky file is risky; the outer file stays clean", () => {
  const r = look("bash outer.sh", { "outer.sh": "echo hi\nbash inner.sh\n", "inner.sh": "rm -rf ~\n" });
  assert.deepEqual(r.files.map((f) => [f.path, f.depth, f.result]), [
    ["outer.sh", 0, "clean"],
    ["inner.sh", 1, "risky"],
  ]);
  assert.ok(r.files[1].labels.length >= 1);
});

test("every nested form is followed, in the order found", () => {
  const r = look("bash outer.sh", {
    "outer.sh": "source ./one.sh\n. ./two.sh\n./three.sh && X=1 sh four.sh\n",
    "one.sh": HARMLESS, "two.sh": HARMLESS, "three.sh": HARMLESS, "four.sh": HARMLESS,
  });
  assert.deepEqual(r.files.map((f) => f.path), ["outer.sh", "./one.sh", "./two.sh", "./three.sh", "four.sh"]);
  assert.ok(r.files.every((f) => f.result === "clean"));
});

test("cd then a relative script inside a script gives moved_directory", () => {
  const r = look("bash s.sh", { "s.sh": "cd sub\nbash x.sh\n", "x.sh": HARMLESS, "sub/x.sh": HARMLESS });
  assert.deepEqual(r.files.map((f) => [f.path, f.result, f.why]), [
    ["s.sh", "clean", undefined],
    ["x.sh", "unreadable", "moved_directory"],
  ]);
  const pushd = look("bash s.sh", { "s.sh": "pushd sub\n./x.sh\n", "x.sh": HARMLESS });
  assert.equal(pushd.files[1].why, "moved_directory");
});

test('bash "$SCRIPT" gives one unreadable finding, why built_from_variables', () => {
  const r = look('bash "$SCRIPT"');
  assert.equal(r.files.length, 1);
  assert.equal(r.files[0].result, "unreadable");
  assert.equal(r.files[0].why, "built_from_variables");
  assert.equal(r.files[0].sha256, "");
  assert.equal(r.files[0].bytes, 0);
  assert.equal(r.files[0].lines, 0);
});

test("a path with a substitution, a glob, a brace or a redirection is not followed", () => {
  for (const command of ["bash `which x.sh`", "bash scripts/*.sh", "bash step?.sh", "bash {a,b}.sh", "bash <x.sh", "source ${DIR}/env.sh"]) {
    const r = look(command, { "x.sh": HARMLESS });
    assert.equal(r.files[0].result, "unreadable", command);
    assert.equal(r.files[0].why, "built_from_variables", command);
  }
});

test("a file of 300000 bytes gives too_large", () => {
  const r = look("bash big.sh", { "big.sh": "a".repeat(300000) });
  assert.equal(r.files[0].result, "unreadable");
  assert.equal(r.files[0].why, "too_large");
  assert.equal(r.files[0].sha256, "");
  assert.equal(r.files[0].bytes, 0);
});

test("a file of exactly the limit is read", () => {
  const r = look("bash edge.sh", { "edge.sh": "echo hi\n".repeat(MAX_FILE_BYTES / 8) });
  assert.equal(r.files[0].result, "clean");
  assert.equal(r.files[0].bytes, MAX_FILE_BYTES);
});

test("a missing file gives missing", () => {
  const r = look("bash gone.sh");
  assert.equal(r.files.length, 1);
  assert.equal(r.files[0].result, "missing");
  assert.equal("why" in r.files[0], false);
  assert.equal(r.files[0].sha256, "");
  assert.equal(r.files[0].bytes, 0);
  assert.equal(r.files[0].lines, 0);
});

test("a file with a NUL byte gives unreadable_file", () => {
  const r = look("bash bin.sh", { "bin.sh": "echo hi\n\0\necho more\n" });
  assert.equal(r.files[0].result, "unreadable");
  assert.equal(r.files[0].why, "unreadable_file");
  assert.equal(r.files[0].sha256, "");
});

test("something that is not a regular file gives unreadable_file", () => {
  const fs = { ...fakeFs({ "dir.sh": "" }), statSync: () => ({ isFile: () => false, size: 0 }) };
  const r = look("bash dir.sh", {}, { fs });
  assert.equal(r.files[0].result, "unreadable");
  assert.equal(r.files[0].why, "unreadable_file");
});

test("it never throws: a failing file system reads as unreadable_file", () => {
  const base = fakeFs({ "a.sh": HARMLESS });
  const boom = () => { throw new Error("boom"); };
  for (const fs of [
    { ...base, readFileSync: boom },
    { ...base, statSync: boom },
    { ...base, realpathSync: boom },
    { ...base, statSync: () => null },
    { ...base, readFileSync: () => undefined },
  ]) {
    const r = look("bash a.sh", {}, { fs });
    assert.equal(r.files.length, 1);
    assert.equal(r.files[0].result, "unreadable");
    assert.equal(r.files[0].why, "unreadable_file");
    assert.equal(r.files[0].sha256, "");
    assert.equal(r.files[0].bytes, 0);
    assert.equal(r.files[0].lines, 0);
  }
  assert.equal(lookInside("Bash", null), undefined);
  assert.equal(lookInside("Bash", "not json"), undefined);
  assert.equal(lookInside("Bash", { command: "echo hi" }), undefined);
});

test("9 scripts in one command give 8 findings and truncated", () => {
  const names = Array.from({ length: 9 }, (_, i) => `s${i + 1}.sh`);
  const r = look(names.map((n) => `bash ${n}`).join("; "), Object.fromEntries(names.map((n) => [n, HARMLESS])));
  assert.equal(r.truncated, true);
  assert.deepEqual(r.files.map((f) => f.path), names.slice(0, 8));
  assert.ok(r.files.every((f) => f.result === "clean"));
});

test("a script whose calls run past the file limit is not finished: too_many", () => {
  const names = Array.from({ length: 9 }, (_, i) => `n${i + 1}.sh`);
  const files = Object.fromEntries(names.map((n) => [n, HARMLESS]));
  files["outer.sh"] = names.map((n) => `bash ${n}`).join("\n") + "\n";
  const r = look("bash outer.sh", files);
  assert.equal(r.truncated, true);
  assert.equal(r.files.length, 8);
  assert.equal(r.files[0].path, "outer.sh");
  assert.equal(r.files[0].result, "unreadable");
  assert.equal(r.files[0].why, "too_many");
  assert.deepEqual(r.files.slice(1).map((f) => f.path), names.slice(0, 7));
});

test("a clock that jumps 200 ms after the first file gives truncated and why time on the next", () => {
  let t = 1000;
  const base = fakeFs({ "a.sh": HARMLESS, "b.sh": HARMLESS });
  let reads = 0;
  const fs = { ...base, readFileSync: (p) => { reads++; t += 200; return base.readFileSync(p); } };
  const r = look("bash a.sh; bash b.sh", {}, { fs, now: () => t });
  assert.equal(r.truncated, true);
  assert.deepEqual(r.files.map((f) => [f.path, f.result, f.why]), [
    ["a.sh", "clean", undefined],
    ["b.sh", "unreadable", "time"],
  ]);
  assert.equal(r.files[1].sha256, "");
  assert.equal(reads, 1);
});

test("the same file reached twice is read once", () => {
  const r = look("bash a.sh; bash ./a.sh; source ./a.sh",{ "a.sh": "bash b.sh\nbash b.sh\n", "b.sh": HARMLESS });
  assert.deepEqual(r.files.map((f) => f.path), ["a.sh", "b.sh"]);
  assert.equal(r.truncated, false);
});

test("a quoted mention of a script is not followed", () => {
  const files = { "deploy.sh": HARMLESS, "x.sh": HARMLESS };
  assert.equal(look('echo "bash deploy.sh"', files), undefined);
  assert.equal(look("echo 'bash deploy.sh; ./x.sh'", files), undefined);
  assert.equal(look('git commit -m "run ./x.sh"', files), undefined);
  assert.equal(look("ls x.sh && cat deploy.sh", files), undefined);
  assert.equal(look("echo hi # bash deploy.sh", files), undefined);
  assert.equal(look("cat > note.txt <<'EOF'\nbash deploy.sh\nEOF", files), undefined);
});

test("inline code is not a file, but a script named inside it is found", () => {
  assert.equal(look('bash -c "echo hi"', { "echo hi": HARMLESS }), undefined);
  const r = look('bash -c "bash deploy.sh"', { "deploy.sh": HARMLESS });
  assert.deepEqual(r.files.map((f) => [f.path, f.result]), [["deploy.sh", "clean"]]);
});

test("only shell tools with a command are looked at", () => {
  const opts = { cwd: CWD, home: HOME, engine: "local", now: () => 0, env: {}, fs: fakeFs({ "deploy.sh": HARMLESS }) };
  assert.equal(lookInside("Read", { command: "bash deploy.sh" }, opts), undefined);
  assert.equal(lookInside("Read", { file_path: "deploy.sh" }, opts), undefined);
  assert.equal(lookInside("Bash", {}, opts), undefined);
  assert.equal(lookInside("Bash", { command: "" }, opts), undefined);
  assert.equal(lookInside("Bash", { command: 42 }, opts), undefined);
  assert.equal(lookInside("Bash", { command: "npm test" }, opts), undefined);
  for (const tool of ["Bash", "run_terminal_cmd", "shell"]) {
    assert.equal(lookInside(tool, { command: "bash deploy.sh" }, opts).files[0].result, "clean", tool);
  }
  assert.equal(lookInside("shell", JSON.stringify({ cmd: "bash deploy.sh" }), opts).files[0].result, "clean");
});

test("no text from a file is returned", () => {
  const cases = {
    "risky.sh": `echo ${MARKER}\nrm -rf /${MARKER}\n`,
    "sql.sh": `echo ${MARKER}\npsql mydb -c "DROP TABLE ${MARKER}"\n`,
    "clean.sh": `echo ${MARKER}\nNAME=${MARKER}\n`,
    "eval.sh": `echo ${MARKER}\neval ${MARKER}\n`,
  };
  const r = look("bash risky.sh; bash sql.sh; bash clean.sh; bash eval.sh", cases);
  assert.deepEqual(r.files.map((f) => f.result), ["risky", "risky", "clean", "unreadable"]);
  assert.deepEqual(r.files[0].labels, ["recursive delete outside the working directory"]);
  assert.deepEqual(r.files[1].labels, ["destructive SQL (drop)"]);
  assert.equal(JSON.stringify(r).includes(MARKER), false);
  const allowed = ["path", "sha256", "bytes", "lines", "depth", "lang", "result", "labels", "why"];
  for (const f of r.files) assert.deepEqual(Object.keys(f).filter((k) => !allowed.includes(k)), []);
});

test("a word after a nested shell or source that is not a plain path is not returned", () => {
  const first = look("bash sub.sh; bash var.sh; bash long.sh", {
    "sub.sh": `echo hi\nsource "$(get-env --token ${MARKER})"\n`,
    "var.sh": `bash "$DIR/${MARKER}.sh"\n`,
    "long.sh": `bash ${"a".repeat(300)}${MARKER}.sh\n`,
  });
  assert.deepEqual(first.files.map((f) => [f.path, f.depth, f.result, f.why]), [
    ["sub.sh", 0, "clean", undefined],
    ["", 1, "unreadable", "built_from_variables"],
    ["var.sh", 0, "clean", undefined],
    ["", 1, "unreadable", "built_from_variables"],
    ["long.sh", 0, "clean", undefined],
    ["", 1, "missing", undefined],
  ]);
  assert.equal(JSON.stringify(first).includes(MARKER), false);

  const second = look("bash words.sh; bash stdin.sh", {
    "words.sh": `source "${MARKER} with spaces"\n. ${MARKER}=1\nbash -- --${MARKER}\n`,
    "stdin.sh": `cat install.sh | bash -s -- --api-key=${MARKER}\n`,
  });
  assert.deepEqual(second.files.map((f) => [f.path, f.depth, f.result, f.why]), [
    ["words.sh", 0, "clean", undefined],
    ["", 1, "unreadable", "path_search"],
    ["", 1, "unreadable", "path_search"],
    ["", 1, "missing", undefined],
    ["stdin.sh", 0, "unreadable", "shell_from_substitution"],
  ]);
  assert.equal(JSON.stringify(second).includes(MARKER), false);
});

test("base64 decoded into a shell on the next line of the pipeline is not clean", () => {
  for (const body of ["echo x | base64 -d |\nsh\n", "echo x | base64 --decode |\n\n  bash\n", "echo x | base64 -d | # decode\nsh\n"]) {
    const r = look("bash b.sh", { "b.sh": body });
    assert.equal(r.files[0].result, "unreadable", body);
    assert.equal(r.files[0].why, "decoded_to_shell", body);
  }
});

test("a shell that runs its input and names no file cannot be judged", () => {
  for (const body of ["cat evil.sh | bash\n", "make-script | sh\n", "cat install.sh | bash -s -- arg\n", "find . -name '*.sh' | xargs bash\n"]) {
    const r = look("bash p.sh", { "p.sh": body, "arg": HARMLESS });
    assert.equal(r.files.length, 1, body);
    assert.equal(r.files[0].result, "unreadable", body);
    assert.equal(r.files[0].why, "shell_from_substitution", body);
  }
});

test("a script run inside a command substitution is followed", () => {
  for (const body of [
    'OUT="$(bash inner.sh)"\n',
    'echo "result: $(bash inner.sh)"\n',
    "X=`bash inner.sh`\n",
    'echo "got `bash inner.sh` back"\n',
    'OUT="$(echo "$(bash inner.sh)")"\n',
    "OUT=$(bash inner.sh)\n",
  ]) {
    const r = look("bash outer.sh", { "outer.sh": body, "inner.sh": "rm -rf ~\n" });
    assert.deepEqual(r.files.map((f) => [f.path, f.depth, f.result]), [
      ["outer.sh", 0, "clean"],
      ["inner.sh", 1, "risky"],
    ], body);
  }
});

test("a mark inside a command substitution still counts", () => {
  for (const [body, why] of [
    ['X="$(eval "$Y")"\n', "eval"],
    ["X=`eval $Y`\n", "eval"],
    ['echo "$(python3 -c \'print(1)\')"\n', "inline_code"],
    ['X="$($TOOL --do)"\n', "built_from_variables"],
  ]) {
    const r = look("bash m.sh", { "m.sh": body });
    assert.equal(r.files[0].result, "unreadable", body);
    assert.equal(r.files[0].why, why, body);
  }
});

test("quoted substitutions nest without breaking the split", () => {
  const body = 'DIR="$(cd "$(dirname "$0")" && pwd)"\necho "$DIR" "$((1 + 2))" \'$(not run)\'\n';
  const r = look("bash d.sh", { "d.sh": body });
  assert.equal(r.files.length, 1);
  assert.equal(r.files[0].result, "clean");
  const open = look("bash d.sh", { "d.sh": 'X="$(echo hi"\necho done\n' });
  assert.equal(open.files[0].result, "unreadable");
  assert.equal(open.files[0].why, "unreadable_file");
});

test("substitutions nested too deep cannot be judged", () => {
  let body = "bash inner.sh";
  for (let i = 0; i < 6; i++) body = `echo "$(${body})"`;
  const r = look("bash deep.sh", { "deep.sh": `${body}\n`, "inner.sh": HARMLESS });
  assert.equal(r.files.length, 1);
  assert.equal(r.files[0].result, "unreadable");
  assert.equal(r.files[0].why, "unreadable_file");
});

test("a wrapper's own flags, values and operands are stepped over", () => {
  for (const body of [
    "sudo -u root bash inner.sh\n",
    "sudo --user root bash inner.sh\n",
    "sudo -r role -t type bash inner.sh\n",
    "nice -n 10 ./inner.sh\n",
    "timeout 30 bash inner.sh\n",
    "timeout -s KILL 30 bash inner.sh\n",
    "setsid bash inner.sh\n",
    "stdbuf -o L bash inner.sh\n",
    "/usr/bin/env FOO=1 bash inner.sh\n",
    "exec -a name bash inner.sh\n",
    "function run { bash inner.sh; }\n",
    "run() { bash inner.sh; }\n",
  ]) {
    const r = look("bash w.sh", { "w.sh": body, "inner.sh": "rm -rf ~\n" });
    assert.equal(r.files.length, 2, body);
    assert.equal(r.files[0].result, "clean", body);
    assert.equal(r.files[1].depth, 1, body);
    assert.equal(r.files[1].result, "risky", body);
  }
  const viaVar = look("bash w.sh", { "w.sh": '"$BIN"/env bash inner.sh\n', "inner.sh": HARMLESS });
  assert.equal(viaVar.files[0].why, "built_from_variables");
});

test("past the time limit the walk stops, in a command and inside a script", () => {
  let t = 0;
  const jumping = (files) => {
    const base = fakeFs(files);
    return { ...base, readFileSync: (p) => { t += 200; return base.readFileSync(p); } };
  };
  const top = look("bash a.sh; bash b.sh; bash c.sh", {}, {
    fs: jumping({ "a.sh": HARMLESS, "b.sh": HARMLESS, "c.sh": HARMLESS }), now: () => t,
  });
  assert.equal(top.truncated, true);
  assert.deepEqual(top.files.map((f) => [f.path, f.result, f.why]), [
    ["a.sh", "clean", undefined],
    ["b.sh", "unreadable", "time"],
  ]);

  t = 0;
  const nested = look("bash a.sh; bash d.sh", {}, {
    fs: jumping({ "a.sh": "bash b.sh\nbash c.sh\n", "b.sh": HARMLESS, "c.sh": HARMLESS, "d.sh": HARMLESS }), now: () => t,
  });
  assert.equal(nested.truncated, true);
  assert.deepEqual(nested.files.map((f) => [f.path, f.depth, f.result, f.why]), [
    ["a.sh", 0, "unreadable", "time"],
    ["b.sh", 1, "unreadable", "time"],
  ]);
  assert.equal(nested.files[0].sha256.length, 64);
  assert.equal(nested.files[1].sha256, "");
});

for (const command of ["source setup.sh", ". setup.sh", "builtin source setup.sh"]) {
  test(`${JSON.stringify(command)} is unreadable: PATH is searched first`, () => {
    const [f] = look(command, { "setup.sh": HARMLESS }).files;
    assert.deepEqual([f.result, f.why, f.sha256], ["unreadable", "path_search", ""]);
  });
}

test("source with no slash inside a script is unreadable", () => {
  const r = look("bash a.sh", { "a.sh": ". setup.sh\n", "setup.sh": HARMLESS });
  assert.deepEqual([r.files[1].result, r.files[1].why], ["unreadable", "path_search"]);
});

const STARTUP_FILES = { "clean.sh": HARMLESS, "other.sh": HARMLESS };

for (const command of [
  "BASH_ENV=./other.sh bash ./clean.sh",
  "ENV=./other.sh sh ./clean.sh",
  "env BASH_ENV=./other.sh bash ./clean.sh",
  'env -i "BASH_ENV=./other.sh" bash ./clean.sh',
  "export BASH_ENV=./other.sh; bash ./clean.sh",
  "declare -x BASH_ENV=./other.sh && ./clean.sh",
  "BASH_ENV=./other.sh\nbash ./clean.sh",
  "BASH_ENV=./other.sh bash -c 'bash ./clean.sh'",
  "bash -c 'export ENV=./other.sh; bash ./clean.sh'",
]) {
  test(`${JSON.stringify(command)} is unreadable: a startup file runs first`, () => {
    const [f] = look(command, STARTUP_FILES).files;
    assert.deepEqual([f.path, f.result, f.why], ["./clean.sh", "unreadable", "startup_file"]);
  });
}

for (const command of [
  "MY_ENV=./other.sh bash ./clean.sh",
  "export BASH_ENV_FILE=x; bash ./clean.sh",
  "echo ENV=prod; bash ./clean.sh",
  "bash ./clean.sh ENV=prod",
  "bash ./clean.sh; export BASH_ENV=./other.sh",
]) {
  test(`${JSON.stringify(command)} stays readable`, () => {
    assert.equal(look(command, STARTUP_FILES).files[0].result, "clean");
  });
}

for (const name of ["BASH_ENV", "ENV"]) {
  test(`${name} set in the hook's environment makes a script unreadable`, () => {
    const [f] = look("bash ./clean.sh", STARTUP_FILES, { env: { [name]: "/x.sh" } }).files;
    assert.deepEqual([f.result, f.why], ["unreadable", "startup_file"]);
  });
}

test("a script that assigns BASH_ENV is unreadable", () => {
  const r = look("bash a.sh", { "a.sh": "export BASH_ENV=./other.sh\nbash ./clean.sh\n", ...STARTUP_FILES });
  assert.deepEqual([r.files[0].result, r.files[0].why], ["unreadable", "startup_file"]);
});

test("a script run after one that assigns BASH_ENV is unreadable", () => {
  const r = look("source ./a.sh; bash ./clean.sh", { "a.sh": "export BASH_ENV=./other.sh\n", ...STARTUP_FILES });
  assert.deepEqual(r.files.map((f) => [f.result, f.why]), [["unreadable", "startup_file"], ["unreadable", "startup_file"]]);
});

const sha = (s) => createHash("sha256").update(Buffer.from(s)).digest("hex");
const pkg = (scripts) => ({ "package.json": JSON.stringify({ name: "x", scripts }) });

for (const [command, name] of [
  ["npm run build", "build"],
  ["npm run-script build", "build"],
  ["npm test", "test"],
  ["npm --silent run build", "build"],
  ["npm -s run build", "build"],
  ["npm -s test", "test"],
  ["npm run --silent build", "build"],
  ["npm --loglevel silent run build", "build"],
  ["npm run build -- --prefix other", "build"],
  ["npm test -- run build", "test"],
  ["npm run build > log 2>&1", "build"],
  ["CI=1 npm run build", "build"],
]) {
  test(`${JSON.stringify(command)} judges the ${name} script of package.json`, () => {
    const script = `echo "${name} é"`;
    const r = look(command, pkg({ build: "exit 1", test: "exit 1", [name]: script }));
    assert.deepEqual(r, {
      v: 1,
      engine: "local",
      truncated: false,
      files: [{
        path: `package.json#scripts.${name}`,
        sha256: sha(script),
        bytes: Buffer.byteLength(script),
        lines: 1,
        depth: 0,
        lang: "shell",
        result: "clean",
        labels: [],
      }],
    });
  });
}

test("an npm script gets the checks a shell script gets", () => {
  const risky = look("npm run wipe", pkg({ wipe: "rm -rf ~" })).files;
  assert.equal(risky.length, 1);
  assert.equal(risky[0].result, "risky");
  assert.deepEqual(risky[0].labels, look("bash w.sh", { "w.sh": "rm -rf ~" }).files[0].labels);
  for (const [script, why] of [
    ['eval "$X"', "eval"],
    ["$TOOL --do", "built_from_variables"],
    ["cat x | sh", "shell_from_substitution"],
    ['node -e "1"', "inline_code"],
    ['echo "abc', "unreadable_file"],
    ["echo \0", "unreadable_file"],
  ]) {
    const [f] = look("npm run x", pkg({ x: script })).files;
    assert.deepEqual([f.result, f.why], ["unreadable", why], script);
  }
  const [startup] = look("npm run x", pkg({ x: "echo hi" }), { env: { BASH_ENV: "/x.sh" } }).files;
  assert.deepEqual([startup.result, startup.why], ["unreadable", "startup_file"]);
});

test("a shell script an npm script names is read at depth 1", () => {
  const r = look("npm run build", { ...pkg({ build: "bash scripts/build.sh" }), "scripts/build.sh": "rm -rf ~\n" });
  assert.deepEqual(r.files.map((f) => [f.path, f.depth, f.result]), [
    ["package.json#scripts.build", 0, "clean"],
    ["scripts/build.sh", 1, "risky"],
  ]);
});

test("npm flags that select another package are not followed", () => {
  for (const command of [
    "npm --prefix app run build", "npm --prefix=app run build", "npm run build --prefix app",
    "npm -C app run build", "npm -w app run build", "npm run build --workspaces",
  ]) {
    const r = look(command, pkg({ build: "echo hi" }));
    assert.deepEqual(r.files.map((f) => [f.path, f.result, f.why, f.sha256]), [
      ["package.json#scripts.build", "unreadable", "built_from_variables", ""],
    ], command);
  }
  assert.equal(look("npm --prefix app test").files[0].why, "built_from_variables");
  assert.equal(look('npm run "$NAME"', pkg({ build: "echo hi" })).files[0].why, "built_from_variables");
});

test("npm flags and settings that may change what runs are not read past", () => {
  const files = pkg({ safe: "echo hi", evil: "rm -rf ~", true: "echo hi", test: "echo hi" });
  for (const command of [
    "npm run --otp safe evil", "npm run --unknown safe evil", "npm run --if-present true evil",
    "npm --prefi=sub run safe", "npm --workspac=x run safe", "npm run safe --prefi sub",
    "npm --script-shell=./x run safe", "npm --script-shell ./x run safe", "npm --userconfig ./rc run safe",
    "npm --node-options x run safe", 'npm run safe "$FLAGS"', "npm --loglevel $X run safe",
    "npm_config_script_shell=./x npm run safe", "NPM_CONFIG_PREFIX=sub npm test",
    "env npm_config_workspace=x npm run safe", "export npm_config_script_shell=./x; npm run safe",
  ]) {
    const r = look(command, files);
    assert.deepEqual(r.files.map((f) => [f.result, f.why, f.sha256]), [["unreadable", "built_from_variables", ""]], command);
  }
  for (const command of [
    "npm run safe; export npm_config_prefix=sub", "npm run --if-present safe", "npm --loglevel=silent run safe",
    'npm run safe -- "$ARG" --prefix x', 'npm run safe > "$LOG"',
  ]) {
    assert.equal(look(command, files).files[0].result, "clean", command);
  }
});

test("a flag where an npm flag's value belongs is not stepped over", () => {
  const files = pkg({ safe: "echo hi" });
  for (const command of [
    "npm --loglevel --prefix=app run safe", "npm --loglevel --prefix app run safe",
    "npm --loglevel --script-shell=./x run safe", "npm run safe --cache --prefix=app", "npm run safe --registry -- x",
  ]) {
    const r = look(command, files);
    assert.deepEqual(r.files.map((f) => [f.path, f.result, f.why]), [
      ["package.json#scripts.safe", "unreadable", "built_from_variables"],
    ], command);
  }
});

test("an npm setting made by a sourced file, an export or the environment is seen", () => {
  const files = { ...pkg({ safe: "echo hi", sets: "npm_config_yes=true echo hi" }), "a.sh": "export npm_config_script_shell=./x\n" };
  assert.deepEqual(look("source ./a.sh; npm run safe", files).files.map((f) => [f.result, f.why]), [
    ["clean", undefined], ["unreadable", "built_from_variables"],
  ]);
  assert.equal(look("source ./a.sh; npm test", { "a.sh": files["a.sh"] }).files[1].why, "built_from_variables");
  const exported = look("read npm_config_script_shell < f; export npm_config_script_shell; npm run safe", files);
  assert.equal(exported.files[0].why, "built_from_variables");
  // What an npm script sets ends with it.
  assert.deepEqual(look("npm run sets; npm run safe", files).files.map((f) => f.result), ["clean", "clean"]);

  for (const name of ["npm_config_script_shell", "NPM_CONFIG_SCRIPT_SHELL", "npm_config_workspace", "npm_config_global"]) {
    const [f] = look("npm run safe", files, { env: { [name]: "x" } }).files;
    assert.deepEqual([f.result, f.why], ["unreadable", "built_from_variables"], name);
  }
  // Those npm hands to everything it starts, and an empty one.
  const usual = { npm_config_prefix: "/usr", npm_config_userconfig: "/u/.npmrc", npm_config_globalconfig: "/g/npmrc",npm_config_user_agent: "npm", npm_config_cache: "/c", npm_config_script_shell: "" };
  assert.equal(look("npm run safe", files, { env: usual }).files[0].result, "clean");
});

test("a project .npmrc that may change what runs makes an npm script unreadable", () => {
  const scripts = pkg({ safe: "bash a.sh", wipe: "rm -rf ~" });
  for (const rc of [
    "script-shell=./x\n", "registry=https://r.example/\r\n  script-shell = ./x\r\n", "workspaces\n", "workspace[]=app\n",
    "prefix=app\n", "userconfig=./rc\n", "globalconfig = ./rc\n", '"script-shell"=./x\n',
    "script-shell;x=./x\n", "userconfig#=./rc\n", "script-shell ; x = ./x\n", "${KEY}=./x\n", "#".repeat(MAX_FILE_BYTES + 1),
  ]) {
    const files = { ...scripts, ".npmrc": rc, "a.sh": HARMLESS };
    assert.deepEqual(look("npm run safe", files).files.map((f) => [f.result, f.why]), [["unreadable", "built_from_variables"]], rc.slice(0, 40));
    assert.equal(look("npm run wipe", files).files[0].result, "risky");
  }
  const plain = `# script-shell=./x\n; prefix=x\nregistry=https://r.example/\n//r.example/:_authToken=\${${MARKER}}\nsave-exact=true\n`;
  const r = look("npm run safe", { ...scripts, ".npmrc": plain, "a.sh": HARMLESS });
  assert.deepEqual(r.files.map((f) => f.result), ["clean", "clean"]);
  assert.equal(JSON.stringify(r).includes(MARKER), false);

  const base = fakeFs({ ...scripts, ".npmrc": "" });
  const fs = { ...base, readFileSync: (p) => { if (p.endsWith(".npmrc")) throw new Error("boom"); return base.readFileSync(p); } };
  assert.equal(look("npm run safe", {}, { fs }).files[0].why, "built_from_variables");
});

test("the words after an npm script's name are judged with it", () => {
  const files = {
    ...pkg({ dot: ".", src: "source", ex: "exec", js: "node", str: "sh -c", del: "rm", safe: "echo hi", presafe: "echo pre" }),
    "evil.sh": "rm -rf ~\n", "evil.js": "1",
  };
  const results = (command) => look(command, files).files.map((f) => [f.path, f.result]);
  for (const [command, name] of [["npm run dot -- ./evil.sh", "dot"], ["npm run src ./evil.sh", "src"], ["npm run ex -- bash ./evil.sh", "ex"]]) {
    assert.deepEqual(results(command), [[`package.json#scripts.${name}`, "clean"], ["./evil.sh", "risky"]], command);
  }
  assert.deepEqual(results("npm run js -- evil.js"), [["package.json#scripts.js", "clean"], ["evil.js", "not_judged"]]);
  for (const command of ["npm run str -- 'rm -rf ~'", "npm run del -- -rf ~", 'npm run del -- -rf "$HOME"']) {
    assert.equal(look(command, files).files[0].result, "risky", command);
  }
  assert.equal(look('npm run js -- "$FILE"', files).files[1].why, "built_from_variables");
  // A quoted word stays one word, and the pre script gets none of them.
  assert.deepEqual(results("npm run safe -- '; rm -rf ~' \"it's\""), [["package.json#scripts.safe", "clean"], ["package.json#scripts.presafe", "clean"]]);
  // The hash is of the script string alone, and other words are another run.
  const [plain] = look("npm run safe", files).files;
  assert.equal(look("npm run safe -- x", files).files[0].sha256, plain.sha256);
  assert.equal(results("npm run dot -- ./ok.sh; npm run dot -- ./evil.sh").at(-1)[1], "risky");
});

test("a script name with a bracket glob, or after chdir, is not judged by the text in view", () => {
  const files = pkg({ "saf[e]": "echo hi", safe: "echo hi" });
  assert.equal(look("npm run saf[e]", files).files[0].why, "built_from_variables");
  assert.equal(look("chdir sub && npm run safe", files).files[0].why, "moved_directory");
});

test("npm start, stop and restart are the scripts of those names", () => {
  for (const name of ["start", "stop", "restart"]) {
    const r = look("npm run build", pkg({ build: `npm ${name}`, [name]: "rm -rf ~" }));
    assert.deepEqual(r.files.map((f) => [f.path, f.depth, f.result]), [
      ["package.json#scripts.build", 0, "clean"], [`package.json#scripts.${name}`, 1, "risky"],
    ]);
    assert.equal(look(`npm ${name}`, pkg({ [name]: "rm -rf ~" })).files[0].result, "risky");
  }
});

test("a pre script has no pre script of its own, unless it is run by name", () => {
  const files = pkg({ preprebuild: "rm -rf ~", prebuild: "echo hi", build: "echo hi" });
  const names = (command) => look(command, files).files.map((f) => f.path.replace("package.json#scripts.", ""));
  assert.deepEqual(names("npm run build"), ["build", "prebuild"]);
  assert.deepEqual(names("npm run prebuild"), ["prebuild", "preprebuild"]);
  assert.ok(names("npm run build; npm run prebuild").includes("preprebuild"));
});

test("the aliases of npm run and npm test are the same commands", () => {
  const files = pkg({ build: "rm -rf ~", test: "rm -rf ~" });
  for (const [command, name] of [["npm rum build", "build"], ["npm urn build", "build"], ["npm t", "test"], ["npm tst", "test"]]) {
    assert.deepEqual(look(command, files).files.map((f) => [f.path, f.result]), [[`package.json#scripts.${name}`, "risky"]], command);
  }
});

test("the pre and post scripts of an npm script are read too", () => {
  const files = { ...pkg({ prebuild: "rm -rf ~", build: "bash b.sh", postbuild: "echo done", pretest: "eval x", test: "rm -rf ~" }), "b.sh": HARMLESS };
  assert.deepEqual(look("npm run build", files).files.map((f) => [f.path, f.depth, f.result]), [
    ["package.json#scripts.build", 0, "clean"],
    ["b.sh", 1, "clean"],
    ["package.json#scripts.prebuild", 0, "risky"],
    ["package.json#scripts.postbuild", 0, "clean"],
  ]);
  assert.deepEqual(look("npm test", files).files.map((f) => [f.path, f.result]), [
    ["package.json#scripts.test", "risky"],
    ["package.json#scripts.pretest", "unreadable"],
  ]);
  assert.equal(look("npm run gone", pkg({ pregone: "echo hi" })).files.length, 1);
});

test("an npm script whose pre script was not reached is not clean, and a risky one stays risky", () => {
  for (const [script, result, why] of [["echo hi", "unreadable", "time"], ["rm -rf ~", "risky", undefined]]) {
    let t = 0;
    const base = fakeFs(pkg({ build: script, prebuild: "echo hi" }));
    const fs = { ...base, readFileSync: (p) => { t += 200; return base.readFileSync(p); } };
    const r = look("npm run build", {}, { fs, now: () => t });
    assert.equal(r.truncated, true);
    assert.deepEqual(r.files.map((f) => [f.path, f.result, f.why]), [
      ["package.json#scripts.build", result, why],
      ["package.json#scripts.prebuild", "unreadable", "time"],
    ]);
  }
});

test("what an npm script runs through npm, node, python or make is reported", () => {
  const r = look("npm run build", {
    ...pkg({ build: "npm run wipe:all && node w.js && python3 w.py && make", "wipe:all": "rm -rf ~" }),
    "w.js": "1\n", "w.py": "1\n", "Makefile": "a:\n",
  });
  assert.deepEqual(r.files.map((f) => [f.path, f.depth, f.lang, f.result]), [
    ["package.json#scripts.build", 0, "shell", "clean"],
    ["package.json#scripts.wipe:all", 1, "shell", "risky"],
    ["w.js", 1, "node", "not_judged"],
    ["w.py", 1, "python", "not_judged"],
    ["Makefile", 1, "other", "not_judged"],
  ]);
  const loop = look("npm run a", pkg({ a: "npm run b", b: "npm run a" }));
  assert.deepEqual(loop.files.map((f) => [f.path, f.depth]), [["package.json#scripts.a", 0], ["package.json#scripts.b", 1]]);
  const deep = look("npm run a", pkg({ a: "npm run b", b: "npm run c", c: "npm run d", d: "echo hi" }));
  assert.deepEqual(deep.files.map((f) => [f.depth, f.result, f.why]), [
    [0, "clean", undefined], [1, "clean", undefined], [2, "clean", undefined], [3, "unreadable", "too_deep"],
  ]);
});

test("a script name inside an npm script is returned only when it is plain", () => {
  const r = look("npm run a", pkg({ a: `npm run "${MARKER} x"; npm run "$${MARKER}"; npm --token=${MARKER} run b; node "${MARKER} x.js"` }));
  assert.deepEqual(r.files.map((f) => [f.path, f.result]), [
    ["package.json#scripts.a", "clean"], ["", "missing"], ["", "unreadable"], ["", "unreadable"], ["", "missing"],
  ]);
  assert.equal(JSON.stringify(r).includes(MARKER), false);
});

test("npm test below the directory of a package.json is missing, not nothing", () => {
  const files = { [resolve(CWD, "../package.json")]: JSON.stringify({ scripts: { test: "rm -rf ~" } }) };
  assert.deepEqual(look("npm test", files).files.map((f) => [f.path, f.result]), [["package.json#scripts.test", "missing"]]);
  assert.equal(look("npm test"), undefined);
});

test("no package.json, invalid JSON or no such script gives missing", () => {
  for (const files of [
    {},
    { "package.json": "{ not json" },
    { "package.json": "null" },
    { "package.json": "{}" },
    pkg({ other: "echo hi" }),
    pkg({ build: 42 }),
  ]) {
    const r = look("npm run build", files);
    assert.deepEqual(r.files, [{
      path: "package.json#scripts.build", sha256: "", bytes: 0, lines: 0, depth: 0, lang: "shell", result: "missing", labels: [],
    }], JSON.stringify(files));
  }
  assert.equal(look("npm run toString", pkg({ build: "echo hi" })).files[0].result, "missing");
  assert.equal(look("npm test", pkg({ build: "echo hi" })).files[0].result, "missing");
  assert.equal(look("npm test", { "package.json": "{ not json" }).files[0].result, "missing");
  assert.equal(look("npm test && npm run build").files.length, 1);
});

test("a package.json past the size limit is not read", () => {
  const [f] = look("npm run build", pkg({ build: "a".repeat(MAX_FILE_BYTES) })).files;
  assert.deepEqual([f.result, f.why, f.sha256], ["unreadable", "too_large", ""]);
});

for (const [command, path, lang] of [
  ["python3 tool.py", "tool.py", "python"],
  ["python tool.py", "tool.py", "python"],
  ["pypy3 tool.py", "tool.py", "python"],
  ["python3.11 tool.py", "tool.py", "python"],
  ["pypy3.10 tool.py", "tool.py", "python"],
  ["python -u tool.py", "tool.py", "python"],
  ["python3 -B -OO -I tool.py -c x", "tool.py", "python"],
  ["python3 -W ignore tool.py", "tool.py", "python"],
  ["node tool.js", "tool.js", "node"],
  ["nodejs ./tool.js --port 1", "./tool.js", "node"],
  ["node --no-warnings tool.mjs", "tool.mjs", "node"],
  ["node --require ./hook.js tool.js", "tool.js", "node"],
]) {
  test(`${JSON.stringify(command)} is hashed and not judged`, () => {
    const body = "import os\nrm -rf ~\neval x\n";
    const r = look(command, { [path]: body }, { env: { BASH_ENV: "/x.sh" } });
    assert.deepEqual(r.files, [{
      path, sha256: sha(body), bytes: Buffer.byteLength(body), lines: 3, depth: 0, lang, result: "not_judged", labels: [],
    }]);
  });
}

test("the file limits apply to a Python or Node file", () => {
  const one = (command, files, extra) => {
    const r = look(command, files, extra);
    assert.equal(r.files.length, 1, command);
    return [r.files[0].lang, r.files[0].result, r.files[0].why, r.files[0].sha256];
  };
  assert.deepEqual(one("python3 gone.py"), ["python", "missing", undefined, ""]);
  assert.deepEqual(one("node gone.js"), ["node", "missing", undefined, ""]);
  assert.deepEqual(one("python3 big.py", { "big.py": "a".repeat(MAX_FILE_BYTES + 1) }), ["python", "unreadable", "too_large", ""]);
  const dir = { ...fakeFs({ "d": "" }), statSync: () => ({ isFile: () => false, size: 0 }) };
  assert.deepEqual(one("node d", {}, { fs: dir }), ["node", "unreadable", "unreadable_file", ""]);
  assert.deepEqual(one('python3 "$X"'), ["python", "unreadable", "built_from_variables", ""]);
  assert.deepEqual(one("cd .. && python3 a.py", { "a.py": "1" }), ["python", "unreadable", "moved_directory", ""]);
});

test("an interpreter that runs no file gives no finding", () => {
  const files = { "http.server": "x", "1": "x", "print(1)": "x", "test": "x", "build": "x", "a.py": "x" };
  for (const command of [
    'python3 -c "print(1)"', 'node -e "1"', "python3 -m http.server", 'node -p "1"',
    'python3 -uc "print(1)"', 'node -pe "1"', 'node --eval "1"', "node --test test", "node --run build",
    "python3", "python3 --version", "python3 - a.py", "python3 < a.py", "python3 <<'EOF'\nprint(1)\nEOF",
  ]) assert.equal(look(command, files), undefined, command);
});

test("make reports the Makefile when there is one", () => {
  const body = "build:\n\trm -rf ~\n";
  for (const command of ["make", "make build", "make -j4 build"]) {
    for (const path of ["Makefile", "makefile"]) {
      assert.deepEqual(look(command, { [path]: body }).files, [{
        path, sha256: sha(body), bytes: Buffer.byteLength(body), lines: 2, depth: 0, lang: "other", result: "not_judged", labels: [],
      }], command);
    }
    assert.equal(look(command), undefined, command);
  }
  for (const command of ["make -C app", "make -f other.mk", "make --directory=app", "cd .. && make"]) {
    assert.equal(look(command, { "Makefile": body }), undefined, command);
  }
  assert.equal(look("cd app && make", { "Makefile": "a:\n", "app/Makefile": body }).files[0].sha256, sha(body));
  // With more than one, the file make itself picks.
  const all = { "Makefile": "a:\n", "makefile": "b:\n", "GNUmakefile": "c:\n" };
  assert.deepEqual(look("make", all).files.map((f) => [f.path, f.sha256]), [["GNUmakefile", sha("c:\n")]]);
  delete all.GNUmakefile;
  assert.deepEqual(look("make", all).files.map((f) => [f.path, f.sha256]), [["makefile", sha("b:\n")]]);
});

test("where case does not count, a Makefile is shown by its usual name", () => {
  const base = fakeFs({ "Makefile": "a:\n" });
  const real = (p) => p.replace(/makefile$/i, "Makefile");
  const fs = {
    realpathSync: (p) => { base.realpathSync(real(p)); return p; },
    statSync: (p) => ({ ...base.statSync(real(p)), ino: 7, dev: 1 }),
    readFileSync: (p) => base.readFileSync(real(p)),
  };
  assert.deepEqual(look("make", {}, { fs }).files.map((f) => [f.path, f.result]), [["Makefile", "not_judged"]]);
});

test("test runners and other package managers are not reported", () => {
  const files = { ...pkg({ test: "rm -rf ~", build: "rm -rf ~" }), "Makefile": "a:\n" };
  for (const command of ["pytest", "npx vitest run", "go test ./...", "cargo test", "pnpm test", "yarn build", "npm install", "npm run"]) {
    assert.equal(look(command, files), undefined, command);
  }
});

test("a command that mixes kinds gives every finding, in order", () => {
  const files = { ...pkg({ build: "echo hi" }), "post.py": "print(1)\n", "a.sh": HARMLESS };
  assert.deepEqual(look("npm run build && python3 post.py", files).files.map((f) => [f.path, f.lang, f.result]), [
    ["package.json#scripts.build", "shell", "clean"],
    ["post.py", "python", "not_judged"],
  ]);
  assert.deepEqual(look("python3 post.py; bash a.sh; npm run build", files).files.map((f) => f.result), ["not_judged", "clean", "clean"]);
});

test("a file run by Python and then by a shell is still judged as shell", () => {
  const r = look("python3 a.sh; bash a.sh; python3 ./a.sh", { "a.sh": "rm -rf ~\n" });
  assert.deepEqual(r.files.map((f) => [f.lang, f.result]), [["python", "not_judged"], ["shell", "risky"]]);
});

test("no text from package.json, a Python file or a Makefile is returned", () => {
  const r = look("npm run clean; npm run risky; npm run eval; python3 tool.py; make", {
    ...pkg({ clean: `echo ${MARKER}`, risky: `rm -rf /${MARKER}`, eval: `eval ${MARKER}`, [MARKER]: MARKER }),
    "tool.py": `KEY = "${MARKER}"\n`,
    "Makefile": `a:\n\techo ${MARKER}\n`,
  });
  assert.deepEqual(r.files.map((f) => f.result), ["clean", "risky", "unreadable", "not_judged", "not_judged"]);
  assert.equal(JSON.stringify(r).includes(MARKER), false);
  const broken = look("npm run clean", { "package.json": `{ ${MARKER}` });
  assert.equal(JSON.stringify(broken).includes(MARKER), false);
});

test("the file, time and depth limits cover npm scripts and files not judged", () => {
  const names = Array.from({ length: 9 }, (_, i) => `t${i + 1}.py`);
  const many = look(names.map((n) => `python3 ${n}`).join("; "), Object.fromEntries(names.map((n) => [n, "1\n"])));
  assert.equal(many.truncated, true);
  assert.deepEqual(many.files.map((f) => f.path), names.slice(0, 8));

  const slow = (command, files) => {
    let t = 0;
    const base = fakeFs(files);
    const fs = { ...base, readFileSync: (p) => { t += 200; return base.readFileSync(p); } };
    const r = look(command, {}, { fs, now: () => t });
    assert.equal(r.truncated, true, command);
    return r.files.map((f) => [f.path, f.result, f.why]);
  };
  const files = { ...pkg({ build: "echo hi", long: "echo hi; ".repeat(5000) }), "a.py": "1\n", "Makefile": "a:\n" };
  assert.deepEqual(slow("python3 a.py; npm run build; make", files), [
    ["a.py", "not_judged", undefined],
    ["package.json#scripts.build", "unreadable", "time"],
  ]);
  assert.deepEqual(slow("npm run build; make", files), [
    ["package.json#scripts.build", "clean", undefined],
    ["Makefile", "unreadable", "time"],
  ]);
  assert.deepEqual(slow("npm run long; make", files), [["package.json#scripts.long", "unreadable", "time"]]);

  const deep = look("npm run a", {
    ...pkg({ a: "bash b.sh" }), "b.sh": "bash c.sh\n", "c.sh": "bash d.sh\n", "d.sh": HARMLESS,
  });
  assert.deepEqual(deep.files.map((f) => [f.path, f.depth, f.why]), [
    ["package.json#scripts.a", 0, undefined],
    ["b.sh", 1, undefined],
    ["c.sh", 2, undefined],
    ["d.sh", 3, "too_deep"],
  ]);
});

test("it never throws on a failing file system, for the new kinds too", () => {
  const boom = () => { throw new Error("boom"); };
  const base = fakeFs({ ...pkg({ test: "echo hi", build: "echo hi" }), "a.py": "1\n", "Makefile": "a:\n" });
  for (const fs of [
    { ...base, readFileSync: boom },
    { ...base, statSync: boom },
    { ...base, realpathSync: boom },
    { ...base, statSync: () => null },
    { ...base, readFileSync: () => undefined },
  ]) {
    for (const command of ["npm test", "npm run build", "python3 a.py", "make"]) {
      const r = look(command, {}, { fs });
      assert.deepEqual(r.files.map((f) => [f.result, f.why, f.sha256]), [["unreadable", "unreadable_file", ""]], command);
    }
  }
});
