// script-look.mjs: what is inside the shell script a command runs.
//
// `bash deploy.sh` is two words; what runs is the file. The hook is on the
// machine that holds the file, so it can open it. lookInside() reads each
// script a command names, and the scripts those call (two levels down), and
// returns findings only: path, SHA-256, size, line count, a result and class
// labels. No line of a file is ever returned, and the path of a script named
// inside a file is shown only when it is a plain path.
//
// `npm run build` is a line of shell text in package.json, judged the same
// way. A Python or Node file and a Makefile are not shell: they are hashed
// and reported `not_judged`.
//
// No network, no process: file reads through an injectable fs, and the
// floors from decide.mjs. Every helper is best-effort and never throws; a
// file that cannot be judged is `unreadable`, never `clean`.

import { createHash } from "node:crypto";
import { resolve, join, dirname, sep } from "node:path";
import { statSync, readFileSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { hardlineFloor, destructiveFloor, stripDataHeredocs } from "../bin/decide.mjs";

export const MAX_FILE_BYTES = 262144;
export const MAX_FILES = 8;
export const MAX_DEPTH = 2;
export const BUDGET_MS = 150;

const NUL_PROBE_BYTES = 8000;
const INLINE_DEPTH = 2;   // `sh -c "sh -c '…'"` hops read as part of the same text
const SUBST_DEPTH = 4;    // `"$( … "$( … )" … )"` levels read; deeper cannot be judged
const MAX_PATH_CHARS = 256;
// The floors were written for a command, not a file: some of their patterns
// cost the square of the text. A long file is handed to them in windows that
// overlap, with the clock read between windows, so one file cannot hold the
// call far past BUDGET_MS. A file up to one window is handed over whole.
const FLOOR_WINDOW_CHARS = 16384;
const FLOOR_OVERLAP_CHARS = 2048;

const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh"]);
const INLINE_INTERPRETERS = new Set(["python", "python3", "node", "ruby", "perl"]);
const KEYWORDS = new Set(["if", "then", "elif", "else", "do", "while", "until", "!", "{", "}"]);
// Wrappers that prefix another command, in the shape decide.mjs uses:
// `valueFlags` take the next word as their value (`sudo -u root`), `operands`
// is how many words the wrapper itself consumes (`timeout 30`).
const WRAPPERS = new Map([
  ["sudo", { valueFlags: new Set(["-u", "-g", "-h", "-p", "-r", "-t", "-C", "-D", "-R", "-T", "-U", "--user", "--group", "--host", "--prompt", "--role", "--type", "--close-from", "--chdir", "--chroot", "--command-timeout", "--other-user"]), operands: 0 }],
  ["doas", { valueFlags: new Set(["-u", "-C"]), operands: 0 }],
  ["env", { valueFlags: new Set(["-u", "-C", "-P", "-S"]), operands: 0 }],
  ["nice", { valueFlags: new Set(["-n", "--adjustment"]), operands: 0 }],
  ["nohup", { valueFlags: new Set(), operands: 0 }],
  ["setsid", { valueFlags: new Set(), operands: 0 }],
  ["stdbuf", { valueFlags: new Set(["-i", "-o", "-e"]), operands: 0 }],
  ["timeout", { valueFlags: new Set(["-s", "--signal", "-k", "--kill-after"]), operands: 1 }],
  ["time", { valueFlags: new Set(), operands: 0 }],
  ["xargs", { valueFlags: new Set(["-I", "-n", "-P", "-L", "-d", "-a", "-E", "-s"]), operands: 0 }],
  ["exec", { valueFlags: new Set(["-a"]), operands: 0 }],
  ["command", { valueFlags: new Set(), operands: 0 }],
  ["builtin", { valueFlags: new Set(), operands: 0 }],
]);
const DECLARERS = new Set(["local", "declare", "typeset", "export", "readonly"]);
// Shell flags whose value is the next word, so the value is not read as the path.
const SHELL_VALUE_FLAGS = new Set(["-o", "+o", "-O", "+O", "--rcfile", "--init-file"]);
const INTERPRETER_VALUE_FLAGS = new Set(["-W", "-X", "-r", "-I", "--require"]);
// Interpreters whose files are hashed and not judged (`python3.12` too).
const PYTHON_RE = /^(?:python|pypy)[0-9.]*$/;
const NODE_RE = /^node(?:js)?$/;
const CODE_VALUE_FLAGS = new Set(["-W", "-X", "--check-hash-based-pycs", "-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions", "--env-file", "--watch-path"]);
// `-c`, `-e`, `-m`, `-p`, alone or after other short flags (`-uc`, `-pe`), and
// the long flags with which node runs no file it is given.
const NO_FILE_FLAG_RE = /^(?:-[^-WX]*[cemp]|--(?:eval|print|check|test|run)(?:=|$))/;
// The npm commands that run a script, with their aliases: "run" takes the name
// as its next word, any other value is the name (`npm start` is `npm run start`).
const NPM_COMMANDS = new Map([["run", "run"], ["run-script", "run"], ["rum", "run"], ["urn", "run"], ["test", "test"], ["tst", "test"], ["t", "test"], ["start", "start"], ["stop", "stop"], ["restart", "restart"]]);
// npm flags that change neither which script runs nor what runs it, without
// and with a value. Any other flag may select another package.json, shell or
// script name (npm also accepts shortened flags), so the script is not read.
const NPM_PLAIN_FLAGS = new Set(["--silent", "-s", "--quiet", "-q", "--verbose", "-d", "-dd", "-ddd", "--if-present", "--ignore-scripts", "--foreground-scripts", "--no-color", "--no-audit", "--no-fund", "--no-progress", "--no-update-notifier", "--offline", "--prefer-offline", "--force", "-f", "--yes", "-y"]);
const NPM_PLAIN_VALUE_FLAGS = new Set(["--loglevel", "--cache", "--registry"]);
// Other flags known to take the next word, so it is not read as the name.
const NPM_OTHER_VALUE_FLAGS = new Set(["--prefix", "-C", "--workspace", "-w", "--userconfig", "--globalconfig", "--script-shell", "--node-options", "--otp", "--tag", "--scope"]);
// Words npm takes as the value of a flag that otherwise has none.
const NPM_FLAG_VALUE_RE = /^(?:true|false|null|always)$/;
// make flags that name another makefile or directory.
const MAKE_ELSEWHERE_RE = /^(?:-[BbdeikLmnpqRrsStvw]*[Cf]|--(?:file|makefile|directory)(?:=|$))/;
// Order is priority: the first mark in this list that a file carries is its `why`.
const MARKS = ["eval", "built_from_variables", "decoded_to_shell", "shell_from_substitution", "inline_code"];

// A non-interactive shell runs the file these name before the script.
const STARTUP_ASSIGN_RE = /^(?:BASH_ENV|ENV)\+?=/;
// npm reads its flags from these too (`npm_config_script_shell=…`, or an
// `export` of one that was given its value earlier).
const NPM_CONFIG_ASSIGN_RE = /^npm_config_\w*(?:\+?=|$)/i;
// The settings, in the environment or a project's .npmrc, that change what a
// script name runs. Not every setting: npm itself hands many `npm_config_*`
// variables to what it starts, and most .npmrc files only name a registry.
const NPM_CONFIG_PREFIX_RE = /^npm_config_/i;
const NPM_RUN_SETTING_RE = /^(?:script[_-]shell|workspaces?|global|location|node[_-]options)(?:\[\])?$/i;
// In an .npmrc only: `prefix`, and the two that name another settings file,
// which npm reads after this one. npm sets all three for what it starts.
const NPMRC_ELSEWHERE_RE = /^(?:prefix|userconfig|globalconfig)$/i;
const ASSIGN_RE =/^[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=/;
const ARRAY_OPEN_RE = /^[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=$/;
const SCRIPT_EXT_RE = /\.(?:sh|bash|zsh)$/;
const PATH_PREFIX_RE = /^(?:\.\.?\/|\/|~\/)/;
const NOT_A_FIXED_PATH_RE = /[$`*?{<[]/;
const PLAIN_PATH_RE = /^[A-Za-z0-9_.~+@%,/][A-Za-z0-9_.~+@%,/-]*$/;
const PLAIN_SCRIPT_NAME_RE = /^[A-Za-z0-9_.@/][A-Za-z0-9_.@/:-]*$/;
const REDIRECT_RE = /^(?:\d*|&)>/;               // `2>/dev/null`, `>log`, `&>log`, `2>&1`
const BARE_REDIRECT_RE = /^(?:\d*|&)>[>|]?$/;    // `>` `2>>`: the target is the next word
const INPUT_REDIRECT_RE = /^\d*</;               // `<file`, `<<EOF`
const HAS_EXPANSION_RE = /[$`]/;
const STARTS_WITH_EXPANSION_RE = /^"?[$`]/;
const PYTHON_VERSIONED_RE = /^python[0-9.]+$/;
const LINE_WORD_SPLIT_RE = /[\s"'|;&()`$]+/;

/** Index of the `)` that closes the `$(` whose body starts at `from`, or the
 *  length of the text when it never closes. Quotes, and substitutions inside
 *  double quotes, are stepped over. One pass. */
function substEnd(s, from) {
  const stack = ["("];   // "(" a parenthesis, '"' a double quote
  for (let i = from; i < s.length; i++) {
    const ch = s[i];
    if (ch === "\\") { i++; continue; }
    if (stack[stack.length - 1] === '"') {
      if (ch === '"') stack.pop();
      else if (ch === "$" && s[i + 1] === "(") { stack.push("("); i++; }
      continue;
    }
    if (ch === "'") {
      const e = s.indexOf("'", i + 1);
      if (e < 0) return s.length;
      i = e;
      continue;
    }
    if (ch === '"' || ch === "(") stack.push(ch);
    else if (ch === ")") { stack.pop(); if (!stack.length) return i; }
  }
  return s.length;
}

/** The command substitutions written inside one word: the text between
 *  `$(` and its `)`, and between backticks. Single-quoted text has none. */
function substitutions(raw) {
  const out = [];
  let dq = false;
  let i = 0;
  while (i < raw.length) {
    const ch = raw[i];
    if (ch === "\\") { i += 2; continue; }
    if (ch === "'" && !dq) {
      const e = raw.indexOf("'", i + 1);
      if (e < 0) break;
      i = e + 1;
      continue;
    }
    if (ch === '"') { dq = !dq; i++; continue; }
    if (ch === "`") {
      const e = raw.indexOf("`", i + 1);
      out.push(raw.slice(i + 1, e < 0 ? raw.length : e));
      if (e < 0) break;
      i = e + 1;
      continue;
    }
    if (ch === "$" && raw[i + 1] === "(") {
      const e = substEnd(raw, i + 2);
      out.push(raw.slice(i + 2, e));
      i = e + 1;
      continue;
    }
    i++;
  }
  return out;
}

/**
 * One pass over shell text. Splits it into parts at unquoted `;` `&` `|`,
 * newlines and parentheses, and each part into words, honoring single and
 * double quotes, backslash escapes, line continuations and comments. A
 * backtick span, and a `$( … )` inside double quotes, stay inside their word;
 * substitutions() gives their bodies.
 *   parts  [{ words: [{ text, raw }], end, data }]: `text` has quotes
 *          removed, `raw` keeps them; `end` is the character that closed the
 *          part (`&&` is told from `&`); `data` marks the elements of an
 *          array literal (`a=( … )`), which are words, not commands
 *   lines  the text of each logical line, comments removed; a line that
 *          ends in `|`, `&&` or `||` runs on into the next
 *   open   a quote or array literal never closed: the split cannot be trusted
 *   grouped  the text has a parenthesis outside quotes (a subshell, a
 *          function, a substitution, an array)
 * Not a shell parser. Linear in the text.
 */
function scan(text) {
  const s = String(text);
  const parts = [];
  const lines = [];
  const stack = [];   // "a" array literal, "s" any other parenthesis
  let words = [];
  let word = "";
  let raw = "";
  let has = false;
  let quote = null;
  let lineBuf = "";
  let runsOn = false;   // the line so far ends in `|`, `&&` or `||`
  let grouped = false;
  const endWord = () => {
    if (has) words.push({ text: word, raw });
    word = ""; raw = ""; has = false;
  };
  const endPart = (end) => {
    endWord();
    if (words.length) parts.push({ words, end, data: stack[stack.length - 1] === "a" });
    words = [];
  };
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === "\\" && quote !== "'" && i + 1 < s.length) {
      const nx = s[++i];
      if (nx === "\n") continue;                       // line continuation
      lineBuf += ch + nx; raw += ch + nx; has = true; runsOn = false;
      word += quote && !'$`"\\'.includes(nx) ? ch + nx : nx;
      continue;
    }
    if (quote) {
      if (quote === '"' && ch === "$" && s[i + 1] === "(") {   // `"$( … )"`: one word
        const end = Math.min(substEnd(s, i + 2), s.length - 1);
        const span = s.slice(i, end + 1);
        lineBuf += span; raw += span; word += span;
        i = end;
        continue;
      }
      lineBuf += ch; raw += ch;
      if (ch !== quote) word += ch;
      else { quote = null; if (ch === "`") word += ch; }
      continue;
    }
    if (ch === "\n") {
      endPart(ch);
      if (runsOn) lineBuf += " ";
      else { lines.push(lineBuf); lineBuf = ""; }
      continue;
    }
    if (ch === "#" && !has) {                          // comment, to the end of the line
      const nl = s.indexOf("\n", i);
      i = (nl < 0 ? s.length : nl) - 1;
      continue;
    }
    lineBuf += ch;
    if (ch === "|") runsOn = true;
    else if (ch === "&") runsOn = s[i - 1] === "&" || s[i - 1] === "|";
    else if (ch !== " " && ch !== "\t" && ch !== "\r") runsOn = false;
    if (ch === "'" || ch === '"') { quote = ch; raw += ch; has = true; continue; }
    // A backtick span is one word and keeps its backticks.
    if (ch === "`") { quote = ch; word += ch; raw += ch; has = true; continue; }
    if (ch === " " || ch === "\t" || ch === "\r") { endWord(); continue; }
    // `2>&1`, `<&3`, `&>file`: a redirection, not a separator.
    if (ch === "&" && (s[i - 1] === ">" || s[i - 1] === "<" || s[i + 1] === ">")) { word += ch; raw += ch; has = true; continue; }
    if (ch === ";" || ch === "&" || ch === "|") { endPart(ch === "&" && s[i + 1] === "&" ? "&&" : ch); continue; }
    if (ch === "(") {
      const array = has && ARRAY_OPEN_RE.test(raw)
        && (words.every((w) => ASSIGN_RE.test(w.raw)) || DECLARERS.has(words[0].raw));
      endPart(ch);
      stack.push(array ? "a" : "s");
      grouped = true;
      continue;
    }
    if (ch === ")") { endPart(ch); stack.pop(); continue; }
    word += ch; raw += ch; has = true;
  }
  endPart("");
  if (lineBuf) lines.push(lineBuf);
  return { parts, lines, open: quote !== null || stack.includes("a"), grouped };
}

/** The command word of a part, after `VAR=value` words, shell keywords and
 *  wrappers with their own flags, flag values and operands:
 *  { word, name, args }, or null when the part has none. */
function head(part) {
  const w = part.words;
  let i = 0;
  let viaEnv = false;   // `env "X=y" cmd`: env takes a quoted assignment too
  while (i < w.length) {
    const t = w[i];
    if (ASSIGN_RE.test(t.raw) || (viaEnv && ASSIGN_RE.test(t.text)) || KEYWORDS.has(t.raw)) { i++; continue; }
    if (t.raw === "function") { i += 2; continue; }    // `function name { … }`
    const wrapper = HAS_EXPANSION_RE.test(t.raw) ? undefined : WRAPPERS.get(t.text.slice(t.text.lastIndexOf("/") + 1));
    if (wrapper) {
      viaEnv ||= wrapper === WRAPPERS.get("env");
      i++;
      while (i < w.length && w[i].raw.startsWith("-")) i += wrapper.valueFlags.has(w[i].raw) ? 2 : 1;
      for (let n = 0; n < wrapper.operands && i < w.length; n++) i++;
      continue;
    }
    break;
  }
  if (i >= w.length) return null;
  let start = 0;
  const text = w[i].text;
  while (text[start] === "`") start++;
  return { word: w[i], name: text.slice(Math.max(start, text.lastIndexOf("/") + 1)), args: w.slice(i + 1) };
}

/** A path word as a script reference. `bad` when the path is not a fixed
 *  name (a variable, a substitution, a glob, a redirection, `~user`). */
function refOf(w) {
  if (!w || !w.text) return null;
  const p = w.text;
  return { path: p, bad: NOT_A_FIXED_PATH_RE.test(p) || (p[0] === "~" && !p.startsWith("~/")) };
}

/** How many words the output redirection that starts at this word takes
 *  (`2>/dev/null` one, `> log` two); 0 when the word is not one. */
function redirectWords(raw) {
  if (!REDIRECT_RE.test(raw)) return 0;
  return BARE_REDIRECT_RE.test(raw) ? 2 : 1;
}

/** What a shell invocation runs: { ref } for a file, { inline } for the
 *  string after a `-c` flag, null for neither: a bare `bash`, or `bash -s`,
 *  whose words after it are arguments and whose program is its input. An
 *  output redirection before the path is stepped over. */
function shellTarget(args) {
  for (let k = 0; k < args.length; k++) {
    const a = args[k].raw;
    const redirect = redirectWords(a);
    if (redirect) { k += redirect - 1; continue; }
    if (a === "--") return args[k + 1] ? { ref: refOf(args[k + 1]) } : null;
    if (a.length > 1 && (a[0] === "-" || a[0] === "+")) {
      const short = a[1] !== "-";
      if (a[0] === "-" && short && a.includes("c")) return { inline: args[k + 1] ? args[k + 1].text : "" };
      if (a[0] === "-" && short && a.includes("s")) return null;
      if (SHELL_VALUE_FLAGS.has(a) || (short && (a.endsWith("o") || a.endsWith("O")))) k++;   // `-euo pipefail`
      continue;
    }
    return { ref: refOf(args[k]) };
  }
  return null;
}

/** The script a part names, by the three forms: a shell then a path,
 *  `source`/`.` then a path, or a path that is itself a script. */
function scriptRef(h) {
  if (SHELLS.has(h.name)) {
    const t = shellTarget(h.args);
    return t && t.ref ? t.ref : null;
  }
  if (h.word.text === "source" || h.word.text === ".") {
    let k = 0;
    while (k < h.args.length && redirectWords(h.args[k].raw)) k += redirectWords(h.args[k].raw);
    const ref = refOf(h.args[k]);
    // With no `/`, the shell searches PATH before the current folder.
    return ref && { ...ref, search: !ref.path.includes("/") };
  }
  const p = h.word.text;
  if (!SCRIPT_EXT_RE.test(p)) return null;
  if (PATH_PREFIX_RE.test(p) || p[0] === "~" || STARTS_WITH_EXPANSION_RE.test(h.word.raw)) return refOf(h.word);
  return null;
}

/** The package.json script `npm run <name>`, `npm run-script <name>` or
 *  `npm test` runs, as a reference with its name in `script`. npm takes its
 *  flags anywhere before `--`; the reference is `bad` when one of them, or a
 *  word that expands to one, may change what runs. A flag where another
 *  flag's value belongs is read as a flag, and makes the reference `bad`.
 *  `extra` is the words npm adds to the end of the script, as shell text. */
function npmRef(args) {
  const words = [];
  const texts = [];   // the same words, quoted where they were
  let bad = false;
  let flags = true;
  for (let k = 0; k < args.length; k++) {
    const a = args[k].text;
    const redirect = redirectWords(args[k].raw);
    if (redirect) { k += redirect - 1; continue; }
    if (flags && a === "--") { flags = false; continue; }
    if (flags && HAS_EXPANSION_RE.test(args[k].raw)) bad = true;
    if (flags && a[0] === "-") {
      const flag = a.split("=", 1)[0];
      const next = args[k + 1];
      if (!NPM_PLAIN_FLAGS.has(flag) && !NPM_PLAIN_VALUE_FLAGS.has(flag)) bad = true;
      if (NPM_PLAIN_FLAGS.has(a) && next && NPM_FLAG_VALUE_RE.test(next.text)) bad = true;
      if (NPM_PLAIN_VALUE_FLAGS.has(a) || NPM_OTHER_VALUE_FLAGS.has(a)) {
        if (next && (next.text[0] === "-" || HAS_EXPANSION_RE.test(next.raw))) bad = true;
        if (!next || next.text[0] !== "-") k++;
      }
      continue;
    }
    words.push(a);
    const { raw } = args[k];
    texts.push(raw === a || HAS_EXPANSION_RE.test(raw) ? raw : `'${a.replace(/'/g, "'\\''")}'`);
  }
  const command = NPM_COMMANDS.get(words[0]);
  const script = command === "run" ? words[1] : command;
  if (!script) return null;
  const extra = texts.slice(command === "run" ? 2 : 1).map((t) => ` ${t}`).join("");
  return { path: "package.json", script, extra, bad: bad || NOT_A_FIXED_PATH_RE.test(script), ifPackage: command !== "run" };
}

/** The file a Python or Node command runs, or null when it runs none:
 *  inline code, a module, its input, the test runner. */
function codeRef(args, lang) {
  for (let k = 0; k < args.length; k++) {
    const a = args[k].raw;
    const redirect = redirectWords(a);
    if (redirect) { k += redirect - 1; continue; }
    let w = args[k];
    if (a === "--") w = args[k + 1];
    else if (a === "-" || INPUT_REDIRECT_RE.test(a) || NO_FILE_FLAG_RE.test(a)) return null;
    else if (a[0] === "-") {
      if (CODE_VALUE_FLAGS.has(a)) k++;
      continue;
    }
    const ref = refOf(w);
    return ref && { ...ref, lang };
  }
  return null;
}

/** What a part runs that is not a shell script file: an npm script, a Python
 *  or Node file, a Makefile. `lang` is set when the file is not shell and so
 *  is not judged; with `ifPresent`, the first of those names that exists is
 *  the file (make's own order), and none is no finding. */
function otherRef(h) {
  if (h.name === "npm") return npmRef(h.args);
  if (PYTHON_RE.test(h.name)) return codeRef(h.args, "python");
  if (NODE_RE.test(h.name)) return codeRef(h.args, "node");
  if (h.name === "make" && !h.args.some((w) => MAKE_ELSEWHERE_RE.test(w.raw))) {
    return { path: "Makefile", bad: false, lang: "other", ifPresent: ["GNUmakefile", "makefile", "Makefile"] };
  }
  return null;
}

/** Whether this part makes an assignment that matches `re`: before its command
 *  word (`X=y cmd`, `env X=y cmd`, a bare `X=y`) or as an `export` argument. */
function assigns(part, h, re) {
  const before = h ? part.words.slice(0, part.words.indexOf(h.word)) : part.words;
  const words = h && DECLARERS.has(h.name) ? before.concat(h.args) : before;
  return words.some((w) => re.test(w.text));
}

/** Every command in the text, in order, as { h, part, top }; `top` is false
 *  for a command read out of a `-c` string or a substitution. The string a shell
 *  is handed by `-c`, and the body of each command substitution inside a
 *  word, are read in place as more of the same text. A body that cannot be
 *  split, or sits too deep, leaves the scan `open`. */
function collect(text, inline, subst, out) {
  const sc = scan(text);
  for (const part of sc.parts) {
    const h = part.data ? null : head(part);
    // The number of commands read before the first such assignment.
    if (!part.data && assigns(part, h, STARTUP_ASSIGN_RE)) out.startupAt ??= out.length;
    if (!part.data && assigns(part, h, NPM_CONFIG_ASSIGN_RE)) out.npmConfigAt ??= out.length;
    if (h) {
      out.push({ h, part, top: inline === 0 && subst === 0 });
      if (inline < INLINE_DEPTH && SHELLS.has(h.name)) {
        const t = shellTarget(h.args);
        if (t && t.inline) collect(t.inline, inline + 1, subst, out);
      }
    }
    for (const w of part.words) {
      if (!w.raw.includes("`") && !w.raw.includes("$(")) continue;
      for (const body of substitutions(w.raw)) {
        if (subst >= SUBST_DEPTH || collect(body, inline, subst + 1, out).open) sc.open = true;
      }
    }
  }
  return sc;
}

/** `base64` decoding on a line that also names a shell, `eval` or `source`.
 *  A pipeline continued after `|` is one line. */
function decodesToShell(line) {
  if (!line.includes("base64")) return false;
  let decodes = false;
  let runs = false;
  for (const w of line.split(LINE_WORD_SPLIT_RE)) {
    if (w === "--decode" || (w[0] === "-" && w[1] !== "-" && w.length <= 16 && (w.includes("d") || w.includes("D")))) { decodes = true; continue; }
    const base = w.slice(w.lastIndexOf("/") + 1);
    if (SHELLS.has(base) || base === "eval" || base === "source") runs = true;
  }
  return decodes && runs;
}

/** `-c` / `-e` among the interpreter's own flags. The scan stops at the
 *  program it runs (`python -m pip install -e .` has no inline code). */
function hasInlineCodeFlag(args) {
  for (let k = 0; k < args.length; k++) {
    const a = args[k].raw;
    if (a === "--eval") return true;
    if (a[0] !== "-" || a === "-m") return false;
    if (a[1] !== "-" && a.length >= 2 && a.length <= 6 && "ceE".includes(a[a.length - 1])) return true;
    if (INTERPRETER_VALUE_FLAGS.has(a)) k++;
  }
  return false;
}

/** The mark, if any, that makes one command impossible to judge by reading. */
function markOf(h, part) {
  if (h.name === "eval") return 0;
  if (STARTS_WITH_EXPANSION_RE.test(h.word.raw)) return 1;
  const runsText = SHELLS.has(h.name) || h.word.text === "source" || h.word.text === ".";
  if (runsText && part.end === "(" && part.words[part.words.length - 1].raw.endsWith("<")) return 3;
  // A shell with no file and no `-c` runs what it is fed (`cat x | bash`,
  // `bash -s`): no file to open, the same mark.
  if (SHELLS.has(h.name) && !shellTarget(h.args)) return 3;
  if ((INLINE_INTERPRETERS.has(h.name) || PYTHON_VERSIONED_RE.test(h.name)) && hasInlineCodeFlag(h.args)) return 4;
  return -1;
}

/** The directory of a part that is exactly `cd <plain relative path>` and is
 *  followed by `&&`, `;` or a newline, else null. */
function literalCd(part) {
  const w = part.words;
  if (w.length !== 2 || w[0].raw !== "cd") return null;
  if (part.end !== "&&" && part.end !== ";" && part.end !== "\n") return null;
  const to = w[1].raw;
  return to[0] !== "~" && to[0] !== "/" && to.length <= MAX_PATH_CHARS && PLAIN_PATH_RE.test(to) ? to : null;
}

/**
 * Read shell text. Returns { why, refs, startup, npmConfig }: `why` is the reason the text
 * cannot be judged (or undefined), `refs` the scripts it names, in order,
 * each { path, bad, search, moved, startup, dir }, where `moved` means a `cd` or
 * `pushd` to a place not known came first, and `startup` that BASH_ENV or ENV
 * was assigned first (on the result: that it is assigned anywhere). With `isCommand` (the command itself, never a
 * file), a literal `cd` that opens the text and is not inside any grouping
 * is followed instead: the refs after it carry its directory as `dir`. The
 * refs of otherRef() are included with `others`: for the command and for an
 * npm script, not for a shell script file. `npmConfig` is whether an
 * `npm_config_*` variable is assigned anywhere.
 */
function inspect(text, isCommand, others) {
  const units = [];
  const sc = collect(text, 0, 0, units);
  const refs = [];
  let mark = MARKS.length;
  let moved = false;
  let dir;
  for (let n = 0; n < units.length; n++) {
    const { h, part, top } = units[n];
    const m = markOf(h, part);
    if (m >= 0 && m < mark) mark = m;
    const ref = scriptRef(h) || (others ? otherRef(h) : null);
    if (ref && ref.script !== undefined && n >= units.npmConfigAt) ref.bad = true;
    if (ref) refs.push({ ...ref, moved, startup: n >= units.startupAt, dir });
    if (h.name === "cd" || h.name === "pushd" || h.name === "chdir") {
      const to = isCommand && n === 0 && top && !sc.grouped ? literalCd(part) : null;
      if (to) dir = to;
      else moved = true;
    }
  }
  if (mark > 2) for (const line of sc.lines) if (decodesToShell(line)) { mark = 2; break; }
  let why = mark < MARKS.length ? MARKS[mark] : undefined;
  if (!why && sc.open) why = "unreadable_file";
  const startup = units.startupAt !== undefined;
  if (!why && startup) why = "startup_file";
  return { why, refs, startup, npmConfig: units.npmConfigAt !== undefined };
}

/** Floor labels for a script, each cut at the first `:` so the part of a
 *  label that quotes the command is dropped. */
function floorLabels(text, cwd) {
  const labels = [];
  for (const label of [hardlineFloor("Bash", { command: text }), destructiveFloor("Bash", { command: text }, { cwd })]) {
    if (!label) continue;
    const colon = String(label).indexOf(":");
    const cut = (colon < 0 ? String(label) : String(label).slice(0, colon)).trim();
    if (cut && !labels.includes(cut)) labels.push(cut);
  }
  return labels;
}

/** The text as the floors are given it: whole when it fits one window, else
 *  in windows cut at line ends, each starting FLOOR_OVERLAP_CHARS before the
 *  end of the one before, so a command shorter than the overlap is whole in
 *  at least one of them. */
function floorWindows(text) {
  if (text.length <= FLOOR_WINDOW_CHARS) return [text];
  const out = [];
  let start = 0;
  while (start < text.length) {
    let end = start + FLOOR_WINDOW_CHARS;
    if (end >= text.length) { out.push(text.slice(start)); break; }
    const nl = text.lastIndexOf("\n", end);
    if (nl > start + FLOOR_OVERLAP_CHARS) end = nl;
    out.push(text.slice(start, end));
    const from = end - FLOOR_OVERLAP_CHARS;
    const back = text.indexOf("\n", from);
    if (back >= 0 && back < end) start = back + 1;
    else start = text[end] === "\n" ? end : from;
  }
  return out;
}

/** The path a finding shows. At depth 0 it is the command's own word. A
 *  nested one is text from a file, so it is shown only when it is a plain
 *  path (no spaces, quotes or expansions, not an option, not long); any
 *  other word reads as "". The same goes for the name of an npm script. */
function shownPath(ref, depth) {
  if (ref.script !== undefined) {
    const plain = !ref.bad && ref.script.length <= MAX_PATH_CHARS && PLAIN_SCRIPT_NAME_RE.test(ref.script);
    return depth === 0 || plain ? `${ref.path}#scripts.${ref.script}` : "";
  }
  if (depth === 0) return ref.path;
  return !ref.bad && ref.path.length <= MAX_PATH_CHARS && PLAIN_PATH_RE.test(ref.path) ? ref.path : "";
}

function countLines(buf) {
  let lines = 0;
  for (let i = 0; i < buf.length; i++) if (buf[i] === 10) lines++;
  if (buf.length && buf[buf.length - 1] !== 10) lines++;
  return lines;
}

function sha256Of(buf) { return createHash("sha256").update(buf).digest("hex"); }

/** The `scripts` of a package.json; empty when the JSON is not valid or has none. */
function packageScripts(buf) {
  let scripts;
  try { scripts = JSON.parse(buf.toString("utf8"))?.scripts; } catch { return {}; }
  return scripts && typeof scripts === "object" ? scripts : {};
}

/** The bytes of one script, or null when it is not a string within the size limit. */
function scriptBytes(script) {
  if (typeof script !== "string") return null;
  const bytes = Buffer.from(script);
  return bytes.length <= MAX_FILE_BYTES ? bytes : null;
}

/** Whether the environment holds an npm setting that changes what a script
 *  name runs. npm takes an empty one as not set. */
function npmEnvChangesRun(env) {
  return Object.keys(env).some((k) => NPM_CONFIG_PREFIX_RE.test(k) && env[k] && NPM_RUN_SETTING_RE.test(k.replace(NPM_CONFIG_PREFIX_RE, "")));
}

/** The same for the text of an .npmrc. A key that is quoted, escaped, built
 *  from a variable or cut short by a comment may be any of them. */
function npmrcChangesRun(text) {
  return text.split(/[\r\n]+/).some((line) => {
    const key = line.split("=", 1)[0].trim();
    if (key[0] === ";" || key[0] === "#") return false;
    return NPMRC_ELSEWHERE_RE.test(key) || NPM_RUN_SETTING_RE.test(key) || /["'\\$;#]/.test(key);
  });
}

function notFound(e) { return Boolean(e) && (e.code === "ENOENT" || e.code === "ENOTDIR"); }
function safeParse(s) { try { return JSON.parse(s) || {}; } catch { return {}; } }

/**
 * The scripts a tool call will run, read where they are.
 * Returns undefined when the call is not a shell command or names no script,
 * else { v: 1, engine, truncated, files } with one finding per file in the
 * order found: { path, sha256, bytes, lines, depth, lang, result, labels, why? }.
 *   result  "clean" | "risky" | "unreadable" | "missing" | "not_judged"
 *   lang    "shell" | "python" | "node" | "other" (a Makefile)
 *   path    as written in the command; for a script named inside a file, as
 *           written there when it is a plain path, else "";
 *           `package.json#scripts.<name>` for an npm script, whose hash and
 *           size are those of the script string
 * `not_judged` is every file that is not shell: hashed, its content not
 * looked at. It is never `clean`.
 * npm scripts, Python and Node files and a Makefile are reported when the
 * command itself or an npm script runs them, not when a shell script file
 * does. The `pre<name>` and `post<name>` scripts npm runs around `<name>` are
 * findings of their own, after it and what it names, at the same depth. An npm
 * script is `built_from_variables` when a flag, an `npm_config_*` variable or
 * the .npmrc beside the package.json may change what runs; the .npmrc of the
 * user, of the machine and of a workspace root are not read, and NODE_OPTIONS
 * is not looked at. `npm run` with no
 * package.json is `missing`; so is `npm test` (and `npm start`, `stop`,
 * `restart`) when a parent directory has one, and with none there either it is
 * no finding.
 * `clean` means nothing was found by reading, not that the file starts no
 * other script: `trap '…'`, `find -exec` and the like are not followed, nor
 * are `npx`, `yarn`, `pnpm`, `bun`, `node --run`, shortened npm commands
 * (`npm tes`) and the scripts that `npm install`, `version`, `pack` and
 * `publish` run. The words after an npm script's name are judged as the end of
 * its text; its hash and size are those of the script string alone. Not seen:
 * npm settings exported from a substitution (`export $(cat .env)`) or from a
 * sourced file that is itself reported `unreadable`, a directory given to
 * `env -C` or `sudo -D`, and what cmd.exe makes of an npm script on Windows.
 * Two reasons cover more than their names: `shell_from_substitution` is any
 * shell that runs its input and not a file (`<( … )`, `cat x | bash`,
 * `bash -s`), and `unreadable_file` with a hash is a file that was read but
 * could not be split (a quote never closed, substitutions nested too deep).
 * `path_search` is `source` or `.` of a name with no `/`. `startup_file` is
 * BASH_ENV or ENV, assigned in the text or set in `env`: another file may run
 * first.
 * A relative path is resolved against `cwd`, or against the directory of a
 * literal `cd dir &&` that opens the command when that directory is inside
 * `cwd` (CDPATH is not considered); after any other `cd` it is not read.
 * @param opts { cwd, home, engine, now, env, fs: { statSync, readFileSync, realpathSync } }
 */
export function lookInside(toolName, toolInput, opts) {
  const files = [];
  let truncated = false;
  let engine;
  try {
    const o = opts || {};
    engine = o.engine;
    const name = String(toolName || "");
    if (name !== "Bash" && name !== "run_terminal_cmd" && name !== "shell") return undefined;
    const input = typeof toolInput === "string" ? safeParse(toolInput) : (toolInput || {});
    const rawCmd = input.command || input.cmd || "";
    const command = Array.isArray(rawCmd) ? rawCmd.map(String).join(" ") : rawCmd;
    if (typeof command !== "string" || !command.trim()) return undefined;

    const fs = { statSync, readFileSync, realpathSync, ...(o.fs || {}) };
    const cwd = String(o.cwd || process.cwd());
    const home = String(o.home || homedir());
    const now = typeof o.now === "function" ? o.now : Date.now;
    const started = now();
    const env = o.env || process.env;
    let startup = Boolean(env.BASH_ENV || env.ENV);   // also set by a script read on the way
    let npmConfig = npmEnvChangesRun(env);            // the same, for npm's settings
    const seen = new Set();
    let stopped = null;   // the limit that ended the walk: "too_many" or "time"

    const exists = (abs) => {
      try { fs.realpathSync(abs); return true; } catch (e) { return !notFound(e); }
    };
    const sameFile = (a, b) => {
      try {
        const x = fs.statSync(a);
        const y = fs.statSync(b);
        return Boolean(x.ino) && x.ino === y.ino && x.dev === y.dev;
      } catch { return false; }
    };
    // One that is there and cannot be read may hold any setting.
    const npmrcMayChangeRun = (dir) => {
      try {
        const p = resolve(dir, ".npmrc");
        const st = fs.statSync(p);
        if (!st.isFile() || st.size > MAX_FILE_BYTES) return true;
        return npmrcChangesRun(fs.readFileSync(p).toString("utf8"));
      } catch (e) { return !notFound(e); }
    };
    // npm uses the nearest package.json, in this directory or one above it.
    const inPackage = (from) => {
      for (let dir = resolve(from); ; dir = dirname(dir)) {
        if (exists(join(dir, "package.json"))) return true;
        if (dirname(dir) === dir) return false;
      }
    };

    // Judges shell text: fills in the finding `f` and returns the scripts the
    // text names, none unless it is clean. Sets `stopped` when time runs out.
    // `extra` is judged as the end of the text, and is not in the hash or size.
    const judge = (f, buf, lines, others, extra = "") => {
      if (buf.subarray(0, NUL_PROBE_BYTES).includes(0)) { f.why = "unreadable_file"; return []; }
      const text = stripDataHeredocs((buf.toString("utf8") + extra).replace(/\r\n/g, "\n"));
      let labels = [];
      let late = false;
      const windows = floorWindows(text);
      for (let k = 0; k < windows.length && !labels.length; k++) {
        if (k > 0 && now() - started > BUDGET_MS) { late = true; break; }
        labels = floorLabels(windows[k], cwd);
      }
      f.sha256 = sha256Of(buf); f.bytes = buf.length; f.lines = lines;
      const look = late ? null : inspect(text, false, others);
      if (look && look.startup) startup = true;
      // A sourced file sets it for what comes after; an npm script is a process of its own.
      if (look && look.npmConfig && !others) npmConfig = true;
      if (labels.length) { f.result = "risky"; f.labels = labels; return []; }
      // Out of time part way through the text: it is not finished.
      if (late) { f.why = "time"; truncated = true; stopped = "time"; return []; }
      if (look.why) { f.why = look.why; return []; }
      f.result = "clean";
      return look.refs;
    };

    // Returns false once the file or time limit is passed: the caller stops.
    // `base` is the directory relative paths are resolved against.
    const visit = (ref, depth, base) => {
      let path = ref.path;
      if (ref.lang === "other" && ref.moved) return true;   // no telling whether there is a Makefile
      const bad = ref.bad || (ref.script !== undefined && npmConfig);
      if (ref.ifPresent && !bad && !ref.moved) {
        path = ref.ifPresent.find((p) => exists(resolve(base, p)));
        if (!path) return true;
        // Where case does not count, both names open one file: show the usual one.
        if (path !== ref.path && sameFile(resolve(base, path), resolve(base, ref.path))) path = ref.path;
      }
      if (ref.ifPackage && !bad && !ref.moved && !inPackage(base)) return true;
      const shown = shownPath({ ...ref, path }, depth);
      const anchored = path.startsWith("/") || path.startsWith("~/");
      let early = null;
      if (bad) early = "built_from_variables";
      else if (ref.search) early = "path_search";
      else if (!ref.lang && (startup || ref.startup)) early = "startup_file";
      else if (ref.moved && !anchored) early = "moved_directory";
      else if (depth > MAX_DEPTH) early = "too_deep";
      else if (now() - started > BUDGET_MS) early = "time";

      let real = null;
      let failure = null;
      let key;
      if (early) key = `${early}\0${path}\0${ref.script ?? ""}`;
      else {
        const abs = path.startsWith("~/") ? join(home, path.slice(2)) : resolve(base, path);
        try { real = String(fs.realpathSync(abs)); } catch (e) { failure = e || new Error("unreadable"); }
        key = real || abs;
        if (ref.script !== undefined) key = `script\0${key}\0${ref.script}${ref.alone ? "\0alone" : ""}\0${ref.extra}`;
      }
      // A file hashed as Python is still judged when a shell runs it too.
      if (ref.lang) key = `${ref.lang}\0${key}`;
      if (seen.has(key)) return true;                  // the same file is read once
      if (files.length >= MAX_FILES) { truncated = true; stopped = "too_many"; return false; }
      seen.add(key);

      const f = { path: shown, sha256: "", bytes: 0, lines: 0, depth, lang: ref.lang || "shell", result: "unreadable", labels: [] };
      files.push(f);
      if (early) {
        f.why = early;
        if (early !== "time") return true;
        truncated = true; stopped = "time";
        return false;
      }

      let nested = [];
      let around = [];   // the `pre` and `post` scripts of an npm script
      try {
        if (failure) throw failure;
        const st = fs.statSync(real);
        if (!st.isFile()) { f.why = "unreadable_file"; return true; }
        if (st.size > MAX_FILE_BYTES) { f.why = "too_large"; return true; }
        const got = fs.readFileSync(real);
        const buf = Buffer.isBuffer(got) ? got : Buffer.from(got);
        if (buf.length > MAX_FILE_BYTES) { f.why = "too_large"; return true; }
        if (ref.lang) {
          f.sha256 = sha256Of(buf); f.bytes = buf.length; f.lines = countLines(buf);
          f.result = "not_judged";
          return true;
        }
        if (ref.script === undefined) nested = judge(f, buf, countLines(buf), false);
        else {
          const scripts = packageScripts(buf);
          const script = scriptBytes(scripts[ref.script]);
          if (!script) { f.result = "missing"; return true; }
          nested = judge(f, script, 1, true, ref.extra);
          if (f.result === "clean" && npmrcMayChangeRun(base)) {
            f.result = "unreadable"; f.why = "built_from_variables";
            nested = [];
          }
          // npm runs `prebuild` without a `preprebuild`, unless it is asked for
          // by name: `alone` keeps the two apart when there is one.
          const hooksOf = (n) => [`pre${n}`, `post${n}`].filter((p) => typeof scripts[p] === "string");
          if (!ref.alone) around = hooksOf(ref.script).map((n) => ({ ...ref, script: n, extra: "", alone: hooksOf(n).length > 0 }));
        }
        if (stopped) return false;
      } catch (e) {
        f.sha256 = ""; f.bytes = 0; f.lines = 0; f.labels = [];
        if (notFound(e)) f.result = "missing";
        else { f.result = "unreadable"; f.why = "unreadable_file"; }
        return true;
      }
      for (const r of nested.concat(around)) {
        if (visit(r, around.includes(r) ? depth : depth + 1, base)) continue;
        // A script it calls was not looked at: this file is not finished.
        if (f.result === "clean") { f.result = "unreadable"; f.why = stopped || "too_many"; }
        return false;
      }
      return true;
    };

    const top = inspect(stripDataHeredocs(command), true, true);
    if (!top.refs.length) return undefined;
    const root = resolve(cwd);
    const under = root.endsWith(sep) ? root : root + sep;
    for (const ref of top.refs) {
      let base = cwd;
      if (ref.dir) {
        // A `cd` that leaves the working directory is not followed.
        const to = resolve(root, ref.dir);
        if (to === root || to.startsWith(under)) base = to;
        else ref.moved = true;
      }
      if (!visit(ref, 0, base)) break;
    }
    if (!files.length) return undefined;   // `make` with no Makefile, `npm test` with no package.json
  } catch {
    // Nothing above should throw; if it does, what was found so far stands
    // and the result says it is not the whole picture.
    if (!files.length) return undefined;
    truncated = true;
  }
  return { v: 1, engine, truncated, files };
}
