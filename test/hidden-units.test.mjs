// A policy rule applies to a command however it is hidden: behind a stray
// quote, inside `find -exec`, or in a heredoc piped to a shell. What the
// extra look finds can tighten a verdict, never loosen one.
//
// Run with: node --test test/hidden-units.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { decide, hardlineFloor, destructiveFloor } from "../bin/decide.mjs";

const verdict = (command, rules, def = "allow") => decide("Bash", { command }, { default: def, rules }, { cwd: "/w" });

const HIDDEN = [
  "echo it\\'s; gcloud projects delete x; echo 'y'",
  "# don't\ngcloud projects delete x",
  "find . -name a -exec gcloud projects delete x \\;",
  "echo it\\'s; bash -c 'gcloud projects delete x'; echo 'y'",
  "cat <<'EOF' | bash\n# don't\ngcloud projects delete x\nEOF",
];

for (const command of HIDDEN) {
  for (const rule of ["deny", "ask"]) {
    test(`${rule} rule applies: ${JSON.stringify(command)}`, () => {
      const r = verdict(command, { "Bash.gcloud": rule });
      assert.equal(r.decision, rule);
      assert.equal(r.source, "policy");
      assert.match(r.reason, /Bash\.gcloud/);
    });
  }
}

test("a hidden allow rule does not loosen an ask or deny default", () => {
  for (const def of ["ask", "deny"]) {
    for (const command of HIDDEN) {
      assert.equal(verdict(command, { "Bash.gcloud": "allow" }, def).decision, def, command);
    }
  }
});

test("a hidden allow rule does not loosen a deny on the visible command", () => {
  const r = verdict("find . -name a -exec gcloud projects delete x \\;", { "Bash.find": "deny", "Bash.gcloud": "allow" });
  assert.equal(r.decision, "deny");
});

test("a command that is only quoted or only data does not match a rule", () => {
  const rules = { "Bash.gcloud": "deny" };
  for (const command of [
    "echo 'gcloud projects delete x'",
    "git commit -m \"don't run; gcloud projects delete x\"",
    "echo done # gcloud projects delete x",
    "cat > notes.md <<'EOF'\n# don't\ngcloud projects delete x\nEOF",
    "cat <<'EOF' | grep x\n# don't\nEOF",
  ]) assert.equal(verdict(command, rules).decision, "allow", command);
});

const DELETE = "rm -rf ~";

test("a heredoc piped to a shell is read as commands", () => {
  for (const tail of ["| bash", "| sudo sh", "| tee run.log | bash", "| bash -s -- a"]) {
    const command = `cat <<'EOF' ${tail}\n# don't\n${DELETE}\nEOF`;
    assert.notEqual(hardlineFloor("Bash", { command }), null, command);
  }
});

test("a heredoc piped to a database client is read as SQL", () => {
  const command = "cat <<'EOF' | psql mydb\nDROP TABLE users;\nEOF";
  assert.match(destructiveFloor("Bash", { command }, { cwd: "/w" }) || "", /destructive SQL/);
});

test("a heredoc that no shell reads stays data", () => {
  for (const tail of ["> f.sh", "| grep x", "| tee f.sh", "|| bash", "; bash other.sh", "| bash -c 'wc -l'"]) {
    const command = `cat <<'EOF' ${tail}\n# don't\n${DELETE}\nEOF\necho 'done'`;
    const now = hardlineFloor("Bash", { command });
    assert.equal(now, null, command);
  }
});

test("the extra look stays fast on a long line", () => {
  const command = "echo it\\'s; " + "find . -exec echo {} \\; ".repeat(8000) + "; gcloud projects delete x; echo 'x'";
  let best = Infinity;
  for (let i = 0; i < 3; i++) {
    const t = performance.now();
    assert.equal(verdict(command, { "Bash.gcloud": "deny" }).decision, "deny");
    best = Math.min(best, performance.now() - t);
  }
  assert.ok(best < 1500, `${best.toFixed(0)} ms`);
});
