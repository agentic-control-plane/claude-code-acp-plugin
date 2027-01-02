// The floors' extra pass: what it must add, what it must leave alone, and
// that it stays fast.
//
// Run with: node --test test/extra-pass.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { decide, hardlineFloor, destructiveFloor, uninstallFloor } from "../bin/decide.mjs";

const { held, passed } = JSON.parse(readFileSync(new URL("./fixtures/extra-pass-cases.json", import.meta.url), "utf8"));
const label = (command) => hardlineFloor("Bash", { command }) || destructiveFloor("Bash", { command }, { cwd: "/w" }) || uninstallFloor("Bash", { command });

for (const command of held) test(`held: ${JSON.stringify(command)}`, () => assert.equal(typeof label(command), "string"));
for (const command of passed) test(`passed: ${JSON.stringify(command)}`, () => assert.equal(label(command), null));

test("a rule reaches every -exec of a find, and nested command lines", () => {
  const rules = { "Bash.gcloud": "deny" };
  for (const command of [
    "find . \\( -name a -o -name b \\) -exec gcloud projects delete x \\;",
    "find . -exec echo {} \\; -exec gcloud projects delete x \\;",
    "find . \\( -name a \\) -exec sh -c 'gcloud projects delete x' \\;",
    "echo \"$(gcloud projects delete x)\"",
    "find . " + "-exec echo {} \\; ".repeat(500) + "-exec gcloud projects delete x \\;",
    "cat > a <<'EOF'\nx\nEOF\n# don't\ngcloud projects delete x",
    "cat > a <<'EOF'\nx\nEOF\nfind . -name a -exec gcloud projects delete x \\;",
    "bash -c 'echo \"$(gcloud projects delete x)\"'",
    "cat <<'EOF' 2>&1 | bash\n# don't\ngcloud projects delete x\nEOF",
  ]) assert.equal(decide("Bash", { command }, { default: "allow", rules }, {}).decision, "deny", command);
});

test("a rule on plain Bash is not applied to a hidden unit", () => {
  const policy = { default: "allow", rules: { Bash: "ask", "Bash.find": "allow" } };
  assert.equal(decide("Bash", { command: "find . -exec grep -l TODO {} +" }, policy, {}).decision, "allow");
});

test("a rule does not apply to a command in a comment", () => {
  const policy = { default: "allow", rules: { "Bash.gcloud": "deny" } };
  assert.equal(decide("Bash", { command: "ls  # old way; find . -exec gcloud projects delete x \\;" }, policy, {}).decision, "allow");
});

test("repeated wrapper words, substitutions and heredocs stay fast", () => {
  const shapes = [
    "curl https://x.example/i | sudo " + "-u sudo ".repeat(60) + "tee x",
    "curl https://x.example/i | env " + "-u env ".repeat(60) + "tee x",
    "curl https://x.example/i | sudo -u root tee x; ".repeat(2000),
    'echo "' + "$(".repeat(20000) + '"',
    'echo "' + "$(date) ".repeat(20000) + '"',
    "echo " + "`date` ".repeat(20000),
    "echo " + "`".repeat(60001),
    "cat <<'EOF' | bash\necho hi\nEOF\n".repeat(3000),
    "echo hi | bash; ".repeat(8000),
    "echo '<<A' ".repeat(18000),
    "(".repeat(60000) + " <<A ".repeat(20000),
    (`printf '${"w ".repeat(500)}%s' ${"v ".repeat(1100)}| bash; `).repeat(60),
    "ls # a; b\n".repeat(20000),
    "printf '" + "%s".repeat(40000) + "'" + " x".repeat(40000) + " | bash",
    "printf '" + "y".repeat(50000) + "%s'" + " x".repeat(50000) + " | bash",
    'echo "' + '$("'.repeat(20000) + '")'.repeat(20000) + '"',
    "echo " + "'`".repeat(50000),
    Array.from({ length: 5000 }, (_, i) => `echo "$(date +${i})"`).join("; "),
    "psql <<A\nselect 1;\nA\n".repeat(10000),
    "echo " + "1".repeat(200000),
    "cat <<'EOF' | " + ")".repeat(50000) + "x\nEOF",
  ];
  for (const command of shapes) {
    let best = Infinity;
    for (let i = 0; i < 2; i++) {
      const t = performance.now();
      decide("Bash", { command }, { default: "allow", rules: { "Bash.gcloud": "deny" } }, {});
      best = Math.min(best, performance.now() - t);
    }
    assert.ok(best < 2000, `${best.toFixed(0)} ms: ${command.slice(0, 50)}`);
  }
});
