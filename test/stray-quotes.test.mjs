// A stray quote must not hide the rest of a command from the offline floors.
// The shell ignores a quote inside a comment and a quote escaped with a
// backslash outside quotes. The floors read a command both the old way and
// that way, so they can only hold more than before.
//
// Run with: node --test test/stray-quotes.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { hardlineFloor, destructiveFloor, uninstallFloor, maskQuotedProse } from "../bin/decide.mjs";

const fixture = (name) => JSON.parse(readFileSync(new URL(`./fixtures/${name}`, import.meta.url), "utf8"));
const cases = fixture("stray-quote-cases.json");
// Every command the test suite gave the floors before the second reading was
// added, plus the review shapes, with the label each floor returned then.
const baseline = fixture("floor-baseline.json");

const hard = (command) => hardlineFloor("Bash", { command });
const ask = (command) => destructiveFloor("Bash", { command }, { cwd: "/w" });
const uninstall = (command) => uninstallFloor("Bash", { command });
const label = (command) => hard(command) || ask(command) || uninstall(command);

test("nothing refused before passes now, and each label is unchanged", () => {
  assert.ok(baseline.length >= 200, `baseline: ${baseline.length}`);
  for (const row of baseline) {
    const now = { hardline: hard(row.command), destructive: ask(row.command), uninstall: uninstall(row.command) };
    for (const floor of Object.keys(now)) {
      if (row[floor]) assert.equal(now[floor], row[floor], `${floor}: ${JSON.stringify(row.command)}`);
    }
  }
});

for (const command of cases.held) {
  test(`held: ${JSON.stringify(command)}`, () => {
    assert.equal(typeof label(command), "string", `no floor fired on ${JSON.stringify(command)}`);
  });
}

for (const command of cases.passed) {
  test(`passed: ${JSON.stringify(command)}`, () => {
    assert.equal(label(command), null);
  });
}

test("a quote that never closes, with nothing dangerous, passes and does not throw", () => {
  assert.equal(label('echo "abc'), null);
  assert.equal(label("echo $'abc"), null);
});

test("a string handed to another shell is read as that shell receives it", () => {
  // Inside double quotes `\\` is one backslash, so the inner shell sees
  // `it\'s`: an escaped apostrophe, with the delete after it in the open.
  assert.equal(typeof hard(String.raw`bash -c "echo it\\'s; rm -rf ~; echo 'x'"`), "string");
});

test("the second reading does not stay on after a floor returns", () => {
  const before = maskQuotedProse("echo it\\'s a b'");
  label("echo it\\'s; rm -rf ~; echo 'x'");
  label("echo 'nothing here'");
  assert.equal(maskQuotedProse("echo it\\'s a b'"), before);
});

for (const unit of ["#'\n", "$'\\"]) {
  test(`200 KB of ${JSON.stringify(unit)} finishes well inside the hook's time limit`, () => {
    const command = unit.repeat(Math.ceil(200_000 / unit.length));
    const times = [0, 1, 2].map(() => {
      const t = performance.now();
      label(command);
      return performance.now() - t;
    });
    assert.ok(Math.min(...times) < 2000, `${Math.round(Math.min(...times))} ms`);
  });
}

test("if the second reading throws, the floor returns the first reading's result", () => {
  // The first reading of this command reads `cwd` once; the next read is the second's.
  let reads = 0;
  const context = { get cwd() { if (reads++) throw new Error("second reading"); return "/w"; } };
  assert.equal(destructiveFloor("Bash", { command: "echo 'a'" }, context), null);
  assert.ok(reads >= 2, `${reads} reads`);   // the extra pass reads it again
  // And the second reading is off again afterwards.
  assert.equal(maskQuotedProse("echo it\\'s a b'"), "echo it\\''");
});

test("a force push after 200 KB of escaped apostrophes is held, and fast", () => {
  const command = "echo it\\'s; ".repeat(Math.ceil(200_000 / 12)) + "git push --force";
  assert.ok(command.length >= 200_000);
  let got;
  // Best of three, so one GC pause cannot fail the bound.
  const times = [0, 1, 2].map(() => {
    const t = performance.now();
    got = hard(command) || ask(command);
    return performance.now() - t;
  });
  assert.equal(got, "force-pushes over shared git history");
  assert.ok(Math.min(...times) < 400, `${Math.round(Math.min(...times))} ms`);
});
