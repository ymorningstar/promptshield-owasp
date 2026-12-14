import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { scan } from "../dist/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const fixtures = JSON.parse(readFileSync(join(here, "..", "..", "examples", "parity-fixtures.json"), "utf8"));

test("Node port matches Python decisions for every fixture", () => {
  const mismatches = [];
  for (const fixture of fixtures) {
    const result = scan(fixture.text);
    if (result.decision !== fixture.decision) {
      mismatches.push({ text: fixture.text.slice(0, 80), python: fixture.decision, node: result.decision });
    }
    assert.ok(
      Math.abs(result.score - fixture.score) <= 0.02,
      `score drift for ${JSON.stringify(fixture.text.slice(0, 60))}: python=${fixture.score} node=${result.score}`,
    );
  }
  assert.deepEqual(mismatches, []);
});

test("fixture set covers attacks and benign samples", () => {
  const decisions = new Set(fixtures.map((fixture) => fixture.decision));
  assert.ok(decisions.has("allow"));
  assert.ok(decisions.has("review") || decisions.has("block"));
});
