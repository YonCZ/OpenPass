"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const root = path.resolve(__dirname, "..");

test("independent visual fixture uses local popup styles and brand assets", () => {
  const html = fs.readFileSync(path.join(root, "visual.html"), "utf8");
  const script = fs.readFileSync(path.join(root, "visual.js"), "utf8");
  for (const reference of html.matchAll(/(?:href|src)="([^"]+)"/g)) {
    assert.equal(/^https?:/.test(reference[1]), false);
    assert.equal(fs.existsSync(path.join(root, reference[1])), true, reference[1]);
  }
  for (const state of ["candidates", "empty", "long", "error", "denied"]) {
    assert.equal(state === "candidates" || script.includes(`"${state}"`), true);
  }
  assert.equal(/fixture-password|OPENPASS-CANARY/.test(script), false);
});
