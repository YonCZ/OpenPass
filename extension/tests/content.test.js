"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { fill } = require("../content.js");

function documentFixture() {
  const events = [];
  class Event {
    constructor(type, options) { this.type = type; this.bubbles = options.bubbles; }
  }
  class HTMLInputElement {}
  Object.defineProperty(HTMLInputElement.prototype, "value", {
    get() { return this.storedValue || ""; },
    set(value) { this.storedValue = value; }
  });
  const view = { Event, HTMLInputElement };
  const username = Object.assign(new HTMLInputElement(), {
    type: "text",
    disabled: false,
    readOnly: false,
    dispatchEvent(event) { events.push(["username", event.type]); }
  });
  const password = Object.assign(new HTMLInputElement(), {
    type: "password",
    disabled: false,
    readOnly: false,
    form: { querySelector() { return username; } },
    dispatchEvent(event) { events.push(["password", event.type]); }
  });
  const document = {
    defaultView: view,
    querySelector(selector) {
      if (selector !== 'input[type="password"]') throw new Error("unexpected selector");
      return password;
    }
  };
  username.ownerDocument = document;
  password.ownerDocument = document;
  return { document, username, password, events };
}

test("content fills username and password only for an exact top-level HTTPS origin", () => {
  const fixture = documentFixture();
  const message = { origin: "https://example.com", username: "dev@example.test", password: "fixture-password" };
  assert.equal(fill(fixture.document, { protocol: "https:", origin: "https://example.com" }, message), true);
  assert.equal(fixture.username.value, message.username);
  assert.equal(fixture.password.value, message.password);
  assert.deepEqual(fixture.events.map((entry) => entry[0]), ["username", "username", "password", "password"]);
});

test("content rejects cross-origin, HTTP, and non-user message shapes without filling", () => {
  for (const testCase of [
    { location: { protocol: "https:", origin: "https://attacker.example" }, origin: "https://example.com" },
    { location: { protocol: "http:", origin: "http://example.com" }, origin: "http://example.com" }
  ]) {
    const fixture = documentFixture();
    assert.equal(fill(fixture.document, testCase.location, {
      origin: testCase.origin,
      username: "dev@example.test",
      password: "must-not-fill"
    }), false);
    assert.equal(fixture.username.value, "");
    assert.equal(fixture.password.value, "");
  }
});
