"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { fixture, candidates, ID, TICKET } = require("./helpers.js");

async function settle(context) {
  for (let index = 0; index < 8; index += 1) await context.tick();
}

test("icon-triggered popup uses the active tab origin and fills only after selection", async () => {
  const context = fixture();
  const { api, nativePorts } = context;
  assert.equal(nativePorts.length, 0, "no work happens on service-worker start");

  const popup = context.openPopup();
  assert.equal(nativePorts.length, 0, "opening a port alone does not query the vault");
  popup.receive({ type: "candidates" });
  await settle(context);
  assert.equal(nativePorts.length, 1);
  assert.deepEqual(nativePorts[0].nativeRequests, [{ method: "candidates", origin: "https://example.com" }]);
  assert.equal(api.scripting.calls.length, 0);
  assert.equal(api.tabs.sent.length, 0);

  const secret = "fixture-password-never-a-real-secret";
  nativePorts[0].onMessage.emit(candidates());
  await settle(context);
  const candidateMessage = popup.messages.find((message) => message.type === "candidates");
  assert.deepEqual(candidateMessage.candidates, candidates().candidates);
  assert.equal(JSON.stringify(popup.messages).includes(secret), false);
  assert.equal(api.scripting.calls.length, 0);

  popup.receive({ type: "fetch", ticket: TICKET, id: ID });
  await settle(context);
  assert.equal(nativePorts[0].nativeRequests.length, 2, "no password request before account selection");
  assert.deepEqual(nativePorts[0].nativeRequests[1], { method: "fetch", ticket: TICKET, id: ID });
  assert.equal(api.scripting.calls.length, 0, "the host has not returned a password yet");

  nativePorts[0].onMessage.emit({ ok: true, password: secret });
  await settle(context);
  assert.equal(api.scripting.calls.length, 1);
  assert.deepEqual(api.scripting.calls[0], { target: { tabId: 7, frameIds: [0] }, files: ["content.js"] });
  assert.equal(api.tabs.sent[0].tabId, 7);
  assert.equal(api.tabs.sent[0].options.frameId, 0);
  assert.equal(api.tabs.sent[0].message.password, secret);
  assert.equal(popup.messages.at(-1).type, "filled");
  assert.equal(JSON.stringify(popup.messages).includes(secret), false, "password never reaches popup messages");
});

test("a ticket cannot trigger a second selection or fetch", async () => {
  const context = fixture();
  const popup = context.openPopup();
  popup.receive({ type: "candidates" });
  await settle(context);
  context.nativePorts[0].onMessage.emit(candidates());
  await settle(context);
  popup.receive({ type: "fetch", ticket: TICKET, id: ID });
  popup.receive({ type: "fetch", ticket: TICKET, id: ID });
  await settle(context);
  assert.equal(context.nativePorts[0].nativeRequests.filter((request) => request.method === "fetch").length, 1);
  assert.ok(popup.messages.some((message) => message.code === "selection_required"));

  context.nativePorts[0].onMessage.emit({ ok: true, password: "fixture" });
  await settle(context);
  popup.receive({ type: "fetch", ticket: TICKET, id: ID });
  await settle(context);
  assert.equal(context.nativePorts[0].nativeRequests.filter((request) => request.method === "fetch").length, 1);
});

test("popup messages cannot supply origins or forge an unlisted account", async () => {
  const context = fixture();
  const popup = context.openPopup();
  popup.receive({ type: "candidates", origin: "https://attacker.example" });
  await settle(context);
  assert.equal(context.nativePorts.length, 0);
  popup.receive({ type: "candidates" });
  await settle(context);
  context.nativePorts[0].onMessage.emit(candidates());
  await settle(context);

  popup.receive({ type: "fetch", ticket: "33333333-3333-4333-8333-333333333333", id: ID });
  popup.receive({ type: "fetch", ticket: TICKET, id: ID, origin: "https://attacker.example" });
  await settle(context);
  assert.equal(context.nativePorts[0].nativeRequests.filter((request) => request.method === "fetch").length, 0);
  assert.deepEqual(context.nativePorts[0].nativeRequests[0], { method: "candidates", origin: "https://example.com" });
});

test("tab changes are denied before fetch and again before injection", async () => {
  const beforeFetch = fixture();
  const firstPopup = beforeFetch.openPopup();
  firstPopup.receive({ type: "candidates" });
  await settle(beforeFetch);
  beforeFetch.nativePorts[0].onMessage.emit(candidates());
  await settle(beforeFetch);
  beforeFetch.api.tabs.current = { id: 8, url: "https://other.example/login" };
  firstPopup.receive({ type: "fetch", ticket: TICKET, id: ID });
  await settle(beforeFetch);
  assert.equal(beforeFetch.nativePorts[0].nativeRequests.length, 1, "no host fetch after tab identity changes");
  assert.equal(beforeFetch.api.scripting.calls.length, 0);

  const afterFetch = fixture();
  const secondPopup = afterFetch.openPopup();
  secondPopup.receive({ type: "candidates" });
  await settle(afterFetch);
  afterFetch.nativePorts[0].onMessage.emit(candidates());
  await settle(afterFetch);
  secondPopup.receive({ type: "fetch", ticket: TICKET, id: ID });
  await settle(afterFetch);
  afterFetch.api.tabs.current = { id: 9, url: "https://attacker.example/" };
  afterFetch.nativePorts[0].onMessage.emit({ ok: true, password: "must-not-be-injected" });
  await settle(afterFetch);
  assert.equal(afterFetch.api.scripting.calls.length, 0);
  assert.equal(afterFetch.api.tabs.sent.length, 0);
  assert.equal(JSON.stringify(secondPopup.messages).includes("must-not-be-injected"), false);
});
