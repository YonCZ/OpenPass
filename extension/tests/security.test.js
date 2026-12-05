"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const { prepareUnpackedDev } = require("../../native-messaging/prepare-unpacked-dev.js");
const { event, fixture, port, candidates } = require("./helpers.js");

async function settle(context) {
  for (let index = 0; index < 6; index += 1) await context.tick();
}

test("content-script and arbitrary runtime ports cannot query or fetch", async () => {
  const context = fixture();
  const content = port("openpass-popup", {
    id: "test-extension",
    url: "https://example.com/page",
    tab: { id: 7 }
  });
  context.api.runtime.onConnect.emit(content);
  assert.equal(content.disconnected, true);
  content.onMessage.emit({ type: "candidates" });
  const arbitrary = port("openpass-content", {
    id: "test-extension",
    url: "chrome-extension://test-extension/content.js"
  });
  context.api.runtime.onConnect.emit(arbitrary);
  assert.equal(arbitrary.disconnected, true);
  assert.equal(context.nativePorts.length, 0);
  assert.equal(context.api.runtime.onMessage, undefined, "the worker accepts popup ports only");
});

test("candidate responses are scoped, bounded, and redacted by schema", () => {
  const { sanitizeCandidates } = require("../service-worker.js");
  const secret = "candidate-secret-canary";
  assert.throws(() => sanitizeCandidates({
    ok: true,
    candidates: [{ ticket: "22222222-2222-4222-8222-222222222222", id: "11111111-1111-4111-8111-111111111111", name: "Login", username: "dev", password: secret }]
  }));
  assert.throws(() => sanitizeCandidates({ ok: true, candidates: Array(65).fill(candidates().candidates[0]) }));
  const output = sanitizeCandidates(candidates());
  assert.deepEqual(Object.keys(output[0]).sort(), ["id", "name", "ticket", "username"]);
  assert.equal(JSON.stringify(output).includes(secret), false);
});

test("malformed native responses never leak values into popup errors", async () => {
  const context = fixture();
  const popup = context.openPopup();
  popup.receive({ type: "candidates" });
  await settle(context);
  context.nativePorts[0].onMessage.emit({
    ok: true,
    candidates: [{ ticket: "22222222-2222-4222-8222-222222222222", id: "11111111-1111-4111-8111-111111111111", name: "Login", username: "dev", password: "do-not-leak" }]
  });
  await settle(context);
  assert.equal(popup.messages.at(-1).type, "error");
  assert.equal(JSON.stringify(popup.messages).includes("do-not-leak"), false);

  popup.receive({ type: "candidates" });
  await settle(context);
  context.nativePorts[0].onMessage.emit({ ok: false, error: "limit_exceeded" });
  await settle(context);
  assert.equal(popup.messages.at(-1).type, "error");
  assert.equal(popup.messages.at(-1).code, "unavailable");
});

test("manifest and source contain no broad host grants, page-load autofill, or secret persistence", () => {
  const root = path.resolve(__dirname, "..");
  const manifest = JSON.parse(fs.readFileSync(path.join(root, "manifest.json"), "utf8"));
  assert.equal(manifest.key, undefined, "the source extension has no fixed unpacked identity");
  assert.equal(manifest.browser_specific_settings, undefined, "release signing owns the publisher identity");
  assert.deepEqual(manifest.permissions.sort(), ["activeTab", "nativeMessaging", "scripting"]);
  assert.equal(manifest.host_permissions, undefined);
  assert.equal(manifest.content_scripts, undefined);
  assert.deepEqual(Object.values(manifest.background).includes("service-worker.js"), true);
  for (const filename of ["service-worker.js", "popup.js", "content.js"]) {
    const source = fs.readFileSync(path.join(root, filename), "utf8");
    assert.equal(/localStorage|sessionStorage|storage\.local|console\.|debugger/.test(source), false, filename);
    assert.equal(/addEventListener\(["'](?:load|DOMContentLoaded)/.test(source), false, filename);
  }
  const content = fs.readFileSync(path.join(root, "content.js"), "utf8");
  assert.equal(/sendMessage|connectNative|runtime\.connect/.test(content), false, "content scripts cannot initiate vault work");
});

test("production manifests deny access until actual signed publisher IDs are configured", () => {
  const root = path.resolve(__dirname, "../..");
  const chromium = JSON.parse(fs.readFileSync(path.join(root, "native-messaging/com.openpass.native.chromium.json"), "utf8"));
  const firefox = JSON.parse(fs.readFileSync(path.join(root, "native-messaging/com.openpass.native.firefox.json"), "utf8"));
  assert.deepEqual(chromium.allowed_origins, []);
  assert.deepEqual(firefox.allowed_extensions, []);
  assert.equal(JSON.stringify(chromium).includes("*"), false);
  assert.equal(JSON.stringify(firefox).includes("*"), false);
});

test("unpacked development overrides are deterministic and keep private keys out of generated data", () => {
  const temporary = fs.mkdtempSync(path.join(os.tmpdir(), "openpass-unpacked-test-"));
  const outputRoot = path.join(temporary, "generated");
  const keyPath = path.join(temporary, "private", "chromium.pem");
  const first = prepareUnpackedDev({ outputRoot, keyPath });
  const privateKey = fs.readFileSync(keyPath);
  const second = prepareUnpackedDev({ outputRoot, keyPath });
  assert.equal(second.extensionID, first.extensionID);
  assert.deepEqual(fs.readFileSync(keyPath), privateKey);
  assert.equal(keyPath.startsWith(outputRoot + path.sep), false);
  assert.match(first.extensionID, /^[a-p]{32}$/);

  const manifest = JSON.parse(fs.readFileSync(path.join(outputRoot, "extension/manifest.json"), "utf8"));
  assert.equal(typeof manifest.key, "string");
  assert.equal(manifest.browser_specific_settings.gecko.id, second.firefoxID);
  const chromium = JSON.parse(fs.readFileSync(path.join(outputRoot, "com.openpass.native.chromium.json"), "utf8"));
  const firefox = JSON.parse(fs.readFileSync(path.join(outputRoot, "com.openpass.native.firefox.json"), "utf8"));
  assert.deepEqual(chromium.allowed_origins, ["chrome-extension://" + first.extensionID + "/"]);
  assert.deepEqual(firefox.allowed_extensions, [second.firefoxID]);
  assert.equal(JSON.stringify(manifest).includes("PRIVATE KEY"), false);
  assert.equal(fs.readFileSync(path.resolve(__dirname, "../../.gitignore"), "utf8")
    .includes("/native-messaging/.unpacked-dev/"), true);
  fs.rmSync(temporary, { recursive: true, force: true });
});
