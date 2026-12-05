"use strict";

function event() {
  const listeners = [];
  return {
    listeners: listeners,
    addListener(listener) { listeners.push(listener); },
    emit(...args) { return listeners.map((listener) => listener(...args)); }
  };
}

function port(name, sender) {
  return {
    name,
    sender,
    onMessage: event(),
    onDisconnect: event(),
    messages: [],
    nativeRequests: [],
    disconnected: false,
    postMessage(message) { this.messages.push(message); },
    disconnect() { this.disconnected = true; },
    receive(message) { this.onMessage.emit(message); }
  };
}

function fixture() {
  const nativePorts = [];
  const popupURL = "chrome-extension://test-extension/popup.html";
  const api = {
    runtime: {
      id: "test-extension",
      onConnect: event(),
      getURL(path) { return "chrome-extension://test-extension/" + path; },
      connectNative(name) {
        if (name !== "com.openpass.native") throw new Error("host");
        const native = port("native", null);
        native.postMessage = function (message) { this.nativeRequests.push(message); };
        native.disconnect = function () { this.disconnected = true; };
        nativePorts.push(native);
        return native;
      }
    },
    tabs: {
      current: { id: 7, url: "https://example.com/account/login?next=home" },
      async query() { return [this.current]; },
      async get(id) { return id === this.current.id ? this.current : null; },
      sent: [],
      async sendMessage(tabId, message, options) {
        this.sent.push({ tabId, message, options });
        return { ok: true };
      }
    },
    scripting: {
      calls: [],
      async executeScript(options) { this.calls.push(options); return [{}]; }
    }
  };
  const background = require("../service-worker.js").createBackground(api);
  background.start();
  return {
    api,
    nativePorts,
    openPopup() {
      const popup = port("openpass-popup", { id: "test-extension", url: popupURL });
      api.runtime.onConnect.emit(popup);
      return popup;
    },
    tick() { return new Promise((resolve) => setImmediate(resolve)); }
  };
}

const ID = "11111111-1111-4111-8111-111111111111";
const TICKET = "22222222-2222-4222-8222-222222222222";

function candidates() {
  return {
    ok: true,
    candidates: [{ ticket: TICKET, id: ID, name: "Development login", username: "dev@example.test" }]
  };
}

module.exports = { event, port, fixture, candidates, ID, TICKET };
