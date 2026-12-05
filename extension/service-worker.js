(function (root, factory) {
  const exported = factory();
  if (typeof module === "object" && module.exports) module.exports = exported;
  root.OpenPassBackground = exported;
  const api = root.browser || root.chrome;
  if (api && api.runtime && api.runtime.onConnect) {
    exported.createBackground(api).start();
  }
})(globalThis, function () {
  "use strict";

  const HOST = "com.openpass.native";
  const POPUP_PORT = "openpass-popup";

  function exactKeys(value, keys) {
    if (!value || typeof value !== "object" || Array.isArray(value)) return false;
    const actual = Object.keys(value).sort();
    return actual.length === keys.length && actual.every((key, index) => key === keys[index]);
  }

  function activeTab(api) {
    return api.tabs.query({ active: true, currentWindow: true }).then(function (tabs) {
      if (!Array.isArray(tabs) || tabs.length !== 1) throw new Error("tab");
      const tab = tabs[0];
      if (!tab || !Number.isInteger(tab.id) || typeof tab.url !== "string") throw new Error("tab");
      const url = new URL(tab.url);
      if (url.protocol !== "https:" || url.username || url.password || url.hostname.endsWith(".")) {
        throw new Error("origin");
      }
      return { id: tab.id, origin: url.origin };
    });
  }

  function assertSameActiveTab(api, expected) {
    return activeTab(api).then(function (current) {
      if (current.id !== expected.id || current.origin !== expected.origin) throw new Error("changed");
      if (typeof api.tabs.get === "function") {
        return api.tabs.get(expected.id).then(function (tab) {
          if (!tab || typeof tab.url !== "string" || new URL(tab.url).origin !== expected.origin) {
            throw new Error("changed");
          }
          return current;
        });
      }
      return current;
    });
  }

  function sanitizeCandidates(response) {
    if (!response || response.ok !== true || !Array.isArray(response.candidates) ||
        response.candidates.length > 64 || !exactKeys(response, ["candidates", "ok"])) {
      throw new Error("response");
    }
    return response.candidates.map(function (candidate) {
      if (!exactKeys(candidate, ["id", "name", "ticket", "username"])) throw new Error("response");
      if ([candidate.id, candidate.ticket].some(function (value) {
        return typeof value !== "string" || !/^[0-9a-f-]{36}$/i.test(value);
      }) || typeof candidate.name !== "string" || typeof candidate.username !== "string" ||
          !candidate.name || candidate.name.length > 1024 || candidate.username.length > 1024) {
        throw new Error("response");
      }
      return {
        ticket: candidate.ticket,
        id: candidate.id,
        name: candidate.name,
        username: candidate.username
      };
    });
  }

  function createBackground(api) {
    function start() {
      api.runtime.onConnect.addListener(function (popup) {
        const expectedPopupURL = api.runtime.getURL("popup.html");
        if (popup.name !== POPUP_PORT || !popup.sender || popup.sender.id !== api.runtime.id ||
            popup.sender.tab || popup.sender.url !== expectedPopupURL) {
          popup.disconnect();
          return;
        }
        let nativePort = null;
        let pending = null;
        let candidates = [];
        let candidatesTab = null;
        let selected = false;
        let closed = false;

        function post(message) {
          if (closed) return;
          try { popup.postMessage(message); } catch (_) {}
        }

        function fail(code) {
          pending = null;
          post({ type: "error", code: code });
        }

        function connectNative() {
          if (nativePort) return nativePort;
          nativePort = api.runtime.connectNative(HOST);
          nativePort.onMessage.addListener(onNativeMessage);
          nativePort.onDisconnect.addListener(function () {
            nativePort = null;
            if (!closed && pending) fail("unavailable");
          });
          return nativePort;
        }

        function finishFetch(response, request) {
          pending = null;
          if (!exactKeys(response, ["ok", "password"]) || response.ok !== true ||
              typeof response.password !== "string") {
            fail("selection_required");
            return;
          }
          assertSameActiveTab(api, request.tab).then(function () {
            return api.scripting.executeScript({
              target: { tabId: request.tab.id, frameIds: [0] },
              files: ["content.js"]
            });
          }).then(function () {
            return assertSameActiveTab(api, request.tab);
          }).then(function () {
            return api.tabs.sendMessage(request.tab.id, {
              type: "openpass-fill",
              origin: request.tab.origin,
              username: request.candidate.username,
              password: response.password
            }, { frameId: 0 });
          }).then(function (result) {
            if (!result || result.ok !== true) throw new Error("fill");
            post({ type: "filled" });
          }).catch(function () {
            post({ type: "error", code: "tab_changed" });
          });
        }

        function onNativeMessage(response) {
          const request = pending;
          if (!request) return;
          if (request.kind === "candidates") {
            pending = null;
            try {
              candidates = sanitizeCandidates(response);
              candidatesTab = request.tab;
              selected = false;
              post({ type: "candidates", origin: request.tab.origin, candidates: candidates });
            } catch (_) {
              candidates = [];
              candidatesTab = null;
              fail("unavailable");
            }
            return;
          }
          if (request.kind === "fetch") finishFetch(response, request);
        }

        async function requestCandidates(message) {
          if (!exactKeys(message, ["type"])) {
            fail("invalid_request");
            return;
          }
          candidates = [];
          candidatesTab = null;
          selected = false;
          pending = null;
          try {
            const tab = await activeTab(api);
            pending = { kind: "candidates", tab: tab };
            connectNative().postMessage({ method: "candidates", origin: tab.origin });
          } catch (_) {
            fail("unsupported_origin");
          }
        }

        async function requestFetch(message) {
          if (!exactKeys(message, ["id", "ticket", "type"]) || selected || pending) {
            fail("selection_required");
            return;
          }
          const candidate = candidates.find(function (item) {
            return item.id === message.id && item.ticket === message.ticket;
          });
          if (!candidate) {
            fail("selection_required");
            return;
          }
          selected = true;
          try {
            const tab = await activeTab(api);
            if (!candidatesTab || tab.id !== candidatesTab.id || tab.origin !== candidatesTab.origin) {
              throw new Error("changed");
            }
            pending = { kind: "fetch", tab: tab, candidate: candidate };
            connectNative().postMessage({ method: "fetch", ticket: candidate.ticket, id: candidate.id });
          } catch (_) {
            pending = null;
            fail("tab_changed");
          }
        }

        popup.onMessage.addListener(function (message) {
          if (!message || typeof message.type !== "string") {
            fail("invalid_request");
          } else if (message.type === "candidates") {
            requestCandidates(message);
          } else if (message.type === "fetch") {
            requestFetch(message);
          } else {
            fail("invalid_request");
          }
        });
        popup.onDisconnect.addListener(function () {
          closed = true;
          pending = null;
          candidates = [];
          candidatesTab = null;
          if (nativePort) nativePort.disconnect();
          nativePort = null;
        });
      });
    }

    return { start: start };
  }

  return {
    HOST: HOST,
    POPUP_PORT: POPUP_PORT,
    activeTab: activeTab,
    sanitizeCandidates: sanitizeCandidates,
    createBackground: createBackground
  };
});
