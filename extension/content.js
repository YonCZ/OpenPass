(function (root, factory) {
  const exported = factory();
  if (typeof module === "object" && module.exports) module.exports = exported;
  const runtime = root.browser && root.browser.runtime ? root.browser.runtime : root.chrome && root.chrome.runtime;
  if (runtime && root.window === root && root.top === root && !root.__openPassContentInstalled) {
    root.__openPassContentInstalled = true;
    runtime.onMessage.addListener(function (message, sender, sendResponse) {
      if (!message || message.type !== "openpass-fill" || sender.id !== runtime.id) return false;
      sendResponse({ ok: exported.fill(root.document, root.location, message) });
      return false;
    });
  }
})(globalThis, function () {
  "use strict";

  function setValue(input, value) {
    const view = input.ownerDocument.defaultView;
    const prototype = view.HTMLInputElement.prototype;
    const descriptor = Object.getOwnPropertyDescriptor(prototype, "value");
    if (descriptor && descriptor.set) descriptor.set.call(input, value);
    else input.value = value;
    input.dispatchEvent(new view.Event("input", { bubbles: true }));
    input.dispatchEvent(new view.Event("change", { bubbles: true }));
  }

  function usable(input) {
    return input && !input.disabled && !input.readOnly && input.type !== "hidden";
  }

  function usernameField(password) {
    const form = password.form;
    if (!form) return null;
    return form.querySelector('input[autocomplete="username"], input[autocomplete="email"], input[type="email"], input[name*="user" i], input[name*="email" i], input[type="text"]');
  }

  function fill(document, location, message) {
    if (!document || !location || location.protocol !== "https:" || location.origin !== message.origin ||
        typeof message.password !== "string" || typeof message.username !== "string") return false;
    const password = document.querySelector('input[type="password"]');
    if (!usable(password)) return false;
    const username = message.username ? usernameField(password) : null;
    if (username && usable(username)) setValue(username, message.username);
    setValue(password, message.password);
    return true;
  }

  return { fill: fill };
});
