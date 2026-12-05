(function () {
  "use strict";

  const runtime = globalThis.browser && globalThis.browser.runtime ? globalThis.browser.runtime : globalThis.chrome.runtime;
  const title = document.getElementById("status-title");
  const detail = document.getElementById("status-detail");
  const origin = document.getElementById("origin");
  const list = document.getElementById("candidates");
  const retry = document.getElementById("retry");
  const progress = document.getElementById("progress");
  const port = runtime.connect({ name: "openpass-popup" });
  let loading = true;

  function state(heading, explanation, options) {
    const settings = options || {};
    title.textContent = heading;
    detail.textContent = explanation;
    list.hidden = !settings.candidates;
    progress.hidden = !settings.loading;
    retry.hidden = !settings.retry;
    loading = Boolean(settings.loading);
    if (settings.focus !== false) title.focus({ preventScroll: true });
  }

  function error(code) {
    const states = {
      denied: ["Access denied", "Unlock the vault or review the exact grant for this site, then check again."],
      unsupported_origin: ["This page cannot be filled", "OpenPass fills only HTTPS pages with an exact account match."],
      tab_changed: ["This tab changed", "No account was filled. Return to the original page or check again on this page."],
      selection_required: ["Choose an account again", "This selection expired or was already used. Request a new account list."],
      locked: ["OpenPass is locked", "Unlock the vault, then check again."]
    };
    const text = states[code] || ["OpenPass could not load accounts", "The native host is unavailable or returned an invalid response. Check the host connection and try again."];
    const canRetry = code !== "unsupported_origin";
    state(text[0], text[1], { retry: canRetry });
  }

  function requestCandidates() {
    if (loading) return;
    list.replaceChildren();
    origin.hidden = true;
    state("Checking this site", "Looking for accounts you granted to OpenPass.", { loading: true, focus: false });
    port.postMessage({ type: "candidates" });
  }

  function selectCandidate(candidate, buttons) {
    if (loading) return;
    buttons.forEach(function (button) { button.disabled = true; });
    state("Filling the selected account", "OpenPass is checking the tab again before filling it.", { loading: true });
    port.postMessage({ type: "fetch", ticket: candidate.ticket, id: candidate.id });
  }

  function showCandidates(message) {
    origin.textContent = message.origin;
    origin.hidden = false;
    list.replaceChildren();
    if (message.candidates.length === 0) {
      state("No accounts for this site", "No granted login matches this exact HTTPS origin.", { retry: true });
      return;
    }
    const buttons = message.candidates.map(function (candidate) {
      const item = document.createElement("li");
      const button = document.createElement("button");
      button.type = "button";
      button.className = "candidate";
      const name = document.createElement("span");
      name.className = "candidate-name";
      name.textContent = candidate.name;
      const username = document.createElement("span");
      username.className = "candidate-username";
      username.textContent = candidate.username || "No username saved";
      button.append(name, username);
      button.setAttribute("aria-label", "Fill " + candidate.name + (candidate.username ? ", " + candidate.username : ""));
      button.addEventListener("click", function () { selectCandidate(candidate, buttons); });
      item.append(button);
      list.append(item);
      return button;
    });
    list.addEventListener("keydown", function (event) {
      const current = buttons.indexOf(document.activeElement);
      if (current < 0) return;
      let next = current;
      if (event.key === "ArrowDown") next = (current + 1) % buttons.length;
      else if (event.key === "ArrowUp") next = (current - 1 + buttons.length) % buttons.length;
      else if (event.key === "Home") next = 0;
      else if (event.key === "End") next = buttons.length - 1;
      else return;
      event.preventDefault();
      buttons[next].focus();
    });
    state("Choose an account", message.candidates.length + (message.candidates.length === 1 ? " account matches this site." : " accounts match this site."), { candidates: true, focus: false });
    buttons[0].focus({ preventScroll: true });
  }

  port.onMessage.addListener(function (message) {
    if (!message || typeof message.type !== "string") return;
    if (message.type === "candidates" && typeof message.origin === "string" && Array.isArray(message.candidates)) {
      loading = false;
      showCandidates(message);
    } else if (message.type === "error" && typeof message.code === "string") {
      loading = false;
      error(message.code);
    } else if (message.type === "filled") {
      loading = false;
      list.replaceChildren();
      state("Account filled", "The selected login was filled in the top frame of this tab.", {});
    }
  });
  port.onDisconnect.addListener(function () {
    if (loading) {
      loading = false;
      error("unavailable");
    }
  });
  retry.addEventListener("click", requestCandidates);
  port.postMessage({ type: "candidates" });
})();
