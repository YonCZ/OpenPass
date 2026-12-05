(function () {
  "use strict";

  const state = new URLSearchParams(location.search).get("state") || "candidates";
  const title = document.getElementById("status-title");
  const detail = document.getElementById("status-detail");
  const list = document.getElementById("candidates");
  const retry = document.getElementById("retry");
  const fixtures = [
    { name: "Development console", username: "developer@example.com" },
    { name: "Staging administrator", username: "staging-admin@example.com" }
  ];
  if (state === "long") {
    fixtures[0] = {
      name: "An exceptionally long development environment account name that wraps without clipping or hiding its purpose",
      username: "a-very-long-developer-address-for-layout-testing@an-unusually-long-development-domain.example.com"
    };
  }
  function row(account) {
    const item = document.createElement("li");
    const button = document.createElement("button");
    button.className = "candidate";
    button.type = "button";
    const name = document.createElement("span");
    name.className = "candidate-name";
    name.textContent = account.name;
    const username = document.createElement("span");
    username.className = "candidate-username";
    username.textContent = account.username;
    button.append(name, username);
    item.append(button);
    list.append(item);
  }
  if (state === "empty") {
    title.textContent = "No accounts for this site";
    detail.textContent = "No granted login matches this exact HTTPS origin.";
    list.hidden = true;
    retry.hidden = false;
  } else if (state === "error") {
    title.textContent = "OpenPass could not load accounts";
    detail.textContent = "The native host is unavailable or returned an invalid response. Check the host connection and try again.";
    list.hidden = true;
    retry.hidden = false;
  } else if (state === "denied") {
    title.textContent = "Access denied";
    detail.textContent = "Unlock the vault or review the exact grant for this site, then check again.";
    list.hidden = true;
    retry.hidden = false;
  } else {
    fixtures.forEach(row);
    if (state === "long") detail.textContent = "2 accounts match this site.";
  }
})();
