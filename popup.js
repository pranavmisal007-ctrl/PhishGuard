// popup.js
// Runs only while the popup is open. Has no direct access to the page or
// the background's internal state — it has to ASK for the result.

function render(result) {
  const hostnameEl = document.getElementById("hostname");
  const badgeEl = document.getElementById("riskBadge");
  const meterFillEl = document.getElementById("meterFill");
  const scoreLabelEl = document.getElementById("scoreLabel");
  const reasonsListEl = document.getElementById("reasonsList");
  const reasonsEmptyEl = document.getElementById("reasonsEmpty");
  const statusLineEl = document.getElementById("statusLine");

  if (!result) {
    statusLineEl.textContent =
      "No data yet for this page. Try reloading the tab, then reopen this popup.";
    return;
  }

  hostnameEl.textContent = result.hostname;
  scoreLabelEl.textContent = `Score: ${result.score} / 100`;
  meterFillEl.style.width = `${result.score}%`;

  badgeEl.classList.remove("low", "medium", "high");
  badgeEl.classList.add(result.level);
  badgeEl.textContent =
    result.level === "high"
      ? "HIGH RISK"
      : result.level === "medium"
      ? "MEDIUM RISK"
      : "LOW RISK";
  meterFillEl.style.background =
    result.level === "high" ? "#dc2626" : result.level === "medium" ? "#d97706" : "#16a34a";

  if (result.reasons.length === 0) {
    reasonsEmptyEl.style.display = "block";
    reasonsListEl.innerHTML = "";
  } else {
    reasonsEmptyEl.style.display = "none";
    reasonsListEl.innerHTML = "";
    result.reasons.forEach((reason) => {
      const li = document.createElement("li");
      li.textContent = reason;
      reasonsListEl.appendChild(li);
    });
  }

  statusLineEl.textContent = "Analysis complete for this page.";
}

chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
  const tab = tabs[0];
  if (!tab) return;
  chrome.runtime.sendMessage({ type: "PHISHGUARD_GET_RESULT", tabId: tab.id }, (result) => {
    render(result);
  });
});
