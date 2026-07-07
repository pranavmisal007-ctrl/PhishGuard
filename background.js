// background.js
// This is a service worker: it has no DOM access, and Chrome can kill/restart
// it at any time to save memory. That's why results are kept in a Map keyed
// by tabId rather than a long-lived variable — it's fine if it's lost on
// browser restart, since analysis simply re-runs on the next page load.

// --- Static blacklist for demo purposes -----------------------------------
// In a real product this would be a live lookup against something like
// Google Safe Browsing, refreshed periodically. Hardcoding a few known-bad
// domains here keeps this project fully offline and dependency-free.
const BLACKLIST = ["paypa1.com", "secure-login-update.com", "amaz0n-verify.com"];

// --- Scoring weights ---------------------------------------------------
// Each signal contributes points toward a 0-100 score. Weights are rough
// judgment calls, not derived from real phishing data — a blacklist hit is
// treated as conclusive (100), while a single soft signal like a suspicious
// TLD only nudges the score a little on its own.
const WEIGHTS = {
  blacklisted: 100,
  isIpHost: 25,
  isPunycode: 25,
  suspiciousTld: 10,
  brandImpersonation: 30,
  passwordFieldInsecure: 20,
  crossOriginFormAction: 25,
  linkMismatch: 15, // capped regardless of how many links mismatch
};

const tabResults = new Map();

function computeScore(signals) {
  const reasons = [];
  let score = 0;

  const isBlacklisted = BLACKLIST.some(
    (bad) => signals.hostname === bad || signals.hostname.endsWith("." + bad)
  );
  if (isBlacklisted) {
    score += WEIGHTS.blacklisted;
    reasons.push("Domain matches a known phishing blacklist entry");
  }

  if (signals.isIpHost) {
    score += WEIGHTS.isIpHost;
    reasons.push("Site is addressed by raw IP instead of a domain name");
  }

  if (signals.isPunycode) {
    score += WEIGHTS.isPunycode;
    reasons.push("Domain uses punycode encoding (possible lookalike characters)");
  }

  if (signals.suspiciousTld) {
    score += WEIGHTS.suspiciousTld;
    reasons.push("Domain uses a top-level domain commonly abused for phishing");
  }

  if (signals.brandImpersonation) {
    score += WEIGHTS.brandImpersonation;
    reasons.push(
      `Hostname references "${signals.brandImpersonation}" but is not that brand's real domain`
    );
  }

  if (signals.forms.hasPasswordField && signals.protocol === "http:") {
    score += WEIGHTS.passwordFieldInsecure;
    reasons.push("Password field present on a non-HTTPS page");
  }

  if (signals.forms.hasCrossOriginAction) {
    score += WEIGHTS.crossOriginFormAction;
    reasons.push("A form submits data to a different domain than the page itself");
  }

  if (signals.links.mismatchedCount > 0) {
    score += Math.min(WEIGHTS.linkMismatch, signals.links.mismatchedCount * 5);
    reasons.push(
      `${signals.links.mismatchedCount} link(s) show one domain as text but point to another`
    );
  }

  score = Math.min(score, 100);

  let level = "low";
  if (score >= 60) level = "high";
  else if (score >= 30) level = "medium";

  return { score, level, reasons, hostname: signals.hostname, url: signals.url };
}

function badgeFor(level) {
  switch (level) {
    case "high":
      return { text: "!", color: "#DC2626" };
    case "medium":
      return { text: "?", color: "#D97706" };
    default:
      return { text: "", color: "#16A34A" };
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "PHISHGUARD_SIGNALS" && sender.tab && sender.tab.id != null) {
    const result = computeScore(message.signals);
    tabResults.set(sender.tab.id, result);
    const badge = badgeFor(result.level);
    chrome.action.setBadgeText({ text: badge.text, tabId: sender.tab.id });
    chrome.action.setBadgeBackgroundColor({ color: badge.color, tabId: sender.tab.id });
    return; // no response needed
  }

  if (message.type === "PHISHGUARD_GET_RESULT") {
    const tabId = message.tabId;
    sendResponse(tabResults.get(tabId) || null);
    return true; // keep the message channel open for async sendResponse
  }
});

// Clean up stored results when a tab closes, to avoid unbounded memory growth.
chrome.tabs.onRemoved.addListener((tabId) => {
  tabResults.delete(tabId);
});
