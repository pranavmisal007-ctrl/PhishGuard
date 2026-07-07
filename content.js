// content.js
// Runs inside the actual webpage. Its ONLY job is to LOOK at the page and
// collect raw facts (signals). It does NOT decide if the page is risky —
// that decision happens in background.js. Keeping "observe" and "judge"
// separate means the scoring logic can change later without touching this file.

(function () {
  const signals = {
    url: location.href,
    hostname: location.hostname,
    protocol: location.protocol,
    isIpHost: false,
    isPunycode: false,
    suspiciousTld: false,
    brandImpersonation: null,
    forms: {
      hasPasswordField: false,
      hasCrossOriginAction: false,
    },
    links: {
      mismatchedCount: 0,
    },
  };

  // ---------- 1. Is the site addressed by raw IP instead of a domain? ----------
  // Legitimate sites almost always use a domain name. A raw IP in the address
  // bar is unusual enough on its own to be a mild red flag.
  const IP_REGEX = /^(\d{1,3}\.){3}\d{1,3}$/;
  signals.isIpHost = IP_REGEX.test(signals.hostname);

  // ---------- 2. Punycode (lookalike character) domains ----------
  // Browsers encode non-ASCII domain characters (e.g. Cyrillic "а") using an
  // "xn--" prefix. Attackers use lookalike letters to register domains that
  // *look* identical to a real brand's domain. "xn--" in the hostname is a
  // simple, reliable way to catch this trick.
  signals.isPunycode = signals.hostname.includes("xn--");

  // ---------- 3. Suspicious top-level domains ----------
  // These specific TLDs are cheap/free to register and are disproportionately
  // abused for throwaway phishing sites. This is not proof of anything by
  // itself, so it only ever contributes a small amount to the final score.
  const SUSPICIOUS_TLDS = [".tk", ".ml", ".ga", ".cf", ".gq", ".top"];
  signals.suspiciousTld = SUSPICIOUS_TLDS.some((tld) => signals.hostname.endsWith(tld));

  // ---------- 4. Brand impersonation ----------
  // Flags when a well-known brand name shows up inside the hostname, but the
  // hostname is NOT that brand's real domain (e.g. "paypal-secure-login.com").
  const BRAND_DOMAINS = {
    paypal: "paypal.com",
    google: "google.com",
    microsoft: "microsoft.com",
    apple: "apple.com",
    amazon: "amazon.com",
    facebook: "facebook.com",
    netflix: "netflix.com",
  };
  for (const [brand, officialDomain] of Object.entries(BRAND_DOMAINS)) {
    const hostnameMentionsBrand = signals.hostname.toLowerCase().includes(brand);
    const isOfficialDomain =
      signals.hostname === officialDomain || signals.hostname.endsWith("." + officialDomain);
    if (hostnameMentionsBrand && !isOfficialDomain) {
      signals.brandImpersonation = brand;
      break;
    }
  }

  // ---------- 5 & 6. Form checks ----------
  // A password field is the single biggest thing worth protecting on a page.
  // A form that hands that data off to a DIFFERENT domain than the one shown
  // in the address bar is one of the clearest phishing tells there is.
  const forms = document.querySelectorAll("form");
  forms.forEach((form) => {
    if (form.querySelector('input[type="password"]')) {
      signals.forms.hasPasswordField = true;
    }
    const action = form.getAttribute("action");
    if (action) {
      try {
        const actionUrl = new URL(action, location.href);
        if (actionUrl.hostname && actionUrl.hostname !== signals.hostname) {
          signals.forms.hasCrossOriginAction = true;
        }
      } catch (e) {
        // malformed action attribute, ignore
      }
    }
  });

  // ---------- 7. Link text vs. real destination mismatch ----------
  // Classic trick: a link's visible text reads "yourbank.com" but the actual
  // href points somewhere else entirely. Checked on the first 200 links only,
  // so one heavy page can't slow the page down.
  const DOMAIN_TEXT_REGEX = /([a-z0-9-]+\.)+[a-z]{2,}/i;
  const anchors = Array.from(document.querySelectorAll("a[href]")).slice(0, 200);
  anchors.forEach((a) => {
    const text = a.textContent.trim();
    try {
      const hrefUrl = new URL(a.getAttribute("href"), location.href);
      const textLooksLikeDomain = DOMAIN_TEXT_REGEX.test(text);
      if (textLooksLikeDomain) {
        const textDomainMatch = text.match(DOMAIN_TEXT_REGEX)[0].toLowerCase();
        if (!hrefUrl.hostname.toLowerCase().includes(textDomainMatch)) {
          signals.links.mismatchedCount++;
        }
      }
    } catch (e) {
      // malformed href, ignore
    }
  });

  // Send collected signals to the background service worker for scoring.
  chrome.runtime.sendMessage({ type: "PHISHGUARD_SIGNALS", signals });
})();
