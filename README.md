# PhishGuard

<div align="center">
  <img src="icons/icon128.png" alt="PhishGuard icon" width="96" />

  **A lightweight browser extension for identifying suspicious phishing indicators in real time.**
</div>

## Overview

PhishGuard analyzes the website in the active browser tab and displays a risk score in a popup. It combines a small offline blacklist with browser-side heuristic checks for suspicious domains, insecure password forms, cross-origin form actions, and misleading link text.

The extension is dependency-free and runs entirely in the browser. It does not collect browsing data or send page information to a remote service.

## Features

- Real-time page analysis with no external API calls
- Risk score from **0–100** and low, medium, or high risk levels
- Action badge on the toolbar for quick visual feedback
- Detailed explanations for each detected indicator
- Static demo blacklist for commonly used malicious domains
- Manifest V3 implementation for Chromium-based browsers

## Risk Levels

| Level | Score | Action badge |
| --- | ---: | --- |
| Low | 0–29 | Green / no text |
| Medium | 30–59 | Orange `?` |
| High | 60–100 | Red `!` |

## Detection Signals

| Signal | Points | Description |
| --- | ---: | --- |
| Blacklisted domain | 100 | Exact or subdomain match against the built-in blacklist |
| Raw IP hostname | 25 | Page is hosted at an IPv4 address instead of a domain |
| Punycode domain | 25 | Hostname contains `xn--`, indicating encoded internationalized characters |
| Suspicious TLD | 10 | Hostname uses an included high-risk top-level domain |
| Brand impersonation | 30 | A major brand name appears in a non-official hostname |
| Insecure password form | 20 | Password field is present on a non-HTTPS page |
| Cross-origin form action | 25 | Form submits to a domain different from the page hostname |
| Misleading link text | Up to 15 | Visible domain text does not match the link destination |

Scores are capped at 100. The heaviest signal determines the strongest risk category, and multiple signals can raise the score together.

## Installation

### Chrome

1. Clone or download this repository.
2. Open `chrome://extensions/`.
3. Enable **Developer mode**.
4. Click **Load unpacked**.
5. Select the project directory.
6. Pin PhishGuard from the browser toolbar.

### Microsoft Edge

1. Clone or download this repository.
2. Open `edge://extensions/`.
3. Enable **Developer mode**.
4. Click **Load unpacked**.
5. Select the project directory.

After installation, open any normal webpage and click the PhishGuard icon to view its analysis.

## How It Works

1. `content.js` runs in the active page and collects heuristic signals such as hostname, protocol, forms, and links.
2. `background.js` receives those signals and calculates the risk score.
3. The service worker stores one result per tab and updates the toolbar badge.
4. `popup.js` requests the result for the active tab and renders the score and reasons.

## Project Structure

```text
PhishGuard/
├── manifest.json       # Manifest V3 extension configuration
├── background.js       # Scoring engine and tab result storage
├── content.js          # Page signal collection
├── popup.html          # Popup layout
├── popup.css           # Popup styling
├── popup.js            # Popup rendering and tab lookup
├── icons/              # Extension icons
└── README.md
```

## Development

PhishGuard uses plain HTML, CSS, and JavaScript with no build step.

To make changes:

1. Edit the source files.
2. Open the browser extensions page.
3. Click **Reload** for PhishGuard.
4. Reload the page you want to analyze and reopen the popup.

Useful places to customize the extension:

- `background.js`: blacklist entries and scoring weights
- `content.js`: detected signals and page inspection logic
- `popup.css`: popup appearance
- `manifest.json`: extension metadata and permissions

## Privacy and Limitations

PhishGuard is a defensive heuristic tool, not a complete anti-phishing service.

- It is fully client-side and stores analysis results only in memory.
- Results disappear when the service worker restarts or the browser session closes.
- The blacklist is static and will not update automatically.
- Heuristic results are not proof of malicious intent.
- False positives are possible, especially for suspicious TLDs or brand names.
- Always verify the address bar and the destination of sensitive links before entering credentials.

## Browser Compatibility

Designed for Chromium-based browsers that support Manifest V3, including Google Chrome and Microsoft Edge.
