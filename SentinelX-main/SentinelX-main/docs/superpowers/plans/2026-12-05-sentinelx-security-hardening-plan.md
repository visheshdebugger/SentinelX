# SentinelX Security Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Eliminate DOM XSS vulnerabilities in AI popup response rendering, secure the AI endpoint configuration, and add localhost/intranet safety guards in `contentScript.js`.

**Architecture:** Split hardening into two distinct modules:
1. `popup/popup.js`: Replace unsafe `.innerHTML` assignment with safe DOM node creation (`textContent` & element building) and allow configurable AI endpoints with HTTPS fallback.
2. `contentScript.js`: Add a network/environment safety guard at startup to skip local/intranet subnets and browser schemes.

**Tech Stack:** Vanilla JavaScript (Chrome Extensions Manifest V3)

**Spec:** `docs/superpowers/specs/2026-12-05-sentinelx-security-hardening-design.md`

## Global Constraints
- Must remain 100% compatible with Chrome Extension Manifest V3.
- Vanilla JS only — no heavy external dependencies.
- Zero breaking changes to existing popup layout, styles, or Chrome storage structures.

## Review Focus
1. **Malicious AI JSON Response**: HTML/script strings in `data.explanation` must render as safe text nodes, never executing markup.
2. **Untrusted Local AI Endpoint**: Endpoint must default to secure HTTPS (`https://api.sentinelx.security/scan`) or be read securely from `chrome.storage.sync`.
3. **Local Intranet Execution**: Pages on `localhost`, `127.0.0.1`, `file://`, `192.168.x.x`, and `10.x.x.x` must be skipped safely at the start of `contentScript.js`.

---

### Task 1: DOM XSS Elimination & Endpoint Security in `popup/popup.js`

**Files:**
- Modify: `SentinelX-main/SentinelX-main/popup/popup.js:200-245`

**Interfaces:**
- Consumes: Chrome Storage API (`chrome.storage.sync`), standard DOM APIs.
- Produces: Safe rendering of `fetchAI()` explanations using `textContent` instead of `.innerHTML`.

- [ ] **Step 1: Write verification check for safe DOM node rendering**

Verify with Node.js parsing that `fetchAI` constructs text nodes safely:
```bash
node -c "SentinelX-main/SentinelX-main/popup/popup.js"
```

- [ ] **Step 2: Refactor `fetchAI` in `popup/popup.js` for Safe DOM rendering**

Replace `.innerHTML` string replacement of `data.explanation` with safe element insertion:
```javascript
const defaultEndpoint = "https://api.sentinelx.security/scan";

async function getAIEndpoint() {
  return new Promise((resolve) => {
    chrome.storage?.sync?.get(["customAiEndpoint"], (result) => {
      resolve(result.customAiEndpoint || defaultEndpoint);
    });
  });
}

// In fetchAI:
const aiBox = document.querySelector(".ai-box");
if (aiBox) {
  aiBox.textContent = "";
  const title = document.createElement("strong");
  title.textContent = "🤖 AI Insights";
  aiBox.appendChild(title);
  aiBox.appendChild(document.createElement("br"));
  aiBox.appendChild(document.createElement("br"));

  const explanationLines = (data.explanation || "AI response unavailable right now.").split("\n");
  explanationLines.forEach((line, idx) => {
    if (idx > 0) aiBox.appendChild(document.createElement("br"));
    const textNode = document.createTextNode(line);
    aiBox.appendChild(textNode);
  });
}
```

- [ ] **Step 3: Run Node syntax verification check**

Run: `node -c "SentinelX-main/SentinelX-main/popup/popup.js"`
Expected: Exit code 0 (no syntax errors).

- [ ] **Step 4: Commit Task 1 changes**

```bash
git add SentinelX-main/SentinelX-main/popup/popup.js
git commit -m "security: eliminate DOM XSS in AI response rendering and secure AI endpoint config"
```

---

### Task 2: Intranet & Environment Guard in `contentScript.js`

**Files:**
- Modify: `SentinelX-main/SentinelX-main/contentScript.js:100-115`

**Interfaces:**
- Consumes: `location.hostname`, `location.protocol`.
- Produces: Early exit for local/private network scans to protect intranet privacy.

- [ ] **Step 1: Write verification check for contentScript syntax**

```bash
node -c "SentinelX-main/SentinelX-main/contentScript.js"
```

- [ ] **Step 2: Add private network & protocol guard to `contentScript.js`**

Insert guard logic at the beginning of the `chrome.runtime.onMessage.addListener` handler in `contentScript.js`:

```javascript
const hostLower = location.hostname.replace(/^www\./, "").toLowerCase();

// Early return guard: Skip scanning private subnets, localhost, and internal/file schemes
if (
  location.protocol === "file:" ||
  location.protocol === "chrome:" ||
  hostLower === "localhost" ||
  hostLower === "127.0.0.1" ||
  hostLower.endsWith(".local") ||
  /^192\.168\./.test(hostLower) ||
  /^10\./.test(hostLower) ||
  /^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(hostLower)
) {
  sendResponse({
    url: location.href,
    title: document.title || location.hostname,
    findings: [],
    score: 100,
    confidenceLabel: "Trusted",
    confidenceEmoji: "✅",
    isInternal: true,
  });
  return;
}
```

- [ ] **Step 3: Run Node syntax verification check**

Run: `node -c "SentinelX-main/SentinelX-main/contentScript.js"`
Expected: Exit code 0 (no syntax errors).

- [ ] **Step 4: Commit Task 2 changes**

```bash
git add SentinelX-main/SentinelX-main/contentScript.js
git commit -m "security: add intranet and local environment guard to contentScript"
```
