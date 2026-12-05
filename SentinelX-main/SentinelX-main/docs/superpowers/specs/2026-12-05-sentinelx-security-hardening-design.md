# Design Document: SentinelX Security Hardening & Modularization

## Intent and Why
SentinelX currently has critical security vulnerabilities:
1. Hardcoded plaintext `http://localhost:3000/scan` endpoint allowing local telemetry leakage.
2. DOM XSS risk in `popup.js` via `.innerHTML` injection of AI explanations.
3. Unrestricted `<all_urls>` script execution and scanning on internal networks/localhost.

By adopting **Approach B (Modular Security & API Wrapper)**, we modularize the fixes into clean, testable components without breaking existing functionality or risking regressions.

---

## Goals, Non-Goals, and Anti-Goals
- **Goals**:
  - Secure the AI communication layer with configurable endpoints (defaulting to secure HTTPS or fallback settings) and safe DOM rendering (preventing XSS).
  - Add robust environment and intranet safety checks in `contentScript.js`.
  - Maintain 100% backward compatibility with popup rendering, badge updates, and history persistence.
- **Non-Goals**:
  - Rewriting the entire extension UI framework.
  - Adding complex backend authentication token generation unless configured.
- **Anti-Goals**:
  - Introducing dependencies on external libraries (like jQuery or heavy sanitizers) — keep vanilla JS lightweight and robust.

---

## Constraints
- Must remain fully compatible with Chrome Extension Manifest V3.
- Must not break existing popup styling or scan history storage.

---

## Approaches Considered
1. **Inline Patching**: Quick, but mixes concerns and leaves code monolithic.
2. **Modular Security & API Wrapper (Chosen)**: Separates AI client config/sanitization from UI rendering and adds explicit content script guards.

---

## Detailed Design of Modules

### 1. Secure AI Client Module (`popup/aiClient.js` or integrated cleanly into `popup/popup.js`)
- **Config Management**: Load AI endpoint from `chrome.storage.sync` with fallback to a secure default (`https://api.sentinelx.security/scan` or configurable).
- **DOM XSS Elimination**: Replace `.innerHTML` injection of AI responses with safe DOM text node construction (`textContent` / paragraph node splitting).

### 2. Intranet & Environment Guard (`contentScript.js`)
- Add an early return guard in `contentScript.js` to skip scanning or injecting warnings on `localhost`, `127.0.0.1`, `file://`, and private IP ranges.

---

## Verification Plan
1. Validate syntax of all modified files using Node.js (`node -c`).
2. Verify that AI response rendering correctly populates text without executing markup.
3. Verify that local network/localhost pages are skipped gracefully by the content script.
