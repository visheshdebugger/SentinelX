// SentinelX contentScript.js
// Final Launch Calibrated Version

console.log("SentinelX Scanner Active");

// Configurable score penalties and bonuses — adjust these to tune scanner sensitivity
// Positive values are bonuses (increase score), negative are penalties (decrease score)
const SCORE_CONFIG = {
  // Bonuses
  trustedDomainBonus: 6, // Trusted domain bonus
  httpsBonus: 4, // HTTPS usage bonus

  // Penalties
  noHTTPSPenalty: 25, // Website not using HTTPS
  passwordOnInsecurePenalty: 30, // Password form on insecure page
  brandImpersonationPenalty: 22, // Domain imitates known brand
  typosquattingPenalty: 28, // Typosquatting brand imitation
  suspiciousTldPenalty: 12, // Suspicious domain ending
  longDomainPenalty: 6, // Unusually long domain name
  manyNumbersPenalty: 10, // Too many numbers in domain
  manyHyphensPenalty: 8, // Multiple hyphens in domain
  riskyContentPenalty: 18, // Risky content keywords detected
  piracyPenalty: 50, // Piracy/suspicious download style site (score capped)
  hiddenIframePenalty: 10, // Hidden iframe detected
  redirectPenalty: 10, // Suspicious redirect URL pattern
  autoRedirectPenalty: 12, // Automatic page redirect detected
};

// Backward-compatible wrapper functions
function applyPenalty(score, amount) {
  return score - Number(amount || 0);
}
function applyBonus(score, amount) {
  return score + Number(amount || 0);
}
function clamp(score) {
  return Math.max(0, Math.min(100, score));
}

const trustedDomains = [
  "google",
  "amazon",
  "github",
  "microsoft",
  "wikipedia",
  "openai",
  "reddit",
  "apple",
  "myntra",
  "flipkart",
  "adobe",
  "spotify",
  "youtube",
  "pinterest",
  "facebook",
  "instagram",
  "linkedin",
  "netflix",
];

const protectedBrands = [
  "google",
  "amazon",
  "paypal",
  "microsoft",
  "apple",
  "facebook",
  "instagram",
  "netflix",
  "openai",
  "youtube",
  "linkedin",
  "reddit",
];

const suspiciousTlds = [".xyz", ".top", ".click", ".shop", ".buzz", ".info"];

// Normalizes common leet substitutions for domain comparison.
// Removed @→a replacement to prevent false normalizations that could
// cause incorrect typosquatting detection.
function normalizeDomain(text) {
  return text
    .toLowerCase()
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/3/g, "e")
    .replace(/5/g, "s")
    .replace(/7/g, "t");
}

function uniqueFindings(findings) {
  const seen = new Set();
  return findings.filter((item) => {
    if (seen.has(item.text)) return false;
    seen.add(item.text);
    return true;
  });
}

chrome.runtime.onMessage.addListener((request, sendResponse) => {
  if (request.type !== "SCAN_PAGE") return;

  try {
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

    const normalizedHost = normalizeDomain(hostLower);
    const isHttps = location.protocol === "https:";

    const data = {
      url: location.href,
      title: document.title || location.hostname,
      hostname: hostLower,
      forms: document.querySelectorAll("form").length,
      inputs: document.querySelectorAll("input").length,
      passwords: document.querySelectorAll('input[type="password"]').length,
      scripts: document.querySelectorAll("script").length,
      links: document.querySelectorAll("a").length,
      iframes: document.querySelectorAll("iframe").length,
    };

    const pageText = (
      document.body?.innerText ||
      document.documentElement?.innerText ||
      ""
    )
      .slice(0, 6000)
      .toLowerCase();

    let score = 92;
    const findings = [];

    // Fixed: Use exact/endsWith matching instead of includes() to prevent
    // false positives like "my-microsoft-site.com" matching "microsoft"
    const isTrusted = trustedDomains.some(
      (name) => hostLower === name || hostLower.endsWith(`.${name}`),
    );
    const looksLikeBrand =
      !isTrusted &&
      protectedBrands.some((name) =>
        hostLower === name || hostLower.endsWith(`.${name}`),
      );
    const typoBrand =
      !isTrusted &&
      protectedBrands.some(
        (name) => normalizedHost === name || normalizedHost.endsWith(`.${name}`),
      );

    const suspiciousHits = (
      pageText.match(
        /free download|watch free|stream free|casino|xxx|mod apk|crack/g,
      ) || []
    ).length;

    const hasSuspiciousTld = suspiciousTlds.some((tld) =>
      hostLower.endsWith(tld),
    );
    const hasLongDomain = hostLower.length > 28;
    const hasManyNumbers = (hostLower.match(/[0-9]/g) || []).length >= 4;
    const hasManyHyphens = (hostLower.match(/-/g) || []).length >= 2;

    // Domain only piracy detector (fixed false positives)
    const isPiracyStyle = /hdhub|torrent|1337x|yts|rarbg|fmovies/.test(
      hostLower,
    );

    if (isTrusted) score = applyBonus(score, SCORE_CONFIG.trustedDomainBonus);
    if (isHttps) score = applyBonus(score, SCORE_CONFIG.httpsBonus);
    else {
      score = applyPenalty(score, SCORE_CONFIG.noHTTPSPenalty);
      findings.push({ text: "Website not using HTTPS", severity: "high" });
    }

    if (!isHttps && data.passwords > 0) {
      score = applyPenalty(score, SCORE_CONFIG.passwordOnInsecurePenalty);
      findings.push({
        text: "Password form on insecure page",
        severity: "high",
      });
    }

    if (looksLikeBrand) {
      score = applyPenalty(score, SCORE_CONFIG.brandImpersonationPenalty);
      findings.push({ text: "Domain imitates known brand", severity: "high" });
    }

    if (typoBrand) {
      score = applyPenalty(score, SCORE_CONFIG.typosquattingPenalty);
      findings.push({
        text: "Typosquatting brand imitation domain detected",
        severity: "high",
      });
    }

    if (hasSuspiciousTld) {
      score = applyPenalty(score, SCORE_CONFIG.suspiciousTldPenalty);
      findings.push({
        text: "Suspicious domain ending detected",
        severity: "medium",
      });
    }

    if (hasLongDomain) {
      score = applyPenalty(score, SCORE_CONFIG.longDomainPenalty);
      findings.push({ text: "Unusually long domain name", severity: "low" });
    }

    if (hasManyNumbers) {
      score = applyPenalty(score, SCORE_CONFIG.manyNumbersPenalty);
      findings.push({ text: "Too many numbers in domain", severity: "medium" });
    }

    if (hasManyHyphens) {
      score = applyPenalty(score, SCORE_CONFIG.manyHyphensPenalty);
      findings.push({ text: "Multiple hyphens in domain", severity: "medium" });
    }

    if (suspiciousHits >= 2) {
      score = applyPenalty(score, SCORE_CONFIG.riskyContentPenalty);
      findings.push({
        text: "Risky content keywords detected",
        severity: "medium",
      });
    }

    if (isPiracyStyle) {
      score = Math.min(score, 40);
      findings.push({
        text: "Piracy / suspicious download style site detected",
        severity: "high",
      });
    }

    document.querySelectorAll("iframe").forEach((frame) => {
      try {
        const style = getComputedStyle(frame);
        if (
          style.display === "none" ||
          style.visibility === "hidden" ||
          frame.width == 0 ||
          frame.height == 0
        ) {
          score = applyPenalty(score, SCORE_CONFIG.hiddenIframePenalty);
          findings.push({ text: "Hidden iframe detected", severity: "medium" });
        }
      } catch (error) {}
    });

    if (document.querySelector('meta[http-equiv="refresh"]')) {
      score = applyPenalty(score, SCORE_CONFIG.autoRedirectPenalty);
      findings.push({
        text: "Automatic page redirect detected",
        severity: "medium",
      });
    }

    if (
      /redirect=|url=|next=|target=/.test(location.href.toLowerCase()) &&
      !isTrusted
    ) {
      score = applyPenalty(score, SCORE_CONFIG.redirectPenalty);
      findings.push({
        text: "Suspicious redirect URL pattern detected",
        severity: "medium",
      });
    }

    const finalFindings = uniqueFindings(findings);

    // Launch calibration bands
    if (isTrusted) {
      score = Math.max(score, 82);
      score = Math.min(score, 98);
    } else {
      score = Math.min(score, 90);
    }

    // Free gaming / ad-heavy sites should not appear elite trust
    if (
      /games|play|arcade|freegames|html5/.test(hostLower + pageText) &&
      !isTrusted
    ) {
      score = Math.min(score, 82);
    }

    score = clamp(score);

    const criticalRisk = finalFindings.some(
      (item) =>
        item.text.includes("Typosquatting") ||
        item.text.includes("Domain imitates known brand") ||
        item.text.includes("Password form on insecure") ||
        item.text.includes("Piracy"),
    );

    const mediumCount = finalFindings.filter(
      (item) => item.severity === "medium",
    ).length;

    let confidenceLabel = "Caution";
    let confidenceEmoji = "⚠";

    if (score >= 78 && !criticalRisk && mediumCount <= 2) {
      confidenceLabel = "Trusted";
      confidenceEmoji = "✅";
    } else if (score < 50 || criticalRisk) {
      confidenceLabel = "Dangerous";
      confidenceEmoji = "🚨";
    }

    chrome.runtime.sendMessage({ type: "UPDATE_BADGE", score });

    sendResponse({
      ...data,
      findings: finalFindings,
      score,
      confidenceLabel,
      confidenceEmoji,
    });
  } catch (error) {
    console.error("SentinelX Scan Error:", error);
    sendResponse({
      url: location.href,
      title: document.title || location.hostname,
      findings: [],
      score: 50,
      confidenceLabel: "Caution",
      confidenceEmoji: "⚠",
    });
  }
});

window.addEventListener("load", () => {
  setTimeout(() => {
    let quickScore = location.protocol === "https:" ? 85 : 65;
    if (document.querySelectorAll('input[type="password"]').length > 0)
      quickScore -= 10;
    if (document.querySelectorAll("iframe").length > 3) quickScore -= 8;
    if (document.querySelectorAll("script").length > 20) quickScore -= 8;
    chrome.runtime.sendMessage({
      type: "UPDATE_BADGE",
      score: clamp(quickScore),
    });
  }, 1500);
});

document.addEventListener("focusin", (event) => {
  const target = event.target;
  if (target.tagName === "INPUT" && target.type === "password") {
    if (location.protocol !== "https:") {
      if (document.getElementById("sentinelxWarn")) return;
      const banner = document.createElement("div");
      banner.id = "sentinelxWarn";
      banner.innerText = "⚠ SentinelX: This page may be unsafe for passwords.";
      Object.assign(banner.style, {
        position: "fixed",
        top: "15px",
        right: "15px",
        zIndex: "999999",
        background: "#ff3b30",
        color: "white",
        padding: "12px 16px",
        borderRadius: "12px",
        fontSize: "14px",
        fontWeight: "600",
        boxShadow: "0 6px 18px rgba(0,0,0,0.25)",
      });
      document.body.appendChild(banner);
      setTimeout(() => banner.remove(), 5000);
    }
  }
});
