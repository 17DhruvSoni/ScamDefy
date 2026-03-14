/**
 * apiService.js — ScamDefy Centralized API Service
 *
 * FREE API STRATEGY:
 * ─────────────────────────────────────────────────────────────────
 * ✅ URLHaus (abuse.ch)      — 100% FREE, NO KEY, best malware/phishing DB
 * ✅ ThreatFox (abuse.ch)    — 100% FREE, NO KEY, IOC lookup
 * ✅ Google Safe Browsing    — FREE key (get in 2 min, 10k req/day)
 * ✅ Google Gemini           — FREE key (get in 1 min at aistudio.google.com)
 * ✅ IPQualityScore          — FREE key (5000 req/month free tier)
 * ✅ VirusTotal              — FREE key (500 req/day free tier), OPTIONAL
 *
 * 📋 TO CONFIGURE API KEYS:
 *   Edit config.js and fill in your free API keys (see instructions there)
 *   Keys are optional — system works with just URLHaus + ThreatFox (completely free)
 * ─────────────────────────────────────────────────────────────────
 */

// ─── IMPORT CONFIG ────────────────────────────────────────────────────────────
import { CONFIG, ensureInit, get } from "../env/config.js";

// ─── BACKEND URL (FastAPI on Render — for voice detection) ────────────────────
// Loaded dynamically at runtime

// ─── FETCH HELPER ─────────────────────────────────────────────────────────────
async function safeFetch(url, options = {}, fallbackValue = null) {
    try {
        // Enforce a strict 5-second timeout down from 15 seconds to prevent stalling the parallel scan pipeline
        const response = await fetch(url, {
            ...options,
            signal: AbortSignal.timeout(5000),
        });
        if (!response.ok) {
            console.warn(`[ScamDefy] API call failed: ${response.status} — ${url.split('?')[0]}`);
            return fallbackValue;
        }
        return await response.json();
    } catch (err) {
        if (err.name === 'TimeoutError') {
            console.warn(`[ScamDefy] API timeout: ${url.split('?')[0]}`);
        } else {
            console.warn(`[ScamDefy] Fetch error: ${err.message}`);
        }
        return fallbackValue;
    }
}

// ═════════════════════════════════════════════════════════════════════════════
//  ❶ URLHAUS (abuse.ch) — 100% FREE, NO API KEY NEEDED
//  Largest open malware/phishing URL database. Updated every ~5 min.
// ═════════════════════════════════════════════════════════════════════════════

/**
 * Check a URL against URLHaus malware database.
 * Completely free — no API key, no rate limit for lookups.
 * @param {string} url
 * @returns {Promise<{isThreat: boolean, threatType: string|null, source: string}>}
 */
export async function checkURLHaus(url) {
    const body = new URLSearchParams({ url });
    const result = await safeFetch(
        "https://urlhaus-api.abuse.ch/v1/url/",
        {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: body.toString(),
        },
        null
    );

    if (result && result.query_status === "is_online") {
        return {
            isThreat: true,
            threatType: result.tags ? result.tags.join(", ") : (result.threat || "malware"),
            urlStatus: result.url_status,
            firstSeen: result.date_added,
            source: "URLHaus (abuse.ch)",
        };
    }

    if (result && result.query_status === "is_offline") {
        // Was in database but now offline — still suspicious (score bump but no hard block)
        return {
            isThreat: false,
            wasListed: true,
            threatType: result.tags ? result.tags.join(", ") : null,
            source: "URLHaus (abuse.ch) — previously listed",
        };
    }

    // "no_results", 401, or error → not in database or threat unverified
    return { isThreat: false, threatType: null, source: "URLHaus (abuse.ch)" };
}

// ═════════════════════════════════════════════════════════════════════════════
//  ❷ THREATFOX (abuse.ch) — 100% FREE, NO API KEY NEEDED
//  IOC (Indicator of Compromise) lookup database.
// ═════════════════════════════════════════════════════════════════════════════

/**
 * Look up a domain or URL on ThreatFox IOC database.
 * Free, no key required.
 * @param {string} hostname
 * @returns {Promise<{isMalicious: boolean, malwareFamily: string|null, source: string}>}
 */
export async function checkThreatFox(hostname) {
    const body = JSON.stringify({ query: "search_ioc", search_term: hostname });

    const result = await safeFetch(
        "https://threatfox-api.abuse.ch/api/v1/",
        {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body,
        },
        null
    );

    if (result && result.query_status === "ok" && result.data && Array.isArray(result.data) && result.data.length > 0) {
        const entry = result.data[0];
        return {
            isMalicious: true,
            malwareFamily: entry.malware_printable || entry.malware || null,
            iocType: entry.ioc_type || null,
            confidence: entry.confidence_level || null,
            source: "ThreatFox (abuse.ch)",
        };
    }

    return { isMalicious: false, malwareFamily: null, source: "ThreatFox (abuse.ch)" };
}

// ═════════════════════════════════════════════════════════════════════════════
//  ❸ GOOGLE SAFE BROWSING — FREE KEY (10,000 req/day free tier)
//  Skipped automatically if no key is set.
// ═════════════════════════════════════════════════════════════════════════════

/**
 * Check URL against Google Safe Browsing (requires free API key).
 * Get your free key: https://console.cloud.google.com → "Safe Browsing API"
 * @param {string} url
 * @returns {Promise<{isThreat: boolean, threatType: string|null, source: string}>}
 */
export async function checkGoogleSafeBrowsing(url) {
    await ensureInit();
    const key = get('GOOGLE_SAFE_BROWSING_KEY');
    if (!key) {
        return { isThreat: false, threatType: null, source: "Google Safe Browsing (no key)" };
    }

    const body = {
        client: { clientId: "scamdefy", clientVersion: "1.0.0" },
        threatInfo: {
            threatTypes: [
                "MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            platformTypes: ["ANY_PLATFORM"],
            threatEntryTypes: ["URL"],
            threatEntries: [{ url }],
        },
    };

    const result = await safeFetch(
        `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${key}`,
        { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) },
        null
    );

    if (result && result.matches && result.matches.length > 0) {
        return {
            isThreat: true,
            threatType: result.matches[0].threatType,
            source: "Google Safe Browsing",
        };
    }
    return { isThreat: false, threatType: null, source: "Google Safe Browsing" };
}

// ═════════════════════════════════════════════════════════════════════════════
//  ❹ IPQUALITYSCORE — FREE KEY (5,000 req/month free tier)
//  Get free key: https://www.ipqualityscore.com/create-account
//  Skipped automatically if no key is set.
// ═════════════════════════════════════════════════════════════════════════════

/**
 * Get domain reputation from IPQualityScore.
 * @param {string} url
 */
export async function checkIPQualityScore(url) {
    await ensureInit();
    const key = get('IPQUALITYSCORE_KEY');
    if (!key) {
        return {
            riskScore: 0, domainAge: 9999, isMalicious: false,
            isSuspicious: false, isNewDomain: false, country: "Unknown",
            source: "IPQualityScore (no key — skipped)",
        };
    }

    const encodedUrl = encodeURIComponent(url);
    const result = await safeFetch(
        `https://www.ipqualityscore.com/api/json/url/${key}/${encodedUrl}?strictness=0`,
        {},
        null
    );

    if (result && result.success) {
        return {
            riskScore: result.risk_score || 0,
            domainAge: result.domain_age || 9999,
            isMalicious: result.malware || result.phishing || false,
            isSuspicious: result.suspicious || false,
            isNewDomain: (result.domain_age || 9999) < 30,
            country: result.country_code || "Unknown",
            source: "IPQualityScore",
        };
    }
    return {
        riskScore: 0, domainAge: 9999, isMalicious: false,
        isSuspicious: false, isNewDomain: false, country: "Unknown",
        source: "IPQualityScore",
    };
}

// ═════════════════════════════════════════════════════════════════════════════
//  ❺ VIRUSTOTAL — FREE KEY (500 req/day, OPTIONAL)
//  Skipped automatically if no key is set.
// ═════════════════════════════════════════════════════════════════════════════

/**
 * Scan URL with VirusTotal (optional, requires free key).
 * @param {string} url
 */
export async function checkVirusTotal(url) {
    await ensureInit();
    const key = get('VIRUSTOTAL_KEY');
    if (!key) {
        return { maliciousCount: 0, totalEngines: 0, harmless: 0, source: "VirusTotal (no key — skipped)" };
    }

    const submitResult = await safeFetch(
        "https://www.virustotal.com/api/v3/urls",
        {
            method: "POST",
            headers: {
                "x-apikey": key,
                "Content-Type": "application/x-www-form-urlencoded",
            },
            body: `url=${encodeURIComponent(url)}`,
        },
        null
    );

    if (!submitResult || !submitResult.data) {
        return { maliciousCount: 0, totalEngines: 0, harmless: 0, source: "VirusTotal" };
    }

    await new Promise(resolve => setTimeout(resolve, 2000));

    // Use the ID from submission response
    const analysisId = submitResult.data.id;
    const report = await safeFetch(
        `https://www.virustotal.com/api/v3/analyses/${analysisId}`,
        { headers: { "x-apikey": key } },
        null
    );

    if (report?.data?.attributes?.stats) {
        const s = report.data.attributes.stats;
        return {
            maliciousCount: s.malicious || 0,
            totalEngines: (s.malicious || 0) + (s.harmless || 0) + (s.undetected || 0),
            harmless: s.harmless || 0,
            source: "VirusTotal",
        };
    }
    return { maliciousCount: 0, totalEngines: 0, harmless: 0, source: "VirusTotal" };
}

// ═════════════════════════════════════════════════════════════════════════════
//  ❻ GEMINI AI EXPLANATION — FREE KEY (aistudio.google.com/app/apikey)
//  Falls back gracefully if no key.
// ═════════════════════════════════════════════════════════════════════════════

/**
 * Generate scam explanation via Gemini (free key from AI Studio).
 * @param {string} prompt
 * @returns {Promise<string>}
 */
export async function generateScamExplanation(prompt) {
    await ensureInit();
    const key = get('GEMINI_API_KEY');
    if (!key) {
        console.warn("[ScamDefy] Gemini API Key is missing. Check .env or settings.");
        return null;
    }

    // Diagnostic Log (Safe: only first 6 chars)
    console.log(`[ScamDefy] Using Gemini API Key starting with: ${key.substring(0, 6)}...`);

    const body = {
        contents: [{ parts: [{ text: prompt }] }],
        generationConfig: { 
            temperature: 0.2, 
            maxOutputTokens: 600, 
            topP: 0.8,
            responseMimeType: "application/json"
        },
    };

    const result = await safeFetch(
        `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key=${key}`,
        { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) },
        null
    );

    if (!result || !result.candidates?.[0]?.content?.parts?.[0]?.text) {
        console.error("[ScamDefy] Gemini API Error:", result || "No response");
        return null;
    }

    return result.candidates[0].content.parts[0].text;
}

// ═════════════════════════════════════════════════════════════════════════════
//  ❼ VOICE DEEPFAKE BACKEND (FastAPI on Render)
// ═════════════════════════════════════════════════════════════════════════════

/**
 * Send audio chunk to backend for HuggingFace deepfake detection.
 * @param {Blob} audioBlob
 */
export async function detectVoiceDeepfake(audioBlob) {
    await ensureInit();
    const url = get('BACKEND_URL');
    
    const formData = new FormData();
    formData.append("audio", audioBlob, "chunk.webm");

    const result = await safeFetch(
        `${url}/voice-detect`,
        { method: "POST", body: formData },
        null
    );

    if (result) {
        return {
            isDeepfake: result.label === "FAKE" || result.is_deepfake === true,
            confidence: result.confidence || 0,
            label: result.label || "UNKNOWN",
            source: "HuggingFace Voice Model",
        };
    }
    return { isDeepfake: false, confidence: 0, label: "UNKNOWN", source: "HuggingFace Voice Model" };
}

// ═════════════════════════════════════════════════════════════════════════════
//  LEGACY COMPATIBILITY (PhishTank replaced by URLHaus due to CORS blocks)
// ═════════════════════════════════════════════════════════════════════════════
/** @deprecated PhishTank blocks CORS from extensions. Use checkURLHaus instead. */
export async function checkPhishTank() {
    return { isPhishing: false, source: "PhishTank (disabled — CORS blocked)" };
}
