/**
 * scamExplainer.js — ScamDefy AI Scam Explanation Module
 *
 * Collects all risk signals from every detection module, builds a structured
 * prompt, calls Gemini via apiService.js, and returns a human-readable
 * explanation for the warning page.
 *
 * This is the "Scam Explainer" — our unique differentiating feature.
 */

import { generateScamExplanation } from '../api/apiService.js';

// ─── SCAM TYPE CLASSIFIER ──────────────────────────────────────────────────────

/**
 * Classify the type of scam based on detected signals.
 * @param {object} allSignals
 * @returns {string} scam type label
 */
function classifyScamType(allSignals) {
    const { urlResult = {}, phishingResult = {}, riskResult = {} } = allSignals;

    // Priority order — most specific first
    if (phishingResult.brandImpersonation && phishingResult.brandImpersonation.detected) {
        const brand = phishingResult.brandImpersonation.brand;
        const upperBrand = brand.charAt(0).toUpperCase() + brand.slice(1);
        return `${upperBrand} Impersonation Phishing`;
    }

    if (phishingResult.hasSuspiciousForm) {
        return 'Credential Harvesting Phishing';
    }

    if (urlResult.googleSafeBrowsing && urlResult.googleSafeBrowsing.threatType === 'MALWARE') {
        return 'Malware Distribution Site';
    }

    if (urlResult.googleSafeBrowsing && urlResult.googleSafeBrowsing.isThreat) {
        return 'Social Engineering / Phishing';
    }

    if (urlResult.phishTank && urlResult.phishTank.isPhishing) {
        return 'Known Phishing Site';
    }

    if (phishingResult.domainAgeRisk) {
        return 'Newly Registered Scam Domain';
    }

    const vtCount = allSignals.vtResult?.maliciousCount || 0;
    if (vtCount > 5) return 'Malicious Website';
    if (vtCount > 0) return 'Suspicious Website';

    return 'Suspicious Website';
}

// ─── PROMPT BUILDER ────────────────────────────────────────────────────────────

function buildExplanationPrompt({ url, allSignals }) {
    // Extract available context to feed into the AI
    const ipqs = allSignals.phishingResult?.ipqsData || {};
    const ageDays = ipqs.domainAge !== undefined ? ipqs.domainAge : 'unknown';
    const vtMatches = allSignals.vtResult?.maliciousCount || 0;
    
    return `You are ScamDefy, an AI-powered phishing and scam detection engine embedded in a browser extension. You analyze ANY website URL submitted to you — not just a predefined list. You must work universally across all websites, known or unknown.

CRITICAL RULE: Never hardcode specific domains as "safe" or "unsafe". 
Evaluate every URL fresh based on signals and patterns, not memory or allowlists.

═══════════════════════════════════════════════
STEP 1 — DOMAIN DECOMPOSITION
═══════════════════════════════════════════════
Given any URL, extract:
- Full URL
- Subdomain
- Registrable domain (THIS is who actually owns the domain)
- TLD
- Path

Always evaluate the REGISTRABLE DOMAIN for ownership signals.
Subdomains that contain brand names are NOT owned by that brand.

═══════════════════════════════════════════════
STEP 2 — DOMAIN AGE SIGNAL
═══════════════════════════════════════════════
Calculate age = today's date − registration date (in days).
Provided Domain Age for this URL: ${ageDays} days

Scoring:
  Age < 7 days    → +35 pts | 🔴 CRITICAL | "Newly registered domain"
  Age 7–30 days   → +20 pts | 🟠 HIGH     | "Very recently registered"
  Age 31–90 days  → +10 pts | 🟡 MODERATE | "Recently registered"
  Age > 90 days   → +0 pts  | 🟢 LOW      | "Established domain"
If unknown, add +10 pts (benefit of doubt removed).

═══════════════════════════════════════════════
STEP 3 — LOOKALIKE / BRAND IMPERSONATION SIGNAL
═══════════════════════════════════════════════
Apply these UNIVERSAL pattern detections that work for ANY brand:

3a. CHARACTER SUBSTITUTION: e.g. "paypa1.com" (0→o, 1→l/i, etc.) → MATCH
3b. HOMOGLYPH: Non-ASCII char in a domain → +25 pts | 🔴 CRITICAL
3c. SUBDOMAIN BRAND ABUSE: <brand>.<anything>.com → +30 pts
3d. HYPHEN ABUSE IN BRAND CONTEXT: 2+ hyphens with recognizable word → +20 pts
3e. KEYWORD PATTERN MATCHING: Flag domains with [login, secure, verify, account, update, confirm, banking, wallet, signin, auth, password, unlock, suspended, limited, alert, support, helpdesk, recover, validate, invoice, payment, refund, kyc, otp, aadhaar, pan, reward, prize, won, lucky, claim, free]
  1 kw → +10 pts | 2 kw → +20 pts | 3+ kw → +35 pts
3f. TLD SUSPICION: [.xyz, .top, .club, .online, .site, .live, .icu, .tk, .ml, .ga, .cf, .gq, .pro, .pw] → +10 pts each
3g. EXCESSIVE SUBDOMAIN DEPTH: > 3 subdomains deep → +15 pts

═══════════════════════════════════════════════
STEP 4 — URL PATH & PARAMETER SIGNALS
═══════════════════════════════════════════════
  - /login, /signin, /verify, /auth, /secure, /update, /confirm → +5 pts each
  - Encoded characters (%XX) in domain portion → +15 pts
  - Redirects via URL params (url=, redirect=, next=, return=) → +10 pts
  - Extremely long URLs (>100 chars) → +10 pts
  - Random-looking subdomains (8+ random chars) → +15 pts

═══════════════════════════════════════════════
STEP 5 — RISK SCORE CALCULATION
═══════════════════════════════════════════════
Sum all points from Steps 2–4. Also consider VirusTotal detections (${vtMatches} engines flagged this).

Final Risk Levels:
  0–15   → SAFE (Risk Score: Low)
  16–35  → SUSPICIOUS (Risk Score: Moderate)
  36–60  → HIGH RISK (Risk Score: High)
  61+    → CRITICAL (Risk Score: Critical) → Recommend BLOCK

═══════════════════════════════════════════════
STEP 6 — OUTPUT FORMAT
═══════════════════════════════════════════════
Always return in this exact JSON structure:
{
  "risk_level": "CRITICAL",
  "risk_score": 85,
  "registrable_domain": "actual owner domain",
  "domain_age_days": ${ageDays},
  "brand_impersonation": {
    "detected": true,
    "target_brand": "brand name or null",
    "technique": "technique or null"
  },
  "signals_triggered": [
    { "signal": "signal name", "points": 10, "severity": "HIGH" }
  ],
  "category": "category string",
  "recommendation": "BLOCK",
  "reason_summary": "1-2 sentence human-readable explanation of why this site is a threat and what harm it poses."
}

URL TO ANALYZE: ${url}

STRICTLY RETURN ONLY VALID JSON WITHOUT MARKDOWN BLOCKS (\`\`\`json).`;
}

// ─── FALLBACK EXPLANATIONS ─────────────────────────────────────────────────────

const FALLBACK_EXPLANATIONS = {
    'Credential Harvesting Phishing':
        'This is a credential theft scam — a fake website designed to steal your login details. The login form on this page sends your username and password to criminals, not to a legitimate service. Your account could be compromised immediately if you proceed.',
    'Malware Distribution Site':
        'This site attempts to install malicious software on your device. Visiting or downloading from it could give attackers access to your files, passwords, and sensitive data. Do not proceed.',
    'Known Phishing Site':
        'This URL is a verified phishing website listed in global threat databases. It is designed to trick you into giving away personal or financial information. Block and report this site.',
    DEFAULT:
        'This site has been flagged as dangerous by multiple AI security systems. It may attempt to steal your credentials, install malware, or defraud you. We strongly recommend you go back to safety.',
};

/**
 * Get a fallback explanation if AI fails.
 * @param {string} scamType
 * @returns {string}
 */
function getFallbackExplanation(scamType) {
    return FALLBACK_EXPLANATIONS[scamType] || FALLBACK_EXPLANATIONS.DEFAULT;
}

// ─── MAIN EXPLAINER FUNCTION ───────────────────────────────────────────────────

export async function explainScam(allSignals) {
    const { url = '' } = allSignals;
    
    // Fallback defaults
    let scamType = classifyScamType(allSignals);
    let riskLevel = allSignals.riskResult?.riskLevel || 'HIGH';
    let score = allSignals.riskResult?.score || 50;
    let reasons = allSignals.riskResult?.reasons || [];
    let explanation = getFallbackExplanation(scamType);
    let aiGenerated = false;

    // Build JSON prompt
    const prompt = buildExplanationPrompt({ url, allSignals });

    try {
        const aiResponseText = await generateScamExplanation(prompt);
        if (aiResponseText && aiResponseText.trim().length > 10) {
            
            // Clean markdown block wrappers if present
            let cleanJsonStr = aiResponseText.trim();
            if (cleanJsonStr.startsWith('```json')) cleanJsonStr = cleanJsonStr.replace(/^```json/, '');
            if (cleanJsonStr.startsWith('```')) cleanJsonStr = cleanJsonStr.replace(/^```/, '');
            if (cleanJsonStr.endsWith('```')) cleanJsonStr = cleanJsonStr.replace(/```$/, '');
            
            const aiData = JSON.parse(cleanJsonStr.trim());
            console.log('[ScamDefy] 🤖 AI JSON payload parsed:', aiData);

            // Override deterministic scores with AI scores
            scamType = aiData.category || scamType;
            explanation = aiData.reason_summary || explanation;
            riskLevel = aiData.risk_level || riskLevel;
            score = aiData.risk_score || score;
            aiGenerated = true;

            // Optional: Map signals into reasons array for UI
            if (aiData.signals_triggered && Array.isArray(aiData.signals_triggered)) {
                 reasons = [...new Set([...reasons, ...aiData.signals_triggered.map(s => s.signal)])];
            }
            if (aiData.brand_impersonation?.detected) {
                 reasons.unshift(`Impersonating brand: ${aiData.brand_impersonation.target_brand}`);
            }

        } else {
            console.warn('[ScamDefy] AI response was empty or too short. Using fallback.');
        }
    } catch (err) {
        console.warn('[ScamDefy] AI explanation parse failed, using fallback:', err);
    }

    return {
        scamType,
        explanation,
        riskLevel,
        score,
        reasons,
        aiGenerated,
    };
}
