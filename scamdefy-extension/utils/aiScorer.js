/**
 * aiScorer.js — ScamDefy AI Content Scorer
 * 
 * Provides logic to analyze voice transcripts, text messages, and community data
 * to produce structured risk JSON using Gemini API.
 */

import { generateScamExplanation } from '../api/apiService.js';

const BASE_INSTRUCTIONS = `You are an expert fraud detection AI. Your task is to analyze the provided input and score it strictly following the rules below. 
You must output ONLY valid JSON matching the requested format. Do NOT wrap it in markdown code blocks like \`\`\`json. Just output the raw JSON object.

`;

const COMMUNITY_RULES = `
═══════════════════════════════════════════════
MODULE: COMMUNITY REPORT SIGNAL
(Optional — evaluate ONLY if community_data is provided in the input)
═══════════════════════════════════════════════

──────────────────────────────────────────────
COMMUNITY SCORING RULES
──────────────────────────────────────────────
  1–4 reports     → +10 pts | "Few community reports"
  5–19 reports    → +20 pts | "Multiple reports"
  20–99 reports   → +35 pts | 🟠 "Widely reported scam"
  100+ reports    → +50 pts | 🔴 "Confirmed community scam"

  scam_votes > 90% of total   → additional +15 pts
  last_reported within 1 hour → additional +10 pts
                                 (active live scam campaign)
  ai_confirmed is true        → treat as confirmed, skip
                                 redundant AI re-analysis (add +50 if not already added)

──────────────────────────────────────────────
ABUSE SUPPRESSION RULES
(Apply before factoring community score, these supersede normal rules)
──────────────────────────────────────────────
  Fewer than 5 reports total → do not show community warning,
  include data in JSON only, do not add points yet

  safe_votes > 30% of total → reduce community points by half,
  flag as "Disputed — community not in agreement"

  Only 1 unique reporter pattern detected (if deducible) → flag as
  "Possible coordinated false report" and add 0 points.

──────────────────────────────────────────────
COMMUNITY OUTPUT ADDITION
(Merge into whichever module output is active)
──────────────────────────────────────────────
Add this block to the active module's output JSON:

"community_signal": {
  "total_reports": 0,
  "verdict": "Confirmed Scam | Widely Reported | Few Reports | Disputed | Insufficient Data",
  "top_category": "",
  "last_reported": "",
  "community_points_added": 0,
  "display_label": "🚩 Reported by X ScamDefy users as [category]"
}
`;

const FINAL_RULES = `
═══════════════════════════════════════════════
FINAL COMBINED RISK SCORE RULES
(Apply after ALL active modules are scored)
═══════════════════════════════════════════════

Sum points from all active modules (Voice/Message + Community).
Cap maximum total points at 100.

  0–15   → 🟢 SAFE
  16–35  → 🟡 SUSPICIOUS
  36–60  → 🟠 HIGH RISK
  61–100 → 🔴 CRITICAL → Recommend BLOCK / HANG UP

A single INSTANT INTERRUPT TRIGGER or highly critical credential/remote access demand overrides the score and forces CRITICAL regardless of total points.

Community confirmation (ai_confirmed: true) also forces minimum risk_level of HIGH regardless of score.
`;

const VOICE_MODULE_RULES = `
═══════════════════════════════════════════════
MODULE: VOICE CALL IMPERSONATION DETECTOR
(Works for ALL call types. Input = live transcript chunk OR full transcript OR description)
═══════════════════════════════════════════════

CRITICAL RULE: Do NOT use a fixed list of organizations.
Detect impersonation by CONTEXT and INTENT, not keywords alone.
A caller claiming ANY authority role they did not introduce naturally is suspicious.

──────────────────────────────────────────────
SIGNAL V1 — CALLER IDENTITY IMPERSONATION
──────────────────────────────────────────────
  Financial authority claim (bank, RBI, SEBI, NPCI) → +35 pts
  Government / law enforcement claim (CBI, ED, Police, Court) → +40 pts
  Telecom authority claim (carrier, TRAI) → +30 pts
  Tech support claim (Microsoft, Apple, ISP) → +30 pts
  Courier / delivery claim (FedEx, DHL - "package seized") → +25 pts
  Any authority claim caller cannot verify when challenged → +15 pts

──────────────────────────────────────────────
SIGNAL V2 — CALL PHASE PATTERN DETECTION
──────────────────────────────────────────────
  PHASE 1 — Trust building (establishing authority, collecting partial info) → +10 pts
  PHASE 2 — Credential / OTP request (OTP, PIN, CVV, Aadhaar, password) → +45 pts | INSTANT ALERT
  PHASE 3 — Threat escalation (aggressive after pushback, transfer to senior) → +25 pts
  PHASE 4 — Payment / transfer demand (transfer money, buy gift cards) → +50 pts | INSTANT ALERT

──────────────────────────────────────────────
SIGNAL V3 — VOICE SCAM SPECIFIC TACTICS
──────────────────────────────────────────────
  "Digital arrest" (told to stay on call) → +40 pts | INSTANT ALERT
  "You are under digital arrest" → +50 pts | INSTANT ALERT
  Secrecy demand ("don't tell family / bank") → +35 pts
  Forced call retention ("do not disconnect") → +35 pts
  Remote access request (AnyDesk, screen share) → +45 pts | INSTANT ALERT
  "Transfer to RBI safe account / locker" → +50 pts | INSTANT ALERT
`;

const MESSAGE_MODULE_RULES = `
═══════════════════════════════════════════════
MODULE: MESSAGE / TEXT SCAM DETECTOR
(SMS, WhatsApp, email body, chat message, etc.)
═══════════════════════════════════════════════

CRITICAL RULE: Do NOT rely on fixed scam templates. Detect by INTENT and PATTERN universally.
DO NOT be conservative. If you see signs of KYC threats, account blocks, or suspicious links, score them high as per the rules.

──────────────────────────────────────────────
SIGNAL M1 — LOTTERY / PRIZE / REWARD SCAM
──────────────────────────────────────────────
  Unexpected win claim + amount → +35 pts
  "Selected / chosen / lucky winner" → +25 pts
  Claim prize urgency ("expires today") → +15 pts
  KBC / lottery / lucky draw reference → +20 pts
  2+ of the above together → +50 pts

──────────────────────────────────────────────
SIGNAL M2 — FINANCIAL / BANK IMPERSONATION
──────────────────────────────────────────────
  Institution name + account action required → +25 pts
  KYC expired / pending / update immediately → +30 pts
  Account will be blocked / suspended / frozen → +25 pts
  Credential request (OTP, PIN, CVV, password) → +45 pts
  Link to click for "verification / KYC / unblock" → +20 pts

──────────────────────────────────────────────
SIGNAL M3 — URGENCY & FEAR MANIPULATION
──────────────────────────────────────────────
  Hard deadline ("within 2 hours / immediately") → +15 pts
  Account / service threat ("will be deactivated") → +15 pts
  Legal threat (arrest warrant / FIR / Court / ED) → +35 pts
  Fear phrase ("unauthorized transaction") → +15 pts

──────────────────────────────────────────────
SIGNAL M4 — SOCIAL ENGINEERING TACTICS
──────────────────────────────────────────────
  Remote access app request (AnyDesk) → +45 pts
  "Don't tell anyone / keep confidential" → +30 pts
  Send money to "verify" or "get refund" → +40 pts
  Job offer requiring upfront payment / fee → +35 pts
  Romance / relationship progressing to money request → +30 pts
  Tech support asking to install anything → +30 pts

──────────────────────────────────────────────
SIGNAL M5 — LANGUAGE & FORMAT SIGNALS
──────────────────────────────────────────────
  Excessive CAPS LOCK in message → +10 pts
  Multiple exclamation marks (3+) → +5 pts
  Misspelling of known brand / authority → +15 pts
  Generic greeting ("Dear Customer/User") → +10 pts
  Suspicious short link (bit.ly, t.me in financial context) → +20 pts
  International number claiming to be Indian institution → +20 pts

──────────────────────────────────────────────
MESSAGE OUTPUT FORMAT
──────────────────────────────────────────────
{
  "scan_type": "message",
  "risk_level": "CRITICAL | HIGH | SUSPICIOUS | SAFE",
  "risk_score": 0,
  "scam_category": "Lottery Scam | Bank Impersonation | KYC Fraud | Tech Support | Job Scam | Romance Scam | Legal Threat | Safe",
  "signals_triggered": [
    { "signal": "", "points": 0, "severity": "" }
  ],
  "extracted_claims": ["<key suspicious claim from message>"],
  "recommendation": "BLOCK | WARN | SAFE",
  "user_alert": "<plain English warning, 1-2 sentences>"
  // Include "community_signal" object here if community data is provided and scored.
}
`;


/**
 * Helper to strip backticks and parse JSON safely
 */
function safeParseJSON(text) {
    if (!text) return null;
    try {
        let cleaned = text.trim();
        if (cleaned.startsWith('```json')) {
            cleaned = cleaned.replace(/^```json\n?/, '').replace(/\n?```$/, '');
        } else if (cleaned.startsWith('```')) {
            cleaned = cleaned.replace(/^```\n?/, '').replace(/\n?```$/, '');
        }
        return JSON.parse(cleaned);
    } catch (e) {
        console.error("Failed to parse AI Scorer output:", e, text);
        return null;
    }
}

/**
 * Analyzes a voice call transcript or description.
 * @param {string} text - The transcript or description
 * @param {object|null} communityData - Optional community data object
 */
export async function analyzeVoiceCall(text, communityData = null) {
    let prompt = BASE_INSTRUCTIONS + VOICE_MODULE_RULES;
    let inputBlock = `\n\nINPUT TO ANALYZE:\n"""\n${text}\n"""`;
    
    if (communityData) {
        prompt += COMMUNITY_RULES;
        inputBlock += `\n\nCOMMUNITY DATA:\n"""\n${JSON.stringify(communityData, null, 2)}\n"""`;
    }
    prompt += FINAL_RULES + inputBlock;

    const responseText = await generateScamExplanation(prompt);
    const parsed = safeParseJSON(responseText);
    
    if (!parsed) {
        throw new Error("AI analysis failed — Check your Gemini API key in .env");
    }
    
    return parsed;
}


/**
 * Analyzes a text message, SMS, or email string.
 * @param {string} text - The message content
 * @param {object|null} communityData - Optional community data object
 */
export async function analyzeMessage(text, communityData = null) {
    let prompt = BASE_INSTRUCTIONS + MESSAGE_MODULE_RULES;
    let inputBlock = `\n\nINPUT TO ANALYZE:\n"""\n${text}\n"""`;
    
    if (communityData) {
        prompt += COMMUNITY_RULES;
        inputBlock += `\n\nCOMMUNITY DATA:\n"""\n${JSON.stringify(communityData, null, 2)}\n"""`;
    }
    prompt += FINAL_RULES + inputBlock;

    const responseText = await generateScamExplanation(prompt);
    const parsed = safeParseJSON(responseText);
    
    if (!parsed) {
        throw new Error("AI analysis failed — Check your Gemini API key in .env");
    }
    
    return parsed;
}
