# ScamDefy Risk Scoring & Validation Guide

## 📊 How the Risk Scoring System Works

### The 3-Layer Detection System

ScamDefy uses **3 independent layers** that work together:

```
┌─────────────────────────────────────────────────────────────────┐
│ LAYER 1: URL & Threat Database Checking (FREE, NO API KEY)     │
├─────────────────────────────────────────────────────────────────┤
│ • URLHaus malware database (500k+ entries, updated every 5 min) │
│ • ThreatFox IOC database (indicators of compromise)             │
│ • Google Safe Browsing (if API key provided)                    │
│ • VirusTotal multi-engine scan (if API key provided)            │
└─────────────────────────────────────────────────────────────────┘
                              ↓
┌─────────────────────────────────────────────────────────────────┐
│ LAYER 2: Page Content Analysis (LOCAL, NO API CALLS)            │
├─────────────────────────────────────────────────────────────────┤
│ • Detects suspicious login forms                                │
│ • Analyzes SSL/HTTPS certificate validity                       │
│ • Checks domain age (< 30 days = risky)                        │
│ • Detects brand impersonation patterns                          │
│ • Checks for malware-serving endpoints                          │
└─────────────────────────────────────────────────────────────────┘
                              ↓
┌─────────────────────────────────────────────────────────────────┐
│ LAYER 3: Risk Scoring & AI Explanation                          │
├─────────────────────────────────────────────────────────────────┤
│ • Weighted aggregation of all signals                           │
│ • Generates human-readable explanation with Gemini AI           │
│ • Fallback explanations if AI is unavailable                    │
│ • Displays risk score (0-100) and recommendation                │
└─────────────────────────────────────────────────────────────────┘
```

### Risk Score Calculation

The system aggregates signals from multiple sources into a **single 0-100 score**:

#### Scoring Weights Table

| Signal/Detection | Weight | Triggers When |
|------------------|--------|---|
| **Google Safe Browsing** | 35 | Site is malware/phishing per Google |
| **URLHaus Database** | 30 | Site in URLHaus malware database |
| **VirusTotal Scan** | 25 | 5+ antivirus engines flag it |
| **Brand Impersonation** | 25 | Fake PayPal/Gmail/Apple/Bank/etc. |
| **Suspicious Login Form** | 20 | Form submits passwords to wrong server |
| **New Domain (< 30 days)** | 15 | Domain registered recently (scammers' tactic) |
| **Invalid SSL/HTTPS** | 15 | No valid certificate (missing `https://`) |
| **IPQualityScore Risk** | 20 | Domain/IP reputation issues |
| **Invalid SSL Certificate** | 15 | Certificate mismatch or expired |
| **ThreatFox IOC Database** | 20 | Listed in threat intelligence DB |

#### Risk Level Thresholds

```javascript
Score Range  │ Risk Level  │ Display      │ Action
─────────────┼─────────────┼──────────────┼─────────────────────
0–24         │ LOW         │ ✅ Green     │ Site is safe
25–49        │ MEDIUM      │ ⚠️ Yellow    │ Show gentle warning
50–74        │ HIGH        │ 🔴 Red       │ Show strong warning
75–100       │ CRITICAL    │ 🟣 Purple    │ FULL PAGE BLOCK
```

### Example Scoring Scenarios

#### Scenario 1: Known Phishing URL (Score: 90/100)
```
Detected signals:
  + Google Safe Browsing flagged as phishing       = 35 pts
  + URLHaus malware database hit                   = 30 pts
  + Suspicious login form detected                 = 20 pts
  + Brand impersonation (fake PayPal)              = 25 pts
  ────────────────────────────────────────────────
  TOTAL SCORE: 110 pts → CAPPED AT 100 pts
  RISK LEVEL: CRITICAL (≥ 75)
  → FULL PAGE BLOCK with warning
```

**Example warning page (from your image):**
- 🟣 CRITICAL RISK badge
- Title: "Threat Blocked by ScamDefy"
- Threat type: "Social Engineering / Phishing"
- Blocked URL shown
- AI explanation: "This is a credential theft scam — a fake website designed to steal your login details..."
- Risk score bar: 90/100 (purple gradient)
- Detected signals listed:
  - "Detected in phishing threat databases"
  - "Risk score: 90/100 — exceeds danger threshold"

#### Scenario 2: New Domain + Suspicious Form (Score: 55/100)
```
Detected signals:
  + New domain (< 30 days)                         = 15 pts
  + Suspicious login form                          = 20 pts
  + Local heuristic score (multiple red flags)     = 20 pts
  ────────────────────────────────────────────────
  TOTAL SCORE: 55 pts
  RISK LEVEL: HIGH (≥ 50)
  → Show warning page with explanation
```

#### Scenario 3: Normal Site with No Threats (Score: 5/100)
```
Detected signals:
  + No threats detected from any source
  ────────────────────────────────────────────────
  TOTAL SCORE: 0–24 pts
  RISK LEVEL: LOW
  → NO WARNING (continue browsing normally)
  → Badge shows ✓ with green color
```

---

## 🧪 Testing the Scoring System

### Manual Test URLs (for development)

**CRITICAL RISK (90+) — Should show full warning:**
- `https://testsafebrowsing.appspot.com/s/phishing.html` ← Official Google test phishing site
- Any URL flagged by URLHaus: Check [abuse.ch](https://urlhaus.abuse.ch)

**HIGH RISK (50+) — Should show warning:**
- Newly created domain (check whois for `Creation Date < 30 days`)
- Domain with suspicious form (e.g., PayPal-looking form submitting to random server)

**LOW RISK (0-24) — Should show no warning:**
- `https://www.google.com`
- `https://www.github.com`
- Your own safely-hosted website

### Test Using URL Parameters (Manual Testing)

You can manually test the warning page UI by visiting:

```
chrome-extension://[YOUR_EXTENSION_ID]/ui/warning.html?
  blocked=https://example-phishing.com&
  level=CRITICAL&
  score=90&
  type=Social%20Engineering%20/%20Phishing&
  explanation=This%20is%20a%20credential%20theft%20scam...
```

**How to get your extension ID:**
1. Go to `chrome://extensions`
2. Enable **Developer Mode**
3. Copy your extension ID from the ScamDefy entry

---

## 🎯 Reasoning System (AI Explanations)

### How Explanations Are Generated

1. **Collect All Signals:**
   - URL database results (URLHaus, Google Safe Browsing, etc.)
   - Page content analysis (forms, domain age, SSL, etc.)
   - Risk score and weighted breakdown
   - Detected threat type classification

2. **Send to Gemini AI:**
   ```
   Prompt Structure:
   - Website URL
   - Detected scam type (e.g., "Phishing", "Malware")
   - All detected signals with specifics
   - Risk level and score
   
   Task: "Explain in simple language what this scam is, why it's dangerous,
          what could happen if user proceeds, keep under 100 words"
   ```

3. **Generate Explanation:**
   - Gemini returns a custom explanation for THAT specific threat
   - Format: Clear, non-technical, focused on the specific threat

4. **Fallback if AI Unavailable:**
   - If Gemini API key missing/fails, use rule-based template
   - Template automatically chosen by scam type
   - Still informative and helpful!

### Explanation Examples

#### For "Phishing" threat:
```
AI-Generated:
"This is a credential theft phishing attack. The site mimics PayPal's 
design to trick you into entering your login credentials. If you proceed, 
criminals will capture your email and password, potentially accessing your 
connected accounts and financial information. Do not enter any details here."

Fallback (no Gemini key):
"This URL is a verified phishing website listed in global threat databases. 
It is designed to trick you into giving away personal or financial 
information. Block and report this site."
```

#### For "Banking Malware" threat:
```
AI-Generated:
"This is a financial malware distribution site. Visiting or downloading 
from it could install banking trojans that monitor your keyboard and steal 
login credentials. Do not proceed."

Fallback:
"This site attempts to install malicious software on your device. Visiting 
or downloading from it could give attackers access to your files, passwords, 
and sensitive data."
```

---

## ✅ Verification Checklist

After setting up API keys, verify everything works:

### 1. Check Browser Console
```javascript
// Open: Right-click page → Inspect → Console tab

// You should see logs like:
[ScamDefy] Scanning URL: https://example.com
[ScamDefy] URL Detection results: {...}
[ScamDefy] Risk score calculated: 42/100
[ScamDefy] No alert needed (LOW risk)

// Or for threats:
[ScamDefy] Risk score calculated: 89/100
[ScamDefy] Threat detected! Redirecting to warning page...
```

### 2. Test a Real Phishing URL
1. Go to official Google test phishing site: `https://testsafebrowsing.appspot.com/s/phishing.html`
2. ScamDefy warning page should appear immediately
3. Risk score should be 75-100 (CRITICAL)
4. Explanation should be displayed

### 3. Check API Key Usage
```javascript
// In config.js, set DEBUG: true
// Then check console for extra logging showing which APIs were called

Expected output:
[ScamDefy] Using Graph API: Google Safe Browsing
[ScamDefy] Using API: IPQualityScore
[ScamDefy] Using Gemini AI for explanation
[ScamDefy] Explanation generated successfully (AI)
```

### 4. Verify No Errors
- No red errors in console
- No "API key missing" warnings (unless intentional)
- WARNING: "Blocked 10 requests from violating CORS policy" → NORMAL, not an error

---

## 🔧 Troubleshooting Scoring Issues

### Score Seems Too Low
**Problem:** Website looks dangerous but score is only 30/100  
**Cause:** Missing multiple API keys or page not fully loaded  
**Solution:**  
1. Add more API keys (Google Safe Browsing, IPQualityScore)
2. Wait 3 seconds for page to fully load before detection
3. Check console for API errors

### Score Seems Too High  
**Problem:** Normal website getting score of 80/100  
**Cause:** Possible false positive in one detection module  
**Solution:**  
1. Check which signals triggered (see console)
2. Disable problematic module in `config.js` (set `ENABLE_*: false`)
3. Report false positive incident

### Explanation Not Showing
**Problem:** "Analyzing threat... Please wait" never resolves  
**Cause:** Gemini API key invalid or API unreachable  
**Solution:**  
1. Verify Gemini key in `config.js`
2. Test key at [aistudio.google.com](https://aistudio.google.com)
3. Wait 5-10 seconds (API might be slow)
4. Check browser console for specific error

### Wrong Threat Type Classification
**Problem:** Warning shows "Malware" but should be "Phishing"  
**Cause:** Detection signals don't match the actual threat type  
**Solution:**  
1. Classification is based on strongest signal detected
2. Priority order: Brand Impersonation → Form Detection → URLHaus → Generic
3. See `classifyScamType()` in `scamExplainer.js`

---

## 📈 Score Breakdown Example

Here's what the full scoring breakdown looks like in `background.js` console:

```
[ScamDefy] Full scan result:
{
  urlResult: {
    googleSafeBrowsing: { isThreat: true, threatType: "PHISHING" },
    urlHaus: { isThreat: true, threatType: "phishing" },
    threatFox: { isMalicious: false }
  },
  phishingResult: {
    hasSuspiciousForm: true,
    domainAgeRisk: true,
    domainAgeDays: 7,
    brandImpersonation: { detected: true, brand: "paypal" }
  },
  riskResult: {
    score: 90,
    riskLevel: "CRITICAL",
    breakdown: {
      googleSafeBrowsing: 35,
      urlHaus: 30,
      brandImpersonation: 25,
      suspiciousForm: 20
    },
    reasons: [
      "Flagged by Google Safe Browsing as PHISHING",
      "Listed in URLHaus phishing database",
      "Possible impersonation of 'paypal'",
      "Login form submits credentials to a foreign/suspicious server",
      "Domain is very new (7 days old) — a common scam tactic"
    ]
  },
  scamExplanation: {
    scamType: "PayPal Impersonation Phishing",
    explanation: "[AI-generated explanation from Gemini]",
    aiGenerated: true
  }
}

→ Risk score: 90/100 (CRITICAL)
→ Redirecting to warning page...
```

---

## 🎓 Key Concepts

**Risk Score:** Single 0-100 aggregate of all threat signals  
**Risk Level:** Category (LOW, MEDIUM, HIGH, CRITICAL) based on score  
**Signals:** Individual threat detections from URLHaus, Google, forms, etc.  
**Reasoning:** Human-friendly explanation of what the threat is and why  
**Breakdown:** Detailed per-signal score contributions  

---

Good luck with your testing! 🛡️
